"""Code review of 2026-12-22, findings 3 to 7: group members, connection limits, DNS names, rejoin, addresses."""

import http.client
import socket
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from pk95ad import accounts, dnszone, httpapi, ntptime, validate
from pk95ad.directory import Session
from pk95ad.errors import ApiError


# --- 3: built-in groups with system members ---------------------------------------------------------------

class Obj(dict):
    def __init__(self, dn, classes, sid="", **attrs):
        super().__init__(attrs)
        self.dn = dn
        self.classes_ = {c.lower() for c in classes}
        self.sid_ = sid


class FakeDirectory:
    """Just enough of directory.Session for accounts._set_members."""
    domain_sid = "S-1-5-21-1-2-3"
    ldb = SimpleNamespace(LdbError=RuntimeError)

    def __init__(self, objects: dict, members: list[str]):
        self.objects = objects  # id -> Obj
        self.by_dn_ = {o.dn.lower(): o for o in objects.values()}
        self.members = members
        self.written = None

    def find(self, oid, attrs=None, what="Objekt"):
        if oid not in self.objects:
            raise ApiError(404, f"{what} nicht gefunden.")
        return self.objects[oid]

    def by_dn(self, dn, attrs=None):
        return self.by_dn_.get(str(dn).lower())

    def search(self, **kw):
        return []  # no loops

    def sid(self, m):
        return m.sid_

    def rid(self, sid):
        return int(sid.rsplit("-", 1)[1])

    def num(self, m, attr, default=0):
        return m.get(attr, default)

    def classes(self, m):
        return m.classes_

    def is_base(self, dn):
        return False

    def kind(self, m):
        return Session.kind(self, m)

    def vals(self, msg, attr):
        return list(self.members)

    def modify_values(self, dn, attr, add=(), delete=()):
        self.written = (list(add), list(delete))


class GroupMembersTest(unittest.TestCase):
    def setUp(self):
        self.group = Obj("CN=Users,CN=Builtin,DC=ad,DC=example,DC=com", ["top", "group"], "S-1-5-32-545")
        self.objects = {
            "u1": Obj("CN=Anna,CN=Users,DC=ad,DC=example,DC=com", ["top", "person", "user"], "S-1-5-21-1-2-3-1105"),
            "u2": Obj("CN=Bernd,CN=Users,DC=ad,DC=example,DC=com", ["top", "person", "user"], "S-1-5-21-1-2-3-1106"),
            "auth": Obj("CN=S-1-5-11,CN=ForeignSecurityPrincipals,DC=ad,DC=example,DC=com",
                        ["top", "foreignSecurityPrincipal"], "S-1-5-11"),
            "inter": Obj("CN=S-1-5-4,CN=ForeignSecurityPrincipals,DC=ad,DC=example,DC=com",
                         ["top", "foreignSecurityPrincipal"], "S-1-5-4"),
            "other": Obj("CN=S-1-5-20,CN=ForeignSecurityPrincipals,DC=ad,DC=example,DC=com",
                         ["top", "foreignSecurityPrincipal"], "S-1-5-20"),
        }
        self.current = [self.objects[k].dn for k in ("u1", "auth", "inter")]

    def save(self, ids):
        s = FakeDirectory(self.objects, self.current)
        accounts._set_members(s, self.group, ids)
        return s.written

    def test_unchanged_list_with_system_members(self):
        # what the page sends back when only the description changed: every listed member
        add, delete = self.save(["u1", "auth", "inter"])
        self.assertEqual((add, delete), ([], []))

    def test_adding_a_user_keeps_system_members(self):
        add, delete = self.save(["u1", "u2", "auth", "inter"])
        self.assertEqual(add, [self.objects["u2"].dn])
        self.assertEqual(delete, [])

    def test_a_list_without_system_members_does_not_remove_them(self):
        # an editor that only knows users, groups and computers
        add, delete = self.save(["u2"])
        self.assertEqual(add, [self.objects["u2"].dn])
        self.assertEqual(delete, [self.objects["u1"].dn])

    def test_new_system_members_are_still_refused(self):
        with self.assertRaises(ApiError) as ctx:
            self.save(["u1", "auth", "inter", "other"])
        self.assertEqual(ctx.exception.status, 422)
        self.assertIn("member_ids.3", ctx.exception.fields)


# --- 4: connections without a time limit ------------------------------------------------------------------

class ConnectionLimitTest(unittest.TestCase):
    TOKEN = "t" * 40

    def setUp(self):
        for name, value in (("IO_TIMEOUT", 0.6), ("REQUEST_DEADLINE", 1.2), ("REAP_INTERVAL", 0.1)):
            p = mock.patch.object(httpapi, name, value)
            p.start()
            self.addCleanup(p.stop)
        r = httpapi.Router()
        r.add("GET", "/core/health", lambda q: {"ok": True}, auth=False)
        r.add("POST", "/api/echo", lambda q: {"got": q.json()})
        r.add("GET", "/api/slow", lambda q: (time.sleep(2.0), {"done": True})[1])
        self.server = httpapi.serve("127.0.0.1", 0, r, self.TOKEN, False)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def connect(self) -> socket.socket:
        c = socket.create_connection(self.server.server_address, timeout=10)
        self.addCleanup(c.close)
        return c

    @staticmethod
    def read_all(c: socket.socket) -> bytes:
        out = b""
        while True:
            chunk = c.recv(65536)
            if not chunk:
                return out
            out += chunk

    def test_silent_connection_is_closed(self):
        c = self.connect()
        c.sendall(b"GET /core/health HTTP/1.1\r\nHost: x")
        start = time.monotonic()
        self.read_all(c)
        self.assertLess(time.monotonic() - start, 3)

    def test_trickled_headers_are_cut_off(self):
        c = self.connect()
        start = time.monotonic()
        closed = False
        for ch in b"GET /core/health HTTP/1.1\r\nX-Slow: " + b"a" * 200:
            try:
                c.sendall(bytes([ch]))
            except OSError:
                closed = True
                break
            time.sleep(0.05)
            if time.monotonic() - start > 6:
                break
        if not closed:
            c.settimeout(3)
            try:
                closed = c.recv(1) == b""
            except OSError:
                closed = True
        self.assertTrue(closed)
        self.assertLess(time.monotonic() - start, 6)

    def test_rejected_request_does_not_wait_for_its_body(self):
        c = self.connect()
        c.sendall(b"POST /api/echo HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                  b"Content-Length: 100000\r\n\r\n")
        c.settimeout(0.4)
        self.assertTrue(c.recv(64).startswith(b"HTTP/1.1 401"))

    def test_long_handler_is_not_cut_off(self):
        c = self.connect()
        c.sendall(f"GET /api/slow HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {self.TOKEN}\r\n"
                  "Connection: close\r\n\r\n".encode())
        data = self.read_all(c)
        self.assertTrue(data.startswith(b"HTTP/1.1 200"), data[:80])
        self.assertIn(b'"done": true', data)

    def test_body_arriving_in_parts_within_the_deadline(self):
        body = b'{"name": "' + b"x" * 3000 + b'"}'
        c = self.connect()
        c.sendall(f"POST /api/echo HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {self.TOKEN}\r\n"
                  f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                  .encode())
        for i in range(0, len(body), 1000):
            time.sleep(0.25)
            c.sendall(body[i:i + 1000])
        data = self.read_all(c)
        self.assertTrue(data.startswith(b"HTTP/1.1 200"), data[:80])

    def test_threads_are_released(self):
        before = threading.active_count()
        for _ in range(30):
            c = self.connect()
            c.sendall(b"POST /api/echo HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\n")
        time.sleep(0.3)
        deadline = time.monotonic() + 5
        while threading.active_count() > before + 2 and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertLessEqual(threading.active_count(), before + 2)

    def test_keep_alive_still_works(self):
        conn = http.client.HTTPConnection(*self.server.server_address, timeout=5)
        self.addCleanup(conn.close)
        first = None
        for _ in range(3):
            conn.request("GET", "/core/health")
            first = first or conn.sock
            self.assertIs(conn.sock, first)  # the same connection, no reconnect
            resp = conn.getresponse()
            self.assertEqual((resp.status, resp.read()), (200, b'{"ok": true}'))
            time.sleep(0.3)


# --- 5: own records with an underscore --------------------------------------------------------------------

SETTINGS = {"hostname": "dc1", "host_ip": "192.0.2.10"}
REALM = "ad.example.com"


def record(name: str, t: str, zone: str = REALM) -> dict:
    codes = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "TXT": 16, "AAAA": 28, "SRV": 33}
    if t == "TXT":
        data = SimpleNamespace(str=["v=DMARC1; p=none"])
    elif t == "SRV":
        data = SimpleNamespace(nameTarget="dc1.ad.example.com", wPriority=0, wWeight=100, wPort=389)
    else:
        data = "dc1.ad.example.com"
    rec = SimpleNamespace(wType=codes[t], data=data, dwTtlSeconds=900, dwTimeStamp=0)
    s = SimpleNamespace(settings=SETTINGS, realm=REALM)
    with mock.patch.object(dnszone, "_types", lambda: {v: k for k, v in codes.items()}):
        return dnszone._rec_json(s, zone, name, rec, zone == f"_msdcs.{REALM}")


class DnsSystemRecordTest(unittest.TestCase):
    def test_own_underscore_records_are_editable(self):
        for name, t in (("_dmarc.ad.example.com", "TXT"), ("mail._domainkey.ad.example.com", "TXT"),
                        ("_acme-challenge.www.ad.example.com", "TXT"), ("_sip._tcp.ad.example.com", "SRV"),
                        ("_autodiscover._tcp.ad.example.com", "SRV")):
            with self.subTest(name=name):
                self.assertFalse(record(name, t)["system"])

    def test_samba_records_stay_protected(self):
        for name, t, zone in (
                ("_ldap._tcp.ad.example.com", "SRV", REALM),
                ("_kerberos._udp.ad.example.com", "SRV", REALM),
                ("_kpasswd._tcp.ad.example.com", "SRV", REALM),
                ("_gc._tcp.ad.example.com", "SRV", REALM),
                ("_ldap._tcp.default-first-site-name._sites.ad.example.com", "SRV", REALM),
                ("_ldap._tcp.dc._msdcs.ad.example.com", "SRV", REALM),
                ("_ldap._tcp.domaindnszones.ad.example.com", "SRV", REALM),
                ("_msdcs.ad.example.com", "NS", REALM),
                ("dc1.ad.example.com", "A", REALM),
                ("gc._msdcs.ad.example.com", "A", f"_msdcs.{REALM}")):
            with self.subTest(name=name):
                self.assertTrue(record(name, t, zone)["system"])

    def test_samba_names_cannot_be_created(self):
        s = SimpleNamespace(settings=SETTINGS, realm=REALM)
        with self.assertRaises(ApiError) as ctx:
            dnszone._check(s, REALM, {"name": "_ldap._tcp.ad.example.com", "type": "SRV", "value": "dc9.example.com",
                                      "port": 389})
        self.assertIn("name", ctx.exception.fields)
        r = dnszone._check(s, REALM, {"name": "_dmarc.ad.example.com", "type": "TXT", "value": "v=DMARC1; p=none"})
        self.assertEqual(r["name"], "_dmarc.ad.example.com")


# --- 6: a failed rejoin keeps the old join --------------------------------------------------------------

class FakeComputers:
    realm = REALM
    base_str = "DC=ad,DC=example,DC=com"
    settings = {"netbios_domain": "EXAMPLE", "hostname": "dc1", "host_ip": "192.0.2.10"}
    ldb = SimpleNamespace(binary_encode=lambda v: v)

    def __init__(self, existing: bool):
        self.existing = Obj("CN=FILES,CN=Computers,DC=ad,DC=example,DC=com",
                            ["top", "person", "user", "computer"], userAccountControl=0x1000) if existing else None
        self.writes = []
        self.db = SimpleNamespace(add=lambda m: self.writes.append(("add", m["dn"])),
                                  delete=lambda dn: self.writes.append(("delete", str(dn))))

    def search(self, **kw):
        return [self.existing] if self.existing is not None else []

    def classes(self, m):
        return m.classes_

    def num(self, m, attr, default=0):
        return m.get(attr, default)

    def dn(self, text):
        return text

    def child_dn(self, parent, attr, name):
        return f"{attr}={name},{parent}"

    def exists(self, dn):
        return False

    def replace(self, dn, attrs):
        self.writes.append(("replace", str(dn)))


class RejoinTest(unittest.TestCase):
    def failing(self, s, name, pw):
        raise accounts.OdjError("composeodj kaputt")

    def test_failed_rejoin_leaves_the_account_alone(self):
        s = FakeComputers(existing=True)
        with self.assertRaises(ApiError) as ctx:
            accounts.computer_odj(s, {"name": "files", "reset": True}, compose=self.failing)
        self.assertEqual(ctx.exception.status, 500)
        self.assertEqual(s.writes, [])
        self.assertIn("unverändert", ctx.exception.message)

    def test_failed_join_creates_nothing(self):
        s = FakeComputers(existing=False)
        with self.assertRaises(ApiError) as ctx:
            accounts.computer_odj(s, {"name": "files"}, compose=self.failing)
        self.assertEqual(s.writes, [])
        self.assertIn("nicht angelegt", ctx.exception.message)

    def test_blob_and_account_share_the_password(self):
        seen = []
        dn, created, blob = accounts.odj_flow(lambda pw: (seen.append(("write", pw)), ("CN=NEW", True))[1],
                                              lambda pw: (seen.append(("compose", pw)), "BLOB")[1])
        self.assertEqual((dn, created, blob), ("CN=NEW", True, "BLOB"))
        self.assertEqual([step for step, _ in seen], ["compose", "write"])
        self.assertEqual(seen[0][1], seen[1][1])


# --- 7: addresses that end up in configuration files ------------------------------------------------------

class AddressTest(unittest.TestCase):
    BAD = ("fe80::1%x\n    server require schannel = no", "fe80::1%eth0", "[fe80::1%x]:53")

    def test_forwarder(self):
        for value in self.BAD:
            with self.subTest(value=value):
                self.assertIsNotNone(validate.forwarder(value)[1])
        self.assertEqual(validate.forwarder("[2001:db8::53]:5353"), ("[2001:db8::53]:5353", None))
        self.assertEqual(validate.forwarder("192.0.2.53"), ("192.0.2.53", None))

    def test_ntp_server(self):
        for value in self.BAD[:2] + ("fe80::1%x\nuser root",):
            with self.subTest(value=value):
                self.assertIsNotNone(ntptime._server_error(value)[1])
        self.assertEqual(ntptime._server_error("2001:db8::123"), ("2001:db8::123", None))

    def test_aaaa_record(self):
        s = SimpleNamespace(settings=SETTINGS, realm=REALM)
        with self.assertRaises(ApiError) as ctx:
            dnszone._check(s, REALM, {"name": "www.ad.example.com", "type": "AAAA", "value": "fe80::1%x\ny"})
        self.assertIn("value", ctx.exception.fields)


if __name__ == "__main__":
    unittest.main()

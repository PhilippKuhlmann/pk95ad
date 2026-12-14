"""Passkeys and "Angemeldet bleiben" of the web interface (pk95ad/passkeys.py, pk95ad/ui.py).

A software authenticator with a real ES256 key (cryptography) builds the browser's answers: attestation "none"
for registration, real signatures for sign-in, so py_webauthn verifies them for real. Without the module webauthn
only the tests of the switched-off state run.
"""

import base64
import hashlib
import http.client
import json
import logging
import os
import re
import stat
import tempfile
import threading
import unittest
import urllib.parse

from pk95ad import aaguids, demo, httpapi, passkeys as pk, ui

try:
    import cbor2
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    HAVE_WEBAUTHN = pk.load_webauthn() is not None
except ImportError:
    HAVE_WEBAUTHN = False

PASSWORD = "Test-Kennwort-1"
URL = "https://ad.example.com"
RP_ID = "ad.example.com"
ORIGIN = "https://ad.example.com"
APPLE = "fbfc3007-154e-4ecc-8c0b-6e020557d7bd"  # "Apple Passwords" in aaguids.py

PASSKEY_PATHS = [("GET", "/login/passkey/options"), ("POST", "/login/passkey"), ("GET", "/account/passkeys"),
                 ("GET", "/account/passkeys/options"), ("POST", "/account/passkeys"),
                 ("DELETE", "/account/passkeys/AAAAAAAAAAAAAAAAAAAAAA"), ("POST", "/account/confirm")]


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def read_text(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def read_json(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


class Authenticator:
    """A platform authenticator in software: one discoverable ES256 credential."""

    def __init__(self, aaguid: str = APPLE):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = os.urandom(16)
        self.aaguid = bytes.fromhex(aaguid.replace("-", ""))
        self.count = 0
        self.user_handle = ""

    @property
    def id(self) -> str:
        return b64(self.cred_id)

    def _cose(self) -> bytes:
        n = self.key.public_key().public_numbers()
        return cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})

    @staticmethod
    def _client_data(kind: str, challenge: str, origin: str) -> bytes:
        return json.dumps({"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": False}).encode()

    def create(self, options: dict, rp_id: str = RP_ID, origin: str = ORIGIN, challenge: str | None = None) -> dict:
        """navigator.credentials.create() as JSON (what @simplewebauthn/browser posts)."""
        self.user_handle = options["user"]["id"]
        client_data = self._client_data("webauthn.create", challenge or options["challenge"], origin)
        auth_data = (hashlib.sha256(rp_id.encode()).digest() + bytes([0x45]) + self.count.to_bytes(4, "big")
                     + self.aaguid + len(self.cred_id).to_bytes(2, "big") + self.cred_id + self._cose())
        attestation = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return {"id": self.id, "rawId": self.id, "type": "public-key", "authenticatorAttachment": "platform",
                "clientExtensionResults": {},
                "response": {"clientDataJSON": b64(client_data), "attestationObject": b64(attestation),
                             "transports": ["internal", "hybrid", "carrier-pigeon"]}}

    def get(self, options: dict, rp_id: str = RP_ID, origin: str = ORIGIN, challenge: str | None = None,
            count: int | None = None) -> dict:
        """navigator.credentials.get() as JSON, signed with the credential's key."""
        self.count = self.count + 1 if count is None else count
        client_data = self._client_data("webauthn.get", challenge or options["challenge"], origin)
        auth_data = hashlib.sha256(rp_id.encode()).digest() + bytes([0x05]) + self.count.to_bytes(4, "big")
        signature = self.key.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
        return {"id": self.id, "rawId": self.id, "type": "public-key", "authenticatorAttachment": "platform",
                "clientExtensionResults": {},
                "response": {"clientDataJSON": b64(client_data), "authenticatorData": b64(auth_data),
                             "signature": b64(signature), "userHandle": self.user_handle}}


_DEMO_DIR = tempfile.TemporaryDirectory(prefix="pk95ad-test-")


def start(web):
    router = demo.Demo(tempfile.mkdtemp(dir=_DEMO_DIR.name), "1.5.1").router()  # the API of the demo mode
    server = httpapi.serve("127.0.0.1", 0, router, "t" * 48, False, web)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class Client:
    def __init__(self, port):
        self.port = port

    def call(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
            headers = {"Content-Type": "application/json", **(headers or {})}
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp, (json.loads(data) if data and resp.getheader("Content-Type", "").startswith("application/json")
                      else data)

    def login_form(self):
        """The login page's double-submit token: (token, "pk95ad_login=…")."""
        resp, data = self.call("GET", "/login")
        token = re.search(rb'name="csrf_token" value="([^"]+)"', data).group(1).decode()
        return token, resp.getheader("Set-Cookie").split(";")[0]

    def password_login(self, remember=False):
        token, cookie = self.login_form()
        fields = {"username": "admin", "password": PASSWORD, "csrf_token": token}
        if remember:
            fields["remember"] = "1"
        return self.call("POST", "/login", urllib.parse.urlencode(fields),
                         {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie})

    @staticmethod
    def session_cookie(resp):
        return [v for k, v in resp.getheaders() if k == "Set-Cookie" and v.startswith(ui.SESSION_COOKIE + "=")][0]

    def session(self, resp):
        """(Cookie header, CSRF token) of the session a login answer set."""
        sid = self.session_cookie(resp).split(";")[0]
        _resp, page = self.call("GET", "/domain", headers={"Cookie": sid})
        csrf = re.search(rb'<meta name="csrf-token" content="([^"]+)"', page).group(1).decode()
        return sid, csrf


class RelyingPartyTest(unittest.TestCase):
    def test_url(self):
        self.assertEqual(pk.relying_party("https://ad.example.com"), ("ad.example.com", "https://ad.example.com"))
        self.assertEqual(pk.relying_party(" https://AD.Example.com/ "), ("ad.example.com", "https://ad.example.com"))
        self.assertEqual(pk.relying_party("https://ad.example.com:443"), ("ad.example.com", "https://ad.example.com"))
        self.assertEqual(pk.relying_party("https://ad.example.com:8443"),
                         ("ad.example.com", "https://ad.example.com:8443"))

    def test_unusable(self):
        for url, reason in (("", pk.OFF_NO_URL), ("http://ad.example.com", pk.OFF_NOT_HTTPS),
                            ("ftp://ad.example.com", pk.OFF_BAD_URL), ("https://192.0.2.10", pk.OFF_BAD_URL),
                            ("https://[2001:db8::10]", pk.OFF_BAD_URL), ("https://ad.example.com/ui", pk.OFF_BAD_URL),
                            ("https://user@ad.example.com", pk.OFF_BAD_URL), ("https://", pk.OFF_BAD_URL)):
            with self.subTest(url=url):
                with self.assertRaises(ValueError) as ctx:
                    pk.relying_party(url)
                self.assertEqual(str(ctx.exception), reason)

    def test_names(self):
        self.assertEqual(pk.clean_name("  Mac  Book "), "Mac Book")
        self.assertEqual(pk.clean_name("x" * 60), "x" * 60)
        for bad in ("", "   ", "x" * 61, None, 5, "a\x00b"):
            with self.subTest(name=bad):
                with self.assertRaises(pk.PasskeyError):
                    pk.clean_name(bad)

    def test_aaguid_names(self):
        self.assertEqual(aaguids.name(APPLE), "Apple Passwords")
        self.assertEqual(aaguids.name(APPLE.upper()), "Apple Passwords")
        self.assertEqual(aaguids.name("00000000-0000-0000-0000-000000000000"), "")


class PasskeysOffTest(unittest.TestCase):
    """Without PK95_UI_URL, or with an http:// address, every passkey path answers 404 with the reason."""

    def check_off(self, env, reason):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        web = ui.from_env({"PK95_UI_PASSWORD": PASSWORD, **env}, "1.7.0", tmp.name)
        self.assertIsNone(web.passkeys)
        server = start(web)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        client = Client(server.server_address[1])
        sid, csrf = client.session(client.password_login()[0])
        token, login_cookie = client.login_form()
        for signed_in in (False, True):
            headers = ({"Cookie": sid, "X-CSRF-Token": csrf} if signed_in
                       else {"Cookie": login_cookie, "X-CSRF-Token": token})
            for method, path in PASSKEY_PATHS:
                with self.subTest(path=path, method=method, signed_in=signed_in):
                    resp, data = client.call(method, path, {} if method == "POST" else None, headers)
                    self.assertEqual(resp.status, 404)
                    self.assertEqual(data, {"error": reason})
        # the page itself is there and says why (the kit's script shows the 404 reason)
        resp, page = client.call("GET", "/account", headers={"Cookie": sid})
        self.assertEqual(resp.status, 200)
        self.assertIn(b'x-data="pk95Passkeys"', page)
        self.assertEqual(os.listdir(tmp.name), [])  # nothing stored

    def test_without_url(self):
        self.check_off({}, pk.OFF_NO_URL)

    def test_http_url(self):
        self.check_off({"PK95_UI_URL": "http://ad.example.com"}, pk.OFF_NOT_HTTPS)

    def test_ip_address(self):
        self.check_off({"PK95_UI_URL": "https://192.0.2.10"}, pk.OFF_BAD_URL)

    def test_without_module(self):
        web = ui.Ui(ui.Credentials("admin", PASSWORD), "1.7.0", passkeys=None, passkeys_off=pk.OFF_NO_MODULE)
        resp = web.handle(ui.UiRequest("GET", "/login/passkey/options", {}, {}, "192.0.2.1"))
        self.assertEqual((resp.status, resp.body), (404, {"error": pk.OFF_NO_MODULE}))


class RememberTest(unittest.TestCase):
    """"Angemeldet bleiben" for the password login: cookie and session 30 days."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.web = ui.from_env({"PK95_UI_PASSWORD": PASSWORD}, "1.7.0", cls.tmp.name)
        cls.server = start(cls.web)
        cls.client = Client(cls.server.server_address[1])

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def test_cookie_lifetime(self):
        resp, _ = self.client.password_login(remember=True)
        self.assertEqual(resp.status, 303)
        self.assertRegex(self.client.session_cookie(resp),
                         r"^pk95ad_session=[\w-]{40,}; Path=/; HttpOnly; SameSite=Strict; Max-Age=2592000$")
        self.assertEqual(ui.REMEMBER, 30 * 86400)
        resp, _ = self.client.password_login()
        self.assertNotIn("Max-Age", self.client.session_cookie(resp))  # ends with the browser, as before

    def test_session_lifetime(self):
        now = [0.0]
        sessions = ui.Sessions(clock=lambda: now[0])
        kept, sess = sessions.create("admin", remember=True)
        short, _ = sessions.create("admin")
        now[0] += ui.SESSION_MAX + 3600  # a day without a request
        self.assertIsNone(sessions.get(short))
        self.assertIs(sessions.get(kept), sess)
        now[0] = ui.REMEMBER - 1
        self.assertIs(sessions.get(kept), sess)
        now[0] = ui.REMEMBER + 1
        self.assertIsNone(sessions.get(kept))


class PersistedSessionsTest(unittest.TestCase):
    """Remembered sessions survive a restart (a new interface on the same data directory); the others do not."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = tmp.name
        self.path = os.path.join(tmp.name, ui.SESSIONS_FILE)

    def serve(self, env=None):
        web = ui.from_env({"PK95_UI_PASSWORD": PASSWORD, **(env or {})}, "1.7.0", self.data)
        server = start(web)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return web, server, Client(server.server_address[1])

    def entries(self):
        return read_json(self.path)["sessions"]

    def test_survives_restart(self):
        web, server, client = self.serve()
        sid, csrf = client.session(client.password_login(remember=True)[0])
        short, _ = client.session(client.password_login()[0])
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        raw = read_text(self.path)
        value = sid.split("=", 1)[1]
        self.assertNotIn(value, raw)  # never the cookie …
        self.assertNotIn(csrf, raw)   # … nor the CSRF token
        self.assertNotIn(short.split("=", 1)[1], raw)
        self.assertEqual([e["key"] for e in self.entries()], [hashlib.sha256(value.encode()).hexdigest()])
        self.assertEqual(self.entries()[0]["user"], "admin")
        server.shutdown()

        _web, _server, client = self.serve()  # the "restart"
        resp, page = client.call("GET", "/domain", headers={"Cookie": sid})
        self.assertEqual(resp.status, 200)
        self.assertIn(f'<meta name="csrf-token" content="{csrf}">'.encode(), page)  # the same token again
        self.assertEqual(client.call("GET", "/api/users", headers={"Cookie": sid, "X-CSRF-Token": csrf})[0].status, 200)
        self.assertEqual(client.call("GET", "/api/users", headers={"Cookie": sid, "X-CSRF-Token": "x"})[0].status, 403)
        # a session without "Angemeldet bleiben" ends with the restart
        self.assertEqual(client.call("GET", "/domain", headers={"Cookie": short})[0].getheader("Location"), "/login")

    def test_logout_removes_the_entry(self):
        _web, server, client = self.serve()
        sid, csrf = client.session(client.password_login(remember=True)[0])
        self.assertEqual(len(self.entries()), 1)
        resp, _ = client.call("POST", "/logout", urllib.parse.urlencode({"csrf_token": csrf}),
                              {"Content-Type": "application/x-www-form-urlencoded", "Cookie": sid})
        self.assertEqual(resp.status, 303)
        self.assertEqual(self.entries(), [])
        server.shutdown()
        _web, _server, client = self.serve()
        self.assertEqual(client.call("GET", "/domain", headers={"Cookie": sid})[0].getheader("Location"), "/login")

    def test_expired_entries_are_dropped(self):
        now = [1_000_000.0]
        creds = ui.Credentials("admin", PASSWORD)
        web = ui.Ui(creds, "1.7.0", clock=lambda: now[0], data_dir=self.data)
        old, _ = web.sessions.create("admin", remember=True)
        now[0] += 20 * 86400
        young, _ = web.sessions.create("admin", remember=True)
        self.assertEqual(len(self.entries()), 2)
        now[0] += 11 * 86400  # the first is 31 days old now
        web2 = ui.Ui(creds, "1.7.0", clock=lambda: now[0], data_dir=self.data)
        self.assertEqual([e["key"] for e in self.entries()], [hashlib.sha256(young.encode()).hexdigest()])
        self.assertIsNone(web2.sessions.get(old))
        self.assertIsNotNone(web2.sessions.get(young))
        # running: an expired session leaves the file when it is next seen
        now[0] += 20 * 86400  # the second is 31 days old now
        self.assertIsNone(web2.sessions.get(young))
        self.assertEqual(self.entries(), [])

    def test_account_change_signs_out(self):
        _web, server, client = self.serve()
        sid, _csrf = client.session(client.password_login(remember=True)[0])
        server.shutdown()
        for env in ({"PK95_UI_PASSWORD": "Ein-anderes-Kennwort-2"}, {"PK95_UI_USER": "chef"}):
            with self.subTest(env=env):
                _web, server, client = self.serve(env)
                self.assertEqual(client.call("GET", "/domain", headers={"Cookie": sid})[0].getheader("Location"), "/login")
                self.assertEqual(self.entries(), [])
                server.shutdown()
        raw = read_text(self.path)
        self.assertNotIn(PASSWORD, raw)
        self.assertNotIn(hashlib.sha256(PASSWORD.encode()).hexdigest(), raw)

    def test_unreadable_file(self):
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("[1, 2")
        _web, _server, client = self.serve()
        resp, _ = client.password_login(remember=True)
        self.assertEqual(resp.status, 303)
        self.assertEqual(len(self.entries()), 1)

    def test_memory_only_without_data_dir(self):
        web = ui.Ui(ui.Credentials("admin", PASSWORD), "1.7.0")
        web.sessions.create("admin", remember=True)
        self.assertEqual(os.listdir(self.data), [])


@unittest.skipUnless(HAVE_WEBAUTHN, "the Python module webauthn is not installed")
class VerificationTest(unittest.TestCase):
    """py_webauthn really checks rp id, origin, challenge and the signature counter."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, pk.STORE_FILE)
        self.pk = pk.Passkeys(RP_ID, ORIGIN, pk.PasskeyStore(self.path), pk.load_webauthn())

    def register(self, auth, **kwargs):
        options, challenge = self.pk.register_options("admin")
        return self.pk.verify_register(auth.create(options, **kwargs), challenge, "MacBook")

    def test_registration(self):
        auth = Authenticator()
        entry = self.register(auth)
        self.assertEqual((entry["id"], entry["name"], entry["aaguid"]), (auth.id, "MacBook", APPLE))
        self.assertEqual(entry["transports"], ["hybrid", "internal"])  # unknown transports dropped
        self.assertEqual(pk.public(entry)["authenticator"], "Apple Passwords")
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        stored = read_json(self.path)
        self.assertEqual(stored["credentials"][0]["public_key"], entry["public_key"])
        self.assertEqual(unb64(stored["user_handle"]), unb64(auth.user_handle))

    def test_registration_rejected(self):
        options, challenge = self.pk.register_options("admin")
        other = b64(os.urandom(32))
        for name, kwargs in (("rp id", {"rp_id": "evil.example.com"}), ("origin", {"origin": "https://evil.example.com"}),
                             ("origin http", {"origin": "http://ad.example.com"}), ("challenge", {"challenge": other})):
            with self.subTest(name):
                with self.assertRaises(pk.PasskeyError):
                    self.pk.verify_register(Authenticator().create(options, **kwargs), challenge, "MacBook")
        self.assertEqual(self.pk.store.credentials(), [])
        auth = Authenticator()
        self.pk.verify_register(auth.create(options), challenge, "MacBook")
        with self.assertRaises(pk.PasskeyError):  # the same credential twice
            self.pk.verify_register(auth.create(options), challenge, "Nochmal")

    def test_authentication(self):
        auth = Authenticator()
        self.register(auth)
        options, challenge = self.pk.login_options()
        self.assertEqual(options["allowCredentials"], [])
        entry = self.pk.verify_login(auth.get(options), challenge)
        self.assertEqual((entry["id"], entry["sign_count"]), (auth.id, 1))
        self.assertGreater(self.pk.store.find(auth.id)["last_used_at"], 0)
        for name, kwargs in (("rp id", {"rp_id": "evil.example.com"}), ("origin", {"origin": "https://evil.example.com"}),
                             ("challenge", {"challenge": b64(os.urandom(32))})):
            with self.subTest(name):
                options, challenge = self.pk.login_options()
                with self.assertRaises(pk.PasskeyError):
                    self.pk.verify_login(auth.get(options, **kwargs), challenge)
        # the signature counter must grow: the same value and a smaller one are rejected
        options, challenge = self.pk.login_options()
        self.pk.verify_login(auth.get(options, count=10), challenge)
        for count in (10, 9):
            with self.subTest(count=count):
                options, challenge = self.pk.login_options()
                with self.assertRaises(pk.PasskeyError):
                    self.pk.verify_login(auth.get(options, count=count), challenge)
        self.assertEqual(self.pk.store.find(auth.id)["sign_count"], 10)
        options, challenge = self.pk.login_options()
        self.assertEqual(self.pk.verify_login(auth.get(options, count=11), challenge)["sign_count"], 11)

    def test_zero_counter(self):
        """Synced passkeys (Apple, Google) always report 0: allowed while the stored count is 0 as well."""
        auth = Authenticator()
        self.register(auth)
        for _ in range(2):
            options, challenge = self.pk.login_options()
            self.assertEqual(self.pk.verify_login(auth.get(options, count=0), challenge)["sign_count"], 0)

    def test_signature_and_owner(self):
        auth = Authenticator()
        self.register(auth)
        options, challenge = self.pk.login_options()
        forged = auth.get(options)
        auth.key = ec.generate_private_key(ec.SECP256R1())  # signed with another key
        bad = auth.get(options)
        forged["response"]["signature"] = bad["response"]["signature"]
        with self.assertRaises(pk.PasskeyError):
            self.pk.verify_login(forged, challenge)
        unknown = Authenticator()
        unknown.user_handle = auth.user_handle
        with self.assertRaises(pk.PasskeyError):
            self.pk.verify_login(unknown.get(options), challenge)
        other_user = auth.get(options)
        other_user["response"]["userHandle"] = b64(os.urandom(32))
        with self.assertRaises(pk.PasskeyError):
            self.pk.verify_login(other_user, challenge)


@unittest.skipUnless(HAVE_WEBAUTHN, "the Python module webauthn is not installed")
class PasskeyHttpTest(unittest.TestCase):
    """The routes of ui-kit README → Passkeys, end to end over HTTP with a fake clock."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = tmp.name
        self.now = [1000.0]
        passkeys, off = pk.setup(URL, tmp.name)
        self.assertEqual(off, "")
        self.web = ui.Ui(ui.Credentials("admin", PASSWORD), "1.7.0", passkeys=passkeys, clock=lambda: self.now[0])
        self.server = start(self.web)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.client = Client(self.server.server_address[1])

    def signed_in(self, confirmed=True):
        """(headers for /account/*) of a password session (confirmed) or one without the password (as after a
        passkey login)."""
        if confirmed:
            sid, csrf = self.client.session(self.client.password_login()[0])
            return {"Cookie": sid, "X-CSRF-Token": csrf}
        sid, sess = self.web.sessions.create("admin")
        return {"Cookie": f"{ui.SESSION_COOKIE}={sid}", "X-CSRF-Token": sess.csrf}

    def add(self, headers, auth, name="MacBook"):
        resp, data = self.client.call("GET", "/account/passkeys/options", headers=headers)
        self.assertEqual(resp.status, 200, data)
        return self.client.call("POST", "/account/passkeys", {"name": name, "credential": auth.create(data["options"])},
                                headers)

    def passkey_login(self, auth, remember=False, **kwargs):
        token, cookie = self.client.login_form()
        headers = {"Cookie": cookie, "X-CSRF-Token": token}
        resp, data = self.client.call("GET", "/login/passkey/options", headers=headers)
        self.assertEqual(resp.status, 200, data)
        credential = auth.get(data["options"], **kwargs)
        return self.client.call("POST", "/login/passkey", {"credential": credential, "remember": remember}, headers)

    def test_account_needs_session_and_csrf(self):
        for method, path in PASSKEY_PATHS[2:]:
            with self.subTest(path=path, method=method):
                resp, data = self.client.call(method, path, {} if method == "POST" else None)
                self.assertEqual((resp.status, data), (401, {"error": "Nicht angemeldet."}))
        headers = self.signed_in()
        for method, path in PASSKEY_PATHS[2:]:
            for csrf in ("", headers["X-CSRF-Token"][:-1] + "x"):
                with self.subTest(path=path, method=method, csrf=bool(csrf)):
                    resp, data = self.client.call(method, path, {} if method == "POST" else None,
                                                  {"Cookie": headers["Cookie"], "X-CSRF-Token": csrf})
                    self.assertEqual((resp.status, data), (403, {"error": "Ungültiges CSRF-Token."}))
        # the bearer token of the API is no way in either
        resp, _ = self.client.call("GET", "/account/passkeys", headers={"Authorization": "Bearer " + "t" * 48})
        self.assertEqual(resp.status, 401)

    def test_login_options(self):
        token, cookie = self.client.login_form()
        resp, data = self.client.call("GET", "/login/passkey/options", headers={"Cookie": cookie, "X-CSRF-Token": token})
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.getheader("Cache-Control"), "no-store")
        options = data["options"]
        self.assertEqual(options["rpId"], RP_ID)
        self.assertEqual(options["allowCredentials"], [])
        self.assertEqual(options["userVerification"], "preferred")
        self.assertGreaterEqual(len(unb64(options["challenge"])), 32)
        for headers in ({"Cookie": cookie}, {"X-CSRF-Token": token}, {"Cookie": cookie, "X-CSRF-Token": token + "x"}):
            with self.subTest(headers=list(headers)):
                self.assertEqual(self.client.call("GET", "/login/passkey/options", headers=headers)[0].status, 403)
        self.assertEqual(self.client.call("POST", "/login/passkey/options", {}, {"Cookie": cookie,
                                                                               "X-CSRF-Token": token})[0].status, 405)

    def test_registration_options(self):
        auth = Authenticator()
        headers = self.signed_in()
        self.assertEqual(self.add(headers, auth)[0].status, 201)
        resp, data = self.client.call("GET", "/account/passkeys/options", headers=headers)
        options = data["options"]
        self.assertEqual(options["rp"], {"id": RP_ID, "name": "PK95 AD"})
        self.assertEqual(options["user"]["name"], "admin")
        self.assertEqual(options["authenticatorSelection"]["residentKey"], "required")
        self.assertEqual(options["authenticatorSelection"]["userVerification"], "preferred")
        self.assertEqual(options["attestation"], "none")
        self.assertEqual(options["excludeCredentials"],
                         [{"id": auth.id, "type": "public-key", "transports": ["hybrid", "internal"]}])
        self.assertEqual(options["user"]["id"], auth.user_handle)  # stable user handle

    def test_password_confirmation(self):
        auth = Authenticator()
        headers = self.signed_in(confirmed=False)
        resp, data = self.client.call("GET", "/account/passkeys", headers=headers)
        self.assertEqual((resp.status, data), (200, []))  # the list needs no confirmation
        for method, path, body in (("GET", "/account/passkeys/options", None),
                                   ("POST", "/account/passkeys", {"name": "MacBook", "credential": {}}),
                                   ("DELETE", "/account/passkeys/" + auth.id, None)):
            with self.subTest(path=path):
                resp, data = self.client.call(method, path, body, headers)
                self.assertEqual(resp.status, 423)
                self.assertIn("error", data)
        resp, data = self.client.call("POST", "/account/confirm", {"password": "falsch"}, headers)
        self.assertEqual((resp.status, data), (422, {"error": "Das Passwort ist falsch."}))
        resp, data = self.client.call("POST", "/account/confirm", {}, headers)
        self.assertEqual(resp.status, 422)
        resp, _ = self.client.call("POST", "/account/confirm", {"password": PASSWORD}, headers)
        self.assertEqual(resp.status, 204)
        self.assertEqual(self.add(headers, auth)[0].status, 201)
        # 15 minutes later the confirmation is gone again
        self.now[0] += ui.CONFIRM_WINDOW + 1
        self.assertEqual(self.client.call("DELETE", "/account/passkeys/" + auth.id, None, headers)[0].status, 423)
        # a password login counts as the confirmation, for 15 minutes
        headers = self.signed_in()
        self.now[0] += ui.CONFIRM_WINDOW - 60
        self.assertEqual(self.client.call("GET", "/account/passkeys/options", headers=headers)[0].status, 200)

    def test_confirm_rate_limited(self):
        headers = self.signed_in(confirmed=False)
        for _ in range(ui.LOGIN_FAILURES):
            self.assertEqual(self.client.call("POST", "/account/confirm", {"password": "falsch"}, headers)[0].status, 422)
        resp, data = self.client.call("POST", "/account/confirm", {"password": PASSWORD}, headers)
        self.assertEqual(resp.status, 429)
        self.assertIn("Zu viele Fehlversuche", data["error"])

    def test_registration_rejected(self):
        headers = self.signed_in()
        auth = Authenticator()
        for name in ("", " ", "x" * 61, None):
            with self.subTest(name=name):
                resp, data = self.add(headers, auth, name)
                self.assertEqual(resp.status, 422)
                self.assertIn("1 bis 60 Zeichen", data["error"])
        resp, data = self.client.call("GET", "/account/passkeys/options", headers=headers)
        resp, data = self.client.call("POST", "/account/passkeys", {"name": "MacBook", "credential": {"id": "x"}},
                                      headers)
        self.assertEqual(resp.status, 422)
        # the challenge is single-use: the answer to an used one is rejected
        resp, data = self.client.call("GET", "/account/passkeys/options", headers=headers)
        credential = auth.create(data["options"])
        self.assertEqual(self.client.call("POST", "/account/passkeys", {"name": "MacBook", "credential": credential},
                                          headers)[0].status, 201)
        other = Authenticator()
        resp, data = self.client.call("POST", "/account/passkeys",
                                      {"name": "iPhone", "credential": other.create(data["options"])}, headers)
        self.assertEqual(resp.status, 422)
        # … and expires after 5 minutes
        resp, data = self.client.call("GET", "/account/passkeys/options", headers=headers)
        self.now[0] += ui.CHALLENGE_TTL + 1
        resp, data = self.client.call("POST", "/account/passkeys",
                                      {"name": "iPhone", "credential": other.create(data["options"])}, headers)
        self.assertEqual((resp.status, data["error"]), (422, "Die Anfrage ist abgelaufen. Bitte versuche es noch einmal."))
        # body rules
        self.assertEqual(self.client.call("POST", "/account/passkeys", "{}", {**headers, "Content-Type": "text/plain"})[0]
                         .status, 415)
        self.assertEqual(self.client.call("POST", "/account/passkeys", "[1]", {**headers, "Content-Type": "application/json"})[0]
                         .status, 400)
        self.assertEqual(self.client.call("PUT", "/account/passkeys", {}, headers)[0].status, 405)

    def test_flow(self):
        logs = []
        handler = logging.Handler()
        handler.emit = lambda record: logs.append(record.getMessage())
        logging.getLogger("pk95ad").addHandler(handler)
        self.addCleanup(logging.getLogger("pk95ad").removeHandler, handler)

        mac, phone = Authenticator(), Authenticator()
        headers = self.signed_in()
        resp, data = self.add(headers, mac, " MacBook ")
        self.assertEqual(resp.status, 201)
        self.assertEqual(data["name"], "MacBook")
        self.assertEqual(self.add(headers, phone, "iPhone")[0].status, 201)
        resp, items = self.client.call("GET", "/account/passkeys", headers=headers)
        self.assertEqual(resp.status, 200)
        self.assertEqual([(p["id"], p["name"], p["authenticator"], p["last_used_at"]) for p in items],
                         [(mac.id, "MacBook", "Apple Passwords", 0), (phone.id, "iPhone", "Apple Passwords", 0)])
        self.assertEqual(set(items[0]), {"id", "name", "authenticator", "created_at", "last_used_at"})
        self.assertIsInstance(items[0]["created_at"], int)
        path = os.path.join(self.data, pk.STORE_FILE)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

        # sign in with the passkey, "Angemeldet bleiben"
        resp, data = self.passkey_login(mac, remember=True)
        self.assertEqual((resp.status, data), (200, {"redirect": "/"}))
        cookies = [v for k, v in resp.getheaders() if k == "Set-Cookie"]
        self.assertRegex(self.client.session_cookie(resp),
                         r"^pk95ad_session=[\w-]{40,}; Path=/; HttpOnly; SameSite=Strict; Max-Age=2592000$")
        self.assertIn("pk95ad_login=; Path=/login; HttpOnly; SameSite=Strict; Max-Age=0", cookies)
        sid, csrf = self.client.session(resp)
        passkey_headers = {"Cookie": sid, "X-CSRF-Token": csrf}
        resp, items = self.client.call("GET", "/account/passkeys", headers=passkey_headers)
        self.assertGreater(items[0]["last_used_at"], 0)
        self.assertEqual(items[1]["last_used_at"], 0)
        # a passkey login is no password confirmation
        self.assertEqual(self.client.call("GET", "/account/passkeys/options", headers=passkey_headers)[0].status, 423)
        # without "remember" the cookie ends with the browser
        resp, _ = self.passkey_login(phone)
        self.assertEqual(resp.status, 200)
        self.assertNotIn("Max-Age", self.client.session_cookie(resp))

        # the page
        resp, page = self.client.call("GET", "/account", headers={"Cookie": sid})
        self.assertEqual(resp.status, 200)
        page = page.decode()
        self.assertIn("<title>Passkeys · PK95 AD</title>", page)
        self.assertIn('x-data="pk95Passkeys"', page)
        self.assertIn('href="/account"', page)
        self.assertIn(f'<meta name="csrf-token" content="{csrf}">', page)
        self.assertNotRegex(page, r"__[A-Z_]+__|\{%|aria-current")
        self.assertEqual(self.client.call("GET", "/account")[0].getheader("Location"), "/login")

        # remove the MacBook: its passkey no longer signs in
        resp, _ = self.client.call("DELETE", "/account/passkeys/" + mac.id, None, headers)
        self.assertEqual(resp.status, 204)
        self.assertEqual(self.client.call("DELETE", "/account/passkeys/" + mac.id, None, headers)[0].status, 404)
        resp, items = self.client.call("GET", "/account/passkeys", headers=headers)
        self.assertEqual([p["name"] for p in items], ["iPhone"])
        resp, data = self.passkey_login(mac)
        self.assertEqual(resp.status, 422)
        self.assertIn("gilt hier nicht", data["error"])

        # nothing secret in the log: no key, no challenge, no signature
        stored = read_json(path)
        text = "\n".join(logs)
        self.assertNotIn(stored["credentials"][0]["public_key"], text)
        self.assertNotIn(stored["user_handle"], text)
        self.assertNotIn(mac.id, text)
        self.assertNotIn(phone.id, text)

    def test_login_challenge_single_use_and_expiry(self):
        auth = Authenticator()
        self.assertEqual(self.add(self.signed_in(), auth)[0].status, 201)
        token, cookie = self.client.login_form()
        headers = {"Cookie": cookie, "X-CSRF-Token": token}
        _resp, data = self.client.call("GET", "/login/passkey/options", headers=headers)
        credential = auth.get(data["options"])
        self.assertEqual(self.client.call("POST", "/login/passkey", {"credential": credential}, headers)[0].status, 200)
        # the same answer again (replay): the challenge is used up
        resp, data = self.client.call("POST", "/login/passkey", {"credential": credential}, headers)
        self.assertEqual(resp.status, 422)
        self.assertNotIn("pk95ad_session", str(resp.getheaders()))
        # a challenge older than 5 minutes
        _resp, data = self.client.call("GET", "/login/passkey/options", headers=headers)
        self.now[0] += ui.CHALLENGE_TTL + 1
        resp, data = self.client.call("POST", "/login/passkey", {"credential": auth.get(data["options"])}, headers)
        self.assertEqual((resp.status, data["error"]), (422, "Die Anfrage ist abgelaufen. Bitte versuche es noch einmal."))
        # the challenge of another login form does not fit
        _resp, data = self.client.call("GET", "/login/passkey/options", headers=headers)
        token2, cookie2 = self.client.login_form()
        resp, _ = self.client.call("POST", "/login/passkey", {"credential": auth.get(data["options"])},
                                   {"Cookie": cookie2, "X-CSRF-Token": token2})
        self.assertEqual(resp.status, 422)
        # without the login form's token
        resp, _ = self.client.call("POST", "/login/passkey", {"credential": auth.get(data["options"])}, {"Cookie": cookie})
        self.assertEqual(resp.status, 403)

    def test_login_failures_limited(self):
        auth = Authenticator()
        self.assertEqual(self.add(self.signed_in(), auth)[0].status, 201)
        for _ in range(ui.LOGIN_FAILURES):
            resp, _ = self.passkey_login(auth, rp_id="evil.example.com")
            self.assertEqual(resp.status, 422)
        resp, data = self.passkey_login(auth)  # a valid passkey, but blocked
        self.assertEqual(resp.status, 429)
        self.assertIn("Zu viele Fehlversuche", data["error"])
        # the password login shares the limit
        self.assertEqual(self.client.password_login()[0].status, 429)

    def test_wrong_origin_and_counter_over_http(self):
        auth = Authenticator()
        self.assertEqual(self.add(self.signed_in(), auth)[0].status, 201)
        self.assertEqual(self.passkey_login(auth, origin="https://evil.example.com")[0].status, 422)
        self.assertEqual(self.passkey_login(auth, count=5)[0].status, 200)
        self.assertEqual(self.passkey_login(auth, count=5)[0].status, 422)
        self.assertEqual(self.passkey_login(auth, count=6)[0].status, 200)


if __name__ == "__main__":
    unittest.main()

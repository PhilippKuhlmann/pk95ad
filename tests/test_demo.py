"""Demo mode (PK95_DEMO=1, pk95ad/demo.py): the app against a fake domain with the sample data of PK95 Core's demo.

The app runs in-process like `python3 -m pk95ad` with PK95_DEMO=1. While it runs, every way out of it fails the
test: socket connections other than the test client's own, name lookups, datagrams, child processes, and the start
of Samba, chrony or the real app. The data directory is an empty temporary directory that must stay empty.
"""

import http.client
import json
import logging
import os
import re
import socket
import subprocess
import tempfile
import threading
import unittest
import urllib.parse
from unittest import mock

from pk95ad import __main__ as entry
from pk95ad import VERSION, config, demo, demodata, httpapi, routes, ui
from pk95ad.app import App
from pk95ad.errors import DEMO_LOCKED
from pk95ad.supervisor import Process

TOKEN = "t" * 48
LOCKED = {"error": DEMO_LOCKED}

_client = threading.local()  # set while the test client itself talks to the server
_real_connect = socket.socket.connect
_real_create_connection = socket.create_connection
_real_getaddrinfo = socket.getaddrinfo


class Guard:
    """Patches every way out of the process; a violation is recorded (server threads swallow exceptions) and
    raised."""

    def __init__(self):
        self.violations = []
        self.patches = []

    def _deny(self, what):
        def fail(*args, **kwargs):
            if what in ("connect", "create_connection", "getaddrinfo") and getattr(_client, "ok", False):
                real = {"connect": _real_connect, "create_connection": _real_create_connection,
                        "getaddrinfo": _real_getaddrinfo}[what]
                return real(*args, **kwargs)
            self.violations.append((what, repr(args)[:200]))
            raise AssertionError(f"demo mode must not use {what}: {args!r}"[:300])
        return fail

    def __enter__(self):
        targets = {
            "connect": (socket.socket, "connect"),
            "connect_ex": (socket.socket, "connect_ex"),
            "sendto": (socket.socket, "sendto"),
            "create_connection": (socket, "create_connection"),
            "getaddrinfo": (socket, "getaddrinfo"),
            "gethostbyname": (socket, "gethostbyname"),
            "Popen": (subprocess, "Popen"),
            "system": (os, "system"),
            "Process.start": (Process, "start"),
            "App.__init__": (App, "__init__"),
            "App.boot": (App, "boot"),
        }
        for what, (obj, name) in targets.items():
            p = mock.patch.object(obj, name, self._deny(what))
            p.start()
            self.patches.append(p)
        return self

    def __exit__(self, *exc):
        for p in reversed(self.patches):
            p.stop()
        return False


class Client:
    def __init__(self, port):
        self.port = port
        self.sid = ""
        self.csrf = ""

    def call(self, method, path, body=None, headers=None):
        _client.ok = True
        try:
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            conn.close()
        finally:
            _client.ok = False
        return resp, data

    def login(self, user=demo.USER, password=demo.PASSWORD, remember=False):
        resp, data = self.call("GET", "/login")
        token = re.search(rb'name="csrf_token" value="([^"]+)"', data).group(1).decode()
        cookie = resp.getheader("Set-Cookie").split(";")[0]
        fields = {"username": user, "password": password, "csrf_token": token}
        if remember:
            fields["remember"] = "1"
        resp, data = self.call("POST", "/login", urllib.parse.urlencode(fields),
                               {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie})
        if resp.status == 303:
            self.sid = [v for k, v in resp.getheaders()
                        if k == "Set-Cookie" and v.startswith(ui.SESSION_COOKIE + "=")][0].split(";")[0]
            _, page = self.call("GET", "/domain", headers={"Cookie": self.sid})
            self.csrf = re.search(rb'<meta name="csrf-token" content="([^"]+)"', page).group(1).decode()
        return resp, data

    def api(self, method, path, body=None, bearer=None):
        headers = {"Content-Type": "application/json"}
        if bearer:
            headers["Authorization"] = "Bearer " + bearer
        else:
            headers.update({"Cookie": self.sid, "X-CSRF-Token": self.csrf})
        resp, data = self.call(method, path, None if body is None else json.dumps(body), headers)
        return resp.status, (json.loads(data) if data else None)


class Instance:
    """One demo start as __main__.run_demo does it: demo.start, the background jobs, the HTTP server."""

    def __init__(self, env=None, token=""):
        self.running = demo.start(env or {}, VERSION)
        self.running.demo.start()
        self.server = httpapi.serve("127.0.0.1", 0, self.running.router(), token, False, self.running.web)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.client = Client(self.server.server_address[1])

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.running.close()


class DemoTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = tempfile.TemporaryDirectory()
        cls.env = mock.patch.dict(os.environ, {"PK95AD_DATA_DIR": cls.data.name, "PK95_DEMO": "1"})
        cls.env.start()
        cls.guard = Guard().__enter__()
        cls.app = Instance(token=TOKEN)
        cls.client = cls.app.client
        resp, _ = cls.client.login(remember=True)
        assert resp.status == 303, resp.status

    @classmethod
    def tearDownClass(cls):
        cls.app.close()
        cls.guard.__exit__(None, None, None)
        cls.env.stop()
        cls.data.cleanup()

    def setUp(self):
        self.app.running.web.limit = ui.LoginLimit()

    def tearDown(self):
        self.assertEqual(self.guard.violations, [])
        self.assertEqual(os.listdir(self.data.name), [])  # the data volume stays untouched

    # --- login, pages, hint and banner ------------------------------------------------------------------------

    def test_login_page_shows_the_demo_account(self):
        resp, data = self.client.call("GET", "/login")
        html = data.decode()
        self.assertEqual(resp.status, 200)
        self.assertIn("data-demo-login", html)
        self.assertIn('name="username" value="demo"', html)
        self.assertIn("<dd>pk95-demo-2026</dd>", html)
        self.assertIn('value="pk95-demo-2026"', html)
        self.assertIn('autofocus>Anmelden</button>', html)
        self.assertEqual(html.count("autofocus"), 1)
        self.assertNotIn("PK95:DEMO", html)
        # the passkey button stays hidden: its options answer 403 (test_passkeys_are_locked)

    def test_every_page_with_banner(self):
        for page in ("domain", "users", "groups", "computers", "ous", "gpo", "dns", "scripts", "account"):
            with self.subTest(page=page):
                resp, data = self.client.call("GET", "/" + page, headers={"Cookie": self.client.sid})
                self.assertEqual(resp.status, 200)
                html = data.decode()
                self.assertIn("data-demo-banner", html)
                self.assertIn("Alle Daten sind Beispieldaten", html)
                self.assertNotIn("PK95:DEMO", html)
                self.assertNotRegex(html, r"__[A-Z_]+__")

    def test_wrong_password_and_login_limit(self):
        self.assertEqual(Client(self.client.port).login(password="falsch")[0].status, 401)
        self.assertEqual(Client(self.client.port).login(user="admin")[0].status, 401)
        for _ in range(ui.LOGIN_FAILURES - 2):
            Client(self.client.port).login(password="falsch")
        self.assertEqual(Client(self.client.port).login()[0].status, 429)  # the limit stays on

    def test_sessions_live_in_the_temporary_directory(self):
        root = self.app.running.root
        self.assertTrue(os.path.isfile(os.path.join(root, "ui", ui.SESSIONS_FILE)))  # "Angemeldet bleiben"
        self.assertFalse(root.startswith(self.data.name))

    # --- the API against the fake domain ----------------------------------------------------------------------

    def test_status_and_sample_data(self):
        status, body = self.client.api("GET", "/api/status")
        self.assertEqual((status, body["state"], body["core_mode"], body["version"]), (200, "ready", False, VERSION))
        self.assertEqual(body["samba"]["state"], "running")
        self.assertTrue(all(body["samba"]["services"].values()))
        self.assertTrue(body["ntp"]["running"])
        status, body = self.client.api("GET", "/api/domain")
        self.assertEqual(body["realm"], "ad.muster.example")
        self.assertEqual(body["dc"]["ip"], "192.168.10.10")
        self.assertEqual(body["counts"], {"users": 33, "groups": 30, "computers": 13, "ous": 7, "gpos": 12})
        _, users = self.client.api("GET", "/api/users")
        self.assertIn("a.schmidt", [u["username"] for u in users["items"]])
        _, time_info = self.client.api("GET", "/api/time")
        self.assertIn("ptbtime1.ptb.de", time_info["servers"])

    def test_main_lists(self):
        for path in ("/api/setup", "/api/time", "/api/domain/password-policy", "/api/domain/dbcheck", "/api/ous",
                     "/api/users", "/api/groups", "/api/computers", "/api/gpos", "/api/gpos/catalog",
                     "/api/dns/zones", "/api/scripts"):
            with self.subTest(path=path):
                self.assertEqual(self.client.api("GET", path)[0], 200)
                self.assertEqual(self.client.api("GET", path, bearer=TOKEN)[0], 200)
        self.assertEqual(self.client.api("GET", "/core/manifest", bearer=TOKEN)[0], 200)
        _, gpos = self.client.api("GET", "/api/gpos")
        for g in gpos:
            for part in ("", "/drives", "/local-groups", "/printers", "/shortcuts"):
                self.assertEqual(self.client.api("GET", f"/api/gpos/{g['id']}{part}")[0], 200)
        for zone in self.client.api("GET", "/api/dns/zones")[1]:
            self.assertEqual(self.client.api("GET", f"/api/dns/zones/{zone['name']}/records")[0], 200)
        for script in self.client.api("GET", "/api/scripts")[1]:
            self.assertEqual(self.client.api("GET", f"/api/scripts/{script['name']}")[0], 200)

    # --- read-only --------------------------------------------------------------------------------------------

    def state(self):
        """Everything the fake domain holds, and the files of its temporary directory except the sessions."""
        d = self.app.running.demo
        data = {k: v for k, v in vars(d).items() if k not in ("lock", "clock", "_stop", "cfg")}
        files = {}
        for folder, _dirs, names in os.walk(d.root):
            for name in names:
                if name != ui.SESSIONS_FILE:
                    with open(os.path.join(folder, name), "rb") as fh:
                        files[os.path.relpath(os.path.join(folder, name), d.root)] = fh.read()
        with d.lock:
            return repr(data), files

    def sample_path(self, template):
        """A path of the route with ids and names that exist in the sample data."""
        gpo = next(g for g in self.client.api("GET", "/api/gpos")[1] if g["name"] == "Netzlaufwerke")
        zone = "ad.muster.example"
        record = self.client.api("GET", f"/api/dns/zones/{zone}/records")[1]
        record = (record["items"] if isinstance(record, dict) else record)[0]
        ids = {"/api/users/": demodata.user_id("a.schmidt"), "/api/groups/": demodata.group_id("Vertrieb"),
               "/api/computers/": next(iter(self.app.running.demo.computers)), "/api/gpos/": gpo["id"],
               "/api/ous/": next(c["id"] for c in self.app.running.demo.containers.values() if c["type"] == "ou")}
        values = {"id": next((v for k, v in ids.items() if template.startswith(k)), ""), "zone": zone,
                  "rid": record["id"], "target": next(iter(self.app.running.demo.containers)),
                  "name": self.client.api("GET", "/api/scripts")[1][0]["name"]}
        path = re.sub(r"\{(\w+):(?:[^{}]|\{[^{}]*\})*\}", lambda m: values[m.group(1)], template)
        self.assertNotIn("{", path)
        return path

    def test_every_write_route_is_locked(self):
        routes_ = [r for r in self.app.running.router().routes if r.method != "GET"]
        self.assertGreater(len(routes_), 30)
        before = self.state()
        for r in routes_:
            if (r.method, r.path) in demo.ALLOWED_WRITES:
                continue
            path = self.sample_path(r.path)
            self.assertRegex(path, r.pattern)
            with self.subTest(method=r.method, path=r.path):
                body = {"name": "x", "username": "x", "password": "Kennwort-12345", "servers": ["ntp.example.com"]}
                self.assertEqual(self.client.api(r.method, path, body, bearer=TOKEN), (403, LOCKED))
                self.assertEqual(self.client.api(r.method, path, None, bearer=TOKEN), (403, LOCKED))
                if r.session and path.startswith("/api/"):
                    self.assertEqual(self.client.api(r.method, path, body), (403, LOCKED))
                else:
                    self.assertEqual(self.client.api(r.method, path, body)[0], 401)  # never with the session
                self.assertEqual(self.client.call(r.method, path, b"{}")[0].status, 401)  # not signed in
        self.assertEqual(self.state(), before)

    def test_uploads_are_locked_whatever_the_body(self):
        before = self.state()
        headers = {"Cookie": self.client.sid, "X-CSRF-Token": self.client.csrf}
        for ctype in ("multipart/form-data; boundary=x", "application/octet-stream", "application/json"):
            resp, data = self.client.call("PUT", "/api/scripts/neu.bat", b"@echo off", {**headers, "Content-Type": ctype})
            self.assertEqual((resp.status, json.loads(data)), (403, LOCKED))
        self.assertEqual(self.state(), before)

    def test_every_write_to_the_interface_is_locked(self):
        headers = {"Cookie": self.client.sid, "X-CSRF-Token": self.client.csrf, "Content-Type": "application/json"}
        for path in ("/", "/login", "/logout", "/users", "/account", "/account/confirm", "/account/passkeys",
                     "/account/passkeys/options", "/account/passkeys/abc", "/account/neu", "/login/passkey",
                     "/login/passkey/options"):
            for method in ("POST", "PUT", "PATCH", "DELETE"):
                if (method, path) in demo.ALLOWED_WRITES:
                    continue
                with self.subTest(method=method, path=path):
                    resp, data = self.client.call(method, path, b"{}", headers)
                    self.assertEqual((resp.status, json.loads(data)), (403, LOCKED))

    def test_a_new_route_is_locked_by_itself(self):
        calls = []
        router = self.app.running.router()
        router.add("POST", "/api/neu", lambda req: calls.append(req))
        server = httpapi.serve("127.0.0.1", 0, router, TOKEN, False, self.app.running.web)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            self.assertEqual(Client(server.server_address[1]).api("POST", "/api/neu", {}, bearer=TOKEN), (403, LOCKED))
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(calls, [])

    def test_allowed_writes_work(self):
        self.assertEqual(demo.ALLOWED_WRITES, {("POST", "/login"), ("POST", "/logout")})  # extend with a reason only
        before = self.state()
        visitor = Client(self.client.port)
        self.assertEqual(visitor.login()[0].status, 303)
        self.assertEqual(visitor.api("GET", "/api/status")[0], 200)
        resp, _ = visitor.call("POST", "/logout", urllib.parse.urlencode({"csrf_token": visitor.csrf}),
                               {"Content-Type": "application/x-www-form-urlencoded", "Cookie": visitor.sid})
        self.assertEqual(resp.status, 303)
        self.assertEqual(visitor.api("GET", "/api/status")[0], 401)  # signed out
        self.assertEqual(self.client.api("GET", "/api/status")[0], 200)  # the other visitors stay signed in
        self.assertEqual(self.state(), before)

    def test_the_real_app_is_not_read_only(self):
        self.assertIsNone(httpapi.Router().writes)

    def test_dbcheck_job(self):
        d = self.app.running.demo
        with mock.patch.object(demo, "DBCHECK_SECONDS", 0.05):
            d.dbcheck_start(False)  # the daily job; visitors cannot start it
            for _ in range(100):
                _, job = self.client.api("GET", "/api/domain/dbcheck")
                if not job["running"]:
                    break
                threading.Event().wait(0.02)
        self.assertEqual((job["running"], job["ok"], job["errors"]), (False, True, 0))

    # --- locked in the demo -----------------------------------------------------------------------------------

    def test_passwords_are_locked(self):
        uid = demodata.user_id("a.schmidt")
        self.assertEqual(self.client.api("POST", f"/api/users/{uid}/password", {"password": "Kennwort-12345"}),
                         (403, LOCKED))
        self.assertEqual(self.client.api("POST", "/api/setup", {"admin_password": "Kennwort-12345"}), (403, LOCKED))
        self.assertEqual(self.client.api("POST", f"/api/users/{uid}/password", {"password": "x"}, bearer=TOKEN),
                         (403, LOCKED))

    def test_odj_is_locked(self):
        self.assertEqual(self.client.api("POST", "/api/computers/odj", {"name": "PC-NEU"}, bearer=TOKEN),
                         (403, LOCKED))
        self.assertEqual(self.client.api("POST", "/api/computers/odj", {"name": "PC-NEU"})[0], 401)  # session

    def test_passkeys_are_locked(self):
        headers = {"Cookie": self.client.sid, "X-CSRF-Token": self.client.csrf, "Content-Type": "application/json"}
        resp, data = self.client.call("GET", "/account/passkeys", headers=headers)
        self.assertEqual((resp.status, json.loads(data)), (200, []))
        for method, path in (("POST", "/account/passkeys/options"), ("POST", "/account/passkeys"),
                             ("POST", "/account/confirm"), ("PATCH", "/account/passkeys/abc"),
                             ("DELETE", "/account/passkeys/abc")):
            with self.subTest(path=path, method=method):
                resp, data = self.client.call(method, path, b"{}", headers)
                self.assertEqual((resp.status, json.loads(data)), (403, LOCKED))
        resp, _ = self.client.call("GET", "/account/passkeys", headers={"X-CSRF-Token": self.client.csrf})
        self.assertEqual(resp.status, 401)  # still only with a session
        for method, path in (("GET", "/login/passkey/options"), ("POST", "/login/passkey")):
            with self.subTest(path=path):
                resp, data = self.client.call(method, path, b"{}", {"Content-Type": "application/json"})
                self.assertEqual((resp.status, json.loads(data)), (403, LOCKED))

    def test_same_routes_as_the_real_app(self):
        def table(router):
            return sorted((r.method, r.pattern.pattern, r.auth, r.session) for r in router.routes)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cfg = config.Config(data_dir=tmp.name + "/data", samba_dir=tmp.name + "/samba", manage_processes=False)
        self.guard.__exit__(None, None, None)  # App() itself is not under test here
        try:
            real = routes.build(App(cfg))
        finally:
            self.guard.__enter__()
        self.assertEqual(table(self.app.running.router()), table(real))


class FreshStartTest(unittest.TestCase):
    def test_every_start_is_fresh(self):
        with Guard() as guard:
            first = Instance()
            root = first.running.root
            first.client.login()
            user = first.running.demo.user_create({"username": "weg.danach", "password": "Ab-12345678"})
            self.assertEqual(first.client.api("GET", "/api/users/" + user["id"])[0], 200)
            first.close()
            self.assertFalse(os.path.exists(root))  # the temporary directory is removed at the end
            second = Instance()
            try:
                self.assertNotEqual(second.running.root, root)
                second.client.login()
                _, users = second.client.api("GET", "/api/users?search=weg.danach")
                self.assertEqual(users["total"], 0)
                self.assertEqual(second.client.api("GET", "/api/users/" + user["id"])[0], 404)
            finally:
                second.close()
        self.assertEqual(guard.violations, [])

    def test_times_follow_the_start(self):
        a = demo.Demo(tempfile.mkdtemp(), VERSION, clock=lambda: 1_800_000_000.0)
        b = demo.Demo(tempfile.mkdtemp(), VERSION, clock=lambda: 1_900_000_000.0)
        self.addCleanup(lambda: [demo.shutil.rmtree(x.root) for x in (a, b)])
        uid = demodata.user_id("a.schmidt")
        delta = (b.users[uid]["last_logon"] - b.started * 1000) - (a.users[uid]["last_logon"] - a.started * 1000)
        self.assertEqual(delta, 0)

    def test_daily_check_at_half_past_three(self):
        now = [1_800_000_000.0]
        d = demo.Demo(tempfile.mkdtemp(), VERSION, clock=lambda: now[0])
        self.addCleanup(demo.shutil.rmtree, d.root)
        with mock.patch.object(demo, "DBCHECK_SECONDS", 60):
            d.tick()
            self.assertFalse(d.dbcheck["running"])  # today's check is done
            now[0] += 86400
            lt = demo.time.localtime(now[0])
            now[0] += ((3 - lt.tm_hour) * 60 + (31 - lt.tm_min)) * 60  # 03:31 local the next day
            d.tick()
            self.assertTrue(d.dbcheck["running"])


class NotInDemoTest(unittest.TestCase):
    """Outside demo mode the PK95:DEMO blocks are left out; under Core PK95_DEMO is ignored."""

    def test_no_hint_and_no_banner(self):
        web = ui.from_env({"PK95_UI_PASSWORD": "Test-Kennwort-1"}, VERSION)
        self.assertFalse(web.demo)
        html = web._login + "".join(web._pages.values())
        for marker in ("PK95:DEMO", "data-demo-login", "data-demo-banner", "pk95-demo-2026", "Beispieldaten"):
            self.assertNotIn(marker, html)
        self.assertIn("data-demo-banner", "".join(demo.ui.demo_ui({}, VERSION, tempfile.mkdtemp(), "demo",
                                                                  "pk95-demo-2026")._pages.values()))

    def test_flag(self):
        for value in ("1", "true", "yes", "on", "ON"):
            self.assertTrue(config.load({"PK95_DEMO": value}).demo, value)
        for value in ("", "0", "no", "off", "demo"):
            self.assertFalse(config.load({"PK95_DEMO": value}).demo, value)

    def test_ignored_under_core(self):
        cfg = config.load({"PK95_DEMO": "1", "PK95_CORE_MODE": "1", "PK95_CORE_TOKEN": TOKEN})
        self.assertEqual((cfg.demo, cfg.demo_ignored, cfg.core_mode, cfg.token), (False, True, True, TOKEN))

    def test_main_dispatch(self):
        served = []

        class FakeServer:
            def serve_forever(self):
                pass

            def server_close(self):
                pass

        def serve(host, port, router, token, core_mode, web):
            served.append((router, core_mode, web))
            return FakeServer()

        data = tempfile.TemporaryDirectory()
        self.addCleanup(data.cleanup)
        env = {"PK95_DEMO": "1", "PK95AD_DATA_DIR": data.name, "PK95AD_LISTEN": "127.0.0.1:0"}
        with mock.patch.dict(os.environ, env, clear=True), Guard() as guard, \
                mock.patch.object(httpapi, "serve", serve), mock.patch.object(entry, "_on_signals"):
            self.assertEqual(entry.main(), 0)
        self.assertEqual(guard.violations, [])
        router, core_mode, web = served[0]
        self.assertFalse(core_mode)
        self.assertTrue(web.demo)
        self.assertEqual(web.credentials.user, "demo")
        self.assertEqual(os.listdir(data.name), [])

        # under Core: the real app, PK95_DEMO ignored with one warning
        served.clear()
        app = mock.MagicMock()
        env = {"PK95_DEMO": "1", "PK95_CORE_MODE": "1", "PK95_CORE_TOKEN": TOKEN, "PK95AD_DATA_DIR": data.name}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(entry, "App", return_value=app), \
                mock.patch.object(entry, "run_demo") as run_demo, mock.patch.object(routes, "build"), \
                mock.patch.object(httpapi, "serve", serve), mock.patch.object(entry, "_on_signals"), \
                self.assertLogs("pk95ad", logging.WARNING) as logs:
            self.assertEqual(entry.main(), 0)
        run_demo.assert_not_called()
        app.boot.assert_called_once()
        self.assertTrue(served[0][1])  # core mode
        self.assertEqual(sum("PK95_DEMO is ignored" in line for line in logs.output), 1)


if __name__ == "__main__":
    unittest.main()

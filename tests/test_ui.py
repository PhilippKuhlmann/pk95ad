"""Web interface (pk95ad/ui.py): off without a password, login, session, CSRF, pages and static files.

The API behind the pages is the fake domain of the demo mode (pk95ad/demo.py, no Samba)."""

import http.client
import json
import os
import re
import tempfile
import threading
import unittest
import urllib.parse
from unittest import mock

from pk95ad import config, demo, demodata, httpapi, routes, ui
from pk95ad.app import App

PASSWORD = "Test-Kennwort-1"
TOKEN = "t" * 48
HEX = re.compile(r"#[0-9a-fA-F]{3}(?:[0-9a-fA-F]{3}(?:[0-9a-fA-F]{2})?)?\b")


_DEMO_DIR = tempfile.TemporaryDirectory(prefix="pk95ad-test-")


def demo_router():
    """The API of the demo mode (sample data of PK95 Core's demo) as the backend of the pages, here with writes."""
    router = demo.Demo(tempfile.mkdtemp(dir=_DEMO_DIR.name), "1.5.1").router()
    router.writes = None
    return router


def start(router, token, core_mode, web):
    server = httpapi.serve("127.0.0.1", 0, router, token, core_mode, web)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class Client:
    def __init__(self, port):
        self.port = port

    def call(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp, data

    def form(self, path, fields, cookie="", extra=None):
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if cookie:
            headers["Cookie"] = cookie
        headers.update(extra or {})
        return self.call("POST", path, urllib.parse.urlencode(fields), headers)

    def login_form(self):
        resp, data = self.call("GET", "/login")
        token = re.search(rb'name="csrf_token" value="([^"]+)"', data).group(1).decode()
        cookie = resp.getheader("Set-Cookie").split(";")[0]
        return token, cookie

    def login(self, password=PASSWORD, username="admin", extra=None):
        token, cookie = self.login_form()
        return self.form("/login", {"username": username, "password": password, "csrf_token": token}, cookie, extra)

    def session(self):
        resp, _ = self.login()
        cookie = [v for k, v in resp.getheaders() if k == "Set-Cookie" and v.startswith(ui.SESSION_COOKIE + "=")][0]
        sid = cookie.split(";")[0]
        resp, data = self.call("GET", "/domain", headers={"Cookie": sid})
        csrf = re.search(rb'<meta name="csrf-token" content="([^"]+)"', data).group(1).decode()
        return sid, csrf


class UiOffTest(unittest.TestCase):
    """Without PK95_UI_PASSWORD(_HASH) nothing of the interface exists."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cfg = config.Config(listen_host="127.0.0.1", listen_port=0, data_dir=cls.tmp.name + "/data",
                            samba_dir=cls.tmp.name + "/samba", smb_conf=cls.tmp.name + "/smb.conf",
                            core_mode=False, token=TOKEN, manage_processes=False)
        cls.app = App(cfg)
        cls.server = start(routes.build(cls.app), TOKEN, False, None)
        cls.client = Client(cls.server.server_address[1])

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def test_from_env_needs_a_password(self):
        self.assertIsNone(ui.from_env({}, "1.5.1"))
        self.assertIsNone(ui.from_env({"PK95_UI_USER": "chef", "PK95_UI_PASSWORD": ""}, "1.5.1"))

    def test_root_unchanged(self):
        resp, data = self.client.call("GET", "/")
        self.assertEqual(resp.status, 200)
        self.assertEqual(json.loads(data), {"name": "PK95 AD", "api": "/api", "docs": "docs/api.md"})

    def test_ui_routes_do_not_exist(self):
        for method, path in (("GET", "/login"), ("POST", "/login"), ("POST", "/logout"), ("GET", "/users"),
                             ("GET", "/ui/pk95.css"), ("GET", "/static/app.js")):
            with self.subTest(path=path):
                resp, data = self.client.call(method, path, b"" if method == "POST" else None)
                self.assertEqual(resp.status, 404)
                self.assertEqual(json.loads(data), {"error": "Nicht gefunden."})

    def test_session_cookie_is_ignored(self):
        resp, _ = self.client.call("GET", "/api/status", headers={"Cookie": ui.SESSION_COOKIE + "=x",
                                                                   "X-CSRF-Token": "x"})
        self.assertEqual(resp.status, 401)


class UiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.web = ui.from_env({"PK95_UI_PASSWORD": PASSWORD}, "1.5.1")
        cls.server = start(demo_router(), TOKEN, False, cls.web)
        cls.client = Client(cls.server.server_address[1])

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.web.limit = ui.LoginLimit()  # the tests share 127.0.0.1

    def test_root_redirects(self):
        resp, _ = self.client.call("GET", "/")
        self.assertEqual(resp.status, 303)
        self.assertEqual(resp.getheader("Location"), "/login")
        resp, _ = self.client.call("GET", "/users")
        self.assertEqual(resp.status, 303)
        self.assertEqual(resp.getheader("Location"), "/login")

    def test_login_page(self):
        resp, data = self.client.call("GET", "/login")
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.getheader("Cache-Control"), "no-store")
        self.assertIn("frame-ancestors 'none'", resp.getheader("Content-Security-Policy"))
        cookie = resp.getheader("Set-Cookie")
        self.assertRegex(cookie, r"^pk95ad_login=[\w-]{20,}; Path=/login; HttpOnly; SameSite=Strict; Max-Age=900$")
        html = data.decode()
        self.assertIn("PK95 AD", html)
        self.assertIn('href="/ui/components.css?v=1.5.1"', html)
        self.assertNotIn("data-login-error", html)  # no error block before a failed login
        # the passkey is offered only below the form, not as a suggestion in the user name field (ui-kit v1.38.3)
        username = re.search(r'<input[^>]*id="username"[^>]*>', html).group(0)
        self.assertIn('autocomplete="username"', username)
        self.assertNotIn("webauthn", username)
        self.assertIn('name="remember" value="1"', html)
        self.assertIn("Mit Passkey anmelden", html)
        self.assertNotRegex(html, r"__[A-Z_]+__")

    def test_login_ok(self):
        resp, _ = self.client.login()
        self.assertEqual(resp.status, 303)
        self.assertEqual(resp.getheader("Location"), "/domain")
        cookies = [v for k, v in resp.getheaders() if k == "Set-Cookie"]
        session = [c for c in cookies if c.startswith("pk95ad_session=")][0]
        self.assertRegex(session, r"^pk95ad_session=[\w-]{40,}; Path=/; HttpOnly; SameSite=Strict$")
        self.assertIn("pk95ad_login=; Path=/login; HttpOnly; SameSite=Strict; Max-Age=0", cookies)

    def test_secure_cookie_behind_https(self):
        resp, _ = self.client.login(extra={"X-Forwarded-Proto": "https"})
        session = [v for k, v in resp.getheaders() if k == "Set-Cookie" and v.startswith("pk95ad_session=")][0]
        self.assertTrue(session.endswith("; Secure"))

    def test_login_wrong(self):
        for user, password in (("admin", "Kein-Passwort-7"), ("root", PASSWORD), ("admin", "")):
            with self.subTest(user=user):
                resp, data = self.client.login(password, user)
                self.assertEqual(resp.status, 401)
                html = data.decode()
                self.assertIn("Benutzername oder Passwort ist falsch.", html)
                self.assertNotIn("pk95ad_session", str(resp.getheaders()))
                if password:
                    self.assertNotIn(password, html)  # never echoed

    def test_login_escapes_the_name(self):
        resp, data = self.client.login("falsch", '<script>alert(1)</script>')
        self.assertEqual(resp.status, 401)
        self.assertNotIn(b"<script>alert", data)
        self.assertIn(b"&lt;script&gt;alert(1)&lt;/script&gt;", data)

    def test_login_needs_csrf(self):
        token, cookie = self.client.login_form()
        for fields, c in (({"username": "admin", "password": PASSWORD}, cookie),
                          ({"username": "admin", "password": PASSWORD, "csrf_token": token}, ""),
                          ({"username": "admin", "password": PASSWORD, "csrf_token": "x" + token}, cookie)):
            with self.subTest(fields=list(fields), cookie=bool(c)):
                resp, data = self.client.form("/login", fields, c)
                self.assertEqual(resp.status, 403)
                self.assertNotIn("pk95ad_session", str(resp.getheaders()))

    def test_page_render(self):
        sid, csrf = self.client.session()
        resp, data = self.client.call("GET", "/users", headers={"Cookie": sid})
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.getheader("Cache-Control"), "no-store")
        self.assertEqual(resp.getheader("X-Frame-Options"), "DENY")
        html = data.decode()
        self.assertIn("<title>Benutzer · PK95 AD</title>", html)
        self.assertIn(f'<meta name="csrf-token" content="{csrf}">', html)
        self.assertIn(f'<input type="hidden" name="csrf_token" value="{csrf}">', html)  # logout form
        self.assertRegex(html, r'<a href="/users" aria-current="page"')
        self.assertIn('data-page="users"', html)
        self.assertIn("Benutzer anlegen", html)
        self.assertIn('<script src="/static/ad.js?v=1.5.1" defer></script>', html)
        self.assertNotIn("ad-gpo.js", html)  # only on the page of the policies
        self.assertNotRegex(html, r"__[A-Z_]+__|\{%")
        for page in ("domain", "groups", "computers", "ous", "gpo", "dns", "scripts"):
            with self.subTest(page=page):
                resp, data = self.client.call("GET", "/" + page, headers={"Cookie": sid})
                self.assertEqual(resp.status, 200)
                self.assertIn(f'data-page="{page}"', data.decode())
        self.assertIn('<script src="/static/ad-gpo.js?v=1.5.1" defer></script>',
                      self.client.call("GET", "/gpo", headers={"Cookie": sid})[1].decode())

    def test_api_with_session(self):
        sid, csrf = self.client.session()
        resp, data = self.client.call("GET", "/api/users", headers={"Cookie": sid, "X-CSRF-Token": csrf})
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.getheader("Cache-Control"), "no-store")
        self.assertIn("a.schmidt", [u["username"] for u in json.loads(data)["items"]])
        body = json.dumps({"enabled": False})
        resp, _ = self.client.call("PUT", "/api/users/" + demodata.user_id("a.schmidt"), body,
                                   {"Cookie": sid, "X-CSRF-Token": csrf, "Content-Type": "application/json"})
        self.assertEqual(resp.status, 200)
        # the 415 rule stays
        resp, _ = self.client.call("PUT", "/api/users/" + demodata.user_id("a.schmidt"), body,
                                   {"Cookie": sid, "X-CSRF-Token": csrf, "Content-Type": "text/plain"})
        self.assertEqual(resp.status, 415)

    def test_api_csrf_rejected(self):
        sid, csrf = self.client.session()
        for method, headers in (("GET", {"Cookie": sid}), ("POST", {"Cookie": sid}),
                                ("POST", {"Cookie": sid, "X-CSRF-Token": csrf[:-1]})):
            with self.subTest(method=method, headers=list(headers)):
                resp, data = self.client.call(method, "/api/users/" + demodata.user_id("j.weber") + "/unlock"
                                              if method == "POST" else "/api/users", None, headers)
                self.assertEqual(resp.status, 403)
                self.assertEqual(json.loads(data), {"error": "Ungültiges CSRF-Token."})
        resp, _ = self.client.call("GET", "/api/users", headers={"X-CSRF-Token": csrf})
        self.assertEqual(resp.status, 401)  # no session

    def test_session_never_reaches_core_or_odj(self):
        sid, csrf = self.client.session()
        headers = {"Cookie": sid, "X-CSRF-Token": csrf}
        self.assertEqual(self.client.call("POST", "/api/computers/odj", None, headers)[0].status, 401)
        resp, _ = self.client.call("GET", "/core/health", headers=headers)
        self.assertEqual(resp.status, 200)  # public anyway

    def test_bearer_token_unchanged(self):
        resp, _ = self.client.call("GET", "/api/users", headers={"Authorization": "Bearer " + TOKEN})
        self.assertEqual(resp.status, 200)
        # the bearer token reaches the offline domain join (the demo router locks it with 403, never 401)
        self.assertEqual(self.client.call("POST", "/api/computers/odj", b"",
                                          {"Authorization": "Bearer " + TOKEN})[0].status, 403)
        sid, csrf = self.client.session()
        resp, _ = self.client.call("GET", "/api/users", headers={"Authorization": "Bearer " + "x" * 48,
                                                                  "Cookie": sid, "X-CSRF-Token": csrf})
        self.assertEqual(resp.status, 401)  # a wrong token never falls back to the session

    def test_logout(self):
        sid, csrf = self.client.session()
        resp, data = self.client.form("/logout", {}, sid)
        self.assertEqual(resp.status, 419)  # the expired form: an error page of the interface
        self.assertIn('data-error-page="419"', data.decode())
        resp, _ = self.client.form("/logout", {"csrf_token": csrf}, sid)
        self.assertEqual(resp.status, 303)
        self.assertEqual(resp.getheader("Location"), "/login")
        self.assertIn("pk95ad_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0", resp.getheader("Set-Cookie"))
        self.assertEqual(self.client.call("GET", "/users", headers={"Cookie": sid})[0].getheader("Location"), "/login")
        self.assertEqual(self.client.call("GET", "/api/users", headers={"Cookie": sid, "X-CSRF-Token": csrf})[0].status, 401)

    def test_login_drawing(self):
        """The app's animated drawing next to the login card (ui-kit v1.42.1), light and dark, without a login."""
        _, page = self.client.call("GET", "/login")
        sources = re.findall(r'<img class="pk-sheetpage__plan[^"]*" src="(/ui/plans/[^"?]+)', page.decode())
        self.assertEqual(sources, ["/ui/plans/ad.svg", "/ui/plans/ad-dark.svg"])
        for path in sources:
            with self.subTest(path=path):
                resp, data = self.client.call("GET", path)
                self.assertEqual((resp.status, resp.getheader("Content-Type")), (200, "image/svg+xml"))
                self.assertIn(b"<svg", data[:200])
        self.assertIn("img-src 'self' data:;", ui.CSP)  # enough for the drawing, nothing loosened
        self.assertEqual(self.client.call("GET", "/ui/plans/dns.svg")[0].status, 404)  # only our own

    def test_static_files(self):
        resp, data = self.client.call("GET", "/ui/components.css")
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.getheader("Content-Type"), "text/css; charset=utf-8")
        self.assertEqual(resp.getheader("Cache-Control"), "no-store")
        self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff")
        self.assertGreater(len(data), 1000)
        for path, ctype in (("/ui/pk95-ui.js", "text/javascript; charset=utf-8"), ("/ui/logos/ad.svg", "image/svg+xml"),
                            ("/ui/fonts/SpaceGrotesk-Regular.woff2", "font/woff2"), ("/ui/icons.svg", "image/svg+xml"),
                            ("/static/ad.js", "text/javascript; charset=utf-8"), ("/static/ad.css", "text/css; charset=utf-8"),
                            ("/static/ad-gpo.js?v=1.5.1", "text/javascript; charset=utf-8")):
            with self.subTest(path=path):
                resp, _ = self.client.call("GET", path)
                self.assertEqual((resp.status, resp.getheader("Content-Type")), (200, ctype))
        for path in ("/ui/nothing.css", "/ui/../ui.py", "/ui/%2e%2e/ui.py", "/ui/", "/static/../__init__.py"):
            with self.subTest(path=path):
                self.assertEqual(self.client.call("GET", path)[0].status, 404)
        self.assertEqual(self.client.call("POST", "/ui/components.css", b"")[0].status, 405)
        self.assertEqual(self.client.call("GET", "/ui/logos/dns.svg")[0].status, 404)  # only AD's logo and plan


class DesignOnlyTest(unittest.TestCase):
    """Every page, the login and the error pages use PK95 Design alone: nothing of the old kit (pk95.css, pk95.js,
    icons.json, Tailwind classes, Alpine) and no colour as a hex value."""

    def test_design_only(self):
        web_dir = ui.WEB
        for old in ("ui/pk95.css", "ui/pk95.js", "ui/icons.json", "static/app.js"):
            self.assertFalse(os.path.exists(os.path.join(web_dir, old)), f"{old} of the old kit is still there")
        for want in ("ui/pk95-ui.js", "ui/components.css", "ui/tokens.css", "ui/fonts.css", "ui/icons.svg", "ui/theme.js"):
            self.assertTrue(os.path.exists(os.path.join(web_dir, want)), f"{want} of PK95 Design is missing")
        self.assertEqual(sorted(os.listdir(os.path.join(web_dir, "ui", "logos"))), ["ad.svg"])
        self.assertEqual(sorted(os.listdir(os.path.join(web_dir, "ui", "plans"))), ["ad-dark.svg", "ad.svg"])

        for demo_mode in (False, True):
            web = (ui.demo_ui({}, "1.5.1", tempfile.mkdtemp(dir=_DEMO_DIR.name), "demo", PASSWORD, demo.ALLOWED_WRITES) if demo_mode
                   else ui.from_env({"PK95_UI_PASSWORD": PASSWORD}, "1.5.1"))
            server = start(demo_router(), TOKEN, False, web)
            client = Client(server.server_address[1])
            try:
                pages = {"/login": client.call("GET", "/login")[1].decode()}
                token, cookie = client.login_form()
                resp, _ = client.form("/login", {"username": "demo" if demo_mode else "admin", "password": PASSWORD,
                                                 "csrf_token": token}, cookie)
                sid = [v for k, v in resp.getheaders() if k == "Set-Cookie" and v.startswith(ui.SESSION_COOKIE)][0].split(";")[0]
                for key, _label, _icon, _title in ui.PAGES + [("account", "", "", "")]:
                    resp, data = client.call("GET", "/" + key, headers={"Cookie": sid})
                    self.assertEqual(resp.status, 200, key)
                    pages["/" + key] = data.decode()
                pages["404"] = client.call("GET", "/gibt-es-nicht", headers={"Accept": "text/html"})[1].decode()
            finally:
                server.shutdown()
                server.server_close()
            classes = re.compile(r'class="([^"]*)"')
            alpine = re.compile(r"\s(x-[a-z]+|:[a-z-]+|@[a-z]+)=|Alpine|\{%")
            for path, page in pages.items():
                with self.subTest(page=path, demo=demo_mode):
                    for m in classes.findall(page):
                        for cl in m.split():
                            # pk-: the design's blocks; ad-: static/ad.css; red: a red entry of pk-menu
                            self.assertTrue(cl.startswith(("pk-", "ad-")) or cl in ("pk", "red"), f"class {cl!r} is not from PK95 Design")
                    self.assertIsNone(alpine.search(page))
                    self.assertIsNone(HEX.search(page), "a colour as hex value")
                    self.assertNotIn("style=", page)  # strict CSP: no style attributes
                    for old in ("pk95.css", "pk95.js", "icons.json"):
                        self.assertNotIn(old, page)
                    self.assertNotRegex(page, r"__[A-Z_]+__")
                    self.assertEqual("data-demo-banner" in page or "data-demo-login" in page, demo_mode and path != "404")
        for name in ("ad.css", "ad.js", "ad-gpo.js"):
            with open(os.path.join(web_dir, "static", name), encoding="utf-8") as fh:
                text = fh.read()
            self.assertIsNone(HEX.search(text), f"{name}: a colour as hex value")
            self.assertNotIn("Alpine", text)
            self.assertNotIn("x-data", text)
            self.assertNotIn("style=", text)

    def test_csp_needs_no_eval(self):
        self.assertIn("script-src 'self';", ui.CSP)
        self.assertNotIn("unsafe-eval", ui.CSP)

    def test_unknown_icon_stops_the_start(self):
        templates = ui.Templates(ui.WEB, "1.5.1")
        self.assertIn('href="/ui/icons.svg?v=1.5.1#key"', templates.icon("key"))
        with self.assertRaises(ui.UiConfigError):
            templates.icon("gibt-es-nicht")


class ErrorPagesTest(unittest.TestCase):
    """The interface answers errors with German pages in PK95 Design; /api keeps answering JSON."""

    def page(self, resp, data, status, text):
        html = data.decode()
        self.assertEqual(resp.status, status)
        self.assertEqual(resp.getheader("Content-Type"), "text/html; charset=utf-8")
        self.assertIn(f'data-error-page="{status}"', html)
        self.assertIn(text, html)
        self.assertIn("/ui/components.css", html)
        return html

    def test_404_and_api_json(self):
        web = ui.from_env({"PK95_UI_PASSWORD": PASSWORD}, "1.5.1")
        server = start(demo_router(), TOKEN, False, web)
        client = Client(server.server_address[1])
        try:
            resp, data = client.call("GET", "/gibt-es-nicht", headers={"Accept": "text/html"})
            self.page(resp, data, 404, "Diese Seite gibt es nicht")
            resp, data = client.call("GET", "/gibt-es-nicht")  # a script: JSON as before
            self.assertEqual((resp.status, json.loads(data)), (404, {"error": "Nicht gefunden."}))
            resp, data = client.call("GET", "/api/gibt-es-nicht", headers={"Accept": "text/html"})
            self.assertEqual(resp.getheader("Content-Type"), "application/json; charset=utf-8")
        finally:
            server.shutdown()
            server.server_close()

    def test_419_logout_with_an_old_form(self):
        web = ui.from_env({"PK95_UI_PASSWORD": PASSWORD}, "1.5.1")
        server = start(demo_router(), TOKEN, False, web)
        client = Client(server.server_address[1])
        try:
            sid, _csrf = client.session()
            resp, data = client.form("/logout", {"csrf_token": "alt"}, sid)
            self.page(resp, data, 419, "Formular abgelaufen")
        finally:
            server.shutdown()
            server.server_close()

    def test_429_after_failed_logins(self):
        web = ui.from_env({"PK95_UI_PASSWORD": PASSWORD}, "1.5.1")
        server = start(demo_router(), "", False, web)
        client = Client(server.server_address[1])
        try:
            for _ in range(ui.LOGIN_FAILURES):
                client.login("falsch")
            resp, data = client.login()
            html = self.page(resp, data, 429, "Zu viele Fehlversuche")
            self.assertRegex(html, r'href="/login" data-pk-wait="\d+"')  # the button counts down the lock
        finally:
            server.shutdown()
            server.server_close()

    def test_403_form_in_the_demo(self):
        web = ui.demo_ui({}, "1.5.1", tempfile.mkdtemp(dir=_DEMO_DIR.name), "demo", PASSWORD)
        server = start(demo_router(), "", False, web)
        client = Client(server.server_address[1])
        try:
            resp, data = client.call("POST", "/users", b"", {"Accept": "text/html", "Content-Type": "application/x-www-form-urlencoded"})
            self.page(resp, data, 403, "In der Demo nicht möglich.")
            resp, data = client.call("POST", "/users", b"", {"Accept": "application/json"})
            self.assertEqual(resp.status, 403)
            self.assertEqual(json.loads(data), {"error": "In der Demo nicht möglich."})
        finally:
            server.shutdown()
            server.server_close()

    def test_500_when_a_page_breaks(self):
        web = ui.from_env({"PK95_UI_PASSWORD": PASSWORD}, "1.5.1")
        server = start(demo_router(), TOKEN, False, web)
        client = Client(server.server_address[1])
        try:
            with mock.patch.object(web, "_login_page", side_effect=RuntimeError("kaputt")), self.assertLogs("pk95ad.http", "ERROR"):
                resp, data = client.call("GET", "/login", headers={"Accept": "text/html"})
            html = self.page(resp, data, 500, "Da ist etwas schiefgelaufen")
            self.assertNotIn("kaputt", html)
        finally:
            server.shutdown()
            server.server_close()


class LoginLimitTest(unittest.TestCase):
    def test_blocks_after_failures(self):
        web = ui.from_env({"PK95_UI_PASSWORD": PASSWORD}, "1.5.1")
        server = start(demo_router(), "", False, web)
        client = Client(server.server_address[1])
        try:
            for _ in range(ui.LOGIN_FAILURES):
                self.assertEqual(client.login("falsch")[0].status, 401)
            resp, data = client.login()  # the right password, but blocked
            self.assertEqual(resp.status, 429)
            self.assertIn("Zu viele Fehlversuche", data.decode())
        finally:
            server.shutdown()
            server.server_close()

    def test_window(self):
        now = [1000.0]
        limit = ui.LoginLimit(clock=lambda: now[0])
        for _ in range(ui.LOGIN_FAILURES):
            limit.failed("192.0.2.1")
        self.assertGreater(limit.blocked_for("192.0.2.1"), 0)
        self.assertEqual(limit.blocked_for("192.0.2.2"), 0)
        now[0] += ui.LOGIN_WINDOW + 1
        self.assertEqual(limit.blocked_for("192.0.2.1"), 0)


class CredentialsTest(unittest.TestCase):
    def test_plain(self):
        c = ui.Credentials("admin", PASSWORD)
        self.assertTrue(c.check("admin", PASSWORD))
        self.assertFalse(c.check("admin", PASSWORD + "x"))
        self.assertFalse(c.check("Admin", PASSWORD))
        self.assertFalse(c.check("admin", ""))

    def test_hash_format(self):
        with self.assertRaises(ui.UiConfigError):
            ui.Credentials("admin", "", "nicht-bcrypt")
        with self.assertRaises(ui.UiConfigError):
            ui.Credentials("admin")

    def test_bcrypt(self):
        try:
            import bcrypt
        except ImportError:
            self.skipTest("bcrypt not installed")
        hashed = bcrypt.hashpw(PASSWORD.encode(), bcrypt.gensalt(rounds=4)).decode()
        c = ui.Credentials("chef", "", hashed)
        self.assertTrue(c.check("chef", PASSWORD))
        self.assertFalse(c.check("chef", "falsch"))
        # $2y$ (htpasswd, PHP) works too
        self.assertTrue(ui.Credentials("chef", "", "$2y$" + hashed[4:]).check("chef", PASSWORD))
        web = ui.from_env({"PK95_UI_USER": "chef", "PK95_UI_PASSWORD": "egal", "PK95_UI_PASSWORD_HASH": hashed}, "1.5.1")
        self.assertTrue(web.credentials.check("chef", PASSWORD))  # the hash wins
        self.assertFalse(web.credentials.check("chef", "egal"))


class SessionsTest(unittest.TestCase):
    def test_expiry(self):
        now = [0.0]
        sessions = ui.Sessions(clock=lambda: now[0])
        sid, sess = sessions.create("admin")
        self.assertIs(sessions.get(sid), sess)
        self.assertIsNone(sessions.get(sid + "x"))
        now[0] += ui.SESSION_IDLE - 1
        self.assertIs(sessions.get(sid), sess)  # still active, seen again
        now[0] += ui.SESSION_IDLE + 1
        self.assertIsNone(sessions.get(sid))
        sid, _ = sessions.create("admin")
        for _ in range(int(ui.SESSION_MAX // ui.SESSION_IDLE) + 1):
            now[0] += ui.SESSION_IDLE - 1
            sessions.get(sid)
        self.assertIsNone(sessions.get(sid))  # absolute limit


if __name__ == "__main__":
    unittest.main()

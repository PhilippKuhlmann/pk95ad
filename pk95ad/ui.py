"""Standalone web interface in PK95 Design (docs/design.md → Web interface).

Off unless configured: only with PK95_UI_PASSWORD or PK95_UI_PASSWORD_HASH (bcrypt) does the app serve the login,
the pages, /ui/ (the copied package ui/ of PK95 Design) and /static/ (the pages' script and the few styles of the
app). Without them httpapi never calls into this module and everything stays as it was, in Core mode too.

The pages are filled in the browser (static/ad.js, plain JS on top of pk95-ui.js) from the existing JSON API with
the session cookie and the CSRF token as X-CSRF-Token; the bearer token never goes to the browser. Sessions live in memory (a restart signs
everyone out), except those with "Angemeldet bleiben" (remember=1): they last 30 days and are also kept in
<data dir>/ui-sessions.json, so they survive a restart (only the SHA-256 of the cookie, never the cookie itself).

Passkeys (passkeys.py) need PK95_UI_URL, the HTTPS address of the interface: sign-in on the login page, the list
on /account. Without it every passkey path answers 404 with the reason.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import os
import re
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import parse_qs, unquote

from . import passkeys as pk
from .errors import DEMO_LOCKED
from .httpapi import Response
from .store import load_json, save_json

log = logging.getLogger("pk95ad.ui")

WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")

SESSION_COOKIE = "pk95ad_session"
LOGIN_COOKIE = "pk95ad_login"
DEMO_LOGIN = ("demo", "pk95-demo-2026")  # demo.USER and demo.PASSWORD, filled in on the login page of the demo
SESSION_IDLE = 12 * 3600        # seconds without a request
SESSION_MAX = 24 * 3600         # seconds after the login, however active
MAX_SESSIONS = 200
LOGIN_FAILURES = 5              # failed logins per client address …
LOGIN_WINDOW = 15 * 60          # … within this window block further attempts until it has passed
MAX_FORM = 16 * 1024            # body of POST /login and /logout
MAX_JSON = 64 * 1024            # body of the passkey and /account requests (a credential is a few KiB)
REMEMBER = 30 * 86400           # "Angemeldet bleiben": cookie Max-Age and the session's lifetime
CONFIRM_WINDOW = 15 * 60        # adding and removing passkeys needs the password confirmed this recently
CHALLENGE_TTL = 5 * 60          # a WebAuthn challenge is single-use and expires after this
MAX_LOGIN_CHALLENGES = 1000     # pending passkey sign-ins (one per login form)
SESSIONS_FILE = "ui-sessions.json"  # the remembered sessions in the data directory
ACCOUNT_ROUNDS = 200_000        # PBKDF2 rounds of the account fingerprint in SESSIONS_FILE

APP_ID = "ad"
APP_NAME = "AD"
TAGLINE = "Active-Directory-Domänencontroller für Windows-Rechner: Benutzer, Gruppen, Computer und Gruppenrichtlinien."

# Sidebar entries and page titles: the menu of the Core module (app.MANIFEST_MENU) and the titles of its pages.
PAGES = [
    ("domain", "Domäne", "server", "Domäne"),
    ("users", "Benutzer", "user", "Benutzer"),
    ("groups", "Gruppen", "apps", "Gruppen"),
    ("computers", "Computer", "cpu", "Computer"),
    ("ous", "Organisationseinheiten", "box", "Organisationseinheiten"),
    ("gpo", "Gruppenrichtlinien", "lock", "Gruppenrichtlinien"),
    ("dns", "DNS", "globe", "DNS der Domäne"),
    ("scripts", "Anmeldeskripte", "terminal", "Skripte"),
]

CONTENT_TYPES = {
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
    ".png": "image/png",
}

HTML = "text/html; charset=utf-8"

# No inline scripts and no eval; styles: pk95-ui.js places popups and fields through the style property.
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; "
       "form-action 'self'; frame-ancestors 'none'")
PAGE_HEADERS = [("Content-Security-Policy", CSP), ("X-Frame-Options", "DENY"), ("Referrer-Policy", "same-origin")]

BCRYPT_RX = re.compile(r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$")


class UiConfigError(ValueError):
    pass


# --- credentials ----------------------------------------------------------------------------------------------

class Credentials:
    """The one account of the interface: PK95_UI_USER with PK95_UI_PASSWORD or the bcrypt PK95_UI_PASSWORD_HASH."""

    def __init__(self, user: str, password: str = "", password_hash: str = ""):
        self.user = user or "admin"
        self._plain = hashlib.sha256(password.encode("utf-8")).digest() if password else b""
        self._hash = password_hash.encode("ascii") if password_hash else b""
        self._bcrypt = None
        if self._hash:
            if not BCRYPT_RX.match(password_hash):
                raise UiConfigError("PK95_UI_PASSWORD_HASH must be a bcrypt hash ($2b$12$…, 60 characters)")
            try:
                import bcrypt  # python3-bcrypt in the image; only needed for a hash
            except ImportError as exc:
                raise UiConfigError("PK95_UI_PASSWORD_HASH needs the Python module bcrypt (python3-bcrypt)") from exc
            self._bcrypt = bcrypt
        elif not self._plain:
            raise UiConfigError("the interface needs PK95_UI_PASSWORD or PK95_UI_PASSWORD_HASH")

    def fingerprint(self, salt: bytes) -> bytes:
        """Changes with PK95_UI_USER, PK95_UI_PASSWORD or PK95_UI_PASSWORD_HASH: stored next to the remembered
        sessions, a change of the account signs them out. Salted and slow (PBKDF2), so the file is no fast way to
        test password guesses."""
        material = (b"hash:" + self._hash) if self._hash else (b"plain:" + self._plain)
        return hashlib.pbkdf2_hmac("sha256", self.user.encode("utf-8") + b"\0" + material, salt, ACCOUNT_ROUNDS)

    def check(self, user: str, password: str) -> bool:
        """Constant time for user and password; both are always checked."""
        user_ok = hmac.compare_digest(hashlib.sha256(user.encode("utf-8")).digest(),
                                      hashlib.sha256(self.user.encode("utf-8")).digest())
        given = password.encode("utf-8")
        if self._bcrypt is not None:
            try:
                pw_ok = bool(self._bcrypt.checkpw(given, self._hash))
            except ValueError:
                pw_ok = False
        else:
            pw_ok = hmac.compare_digest(hashlib.sha256(given).digest(), self._plain)
        return user_ok and pw_ok and password != ""


# --- sessions and the login limit ------------------------------------------------------------------------------

@dataclass
class Session:
    user: str
    csrf: str
    created: float
    seen: float
    remember: bool = False                    # "Angemeldet bleiben": REMEMBER instead of SESSION_IDLE/SESSION_MAX
    confirmed: float | None = None            # clock of the last password check (login or /account/confirm)
    challenge: tuple | None = None            # (bytes, expires) of the pending passkey registration

    def expired(self, now: float) -> bool:
        if self.remember:
            return now - self.created > REMEMBER
        return now - self.seen > SESSION_IDLE or now - self.created > SESSION_MAX


def csrf_for(sid: str) -> str:
    """The CSRF token of a session, derived from its cookie value: nothing of it needs to be stored, and the token
    (which pages show) reveals nothing about the cookie."""
    digest = hmac.new(sid.encode("utf-8"), b"pk95ad csrf", hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


class Sessions:
    """In memory, keyed by the SHA-256 of the cookie value. With persist(), the remembered sessions are also kept in a
    file (key, user, created; 0600, replaced atomically) and loaded again after a restart."""

    def __init__(self, clock=time.time):
        self._items: dict[str, Session] = {}
        self._lock = threading.Lock()
        self._clock = clock
        self._path = ""
        self._salt = b""
        self._account = b""

    @staticmethod
    def _key(sid: str) -> str:
        return hashlib.sha256(sid.encode("utf-8")).hexdigest()

    def persist(self, path: str, fingerprint) -> None:
        """Load the remembered sessions of path and keep it current from now on. fingerprint(salt) identifies the
        account: sessions saved for another user or password are dropped."""
        data = load_json(path, None)
        if data is not None and not isinstance(data, dict):
            log.warning("web interface: %s is unreadable, starting without remembered sessions", path)
            data = {}
        try:
            salt = base64.b64decode(str((data or {}).get("salt", "")), validate=True)
        except ValueError:
            salt = b""
        if len(salt) < 16:
            salt = secrets.token_bytes(16)
        account = fingerprint(salt)
        now = self._clock()
        changed = False
        with self._lock:
            self._path, self._salt, self._account = path, salt, account
            if data is None:
                return  # no file yet: written with the first remembered session
            saved = data.get("sessions") if isinstance(data.get("sessions"), list) else []
            stored = str(data.get("account", ""))
            if saved and not hmac.compare_digest(stored.encode("ascii", "replace"),
                                                 base64.b64encode(account)):
                log.info("web interface: the account changed, remembered sessions signed out")
                saved, changed = [], True
            for item in saved:
                key = item.get("key") if isinstance(item, dict) else None
                created = item.get("created") if isinstance(item, dict) else None
                user = item.get("user") if isinstance(item, dict) else None
                if (not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{64}", key)
                        or not isinstance(created, (int, float)) or not isinstance(user, str)):
                    changed = True
                    continue
                sess = Session(user, "", float(created), now, remember=True)
                if sess.expired(now):
                    changed = True
                    continue
                self._items[key] = sess
            if changed or data.get("salt") is None:
                self._save_locked()

    def _save_locked(self) -> None:
        if not self._path:
            return
        now = self._clock()
        saved = [{"key": k, "user": s.user, "created": int(s.created)}
                 for k, s in self._items.items() if s.remember and not s.expired(now)]
        data = {"salt": base64.b64encode(self._salt).decode("ascii"),
                "account": base64.b64encode(self._account).decode("ascii"), "sessions": saved}
        try:
            save_json(self._path, data)
        except OSError as exc:
            log.error("web interface: cannot save the remembered sessions: %s", exc)

    def create(self, user: str, remember: bool = False, confirmed: bool = False) -> tuple[str, Session]:
        """confirmed: signed in with the password (counts as the confirmation for passkey changes)."""
        sid = secrets.token_urlsafe(32)
        now = self._clock()
        sess = Session(user, csrf_for(sid), now, now, remember, now if confirmed else None)
        with self._lock:
            changed = self._prune(now) or remember
            if len(self._items) >= MAX_SESSIONS:
                oldest = min(self._items, key=lambda k: self._items[k].seen)
                changed = self._items.pop(oldest).remember or changed
            self._items[self._key(sid)] = sess
            if changed:
                self._save_locked()
        return sid, sess

    def get(self, sid: str | None) -> Session | None:
        if not sid or len(sid) > 128:
            return None
        now = self._clock()
        with self._lock:
            key = self._key(sid)
            sess = self._items.get(key)
            if sess is None:
                return None
            if sess.expired(now):
                del self._items[key]
                if sess.remember:
                    self._save_locked()
                return None
            if not sess.csrf:
                sess.csrf = csrf_for(sid)  # loaded from the file: the token comes from the cookie again
            sess.seen = now
            return sess

    def drop(self, sid: str | None) -> None:
        if sid:
            with self._lock:
                sess = self._items.pop(self._key(sid), None)
                if sess is not None and sess.remember:
                    self._save_locked()

    def _prune(self, now: float) -> bool:
        """Drop expired sessions; True when a remembered one was among them (the file needs writing)."""
        removed = False
        for key in [k for k, s in self._items.items() if s.expired(now)]:
            removed = self._items.pop(key).remember or removed
        return removed


class LoginLimit:
    """At most LOGIN_FAILURES failed logins per client address within LOGIN_WINDOW."""

    def __init__(self, clock=time.monotonic):
        self._failures: dict[str, deque] = {}
        self._lock = threading.Lock()
        self._clock = clock

    def blocked_for(self, addr: str) -> int:
        """Seconds until the next attempt is allowed, 0 = now."""
        now = self._clock()
        with self._lock:
            q = self._failures.get(addr)
            if not q:
                return 0
            while q and now - q[0] > LOGIN_WINDOW:
                q.popleft()
            if len(q) < LOGIN_FAILURES:
                return 0
            return max(1, int(LOGIN_WINDOW - (now - q[0])) + 1)

    def failed(self, addr: str) -> None:
        now = self._clock()
        with self._lock:
            if len(self._failures) > 10000:
                for a in [a for a, q in self._failures.items() if not q or now - q[-1] > LOGIN_WINDOW]:
                    del self._failures[a]
            q = self._failures.setdefault(addr, deque(maxlen=LOGIN_FAILURES))
            q.append(now)

    def succeeded(self, addr: str) -> None:
        with self._lock:
            self._failures.pop(addr, None)


# --- the visitor's address behind a reverse proxy ---------------------------------------------------------------

def _address(text: str):
    """An IP address, an IPv4-mapped IPv6 address as IPv4; ValueError when it is none."""
    addr = ipaddress.ip_address(text.strip())
    return getattr(addr, "ipv4_mapped", None) or addr


def trusted_proxies(raw: str) -> tuple:
    """PK95_TRUSTED_PROXIES: IPs or CIDRs separated by commas; an invalid entry is logged and ignored."""
    out = []
    for item in raw.replace(",", " ").split():
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            log.warning("PK95_TRUSTED_PROXIES: %r is neither an IP address nor a CIDR, ignored", item)
            continue
        mapped = getattr(net.network_address, "ipv4_mapped", None)
        if mapped and net.prefixlen >= 96:
            net = ipaddress.ip_network((mapped, net.prefixlen - 96))
        out.append(net)
    return tuple(out)


def visitor_address(peer: str, forwarded: list, proxies: tuple) -> str:
    """The visitor's address: the peer, unless that is a trusted proxy. Then the last entry of X-Forwarded-For that
    is not a trusted proxy itself (a proxy appends the address it saw, so what a visitor sends along stands further
    left and is never reached); the first entry when all are trusted. Without the header, or when an entry on the way
    is not an address, the peer."""
    try:
        addr = _address(peer)
        if not any(addr in net for net in proxies):
            return str(addr)
        client = addr
        for hop in reversed([h for value in forwarded for h in value.split(",")]):
            client = _address(hop)
            if not any(client in net for net in proxies):
                break
        return str(client)
    except ValueError:
        return peer


# --- templates --------------------------------------------------------------------------------------------------

ICON_RX = re.compile(r"\{\{icon:([a-z0-9-]+)\}\}")

# The error pages of the interface (PK95 Design, site/seiten/fehler*.html): what happened and the one way on.
ERROR_PAGES = {
    403: ("Kein Zugriff", "Das ist hier nicht erlaubt.", "/", "Zur Domäne"),
    404: ("Diese Seite gibt es nicht", "Vielleicht ist die Adresse falsch geschrieben. Alle Seiten von PK95 AD "
          "erreichst du über die Seitenleiste.", "/", "Zur Domäne"),
    419: ("Formular abgelaufen", "Das Formular war zu lange offen oder du bist inzwischen abgemeldet. Lade die Seite "
          "neu und versuche es noch einmal.", "/", "Neu laden"),
    429: ("Zu viele Versuche", "Zum Schutz vor fremden Zugriffen ist die Anmeldung kurz gesperrt.", "/login",
          "Zur Anmeldung"),
    500: ("Da ist etwas schiefgelaufen", "Der Fehler liegt an PK95 AD, nicht an dir. Kommt er wieder, steht der Grund "
          "im Protokoll.", "", "Neu laden"),
}


def esc(value) -> str:
    return html.escape(str(value), quote=True)


def _region(text: str, start: str, end: str, replacement: str) -> str:
    """Replace the marker comment <!-- start … --> … <!-- end --> (both markers included)."""
    i = text.index("<!-- " + start)
    j = text.index("<!-- " + end + " -->", i) + len("<!-- " + end + " -->")
    return text[:i] + replacement + text[j:]


def _inner(text: str, start: str, end: str) -> str:
    """The text between the marker comments <!-- start … --> and <!-- end --> (markers excluded)."""
    i = text.index("-->", text.index("<!-- " + start)) + 3
    return text[i:text.index("<!-- " + end + " -->", i)]


def demo_block(text: str, demo: bool) -> str:
    """The blocks between <!-- PK95:DEMO … --> and <!-- /PK95:DEMO -->: their content in demo mode (PK95_DEMO=1),
    else nothing of them."""
    while "<!-- PK95:DEMO" in text:
        text = _region(text, "PK95:DEMO", "/PK95:DEMO", _inner(text, "PK95:DEMO", "/PK95:DEMO") if demo else "")
    return text


def fill(text: str, values: dict[str, str]) -> str:
    """__NAME__ placeholders in one pass (inserted values are never scanned again)."""
    return re.sub(r"__[A-Z_]+__", lambda m: values.get(m.group(0), m.group(0)), text)


class Templates:
    """The HTML files of web/templates and web/pages. {{icon:name}} becomes a symbol of ui/icons.svg (PK95 Design);
    an unknown name stops the start, so a typo never reaches a page. Files carry ?v=<version>, so an update never
    shows old styles."""

    def __init__(self, web: str, version: str):
        self.web = web
        self.version = version
        with open(os.path.join(web, "ui", "icons.svg"), encoding="utf-8") as fh:
            self.symbols = set(re.findall(r'<symbol id="([a-z0-9-]+)"', fh.read()))

    def icon(self, name: str) -> str:
        if name not in self.symbols:
            raise UiConfigError(f"icon {name!r} is not in ui/icons.svg")
        return f'<svg class="pk-icon" aria-hidden="true"><use href="/ui/icons.svg?v={esc(self.version)}#{name}"/></svg>'

    def read(self, *parts: str) -> str:
        with open(os.path.join(self.web, *parts), encoding="utf-8") as fh:
            text = fh.read()
        return ICON_RX.sub(lambda m: self.icon(m.group(1)), text)


# --- static files -----------------------------------------------------------------------------------------------

class Static:
    """Every file below root, read at start; a request only matches a path of that list (no file system access
    with request data, so no traversal)."""

    def __init__(self, root: str, prefix: str):
        self.files: dict[str, tuple[bytes, str]] = {}
        for base, dirs, names in os.walk(root):
            dirs[:] = sorted(d for d in dirs if not d.startswith("."))
            for name in sorted(names):
                ext = os.path.splitext(name)[1].lower()
                if name.startswith(".") or ext not in CONTENT_TYPES:
                    continue
                path = os.path.join(base, name)
                rel = os.path.relpath(path, root).replace(os.sep, "/")
                with open(path, "rb") as fh:
                    self.files[prefix + rel] = (fh.read(), CONTENT_TYPES[ext])

    def get(self, path: str):
        return self.files.get(path)


# --- the interface ----------------------------------------------------------------------------------------------

@dataclass
class UiRequest:
    method: str
    path: str
    query: dict
    headers: object
    client: str
    body: bytes = b""
    cookies: dict = field(default_factory=dict)


def parse_cookies(header: str | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in (header or "").split(";"):
        name, sep, value = part.strip().partition("=")
        if sep and name and name not in out:
            out[name] = value.strip()
    return out




def wants_page(headers) -> bool:
    """A browser that asks for a page (Accept: text/html), not a script that expects JSON."""
    return "text/html" in (headers.get("Accept") or "")


def body_limit(path: str) -> int:
    """Largest body httpapi reads for a path of the interface."""
    return MAX_JSON if path.startswith(("/login/passkey", "/account/")) else MAX_FORM


def _too_many(wait: int) -> str:
    minutes = max(1, (wait + 59) // 60)
    return f"Zu viele Fehlversuche. Bitte in {minutes} {'Minute' if minutes == 1 else 'Minuten'} erneut versuchen."


class _Answer(Exception):
    """Ends a JSON request of the interface early with {"error": message}."""

    def __init__(self, status: int, message: str, headers=None):
        super().__init__(message)
        self.response = Response(status, {"error": message}, headers=list(headers or []))


def _json_body(req: UiRequest) -> dict:
    """The JSON object of a passkey or /account request ({} without a body); the 415 rule of the API."""
    if not req.body.strip():
        return {}
    ctype = (req.headers.get("Content-Type") or "").split(";")[0].strip().lower()
    if ctype != "application/json":
        raise _Answer(415, "Bitte Content-Type: application/json senden.")
    try:
        data = json.loads(req.body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise _Answer(400, "Ungültiges JSON.") from None
    if not isinstance(data, dict):
        raise _Answer(400, "Der Inhalt muss ein JSON-Objekt sein.")
    return data


def _allow(method: str, allowed: str) -> None:
    if method not in allowed.split(", "):
        raise _Answer(405, "Methode nicht erlaubt.", [("Allow", allowed)])


class Ui:
    """Login, session, CSRF, pages and passkeys. httpapi asks owns() first and api_auth() for /api/* routes."""

    def __init__(self, credentials: Credentials, version: str, secure_cookie: bool = False, web: str = WEB,
                 passkeys: pk.Passkeys | None = None, passkeys_off: str = pk.OFF_NO_URL, clock=time.time,
                 data_dir: str | None = None, demo: bool = False, demo_writes: frozenset = frozenset(),
                 proxies: tuple = ()):
        self.credentials = credentials
        self.demo = demo                    # demo mode: hint and banner shown, read-only (demo.py)
        self.demo_writes = demo_writes      # the only (method, path) pairs other than GET the demo answers
        self.proxies = proxies              # trusted_proxies(): whose X-Forwarded-For counts; none by default
        self.version = version
        self.secure_cookie = secure_cookie
        self.passkeys = passkeys            # None: every passkey path answers 404 with passkeys_off
        self.passkeys_off = passkeys_off
        self.clock = clock
        self.sessions = Sessions(clock)
        if data_dir:  # remembered sessions survive a restart
            self.sessions.persist(os.path.join(data_dir, SESSIONS_FILE), credentials.fingerprint)
        self.limit = LoginLimit(clock)
        self._login_challenges: dict[str, tuple[bytes, float]] = {}  # SHA-256 of the login form token → challenge
        self._challenge_lock = threading.Lock()
        self.templates = Templates(web, version)
        self.static = Static(os.path.join(web, "ui"), "/ui/")
        self.static.files.update(Static(os.path.join(web, "static"), "/static/").files)
        login = demo_block(self.templates.read("templates", "login.html"), demo)
        self._login = fill(login, {"__VERSION__": esc(version), "__TAGLINE__": esc(TAGLINE)})
        self._error = fill(self.templates.read("templates", "error.html"), {"__VERSION__": esc(version)})
        self._pages = self._build_pages()

    # templates

    def _nav(self, current: str | None) -> str:
        items = []
        for key, label, icon, _title in PAGES:
            aria = ' aria-current="page"' if key == current else ""
            items.append(f'<li><a href="/{key}"{aria}>{self.templates.icon(icon)}<span>{esc(label)}</span></a></li>')
        return "\n".join(items)

    def _build_pages(self) -> dict[str, str]:
        """Layout plus content of every page (web/pages/<key>.html); /account is the passkey page of the user menu.
        Left open: the session's __CSRF__, __USER__ and __USER_INITIALS__."""
        layout = demo_block(self.templates.read("templates", "layout.html"), self.demo)
        pages = {}
        for key, _label, _icon, title in PAGES + [("account", "", "", "Passkeys")]:
            content = self.templates.read("pages", key + ".html")
            script = f'\n    <script src="/static/ad-gpo.js?v={esc(self.version)}" defer></script>' if key == "gpo" else ""
            pages[key] = fill(layout, {"__NAV__": self._nav(key), "__CONTENT__": content, "__TITLE__": esc(title),
                                       "__VERSION__": esc(self.version), "__PAGE_SCRIPT__": script})
        return pages

    def error_page(self, status: int, text: str = "", wait: int = 0) -> Response:
        """The German error page of the interface for 403, 404, 419, 429 and 500 (others: the one of 500)."""
        title, standard, href, button = ERROR_PAGES.get(status, ERROR_PAGES[500])
        # an empty href reloads the page; data-pk-wait counts down the lock before the button works
        link = f'<a class="pk-btn" href="{esc(href)}"' + (f' data-pk-wait="{int(wait)}"' if wait > 0 else "") + \
            f'>{esc(button)}</a>'
        body = fill(self._error, {"__CODE__": str(status), "__TITLE__": esc(title), "__TEXT__": esc(text or standard),
                                  "__LINK__": link})
        return Response(status, body, HTML, headers=list(PAGE_HEADERS))

    # requests

    def owns(self, path: str) -> bool:
        return (path in ("/", "/login", "/logout", "/login/passkey", "/login/passkey/options")
                or path.startswith(("/ui/", "/static/", "/account/")) or path[1:] in self._pages)

    def session(self, headers) -> Session | None:
        return self.sessions.get(parse_cookies(headers.get("Cookie")).get(SESSION_COOKIE))

    def api_auth(self, headers) -> str | None:
        """For an /api/* route without a bearer token: "ok" (session and its CSRF token in X-CSRF-Token), "csrf"
        (session, token missing or wrong) or None (no session). Every method needs the header, GET too."""
        sess = self.session(headers)
        if sess is None:
            return None
        given = headers.get("X-CSRF-Token") or ""
        return "ok" if hmac.compare_digest(given.encode("utf-8"), sess.csrf.encode("utf-8")) else "csrf"

    def handle(self, req: UiRequest) -> Response:
        req.cookies = parse_cookies(req.headers.get("Cookie"))
        if self.proxies:
            req.client = visitor_address(req.client, req.headers.get_all("X-Forwarded-For") or [], self.proxies)
        if req.path.startswith("/ui/") or req.path.startswith("/static/"):
            if req.method not in ("GET", "HEAD"):
                return Response(405, {"error": "Methode nicht erlaubt."}, headers=[("Allow", "GET, HEAD")])
            hit = self.static.get(req.path)
            if hit is None:
                return Response(404, {"error": "Nicht gefunden."})
            return Response(200, hit[0], hit[1])
        if self.demo and req.method not in ("GET", "HEAD") and (req.method, req.path) not in self.demo_writes:
            if wants_page(req.headers):
                return self.error_page(403, DEMO_LOCKED)
            return Response(403, {"error": DEMO_LOCKED})
        try:
            if req.path in ("/login/passkey", "/login/passkey/options"):
                return self._passkey_login(req)
            if req.path.startswith("/account/"):
                return self._account(req)
        except _Answer as answer:
            return answer.response
        if req.path == "/login":
            if req.method == "POST":
                return self._login_post(req)
            if req.method in ("GET", "HEAD"):
                if self.sessions.get(req.cookies.get(SESSION_COOKIE)):
                    return self._redirect("/domain")
                return self._login_page(req)
        elif req.path == "/logout":
            if req.method == "POST":
                return self._logout(req)
        elif req.method in ("GET", "HEAD"):
            sess = self.sessions.get(req.cookies.get(SESSION_COOKIE))
            if req.path == "/":
                return self._redirect("/domain" if sess else "/login")
            if sess is None:
                return self._redirect("/login")
            page = self._pages[req.path[1:]]
            body = fill(page, {"__CSRF__": esc(sess.csrf), "__USER__": esc(sess.user),
                               "__USER_INITIALS__": esc(sess.user[:2].upper())})
            return Response(200, body, HTML, headers=list(PAGE_HEADERS))
        allow = "GET, HEAD, POST" if req.path == "/login" else ("POST" if req.path == "/logout" else "GET, HEAD")
        return Response(405, {"error": "Methode nicht erlaubt."}, headers=[("Allow", allow)])

    # login and logout

    def _cookie(self, name: str, value: str, path: str = "/", max_age: int | None = None, secure: bool = False) -> tuple:
        parts = [f"{name}={value}", f"Path={path}", "HttpOnly", "SameSite=Strict"]
        if max_age is not None:
            parts.append(f"Max-Age={max_age}")
        if secure:
            parts.append("Secure")
        return ("Set-Cookie", "; ".join(parts))

    def _signed_in(self, req: UiRequest, remember: bool, password: bool) -> tuple[list, str]:
        """A new session: its cookie (Max-Age only with "Angemeldet bleiben") and the cleared login cookie."""
        sid, _sess = self.sessions.create(self.credentials.user, remember, confirmed=password)
        secure = self._secure(req)
        return [self._cookie(SESSION_COOKIE, sid, "/", REMEMBER if remember else None, secure),
                self._cookie(LOGIN_COOKIE, "", "/login", 0, secure)], sid

    def _secure(self, req: UiRequest) -> bool:
        return self.secure_cookie or (req.headers.get("X-Forwarded-Proto") or "").strip().lower() == "https"

    @staticmethod
    def _redirect(location: str, headers=None) -> Response:
        return Response(303, None, headers=[("Location", location)] + (headers or []))

    def _login_page(self, req: UiRequest, status: int = 200, error: str = "", username: str = "") -> Response:
        """The login form with a fresh token (double submit: the same value in a cookie for /login only; the
        passkey sign-in below the form sends it as X-CSRF-Token)."""
        token = secrets.token_urlsafe(32)
        text = self._login
        if error:
            text = text.replace("<!-- PK95:ERROR (only after a failed login) -->", "").replace("<!-- /PK95:ERROR -->", "")
        else:
            text = _region(text, "PK95:ERROR", "/PK95:ERROR", "")
        user, password = DEMO_LOGIN if self.demo else ("", "")
        # in the demo the fields are filled in: the focus is on the button, so a phone does not open its keyboard
        name_focus, button_focus = ("", " autofocus") if self.demo else (" autofocus", "")
        body = fill(text, {"__CSRF__": token, "__USERNAME__": esc(username or user), "__PASSWORD__": esc(password),
                           "__ERROR__": esc(error), "__NAME_FOCUS__": name_focus, "__BUTTON_FOCUS__": button_focus})
        headers = list(PAGE_HEADERS) + [self._cookie(LOGIN_COOKIE, token, "/login", 900, self._secure(req))]
        return Response(status, body, HTML, headers=headers)

    def _login_post(self, req: UiRequest) -> Response:
        form = parse_qs(req.body.decode("utf-8", "replace"), keep_blank_values=True)
        username = (form.get("username") or [""])[-1][:256]
        password = (form.get("password") or [""])[-1][:1024]
        token = (form.get("csrf_token") or [""])[-1]
        remember = (form.get("remember") or [""])[-1].strip().lower() in ("1", "on", "true", "yes")
        expected = req.cookies.get(LOGIN_COOKIE, "")
        if not token or not expected or not hmac.compare_digest(token.encode("utf-8"), expected.encode("utf-8")):
            return self._login_page(req, 403, "Die Anmeldung ist abgelaufen. Bitte erneut versuchen.", username)
        wait = self.limit.blocked_for(req.client)
        if wait:
            return self.error_page(429, ERROR_PAGES[429][1] + " " + _too_many(wait), wait)
        if not self.credentials.check(username, password):
            self.limit.failed(req.client)
            log.warning("failed login for %r from %s", username[:64], req.client)
            return self._login_page(req, 401, "Benutzername oder Passwort ist falsch.", username)
        self.limit.succeeded(req.client)
        cookies, _sid = self._signed_in(req, remember, password=True)
        log.info("login of %s from %s%s", self.credentials.user, req.client, " (remember)" if remember else "")
        return self._redirect("/domain", cookies)

    def _logout(self, req: UiRequest) -> Response:
        sid = req.cookies.get(SESSION_COOKIE)
        sess = self.sessions.get(sid)
        if sess is None:
            return self._redirect("/login")
        form = parse_qs(req.body.decode("utf-8", "replace"), keep_blank_values=True)
        token = (form.get("csrf_token") or [""])[-1] or req.headers.get("X-CSRF-Token") or ""
        if not hmac.compare_digest(token.encode("utf-8"), sess.csrf.encode("utf-8")):
            return self.error_page(419)
        self.sessions.drop(sid)
        return self._redirect("/login", [self._cookie(SESSION_COOKIE, "", "/", 0, self._secure(req))])

    # passkey sign-in (login page)

    def _passkey_login(self, req: UiRequest) -> Response:
        """GET /login/passkey/options and POST /login/passkey {credential, remember}. The challenge belongs to
        the login form: the double-submit token (cookie for /login plus X-CSRF-Token) is the key."""
        if self.demo:
            return Response(403, {"error": DEMO_LOCKED})
        if self.passkeys is None:
            return Response(404, {"error": self.passkeys_off})
        options = req.path == "/login/passkey/options"
        _allow(req.method, "GET, HEAD" if options else "POST")
        token = req.cookies.get(LOGIN_COOKIE, "")
        given = req.headers.get("X-CSRF-Token") or ""
        if not token or not hmac.compare_digest(given.encode("utf-8"), token.encode("utf-8")):
            return Response(403, {"error": "Die Anmeldung ist abgelaufen. Bitte lade die Seite neu."})
        key = hashlib.sha256(token.encode("utf-8")).hexdigest()
        if options:
            opts, challenge = self.passkeys.login_options()
            self._put_login_challenge(key, challenge)
            return Response(200, {"options": opts})
        data = _json_body(req)
        wait = self.limit.blocked_for(req.client)
        if wait:
            return Response(429, {"error": _too_many(wait)})
        challenge = self._take_login_challenge(key)
        try:
            if challenge is None:
                raise pk.PasskeyError("Die Anfrage ist abgelaufen. Bitte versuche es noch einmal.")
            entry = self.passkeys.verify_login(data.get("credential"), challenge)
        except pk.PasskeyError as exc:
            self.limit.failed(req.client)
            log.warning("failed passkey sign-in from %s", req.client)
            return Response(422, {"error": str(exc)})
        self.limit.succeeded(req.client)
        remember = data.get("remember") in (True, 1, "1", "true", "on")
        cookies, _sid = self._signed_in(req, remember, password=False)
        log.info("passkey login of %s from %s (passkey %r)%s", self.credentials.user, req.client,
                 entry.get("name", ""), " (remember)" if remember else "")
        return Response(200, {"redirect": "/"}, headers=cookies)

    def _put_login_challenge(self, key: str, challenge: bytes) -> None:
        now = self.clock()
        with self._challenge_lock:
            for k in [k for k, (_c, expires) in self._login_challenges.items() if expires <= now]:
                del self._login_challenges[k]
            if len(self._login_challenges) >= MAX_LOGIN_CHALLENGES and key not in self._login_challenges:
                del self._login_challenges[min(self._login_challenges, key=lambda k: self._login_challenges[k][1])]
            self._login_challenges[key] = (challenge, now + CHALLENGE_TTL)

    def _take_login_challenge(self, key: str) -> bytes | None:
        """Single use: gone after this, whatever the answer."""
        with self._challenge_lock:
            item = self._login_challenges.pop(key, None)
        if item is None or item[1] <= self.clock():
            return None
        return item[0]

    # /account/*: the passkeys of the signed-in user

    def _account(self, req: UiRequest) -> Response:
        path = req.path
        prefix = "/account/passkeys/"
        if path not in ("/account/passkeys", "/account/passkeys/options", "/account/confirm") and not (
                path.startswith(prefix) and len(path) > len(prefix) and "/" not in path[len(prefix):]):
            return Response(404, {"error": "Nicht gefunden."})
        if self.passkeys is None and not self.demo:
            return Response(404, {"error": self.passkeys_off})
        sess = self.sessions.get(req.cookies.get(SESSION_COOKIE))
        if sess is None:
            return Response(401, {"error": "Nicht angemeldet."})
        given = req.headers.get("X-CSRF-Token") or ""
        if not hmac.compare_digest(given.encode("utf-8"), sess.csrf.encode("utf-8")):
            return Response(403, {"error": "Ungültiges CSRF-Token."})
        method = "GET" if req.method == "HEAD" else req.method
        if self.demo:  # no passkeys in the demo: the list is empty, the options for a new one are locked
            if path == "/account/passkeys" and method == "GET":
                return Response(200, [])
            return Response(403, {"error": DEMO_LOCKED})
        store = self.passkeys.store
        if path == "/account/confirm":
            _allow(method, "POST")
            return self._confirm(req, sess)
        if path == "/account/passkeys":
            _allow(method, "GET, HEAD, POST")
            if method == "GET":
                return Response(200, [pk.public(c) for c in store.credentials()])
            return self._add(req, sess)
        if path == "/account/passkeys/options":
            _allow(method, "GET, HEAD")
            self._need_confirmed(sess)
            opts, challenge = self.passkeys.register_options(sess.user)
            sess.challenge = (challenge, self.clock() + CHALLENGE_TTL)
            return Response(200, {"options": opts})
        _allow(method, "DELETE")
        self._need_confirmed(sess)
        cred_id = unquote(path[len(prefix):])
        entry = store.find(cred_id)
        if entry is None or not store.remove(cred_id):
            return Response(404, {"error": "Diesen Passkey gibt es nicht (mehr)."})
        log.info("passkey %r of %s removed from %s", entry.get("name", ""), sess.user, req.client)
        return Response(204)

    def _need_confirmed(self, sess: Session) -> None:
        """Adding and removing: the password within CONFIRM_WINDOW (a password login counts, a passkey login not)."""
        if sess.confirmed is None or self.clock() - sess.confirmed > CONFIRM_WINDOW:
            raise _Answer(423, "Bitte bestätige zuerst dein Passwort.")

    def _confirm(self, req: UiRequest, sess: Session) -> Response:
        data = _json_body(req)
        wait = self.limit.blocked_for(req.client)
        if wait:
            return Response(429, {"error": _too_many(wait)})
        password = data.get("password")
        if not isinstance(password, str) or not self.credentials.check(self.credentials.user, password[:1024]):
            self.limit.failed(req.client)
            log.warning("failed password confirmation of %s from %s", sess.user, req.client)
            return Response(422, {"error": "Das Passwort ist falsch."})
        self.limit.succeeded(req.client)
        sess.confirmed = self.clock()
        return Response(204)

    def _add(self, req: UiRequest, sess: Session) -> Response:
        self._need_confirmed(sess)
        data = _json_body(req)
        challenge, sess.challenge = sess.challenge, None  # single use, whatever the answer
        try:
            name = pk.clean_name(data.get("name"))
            if challenge is None or challenge[1] <= self.clock():
                raise pk.PasskeyError("Die Anfrage ist abgelaufen. Bitte versuche es noch einmal.")
            entry = self.passkeys.verify_register(data.get("credential"), challenge[0], name)
        except pk.PasskeyError as exc:
            return Response(422, {"error": str(exc)})
        log.info("passkey %r added for %s from %s", name, sess.user, req.client)
        return Response(201, pk.public(entry))


def demo_ui(env, version: str, data_dir: str, user: str, password: str, writes: frozenset = frozenset()) -> Ui:
    """The interface of the demo mode: always on, with the demo account instead of PK95_UI_*, no passkeys, the
    remembered sessions in data_dir (the demo's temporary directory). Read-only except for writes
    (demo.ALLOWED_WRITES). PK95_UI_SECURE_COOKIE and PK95_TRUSTED_PROXIES still apply."""
    secure = env.get("PK95_UI_SECURE_COOKIE", "").strip().lower() in ("1", "true", "yes", "on")
    return Ui(Credentials(user, password), version, secure, passkeys=None, passkeys_off=DEMO_LOCKED,
              data_dir=data_dir, demo=True, demo_writes=writes,
              proxies=trusted_proxies(env.get("PK95_TRUSTED_PROXIES", "")))


def from_env(env, version: str, data_dir: str | None = None) -> Ui | None:
    """The interface when PK95_UI_PASSWORD or PK95_UI_PASSWORD_HASH is set, else None (UiConfigError when the
    settings are unusable). Passkeys with PK95_UI_URL (https) and the remembered sessions are stored in data_dir."""
    password = env.get("PK95_UI_PASSWORD", "")
    password_hash = env.get("PK95_UI_PASSWORD_HASH", "").strip()
    if not password and not password_hash:
        return None
    if password and password_hash:
        log.warning("PK95_UI_PASSWORD and PK95_UI_PASSWORD_HASH are both set: using the hash")
        password = ""
    user = env.get("PK95_UI_USER", "").strip() or "admin"
    secure = env.get("PK95_UI_SECURE_COOKIE", "").strip().lower() in ("1", "true", "yes", "on")
    credentials = Credentials(user, password, password_hash)
    data_dir = data_dir or env.get("PK95AD_DATA_DIR", "") or "/var/lib/pk95ad"
    passkeys, off = pk.setup(env.get("PK95_UI_URL", ""), data_dir)
    return Ui(credentials, version, secure, passkeys=passkeys, passkeys_off=off, data_dir=data_dir,
              proxies=trusted_proxies(env.get("PK95_TRUSTED_PROXIES", "")))

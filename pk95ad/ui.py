"""Standalone web interface in the design of PK95 Core (ui-kit, docs/design.md → Web interface).

Off unless configured: only with PK95_UI_PASSWORD or PK95_UI_PASSWORD_HASH (bcrypt) does the app serve the login,
the pages, /ui/ (the copied ui-kit dist) and /static/ (the pages' script). Without them httpapi never calls into
this module and everything stays as it was, in Core mode too.

The pages render in the browser (Alpine, ui-kit) and call the existing JSON API with the session cookie and the
CSRF token as X-CSRF-Token; the bearer token never goes to the browser. Sessions live in memory (a restart signs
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

# Alpine evaluates its expressions with new Function(): 'unsafe-eval'; no inline scripts anywhere.
CSP = ("default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; "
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

def esc(value) -> str:
    return html.escape(str(value), quote=True)


def _region(text: str, start: str, end: str, replacement: str) -> str:
    """Replace the marker comment <!-- start … --> … <!-- end --> (both markers included)."""
    i = text.index("<!-- " + start)
    j = text.index("<!-- " + end + " -->", i) + len("<!-- " + end + " -->")
    return text[:i] + replacement + text[j:]


def demo_block(text: str, demo: bool) -> str:
    """The blocks between <!-- PK95:DEMO … --> and <!-- /PK95:DEMO -->: their content in demo mode (PK95_DEMO=1),
    else nothing of them."""
    while "<!-- PK95:DEMO" in text:
        text = _region(text, "PK95:DEMO", "/PK95:DEMO", _inner(text, "PK95:DEMO", "/PK95:DEMO") if demo else "")
    return text


def fill(text: str, values: dict[str, str]) -> str:
    """__NAME__ placeholders in one pass (inserted values are never scanned again)."""
    return re.sub(r"__[A-Z_]+__", lambda m: values.get(m.group(0), m.group(0)), text)


class Icons:
    def __init__(self, path: str):
        with open(path, encoding="utf-8") as fh:
            self.paths: dict[str, str] = json.load(fh)

    def svg(self, name: str, cls: str = "", sw: str = "1.5", extra: str = "") -> str:
        d = self.paths[name]
        return (f'<svg class="w-5 h-5 {esc(cls)}"{extra} fill="none" viewBox="0 0 24 24" stroke="currentColor" '
                f'stroke-width="{esc(sw)}" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" '
                f'd="{esc(d)}" /></svg>')


# Markup of Core's Blade components (resources/views/components) for the macros {% name attr="…" %} of the
# page templates in web/pages. Attribute values are HTML (Alpine expressions use single quotes).
BTN_BASE = ("items-center justify-center gap-1.5 rounded-lg font-DINPro-bold shadow-xs transition-colors "
            "focus:outline-hidden focus:ring-2 focus:ring-offset-2 disabled:opacity-50 dark:focus:ring-offset-gray-800")
BTN_SIZES = {"md": "inline-flex px-4 py-2 text-sm", "sm": "inline-flex px-3 py-1.5 text-xs",
             "feld": "inline-flex shrink-0 whitespace-nowrap px-3 py-2 text-sm leading-6 border border-transparent"}
BTN_COLORS = {
    "blue": "bg-cerulean-600 text-white hover:bg-cerulean-700 focus:ring-cerulean-500",
    "red": "bg-red-600 text-white hover:bg-red-700 focus:ring-red-500",
    "gray": "bg-white text-gray-700 border border-gray-300 hover:bg-gray-50 focus:ring-cerulean-500 "
            "dark:bg-gray-700 dark:text-gray-200 dark:border-gray-600 dark:hover:bg-gray-600",
}
ICONBTN_BASE = ("inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-gray-200 bg-white "
                "shadow-xs transition-colors focus:outline-hidden focus:ring-2 focus:ring-offset-2 disabled:opacity-50 "
                "dark:border-gray-600 dark:bg-gray-800 dark:hover:bg-gray-700 dark:focus:ring-offset-gray-800")
ICONBTN_TONES = {
    "blau": "text-cerulean-600 hover:border-cerulean-300 hover:bg-cerulean-50 focus:ring-cerulean-500 dark:text-cerulean-400",
    "rot": "text-red-600 hover:border-red-300 hover:bg-red-50 focus:ring-red-500 dark:text-red-400",
    "grau": "text-gray-600 hover:border-gray-300 hover:bg-gray-50 focus:ring-cerulean-500 dark:text-gray-300",
}
FIELD_OK = "border-gray-300 dark:border-gray-700 focus:border-cerulean-500 focus:ring-cerulean-500"
FIELD_BAD = "border-red-500 dark:border-red-500 focus:border-red-500 focus:ring-red-500"
SELECT_OK = "border-gray-300 dark:border-gray-700 focus:border-cerulean-500 dark:focus:border-cerulean-500 focus:ring-cerulean-500"
ERROR_SVG = ('<svg class="mt-0.5 h-3.5 w-3.5 shrink-0" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" '
             'fill="currentColor" aria-hidden="true"><path fill-rule="evenodd" d="M18 10A8 8 0 11 2 10a8 8 0 0116 0zm-9-4a1 '
             '1 0 012 0v5a1 1 0 01-2 0V6zm1 9a1.25 1.25 0 110-2.5 1.25 1.25 0 010 2.5z" clip-rule="evenodd" /></svg>')
MODAL_WIDTH = {"md": "sm:max-w-lg", "lg": "sm:max-w-2xl", "xl": "sm:max-w-3xl", "2xl": "sm:max-w-4xl"}

ATTR_RX = re.compile(r'([:@\w.-]+)(?:="([^"]*)")?')
MACRO_RX = re.compile(r"\{%\s*(\w+)(.*?)%\}", re.S)


class Macros:
    """Expands {% name attr="…" … %} in the page templates once at start."""

    def __init__(self, icons: Icons, pages: str):
        self.icons = icons
        self.pages = pages
        self._ids = 0
        self._modal = ""

    def expand(self, text: str) -> str:
        def one(m):
            name, raw = m.group(1), m.group(2)
            # a bare name is a flag (True)
            attrs = {a.group(1): (True if a.group(2) is None else a.group(2)) for a in ATTR_RX.finditer(raw)}
            fn = getattr(self, "m_" + name, None)
            if fn is None:
                raise ValueError(f"unknown macro {name!r}")
            return fn(attrs)
        return MACRO_RX.sub(one, text)

    @staticmethod
    def _rest(attrs: dict, known: set) -> str:
        """Pass every other attribute through (x-on:click, :disabled, data-* …)."""
        out = []
        for k, v in attrs.items():
            if k in known:
                continue
            out.append(f" {k}" if v is True else f' {k}="{v}"')
        return "".join(out)

    def _id(self, prefix: str) -> str:
        self._ids += 1
        return f"{prefix}-{self._ids}"

    # icons and buttons
    def m_icon(self, a):
        return self.icons.svg(a["name"], a.get("class", ""), a.get("sw", "1.5"),
                              self._rest(a, {"name", "class", "sw"}))

    def m_button(self, a):
        cls = f"{BTN_BASE} {BTN_SIZES[a.get('size', 'md')]} {BTN_COLORS[a.get('color', 'blue')]} {a.get('class', '')}"
        return f'<button type="{a.get("type", "button")}" class="{cls.strip()}"{self._rest(a, {"size", "color", "class", "type"})}>'

    def m_iconbtn(self, a):
        """x-input.symbolknopf: title is the tooltip and the aria-label (or :title, an expression)."""
        cls = f"{ICONBTN_BASE} {ICONBTN_TONES[a.get('tone', 'grau')]} {a.get('class', '')}".strip()
        if ":title" in a:
            name = f' :data-tip="{a[":title"]}" :aria-label="{a[":title"]}"'
        else:
            name = f' data-tip="{a["title"]}" aria-label="{a["title"]}"'
        return f'<button type="button"{name} class="{cls}"{self._rest(a, {"tone", "class", "title", ":title"})}>'

    def m_switch(self, a):
        """x-proxy.switch: on = expression, label = expression (string)."""
        on = a["on"]
        return (f'<button type="button" role="switch" :aria-checked="({on}) ? \'true\' : \'false\'" :aria-label="{a["label"]}" '
                f'class="relative inline-flex h-6 w-11 shrink-0 items-center rounded-md p-[3px] transition-colors '
                f'focus:outline-hidden focus:ring-2 focus:ring-cerulean-500 focus:ring-offset-2 dark:focus:ring-offset-gray-800" '
                f':class="({on}) ? \'bg-cerulean-600\' : \'bg-gray-300 dark:bg-gray-600\'"{self._rest(a, {"on", "label"})}>'
                f'<span class="inline-block size-4.5 rounded-sm bg-white transition-transform" '
                f':class="({on}) ? \'translate-x-5\' : \'translate-x-0\'"></span></button>')

    # form fields
    def m_label(self, a):
        star = '<span class="ml-0.5 text-red-500" aria-hidden="true">*</span>' if a.get("required") else ""
        for_ = f' for="{a["for"]}"' if "for" in a else (f' :for="{a[":for"]}"' if ":for" in a else "")
        return (f'<div class="flex min-h-5 items-center justify-between gap-2"><label class="block font-medium text-sm '
                f'text-gray-900 dark:text-gray-100"{for_}>{a["text"]}{star}</label></div>')

    def m_help(self, a):
        if ":text" in a:
            return f'<span class="mt-1 block text-xs text-gray-500 dark:text-gray-400" x-show="{a[":text"]}" x-text="{a[":text"]}"></span>'
        return f'<span class="mt-1 block text-xs text-gray-500 dark:text-gray-400">{a["text"]}</span>'

    def m_error(self, a):
        """x-input.fehler for one field of the page's errors (field = a JS string expression or a name)."""
        key = a[":field"] if ":field" in a else "'" + a["field"] + "'"
        cls = a.get("class", "mt-1.5")
        return (f'<p role="status" aria-live="polite" x-show="errors[{key}]" x-cloak '
                f'class="flex items-start gap-1.5 text-xs text-red-600 dark:text-red-400 {cls}">{ERROR_SVG}'
                f'<span class="flex flex-col gap-0.5"><span x-text="errors[{key}]"></span></span></p>')

    def _field_class(self, a, base, ok=FIELD_OK):
        key = a[":field"] if ":field" in a else ("'" + a["field"] + "'" if "field" in a else None)
        if key is None:
            return f' class="{base} {ok} {a.get("class", "")}"'.replace("  ", " "), ""
        return (f' class="{base} {a.get("class", "")}" :class="errors[{key}] ? \'{FIELD_BAD}\' : \'{ok}\'"',
                f' :aria-invalid="errors[{key}] ? \'true\' : null"')

    def m_text(self, a):
        """x-input.text bound with x-model (model) or write-only (secret = key for secrets())."""
        cls, inv = self._field_class(a, "rounded-lg shadow-xs dark:bg-gray-700 dark:text-gray-100 disabled:opacity-60")
        model = f' x-model="{a["model"]}"' if "model" in a else ""
        typ = a.get("type", "text")
        return f'<input type="{typ}"{model}{cls}{inv}{self._rest(a, {"model", "class", "field", ":field", "type"})}>'

    def m_select(self, a):
        """Opening <select> of x-input.select; the options and </select> follow in the page."""
        cls, inv = self._field_class(a, "w-full rounded-lg border bg-white px-3 py-2 text-base shadow-xs dark:bg-gray-700 "
                                        "text-gray-900 dark:text-gray-100 disabled:opacity-60", SELECT_OK)
        model = f' x-model="{a["model"]}"' if "model" in a else ""
        return f'<select{model}{cls}{inv}{self._rest(a, {"model", "class", "field", ":field"})}>'

    def m_textarea(self, a):
        cls, inv = self._field_class(a, "w-full min-w-0 resize-y font-mono text-xs leading-relaxed rounded-lg shadow-xs "
                                        "dark:bg-gray-700 dark:text-gray-100")
        model = f' x-model="{a["model"]}"' if "model" in a else ""
        return (f'<textarea rows="{a.get("rows", "3")}" spellcheck="false"{model}{cls}{inv}'
                f'{self._rest(a, {"model", "class", "field", ":field", "rows"})}></textarea>')

    def m_checkbox(self, a):
        hint = ""
        if "help" in a:
            hint = f'<span class="block text-xs text-gray-500 dark:text-gray-400">{a["help"]}</span>'
        label = f'<span x-text="{a[":label"]}"></span>' if ":label" in a else a.get("label", "")
        return (f'<label class="mt-1 inline-flex items-start gap-2"><input type="checkbox" x-model="{a["model"]}" '
                f'class="mt-0.5 rounded border-gray-300 text-cerulean-600 focus:ring-cerulean-500 dark:border-gray-600 '
                f'dark:bg-gray-700"{self._rest(a, {"model", "label", ":label", "help"})}><span class="text-sm text-gray-700 '
                f'dark:text-gray-300">{label}{hint}</span></label>')

    def m_combobox(self, a):
        """x-input.combobox (Alpine "combobox" of the kit) bound with x-model; options = JS expression of
        [{value, label, hint?, group?}]."""
        cid = self._id("cb")
        multiple = bool(a.get("multiple"))
        search = bool(a.get("search"))
        cfg = {"id": cid, "multiple": multiple, "search": search, "placeholder": a.get("placeholder", "Auswählen …"),
               "many": a.get("many", "ausgewählt")}
        cfg_attr = esc(json.dumps(cfg, ensure_ascii=False))
        label = a["label"]
        reset = ""
        if "reset" in a:
            show = f' x-show="{a["reset-if"]}"' if "reset-if" in a else ""
            reset = (f'<button type="button" x-on:click="clear()" tabindex="-1"{show} class="border-b border-gray-100 '
                     f'px-3 py-2 text-left text-cerulean-700 hover:bg-gray-50 max-sm:py-3 dark:border-gray-700 '
                     f'dark:text-cerulean-300 dark:hover:bg-gray-700">{a["reset"]}</button>')
        search_html = ""
        if search:
            search_html = (
                f'<div class="border-b border-gray-100 p-2 dark:border-gray-700"><input x-ref="search" type="text" '
                f'x-model="query" x-on:input="active = 0; reveal()" x-on:keydown="key($event)" autocomplete="off" '
                f'role="combobox" aria-autocomplete="list" aria-expanded="true" aria-controls="{cid}-list" '
                f':aria-activedescendant="items.length ? optId(active) : null" aria-label="{label} durchsuchen" '
                f'placeholder="Suchen …" class="w-full rounded-md border border-gray-300 bg-white px-2.5 py-2 text-sm '
                f'text-gray-900 focus:border-cerulean-500 focus:outline-hidden focus:ring-2 focus:ring-cerulean-500/40 '
                f'max-sm:py-2.5 dark:border-gray-600 dark:bg-gray-900 dark:text-gray-100"></div>')
        if multiple:
            mark = ('<span class="flex h-4 w-4 shrink-0 items-center justify-center rounded border" '
                    ':class="isSelected(o.value) ? \'border-cerulean-600 bg-cerulean-600 text-white\' : '
                    '\'border-gray-300 dark:border-gray-500\'">'
                    + self.icons.svg("check", "h-3 w-3", "3", ' x-show="isSelected(o.value)"') + '</span>')
        else:
            mark = self.icons.svg("check", "h-4 w-4 shrink-0 text-cerulean-600 dark:text-cerulean-400", "2.5",
                                  ' :class="! isSelected(o.value) && \'invisible\'"')
        multi = ' aria-multiselectable="true"' if multiple else ""
        chevron = self.icons.svg("chevron-down", "h-4 w-4 shrink-0 text-gray-400 transition-transform", "2",
                                 " :class=\"open && 'rotate-180'\"")
        return (
            f'<div class="group/combobox relative {a.get("class", "")}" x-data="combobox({cfg_attr})" x-modelable="value" '
            f'x-model="{a["model"]}" :data-options="JSON.stringify({a["options"]})" data-options="[]" data-combobox '
            f'x-on:click.outside="close(false)" x-on:resize.window="place()" x-on:scroll.window.capture="place()"'
            f'{self._rest(a, {"class", "model", "options", "label", "placeholder", "reset", "reset-if", "multiple", "search", "many"})}>'
            f'<div><button type="button" x-ref="trigger" role="combobox" aria-haspopup="listbox" aria-controls="{cid}-list" '
            f'aria-label="{label}" :aria-expanded="open.toString()" x-on:click="toggle()" x-on:keydown="key($event)" '
            f'class="flex w-full min-w-0 items-center justify-between gap-2 rounded-lg border border-gray-300 bg-white px-3 '
            f'py-2 text-left text-sm shadow-xs focus:border-cerulean-500 focus:outline-hidden focus:ring-2 '
            f'focus:ring-cerulean-500/40 dark:border-gray-700 dark:bg-gray-800">'
            f'<span class="truncate" :class="empty ? \'text-gray-500 dark:text-gray-400\' : \'text-gray-900 dark:text-gray-100\'" '
            f'x-text="display">{esc(cfg["placeholder"])}</span>{chevron}</button>'
            f'<div x-ref="menu" x-show="open" x-cloak :style="style" x-transition.opacity.duration.100ms class="fixed z-50 '
            f'flex flex-col overflow-hidden rounded-lg border border-gray-200 bg-white text-sm shadow-xl dark:border-gray-700 '
            f'dark:bg-gray-800">{search_html}{reset}'
            f'<ul id="{cid}-list" role="listbox" aria-label="{label}"{multi} tabindex="-1" class="min-h-0 flex-1 '
            f'overflow-y-auto py-1"><template x-for="(o, i) in items" :key="o.value"><li role="presentation">'
            f'<div x-show="o.head" x-text="o.head" aria-hidden="true" class="px-3 pt-2 pb-1 text-[11px] font-semibold '
            f'uppercase tracking-wide text-gray-500 dark:text-gray-400"></div>'
            f'<div role="option" :id="optId(i)" :aria-selected="isSelected(o.value).toString()" x-on:click="choose(o)" '
            f'x-on:mousemove="active = i" class="flex cursor-pointer items-center gap-2 px-3 py-2 max-sm:py-3" '
            f':class="active === i ? \'bg-cerulean-50 text-cerulean-900 dark:bg-gray-700 dark:text-white\' : '
            f'\'text-gray-800 dark:text-gray-100\'">{mark}'
            f'<span class="min-w-0 flex-1 truncate"><template x-for="p in parts(o.label)"><span :class="p.m && '
            f'\'rounded-sm bg-amber-100 font-semibold text-gray-900 dark:bg-amber-500/30 dark:text-white\'" x-text="p.t">'
            f'</span></template></span><span x-show="o.hint" x-text="o.hint" class="shrink-0 text-xs tabular-nums '
            f'text-gray-500 dark:text-gray-400"></span></div></li></template>'
            f'<li x-show="items.length === 0" role="presentation" class="px-3 py-3 text-gray-500 dark:text-gray-400">'
            f'Keine Treffer</li></ul></div></div></div>')

    # page structure
    def m_header(self, a):
        """x-page-header up to the actions; close with {% endheader %}."""
        if ":sub" in a:
            sub = f'<div class="mt-0.5 text-sm text-gray-500 dark:text-gray-400" x-text="{a[":sub"]}"></div>'
        elif "sub" in a:
            sub = f'<div class="mt-0.5 text-sm text-gray-500 dark:text-gray-400">{a["sub"]}</div>'
        else:
            sub = ""
        return (f'<div class="flex flex-wrap w-full items-center justify-between gap-3 px-3 pt-4 pb-1">'
                f'<div class="flex min-w-0 flex-col"><h1 class="flex flex-wrap items-center gap-3 text-2xl font-CoconPro '
                f'text-gray-900 dark:text-gray-100">{a["title"]}</h1>{sub}</div>'
                f'<div class="flex flex-wrap items-center gap-2 sm:gap-3">')

    def m_endheader(self, a):
        return "</div></div>"

    def m_callout(self, a):
        """x-callout up to the text; close with {% endcallout %} (actions: {% calloutactions %} between)."""
        tones = {
            "blau": ("rounded-xl border border-cerulean-200 bg-cerulean-50 hover:border-cerulean-400 "
                     "dark:bg-cerulean-900/10 dark:border-cerulean-800 dark:hover:border-cerulean-600",
                     "text-cerulean-900 dark:text-cerulean-200", "text-cerulean-700 dark:text-cerulean-400"),
            "gelb": ("rounded-xl border border-amber-300 bg-amber-50 dark:border-amber-700/60 dark:bg-amber-900/20",
                     "text-amber-900 dark:text-amber-200", "text-amber-800 dark:text-amber-300"),
        }
        frame, head, text = tones[a.get("tone", "blau")]
        title = (f'<div class="font-DINPro-bold {head}" x-text="{a[":title"]}"></div>' if ":title" in a
                 else f'<div class="font-DINPro-bold {head}">{a["title"]}</div>')
        return (f'<div class="flex flex-wrap items-center justify-between gap-3 p-4 shadow-xs transition {frame} '
                f'{a.get("class", "")}"{self._rest(a, {"tone", "title", ":title", "class"})}><div class="min-w-0 flex-1">{title}'
                f'<div class="text-sm {text}">')

    def m_calloutactions(self, a):
        return '</div></div><div class="flex shrink-0 items-center gap-2">'

    def m_endcallout(self, a):
        return "</div></div>"

    def m_kv(self, a):
        """x-kv: value = JS expression (empty shows —)."""
        mono = " font-mono text-[13px]" if a.get("mono") else ""
        v = a["value"]
        return (f'<tr class="border-b border-gray-100 last:border-0 dark:border-gray-700/50"><td class="py-1.5 pr-6 align-top '
                f'text-gray-500 dark:text-gray-400 whitespace-nowrap">{a["label"]}</td><td class="py-1.5 wrap-anywhere '
                f'text-gray-900 dark:text-gray-100{mono}"><span x-show="({v}) !== null && ({v}) !== undefined && ({v}) !== \'\'" '
                f'x-text="{v}"></span><span x-show="({v}) === null || ({v}) === undefined || ({v}) === \'\'" '
                f'class="text-gray-500 dark:text-gray-400">—</span></td></tr>')

    def m_empty(self, a):
        """x-emptystate; message = JS expression."""
        return (f'<div class="m-3 flex flex-col items-center justify-center gap-2 rounded-xl border border-dashed '
                f'border-gray-300 bg-white/50 px-6 py-12 text-center dark:border-gray-700 dark:bg-gray-800/40"'
                f'{self._rest(a, {"message"})}><svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" '
                f'stroke-width="1.3" stroke="currentColor" class="h-10 w-10 text-gray-300 dark:text-gray-600" '
                f'aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" d="M20.25 7.5l-.625 10.632a2.25 '
                f'2.25 0 01-2.247 2.118H6.622a2.25 2.25 0 01-2.247-2.118L3.75 7.5M10 11.25h4M3.375 7.5h17.25c.621 0 '
                f'1.125-.504 1.125-1.125v-1.5c0-.621-.504-1.125-1.125-1.125H3.375c-.621 0-1.125.504-1.125 1.125v1.5c0 '
                f'.621.504 1.125 1.125 1.125z" /></svg><div class="text-sm text-gray-500 dark:text-gray-400" '
                f'x-text="{a["message"]}"></div></div>')

    def m_modal(self, a):
        """x-modal: the dialog root (the single root inside <template x-if>) up to the inside of its <h2>; the title
        markup follows, then {% modalbody %} (same submit), the fields, {% modalfoot %}, {% endmodal %}.
        close: the name the dialog sends up with pk95-close."""
        self._modal = self._id("modal")
        width = MODAL_WIDTH[a.get("size", "xl")]
        close = json.dumps({"close": a.get("close", "cancel")})
        return (f'<div class="fixed inset-0 z-[55] flex items-stretch justify-center sm:items-center sm:p-4" '
                f'x-data="modal({esc(close)})" x-on:keydown.escape.prevent.stop="requestClose()" '
                f'x-on:keydown.tab="trap($event)" data-modal{self._rest(a, {"size", "close"})}>'
                f'<div class="absolute inset-0 bg-gray-900/60 transition-opacity duration-150 dark:bg-black/70" '
                f':class="shown ? \'opacity-100\' : \'opacity-0\'" x-on:click="requestClose()" aria-hidden="true"></div>'
                f'<div x-ref="panel" role="dialog" aria-modal="true" aria-labelledby="{self._modal}-title" class="relative flex '
                f'h-dvh w-full flex-col bg-white shadow-xl transition-opacity duration-150 sm:h-auto '
                f'sm:max-h-[calc(100dvh-2rem)] sm:rounded-xl sm:border sm:border-gray-200 dark:bg-gray-800 '
                f'sm:dark:border-gray-700 {width}" :class="shown ? \'opacity-100\' : \'opacity-0\'">'
                f'<div class="flex shrink-0 items-start justify-between gap-3 border-b border-gray-200 px-5 py-4 '
                f'dark:border-gray-700"><h2 id="{self._modal}-title" class="min-w-0 text-lg font-CoconPro text-gray-900 '
                f'dark:text-gray-100">')

    def m_modalbody(self, a):
        """submit: the page method the form calls with secrets() (none: a dialog to look at, only "Schließen")."""
        head = (f'</h2><button type="button" x-on:click="requestClose()" aria-label="Schließen" '
                f'data-tip="Schließen" class="-m-1.5 inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg '
                f'text-gray-500 hover:bg-gray-100 hover:text-gray-900 focus:outline-hidden focus-visible:ring-2 '
                f'focus-visible:ring-cerulean-500 max-sm:h-11 max-sm:w-11 dark:text-gray-400 dark:hover:bg-gray-700 '
                f'dark:hover:text-white">{self.icons.svg("x", "h-5 w-5", "2")}</button></div>')
        if a.get("submit"):
            head += (f'<form x-on:submit.prevent="{a["submit"]}(secrets())" class="flex min-h-0 flex-1 flex-col" novalidate>'
                     f'<div x-ref="body" class="min-h-0 flex-1 overflow-y-auto overscroll-contain px-5 py-4 '
                     f'[&>*:first-child]:mt-0" x-on:input="dirty = true" x-on:change="dirty = true">')
        else:
            head += ('<div class="flex min-h-0 flex-1 flex-col"><div x-ref="body" class="min-h-0 flex-1 overflow-y-auto '
                     'overscroll-contain px-5 py-4 [&>*:first-child]:mt-0">')
        return head

    def m_include(self, a):
        """A shared part of the pages: web/pages/_<file>.html."""
        with open(os.path.join(self.pages, "_" + a["file"] + ".html"), encoding="utf-8") as fh:
            return self.expand(fh.read())

    def m_modalactions(self, a):
        """Left part of the foot (x-modal's actions slot); close with {% endmodalactions %}."""
        return '<div class="mr-auto flex flex-wrap items-center gap-2 max-sm:w-full max-sm:justify-between">'

    def m_endmodalactions(self, a):
        return "</div>"

    def m_modalfoot(self, a):
        """End of the body, start of the foot (the actions slot may follow)."""
        return ('</div><div class="flex shrink-0 flex-wrap items-center justify-end gap-2 border-t border-gray-200 px-5 '
                'py-3 max-sm:pb-[max(0.75rem,env(safe-area-inset-bottom))] dark:border-gray-700">')

    def m_endmodal(self, a):
        gray = f"{BTN_BASE} {BTN_SIZES['md']} {BTN_COLORS['gray']} max-sm:min-h-11"
        blue = f"{BTN_BASE} {BTN_SIZES['md']} {BTN_COLORS['blue']} max-sm:min-h-11"
        if a.get("form"):
            save = (f'<span x-text="{a[":save"]}"></span>' if ":save" in a else a.get("save", "Speichern"))
            return (f'<button type="button" class="{gray}" x-on:click="requestClose()">Abbrechen</button>'
                    f'<button type="submit" class="{blue}" :disabled="saving">{save}</button></div></form></div></div>')
        return (f'<button type="button" class="{gray}" x-on:click="requestClose()">Schließen</button>'
                f'</div></div></div></div>')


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




def body_limit(path: str) -> int:
    """Largest body httpapi reads for a path of the interface."""
    return MAX_JSON if path.startswith(("/login/passkey", "/account/")) else MAX_FORM


def _inner(text: str, start: str, end: str) -> str:
    """The text between the marker comments <!-- start … --> and <!-- end --> (markers excluded)."""
    i = text.index("-->", text.index("<!-- " + start)) + 3
    return text[i:text.index("<!-- " + end + " -->", i)]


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
        self.icons = Icons(os.path.join(web, "ui", "icons.json"))
        self.static = Static(os.path.join(web, "ui"), "/ui/")
        self.static.files.update(Static(os.path.join(web, "static"), "/static/").files)
        with open(os.path.join(web, "templates", "login.html"), encoding="utf-8") as fh:
            login = demo_block(fh.read(), demo)
        self._login = fill(login, {"__APP_ID__": APP_ID, "__APP_NAME__": APP_NAME, "__VERSION__": esc(version),
                                   "__APP_TAGLINE__": esc(TAGLINE)})
        self._pages = self._build_pages(web)

    # templates

    def _nav(self, current: str | None) -> str:
        items = []
        for key, label, icon, _title in PAGES:
            if key == current:
                cls = "bg-cerulean-50 text-cerulean-700 dark:bg-gray-700 dark:text-cerulean-400"
                icls = "w-5 h-5 text-cerulean-600 dark:text-cerulean-500"
                aria = ' aria-current="page"'
            else:
                cls = ("text-gray-700 hover:bg-gray-100 hover:text-cerulean-700 dark:text-gray-200 "
                       "dark:hover:bg-gray-700/50 dark:hover:text-cerulean-400")
                icls = ("w-5 h-5 text-gray-400 group-hover:text-cerulean-600 dark:text-gray-500 "
                        "dark:group-hover:text-cerulean-500")
                aria = ""
            items.append(
                f'<li><a href="/{key}"{aria} class="group flex items-center w-full rounded-lg font-medium '
                f'transition-colors p-2 text-sm/normal {cls}">'
                + self.icons.svg(icon, "shrink-0 transition-colors " + icls)
                + f'<span class="flex-1 text-left truncate ml-3">{esc(label)}</span></a></li>')
        return "\n".join(items)

    def _page(self, layout: str, current: str | None, content: str, title: str) -> str:
        text = _region(layout, "PK95:NAV", "/PK95:NAV", self._nav(current))
        text = _region(text, "PK95:CONTENT", "/PK95:CONTENT", content)
        return fill(text, {"__APP_ID__": APP_ID, "__APP_NAME__": APP_NAME, "__VERSION__": esc(self.version),
                           "__TITLE__": esc(title)})

    def _build_pages(self, web: str) -> dict[str, str]:
        with open(os.path.join(web, "templates", "layout.html"), encoding="utf-8") as fh:
            layout = demo_block(fh.read(), self.demo)
        layout = layout.replace("<!-- PK95:HEAD (the app's own scripts, before pk95.js) -->",
                                '<script src="/static/app.js" defer></script>')
        macros = Macros(self.icons, os.path.join(web, "pages"))
        pages = {}
        for key, _label, _icon, title in PAGES:
            with open(os.path.join(web, "pages", key + ".html"), encoding="utf-8") as fh:
                pages[key] = self._page(layout, key, macros.expand(fh.read()), title)
        # /account (user menu → "Passkeys"): the content of the kit's account.html as it is
        with open(os.path.join(web, "templates", "account.html"), encoding="utf-8") as fh:
            pages["account"] = self._page(layout, None, _inner(fh.read(), "PK95:CONTENT", "/PK95:CONTENT"), "Passkeys")
        return pages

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
        body = fill(text, {"__CSRF__": token, "__USERNAME__": esc(username), "__ERROR__": esc(error)})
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
            return self._login_page(req, 429, _too_many(wait), username)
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
            return Response(403, {"error": "Ungültiges CSRF-Token."})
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

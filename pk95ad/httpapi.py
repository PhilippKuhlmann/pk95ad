"""HTTP server: routing, bearer auth, JSON bodies and the error format of docs/api.md."""

from __future__ import annotations

import hmac
import json
import logging
import re
import socket
import threading
import time
import traceback
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from .errors import DEMO_LOCKED, ApiError

log = logging.getLogger("pk95ad.http")

MAX_BODY = 2 * 1024 * 1024
MIN_TOKEN = 32
# Time limits per connection, so clients that send nothing or trickle cannot hold the server's threads.
# They cover only receiving a request and the socket itself: a handler may run as long as it needs.
IO_TIMEOUT = 30  # seconds: any single read or write, and an idle keep-alive connection
REQUEST_DEADLINE = 60  # seconds: request line, headers and body of one request in full (bodies are at most 2 MiB)
REAP_INTERVAL = 1.0
DRAIN_LIMIT = 64 * 1024  # an unread body up to this size is read before an error answer; larger: connection closed

CORE_NOTE = """<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>PK95 AD</title>
</head>
<body style="font-family: system-ui, sans-serif; max-width: 36rem; margin: 4rem auto; padding: 0 1rem; line-height: 1.5">
<h1 style="font-size: 1.4rem">PK95 AD</h1>
<p>PK95 AD wird über PK95 Core verwaltet. Bitte öffne die Oberfläche von PK95 Core.</p>
</body>
</html>
"""


@dataclass
class Request:
    method: str
    path: str
    query: dict[str, str]
    headers: dict
    body: object = None
    params: dict[str, str] = field(default_factory=dict)

    def q(self, name: str, default: str = "") -> str:
        return self.query.get(name, default)

    def flag(self, name: str) -> bool:
        return self.query.get(name, "").lower() in ("1", "true", "yes")

    def json(self) -> dict:
        if self.body is None or self.body == [] or self.body == {}:
            return {}  # Core sends "[]" for POST routes without payload
        if not isinstance(self.body, dict):
            raise ApiError(400, "Der Inhalt muss ein JSON-Objekt sein.")
        return self.body


@dataclass
class Response:
    status: int
    body: object = None
    content_type: str = "application/json; charset=utf-8"
    headers: list = field(default_factory=list)  # extra (name, value) pairs: Set-Cookie, Location, …


@dataclass
class Route:
    method: str
    pattern: re.Pattern
    handler: object
    auth: bool = True
    session: bool = True  # an /api/* route the web interface may call with its session (ui.py)
    path: str = ""  # the template the pattern was compiled from


def compile_path(path: str) -> re.Pattern:
    out, i = [], 0
    while i < len(path):
        if path[i] != "{":
            out.append(re.escape(path[i]))
            i += 1
            continue
        depth, j = 1, i + 1
        while j < len(path) and depth:
            depth += {"{": 1, "}": -1}.get(path[j], 0)
            j += 1
        name, _, rx = path[i + 1:j - 1].partition(":")
        out.append(f"(?P<{name}>{rx or '[^/]+'})")
        i = j
    return re.compile("^" + "".join(out) + "$")


class Router:
    def __init__(self):
        self.routes: list[Route] = []
        # Demo mode: the only (method, path template) pairs that may write; every other route that is not GET is
        # locked before its handler runs, a new one too. None: the normal app, nothing is locked.
        self.writes: frozenset | None = None

    def add(self, method: str, path: str, handler, auth: bool = True, session: bool = True) -> None:
        """path uses {name} for one segment, {name:regex} for a custom pattern (braces may nest).
        session=False: only the bearer token, never the session of the web interface."""
        self.routes.append(Route(method, compile_path(path), handler, auth, session, path))

    def locked(self, route: Route) -> bool:
        return self.writes is not None and route.method != "GET" and (route.method, route.path) not in self.writes

    def match(self, method: str, path: str):
        allowed = []
        for r in self.routes:
            m = r.pattern.match(path)
            if not m:
                continue
            if r.method == method or (method == "HEAD" and r.method == "GET"):
                return r, {k: unquote(v) for k, v in m.groupdict().items()}, allowed
            allowed.append(r.method)
        return None, {}, allowed


def token_ok(header: str | None, token: str) -> bool:
    if not token or len(token) < MIN_TOKEN or not header:
        return False
    scheme, _, given = header.partition(" ")
    if scheme.lower() != "bearer":
        return False
    return hmac.compare_digest(given.strip().encode("utf-8"), token.encode("utf-8"))


def make_handler(router: Router, token: str, core_mode: bool, ui=None):
    """ui: the web interface (ui.Ui) when PK95_UI_PASSWORD(_HASH) is set, else None: then nothing of it exists."""

    class Handler(BaseHTTPRequestHandler):
        server_version = "pk95ad"
        sys_version = ""
        protocol_version = "HTTP/1.1"
        timeout = IO_TIMEOUT

        def handle_one_request(self):
            # Until the request has arrived in full (see _received), the server closes the connection at the
            # deadline; afterwards the handler and the answer are bound only by the IO timeout.
            self.server.watch(self.connection)
            try:
                super().handle_one_request()
            finally:
                self.server.unwatch(self.connection)

        def _received(self) -> None:
            self.server.unwatch(self.connection)

        def log_message(self, fmt, *args):  # noqa: N802 - stdlib name
            log.debug("%s %s", self.address_string(), fmt % args)

        def _send(self, resp: Response) -> None:
            if resp.status == 204 or resp.body is None:
                data = b""
            elif isinstance(resp.body, (bytes, str)):
                data = resp.body.encode("utf-8") if isinstance(resp.body, str) else resp.body
            else:
                data = json.dumps(resp.body, ensure_ascii=False).encode("utf-8")
            self.send_response(resp.status)
            if resp.status != 204:
                self.send_header("Content-Type", resp.content_type)
                self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for name, value in resp.headers:
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD" and resp.status != 204:
                self.wfile.write(data)

        def _error(self, status: int, message: str, fields=None) -> None:
            self._send(Response(status, ApiError(status, message, fields).body()))

        def _handle(self) -> None:
            url = urlsplit(self.path)
            path = url.path or "/"
            query = {k: v[-1] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
            method = self.command

            if ui is not None and ui.owns(path):
                self._ui(method, path, query)
                return

            if path == "/" and method in ("GET", "HEAD"):
                if core_mode:
                    self._send(Response(200, CORE_NOTE, "text/html; charset=utf-8"))
                else:
                    self._send(Response(200, {"name": "PK95 AD", "api": "/api", "docs": "docs/api.md"}))
                return

            route, params, allowed = router.match(method, path)
            if route is None:
                self._drain()
                if ui is not None and self._wants_page(method, path):
                    self._send(ui.error_page(404))
                    return
                if allowed:
                    self.send_response(405)
                    body = json.dumps({"error": "Methode nicht erlaubt."}, ensure_ascii=False).encode()
                    self.send_header("Allow", ", ".join(sorted(set(allowed))))
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self._error(404, "Nicht gefunden.")
                return

            if route.auth and not token_ok(self.headers.get("Authorization"), token):
                # the web interface: its session plus the CSRF token in X-CSRF-Token, only for /api/* routes
                via_ui = (ui.api_auth(self.headers) if ui is not None and route.session
                          and path.startswith("/api/") and not self.headers.get("Authorization") else None)
                if via_ui != "ok":
                    self._drain()
                    if via_ui == "csrf":
                        self._error(403, "Ungültiges CSRF-Token.")
                    else:
                        self._error(401, "Nicht angemeldet.")
                    return

            if router.locked(route):  # the demo is read-only; before the body is looked at
                self._drain()
                if self.headers.get("Transfer-Encoding"):
                    self.close_connection = True  # a chunked body was not read
                self._error(403, DEMO_LOCKED)
                return

            body = None
            if method in ("POST", "PUT", "DELETE", "PATCH"):
                ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
                length = self.headers.get("Content-Length")
                has_body = bool(self.headers.get("Transfer-Encoding")) or (
                    bool(length) and length.isdigit() and int(length) > 0)
                # A request without a body needs no Content-Type (DELETE from Core); with a body it must be JSON.
                if has_body and ctype != "application/json":
                    self._drain()
                    self._error(415, "Bitte Content-Type: application/json senden.")
                    return
                if self.headers.get("Transfer-Encoding"):
                    self._error(411, "Bitte Content-Length senden.")
                    self.close_connection = True
                    return
                n = int(length) if length and length.isdigit() else 0
                if n > MAX_BODY:
                    self._error(413, "Die Anfrage ist zu groß (höchstens 2 MiB).")
                    self.close_connection = True
                    return
                raw = self.rfile.read(n) if n else b""
                if len(raw) < n:
                    self.close_connection = True
                    return
                if raw.strip():
                    try:
                        body = json.loads(raw.decode("utf-8"))
                    except (ValueError, UnicodeDecodeError):
                        self._error(400, "Ungültiges JSON.")
                        return
            else:
                self._drain()

            self._received()
            req = Request(method, path, query, self.headers, body, params)
            try:
                resp = route.handler(req)
            except ApiError as exc:
                self._send(Response(exc.status, exc.body()))
                return
            except Exception:  # noqa: BLE001 - the API must answer
                log.error("internal error on %s %s\n%s", method, path, traceback.format_exc())
                self._error(500, "Interner Fehler. Details stehen im Log von PK95 AD.")
                return
            if not isinstance(resp, Response):
                resp = Response(200, resp)
            self._send(resp)

        def _ui(self, method: str, path: str, query: dict) -> None:
            """Login, logout, pages, passkeys and static files of the web interface; bodies of at most 16 KiB (forms)
            or 64 KiB (passkey and /account JSON)."""
            from .ui import UiRequest, body_limit  # only with the interface switched on
            body = b""
            if method in ("POST", "PUT", "DELETE", "PATCH"):
                length = self.headers.get("Content-Length")
                if self.headers.get("Transfer-Encoding") or not (length or "0").isdigit():
                    self._error(411, "Bitte Content-Length senden.")
                    self.close_connection = True
                    return
                n = int(length or 0)
                if n > body_limit(path):
                    self._error(413, "Die Anfrage ist zu groß.")
                    self.close_connection = True
                    return
                body = self.rfile.read(n) if n else b""
                if len(body) < n:
                    self.close_connection = True
                    return
            else:
                self._drain()
            self._received()
            try:
                resp = ui.handle(UiRequest(method, path, query, self.headers, self.client_address[0], body))
            except Exception:  # noqa: BLE001 - the interface must answer
                log.error("internal error on %s %s\n%s", method, path, traceback.format_exc())
                if self._wants_page(method, path):
                    self._send(ui.error_page(500))
                else:
                    self._error(500, "Interner Fehler. Details stehen im Log von PK95 AD.")
                return
            self._send(resp)

        def _wants_page(self, method: str, path: str) -> bool:
            """A browser opening a page of the interface: it gets an error page; /api and /core keep JSON."""
            return (method in ("GET", "HEAD", "POST") and not path.startswith(("/api/", "/core/"))
                    and path not in ("/api", "/core") and "text/html" in (self.headers.get("Accept") or ""))

        def _drain(self) -> None:
            """Skip a body nobody reads (error answers, GET). A large one is not waited for: the connection closes."""
            length = self.headers.get("Content-Length")
            if length and length.isdigit():
                n = int(length)
                if n > DRAIN_LIMIT:
                    self.close_connection = True
                    return
                if len(self.rfile.read(n)) < n:
                    self.close_connection = True

        def do_GET(self):  # noqa: N802
            self._handle()

        do_HEAD = do_GET
        do_POST = do_GET
        do_PUT = do_GET
        do_DELETE = do_GET
        do_PATCH = do_GET

    return Handler


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def handle_error(self, request, client_address) -> None:
        """A client that went away or was cut off at its deadline is no error worth a traceback."""
        import sys

        if isinstance(sys.exc_info()[1], OSError):
            log.debug("connection from %s ended: %s", client_address[0], sys.exc_info()[1])
            return
        super().handle_error(request, client_address)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._deadlines: dict[socket.socket, float] = {}
        self._deadlines_lock = threading.Lock()
        self._closed = threading.Event()
        threading.Thread(target=self._reap, name="http-deadlines", daemon=True).start()

    def watch(self, conn: socket.socket) -> None:
        with self._deadlines_lock:
            self._deadlines[conn] = time.monotonic() + REQUEST_DEADLINE

    def unwatch(self, conn: socket.socket) -> None:
        with self._deadlines_lock:
            self._deadlines.pop(conn, None)

    def _reap(self) -> None:
        """Close connections whose request has not arrived in full by its deadline (slow or stalled clients)."""
        while not self._closed.wait(REAP_INTERVAL):
            now = time.monotonic()
            with self._deadlines_lock:
                late = [c for c, t in self._deadlines.items() if t <= now]
                for c in late:
                    del self._deadlines[c]
            for c in late:
                try:
                    c.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def server_close(self) -> None:
        self._closed.set()
        super().server_close()


def serve(host: str, port: int, router: Router, token: str, core_mode: bool, ui=None) -> Server:
    return Server((host, port), make_handler(router, token, core_mode, ui))

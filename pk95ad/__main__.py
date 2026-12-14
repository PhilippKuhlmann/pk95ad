"""Entry point: python3 -m pk95ad"""

from __future__ import annotations

import logging
import os
import signal
import sys
import threading

from . import VERSION, config, httpapi, routes, ui
from .app import App

log = logging.getLogger("pk95ad")


def main() -> int:
    logging.basicConfig(level=logging.INFO, stream=sys.stdout,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = config.load()
    if cfg.demo_ignored:
        log.warning("PK95_DEMO is ignored under PK95 Core (PK95_CORE_MODE=1)")
    if cfg.demo:
        return run_demo(cfg)
    if cfg.core_mode and len(cfg.token) < httpapi.MIN_TOKEN:
        log.warning("PK95_CORE_TOKEN is missing or shorter than %d characters: every API call will get 401",
                    httpapi.MIN_TOKEN)
    # web interface: only with PK95_UI_PASSWORD or PK95_UI_PASSWORD_HASH (ui.py)
    try:
        web = ui.from_env(os.environ, VERSION, cfg.data_dir)
    except (ui.UiConfigError, OSError) as exc:
        log.error("web interface: %s", exc)
        return 2
    app = App(cfg)
    app.boot()
    server = httpapi.serve(cfg.listen_host, cfg.listen_port, routes.build(app), cfg.token, cfg.core_mode, web)

    _on_signals(server)
    log.info("PK95 AD %s listening on %s:%d (core mode: %s, state: %s, web interface: %s)", VERSION,
             cfg.listen_host, cfg.listen_port, cfg.core_mode, app.state(),
             (f"on, user {web.credentials.user}, passkeys {'on for ' + web.passkeys.rp_id if web.passkeys else 'off'}"
              if web else "off"))
    try:
        server.serve_forever()
    finally:
        app.shutdown()
        server.server_close()
    return 0


def _on_signals(server) -> None:
    def stop(signum, _frame):
        log.info("signal %s, shutting down", signum)
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)


def run_demo(cfg) -> int:
    """PK95_DEMO=1: the web interface and the API against the fake domain of demo.py. No Samba, no chrony, no
    network access of any kind; everything lives in a temporary directory that is removed at the end."""
    from . import demo
    running = demo.start(os.environ, VERSION)
    try:
        running.demo.start()
        server = httpapi.serve(cfg.listen_host, cfg.listen_port, running.router(), cfg.token, False, running.web)
        _on_signals(server)
        log.info("PK95 AD %s DEMO listening on %s:%d: sample data only, nothing is real; web interface user %s, "
                 "password %s; every restart starts afresh", VERSION, cfg.listen_host, cfg.listen_port, demo.USER,
                 demo.PASSWORD)
        try:
            server.serve_forever()
        finally:
            server.server_close()
    finally:
        running.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

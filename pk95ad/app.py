"""Application state: settings, Samba/chrony processes, setup, monitor."""

from __future__ import annotations

import logging
import os
import shutil
import threading

from . import VERSION, events, ntptime, resolver, smbconf, validate
from .directory import Directory
from .errors import NOT_READY, conflict, invalid
from .monitor import DbCheck, Monitor
from .provision import Setup, domain_database, load_settings, setup_unfinished
from .store import now_ms, save_json, write_text
from .supervisor import Process, probe

log = logging.getLogger("pk95ad.app")

BACKUP_RESUME_AFTER = 600.0

MANIFEST_MENU = [
    {"key": "domain", "label": "Domäne", "icon": "server"},
    {"key": "users", "label": "Benutzer", "icon": "user"},
    {"key": "groups", "label": "Gruppen", "icon": "apps"},
    {"key": "computers", "label": "Computer", "icon": "cpu"},
    {"key": "ous", "label": "Organisationseinheiten", "icon": "box"},
    {"key": "gpo", "label": "Gruppenrichtlinien", "icon": "lock"},
    {"key": "dns", "label": "DNS", "icon": "globe"},
    {"key": "scripts", "label": "Anmeldeskripte", "icon": "terminal"},
]


def manifest() -> dict:
    return {
        "id": "ad", "name": "PK95 AD", "version": VERSION, "protocol": 1, "icon": "key",
        "menu": MANIFEST_MENU, "capabilities": ["events", "backup"], "events": list(events.ALL),
    }


class App:
    def __init__(self, cfg, sender: events.Sender | None = None):
        self.cfg = cfg
        os.makedirs(cfg.data_dir, exist_ok=True)
        self.events = sender or events.Sender(cfg.core_url if cfg.core_mode else "", cfg.token)
        self.started_at = now_ms()
        self.settings = load_settings(cfg)
        self.directory = Directory(cfg, lambda: self.settings)
        self.setup = Setup(self)
        self.monitor = Monitor(self)
        self.dbcheck = DbCheck(self)
        self.samba = Process("samba", self._samba_argv, on_crash=self.monitor.samba_crashed, label="Samba")
        self.chrony = Process("chronyd", self._chrony_argv, label="chronyd", on_line=self._chrony_line)
        self.ntp_error = ""
        self.resolver_status = {"ok": False, "nameserver": "", "message": "Noch nicht geprüft."}
        self.services = {"ldap": False, "kerberos": False, "smb": False, "dns": False}
        self._backup_timer: threading.Timer | None = None
        self._lock = threading.Lock()

    # state ----------------------------------------------------------------------------------------------

    def state(self) -> str:
        if self.setup.running:
            return "provisioning"
        if domain_database(self.cfg):
            # A database with the mark of an unfinished setup is ours to remove; one without it is a domain.
            # Without valid settings that domain cannot run, and the wizard must not offer to replace it.
            if self.settings and not setup_unfinished(self.cfg):
                return "ready"
            return "failed"
        if self.setup.state == "failed":
            return "failed"
        return "unconfigured"

    def existing_domain(self) -> bool:
        """A finished domain whose settings are missing or unreadable: the setup must not delete it."""
        return not self.setup.running and domain_database(self.cfg) and not setup_unfinished(self.cfg) \
            and not self.settings

    def require_ready(self) -> None:
        if self.state() != "ready":
            raise conflict(NOT_READY)

    def save_settings(self, settings: dict) -> None:
        save_json(self.cfg.path("settings.json"), settings)
        self.settings = settings

    def clear_settings(self) -> None:
        try:
            os.unlink(self.cfg.path("settings.json"))
        except FileNotFoundError:
            pass
        self.settings = None

    # processes ------------------------------------------------------------------------------------------

    def _samba_argv(self) -> list[str]:
        return ["samba", "--foreground", "--no-process-group", "--debug-stdout", "-s", self.cfg.smb_conf]

    def _chrony_argv(self) -> list[str]:
        return ["chronyd", "-d", "-x", "-u", "root", "-f", self.cfg.chrony_conf]

    def _write_hosts_entry(self, path: str = "/etc/hosts") -> None:
        """The DC resolves its own FQDN without DNS: Samba's DNS is on port 5300, and the system resolver
        (PK95 DNS on 53) may not forward the realm yet. Docker gives every container its own /etc/hosts."""
        try:
            text = open(path, encoding="utf-8").read()
        except OSError as exc:
            log.warning("cannot read %s: %s", path, exc)
            return
        new = smbconf.hosts_with_dc(text, self.settings)
        if new != text:
            try:
                with open(path, "w", encoding="utf-8") as fh:  # in place: /etc/hosts is a bind mount
                    fh.write(new)
            except OSError as exc:
                log.warning("cannot write %s: %s", path, exc)

    def _chrony_line(self, line: str) -> None:
        """chrony keeps running when it cannot bind port 123; spot that in its log."""
        # Only the NTP socket on the DC address counts; chrony listens nowhere else since 1.5.1.
        low = line.lower()
        if ("ntp socket" in low or ":123" in low) and (
                "could not open" in low or "address already in use" in low or "could not bind" in low):
            self.ntp_error = "NTP nicht verfügbar: Port 123/udp ist auf der Adresse des DC belegt."

    def _ntp_addresses(self) -> tuple[str, str]:
        s = self.settings or {}
        return s.get("host_ip", ""), s.get("host_ipv6", "")

    def ntp_info(self) -> dict:
        """Status of signed NTP for domain members. Never blocks Samba."""
        if not self.cfg.ntp:
            return {"running": False, "available": False, "message": "NTP ist abgeschaltet (PK95AD_NTP=0)."}
        running = self.chrony.running()
        if self.ntp_error:
            message = self.ntp_error
        elif not running and self.state() == "ready" and self.cfg.manage_processes:
            message = "NTP nicht verfügbar: chronyd läuft nicht" + (
                f" ({self.chrony.last_exit})." if self.chrony.last_exit else ".")
        else:
            message = ""
        return {"running": running, "available": running and not self.ntp_error, "message": message}

    def ntp_servers(self) -> list[str]:
        s = self.settings or {}
        return list(s["ntp_servers"]) if isinstance(s.get("ntp_servers"), list) else list(ntptime.DEFAULT_SERVERS)

    def time_info(self) -> dict:
        running = self.cfg.ntp and self.chrony.running()
        running_for = max(0.0, (now_ms() - self.chrony.since) / 1000) if running else 0.0
        return ntptime.time_info(self.ntp_servers(), running, running_for, self.ntp_info())

    def ntp_status(self) -> dict:
        """ntp object of /api/status and /api/domain: serving state plus the compact time."""
        return {**self.ntp_info(), "time": ntptime.compact(self.time_info())}

    def set_ntp_servers(self, body: dict) -> None:
        """PUT /api/time: save, rewrite chrony.conf, restart only chronyd (Samba stays up)."""
        self.require_ready()
        servers = ntptime.check_servers(body)
        with self._lock:
            settings = dict(self.settings)
            settings["ntp_servers"] = servers
            self.save_settings(settings)
            if self.cfg.ntp:
                write_text(self.cfg.chrony_conf, smbconf.chrony(self.cfg, servers, *self._ntp_addresses()))
                if self.cfg.manage_processes:
                    self.chrony.stop(timeout=10)
                    self.ntp_error = ""
                    self.chrony.start()

    def prepare_runtime(self) -> None:
        """smb.conf, krb5.conf and chrony.conf from the settings (on every start)."""
        if not self.settings:
            return
        write_text(self.cfg.smb_conf, smbconf.render(self.settings, self.cfg))
        if self.cfg.manage_processes:
            self._write_hosts_entry()
        krb = os.path.join(self.cfg.samba_dir, "private", "krb5.conf")
        if os.path.exists(krb):
            try:
                shutil.copyfile(krb, self.cfg.krb5_conf)
            except OSError as exc:
                log.warning("cannot copy krb5.conf: %s", exc)
        signd = os.path.join(self.cfg.samba_dir, "ntp_signd")
        try:
            os.makedirs(signd, exist_ok=True)
            os.chmod(signd, 0o750)
        except OSError as exc:
            log.warning("cannot prepare %s: %s", signd, exc)
        if self.cfg.ntp:
            write_text(self.cfg.chrony_conf, smbconf.chrony(self.cfg, self.ntp_servers(), *self._ntp_addresses()))
            if self.cfg.manage_processes:
                os.makedirs("/run/chrony", exist_ok=True)
                # chronyd only opens its command socket in a private directory ("Wrong permissions on
                # /run/chrony" otherwise); with cmdport 0 chronyc has no other way in.
                os.chmod("/run/chrony", 0o750)

    def start_services(self) -> None:
        if not self.cfg.manage_processes or self.state() != "ready":
            return
        self.prepare_runtime()
        self.samba.start()
        if self.cfg.ntp:
            self.ntp_error = ""
            self.chrony.start()  # failures only show in ntp_info(), Samba does not depend on it
        self.check_resolver()

    def check_resolver(self) -> None:
        """Resolve through PK95 DNS once it forwards the realm (also from the monitor every 30 s)."""
        if not self.cfg.manage_processes or self.state() != "ready" or not self.settings:
            return
        try:
            self.resolver_status = resolver.ensure(self.settings["realm"])
        except Exception as exc:  # noqa: BLE001 - informational, must not stop the start
            log.warning("resolver check failed: %s", exc)
            self.resolver_status = {"ok": False, "nameserver": "", "message": f"Prüfung fehlgeschlagen: {exc}"}

    def stop_services(self) -> None:
        self.chrony.stop(timeout=10)
        self.samba.stop(timeout=30)

    def probe(self) -> dict:
        s = self.settings or {}
        self.services = probe(s.get("host_ip", ""), self.cfg.dns_port)
        return self.services

    def update_forwarder(self, body: dict) -> None:
        self.require_ready()
        fwd, err = validate.forwarder(body.get("dns_forwarder"))
        if err:
            raise invalid({"dns_forwarder": err})
        with self._lock:
            settings = dict(self.settings)
            settings["dns_forwarder"] = fwd
            self.save_settings(settings)
            self.prepare_runtime()
            if self.cfg.manage_processes and self.samba.state != "backup":
                self.samba.stop(timeout=30)
                self.samba.start()

    # backup ---------------------------------------------------------------------------------------------

    def backup_prepare(self) -> None:
        if self.state() != "ready" or not self.cfg.manage_processes:
            return
        with self.directory._lock:  # no API transaction may be open while Samba stops
            self.directory.close()
            self.samba.stop(timeout=30, state="backup")
        if self._backup_timer:
            self._backup_timer.cancel()
        self._backup_timer = threading.Timer(BACKUP_RESUME_AFTER, self._resume_after_backup)
        self._backup_timer.daemon = True
        self._backup_timer.start()
        log.info("backup prepared: Samba stopped")

    def _resume_after_backup(self) -> None:
        if self.samba.state == "backup":
            log.warning("no container stop after backup prepare, starting Samba again")
            self.samba.start()

    # lifecycle ------------------------------------------------------------------------------------------

    def boot(self) -> None:
        self.events.start()
        if self.state() == "ready":
            self.start_services()
        self.monitor.start()

    def shutdown(self) -> None:
        self.monitor.stop()
        if self._backup_timer:
            self._backup_timer.cancel()
        self.stop_services()
        self.events.stop()

    def status(self) -> dict:
        st = self.state()
        s = self.settings if st == "ready" else None
        samba = self.samba.info()
        samba["services"] = dict(self.services)
        return {
            "version": VERSION,
            "core_mode": self.cfg.core_mode,
            "state": st,
            "started_at": self.started_at,
            "samba": samba,
            "ntp": self.ntp_status(),
            "domain": None if not s else {k: s.get(k, "") for k in ("realm", "netbios_domain", "hostname",
                                                                     "host_ip")},
        }

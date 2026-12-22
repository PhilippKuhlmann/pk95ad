"""The setup wizard never deletes an existing domain, and an unfinished setup can be repeated."""

import json
import logging
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from pk95ad import config, provision
from pk95ad.app import App
from pk95ad.errors import ApiError

SETTINGS = {"realm": "ad.example.com", "netbios_domain": "EXAMPLE", "hostname": "dc1", "host_ip": "192.0.2.10",
            "dns_forwarder": "127.0.0.1"}
REQUEST = {**SETTINGS, "admin_password": "Beispiel-1234"}


class SetupGuardTest(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        self.addCleanup(logging.disable, logging.NOTSET)
        r = self.root
        self.cfg = config.Config(data_dir=r + "/data", samba_dir=r + "/samba", cache_dir=r + "/cache",
                                 smb_conf=r + "/etc/smb.conf", krb5_conf=r + "/krb5.conf",
                                 chrony_conf=r + "/chrony.conf", manage_processes=False, ntp=False)
        for d in ("data", "samba/private", "samba/sysvol", "cache", "etc"):
            os.makedirs(os.path.join(r, d))
        self.sam = os.path.join(r, "samba", "private", "sam.ldb")
        for p in (mock.patch.object(provision, "host_ipv4s", lambda: ["192.0.2.10"]),
                  mock.patch.object(provision, "check_filesystem", lambda *a: None)):
            p.start()
            self.addCleanup(p.stop)

    def write(self, rel: str, text: str) -> str:
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def domain(self, settings: str | None = json.dumps(SETTINGS), unfinished: bool = False) -> None:
        self.write("samba/private/sam.ldb", "DOMAIN")
        self.write("etc/smb.conf", "[global]")
        if settings is not None:
            self.write("data/settings.json", settings)
        if unfinished:
            self.write("samba/" + provision.UNFINISHED, "1")

    def app(self) -> App:
        return App(self.cfg, sender=mock.Mock())

    def run_setup(self, app: App, rc: int = 1) -> None:
        with mock.patch.object(provision.Setup, "_exec", lambda *a, **k: rc):
            app.setup.start(REQUEST)
            for _ in range(200):
                if not app.setup.running:
                    break
                time.sleep(0.02)
        self.assertFalse(app.setup.running)

    # an existing domain whose settings are gone

    def assert_refused(self, app: App) -> None:
        info = app.setup.info()
        self.assertEqual(info["state"], "failed")
        self.assertTrue(info["existing_domain"])
        self.assertIn("settings.json", info["error"])
        self.assertIn("Sicherung", info["error"])
        with mock.patch.object(provision.Setup, "_exec") as run:
            with self.assertRaises(ApiError) as ctx:
                app.setup.start(REQUEST)
            run.assert_not_called()
        self.assertEqual(ctx.exception.status, 409)
        self.assertIn("settings.json", ctx.exception.message)
        self.assertFalse(app.setup.running)
        with open(self.sam, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "DOMAIN")
        self.assertTrue(os.path.exists(self.cfg.smb_conf))

    def test_missing_settings(self):
        self.domain(settings=None)
        app = self.app()
        self.assertEqual(app.state(), "failed")
        self.assert_refused(app)
        self.assertFalse(os.path.exists(self.cfg.path("settings.json")))

    def test_unreadable_settings(self):
        for text in (json.dumps(SETTINGS)[:40], "{}", "[]", json.dumps({"realm": "ad.example.com"})):
            with self.subTest(text=text):
                self.domain(settings=text)
                app = self.app()
                self.assertIsNone(app.settings)
                self.assertEqual(app.state(), "failed")
                self.assert_refused(app)
                with open(self.cfg.path("settings.json"), encoding="utf-8") as fh:
                    self.assertEqual(fh.read(), text)  # kept for a repair

    def test_refused_after_an_old_failure_too(self):
        # setup.json of an earlier failed attempt does not make the existing domain deletable
        self.domain(settings=None)
        self.write("data/setup.json", json.dumps({"state": "failed", "error": "x"}))
        self.assert_refused(self.app())

    def test_existing_domain_is_ready(self):
        self.domain()
        app = self.app()
        self.assertEqual(app.state(), "ready")
        self.assertFalse(app.setup.info()["existing_domain"])
        with self.assertRaises(ApiError) as ctx:
            app.setup.start(REQUEST)
        self.assertEqual(ctx.exception.status, 409)

    # setups of PK95 AD that did not finish can be repeated

    def test_fresh_setup_can_fail_and_be_repeated(self):
        app = self.app()
        self.assertEqual(app.state(), "unconfigured")
        self.run_setup(app)
        self.assertEqual(app.state(), "failed")
        self.assertFalse(app.setup.info()["existing_domain"])
        self.assertTrue(os.path.exists(os.path.join(self.cfg.samba_dir, provision.UNFINISHED)))
        # samba-tool left a database behind: still ours, so the next attempt may remove it
        self.write("samba/private/sam.ldb", "HALF")
        app = self.app()
        self.assertEqual(app.state(), "failed")
        self.assertFalse(app.setup.info()["existing_domain"])
        self.run_setup(app)
        self.assertFalse(os.path.exists(self.sam))
        self.assertEqual(app.state(), "failed")

    def test_restart_during_setup(self):
        # settings are written halfway through; a restart there must not count as a finished domain
        self.domain(unfinished=True)
        self.write("data/setup.json", json.dumps({"state": "provisioning"}))
        app = self.app()
        self.assertEqual(app.state(), "failed")
        info = app.setup.info()
        self.assertFalse(info["existing_domain"])
        self.assertIn("unterbrochen", info["error"])
        with mock.patch.object(app, "start_services") as start:
            app.boot()
            app.shutdown()
        start.assert_not_called()
        self.run_setup(app)
        self.assertFalse(os.path.exists(self.sam))

    def test_unfinished_without_setup_json(self):
        self.domain(unfinished=True)
        app = self.app()
        self.assertEqual(app.state(), "failed")
        self.assertTrue(app.setup.info()["error"])
        self.assertFalse(app.setup.info()["existing_domain"])

    def test_success_removes_the_mark(self):
        app = self.app()

        def provision_ok(_self, argv, **_kw):
            if argv[:3] == ["samba-tool", "domain", "provision"]:
                self.write("samba/private/sam.ldb", "NEW")
                os.makedirs(os.path.join(self.cfg.samba_dir, "sysvol", "ad.example.com"))
            return 0

        session = mock.MagicMock()
        session.__enter__.return_value.search.return_value = [mock.Mock(dn="CN=Administrator")]
        with mock.patch.object(provision.Setup, "_exec", provision_ok), \
                mock.patch.object(app, "prepare_runtime"), mock.patch.object(app, "start_services"), \
                mock.patch.object(app, "stop_services"), \
                mock.patch.object(app.directory, "session", return_value=session), \
                mock.patch.object(provision.os, "getxattr", return_value=b"x", create=True), \
                mock.patch.object(provision.idmap, "read", return_value=(20000, 59999, 20010, [20000])), \
                mock.patch.object(provision.idmap, "evaluate", return_value={"ok": True}):
            app.setup.start(REQUEST)
            for _ in range(200):
                if not app.setup.running:
                    break
                time.sleep(0.02)
        self.assertEqual(app.setup.error, "")
        self.assertEqual(app.state(), "ready")
        self.assertFalse(os.path.exists(os.path.join(self.cfg.samba_dir, provision.UNFINISHED)))


if __name__ == "__main__":
    unittest.main()

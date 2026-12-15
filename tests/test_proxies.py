"""PK95_TRUSTED_PROXIES: whose X-Forwarded-For names the visitor, for the login limit of the web interface."""

import tempfile
import threading
import unittest

from pk95ad import demo, httpapi, ui
from tests.test_ui import PASSWORD, Client

PROXIES = "192.0.2.10, 198.51.100.0/24, 2001:db8::10"


class VisitorAddressTest(unittest.TestCase):
    def check(self, peer, forwarded, want, proxies=PROXIES):
        forwarded = [forwarded] if isinstance(forwarded, str) else forwarded
        self.assertEqual(ui.visitor_address(peer, forwarded, ui.trusted_proxies(proxies)), want)

    def test_untrusted_peer_with_a_forged_header(self):
        self.check("203.0.113.9", "198.51.100.7", "203.0.113.9")
        self.check("203.0.113.9", "192.0.2.10, 203.0.113.1", "203.0.113.9")

    def test_trusted_peer(self):
        self.check("192.0.2.10", "203.0.113.7", "203.0.113.7")
        self.check("2001:db8::10", "2001:db8:1::5", "2001:db8:1::5")

    def test_forged_left_part_behind_a_trusted_peer(self):
        self.check("192.0.2.10", "10.0.0.1, 203.0.113.7", "203.0.113.7")
        self.check("192.0.2.10", "unsinn, 203.0.113.7", "203.0.113.7")
        self.check("192.0.2.10", ["10.0.0.1", "203.0.113.7"], "203.0.113.7")  # two header lines

    def test_chain_of_trusted_proxies(self):
        self.check("192.0.2.10", "10.0.0.1, 203.0.113.7, 198.51.100.4", "203.0.113.7")
        self.check("192.0.2.10", "198.51.100.5, 198.51.100.4", "198.51.100.5")  # all trusted: the first one

    def test_missing_or_invalid_header(self):
        self.check("192.0.2.10", [], "192.0.2.10")
        for value in ("", "unknown", "203.0.113.7:4711", "203.0.113.7, ", "203.0.113.7, x, 198.51.100.4"):
            with self.subTest(value=value):
                self.check("192.0.2.10", value, "192.0.2.10")

    def test_ipv4_mapped_addresses(self):
        self.check("::ffff:192.0.2.10", "::ffff:203.0.113.7", "203.0.113.7")
        self.check("192.0.2.10", "203.0.113.7", "203.0.113.7", proxies="::ffff:192.0.2.10")
        self.check("192.0.2.10", "203.0.113.7", "203.0.113.7", proxies="::ffff:192.0.2.0/120")

    def test_invalid_entries_are_logged_and_ignored(self):
        with self.assertLogs("pk95ad.ui", "WARNING") as logs:
            nets = ui.trusted_proxies("192.0.2.10, proxy.example.com, 192.0.2.0/33,, 198.51.100.7/24")
        self.assertEqual([str(n) for n in nets], ["192.0.2.10/32", "198.51.100.0/24"])
        self.assertEqual(len(logs.output), 2)
        self.assertEqual(ui.trusted_proxies(""), ())


class LoginLimitBehindProxyTest(unittest.TestCase):
    """Over HTTP: the test client (127.0.0.1) plays the reverse proxy."""

    def client(self, proxies):
        env = {"PK95_UI_PASSWORD": PASSWORD, "PK95_TRUSTED_PROXIES": proxies}
        data = tempfile.TemporaryDirectory()
        self.addCleanup(data.cleanup)
        server = httpapi.serve("127.0.0.1", 0, httpapi.Router(), "", False, ui.from_env(env, "1.0.0", data.name))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return Client(server.server_address[1])

    def lock_out(self, client, forwarded):
        for _ in range(ui.LOGIN_FAILURES):
            resp, _data = client.login(password="falsch", extra={"X-Forwarded-For": forwarded})[:2]
            self.assertEqual(resp.status, 401)

    def status(self, client, forwarded):
        return client.login(extra={"X-Forwarded-For": forwarded})[0].status

    def test_two_visitors_do_not_lock_each_other_out(self):
        client = self.client("127.0.0.1")
        self.lock_out(client, "203.0.113.7")
        self.assertEqual(self.status(client, "203.0.113.7"), 429)
        self.assertEqual(self.status(client, "10.9.8.7, 203.0.113.7"), 429)  # a forged left part does not help
        self.assertEqual(self.status(client, "203.0.113.8"), 303)

    def test_without_the_variable_the_header_is_ignored(self):
        for proxies in ("", "192.0.2.10"):
            with self.subTest(proxies=proxies):
                client = self.client(proxies)
                self.lock_out(client, "203.0.113.7")
                self.assertEqual(self.status(client, "203.0.113.8"), 429)

    def test_demo_mode_too(self):
        running = demo.start({"PK95_TRUSTED_PROXIES": "192.0.2.10"}, "1.0.0")
        self.addCleanup(running.close)
        self.assertEqual([str(n) for n in running.web.proxies], ["192.0.2.10/32"])


if __name__ == "__main__":
    unittest.main()

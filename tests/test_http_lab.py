import json
import threading
import unittest
import urllib.request

from cart_logic_scan.checker import scan_http
from cart_logic_scan.lab_server import make_server
from cart_logic_scan.probes import PROBES


class HttpLabTests(unittest.TestCase):
    """All HTTP tests hit the local lab on an ephemeral port only."""

    @classmethod
    def setUpClass(cls):
        cls.server = make_server("127.0.0.1", 0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_health_and_catalog(self):
        with urllib.request.urlopen(f"{self.base}/health", timeout=5) as resp:
            self.assertTrue(json.loads(resp.read())["ok"])
        with urllib.request.urlopen(f"{self.base}/catalog", timeout=5) as resp:
            catalog = json.loads(resp.read())
        self.assertEqual(catalog["currency"], "USD")
        self.assertTrue(catalog["products"])

    def test_http_probes_all_succeed_against_vulnerable_lab(self):
        report = scan_http(f"{self.base}/vulnerable")
        self.assertEqual(report["vulnerable_count"], len(PROBES), report)

    def test_http_probes_all_blocked_by_secure_lab(self):
        report = scan_http(f"{self.base}/secure")
        self.assertEqual(report["vulnerable_count"], 0, report)


if __name__ == "__main__":
    unittest.main()

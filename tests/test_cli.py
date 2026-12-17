import contextlib
import io
import json
import os
import tempfile
import unittest

from cart_logic_scan.cli import main


def run_cli(argv):
    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout):
        code = main(argv)
    return code, stdout.getvalue()


class CliTests(unittest.TestCase):
    def test_scan_both_text_report_and_gate(self):
        code, out = run_cli(["scan", "--target", "both"])
        self.assertEqual(code, 1)  # vulnerable findings trip --fail-on high
        self.assertIn("9/9 probes succeeded against vulnerable", out)
        self.assertIn("0/9 probes succeeded against secure", out)
        self.assertIn("price-tampering", out)

    def test_scan_secure_passes_gate(self):
        code, _ = run_cli(["scan", "--target", "secure"])
        self.assertEqual(code, 0)

    def test_fail_on_none_never_fails(self):
        code, _ = run_cli(["scan", "--target", "vulnerable", "--fail-on", "none"])
        self.assertEqual(code, 0)

    def test_json_mode_is_machine_readable(self):
        code, out = run_cli(
            ["scan", "--target", "vulnerable", "--format", "json"]
        )
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["tool"], "cart-logic-scan")
        target = payload["targets"][0]
        self.assertEqual(target["vulnerable_count"], target["probes_run"])
        for result in target["results"]:
            self.assertIn("evidence", result)
            self.assertIn("fix", result)

    def test_bare_invocation_scans_both(self):
        code, out = run_cli([])
        self.assertEqual(code, 1)
        self.assertIn("target: vulnerable", out)
        self.assertIn("target: secure", out)

    def test_catalog_command(self):
        code, out = run_cli(["catalog"])
        self.assertEqual(code, 0)
        self.assertIn("headphones-standard", out)
        self.assertIn("WELCOME10", out)

    def test_list_probes(self):
        code, out = run_cli(["scan", "--list-probes"])
        self.assertEqual(code, 0)
        self.assertIn("price-tampering", out)
        self.assertIn("currency-confusion", out)

    def test_output_file_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "report.json")
            code, _ = run_cli(
                ["scan", "--target", "secure", "--format", "json",
                 "--output", path]
            )
            self.assertEqual(code, 0)
            with open(path, encoding="utf-8") as handle:
                self.assertEqual(json.load(handle)["tool"], "cart-logic-scan")


if __name__ == "__main__":
    unittest.main()

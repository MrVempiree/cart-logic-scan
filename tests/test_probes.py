import unittest

from cart_logic_scan.checker import run_probes, scan_local, should_fail
from cart_logic_scan.probes import PROBES
from cart_logic_scan.secure import SecureCart
from cart_logic_scan.vulnerable import VulnerableCart

EXPECTED_PROBE_IDS = {
    "price-tampering",
    "negative-price",
    "negative-quantity",
    "huge-quantity",
    "fractional-quantity-rounding",
    "coupon-stacking",
    "coupon-reuse",
    "variant-confusion",
    "currency-confusion",
}


class ProbeSuiteTests(unittest.TestCase):
    def test_probe_set_is_complete(self):
        results = run_probes(SecureCart)
        self.assertEqual({r.probe_id for r in results}, EXPECTED_PROBE_IDS)
        self.assertEqual(len(PROBES), len(EXPECTED_PROBE_IDS))

    def test_every_probe_succeeds_against_vulnerable_cart(self):
        for result in run_probes(VulnerableCart):
            with self.subTest(probe=result.probe_id):
                self.assertTrue(result.vulnerable, result.observed)
                self.assertTrue(result.fix)
                self.assertTrue(result.sent)
                self.assertTrue(result.evidence)

    def test_every_probe_blocked_by_secure_cart(self):
        for result in run_probes(SecureCart):
            with self.subTest(probe=result.probe_id):
                self.assertFalse(result.vulnerable, result.observed)

    def test_price_tampering_evidence_numbers(self):
        result = {r.probe_id: r for r in run_probes(VulnerableCart)}[
            "price-tampering"
        ]
        self.assertEqual(result.evidence["expected_total_cents"], 4999)
        self.assertEqual(result.evidence["observed_total_cents"], 1)
        self.assertEqual(result.severity, "critical")

    def test_variant_confusion_evidence_numbers(self):
        result = {r.probe_id: r for r in run_probes(VulnerableCart)}[
            "variant-confusion"
        ]
        self.assertEqual(result.evidence["expected_total_cents"], 14999)
        self.assertEqual(result.evidence["observed_total_cents"], 999)

    def test_scan_local_summary_counts(self):
        vulnerable = scan_local("vulnerable")
        secure = scan_local("secure")
        self.assertEqual(vulnerable["vulnerable_count"], len(PROBES))
        self.assertEqual(secure["vulnerable_count"], 0)
        self.assertEqual(vulnerable["probes_run"], len(PROBES))
        self.assertEqual(
            sum(vulnerable["findings_by_severity"].values()), len(PROBES)
        )

    def test_scan_local_rejects_unknown_target(self):
        with self.assertRaises(ValueError):
            scan_local("production")

    def test_fail_on_gate(self):
        vulnerable = [scan_local("vulnerable")]
        secure = [scan_local("secure")]
        self.assertTrue(should_fail(vulnerable, "critical"))
        self.assertTrue(should_fail(vulnerable, "low"))
        self.assertFalse(should_fail(vulnerable, "none"))
        self.assertFalse(should_fail(secure, "low"))


if __name__ == "__main__":
    unittest.main()

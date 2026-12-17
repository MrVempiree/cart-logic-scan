"""Edge cases: type confusion, coupon lifecycle, and probe-runner safety.

Business-logic bugs hide in exactly these corners: booleans posing as
quantities (bool is an int subclass), coupons applied to empty carts,
and redemption state that must survive — or not survive — an order.
"""
import unittest

from cart_logic_scan.base import CartError
from cart_logic_scan.catalog import (
    Coupon,
    catalog_as_dict,
    find_variant_anywhere,
    format_cents,
)
from cart_logic_scan.checker import report, run_probes, should_fail
from cart_logic_scan.probes import PROBES, ProbeResult
from cart_logic_scan.secure import SecureCart


class MoneyAndCatalogEdgeTests(unittest.TestCase):
    def test_format_cents_boundaries(self):
        self.assertEqual(format_cents(0), "USD 0.00")
        self.assertEqual(format_cents(5), "USD 0.05")
        self.assertEqual(format_cents(-12345), "-USD 123.45")
        self.assertEqual(format_cents(100, currency="EUR"), "EUR 1.00")

    def test_catalog_dict_is_a_fresh_copy(self):
        data = catalog_as_dict()
        data["products"][0]["variants"][0]["price_cents"] = 1
        fresh = catalog_as_dict()
        self.assertNotEqual(fresh["products"][0]["variants"][0]["price_cents"], 1)

    def test_find_variant_anywhere_unknown(self):
        self.assertIsNone(find_variant_anywhere("no-such-variant"))
        product, variant = find_variant_anywhere("mug-small")
        self.assertEqual(product.product_id, "coffee-mug")
        self.assertEqual(variant.price_cents, 999)


class SecureCartEdgeTests(unittest.TestCase):
    def test_bool_and_integral_float_quantities_rejected(self):
        cart = SecureCart()
        for quantity in (True, 2.0, "2", None):
            with self.assertRaises(CartError, msg=repr(quantity)):
                cart.add_item("coffee-mug", "mug-small", quantity=quantity)

    def test_coupon_code_normalisation_and_blank_rejected(self):
        cart = SecureCart()
        cart.add_item("coffee-mug", "mug-small")
        self.assertEqual(cart.apply_coupon("  welcome10 ")["code"], "WELCOME10")
        for bad in ("", "   ", None, 10):
            with self.assertRaises(CartError, msg=repr(bad)):
                SecureCart().apply_coupon(bad)

    def test_coupon_on_empty_cart_is_not_consumed_by_failed_checkout(self):
        cart = SecureCart()
        cart.apply_coupon("WELCOME10")
        with self.assertRaises(CartError):
            cart.checkout()  # empty: must not redeem the coupon
        cart.add_item("coffee-mug", "mug-small")
        result = cart.checkout()
        self.assertEqual(result["coupons_applied"], ["WELCOME10"])
        self.assertLess(result["total_cents"], result["subtotal_cents"])

    def test_new_order_clears_coupon_but_redemption_survives(self):
        cart = SecureCart()
        cart.add_item("coffee-mug", "mug-small")
        cart.apply_coupon("WELCOME10")
        cart.new_order()  # abandoned order: coupon not redeemed yet
        cart.add_item("coffee-mug", "mug-small")
        cart.apply_coupon("WELCOME10")
        cart.checkout()
        cart.add_item("coffee-mug", "mug-small")
        with self.assertRaises(CartError):
            cart.apply_coupon("WELCOME10")  # now redeemed for good

    def test_shared_redemption_set_models_account_level_tracking(self):
        redeemed = set()
        first = SecureCart(redeemed_coupons=redeemed)
        first.add_item("coffee-mug", "mug-small")
        first.apply_coupon("SAVE20")
        first.checkout()
        second = SecureCart(redeemed_coupons=redeemed)  # same account, new session
        second.add_item("coffee-mug", "mug-small")
        with self.assertRaises(CartError):
            second.apply_coupon("SAVE20")

    def test_hundred_percent_and_reusable_coupons(self):
        coupons = {
            "FREE100": Coupon("FREE100", 100, single_use=True),
            "LOYAL5": Coupon("LOYAL5", 5, single_use=False),
        }
        cart = SecureCart(coupons=coupons)
        cart.add_item("coffee-mug", "mug-small")
        cart.apply_coupon("FREE100")
        result = cart.checkout()
        self.assertEqual(result["total_cents"], 0)  # capped, never negative
        for _ in range(2):  # non-single-use coupon stays reusable
            cart.add_item("coffee-mug", "mug-small")
            cart.apply_coupon("LOYAL5")
            self.assertGreater(cart.checkout()["discount_cents"], 0)


class CheckerEdgeTests(unittest.TestCase):
    def test_crashing_probe_is_reported_not_fatal(self):
        # run_probes iterates the real PROBES; simulate a crash by giving
        # it a factory whose cart raises on every operation.
        class ExplodingCart:
            def add_item(self, *args, **kwargs):
                raise RuntimeError("boom")

            def apply_coupon(self, code):
                raise RuntimeError("boom")

            def checkout(self):
                raise RuntimeError("boom")

            def new_order(self):
                raise RuntimeError("boom")

        results = run_probes(ExplodingCart)
        self.assertEqual(len(results), len(PROBES))
        self.assertTrue(all(not r.vulnerable for r in results))

    def test_report_and_gate_with_no_findings(self):
        clean = ProbeResult(
            probe_id="p", title="t", severity="critical", vulnerable=False,
            sent="", expected="", observed="", fix="",
        )
        rep = report("secure", [clean])
        self.assertEqual(rep["vulnerable_count"], 0)
        self.assertEqual(rep["findings_by_severity"], {})
        self.assertFalse(should_fail([rep], "low"))
        self.assertFalse(should_fail([], "critical"))
        self.assertFalse(should_fail([rep], "none"))


if __name__ == "__main__":
    unittest.main()

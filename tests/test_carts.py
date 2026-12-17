import unittest

from cart_logic_scan.base import CartError
from cart_logic_scan.catalog import CATALOG, format_cents
from cart_logic_scan.secure import SecureCart
from cart_logic_scan.vulnerable import VulnerableCart


class CatalogTests(unittest.TestCase):
    def test_prices_are_positive_integer_cents(self):
        for product in CATALOG.values():
            for variant in product.variants:
                self.assertIsInstance(variant.price_cents, int)
                self.assertGreater(variant.price_cents, 0)

    def test_format_cents(self):
        self.assertEqual(format_cents(4999), "USD 49.99")
        self.assertEqual(format_cents(1), "USD 0.01")
        self.assertEqual(format_cents(-5000), "-USD 50.00")


class SecureCartTests(unittest.TestCase):
    def test_normal_checkout_uses_catalog_price(self):
        cart = SecureCart()
        cart.add_item("coffee-mug", "mug-large", quantity=2)
        result = cart.checkout()
        self.assertEqual(result["subtotal_cents"], 2998)
        self.assertEqual(result["total_cents"], 2998)
        self.assertEqual(result["currency"], "USD")

    def test_client_price_and_currency_ignored(self):
        cart = SecureCart()
        cart.add_item("gift-card", "gift-card-100", unit_price_cents=1,
                      currency="JPY")
        result = cart.checkout()
        self.assertEqual(result["total_cents"], 10000)
        self.assertEqual(result["currency"], "USD")

    def test_variant_must_belong_to_product(self):
        with self.assertRaises(CartError):
            SecureCart().add_item("mechanical-keyboard", "mug-small")

    def test_unknown_product_and_coupon_rejected(self):
        cart = SecureCart()
        with self.assertRaises(CartError):
            cart.add_item("nope", "mug-small")
        with self.assertRaises(CartError):
            cart.apply_coupon("NOPE50")

    def test_quantity_bounds_and_types(self):
        for bad in (0, -1, 11, 1_000_000, 0.5, True, "2"):
            with self.subTest(quantity=bad):
                with self.assertRaises(CartError):
                    SecureCart().add_item("coffee-mug", "mug-small", quantity=bad)

    def test_quantity_cap_applies_across_lines(self):
        cart = SecureCart()
        cart.add_item("coffee-mug", "mug-small", quantity=7)
        with self.assertRaises(CartError):
            cart.add_item("coffee-mug", "mug-small", quantity=4)

    def test_coupon_discount_rounds_half_up(self):
        cart = SecureCart()
        cart.add_item("coffee-mug", "mug-large")  # 1499, 10% = 149.9 -> 150
        cart.apply_coupon("welcome10")  # case-insensitive
        result = cart.checkout()
        self.assertEqual(result["discount_cents"], 150)
        self.assertEqual(result["total_cents"], 1349)

    def test_only_one_coupon_per_order(self):
        cart = SecureCart()
        cart.add_item("coffee-mug", "mug-small")
        cart.apply_coupon("WELCOME10")
        with self.assertRaises(CartError):
            cart.apply_coupon("SAVE20")

    def test_single_use_coupon_cannot_be_redeemed_twice(self):
        cart = SecureCart()
        cart.add_item("coffee-mug", "mug-small")
        cart.apply_coupon("WELCOME10")
        cart.checkout()
        cart.add_item("coffee-mug", "mug-small")
        with self.assertRaises(CartError):
            cart.apply_coupon("WELCOME10")

    def test_empty_checkout_rejected(self):
        with self.assertRaises(CartError):
            SecureCart().checkout()


class VulnerableCartTests(unittest.TestCase):
    def test_trusts_client_price(self):
        cart = VulnerableCart()
        cart.add_item("gift-card", "gift-card-100", unit_price_cents=1)
        self.assertEqual(cart.checkout()["total_cents"], 1)

    def test_stacking_past_100_percent_goes_negative(self):
        cart = VulnerableCart()
        cart.add_item("coffee-mug", "mug-small")
        for _ in range(6):
            cart.apply_coupon("SAVE20")  # 6 x 20% = 120%
        self.assertLess(cart.checkout()["total_cents"], 0)

    def test_normal_checkout_still_works(self):
        cart = VulnerableCart()
        cart.add_item("coffee-mug", "mug-small", quantity=2)
        self.assertEqual(cart.checkout()["total_cents"], 1998)


if __name__ == "__main__":
    unittest.main()

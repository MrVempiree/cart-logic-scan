"""Example: run the probe suite against your own cart-like object.

The probes only need four methods — add_item, apply_coupon, checkout,
new_order — so an adapter for a real store you are authorised to test
maps its HTTP requests onto that interface (see checker.HttpCartClient
for the lab-server version). This example wraps the bundled SecureCart
to show the shape; a correct cart should report 0 vulnerable probes.

Run from the project root:

    python3 examples/custom_cart_adapter.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cart_logic_scan.checker import report, run_probes
from cart_logic_scan.secure import SecureCart


class MyCartAdapter:
    """Minimal adapter: delegate to a cart implementation."""

    def __init__(self):
        self._cart = SecureCart()

    def add_item(self, product_id, variant_id, quantity=1,
                 unit_price_cents=None, currency=None):
        return self._cart.add_item(
            product_id, variant_id, quantity=quantity,
            unit_price_cents=unit_price_cents, currency=currency,
        )

    def apply_coupon(self, code):
        return self._cart.apply_coupon(code)

    def checkout(self):
        return self._cart.checkout()

    def new_order(self):
        self._cart.new_order()


def main() -> int:
    rep = report("my-cart-adapter", run_probes(MyCartAdapter))
    for result in rep["results"]:
        mark = "VULN" if result["vulnerable"] else " OK "
        print(f"[{mark}] {result['severity']:<8} {result['probe_id']}")
    print(f"-- {rep['vulnerable_count']}/{rep['probes_run']} probes succeeded")
    return 1 if rep["vulnerable_count"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

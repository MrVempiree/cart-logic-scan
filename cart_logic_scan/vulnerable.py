"""The vulnerable cart: trusts the client. DO NOT USE in production.

This is a deliberately broken teaching lab. Every flaw here is a pattern
seen in real e-commerce business-logic reports:

* a client-supplied ``unit_price_cents`` overrides the catalog price;
* the variant is looked up across the whole catalog, so a cheap variant
  from another product prices an expensive item;
* quantity is unbounded and may be negative or fractional;
* coupons stack without limit and can be redeemed again and again;
* the client picks the checkout currency while the numeric total is
  left unchanged;
* totals are never clamped, so they can go negative.
"""

from __future__ import annotations

from .base import CartError, checkout_result
from .catalog import CATALOG, COUPONS, STORE_CURRENCY, Coupon, Product, find_variant_anywhere


class VulnerableCart:
    def __init__(
        self,
        catalog: dict[str, Product] | None = None,
        coupons: dict[str, Coupon] | None = None,
    ) -> None:
        self.catalog = catalog if catalog is not None else CATALOG
        self.coupons = coupons if coupons is not None else COUPONS
        self._lines: list[dict] = []
        self._coupons: list[Coupon] = []
        self._currency = STORE_CURRENCY

    def add_item(
        self,
        product_id: str,
        variant_id: str,
        quantity: float = 1,
        unit_price_cents: float | None = None,
        currency: str | None = None,
    ) -> dict:
        product = self.catalog.get(product_id)
        if product is None:
            raise CartError(f"unknown product: {product_id!r}")
        # BUG (variant confusion): variant resolved globally, so
        # mug-small can price a mechanical keyboard.
        found = find_variant_anywhere(variant_id)
        if found is None and unit_price_cents is None:
            raise CartError(f"unknown variant: {variant_id!r}")
        catalog_price = found[1].price_cents if found else 0
        # BUG (price tampering): whatever price the client sends wins.
        unit_price = unit_price_cents if unit_price_cents is not None else catalog_price
        # BUG (currency confusion): client picks the currency label.
        if currency:
            self._currency = currency
        # BUG (quantity): negative, fractional and huge quantities all pass;
        # int() truncation quietly rounds fractional totals down.
        line = {
            "product_id": product_id,
            "product_name": product.name,
            "variant_id": variant_id,
            "variant_name": found[1].name if found else variant_id,
            "quantity": quantity,
            "unit_price_cents": unit_price,
            "line_total_cents": int(unit_price * quantity),
        }
        self._lines.append(line)
        return dict(line)

    def apply_coupon(self, code: str) -> dict:
        normalised = str(code).strip().upper()
        coupon = self.coupons.get(normalised)
        if coupon is None:
            raise CartError(f"unknown coupon: {normalised!r}")
        # BUG (stacking + reuse): no per-order limit, no redemption record.
        self._coupons.append(coupon)
        return {"code": coupon.code, "percent_off": coupon.percent_off}

    def checkout(self) -> dict:
        if not self._lines:
            raise CartError("cannot check out an empty cart")
        subtotal = sum(line["line_total_cents"] for line in self._lines)
        percent = sum(c.percent_off for c in self._coupons)
        discount = int(subtotal * percent / 100) if subtotal > 0 else 0
        result = checkout_result(
            lines=[dict(line) for line in self._lines],
            subtotal_cents=subtotal,
            discount_cents=discount,
            # BUG: no clamp -- stacking past 100% makes the total negative.
            total_cents=subtotal - discount,
            currency=self._currency,
            coupons_applied=[c.code for c in self._coupons],
        )
        self.new_order()
        return result

    def new_order(self) -> None:
        self._lines = []
        self._coupons = []
        self._currency = STORE_CURRENCY

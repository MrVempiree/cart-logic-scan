"""The secure cart: the server decides every price.

Rules enforced here (each one maps to a probe in probes.py):

* Client-supplied prices are ignored entirely; the catalog price for the
  exact product+variant is always charged.
* A variant must belong to the product it is ordered with.
* Quantity must be a real ``int`` (not bool, not float) within bounds.
* At most one coupon per order, and single-use coupons are remembered
  across orders on the same cart/account, so they cannot be redeemed twice.
* Currency is fixed by the store; a client-supplied currency is ignored.
* Money is integer cents; the discount is rounded half-up and the total
  can never go below zero.
"""

from __future__ import annotations

from .base import CartError, checkout_result
from .catalog import (
    CATALOG,
    COUPONS,
    MAX_QUANTITY_PER_LINE,
    STORE_CURRENCY,
    Coupon,
    Product,
)


class SecureCart:
    def __init__(
        self,
        catalog: dict[str, Product] | None = None,
        coupons: dict[str, Coupon] | None = None,
        redeemed_coupons: set[str] | None = None,
    ) -> None:
        self.catalog = catalog if catalog is not None else CATALOG
        self.coupons = coupons if coupons is not None else COUPONS
        # Models account-level single-use tracking: survives new_order().
        self.redeemed_coupons: set[str] = (
            redeemed_coupons if redeemed_coupons is not None else set()
        )
        self._lines: list[dict] = []
        self._coupon: Coupon | None = None

    # -- cart operations -------------------------------------------------
    def add_item(
        self,
        product_id: str,
        variant_id: str,
        quantity: int = 1,
        unit_price_cents: int | None = None,
        currency: str | None = None,
    ) -> dict:
        # unit_price_cents and currency come from the client: never trusted,
        # never even read. The catalog is the only price source.
        del unit_price_cents, currency
        if isinstance(quantity, bool) or not isinstance(quantity, int):
            raise CartError(f"quantity must be an integer, got {quantity!r}")
        if quantity < 1:
            raise CartError(f"quantity must be at least 1, got {quantity}")
        if quantity > MAX_QUANTITY_PER_LINE:
            raise CartError(
                f"quantity {quantity} exceeds per-line maximum "
                f"{MAX_QUANTITY_PER_LINE}"
            )
        product = self.catalog.get(product_id)
        if product is None:
            raise CartError(f"unknown product: {product_id!r}")
        variant = product.variant(variant_id)
        if variant is None:
            raise CartError(
                f"variant {variant_id!r} does not belong to product "
                f"{product_id!r}"
            )
        already = sum(
            line["quantity"]
            for line in self._lines
            if line["product_id"] == product_id
            and line["variant_id"] == variant_id
        )
        if already + quantity > MAX_QUANTITY_PER_LINE:
            raise CartError(
                f"total quantity for {variant_id!r} would exceed "
                f"per-line maximum {MAX_QUANTITY_PER_LINE}"
            )
        line = {
            "product_id": product_id,
            "product_name": product.name,
            "variant_id": variant_id,
            "variant_name": variant.name,
            "quantity": quantity,
            "unit_price_cents": variant.price_cents,
            "line_total_cents": variant.price_cents * quantity,
        }
        self._lines.append(line)
        return dict(line)

    def apply_coupon(self, code: str) -> dict:
        if not isinstance(code, str) or not code.strip():
            raise CartError("coupon code must be a non-empty string")
        normalised = code.strip().upper()
        coupon = self.coupons.get(normalised)
        if coupon is None:
            raise CartError(f"unknown coupon: {normalised!r}")
        if self._coupon is not None:
            raise CartError(
                f"only one coupon per order (already applied "
                f"{self._coupon.code!r})"
            )
        if coupon.single_use and normalised in self.redeemed_coupons:
            raise CartError(f"coupon {normalised!r} has already been redeemed")
        self._coupon = coupon
        return {"code": coupon.code, "percent_off": coupon.percent_off}

    def checkout(self) -> dict:
        if not self._lines:
            raise CartError("cannot check out an empty cart")
        subtotal = sum(line["line_total_cents"] for line in self._lines)
        discount = 0
        applied: list[str] = []
        if self._coupon is not None:
            # Round half-up in integer cents; cap at the subtotal.
            discount = (subtotal * self._coupon.percent_off + 50) // 100
            discount = min(discount, subtotal)
            applied = [self._coupon.code]
            if self._coupon.single_use:
                self.redeemed_coupons.add(self._coupon.code)
        result = checkout_result(
            lines=[dict(line) for line in self._lines],
            subtotal_cents=subtotal,
            discount_cents=discount,
            total_cents=max(0, subtotal - discount),
            currency=STORE_CURRENCY,
            coupons_applied=applied,
        )
        self.new_order()
        return result

    def new_order(self) -> None:
        """Clear the current order. Redeemed coupons stay redeemed."""
        self._lines = []
        self._coupon = None

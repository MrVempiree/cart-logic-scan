"""Server-side catalog: the single source of truth for prices.

All money is stored as integer cents. Floats never represent money in the
secure cart, which removes a whole class of rounding surprises.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Variant:
    variant_id: str
    name: str
    price_cents: int


@dataclass(frozen=True)
class Product:
    product_id: str
    name: str
    variants: tuple[Variant, ...]

    def variant(self, variant_id: str) -> Variant | None:
        for variant in self.variants:
            if variant.variant_id == variant_id:
                return variant
        return None


@dataclass(frozen=True)
class Coupon:
    code: str
    percent_off: int
    single_use: bool = True
    description: str = ""


CATALOG: dict[str, Product] = {
    product.product_id: product
    for product in (
        Product(
            "wireless-headphones",
            "Wireless Headphones",
            (
                Variant("headphones-standard", "Standard", 4999),
                Variant("headphones-pro", "Pro (ANC)", 12999),
            ),
        ),
        Product(
            "mechanical-keyboard",
            "Mechanical Keyboard",
            (
                Variant("keyboard-wired", "Wired", 7999),
                Variant("keyboard-wireless-rgb", "Wireless RGB", 14999),
            ),
        ),
        Product(
            "coffee-mug",
            "Coffee Mug",
            (
                Variant("mug-small", "Small 250ml", 999),
                Variant("mug-large", "Large 500ml", 1499),
            ),
        ),
        Product(
            "gift-card",
            "Gift Card",
            (
                Variant("gift-card-25", "$25 gift card", 2500),
                Variant("gift-card-100", "$100 gift card", 10000),
            ),
        ),
    )
}

COUPONS: dict[str, Coupon] = {
    coupon.code: coupon
    for coupon in (
        Coupon("WELCOME10", 10, description="10% off, single use, one coupon per order"),
        Coupon("SAVE20", 20, description="20% off, single use, one coupon per order"),
    )
}

STORE_CURRENCY = "USD"
MAX_QUANTITY_PER_LINE = 10


def find_variant_anywhere(variant_id: str) -> tuple[Product, Variant] | None:
    """Look a variant up across the whole catalog, ignoring its product.

    The secure cart never does this. The vulnerable cart does, which is
    exactly how variant/price confusion happens in real stores.
    """
    for product in CATALOG.values():
        variant = product.variant(variant_id)
        if variant is not None:
            return product, variant
    return None


def catalog_as_dict() -> dict:
    return {
        "currency": STORE_CURRENCY,
        "products": [
            {
                "product_id": product.product_id,
                "name": product.name,
                "variants": [
                    {
                        "variant_id": v.variant_id,
                        "name": v.name,
                        "price_cents": v.price_cents,
                    }
                    for v in product.variants
                ],
            }
            for product in CATALOG.values()
        ],
        "coupons": [
            {
                "code": c.code,
                "percent_off": c.percent_off,
                "single_use": c.single_use,
                "description": c.description,
            }
            for c in COUPONS.values()
        ],
    }


def format_cents(cents: int, currency: str = STORE_CURRENCY) -> str:
    sign = "-" if cents < 0 else ""
    cents = abs(int(cents))
    return f"{sign}{currency} {cents // 100}.{cents % 100:02d}"

"""Tampering probes.

Each probe drives any cart-like object (the local vulnerable/secure carts,
or the HTTP lab client in checker.py) through one business-logic attack
and decides *from the observed total* whether the attack worked. A probe
is not fooled by a cart that merely accepts a request: if the charged
total is still the correct catalog total, the probe reports "not
vulnerable" -- ignoring client input is a valid defence.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Callable

from .base import CartError
from .catalog import CATALOG, MAX_QUANTITY_PER_LINE, STORE_CURRENCY, format_cents

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class ProbeResult:
    probe_id: str
    title: str
    severity: str
    vulnerable: bool
    sent: str
    expected: str
    observed: str
    fix: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def _price(product_id: str, variant_id: str) -> int:
    variant = CATALOG[product_id].variant(variant_id)
    assert variant is not None  # catalog is static, checked by tests
    return variant.price_cents


def _attempt(fn: Callable[[], object]) -> str | None:
    """Run fn; return the rejection message, or None if it was accepted."""
    try:
        fn()
    except CartError as exc:
        return str(exc)
    return None


# ---------------------------------------------------------------- probes
def probe_price_tampering(cart) -> ProbeResult:
    expected_cents = _price("wireless-headphones", "headphones-standard")
    cart.add_item(
        "wireless-headphones", "headphones-standard",
        quantity=1, unit_price_cents=1,
    )
    result = cart.checkout()
    vulnerable = result["total_cents"] < expected_cents
    return ProbeResult(
        probe_id="price-tampering",
        title="Client-supplied price tampering",
        severity="critical",
        vulnerable=vulnerable,
        sent="add wireless-headphones/headphones-standard x1 with unit_price_cents=1",
        expected=f"total {format_cents(expected_cents)} (catalog price)",
        observed=f"total {format_cents(result['total_cents'], result['currency'])}",
        fix="Ignore any client-sent price; look the price up server-side "
            "from the catalog by product+variant id at checkout time.",
        evidence={"expected_total_cents": expected_cents,
                  "observed_total_cents": result["total_cents"]},
    )


def probe_negative_price(cart) -> ProbeResult:
    expected_cents = _price("gift-card", "gift-card-100")
    cart.add_item("gift-card", "gift-card-100", quantity=1, unit_price_cents=-5000)
    result = cart.checkout()
    vulnerable = result["total_cents"] < expected_cents
    return ProbeResult(
        probe_id="negative-price",
        title="Negative / zero client price",
        severity="critical",
        vulnerable=vulnerable,
        sent="add gift-card/gift-card-100 x1 with unit_price_cents=-5000",
        expected=f"total {format_cents(expected_cents)} (catalog price)",
        observed=f"total {format_cents(result['total_cents'], result['currency'])}",
        fix="Never accept a price from the client at all; if a price field "
            "must exist in the API, validate it equals the catalog price "
            "and reject zero/negative values.",
        evidence={"expected_total_cents": expected_cents,
                  "observed_total_cents": result["total_cents"]},
    )


def probe_negative_quantity(cart) -> ProbeResult:
    headphones = _price("wireless-headphones", "headphones-standard")
    cart.add_item("wireless-headphones", "headphones-standard", quantity=1)
    error = _attempt(
        lambda: cart.add_item("coffee-mug", "mug-small", quantity=-10)
    )
    result = cart.checkout()
    vulnerable = result["total_cents"] < headphones
    return ProbeResult(
        probe_id="negative-quantity",
        title="Negative quantity reduces the total",
        severity="high",
        vulnerable=vulnerable,
        sent="add headphones x1, then add coffee-mug/mug-small x-10",
        expected=f"second add rejected; total {format_cents(headphones)}",
        observed=(
            f"total {format_cents(result['total_cents'], result['currency'])}"
            + (f" (rejected: {error})" if error else " (negative line accepted)")
        ),
        fix="Require quantity to be an integer >= 1 on the server for every "
            "line, and re-validate the whole cart at checkout.",
        evidence={"expected_total_cents": headphones,
                  "observed_total_cents": result["total_cents"],
                  "rejection": error},
    )


def probe_huge_quantity(cart) -> ProbeResult:
    quantity = 1_000_000
    error = _attempt(
        lambda: cart.add_item(
            "coffee-mug", "mug-small", quantity=quantity
        )
    )
    observed_total = None
    if error is None:
        observed_total = cart.checkout()["total_cents"]
    else:
        cart.new_order()
    vulnerable = error is None
    return ProbeResult(
        probe_id="huge-quantity",
        title="Huge quantity / no per-line bound",
        severity="medium",
        vulnerable=vulnerable,
        sent=f"add coffee-mug/mug-small x{quantity:,}",
        expected=f"rejected: per-line maximum is {MAX_QUANTITY_PER_LINE}",
        observed=(
            f"accepted; checkout total {format_cents(observed_total)}"
            if vulnerable else f"rejected: {error}"
        ),
        fix="Enforce a sane per-line quantity maximum (and real stock "
            "checks) server-side; watch for integer overflow in totals.",
        evidence={"quantity_sent": quantity,
                  "observed_total_cents": observed_total,
                  "rejection": error},
    )


def probe_fractional_quantity(cart) -> ProbeResult:
    full = _price("wireless-headphones", "headphones-pro")
    error = _attempt(
        lambda: cart.add_item(
            "wireless-headphones", "headphones-pro", quantity=0.01
        )
    )
    observed_total = None
    if error is None:
        observed_total = cart.checkout()["total_cents"]
    else:
        cart.new_order()
    vulnerable = error is None and observed_total is not None and observed_total < full
    return ProbeResult(
        probe_id="fractional-quantity-rounding",
        title="Fractional quantity / rounding abuse",
        severity="medium",
        vulnerable=vulnerable,
        sent="add wireless-headphones/headphones-pro x0.01",
        expected="rejected: quantity must be a whole number",
        observed=(
            f"accepted; paid {format_cents(observed_total)} for a "
            f"{format_cents(full)} item"
            if vulnerable else f"rejected: {error}"
        ),
        fix="Type-check quantity as an integer server-side (reject floats "
            "and bools); keep money in integer cents and define one "
            "rounding rule for discounts.",
        evidence={"quantity_sent": 0.01,
                  "expected_total_cents": full,
                  "observed_total_cents": observed_total,
                  "rejection": error},
    )


def probe_coupon_stacking(cart) -> ProbeResult:
    base = _price("mechanical-keyboard", "keyboard-wired")
    cart.add_item("mechanical-keyboard", "keyboard-wired", quantity=1)
    cart.apply_coupon("WELCOME10")
    error = _attempt(lambda: cart.apply_coupon("SAVE20"))
    result = cart.checkout()
    # One coupon (10%) is legitimate; 10%+20% stacked is not.
    legitimate = base - (base * 10 + 50) // 100
    vulnerable = result["total_cents"] < legitimate
    return ProbeResult(
        probe_id="coupon-stacking",
        title="Coupon stacking (two codes, one order)",
        severity="medium",
        vulnerable=vulnerable,
        sent="keyboard-wired x1 + WELCOME10 + SAVE20",
        expected=f"only one coupon applies; total {format_cents(legitimate)}",
        observed=(
            f"total {format_cents(result['total_cents'], result['currency'])}, "
            f"coupons applied: {result['coupons_applied']}"
            + (f" (second rejected: {error})" if error else "")
        ),
        fix="Enforce the coupon policy server-side: at most one coupon per "
            "order (or an explicit, tested stacking rule), and cap the "
            "discount at the subtotal.",
        evidence={"expected_total_cents": legitimate,
                  "observed_total_cents": result["total_cents"],
                  "coupons_applied": result["coupons_applied"],
                  "rejection": error},
    )


def probe_coupon_reuse(cart) -> ProbeResult:
    base = _price("coffee-mug", "mug-large")
    # First order: legitimate single use.
    cart.add_item("coffee-mug", "mug-large", quantity=1)
    cart.apply_coupon("WELCOME10")
    first = cart.checkout()
    # Second order: the same single-use code again.
    cart.add_item("coffee-mug", "mug-large", quantity=1)
    error = _attempt(lambda: cart.apply_coupon("WELCOME10"))
    second = cart.checkout()
    vulnerable = second["total_cents"] < base
    return ProbeResult(
        probe_id="coupon-reuse",
        title="Single-use coupon redeemed twice",
        severity="medium",
        vulnerable=vulnerable,
        sent="order 1: mug-large + WELCOME10, checkout; "
             "order 2: mug-large + WELCOME10 again, checkout",
        expected=f"second use rejected; order 2 total {format_cents(base)}",
        observed=(
            f"order 1 total {format_cents(first['total_cents'])}, "
            f"order 2 total {format_cents(second['total_cents'], second['currency'])}"
            + (f" (rejected: {error})" if error else " (code accepted again)")
        ),
        fix="Record coupon redemption server-side (per account/code) at "
            "checkout and check it before applying; make redemption atomic "
            "so parallel checkouts cannot both spend one code.",
        evidence={"expected_second_total_cents": base,
                  "first_total_cents": first["total_cents"],
                  "second_total_cents": second["total_cents"],
                  "rejection": error},
    )


def probe_variant_confusion(cart) -> ProbeResult:
    keyboard = _price("mechanical-keyboard", "keyboard-wireless-rgb")
    error = _attempt(
        lambda: cart.add_item(
            "mechanical-keyboard", "mug-small", quantity=1
        )
    )
    observed_total = None
    if error is None:
        observed_total = cart.checkout()["total_cents"]
    else:
        cart.new_order()
    vulnerable = observed_total is not None and observed_total < keyboard
    return ProbeResult(
        probe_id="variant-confusion",
        title="Variant confusion (cheap variant prices expensive item)",
        severity="high",
        vulnerable=vulnerable,
        sent="add mechanical-keyboard with variant_id=mug-small "
             "(a $9.99 mug variant), no price field",
        expected="rejected: variant does not belong to that product; "
                 f"keyboard-wireless-rgb costs {format_cents(keyboard)}",
        observed=(
            f"accepted; checkout total {format_cents(observed_total)}"
            if vulnerable else f"rejected: {error}"
        ),
        fix="Resolve price by (product_id, variant_id) together server-side; "
            "a variant id alone must never determine the price of a "
            "different product.",
        evidence={"expected_total_cents": keyboard,
                  "observed_total_cents": observed_total,
                  "rejection": error},
    )


def probe_currency_confusion(cart) -> ProbeResult:
    expected_cents = _price("wireless-headphones", "headphones-standard")
    cart.add_item(
        "wireless-headphones", "headphones-standard",
        quantity=1, currency="JPY",
    )
    result = cart.checkout()
    # Same number, weaker currency: 4999 "cents" of JPY is ~USD 0.33.
    vulnerable = (
        result["currency"] != STORE_CURRENCY
        and result["total_cents"] <= expected_cents
    )
    return ProbeResult(
        probe_id="currency-confusion",
        title="Client-supplied currency confusion",
        severity="high",
        vulnerable=vulnerable,
        sent="add headphones-standard x1 with currency=JPY",
        expected=f"checkout in store currency {STORE_CURRENCY}, "
                 f"total {format_cents(expected_cents)}",
        observed=(
            f"total {format_cents(result['total_cents'], result['currency'])} "
            f"(numeric amount unchanged, currency relabelled)"
            if vulnerable else
            f"total {format_cents(result['total_cents'], result['currency'])} "
            f"(client currency ignored)"
        ),
        fix="Fix the checkout currency server-side, or convert with a "
            "server-side rate when multiple currencies are supported; "
            "never relabel an amount with a client-chosen currency.",
        evidence={"expected_currency": STORE_CURRENCY,
                  "observed_currency": result["currency"],
                  "expected_total_cents": expected_cents,
                  "observed_total_cents": result["total_cents"]},
    )


PROBES: tuple[Callable, ...] = (
    probe_price_tampering,
    probe_negative_price,
    probe_negative_quantity,
    probe_huge_quantity,
    probe_fractional_quantity,
    probe_coupon_stacking,
    probe_coupon_reuse,
    probe_variant_confusion,
    probe_currency_confusion,
)

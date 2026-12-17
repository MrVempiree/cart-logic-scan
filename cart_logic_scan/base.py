"""Shared types for both cart implementations."""

from __future__ import annotations


class CartError(ValueError):
    """Raised when a cart rejects an operation (bad quantity, coupon, ...)."""


def checkout_result(
    *,
    lines: list[dict],
    subtotal_cents: int,
    discount_cents: int,
    total_cents: int,
    currency: str,
    coupons_applied: list[str],
) -> dict:
    return {
        "lines": lines,
        "subtotal_cents": subtotal_cents,
        "discount_cents": discount_cents,
        "total_cents": total_cents,
        "currency": currency,
        "coupons_applied": coupons_applied,
    }

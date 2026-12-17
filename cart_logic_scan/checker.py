"""Run the probe suite against a local cart or the HTTP lab server."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
import uuid
from typing import Callable

from .base import CartError
from .probes import PROBES, SEVERITY_ORDER, ProbeResult
from .secure import SecureCart
from .vulnerable import VulnerableCart

LOCAL_TARGETS: dict[str, Callable[[], object]] = {
    "vulnerable": VulnerableCart,
    "secure": SecureCart,
}


def run_probes(cart_factory: Callable[[], object]) -> list[ProbeResult]:
    """Run every probe against a fresh cart from ``cart_factory``."""
    results: list[ProbeResult] = []
    for probe in PROBES:
        cart = cart_factory()
        try:
            results.append(probe(cart))
        except Exception as exc:  # a crashing probe must not hide the rest
            results.append(
                ProbeResult(
                    probe_id=getattr(probe, "__name__", "unknown"),
                    title="probe error",
                    severity="low",
                    vulnerable=False,
                    sent="",
                    expected="probe completes",
                    observed=f"probe raised {type(exc).__name__}: {exc}",
                    fix="Investigate the probe/target interface mismatch.",
                    evidence={"error": str(exc)},
                )
            )
    return results


def scan_local(target: str) -> dict:
    if target not in LOCAL_TARGETS:
        raise ValueError(
            f"unknown target {target!r}; choose from {sorted(LOCAL_TARGETS)}"
        )
    return report(target, run_probes(LOCAL_TARGETS[target]))


def report(target: str, results: list[ProbeResult]) -> dict:
    findings = [r for r in results if r.vulnerable]
    by_severity: dict[str, int] = {}
    for finding in findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
    return {
        "target": target,
        "probes_run": len(results),
        "vulnerable_count": len(findings),
        "findings_by_severity": by_severity,
        "results": [r.to_dict() for r in results],
    }


def should_fail(reports: list[dict], fail_on: str) -> bool:
    """True if any finding meets the --fail-on severity gate."""
    if fail_on == "none":
        return False
    threshold = SEVERITY_ORDER[fail_on]
    return any(
        result["vulnerable"]
        and SEVERITY_ORDER[result["severity"]] >= threshold
        for rep in reports
        for result in rep["results"]
    )


class HttpCartClient:
    """Cart-like adapter for the lab server (see lab_server.py).

    ``base_url`` includes the mode, e.g. ``http://127.0.0.1:8765/vulnerable``.
    Each client instance is one server-side session, so coupon-reuse state
    behaves exactly like the in-process carts.
    """

    def __init__(self, base_url: str, timeout: float = 5.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session_id = uuid.uuid4().hex

    def _post(self, action: str, payload: dict) -> dict:
        request = urllib.request.Request(
            f"{self.base_url}/{action}",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "X-Session-Id": self.session_id,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")
            try:
                message = json.loads(body).get("error", body)
            except json.JSONDecodeError:
                message = body
            raise CartError(str(message)) from exc

    def add_item(self, product_id, variant_id, quantity=1,
                 unit_price_cents=None, currency=None) -> dict:
        return self._post("add", {
            "product_id": product_id,
            "variant_id": variant_id,
            "quantity": quantity,
            "unit_price_cents": unit_price_cents,
            "currency": currency,
        })

    def apply_coupon(self, code: str) -> dict:
        return self._post("coupon", {"code": code})

    def checkout(self) -> dict:
        return self._post("checkout", {})

    def new_order(self) -> None:
        self._post("reset", {})


def scan_http(base_url: str) -> dict:
    """Run all probes against a lab server URL (mode included in the path)."""
    results = run_probes(lambda: HttpCartClient(base_url))
    return report(base_url, results)

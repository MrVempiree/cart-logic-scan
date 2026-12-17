"""Command line interface.

Examples:
    cart-logic-scan                          # scan both local carts
    cart-logic-scan scan --target secure
    cart-logic-scan scan --target both --format json --fail-on high
    cart-logic-scan serve --port 8765        # start the local lab
    cart-logic-scan scan --url http://127.0.0.1:8765/vulnerable
    cart-logic-scan catalog

Exit code is 1 when a finding meets the --fail-on gate (default: high),
0 otherwise, 2 for usage errors.
"""

from __future__ import annotations

import argparse
import json
import sys

from .catalog import catalog_as_dict, format_cents
from .checker import scan_http, scan_local, should_fail
from .lab_server import serve
from .probes import PROBES


def _render_text(reports: list[dict]) -> str:
    lines: list[str] = []
    for rep in reports:
        lines.append(f"== target: {rep['target']} ==")
        for result in rep["results"]:
            mark = "VULN" if result["vulnerable"] else " OK "
            lines.append(
                f"[{mark}] {result['severity']:<8} {result['probe_id']}: "
                f"{result['title']}"
            )
            lines.append(f"       sent:     {result['sent']}")
            lines.append(f"       expected: {result['expected']}")
            lines.append(f"       observed: {result['observed']}")
            if result["vulnerable"]:
                lines.append(f"       fix:      {result['fix']}")
        lines.append(
            f"-- {rep['vulnerable_count']}/{rep['probes_run']} probes "
            f"succeeded against {rep['target']}"
        )
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _render_catalog() -> str:
    data = catalog_as_dict()
    lines = [f"Catalog (currency {data['currency']}):"]
    for product in data["products"]:
        for variant in product["variants"]:
            lines.append(
                f"  {product['product_id']:<22} {variant['variant_id']:<24} "
                f"{format_cents(variant['price_cents'])}"
            )
    lines.append("Coupons:")
    for coupon in data["coupons"]:
        lines.append(
            f"  {coupon['code']:<12} {coupon['percent_off']}% off"
            f"{' (single use)' if coupon['single_use'] else ''}"
        )
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cart-logic-scan",
        description="E-commerce business-logic tampering detector: runs "
                    "price/quantity/coupon/variant/currency probes against "
                    "a local vulnerable-vs-secure cart lab.",
    )
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="run tampering probes (default)")
    scan.add_argument(
        "--target", choices=["vulnerable", "secure", "both"], default="both",
        help="local cart to scan (default: both)",
    )
    scan.add_argument(
        "--url",
        help="lab server URL including mode, e.g. "
             "http://127.0.0.1:8765/vulnerable (overrides --target)",
    )
    scan.add_argument("--format", choices=["text", "json"], default="text")
    scan.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "none"],
        default="high",
        help="exit 1 if a finding at/above this severity is vulnerable "
             "(default: high)",
    )
    scan.add_argument("--output", help="also write the report to this file")
    scan.add_argument(
        "--list-probes", action="store_true", help="list probe ids and exit"
    )

    server = sub.add_parser("serve", help="run the local lab HTTP server")
    server.add_argument("--host", default="127.0.0.1")
    server.add_argument("--port", type=int, default=8765)

    sub.add_parser("catalog", help="print the lab catalog and coupons")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    command = args.command or "scan"
    if args.command is None:
        # Bare `cart-logic-scan` == `cart-logic-scan scan` with defaults.
        args = parser.parse_args(["scan"])

    if command == "serve":
        serve(host=args.host, port=args.port)
        return 0
    if command == "catalog":
        sys.stdout.write(_render_catalog())
        return 0

    if args.list_probes:
        for probe in PROBES:
            print(probe.__name__.removeprefix("probe_").replace("_", "-"))
        return 0

    if args.url:
        reports = [scan_http(args.url)]
    elif args.target == "both":
        reports = [scan_local("vulnerable"), scan_local("secure")]
    else:
        reports = [scan_local(args.target)]

    if args.format == "json":
        rendered = json.dumps(
            {
                "tool": "cart-logic-scan",
                "fail_on": args.fail_on,
                "targets": reports,
            },
            indent=2,
        ) + "\n"
    else:
        rendered = _render_text(reports)
    sys.stdout.write(rendered)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(rendered)
    return 1 if should_fail(reports, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())

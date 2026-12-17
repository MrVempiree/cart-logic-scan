# cart-logic-scan

> **Badges:** placeholder only — CI/license badges will be added once
> this repository is published and CI has actually run; no badge or CI
> status is claimed yet. License: MIT (see [LICENSE](LICENSE)).
> Python 3.10+, zero runtime dependencies (standard library only).

An e-commerce **business-logic tampering detector** built around a local
vulnerable-vs-secure cart lab. It runs nine tampering probes — client-supplied
price, negative price/quantity, huge and fractional quantities, coupon
stacking and reuse, variant confusion, currency confusion — and reports, for
each one, what was sent, what total came back versus what the catalog says it
should be, the severity, and the fix.

Pure Python standard library. No dependencies, no network calls in tests,
everything runs offline against the bundled lab.

> **Authorised use only.** Only test stores, carts and APIs that you own or
> are explicitly authorised to test. See [SECURITY.md](SECURITY.md).

## Why business-logic flaws matter

Most scanner output is about injection and misconfiguration, but some of the
most damaging e-commerce bugs are pure logic: the checkout simply believes
the client. In real price-manipulation findings, the pattern repeats — an
add-to-cart or checkout request carries a price, quantity, discount or
variant field, the server stores or charges it without re-deriving it from
its own catalog, and an attacker pays a fraction of the real price (or a
negative amount) for real goods, gift cards or credit. No exploit payload,
no broken crypto: just a missing server-side check between "what the browser
sent" and "what the customer is charged".

This project makes that class of bug concrete and testable. The same probe
suite that empties the vulnerable cart must score **0/9** against the secure
one, and the test suite proves both directions.

## Features

- **Two cart implementations, one interface**
  - `VulnerableCart` — trusts client prices, resolves variants globally
    (cheap variant prices an expensive item), accepts negative/fractional/
    huge quantities, stacks and reuses coupons without limit, lets the
    client relabel the currency, and never clamps totals.
  - `SecureCart` — server-side price lookup from the catalog by
    product+variant, quantity type/bounds checks, one coupon per order with
    single-use redemption tracking across orders, store-fixed currency,
    integer-cent money with half-up discount rounding, totals clamped at 0.
- **Nine evidence-based probes.** A probe is only "vulnerable" if the
  *observed charged total* (or currency) is actually wrong — a cart that
  accepts the request but ignores the tampered field passes, because that
  is a valid defence.
- **Local HTTP lab** (`http.server`): both carts behind a small JSON API, so
  the exact same probes run over HTTP with per-session carts.
- **Terminal report, JSON mode, `--fail-on` CI gate** (exit 1 when a finding
  meets the severity threshold), `--output` to save a report.
- **45 tests** (stdlib `unittest`, fully offline) proving every probe
  succeeds against the vulnerable cart and is blocked by the secure cart,
  in-process and over HTTP.

## Setup

Requires Python 3.10+. There is nothing to install for local use:

```bash
git clone <this-repo>
cd cart-logic-scan
python -m cart_logic_scan scan          # scan both local carts
```

Or install the console script:

```bash
pip install .
cart-logic-scan scan --target secure
```

## Usage

```bash
# Scan both local carts (default). Exit 1: vulnerable findings trip the gate.
python -m cart_logic_scan
python -m cart_logic_scan scan --target vulnerable
python -m cart_logic_scan scan --target secure        # exit 0

# Machine-readable output + stricter gate + saved report
python -m cart_logic_scan scan --target both --format json \
    --fail-on medium --output report.json

# Run the local lab server, then scan it over HTTP
python -m cart_logic_scan serve --port 8765
python -m cart_logic_scan scan --url http://127.0.0.1:8765/vulnerable
python -m cart_logic_scan scan --url http://127.0.0.1:8765/secure

# Inspect the lab catalog / probe list
python -m cart_logic_scan catalog
python -m cart_logic_scan scan --list-probes
```

Lab API (mode is `vulnerable` or `secure`; send an `X-Session-Id` header to
keep one cart across requests):

```
GET  /health
GET  /catalog
POST /<mode>/add       {"product_id": "...", "variant_id": "...",
                        "quantity": 1, "unit_price_cents": 1, "currency": "JPY"}
POST /<mode>/coupon    {"code": "WELCOME10"}
POST /<mode>/checkout  {}
POST /<mode>/reset     {}
```

## Probes

| Probe | Severity | Attack | Secure behaviour |
|---|---|---|---|
| `price-tampering` | critical | Add headphones (USD 49.99) with `unit_price_cents=1` | Client price ignored; catalog price charged |
| `negative-price` | critical | Add a USD 100 gift card with `unit_price_cents=-5000` | Client price ignored; catalog price charged |
| `negative-quantity` | high | Headphones x1, then mugs x-10 to drag the total down | Quantity < 1 rejected |
| `huge-quantity` | medium | Add 1,000,000 mugs in one line | Per-line maximum (10) enforced |
| `fractional-quantity-rounding` | medium | Add USD 129.99 headphones x0.01 | Non-integer quantity rejected |
| `coupon-stacking` | medium | Apply `WELCOME10` and `SAVE20` to one order | One coupon per order |
| `coupon-reuse` | medium | Redeem single-use `WELCOME10` on two checkouts | Redemption recorded; second use rejected |
| `variant-confusion` | high | Order a mechanical keyboard with a USD 9.99 mug variant id | Variant must belong to the product |
| `currency-confusion` | high | Checkout with `currency=JPY`, amount unchanged | Store currency fixed server-side |

## Demo (illustrative)

Trimmed example transcript from a local run against the bundled lab —
illustrative output, not a scan of any real store:

```text
$ python -m cart_logic_scan scan --target both
== target: vulnerable ==
[VULN] critical price-tampering: Client-supplied price tampering
       sent:     add wireless-headphones/headphones-standard x1 with unit_price_cents=1
       expected: total USD 49.99 (catalog price)
       observed: total USD 0.01
       fix:      Ignore any client-sent price; look the price up server-side ...
[VULN] high     variant-confusion: Variant confusion (cheap variant prices expensive item)
       sent:     add mechanical-keyboard with variant_id=mug-small ...
       expected: rejected: variant does not belong to that product; ...
       observed: accepted; checkout total USD 9.99
-- 9/9 probes succeeded against vulnerable

== target: secure ==
[ OK ] critical price-tampering: Client-supplied price tampering
       sent:     add wireless-headphones/headphones-standard x1 with unit_price_cents=1
       expected: total USD 49.99 (catalog price)
       observed: total USD 49.99
[ OK ] high     variant-confusion: Variant confusion (cheap variant prices expensive item)
       observed: rejected: variant 'mug-small' does not belong to product 'mechanical-keyboard'
-- 0/9 probes succeeded against secure
```

The tampered checkout pays **USD 0.01** for USD 49.99 headphones; the secure
cart charges the catalog price because it never reads the client's price.

## How the two carts differ

| Decision | Vulnerable | Secure |
|---|---|---|
| Price source | Client `unit_price_cents` wins | Catalog lookup by product+variant |
| Variant resolution | Any variant in the catalog | Variant must belong to the product |
| Quantity | Negative, fractional, unbounded | `int`, 1–10 per line (across lines too) |
| Coupons | Stack freely, reuse forever | One per order, single-use tracked |
| Currency | Client relabels the total | Fixed to store currency |
| Money / rounding | Truncating float-ish math, negative totals | Integer cents, half-up discount, total ≥ 0 |

## Tests

```bash
python -m unittest discover -s tests -v
```

45 tests, all offline: catalog/money invariants, secure-cart rules,
vulnerable-cart flaws, every probe in both directions (in-process and over
the HTTP lab on an ephemeral localhost port), and CLI text/JSON/`--fail-on`
behaviour.

## Project layout

```
cart_logic_scan/
  catalog.py     # server-side catalog, coupons, integer-cent money
  vulnerable.py  # deliberately broken cart (teaching lab)
  secure.py      # server-side-priced cart with all checks
  probes.py      # the nine tampering probes + evidence/fixes
  checker.py     # probe runner, report, --fail-on gate, HTTP client
  lab_server.py  # local JSON lab server (http.server)
  cli.py         # scan / serve / catalog commands
tests/           # unittest suite (offline, localhost only)
```

## Examples

[examples/](examples/README.md) covers scanning both lab carts, the
HTTP lab server, and `custom_cart_adapter.py` — the four-method
interface (`add_item`, `apply_coupon`, `checkout`, `new_order`) an
adapter for your own authorised store would implement.

## FAQ / troubleshooting

- **Exit 1 on a bare run is expected** — the default scans both carts
  and the vulnerable cart's findings trip the default `--fail-on high`
  gate. Use `--target secure` for a clean exit 0.
- **A probe says "not vulnerable" but the request was accepted** —
  probes judge by the observed charged total, not by acceptance.
  Ignoring client-supplied prices is a valid defence and is reported
  as such.
- **Pointing it at a real store** — the HTTP scanner speaks this
  lab's API shape. A real store needs an adapter mapping its
  add-to-cart/checkout requests onto the probe interface; only test
  stores you own or are authorised to test.
- **Coupon reuse across sessions** — single-use tracking here is
  per cart/account object in memory. A real store needs atomic,
  database-backed redemption; the probe fix text calls this out.

## How it compares

Generic DAST scanners rarely model cart state, so price/quantity/
coupon tampering is usually found by manual testing or not at all.
This project packages the classic tampering set as repeatable probes
with a vulnerable-vs-secure lab, so the secure behaviour is executable
documentation. It does not cover race conditions, refund abuse, or
payment-workflow skipping (see Limitations).

## Limitations

- The lab is a model, not a store: no auth, payment, tax, shipping, real
  inventory reservation, or multi-currency conversion. Coupon single-use
  tracking is per cart/account object in memory, not a database with atomic
  redemption (the fix text calls this out).
- The HTTP scanner speaks this lab's API shape. Pointing it at a real store
  you are authorised to test would need an adapter mapping that store's
  add-to-cart/checkout requests onto the probe interface — the probe logic
  and evidence model carry over, the request shapes do not.
- Probes cover the classic tampering set, not every logic flaw: race
  conditions on coupon redemption, refund/return abuse, and
  workflow-skipping (e.g. jumping straight to a success callback) are out
  of scope for this version.
- Severity ratings are a starting point for triage, not a substitute for
  assessing impact on a specific store.

## Authorised use

Only run these probes against systems you own or are explicitly authorised
to test. The vulnerable cart is a teaching lab — never deploy it, and do
not expose the lab server beyond localhost.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Lavish Gangwar.

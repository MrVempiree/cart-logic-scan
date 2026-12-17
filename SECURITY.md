# Security Policy

## Authorised use only

`cart-logic-scan` is a defensive teaching and testing tool. Only run its
probes against stores, carts and APIs that you own or are explicitly
authorised to test. Tampering with prices, quantities or coupons on a
store you do not own may be unlawful and may cause real financial loss.

The bundled lab server binds to `127.0.0.1` by default and contains a
deliberately vulnerable cart. Do not expose it to a network.

## Reporting a vulnerability in this project

If you find a security issue in this tool itself (for example, the lab
server doing something unsafe beyond its documented intentionally
vulnerable cart behaviour), please open a GitHub issue with a minimal
reproduction, or contact the maintainer privately first if the issue
could put users at risk. Please do not include secrets or third-party
personal data in reports.

## Scope notes

- The vulnerable cart's flaws are intentional and documented; they are
  not vulnerabilities in this project.
- The tool has zero runtime dependencies (Python standard library only)
  and makes no network requests except to a lab URL you explicitly pass
  with `--url`.

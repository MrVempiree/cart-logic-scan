# cart-logic-scan examples

Everything here is local: the bundled vulnerable/secure lab carts and
the localhost lab server. Only run probes against systems you own or
are explicitly authorised to test, and never deploy the vulnerable
cart or expose the lab server beyond localhost.

## Scan the bundled carts

```bash
# Both carts (default). Exit 1: vulnerable findings trip the gate.
python3 -m cart_logic_scan scan --target both

# Secure cart only: exit 0.
python3 -m cart_logic_scan scan --target secure

# JSON report, stricter gate, saved to a file as well
python3 -m cart_logic_scan scan --target both --format json \
  --fail-on medium --output report.json

# Inspect the lab catalog / probe list
python3 -m cart_logic_scan catalog
python3 -m cart_logic_scan scan --list-probes
```

## HTTP lab

```bash
python3 -m cart_logic_scan serve --port 8765   # terminal 1
python3 -m cart_logic_scan scan --url http://127.0.0.1:8765/vulnerable
python3 -m cart_logic_scan scan --url http://127.0.0.1:8765/secure
```

## Adapting to your own cart

`custom_cart_adapter.py` shows the four-method interface the probes
need (`add_item`, `apply_coupon`, `checkout`, `new_order`) wrapped
around the bundled secure cart:

```bash
python3 examples/custom_cart_adapter.py   # expect 0/9 probes, exit 0
```

For a real store you are authorised to test, the adapter would issue
that store's add-to-cart/coupon/checkout requests instead — the probe
logic and evidence model carry over, the request shapes do not.

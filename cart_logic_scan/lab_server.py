"""Local lab server: both carts behind a tiny JSON HTTP API.

    python -m cart_logic_scan serve --port 8765

Endpoints (mode is ``vulnerable`` or ``secure``)::

    GET  /health
    GET  /catalog
    POST /<mode>/add       {product_id, variant_id, quantity,
                            unit_price_cents?, currency?}
    POST /<mode>/coupon    {code}
    POST /<mode>/checkout  {}
    POST /<mode>/reset     {}

Send an ``X-Session-Id`` header to keep one cart across requests
(the scanner does this automatically). Binds to 127.0.0.1 by default;
this is a teaching lab, not a store -- do not expose it publicly.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .base import CartError
from .catalog import catalog_as_dict
from .secure import SecureCart
from .vulnerable import VulnerableCart

_MODES = {"vulnerable": VulnerableCart, "secure": SecureCart}


class _LabHandler(BaseHTTPRequestHandler):
    server_version = "cart-logic-scan-lab/0.1"
    # (mode, session_id) -> cart; guarded by _lock
    _carts: dict[tuple[str, str], object] = {}
    _lock = threading.Lock()

    def log_message(self, *args) -> None:  # keep the lab quiet
        pass

    # -- helpers ---------------------------------------------------------
    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _cart(self, mode: str):
        session = self.headers.get("X-Session-Id", "default")
        key = (mode, session)
        with self._lock:
            if key not in self._carts:
                self._carts[key] = _MODES[mode]()
            return self._carts[key]

    # -- routes ----------------------------------------------------------
    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(200, {"ok": True, "service": "cart-logic-scan lab"})
        elif self.path == "/catalog":
            self._send_json(200, catalog_as_dict())
        else:
            self._send_json(404, {"error": f"not found: {self.path}"})

    def do_POST(self) -> None:
        parts = [p for p in self.path.split("/") if p]
        if len(parts) != 2 or parts[0] not in _MODES:
            self._send_json(
                404,
                {"error": "use POST /vulnerable/<action> or /secure/<action>"},
            )
            return
        mode, action = parts
        try:
            length = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            self._send_json(400, {"error": "request body must be JSON"})
            return
        cart = self._cart(mode)
        try:
            if action == "add":
                result = cart.add_item(
                    payload.get("product_id"),
                    payload.get("variant_id"),
                    quantity=payload.get("quantity", 1),
                    unit_price_cents=payload.get("unit_price_cents"),
                    currency=payload.get("currency"),
                )
            elif action == "coupon":
                result = cart.apply_coupon(payload.get("code", ""))
            elif action == "checkout":
                result = cart.checkout()
            elif action == "reset":
                cart.new_order()
                result = {"ok": True}
            else:
                self._send_json(404, {"error": f"unknown action: {action}"})
                return
        except CartError as exc:
            self._send_json(400, {"error": str(exc)})
            return
        self._send_json(200, result)


def make_server(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), _LabHandler)


def serve(host: str = "127.0.0.1", port: int = 8765) -> None:
    server = make_server(host, port)
    print(f"cart-logic-scan lab on http://{host}:{port}")
    print(f"  vulnerable cart: http://{host}:{port}/vulnerable")
    print(f"  secure cart:     http://{host}:{port}/secure")
    print("Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped.")
    finally:
        server.server_close()

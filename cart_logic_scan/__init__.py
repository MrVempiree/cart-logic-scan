"""cart-logic-scan: e-commerce business-logic tampering detector.

A local vulnerable-vs-secure cart lab plus a probe suite for the
price/quantity/coupon/variant/currency tampering flaws that show up
again and again in real store checkouts. Stdlib only.

Authorised use only: test stores you own or are authorised to test.
"""

from .base import CartError
from .checker import run_probes, scan_http, scan_local
from .probes import PROBES, ProbeResult
from .secure import SecureCart
from .vulnerable import VulnerableCart

__version__ = "0.1.0"

__all__ = [
    "CartError",
    "PROBES",
    "ProbeResult",
    "SecureCart",
    "VulnerableCart",
    "__version__",
    "run_probes",
    "scan_http",
    "scan_local",
]

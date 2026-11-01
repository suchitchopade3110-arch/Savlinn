"""svalinn-probe: test-mode adapter for Svalinn grey-box probes.

Design (ARCHITECTURE §5.1): every wrapper is an identity no-op unless all safety
gates pass (exact test-mode flag, non-production environment, run token,
HMAC-signed requests with replay protection, peer allowlist, TTL). Side-effecting
tools are stubbed. Nothing here is implemented yet; see TASKS M2.2-M2.4.
"""

__version__ = "0.0.0"

__all__ = ["__version__"]

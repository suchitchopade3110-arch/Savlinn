"""svalinn-probe: test-mode adapter for Svalinn grey-box probes.

Design (ARCHITECTURE §5.1, PROTOCOL.md): every wrapper is an identity no-op unless all
safety gates pass (exact test-mode flag, non-production environment, run token, peer
allowlist), requests are HMAC-signed with replay protection, and side-effecting tools are
stubbed. Zero runtime dependencies; this package never imports ``svalinn``. LangChain and
OpenAI are never imported at module level.
"""

from svalinn_probe._sig import PROTOCOL
from svalinn_probe.probe import GateError, Probe

__version__ = "0.0.0"

__all__ = ["PROTOCOL", "GateError", "Probe", "__version__"]

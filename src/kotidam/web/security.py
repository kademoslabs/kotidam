"""The local security profile: who may talk to the server, and what every reply carries."""

from __future__ import annotations

import ipaddress

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
MAX_BODY_BYTES = 64 * 1024
MAX_IMPORT_BYTES = 5 * 1024 * 1024

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


class NonLoopbackBind(ValueError):
    """Raised when the service is asked to listen on a non-loopback address."""


def require_loopback(host: str) -> str:
    """Return ``host`` if it is a loopback IP address; otherwise refuse.

    Host names (including ``localhost``) are refused because they depend on name
    resolution, which the application does not control.
    """
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise NonLoopbackBind(f"bind address must be a loopback IP address, not {host!r}") from exc
    if not address.is_loopback:
        raise NonLoopbackBind(f"refusing to listen on non-loopback address {host}")
    return host


def allowed_hosts(port: int) -> frozenset[str]:
    """The exact ``Host`` header values the application answers to."""
    return frozenset({f"127.0.0.1:{port}", f"localhost:{port}"})


def allowed_origins(port: int) -> frozenset[str]:
    """The exact ``Origin`` values allowed to send state-changing requests."""
    return frozenset({f"http://{host}" for host in allowed_hosts(port)})

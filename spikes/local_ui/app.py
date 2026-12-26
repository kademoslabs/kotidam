"""A minimal loopback-only web application with the local security profile applied.

It demonstrates, with tests, the controls a browser UI on ``127.0.0.1`` needs:

* refuse to listen on anything but a loopback address;
* accept only an exact allowlist of ``Host`` values (defence against DNS rebinding);
* reject state-changing requests whose ``Origin`` is not the application itself
  (defence against cross-site request forgery);
* send a strict Content-Security-Policy and related headers;
* expose no interactive API documentation.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Awaitable, Callable
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.responses import FileResponse, JSONResponse

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787
STATIC_DIR = Path(__file__).parent / "static"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
MAX_BODY_BYTES = 64 * 1024

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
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


def _refuse(status: int, reason: str) -> JSONResponse:
    response = JSONResponse({"error": reason}, status_code=status)
    response.headers.update(SECURITY_HEADERS)
    return response


def create_app(port: int = DEFAULT_PORT) -> FastAPI:
    """Build the application for a given port. The port fixes the allowed Host values."""
    hosts = allowed_hosts(port)
    origins = allowed_origins(port)
    # No /docs, /redoc or /openapi.json: nothing is exposed that the UI does not need.
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def enforce_local_profile(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if request.headers.get("host", "") not in hosts:
            return _refuse(421, "unrecognised host")
        if request.method not in SAFE_METHODS:
            # Browsers always send Origin on cross-site state-changing requests.
            # A missing Origin is refused too, so the check cannot be skipped.
            if request.headers.get("origin") not in origins:
                return _refuse(403, "cross-origin request refused")
            declared = request.headers.get("content-length", "0")
            if not declared.isdigit() or int(declared) > MAX_BODY_BYTES:
                return _refuse(413, "request body too large")
        response = await call_next(request)
        response.headers.update(SECURITY_HEADERS)
        return response

    @app.get("/")
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html", media_type="text/html")

    @app.get("/static/app.js")
    async def script() -> FileResponse:
        return FileResponse(STATIC_DIR / "app.js", media_type="text/javascript")

    @app.get("/static/app.css")
    async def stylesheet() -> FileResponse:
        return FileResponse(STATIC_DIR / "app.css", media_type="text/css")

    @app.get("/api/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "mode": "local"}

    @app.post("/api/echo")
    async def echo(request: Request) -> dict[str, int]:
        """A stand-in for any state-changing endpoint; used to test the Origin check."""
        body = await request.body()
        return {"received_bytes": len(body)}

    return app

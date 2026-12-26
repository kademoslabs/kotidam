"""Run the spike: ``python -m spikes.local_ui [--port 8787]``."""

from __future__ import annotations

import argparse

import uvicorn

from spikes.local_ui.app import DEFAULT_HOST, DEFAULT_PORT, create_app, require_loopback


def main() -> None:
    """Start the loopback-only server."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args()
    host = require_loopback(args.host)
    print(f"Kotidam local UI spike: http://{host}:{args.port}  (Ctrl+C to stop)")
    uvicorn.run(
        create_app(args.port),
        host=host,
        port=args.port,
        log_level="warning",
        server_header=False,
        date_header=False,
    )


if __name__ == "__main__":
    main()

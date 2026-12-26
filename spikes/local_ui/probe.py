"""Start the spike server, request the page from the same machine and report the result.

Run inside an empty network namespace by ``test_app.py`` to show that the UI works
with no network at all, and that the namespace really has no route out.
"""

from __future__ import annotations

import json
import socket
import threading
import time
import urllib.request

import uvicorn

from spikes.local_ui.app import DEFAULT_HOST, create_app

PORT = 18787
OUTSIDE_ADDRESS = ("192.0.2.1", 53)  # TEST-NET-1: reserved for documentation, never routed


def outside_is_reachable() -> bool:
    """Try to open a connection to an address outside this machine."""
    try:
        with socket.create_connection(OUTSIDE_ADDRESS, timeout=1):
            return True
    except OSError:
        return False


def main() -> None:
    """Serve, fetch the home page and the health endpoint, and print a JSON report."""
    server = uvicorn.Server(
        uvicorn.Config(create_app(PORT), host=DEFAULT_HOST, port=PORT, log_level="error")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    report: dict[str, object] = {"started": server.started}
    if server.started:
        base = f"http://{DEFAULT_HOST}:{PORT}"
        with urllib.request.urlopen(f"{base}/", timeout=5) as page:  # noqa: S310
            report["page_status"] = page.status
            report["page_has_title"] = b"<title>Kotidam" in page.read()
        with urllib.request.urlopen(f"{base}/api/health", timeout=5) as health:  # noqa: S310
            report["health"] = json.loads(health.read())
    report["outside_reachable"] = outside_is_reachable()
    server.should_exit = True
    thread.join(timeout=5)
    print(json.dumps(report))


if __name__ == "__main__":
    main()

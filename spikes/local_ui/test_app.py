"""Negative security tests and egress tests for the local UI spike."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from spikes.local_ui.app import (
    SECURITY_HEADERS,
    STATIC_DIR,
    NonLoopbackBind,
    create_app,
    require_loopback,
)

PORT = 8787
BASE = f"http://127.0.0.1:{PORT}"
REPO_ROOT = Path(__file__).resolve().parents[2]

# --- outbound connection recorder -------------------------------------------------
# Python reports every socket connection and name lookup to "audit hooks".
# A hook cannot be removed once installed, so it is switched on and off with a flag.
_recording = False
_outbound: list[str] = []


def _is_local(host: object) -> bool:
    if not isinstance(host, str) or host in ("", "localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _audit(event: str, args: tuple[object, ...]) -> None:
    if not _recording:
        return
    if event == "socket.connect":
        address = args[1]
        host = address[0] if isinstance(address, tuple) else None
        if host is not None and not _is_local(host):
            _outbound.append(f"connect {host}")
    elif event == "socket.getaddrinfo" and not _is_local(args[0]):
        _outbound.append(f"lookup {args[0]}")


sys.addaudithook(_audit)


@pytest.fixture
def outbound() -> Iterator[list[str]]:
    """Record any attempt to reach a non-loopback address during a test."""
    global _recording
    _outbound.clear()
    _recording = True
    try:
        yield _outbound
    finally:
        _recording = False


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app(PORT), base_url=BASE)


# --- the page opens ---------------------------------------------------------------


def test_home_page_and_health_work_without_any_account(client: TestClient) -> None:
    page = client.get("/")
    assert page.status_code == 200
    assert "<title>Kotidam" in page.text
    assert client.get("/api/health").json() == {"status": "ok", "mode": "local"}


def test_localhost_name_is_also_accepted(client: TestClient) -> None:
    assert client.get("/", headers={"host": f"localhost:{PORT}"}).status_code == 200


# --- DNS rebinding: unexpected Host values ----------------------------------------


@pytest.mark.parametrize(
    "host",
    [
        "attacker.example",
        f"attacker.example:{PORT}",
        "127.0.0.1",  # right address, missing port
        "127.0.0.1:9999",  # right address, wrong port
        f"127.0.0.1.attacker.example:{PORT}",
        f"localhost.attacker.example:{PORT}",
        f"LOCALHOST:{PORT}@attacker.example",
        "",
    ],
)
def test_unexpected_host_header_is_refused(client: TestClient, host: str) -> None:
    response = client.get("/api/health", headers={"host": host})
    assert response.status_code == 421
    assert "status" not in response.json()


# --- cross-site request forgery: unexpected Origin values -------------------------


def test_same_origin_post_is_accepted(client: TestClient) -> None:
    response = client.post("/api/echo", content=b"hello", headers={"origin": BASE})
    assert response.status_code == 200
    assert response.json() == {"received_bytes": 5}


@pytest.mark.parametrize(
    "origin",
    [
        "https://attacker.example",
        "http://127.0.0.1:9999",
        f"https://127.0.0.1:{PORT}",  # wrong scheme
        f"http://127.0.0.1:{PORT}.attacker.example",
        "null",
        None,  # header absent
    ],
)
def test_cross_origin_post_is_refused(client: TestClient, origin: str | None) -> None:
    headers = {"origin": origin} if origin is not None else {}
    assert client.post("/api/echo", content=b"x", headers=headers).status_code == 403


def test_oversized_post_is_refused(client: TestClient) -> None:
    response = client.post("/api/echo", content=b"x" * (64 * 1024 + 1), headers={"origin": BASE})
    assert response.status_code == 413


def test_no_cors_headers_are_ever_sent(client: TestClient) -> None:
    response = client.get("/api/health", headers={"origin": "https://attacker.example"})
    assert not [h for h in response.headers if h.lower().startswith("access-control-")]


# --- browser security headers ------------------------------------------------------


@pytest.mark.parametrize("path", ["/", "/api/health", "/static/app.js", "/missing"])
def test_security_headers_on_every_response(client: TestClient, path: str) -> None:
    response = client.get(path)
    for name, value in SECURITY_HEADERS.items():
        assert response.headers[name] == value


def test_refusals_also_carry_security_headers(client: TestClient) -> None:
    response = client.get("/", headers={"host": "attacker.example"})
    assert (
        response.headers["Content-Security-Policy"] == SECURITY_HEADERS["Content-Security-Policy"]
    )


def test_content_security_policy_forbids_inline_and_remote_code() -> None:
    policy = SECURITY_HEADERS["Content-Security-Policy"]
    assert "'unsafe-inline'" not in policy
    assert "'unsafe-eval'" not in policy
    assert "http" not in policy  # no remote source is allowed
    assert "frame-ancestors 'none'" in policy


def test_api_documentation_is_not_exposed(client: TestClient) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


# --- no third-party resources in the page -----------------------------------------


def test_static_files_reference_no_external_urls() -> None:
    for path in STATIC_DIR.iterdir():
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"(?:https?:)?//[\w.-]+\.\w+", text), path.name
        if path.suffix == ".html":
            assert not re.search(r"<script(?![^>]*\bsrc=)", text), "inline script"
            assert "style=" not in text, "inline style"


# --- loopback-only bind -------------------------------------------------------------


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "127.0.0.2"])
def test_loopback_addresses_are_allowed(host: str) -> None:
    assert require_loopback(host) == host


@pytest.mark.parametrize(
    "host",
    ["0.0.0.0", "::", "192.168.1.10", "10.0.0.1", "localhost", "example.com", ""],  # noqa: S104
)
def test_non_loopback_bind_is_refused(host: str) -> None:
    with pytest.raises(NonLoopbackBind):
        require_loopback(host)


# --- egress -------------------------------------------------------------------------


def test_recorder_notices_an_outbound_attempt(outbound: list[str]) -> None:
    """Prove the recorder works, so that an empty record below means something."""
    import socket

    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.0.2.1", 9))  # UDP connect sends nothing
    except OSError:
        pass
    finally:
        probe.close()
    assert outbound == ["connect 192.0.2.1"]


def test_serving_requests_makes_no_outbound_connection(outbound: list[str]) -> None:
    client = TestClient(create_app(PORT), base_url=BASE)
    client.get("/")
    client.get("/static/app.js")
    client.get("/api/health")
    client.post("/api/echo", content=b"x", headers={"origin": BASE})
    assert outbound == []


@pytest.mark.netns
def test_ui_works_inside_an_empty_network_namespace() -> None:
    """Run the real server where no network exists except loopback."""
    unshare, ip = shutil.which("unshare"), shutil.which("ip")
    if not (sys.platform == "linux" and unshare and ip):
        pytest.skip("needs Linux with unshare and ip")
    command = [
        unshare, "--user", "--map-root-user", "--net", "sh", "-c",
        f'"{ip}" link set lo up && exec "{sys.executable}" -m spikes.local_ui.probe',
    ]  # fmt: skip
    result = subprocess.run(  # noqa: S603
        command, cwd=REPO_ROOT, capture_output=True, text=True, timeout=60, check=False
    )
    if result.returncode != 0 and "unshare" in result.stderr:
        reason = f"unprivileged network namespaces are not available: {result.stderr.strip()}"
        if os.environ.get("KOTIDAM_REQUIRE_NETNS") == "1":
            pytest.fail(reason)  # in CI a skipped egress check must not look like a pass
        pytest.skip(reason)
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout.strip().splitlines()[-1])
    assert report == {
        "started": True,
        "page_status": 200,
        "page_has_title": True,
        "health": {"status": "ok", "mode": "local"},
        "outside_reachable": False,
    }

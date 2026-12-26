"""Shared test fixtures."""

from __future__ import annotations

import ipaddress
import sqlite3
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from kotidam import paths, runtime
from kotidam.core.catalogue_store import import_standards
from kotidam.storage import connect, migrate
from kotidam.web.app import AppConfig, create_app
from kotidam.web.sessions import issue_bootstrap_code

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="session")
def standards_root() -> Path:
    """The directory holding the pinned standards."""
    return REPO_ROOT / "standards"


@pytest.fixture(scope="session")
def _catalogue_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A migrated database with the standards imported, built once per test run."""
    path = tmp_path_factory.mktemp("template") / "template.sqlite3"
    connection = connect(path)
    migrate(connection)
    import_standards(connection, REPO_ROOT / "standards")
    connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    connection.close()
    return path


@pytest.fixture
def db(_catalogue_template: Path, tmp_path: Path) -> Iterator[sqlite3.Connection]:
    """A fresh copy of the template database for one test."""
    path = tmp_path / "kotidam.sqlite3"
    path.write_bytes(_catalogue_template.read_bytes())
    connection = connect(path)
    yield connection
    connection.close()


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
def home(_catalogue_template: Path, tmp_path: Path) -> runtime.Home:
    """A prepared private data folder holding a copy of the template database."""
    root = tmp_path / "home"
    layout = runtime.Home(root)
    for directory in (root, layout.run_dir, layout.backups):
        paths.ensure_private_dir(directory)
    paths.write_private_file(layout.database, _catalogue_template.read_bytes())
    return layout


PORT = 8787
ORIGIN = f"http://127.0.0.1:{PORT}"


@pytest.fixture
def anonymous(home: runtime.Home) -> TestClient:
    """A browser that has not signed in."""
    app = create_app(AppConfig(database=home.database, run_dir=home.run_dir, port=PORT))
    return TestClient(app, base_url=ORIGIN, headers={"Origin": ORIGIN})


@pytest.fixture
def client(anonymous: TestClient, home: runtime.Home) -> TestClient:
    """A browser that has signed in with a one-time code."""
    code = issue_bootstrap_code(home.run_dir)
    token = anonymous.post("/api/session", json={"code": code}).json()["token"]
    anonymous.headers["Authorization"] = f"Bearer {token}"
    return anonymous


from .test_ai import ollama  # noqa: E402, F401  (shared fake model server fixture)

"""Setting up the data directory, tracking the running server, and health checks."""

from __future__ import annotations

import html
import http.client
import json
import os
import sqlite3
import sys
import webbrowser
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import kotidam
from kotidam import paths
from kotidam.core import catalogue_store, guidance
from kotidam.standards import ManifestError, verify_manifest
from kotidam.storage import MigrationError, open_database, pending_migration, schema_version
from kotidam.web import security
from kotidam.web.sessions import BOOTSTRAP_FILE, issue_bootstrap_code

SERVER_FILE = "server.json"
OPEN_FILE = "open.html"


@dataclass(frozen=True)
class Home:
    """The data directory and the fixed places inside it."""

    root: Path

    @property
    def database(self) -> Path:
        return self.root / paths.DATABASE_NAME

    @property
    def run_dir(self) -> Path:
        return self.root / "run"

    @property
    def backups(self) -> Path:
        return self.root / "backups"


def prepare(root: Path | None = None) -> tuple[Home, sqlite3.Connection, list[str]]:
    """Make the data directory ready and return an open database.

    Safe to run repeatedly: creates what is missing, applies pending schema
    changes, imports the pinned standards and built-in guidance if absent.
    Returns notes describing what was done.
    """
    home = Home(root or paths.default_home())
    notes: list[str] = []
    if not home.root.exists():
        notes.append(f"Created the data folder {home.root}")
    elif not home.database.exists():
        ours = {home.run_dir.name, home.backups.name}
        others = sorted(e.name for e in home.root.iterdir() if e.name not in ours)
        if others:
            # Kotidam makes its folder private and can later delete what it put there.
            # It must not move into a folder that holds somebody's other files.
            raise paths.InsecurePermissions(
                f"{home.root} already holds other files ({', '.join(others[:3])}"
                f"{', ...' if len(others) > 3 else ''}). Choose a new or empty folder."
            )
    for directory in (home.run_dir, home.backups):
        if directory.is_symlink():
            raise paths.InsecurePermissions(
                f"{directory} is a link to somewhere else. Remove it; Kotidam makes its own."
            )
    if pending_migration(home.database) and running_server(home):
        raise MigrationError(
            "This data needs updating for this version, and Kotidam is still running on it. "
            "Stop it first: kotidam stop"
        )
    for directory in (home.root, home.run_dir, home.backups):
        paths.ensure_private_dir(directory)
        paths.check_private(directory)
    fresh = not home.database.exists()
    connection = open_database(home.database)
    if fresh:
        notes.append("Created the database")
    for result in catalogue_store.import_standards(connection, paths.standards_root()):
        if result.newly_imported:
            notes.append(f"Imported {result.standard_id} ({result.requirements} entries)")
    for pack in guidance.import_builtin_packs(connection, paths.guidance_root()):
        if pack["changed"]:
            notes.append(f"Installed guidance pack {pack['id']} {pack['version']}")
    return home, connection, notes


def read_server(home: Home) -> dict[str, Any] | None:
    """The record left by a running server, if it is well formed."""
    try:
        record = json.loads((home.run_dir / SERVER_FILE).read_text(encoding="utf-8"))
        return {
            "pid": int(record["pid"]),
            "port": int(record["port"]),
            "instance": str(record["instance"]),
        }
    except (OSError, ValueError, KeyError, TypeError):
        return None


def write_server(home: Home, port: int, instance: str) -> None:
    """Record this process as the running server."""
    record = {"pid": os.getpid(), "port": port, "instance": instance}
    paths.write_private_file(home.run_dir / SERVER_FILE, json.dumps(record).encode("utf-8"))


def clear_server(home: Home) -> None:
    """Remove the server record and any unused sign-in material."""
    for name in (SERVER_FILE, BOOTSTRAP_FILE, OPEN_FILE):
        (home.run_dir / name).unlink(missing_ok=True)


def health(port: int, timeout: float = 2.0) -> dict[str, Any] | None:
    """Ask a server on the loopback address who it is. ``None`` if nobody answers."""
    connection = http.client.HTTPConnection(security.DEFAULT_HOST, port, timeout=timeout)
    try:
        connection.request("GET", "/api/health")
        response = connection.getresponse()
        body = response.read(4096)
        if response.status != 200:
            return None
        parsed = json.loads(body)
        return parsed if isinstance(parsed, dict) else None
    except (OSError, http.client.HTTPException, ValueError):
        return None
    finally:
        connection.close()


def running_server(home: Home) -> dict[str, Any] | None:
    """The server record, only if that exact server is answering right now."""
    record = read_server(home)
    if record is None:
        return None
    answer = health(record["port"])
    if answer is None or answer.get("instance") != record["instance"]:
        return None
    return record


def sign_in_url(home: Home, port: int) -> str:
    """A fresh one-time sign-in link. The code sits after '#', which browsers never send."""
    code = issue_bootstrap_code(home.run_dir)
    return f"http://{security.DEFAULT_HOST}:{port}/#code={code}"


def open_browser(home: Home, url: str) -> bool:
    """Open the sign-in link in the default browser without exposing it to other users.

    The link is written to an owner-only page that forwards the browser, so the
    one-time code never appears in the list of running programs.
    """
    page = (
        '<!doctype html><meta charset="utf-8"><title>Opening Kotidam</title>'
        f'<meta http-equiv="refresh" content="0;url={html.escape(url, quote=True)}">'
        "<p>Opening Kotidam…</p>"
    )
    target = home.run_dir / OPEN_FILE
    paths.write_private_file(target, page.encode("utf-8"))
    try:
        return webbrowser.open(target.as_uri())
    except (webbrowser.Error, OSError):
        return False


@dataclass(frozen=True)
class Check:
    """One line of the doctor's report."""

    name: str
    ok: bool
    detail: str
    fix: str = ""


def diagnose(root: Path | None = None) -> list[Check]:
    """Check the installation. Reads only; nothing is sent anywhere."""
    home = Home(root or paths.default_home())
    checks: list[Check] = []

    version = ".".join(str(part) for part in sys.version_info[:3])
    checks.append(
        Check("Python", sys.version_info >= (3, 12), version, "Kotidam needs Python 3.12 or newer.")
    )
    checks.append(Check("Kotidam", True, kotidam.__version__))

    probe = sqlite3.connect(":memory:")
    try:
        probe.execute("CREATE VIRTUAL TABLE t USING fts5(x)")
        checks.append(Check("Search engine (SQLite FTS5)", True, sqlite3.sqlite_version))
    except sqlite3.Error:
        checks.append(
            Check(
                "Search engine (SQLite FTS5)",
                False,
                "not available in this Python's SQLite",
                "Install Python with uv: 'uv python install 3.14'.",
            )
        )
    finally:
        probe.close()

    try:
        manifest = verify_manifest(paths.standards_root())
        names = ", ".join(f"{s['id']} {s['version']}" for s in manifest["standards"])
        checks.append(Check("Bundled standards", True, f"{names}; checksums match"))
    except (ManifestError, OSError) as exc:
        checks.append(Check("Bundled standards", False, str(exc), "Reinstall Kotidam."))

    try:
        from kotidam.core import lessons

        lessons.library.cache_clear()
        count = len(lessons.library())
        checks.append(Check("Lessons", count > 0, f"{count} readable, no network or AI needed"))
    except (lessons.LessonError, OSError) as exc:
        checks.append(Check("Lessons", False, str(exc), "Reinstall Kotidam."))

    ui = Path(__file__).parent / "web" / "ui" / "index.html"
    checks.append(
        Check(
            "Browser UI files",
            ui.is_file(),
            "present" if ui.is_file() else "missing",
            "Reinstall Kotidam.",
        )
    )

    if not home.root.exists():
        checks.append(
            Check(
                "Data folder",
                False,
                f"{home.root} does not exist yet",
                "Run 'kotidam start' to create it.",
            )
        )
        return checks
    try:
        paths.check_private(home.root)
        checks.append(Check("Data folder", True, f"{home.root} (private to you)"))
    except paths.InsecurePermissions as exc:
        checks.append(Check("Data folder", False, str(exc), paths.privacy_fix(home.root)))

    if home.database.exists():
        try:
            paths.check_private(home.database)
            connection = sqlite3.connect(f"file:{home.database}?mode=ro", uri=True)
            connection.row_factory = sqlite3.Row
            try:
                intact = connection.execute("PRAGMA quick_check").fetchone()[0] == "ok"
                schema = schema_version(connection)
                counts = {
                    row["id"]: row["requirements"]
                    for row in catalogue_store.list_standards(connection)
                }
                total = connection.execute("SELECT count(*) FROM project").fetchone()[0]
            finally:
                connection.close()
            checks.append(
                Check(
                    "Database",
                    intact,
                    f"schema {schema}, {total} project(s)",
                    "Restore a backup with 'kotidam restore <file>'.",
                )
            )
            expected = {"asvs:5.0.0": 345, "aisvs:1.01": 213}
            checks.append(
                Check(
                    "Imported standards",
                    counts == expected,
                    ", ".join(f"{k}: {v} requirements" for k, v in sorted(counts.items()))
                    or "none",
                    "Run 'kotidam init'.",
                )
            )
        except (sqlite3.Error, MigrationError, paths.InsecurePermissions) as exc:
            checks.append(
                Check(
                    "Database", False, str(exc), "Restore a backup with 'kotidam restore <file>'."
                )
            )
    else:
        checks.append(Check("Database", False, "not created yet", "Run 'kotidam start'."))

    record = running_server(home)
    if record:
        detail = f"running on http://{security.DEFAULT_HOST}:{record['port']}"
    else:
        detail = "not running"
    checks.append(Check("Server", True, detail))
    return checks

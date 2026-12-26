"""Database connections and forward-only schema migrations.

Migrations are numbered SQL files shipped inside the package. Each is applied
once, inside a transaction, and its checksum is recorded. A database is refused
if an applied migration has since changed, or if it was written by a newer
version of Kotidam than the one running.
"""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path

from kotidam.paths import PRIVATE_FILE_MODE, check_private

_MIGRATION_NAME = re.compile(r"^(\d{4})_[a-z0-9_]+\.sql$")
APPLICATION_ID = 0x4B4F5449  # "KOTI": marks a file as a Kotidam database


class MigrationError(Exception):
    """Raised when the database schema cannot be brought to the expected state."""


def utc_now() -> str:
    """The current time as an ISO 8601 string in UTC."""
    return datetime.now(UTC).isoformat(timespec="seconds")


def connect(path: Path | str) -> sqlite3.Connection:
    """Open a connection with the safety settings every connection must have."""
    connection = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA trusted_schema = OFF")
    connection.execute("PRAGMA busy_timeout = 5000")
    if str(path) != ":memory:":
        connection.execute("PRAGMA journal_mode = WAL")
    return connection


def _migrations() -> list[tuple[int, str, str]]:
    """All packaged migrations as (version, name, sql), in order."""
    found = []
    for entry in resources.files("kotidam.storage").joinpath("migrations").iterdir():
        match = _MIGRATION_NAME.match(entry.name)
        if match:
            found.append((int(match.group(1)), entry.name, entry.read_text(encoding="utf-8")))
    found.sort()
    if [version for version, _, _ in found] != list(range(1, len(found) + 1)):
        raise MigrationError("migration files are not numbered 0001, 0002, ... without gaps")
    return found


def _checksum(sql: str) -> str:
    return hashlib.sha256(sql.encode("utf-8")).hexdigest()


def schema_version(connection: sqlite3.Connection) -> int:
    """The highest migration applied to this database (0 for a new one)."""
    exists = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migration'"
    ).fetchone()
    if not exists:
        return 0
    row = connection.execute("SELECT max(version) FROM schema_migration").fetchone()
    return int(row[0] or 0)


def migrate(connection: sqlite3.Connection) -> list[int]:
    """Apply any migrations not yet applied. Returns the versions applied now."""
    connection.execute(
        "CREATE TABLE IF NOT EXISTS schema_migration ("
        "version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, "
        "applied_at TEXT NOT NULL)"
    )
    applied = {
        row["version"]: row["checksum"]
        for row in connection.execute("SELECT version, checksum FROM schema_migration")
    }
    migrations = _migrations()
    known = {version for version, _, _ in migrations}
    newer = sorted(set(applied) - known)
    if newer:
        raise MigrationError(
            f"this database was created by a newer version of Kotidam (schema {newer[-1]}); "
            "upgrade Kotidam or restore an older backup"
        )
    done: list[int] = []
    for version, name, sql in migrations:
        checksum = _checksum(sql)
        if version in applied:
            if applied[version] != checksum:
                raise MigrationError(f"migration {name} has changed since it was applied")
            continue
        try:
            connection.execute("BEGIN IMMEDIATE")
            for statement in _split_statements(sql):
                connection.execute(statement)
            connection.execute(
                "INSERT INTO schema_migration VALUES (?, ?, ?, ?)",
                (version, name, checksum, utc_now()),
            )
            connection.execute("COMMIT")
        except sqlite3.Error as exc:
            connection.execute("ROLLBACK")
            raise MigrationError(f"migration {name} failed: {exc}") from exc
        done.append(version)
    connection.execute(f"PRAGMA application_id = {APPLICATION_ID}")
    return done


def _split_statements(sql: str) -> list[str]:
    """Split a migration file into statements using SQLite's own completeness check."""
    statements: list[str] = []
    current = ""
    for line in sql.splitlines(keepends=True):
        current += line
        if sqlite3.complete_statement(current):
            if current.strip().strip(";").strip():
                statements.append(current)
            current = ""
    if current.strip():
        raise MigrationError("migration file ends with an incomplete statement")
    return statements


def open_database(path: Path) -> sqlite3.Connection:
    """Open the application database, creating and migrating it as needed.

    Before changing the schema of an existing database, a copy is saved beside it.
    """
    is_new = not path.exists()
    if not is_new:
        check_private(path)
    connection = connect(path)
    if os.name == "posix":
        path.chmod(PRIVATE_FILE_MODE)
    current = schema_version(connection)
    if not is_new and current and current < len(_migrations()):
        backup_database(connection, path.with_name(f"{path.name}.before-schema-{current + 1}.bak"))
    migrate(connection)
    return connection


def backup_database(connection: sqlite3.Connection, destination: Path) -> Path:
    """Write a consistent copy of the database to an owner-only file."""
    if destination.exists():
        raise FileExistsError(f"{destination} already exists; choose another name")
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, PRIVATE_FILE_MODE)
    os.close(descriptor)
    target = sqlite3.connect(destination)
    try:
        connection.backup(target)
    finally:
        target.close()
    return destination


def restore_database(backup: Path, database: Path) -> Path:
    """Replace the database with a backup, after checking it and saving the current one.

    Returns the path where the previous database was kept.
    """
    probe = sqlite3.connect(f"file:{backup}?mode=ro", uri=True)
    try:
        if probe.execute("PRAGMA application_id").fetchone()[0] != APPLICATION_ID:
            raise MigrationError(f"{backup} is not a Kotidam database")
        if probe.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise MigrationError(f"{backup} is damaged")
        probe.row_factory = sqlite3.Row
        if schema_version(probe) > len(_migrations()):
            raise MigrationError(f"{backup} was created by a newer version of Kotidam")
    except sqlite3.DatabaseError as exc:
        raise MigrationError(f"{backup} is not a readable database: {exc}") from exc
    finally:
        probe.close()
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    previous = database.with_name(f"{database.name}.replaced-{stamp}.bak")
    if database.exists():
        current = connect(database)
        try:
            backup_database(current, previous)
        finally:
            current.close()
        for suffix in ("", "-wal", "-shm"):
            Path(f"{database}{suffix}").unlink(missing_ok=True)
    source = sqlite3.connect(f"file:{backup}?mode=ro", uri=True)
    descriptor = os.open(database, os.O_WRONLY | os.O_CREAT | os.O_EXCL, PRIVATE_FILE_MODE)
    os.close(descriptor)
    target = sqlite3.connect(database)
    try:
        source.backup(target)
    finally:
        source.close()
        target.close()
    return previous

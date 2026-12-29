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


def migrate(connection: sqlite3.Connection, *, upto: int | None = None) -> list[int]:
    """Apply any migrations not yet applied. Returns the versions applied now.

    ``upto`` stops at an earlier schema version; it is used only to work out what a
    database of that version should look like.
    """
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
        if upto is not None and version > upto:
            break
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
            if connection.in_transaction:  # not when BEGIN itself failed, e.g. a locked database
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


def pending_migration(path: Path) -> bool:
    """Whether opening this database would change its schema. Looks without changing anything."""
    if not path.exists():
        return False
    probe = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    try:
        probe.row_factory = sqlite3.Row
        return 0 < schema_version(probe) < len(_migrations())
    except sqlite3.DatabaseError:
        return False  # opening it properly will say what is wrong
    finally:
        probe.close()


def open_database(path: Path) -> sqlite3.Connection:
    """Open the application database, creating and migrating it as needed.

    Before changing the schema of an existing database, a copy is saved beside it.
    """
    is_new = not path.exists()
    if is_new:
        # Made owner-only from the first moment, not tightened after SQLite has created it.
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT, PRIVATE_FILE_MODE))
    else:
        check_private(path)
    connection = connect(path)
    if os.name == "posix":
        path.chmod(PRIVATE_FILE_MODE)
    current = schema_version(connection)
    if not is_new and current and current < len(_migrations()):
        copy = path.with_name(f"{path.name}.before-schema-{current + 1}.bak")
        if copy.exists():
            # An earlier upgrade already left a copy under this name (for example after going
            # back to an older version). Keep it and write this one beside it.
            stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
            copy = path.with_name(f"{path.name}.before-schema-{current + 1}-{stamp}.bak")
        backup_database(connection, copy)
    migrate(connection)
    return connection


def _copy_into(source: sqlite3.Connection, destination: Path) -> None:
    """Copy a database to a new owner-only file. On any failure, no file is left behind."""
    os.close(os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, PRIVATE_FILE_MODE))
    try:
        target = sqlite3.connect(destination)
        try:
            source.backup(target)
        finally:
            target.close()
    except BaseException:
        destination.unlink(missing_ok=True)
        raise


def backup_database(connection: sqlite3.Connection, destination: Path) -> Path:
    """Write a consistent copy of the database to an owner-only file.

    An existing file is never replaced, and a copy that fails partway leaves nothing behind
    under the name asked for.
    """
    if destination.exists():
        raise FileExistsError(f"{destination} already exists; choose another name")
    partial = destination.with_name(f"{destination.name}.partial-{os.getpid()}")
    _copy_into(connection, partial)
    try:
        if destination.exists():
            raise FileExistsError(f"{destination} already exists; choose another name")
        partial.rename(destination)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise
    return destination


def _schema_objects(connection: sqlite3.Connection) -> set[tuple[str, str, str]]:
    """Every table, index, view and trigger; with the full text of triggers and views, which
    are the ones that can run when data is read or written."""
    return {
        (row[0], row[1], " ".join((row[2] or "").split()) if row[0] in ("trigger", "view") else "")
        for row in connection.execute("SELECT type, name, sql FROM sqlite_master")
    }


def _expected_objects(version: int) -> set[tuple[str, str, str]]:
    """What a database at this schema version holds when Kotidam alone made it."""
    fresh = connect(":memory:")
    try:
        migrate(fresh, upto=version)
        return _schema_objects(fresh)
    finally:
        fresh.close()


def _check_restorable(backup: Path) -> None:
    """Refuse anything that is not a whole Kotidam database this version can open."""
    probe = sqlite3.connect(f"{backup.resolve().as_uri()}?mode=ro", uri=True)
    try:
        probe.execute("PRAGMA trusted_schema = OFF")
        if probe.execute("PRAGMA application_id").fetchone()[0] != APPLICATION_ID:
            raise MigrationError(f"{backup} is not a Kotidam database")
        if probe.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise MigrationError(f"{backup} is damaged")
        probe.row_factory = sqlite3.Row
        version = schema_version(probe)
        if version == 0:
            raise MigrationError(f"{backup} is not a Kotidam database")
        known = {number: _checksum(sql) for number, _, sql in _migrations()}
        if version > len(known):
            raise MigrationError(f"{backup} was created by a newer version of Kotidam")
        for row in probe.execute("SELECT version, checksum FROM schema_migration"):
            if known.get(row["version"]) != row["checksum"]:
                raise MigrationError(
                    f"{backup} was not made by a released version of Kotidam "
                    f"(schema step {row['version']} differs)"
                )
        if _schema_objects(probe) != _expected_objects(version):
            # For example an added trigger that quietly drops audit entries.
            raise MigrationError(
                f"{backup} holds tables or triggers that Kotidam did not make, or lacks some "
                "that it did. It was changed outside Kotidam and is not restored."
            )
    except sqlite3.DatabaseError as exc:
        raise MigrationError(f"{backup} is not a readable database: {exc}") from exc
    finally:
        probe.close()


def restore_database(backup: Path, database: Path) -> Path:
    """Replace the database with a backup, after checking it and saving the current one.

    The new database is built beside the current one and put in its place only once it is
    complete, so a restore that fails partway leaves the current data as it was.
    Returns the path where the previous database was kept.
    """
    if database.exists() and backup.resolve() == database.resolve():
        raise MigrationError("that file is the data in use, not a backup of it")
    _check_restorable(backup)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    previous = database.with_name(f"{database.name}.replaced-{stamp}.bak")
    incoming = database.with_name(f"{database.name}.restoring-{stamp}")
    source = sqlite3.connect(f"{backup.resolve().as_uri()}?mode=ro", uri=True)
    try:
        _copy_into(source, incoming)
    finally:
        source.close()
    try:
        check = sqlite3.connect(incoming)
        try:
            if check.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise MigrationError(f"the copy of {backup} did not arrive whole; nothing changed")
            check.execute("PRAGMA journal_mode = DELETE")  # one file, nothing beside it
        finally:
            check.close()
        if database.exists():
            current = connect(database)
            try:
                backup_database(current, previous)
            finally:
                current.close()
        incoming.replace(database)
    except BaseException:
        incoming.unlink(missing_ok=True)
        raise
    # Left over from the database that was replaced; they must not be applied to the new one.
    for suffix in ("-wal", "-shm"):
        Path(f"{database}{suffix}").unlink(missing_ok=True)
    return previous

"""Data directory permissions, migrations, catalogue import, backup and restore."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

import pytest

from kotidam import paths
from kotidam.core.catalogue_store import CatalogueConflict, import_standards, list_standards
from kotidam.storage import (
    MigrationError,
    backup_database,
    connect,
    migrate,
    open_database,
    restore_database,
    schema_version,
)

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")


@posix_only
def test_data_directory_is_created_owner_only(tmp_path: Path) -> None:
    home = paths.ensure_private_dir(tmp_path / "home")
    assert home.stat().st_mode & 0o777 == 0o700
    paths.check_private(home)


@posix_only
def test_directory_open_to_others_is_refused(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o755)
    home.chmod(0o755)
    with pytest.raises(paths.InsecurePermissions, match="accessible to other users"):
        paths.check_private(home)


@posix_only
def test_private_file_is_never_world_readable(tmp_path: Path) -> None:
    target = tmp_path / "secret"
    paths.write_private_file(target, b"x")
    assert target.stat().st_mode & 0o777 == 0o600


@posix_only
def test_database_file_is_owner_only_and_loose_one_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "db.sqlite3"
    open_database(path).close()
    assert path.stat().st_mode & 0o777 == 0o600
    path.chmod(0o644)
    with pytest.raises(paths.InsecurePermissions):
        open_database(path)


def test_migrations_apply_once_and_are_recorded(tmp_path: Path) -> None:
    connection = connect(tmp_path / "db.sqlite3")
    assert schema_version(connection) == 0
    assert migrate(connection) == [1, 2, 3, 4, 5, 6, 7]
    assert migrate(connection) == []
    assert schema_version(connection) == 7
    assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1


def test_database_from_a_newer_version_is_refused(tmp_path: Path) -> None:
    connection = connect(tmp_path / "db.sqlite3")
    migrate(connection)
    connection.execute("INSERT INTO schema_migration VALUES (999, 'future.sql', 'x', 'now')")
    with pytest.raises(MigrationError, match="newer version"):
        migrate(connection)


def test_changed_migration_is_refused(tmp_path: Path) -> None:
    connection = connect(tmp_path / "db.sqlite3")
    migrate(connection)
    connection.execute("UPDATE schema_migration SET checksum = 'tampered' WHERE version = 5")
    with pytest.raises(MigrationError, match="has changed"):
        migrate(connection)


def test_catalogue_import_matches_upstream_counts(db: sqlite3.Connection) -> None:
    standards = {s["id"]: s for s in list_standards(db)}
    assert standards["asvs:5.0.0"]["requirements"] == 345
    assert standards["aisvs:1.01"]["requirements"] == 213
    assert standards["asvs:5.0.0"]["licence"] == "CC-BY-SA-4.0"
    assert standards["aisvs:1.01"]["tag"] == "v1.01"
    removed = db.execute("SELECT id FROM requirement WHERE removed = 1").fetchall()
    assert [row["id"] for row in removed] == ["aisvs:1.01:C10.2.6"]
    appendix = db.execute("SELECT count(*) FROM requirement WHERE chapter_id = 'AC'").fetchone()
    assert appendix[0] == 69


def test_unchanged_import_is_idempotent(db: sqlite3.Connection, standards_root: Path) -> None:
    before = db.execute("SELECT count(*), max(rowid) FROM requirement").fetchone()
    stamp = db.execute("SELECT imported_at FROM standard ORDER BY id").fetchall()
    results = import_standards(db, standards_root)
    assert [r.newly_imported for r in results] == [False, False]
    assert tuple(db.execute("SELECT count(*), max(rowid) FROM requirement").fetchone()) == tuple(
        before
    )
    assert db.execute("SELECT imported_at FROM standard ORDER BY id").fetchall() == stamp
    assert db.execute("SELECT count(*) FROM requirement_search").fetchone()[0] == 627


def test_changed_content_for_an_imported_version_is_refused(
    db: sqlite3.Connection, standards_root: Path
) -> None:
    db.execute("UPDATE standard SET digest = 'different' WHERE id = 'asvs:5.0.0'")
    with pytest.raises(CatalogueConflict, match="must never change"):
        import_standards(db, standards_root)


def test_backup_and_restore_round_trip(tmp_path: Path, standards_root: Path) -> None:
    database = tmp_path / "kotidam.sqlite3"
    connection = open_database(database)
    import_standards(connection, standards_root)
    backup = backup_database(connection, tmp_path / "backup.sqlite3")
    if os.name == "posix":
        assert backup.stat().st_mode & 0o777 == 0o600
    connection.execute("DELETE FROM requirement_search")
    connection.execute("DELETE FROM requirement")
    connection.close()
    previous = restore_database(backup, database)
    assert previous.exists()
    restored = open_database(database)
    assert restored.execute("SELECT count(*) FROM requirement").fetchone()[0] == 345 + 214 + 69
    restored.close()


def test_backup_never_overwrites_an_existing_file(tmp_path: Path) -> None:
    connection = open_database(tmp_path / "db.sqlite3")
    (tmp_path / "exists").write_text("keep", encoding="utf-8")
    with pytest.raises(FileExistsError):
        backup_database(connection, tmp_path / "exists")
    assert (tmp_path / "exists").read_text(encoding="utf-8") == "keep"


def test_restore_refuses_a_file_that_is_not_a_kotidam_database(tmp_path: Path) -> None:
    other = tmp_path / "other.sqlite3"
    foreign = sqlite3.connect(other)
    foreign.execute("CREATE TABLE t (x)")
    foreign.commit()
    foreign.close()
    (tmp_path / "junk.bin").write_bytes(b"not a database at all")
    database = tmp_path / "kotidam.sqlite3"
    open_database(database).close()
    for bad in (other, tmp_path / "junk.bin"):
        with pytest.raises(MigrationError):
            restore_database(bad, database)
    assert schema_version(connect(database)) == 7


# --- Windows: privacy comes from the user folder, not from permission bits ----------------------


@pytest.mark.parametrize(
    ("path", "inside"),
    [
        (r"C:\Users\ana\AppData\Local\kotidam", True),
        (r"c:\users\ANA\appdata\local\kotidam\run", True),
        ("C:/Users/ana/AppData/Local/kotidam", True),
        (r"C:\Users\ana", True),
        (r"C:\Users\anabel\kotidam", False),
        (r"C:\Users\ana\..\bo\kotidam", False),
        (r"C:\Users\Public\kotidam", False),
        (r"D:\kotidam", False),
        (r"\\server\share\kotidam", False),
        (r"C:\kotidam", False),
        ("kotidam", False),
    ],
)
def test_windows_data_folder_must_be_inside_the_user_folder(path: str, inside: bool) -> None:
    assert paths.inside_windows_profile(path, r"C:\Users\ana") is inside
    assert paths.inside_windows_profile(path, "") is False


@pytest.mark.skipif(os.name != "nt", reason="Windows only")
def test_on_windows_a_folder_outside_the_user_folder_is_refused(tmp_path: Path) -> None:
    paths.check_private(paths.ensure_private_dir(tmp_path / "home"))
    outside = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "Temp" / "kotidam-test"
    with pytest.raises(paths.InsecurePermissions, match="outside your user folder"):
        paths.check_private(outside)

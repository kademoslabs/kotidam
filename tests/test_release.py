"""Release integrity: checksums, repeatable archives, licence notices, and going back a version.

The full build and the install with no network need the internet once and are
run by ``scripts/release.py`` in CI. These tests cover the parts that decide
whether a release folder can be trusted to match what was built.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sqlite3
import tarfile
import tomllib
import zipfile
from pathlib import Path
from types import ModuleType

import pytest

import kotidam
from kotidam.storage import connect, migrate, open_database, restore_database
from kotidam.storage.database import MigrationError, schema_version

REPO = Path(__file__).resolve().parents[1]


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("release", REPO / "scripts" / "release.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


release = _load()


def _folder(root: Path) -> Path:
    root.mkdir()
    (root / "a.whl").write_bytes(b"wheel")
    (root / "sub").mkdir()
    (root / "sub" / "b.txt").write_text("notes", encoding="utf-8")
    return root


def test_checksums_use_the_standard_format_and_catch_every_kind_of_change(tmp_path: Path) -> None:
    folder = _folder(tmp_path / "release")
    sums = release.write_sums(folder)
    lines = sums.read_text(encoding="utf-8").splitlines()
    assert [line.split("  ")[1] for line in lines] == ["a.whl", "sub/b.txt"]
    assert all(len(line.split("  ")[0]) == 64 for line in lines)
    assert release.verify(folder) == []

    (folder / "a.whl").write_bytes(b"wheel with something added")
    assert release.verify(folder) == ["a.whl: does not match its checksum"]
    (folder / "a.whl").write_bytes(b"wheel")
    (folder / "extra.sh").write_text("echo hi", encoding="utf-8")
    assert release.verify(folder) == ["extra.sh: not listed in SHA256SUMS"]
    (folder / "extra.sh").unlink()
    (folder / "sub" / "b.txt").unlink()
    assert release.verify(folder) == ["sub/b.txt: missing"]

    sums.write_text(f"{'0' * 64}  ../outside.txt\nnot a checksum line\n", encoding="utf-8")
    problems = release.verify(folder)
    assert "../outside.txt: points outside the release folder" in problems
    assert any(p.startswith("unreadable line") for p in problems)
    sums.unlink()
    assert release.verify(folder) == ["SHA256SUMS is missing"]


def test_the_manifest_is_checked_as_well_as_the_checksum_file(tmp_path: Path) -> None:
    folder = _folder(tmp_path / "release")
    manifest = {"files": [{"name": "a.whl", "sha256": release.sha256(folder / "a.whl")}]}
    (folder / "release.json").write_text(json.dumps(manifest), encoding="utf-8")
    release.write_sums(folder)
    assert release.verify(folder) == []
    # Someone replaces a file and rewrites SHA256SUMS, but not the manifest.
    (folder / "a.whl").write_bytes(b"another wheel")
    release.write_sums(folder)
    assert release.verify(folder) == ["a.whl: does not match release.json"]


def test_an_archive_depends_only_on_its_contents(tmp_path: Path) -> None:
    first = _folder(tmp_path / "one")
    second = _folder(tmp_path / "two")
    os.utime(second / "a.whl", (1_000_000, 1_000_000))
    (second / "sub" / "b.txt").chmod(0o600)
    (tmp_path / "x").mkdir()
    (tmp_path / "y").mkdir()
    a = release.pack(first, tmp_path / "x" / "bundle.tar.gz", 1_700_000_000)
    b = release.pack(second, tmp_path / "y" / "bundle.tar.gz", 1_700_000_000)
    assert a.read_bytes() == b.read_bytes()
    with tarfile.open(b) as archive:
        members = archive.getmembers()
    assert [m.name for m in members] == ["bundle/a.whl", "bundle/sub", "bundle/sub/b.txt"]
    assert {(m.uid, m.gid, m.uname, m.mtime) for m in members} == {(0, 0, "", 1_700_000_000)}


def _wheel(folder: Path, name: str, metadata: str, licence_text: str | None = None) -> None:
    with zipfile.ZipFile(folder / f"{name}-1.0-py3-none-any.whl", "w") as archive:
        archive.writestr(f"{name}-1.0.dist-info/METADATA", metadata)
        if licence_text:
            archive.writestr(f"{name}-1.0.dist-info/licenses/LICENSE", licence_text)


def test_licence_notices_name_every_shipped_package(tmp_path: Path) -> None:
    _wheel(tmp_path, "alpha", "Name: alpha\nVersion: 1.0\nLicense-Expression: MIT\n",
           "Permission is hereby granted")  # fmt: skip
    _wheel(tmp_path, "beta", "Name: beta\nVersion: 1.0\n"
           "Classifier: License :: OSI Approved :: BSD License\n")  # fmt: skip
    _wheel(tmp_path, "gamma", "Name: gamma\nVersion: 1.0\n")
    text = release.notices(tmp_path)
    assert "- alpha 1.0: MIT" in text and "Permission is hereby granted" in text
    assert "- beta 1.0: BSD License" in text
    assert "- gamma 1.0: not stated in the package" in text


def test_the_list_of_parts_is_repeatable_and_includes_the_standards(tmp_path: Path) -> None:
    standards = [{"id": "asvs", "version": "5.0.0", "files": [{"sha256": "ab" * 32}]}]
    outputs = []
    for stamp in ("2026-01-01T00:00:00Z", "2027-06-06T06:06:06Z"):
        path = tmp_path / f"{stamp[:4]}.json"
        raw = {"serialNumber": f"urn:uuid:{stamp}", "components": [],
               "metadata": {"timestamp": stamp}}  # fmt: skip
        path.write_text(json.dumps(raw), encoding="utf-8")
        release._settle_sbom(path, standards, 1_700_000_000)
        outputs.append(path.read_text(encoding="utf-8"))
    assert outputs[0] == outputs[1]
    document = json.loads(outputs[0])
    assert document["metadata"]["timestamp"] == "2023-11-14T22:13:20Z"
    assert document["components"][0]["name"] == "OWASP ASVS"
    assert document["components"][0]["licenses"] == [{"license": {"id": "CC-BY-SA-4.0"}}]


def test_one_version_number_everywhere() -> None:
    project = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["version"] == kotidam.__version__
    assert f"## [{kotidam.__version__}]" in (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    lock = (REPO / "uv.lock").read_text(encoding="utf-8")
    assert f'name = "kotidam"\nversion = "{kotidam.__version__}"' in lock


def test_the_app_uses_the_projects_own_icon() -> None:
    packaged = REPO / "src" / "kotidam" / "web" / "ui" / "favicon.svg"
    assert packaged.read_bytes() == (REPO / "assets" / "branding" / "favicon.svg").read_bytes()


# --- going back a version -----------------------------------------------------------------------


def _older_database(path: Path) -> None:
    """A database as the previous schema left it."""
    old = connect(path)
    old.execute("CREATE TABLE schema_migration (version INTEGER PRIMARY KEY, name TEXT NOT NULL, "
                "checksum TEXT NOT NULL, applied_at TEXT NOT NULL)")  # fmt: skip
    migrate(old)
    latest = schema_version(old)
    old.execute("DELETE FROM schema_migration WHERE version = ?", (latest,))
    old.execute("DROP TABLE lesson_result")
    old.execute("INSERT INTO setting VALUES ('kept', 'from before the upgrade')")
    old.close()
    path.chmod(0o600)


def test_an_upgrade_keeps_a_copy_that_an_older_version_can_be_given_back(tmp_path: Path) -> None:
    path = tmp_path / "kotidam.sqlite3"
    _older_database(path)
    upgraded = open_database(path)
    now = schema_version(upgraded)
    upgraded.execute("UPDATE setting SET value = 'changed after the upgrade' WHERE key = 'kept'")
    upgraded.close()
    copy = tmp_path / f"kotidam.sqlite3.before-schema-{now}.bak"
    assert copy.exists(), "the upgrade kept the data as it was"

    # Going back: the copy is a whole database at the earlier schema, with the earlier data.
    probe = sqlite3.connect(copy)
    probe.row_factory = sqlite3.Row
    assert schema_version(probe) == now - 1
    assert probe.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert probe.execute("SELECT value FROM setting WHERE key = 'kept'").fetchone()[0] == (
        "from before the upgrade")  # fmt: skip
    probe.close()

    replaced = restore_database(copy, path)
    assert replaced.exists(), "restoring keeps what it replaces"
    back = sqlite3.connect(path)
    back.row_factory = sqlite3.Row
    assert schema_version(back) == now - 1
    back.close()


def test_an_older_program_refuses_a_newer_database_instead_of_damaging_it(tmp_path: Path) -> None:
    path = tmp_path / "kotidam.sqlite3"
    connection = connect(path)
    migrate(connection)
    connection.execute("INSERT INTO schema_migration VALUES (999, 'from_the_future', 'x', 'now')")
    connection.close()
    path.chmod(0o600)
    before = path.read_bytes()
    with pytest.raises(MigrationError, match="newer version of Kotidam"):
        open_database(path)
    assert path.read_bytes() == before

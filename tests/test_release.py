"""Release integrity: checksums, repeatable archives, licence notices, and going back a version.

The full build and the install with no network need the internet once and are
run by ``scripts/release.py`` in CI. These tests cover the parts that decide
whether a release folder can be trusted to match what was built.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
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
    folder = _release_folder(tmp_path / "release")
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
    # Undo the newest migration by hand, to stand in for a database from the version before.
    old.execute("DROP TABLE model_check")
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


# --- self-contained packages and the package index -----------------------------------------


@pytest.mark.skipif(os.name == "nt", reason="links and the executable bit are POSIX features")
def test_a_package_archive_keeps_programs_runnable_and_links_as_links(tmp_path: Path) -> None:
    source = tmp_path / "source"
    (source / "bin").mkdir(parents=True)
    (source / "bin" / "python3.13").write_text("#!/bin/sh\n", encoding="utf-8")
    (source / "bin" / "python3.13").chmod(0o700)
    (source / "bin" / "python3").symlink_to("python3.13")
    (source / "notes.txt").write_text("plain", encoding="utf-8")
    (source / "notes.txt").chmod(0o600)
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    first = release.pack(source, tmp_path / "a" / "kotidam-1-linux-x86_64.tar.gz", 1_700_000_000)
    os.utime(source / "notes.txt", (5, 5))
    second = release.pack(source, tmp_path / "b" / "kotidam-1-linux-x86_64.tar.gz", 1_700_000_000)
    assert first.read_bytes() == second.read_bytes()
    with tarfile.open(second) as archive:
        members = {m.name.split("/", 1)[1]: m for m in archive.getmembers()}
    assert members["bin/python3.13"].mode == 0o755
    assert members["notes.txt"].mode == 0o644, "private modes of the build machine do not travel"
    assert members["bin/python3"].issym() and members["bin/python3"].linkname == "python3.13"
    assert all(m.uid == 0 and m.uname == "" for m in members.values())


def test_a_zip_package_depends_only_on_its_contents(tmp_path: Path) -> None:
    source = tmp_path / "source"
    (source / "python").mkdir(parents=True)
    (source / "kotidam.cmd").write_bytes(release.LAUNCHER_CMD.encode())
    (source / "python" / "python.exe").write_bytes(b"MZ")
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    first = release.pack_zip(source, tmp_path / "a" / "kotidam-1-windows-x86_64.zip", 1_700_000_000)
    os.utime(source / "kotidam.cmd", (5, 5))
    second = release.pack_zip(
        source, tmp_path / "b" / "kotidam-1-windows-x86_64.zip", 1_700_000_000
    )
    assert first.read_bytes() == second.read_bytes()
    with zipfile.ZipFile(second) as archive:
        assert archive.namelist() == [
            "kotidam-1-windows-x86_64/kotidam.cmd",
            "kotidam-1-windows-x86_64/python/python.exe",
        ]


def test_an_archive_with_a_path_that_climbs_out_is_refused(tmp_path: Path) -> None:
    bad = tmp_path / "kotidam-1-windows-x86_64.zip"
    with zipfile.ZipFile(bad, "w") as archive:
        archive.writestr("../outside.txt", "x")
    with pytest.raises(release.ReleaseError, match="unsafe path"):
        release._unpack(bad, tmp_path / "out")
    assert not (tmp_path / "outside.txt").exists()


@pytest.mark.skipif(os.name == "nt", reason="the shell launcher is for Linux and macOS")
def test_the_launcher_finds_its_own_python_even_through_a_link(tmp_path: Path) -> None:
    import subprocess

    root = tmp_path / "kotidam 1 with spaces"
    (root / "python" / "bin").mkdir(parents=True)
    (root / "kotidam").write_text(release.LAUNCHER_SH, encoding="utf-8")
    (root / "kotidam").chmod(0o755)
    stand_in = root / "python" / "bin" / "python3"
    stand_in.write_text('#!/bin/sh\necho "ran with: $*"\n', encoding="utf-8")
    stand_in.chmod(0o755)
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "elsewhere" / "kotidam").symlink_to(root / "kotidam")
    for start in (root / "kotidam", tmp_path / "elsewhere" / "kotidam"):
        done = subprocess.run(  # noqa: S603
            [str(start), "doctor", "two words"], capture_output=True, text=True, check=True,
            cwd=tmp_path, env={"PATH": os.environ["PATH"], "PYTHONPATH": "/somewhere/else"},
        )  # fmt: skip
        # -I: the packaged Python ignores PYTHONPATH and the user's own site folder.
        assert done.stdout.strip() == "ran with: -I -m kotidam doctor two words"
    assert "-I -m kotidam %*" in release.LAUNCHER_CMD and "%~dp0" in release.LAUNCHER_CMD


def test_packages_are_named_for_the_system_they_run_on() -> None:
    system, machine = release.system_tag().split("-")
    assert system in {"linux", "macos", "windows"}
    assert machine in {"x86_64", "arm64"}


def _release_folder(root: Path, version: str = "1.2.3") -> Path:
    """A release folder as ``build`` leaves it: files, a manifest that lists them, checksums."""
    folder = _folder(root)
    listed = [
        {"name": p.relative_to(folder).as_posix(), "bytes": p.stat().st_size,
         "sha256": release.sha256(p)}
        for p in release._files(folder)
    ]  # fmt: skip
    (folder / release.MANIFEST).write_text(
        json.dumps({"version": version, "files": listed}), encoding="utf-8"
    )
    release.write_sums(folder)
    return folder


def _built(path: Path, content: bytes = b"package") -> Path:
    """A package with the checksum that the system building it writes beside it."""
    path.write_bytes(content)
    Path(f"{path}{release.BUILT_SUM}").write_text(
        f"{release.sha256(path)}  {path.name}\n", encoding="utf-8"
    )
    return path


def test_collecting_packages_lists_them_and_refuses_strangers(tmp_path: Path) -> None:
    folder = _release_folder(tmp_path / "release")
    version = "1.2.3"
    good = _built(tmp_path / f"kotidam-{version}-macos-arm64.tar.gz")
    beside = Path(f"{good}{release.BUILT_SUM}")
    manifest = release.collect(folder, [good, beside])
    assert good.name in {entry["name"] for entry in manifest["files"]}
    assert not (folder / beside.name).exists(), "the build-time checksum is not a release file"
    assert release.verify(folder) == []
    for name in ("kotidam-9.9.9-macos-arm64.tar.gz", "evil.sh", f"kotidam-{version}.exe"):
        stranger = tmp_path / name
        stranger.write_bytes(b"x")
        with pytest.raises(release.ReleaseError, match="not a package"):
            release.collect(folder, [stranger])
    (folder / good.name).write_bytes(b"swapped")
    with pytest.raises(release.ReleaseError, match="does not match"):
        release.collect(folder, [good])


def test_a_package_changed_between_building_and_collecting_is_refused(tmp_path: Path) -> None:
    folder = _release_folder(tmp_path / "release")
    package = _built(tmp_path / "kotidam-1.2.3-windows-x86_64.zip")
    package.write_bytes(b"something else that arrived instead")
    with pytest.raises(release.ReleaseError, match="not the file that was built"):
        release.collect(folder, [package])
    bare = tmp_path / "kotidam-1.2.3-linux-x86_64.tar.gz"
    bare.write_bytes(b"package")
    with pytest.raises(release.ReleaseError, match="no checksum from the system that built it"):
        release.collect(folder, [bare])
    with pytest.raises(release.ReleaseError, match="No packages"):
        release.collect(folder, [])
    assert sorted(p.name for p in folder.iterdir() if p.name.startswith("kotidam-")) == []


def test_an_empty_release_does_not_verify(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    release.write_sums(empty)
    assert any("lists no files" in problem for problem in release.verify(empty))

    folder = _release_folder(tmp_path / "release")
    assert release.verify(folder) == []
    manifest = json.loads((folder / release.MANIFEST).read_text(encoding="utf-8"))

    def problems_with(files: object) -> list[str]:
        (folder / release.MANIFEST).write_text(
            json.dumps({**manifest, "files": files}), encoding="utf-8"
        )
        release.write_sums(folder)
        found: list[str] = release.verify(folder)
        return found

    assert any("lists no files" in p for p in problems_with([]))
    assert any("in only one of" in p for p in problems_with(manifest["files"][:1]))
    assert any("not a file and its checksum" in p for p in problems_with([{"nome": "a.whl"}, 7]))
    outside = [*manifest["files"], {"name": "../outside.txt", "sha256": "0" * 64}]
    (tmp_path / "outside.txt").write_text("x", encoding="utf-8")
    assert any("points outside" in p for p in problems_with(outside))
    assert problems_with(manifest["files"]) == []
    (folder / release.MANIFEST).write_text("[]", encoding="utf-8")
    release.write_sums(folder)
    assert release.verify(folder) == [f"{release.MANIFEST} cannot be read"]
    with pytest.raises(release.ReleaseError, match="cannot be read"):
        release.collect(folder, [_built(tmp_path / "kotidam-1.2.3-macos-arm64.tar.gz")])


def _build_hook() -> ModuleType:
    """Load hatch_build.py; the build tool it plugs into is not installed for tests."""
    import sys
    import types

    name = "hatchling.metadata.plugin.interface"
    if name not in sys.modules:
        for part in ("hatchling", "hatchling.metadata", "hatchling.metadata.plugin", name):
            sys.modules.setdefault(part, types.ModuleType(part))
        sys.modules[name].MetadataHookInterface = object  # type: ignore[attr-defined]
    spec = importlib.util.spec_from_file_location("hatch_build", REPO / "hatch_build.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_readme_on_the_package_index_has_no_dead_links() -> None:
    import re

    hook = _build_hook()
    text = hook.absolute_links((REPO / "README.md").read_text(encoding="utf-8"), "9.8.7")
    targets = re.findall(r"\]\(([^)\s]+)\)", text) + re.findall(
        r'(?:href|src|srcset)="([^"]+)"', text
    )
    assert len(targets) > 30
    for target in targets:
        assert target.startswith(("https://", "#")), f"{target} would lead nowhere on the index"
    assert "https://github.com/kademoslabs/kotidam/blob/v9.8.7/docs/faq.md" in text
    assert (
        "https://raw.githubusercontent.com/kademoslabs/kotidam/v9.8.7/assets/branding/"
        "kotidam-banner.png" in text
    )
    assert hook.absolute_links("[a](#quick-start) [b](https://x.test/y)", "1") == (
        "[a](#quick-start) [b](https://x.test/y)"
    )


def test_package_metadata_is_ready_for_the_index() -> None:
    project = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["name"] == "kotidam" and "readme" in project["dynamic"]
    assert project["license"] == "Apache-2.0 AND CC-BY-SA-4.0"
    assert project["scripts"] == {"kotidam": "kotidam.cli:main"}
    assert project["urls"]["Homepage"].startswith("https://github.com/")
    for pattern in project["license-files"]:
        assert list(REPO.glob(pattern)), f"no file matches {pattern}"
    for minor in (12, 13, 14):
        assert f"Programming Language :: Python :: 3.{minor}" in project["classifiers"]
    # Code that is not offered to users is not installed for them (the tutor: ADR-020).
    wheel = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["hatch"][
        "build"
    ]["targets"]["wheel"]
    assert set(wheel["exclude"]) == {"src/kotidam/ai/tutor.py", "src/kotidam/tutor_eval.py"}
    assert all((REPO / path).is_file() for path in wheel["exclude"])


def test_only_the_approved_release_jobs_can_see_a_secret() -> None:
    import yaml

    config = yaml.safe_load((REPO / ".circleci" / "config.yml").read_text(encoding="utf-8"))
    assert not (REPO / ".github" / "workflows").exists(), "CI is CircleCI; see CONTRIBUTING.md"
    for job in config["workflows"]["ci"]["jobs"]:
        settings = next(iter(job.values())) if isinstance(job, dict) else {}
        assert "context" not in settings, "the workflow that runs on every branch has no secrets"
    with_secret = {}
    for job in config["workflows"]["release"]["jobs"]:
        name, settings = next(iter(job.items()))
        assert settings["filters"]["branches"] == {"ignore": "/.*/"}, f"{name} must be tags only"
        assert settings["filters"]["tags"]["only"] == r"/^v\d+\.\d+\.\d+$/"
        if "context" in settings:
            with_secret[name] = settings
    assert set(with_secret) == {"publish-pypi", "github-release"}
    for settings in with_secret.values():
        assert settings["requires"] == ["approve-publish"], "a person approves before publishing"
    text = (REPO / ".circleci" / "config.yml").read_text(encoding="utf-8")
    assert "pypi-" not in text and "ghp_" not in text, "tokens live in the context, never here"


def test_the_readme_badges_say_what_the_package_says() -> None:
    """The licence badge is fixed text, which can go stale: this keeps it in step with
    pyproject.toml. The Python versions badge reads the published package's classifiers, so
    those must agree with the versions the package says it needs."""
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    project = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    found = re.findall(r'src="(https://img\.shields\.io/[^"]+)"', readme)
    badges = [url.split("?")[0] for url in found]  # the look of a badge is not checked
    pythons = [c.rsplit(" ", 1)[1] for c in project["classifiers"]
               if re.fullmatch(r"Programming Language :: Python :: 3\.\d+", c)]  # fmt: skip
    assert pythons and project["requires-python"] == f">={pythons[0]}"
    assert "https://img.shields.io/pypi/pyversions/kotidam" in badges
    assert project["license"].startswith("Apache-2.0")
    assert "https://img.shields.io/badge/license-Apache--2.0-087d6d" in badges
    # The build state, the published version and its Python versions are looked up live.
    # Nothing may ask shields.io to fetch a file from the repository or query the GitHub API:
    # those are the look-ups that showed as broken images.
    allowed = {
        "https://img.shields.io/circleci/build/github/kademoslabs/kotidam/main",
        "https://img.shields.io/pypi/v/kotidam",
        "https://img.shields.io/pypi/pyversions/kotidam",
    }
    assert [b for b in badges if "/badge/" not in b and b not in allowed] == []

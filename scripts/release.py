"""Build, verify and try out a Kotidam release. For maintainers; needs uv and the internet to build.

    uv run python scripts/release.py build          # writes dist/release/
    uv run python scripts/release.py verify DIR     # checks every file against the manifest
    uv run python scripts/release.py check-offline DIR   # installs and uses it with no network
    uv run python scripts/release.py portable --out DIR  # self-contained package, this system
    uv run python scripts/release.py check-portable FILE # unpacks and uses that package
    uv run python scripts/release.py collect DIR FILE... # adds packages to a release folder

A release folder holds:

- the wheel and the source archive;
- ``requirements.txt``: every dependency at its locked version, with hashes;
- an offline bundle for this platform and Python version: the wheel, every dependency
  as a wheel, and the commands to install them with no internet;
- a list of parts (SBOM) in CycloneDX format, and the licences of everything shipped;
- ``release.json`` and ``SHA256SUMS``: what was built, from which commit, and a checksum
  of every file.

Checksums show that a file is the one that was built. They are **not signatures**:
they prove nothing about who built it. Trust comes from where the manifest was fetched.
"""

from __future__ import annotations

import argparse
import email
import hashlib
import io
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import sysconfig
import tarfile
import tempfile
import tomllib
import zipfile
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
SUMS = "SHA256SUMS"
BUILT_SUM = ".sha256"  # beside a package: its checksum, written where it was built
MANIFEST = "release.json"
INSTALL = """\
Kotidam {version}: install with no internet
===========================================

This bundle was built for Python {python} on {platform}. It needs that Python
(with its standard 'venv' and 'pip') and nothing else.
On Debian and Ubuntu that means the python3-venv package must be installed.

1. Check the bundle (optional but recommended):

       sha256sum --check SHA256SUMS            (Linux)
       shasum -a 256 --check SHA256SUMS        (macOS)

2. Install into a folder of its own:

       python3 -m venv kotidam-env
       kotidam-env/bin/pip install --no-index --find-links wheelhouse \\
           --require-hashes -r requirements.txt
       kotidam-env/bin/pip install --no-index --no-deps {wheel}

3. Start it:

       kotidam-env/bin/kotidam start

Kotidam makes no connection to the internet while it runs. Scanners, their
databases and AI models are separate programs: Kotidam never installs or
downloads them, and works without them.

To go back to an earlier version, see docs/upgrading.md in the source.
"""


class ReleaseError(Exception):
    """A problem to show as one plain sentence."""


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _files(folder: Path) -> list[Path]:
    return sorted(p for p in folder.rglob("*") if p.is_file() and p.name != SUMS)


def write_sums(folder: Path) -> Path:
    """Write a ``SHA256SUMS`` file that the standard ``sha256sum --check`` understands."""
    lines = [f"{sha256(p)}  {p.relative_to(folder).as_posix()}" for p in _files(folder)]
    target = folder / SUMS
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return target


def verify(folder: Path) -> list[str]:
    """Problems found when comparing a folder with its checksums. Empty means it matches."""
    sums = folder / SUMS
    if not sums.is_file():
        return [f"{SUMS} is missing"]
    problems, listed = [], set()
    for line in sums.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if not match:
            problems.append(f"unreadable line in {SUMS}: {line[:60]}")
            continue
        digest, name = match.groups()
        target = (folder / name).resolve()
        if folder.resolve() not in target.parents:
            problems.append(f"{name}: points outside the release folder")
            continue
        listed.add(name)
        if not target.is_file():
            problems.append(f"{name}: missing")
        elif sha256(target) != digest:
            problems.append(f"{name}: does not match its checksum")
    for path in _files(folder):
        if path.relative_to(folder).as_posix() not in listed:
            problems.append(f"{path.relative_to(folder).as_posix()}: not listed in {SUMS}")
    if not listed:
        # An empty list "matches" an empty folder. That is no release, so it is said.
        problems.append(f"{SUMS} lists no files")
    manifest = folder / MANIFEST
    if manifest.is_file():
        try:
            recorded = json.loads(manifest.read_text(encoding="utf-8"))["files"]
        except (ValueError, KeyError, TypeError):
            return [*problems, f"{MANIFEST} cannot be read"]
        if not isinstance(recorded, list) or not recorded:
            return [*problems, f"{MANIFEST} lists no files"]
        named = set()
        for entry in recorded:
            if (
                not isinstance(entry, dict)
                or not isinstance(entry.get("name"), str)
                or not isinstance(entry.get("sha256"), str)
            ):
                problems.append(f"{MANIFEST} has an entry that is not a file and its checksum")
                continue
            target = (folder / entry["name"]).resolve()
            if folder.resolve() not in target.parents:
                problems.append(f"{entry['name']}: points outside the release folder")
                continue
            named.add(entry["name"])
            if not target.is_file() or sha256(target) != entry["sha256"]:
                problems.append(f"{entry['name']}: does not match {MANIFEST}")
        # The two lists are written together, so each must name what the other names.
        for name in sorted((listed - {MANIFEST}) ^ named):
            problems.append(f"{name}: in only one of {SUMS} and {MANIFEST}")
    return problems


def _tree(folder: Path) -> list[Path]:
    """Every entry under a folder in a fixed order, without following links."""
    found = []
    for base, folders, files in os.walk(folder, followlinks=False):
        found += [Path(base) / name for name in [*folders, *files]]
    return sorted(found, key=lambda path: path.relative_to(folder).as_posix())


def pack(folder: Path, target: Path, mtime: int) -> Path:
    """A ``.tar.gz`` whose bytes depend only on the files in it, not on when or who packed it."""
    top = target.name.removesuffix(".tar.gz")
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for path in _tree(folder):
            info = archive.gettarinfo(str(path), f"{top}/{path.relative_to(folder).as_posix()}")
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = mtime
            if info.issym():
                archive.addfile(info)
            elif path.is_dir():
                info.mode = 0o755
                archive.addfile(info)
            else:
                info.mode = 0o755 if path.stat().st_mode & stat.S_IXUSR else 0o644
                with path.open("rb") as handle:
                    archive.addfile(info, handle)
    import gzip

    with target.open("wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=mtime,
                                                 filename="") as zipped:  # fmt: skip
        zipped.write(buffer.getvalue())
    return target


def pack_zip(folder: Path, target: Path, mtime: int) -> Path:
    """The same promise as ``pack`` for a ``.zip``, the form Windows opens without extra tools."""
    import time

    top = target.name.removesuffix(".zip")
    moment = max(time.gmtime(mtime)[:6], (1980, 1, 1, 0, 0, 0))
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in _tree(folder):
            if path.is_dir():
                continue
            info = zipfile.ZipInfo(f"{top}/{path.relative_to(folder).as_posix()}", moment)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = 0o644 << 16
            archive.writestr(info, path.read_bytes())
    return target


def notices(wheelhouse: Path) -> str:
    """The name, version and licence of every shipped dependency, with its licence text."""
    parts = [
        "Third-party software shipped with Kotidam",
        "==========================================",
        "",
        "Kotidam itself is licensed under Apache-2.0 (see LICENSE and NOTICE).",
        "The packages below are installed with it. Each remains under its own licence.",
        "",
    ]
    texts = []
    for wheel in sorted(wheelhouse.glob("*.whl"), key=lambda p: p.name.lower()):
        with zipfile.ZipFile(wheel) as archive:
            names = archive.namelist()
            metadata_name = next(n for n in names if n.endswith(".dist-info/METADATA"))
            meta = email.message_from_bytes(archive.read(metadata_name))
            licence = meta.get("License-Expression") or ""
            if not licence:
                classifiers = [c.split(" :: ")[-1] for c in meta.get_all("Classifier", [])
                               if c.startswith("License ::")]  # fmt: skip
                first_line = (meta.get("License") or "").strip().splitlines()[:1]
                licence = "; ".join(classifiers) or (first_line[0][:80] if first_line else "")
            licence = licence or "not stated in the package; see its project page"
            title = f"{meta['Name']} {meta['Version']}"
            parts.append(f"- {title}: {licence}")
            for name in sorted(names):
                base = name.rsplit("/", 1)[-1].upper()
                if ".dist-info/" in name and base.startswith(("LICENSE", "LICENCE", "COPYING",
                                                              "NOTICE")):  # fmt: skip
                    body = archive.read(name).decode("utf-8", errors="replace").strip()
                    texts.append(f"\n\n{'-' * 78}\n{title}: {name.rsplit('/', 1)[-1]}\n"
                                 f"{'-' * 78}\n\n{body}")  # fmt: skip
    return "\n".join(parts) + "".join(texts) + "\n"


def _settle_sbom(path: Path, standards: list[dict[str, Any]], epoch: int) -> None:
    """Make the list of parts repeatable, and add the standards that ship inside the package.

    The tool that writes the list stamps it with the current time and a random number,
    so two builds of the same commit would differ. Both are replaced by values worked
    out from the commit time and the content.
    """
    import uuid
    from datetime import UTC, datetime

    document = json.loads(path.read_text(encoding="utf-8"))
    for standard in standards:
        combined = hashlib.sha256(
            "".join(sorted(f["sha256"] for f in standard["files"])).encode()
        ).hexdigest()
        document["components"].append({
            "type": "data",
            "bom-ref": f"standard-{standard['id']}@{standard['version']}",
            "name": f"OWASP {standard['id'].upper()}",
            "version": standard["version"],
            "description": "Pinned copy of the standard, shipped unmodified inside the package. "
                           "The hash is of the sorted hashes of its files.",
            "licenses": [{"license": {"id": "CC-BY-SA-4.0"}}],
            "hashes": [{"alg": "SHA-256", "content": combined}],
        })  # fmt: skip
    document["metadata"]["timestamp"] = datetime.fromtimestamp(epoch, UTC).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    document.pop("serialNumber", None)
    content = json.dumps(document, sort_keys=True)
    document["serialNumber"] = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, content)}"
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def _run(*command: str, cwd: Path = REPO, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(  # noqa: S603
        command,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if result.returncode != 0:
        raise ReleaseError(f"{' '.join(command[:4])} failed:\n{result.stderr.strip()[-2000:]}")
    return result.stdout.strip()


def _git(*args: str) -> str:
    try:
        return _run("git", *args)
    except (ReleaseError, FileNotFoundError):
        return ""


def build(out: Path) -> dict[str, Any]:
    """Build every release file into ``out`` and return the manifest."""
    uv = shutil.which("uv")
    if uv is None:
        raise ReleaseError("uv is needed to build a release.")
    version = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"][
        "version"
    ]
    commit = _git("rev-parse", "HEAD")
    dirty = bool(_git("status", "--porcelain"))
    # The commit's own time is used as the time of every file, so that building the same
    # commit twice gives the same bytes.
    epoch = int(_git("show", "-s", "--format=%ct", "HEAD") or "1577836800")
    env = {**os.environ, "SOURCE_DATE_EPOCH": str(epoch)}
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)

    _run(uv, "lock", "--check")
    _run(uv, "build", "--wheel", "--sdist", "-o", str(out), env=env)
    (out / ".gitignore").unlink(missing_ok=True)  # written by the build tool; not a release file
    wheel = next(out.glob("kotidam-*.whl"))
    # --no-header: the header would record the output folder, and no two builds would match.
    _run(uv, "export", "--locked", "--no-dev", "--no-emit-project", "--no-header", "--format",
         "requirements-txt", "-o", str(out / "requirements.txt"), "-q")  # fmt: skip
    sbom = out / f"kotidam-{version}.cdx.json"
    _run(uv, "export", "--locked", "--no-dev", "--format", "cyclonedx1.5", "-o", str(sbom), "-q")

    python = f"{sys.version_info.major}.{sys.version_info.minor}"
    tag = f"py{python.replace('.', '')}-{platform.system().lower()}-{platform.machine().lower()}"
    with tempfile.TemporaryDirectory() as scratch:
        bundle = Path(scratch) / "bundle"
        house = bundle / "wheelhouse"
        house.mkdir(parents=True)
        # pip, not uv, because only pip can fetch wheels into a folder without installing them.
        # --python: fetch wheels for the Python running this build, which names the bundle.
        _run(uv, "run", "--no-project", "--python", sys.executable, "--with", "pip",
             "python", "-m", "pip", "download",
             "--quiet", "--require-hashes", "--only-binary=:all:", "--no-deps",
             "-r", str(out / "requirements.txt"), "-d", str(house))  # fmt: skip
        shutil.copy2(wheel, bundle / wheel.name)
        shutil.copy2(out / "requirements.txt", bundle / "requirements.txt")
        shutil.copy2(REPO / "LICENSE", bundle / "LICENSE")
        shutil.copy2(REPO / "NOTICE", bundle / "NOTICE")
        text = notices(house)
        (bundle / "THIRD-PARTY-NOTICES.txt").write_text(text, encoding="utf-8")
        (out / "THIRD-PARTY-NOTICES.txt").write_text(text, encoding="utf-8")
        (bundle / "INSTALL.txt").write_text(
            INSTALL.format(version=version, python=python, wheel=wheel.name,
                           platform=f"{platform.system()} {platform.machine()}"),
            encoding="utf-8",
        )  # fmt: skip
        write_sums(bundle)
        pack(bundle, out / f"kotidam-{version}-offline-{tag}.tar.gz", epoch)

    _run(uv, "run", "python", "-m", "kotidam.controls")  # fails if a pinned standard changed
    pinned = json.loads((REPO / "standards" / "manifest.json").read_text(encoding="utf-8"))
    standards = [
        {"id": s["id"], "version": s["version"], "licence": s.get("licence", ""),
         "files": s.get("files", [])}
        for s in pinned["standards"]
    ]  # fmt: skip
    _settle_sbom(sbom, standards, epoch)
    manifest = {
        "format": "kotidam-release",
        "schema_version": 1,
        "version": version,
        "commit": commit,
        "uncommitted_changes": dirty,
        "source_date_epoch": epoch,
        "built_with": {
            "python": platform.python_version(),
            "uv": _run(uv, "--version"),
            "platform": f"{platform.system()} {platform.machine()}",
        },
        "offline_bundle_for": {"python": python, "platform": tag},
        "standards": standards,
        "integrity": "SHA-256 checksums. Not signed.",
        "files": [
            {"name": p.relative_to(out).as_posix(), "bytes": p.stat().st_size, "sha256": sha256(p)}
            for p in _files(out)
        ],
    }
    (out / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    write_sums(out)
    return manifest


def _isolated(command: list[str]) -> tuple[list[str], bool]:
    """Wrap a command so it runs with no network at all, where the system can do that."""
    unshare, ip = shutil.which("unshare"), shutil.which("ip")
    if sys.platform == "linux" and unshare and ip:
        probe = subprocess.run(  # noqa: S603
            [unshare, "--user", "--map-root-user", "--net", "true"], capture_output=True,
            check=False,
        )  # fmt: skip
        if probe.returncode == 0:
            script = f'"{ip}" link set lo up && exec "$@"'
            return [unshare, "--user", "--map-root-user", "--net", "sh", "-c", script, "sh",
                    *command], True  # fmt: skip
    return command, False


def check_offline(folder: Path) -> dict[str, Any]:
    """Install the offline bundle and use Kotidam, inside an empty network namespace."""
    problems = verify(folder)
    if problems:
        raise ReleaseError("The release folder does not match its checksums: " + problems[0])
    bundles = sorted(folder.glob("kotidam-*-offline-*.tar.gz"))
    if not bundles:
        raise ReleaseError("There is no offline bundle in that folder.")
    report: dict[str, Any] = {"bundle": bundles[0].name}
    with tempfile.TemporaryDirectory() as scratch:
        work = Path(scratch)
        with tarfile.open(bundles[0]) as archive:
            archive.extractall(work, filter="data")
        bundle = next(p for p in work.iterdir() if p.is_dir())
        if verify(bundle):
            raise ReleaseError("The offline bundle does not match its own checksums.")
        env_dir, home = work / "env", work / "home"
        py = env_dir / ("Scripts" if os.name == "nt" else "bin") / "python"
        wheel = next(bundle.glob("kotidam-*.whl"))
        try:
            import ensurepip  # noqa: F401
        except ImportError:
            raise ReleaseError(
                f"{sys.executable} has no 'ensurepip', so it cannot create an environment "
                "with pip. On Debian and Ubuntu install python3-venv (for example "
                "'apt install python3.12-venv'), or run this with a Python installed by uv."
            ) from None
        steps: list[tuple[str, list[str]]] = [
            ("venv", [sys.executable, "-m", "venv", str(env_dir)]),
            ("dependencies", [str(py), "-m", "pip", "install", "--quiet", "--no-index",
                              "--find-links", str(bundle / "wheelhouse"), "--require-hashes",
                              "-r", str(bundle / "requirements.txt")]),
            ("kotidam", [str(py), "-m", "pip", "install", "--quiet", "--no-index", "--no-deps",
                         str(wheel)]),
            ("init", [str(py), "-m", "kotidam", "--home", str(home), "init", "--sample"]),
            ("doctor", [str(py), "-m", "kotidam", "--home", str(home), "doctor"]),
            ("lesson", [str(py), "-m", "kotidam", "--home", str(home), "learn", "show",
                        "secrets"]),
            ("evidence", [str(py), "-m", "kotidam", "--home", str(home), "evidence", "export",
                          "Sample: Notes app with an AI helper", "-o",
                          str(work / "record.json")]),
            ("journey", [str(py), "-m", "tests.journey", str(work / "journey-home")]),
        ]  # fmt: skip
        clean = {k: v for k, v in os.environ.items()
                 if k not in ("PYTHONPATH", "VIRTUAL_ENV", "UV_PYTHON")}  # fmt: skip
        clean["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
        for name, command in steps:
            wrapped, isolated = _isolated(command)
            report["no_network"] = isolated
            # The journey script lives in the source tree; Kotidam itself comes from the bundle.
            result = subprocess.run(  # noqa: S603
                wrapped, cwd=REPO if name == "journey" else work, env=clean,
                capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
            )  # fmt: skip
            if result.returncode != 0:
                raise ReleaseError(
                    f"Step '{name}' failed:\n{(result.stderr or result.stdout)[-2000:]}"
                )
            report[name] = "ok"
            if name == "journey":
                journey = json.loads(result.stdout)
                report["journey_steps"] = len(journey)
                report["journey_used_installed_copy"] = str(env_dir) in _run(
                    str(py), "-c", "import kotidam; print(kotidam.__file__)", cwd=REPO
                )
        gate = subprocess.run(  # noqa: S603
            _isolated([str(py), "-m", "kotidam", "gate", "--record", str(work / "record.json")])[0],
            cwd=work, env=clean, capture_output=True, text=True, encoding="utf-8",
            errors="replace", check=False,
        )  # fmt: skip
        report["gate_on_sample_record"] = gate.returncode
    return report


PORTABLE_README = """\
Kotidam {version} for {system}
==========================================

This folder is all of Kotidam. It includes its own Python ({python}); nothing
else needs to be installed, and nothing is added to your system.

Start it
--------
{start}

Your browser opens on a page served by this computer, to this computer only.
Stop it with Ctrl+C. '{name} doctor' checks the installation.

{warning}
To run it from anywhere, add this folder to your PATH.

Update or remove
----------------
To update, download a newer package and use that folder instead. Your data is
kept elsewhere, in your user folder, and is found again by the new version.
To remove Kotidam, run '{name} uninstall' (deletes your data after asking),
then delete this folder.

While it runs, Kotidam makes no connection to the internet. Scanners and AI
models are not included and are never downloaded by Kotidam.

Licences: LICENSE, NOTICE and THIRD-PARTY-NOTICES.txt in this folder.
"""
LAUNCHER_SH = """\
#!/bin/sh
# Starts the Kotidam in this folder with the Python in this folder.
self=$0
while [ -h "$self" ]; do
  link=$(readlink "$self")
  case $link in /*) self=$link ;; *) self=$(dirname -- "$self")/$link ;; esac
done
here=$(CDPATH= cd -- "$(dirname -- "$self")" && pwd)
exec "$here/python/bin/python3" -I -m kotidam "$@"
"""
LAUNCHER_CMD = '@echo off\r\n"%~dp0python\\python.exe" -I -m kotidam %*\r\n'
# Parts of a Python distribution that Kotidam never uses. Leaving them out halves the download.
UNUSED = ("test", "idlelib", "tkinter", "turtledemo", "ensurepip", "lib2to3", "pydoc_data",
          "__phello__", "site-packages/pip")  # fmt: skip
BUNDLED_WITH_PYTHON = """\
Python {python} itself is under the Python Software Foundation licence; its
full text is in {licence}.

This Python is a 'python-build-standalone' build (MPL-2.0 build scripts). It
carries these libraries, each under its own licence: OpenSSL (Apache-2.0),
SQLite (public domain), zlib (Zlib), bzip2 (bzip2-1.0.6), XZ Utils (0BSD),
Zstandard (BSD-3-Clause), libffi (MIT), Expat (MIT), mpdecimal (BSD-2-Clause)
and, where the system has them, ncurses (X11) and libedit (BSD-3-Clause).
"""


def system_tag() -> str:
    """For example ``linux-x86_64``, ``macos-arm64`` or ``windows-x86_64``."""
    system = {"Linux": "linux", "Darwin": "macos", "Windows": "windows"}.get(
        platform.system(), platform.system().lower()
    )
    machine = platform.machine().lower()
    return f"{system}-{ {'amd64': 'x86_64', 'aarch64': 'arm64'}.get(machine, machine) }"


def _site_notices(site: Path, python: str, licence: str) -> str:
    lines = ["Kotidam includes the following software. Each licence text is beside the",
             "package, in its .dist-info folder under python/.", ""]  # fmt: skip
    for meta in sorted(site.glob("*.dist-info/METADATA"), key=lambda p: p.parent.name.lower()):
        fields = email.message_from_string(meta.read_text(encoding="utf-8"))
        if (fields["Name"] or "").lower() == "kotidam":
            continue
        licence_name = fields["License-Expression"] or (fields["License"] or "").split("\n")[0]
        lines.append(f"{fields['Name']} {fields['Version']}: {licence_name or 'see its folder'}")
    return "\n".join(lines) + "\n\n" + BUNDLED_WITH_PYTHON.format(python=python, licence=licence)


def portable(out: Path) -> Path:
    """A folder that is all of Kotidam for this system, with its own Python, as one archive."""
    uv = shutil.which("uv")
    if uv is None:
        raise ReleaseError("uv is needed to build a package.")
    windows = os.name == "nt"
    if not windows and not sysconfig.get_config_var("PYTHON_BUILD_STANDALONE"):
        raise ReleaseError(
            f"{sys.executable} cannot be moved to another computer. Build with a Python "
            "installed by uv: set UV_PYTHON_PREFERENCE=only-managed."
        )
    version = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"][
        "version"
    ]
    epoch = int(_git("show", "-s", "--format=%ct", "HEAD") or "1577836800")
    env = {**os.environ, "SOURCE_DATE_EPOCH": str(epoch)}
    short = f"{sys.version_info.major}.{sys.version_info.minor}"
    name = f"kotidam-{version}-{system_tag()}"
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as scratch:
        work = Path(scratch)
        _run(uv, "lock", "--check")
        _run(uv, "build", "--wheel", "-o", str(work / "dist"), env=env)
        wheel = next((work / "dist").glob("kotidam-*.whl"))
        _run(uv, "export", "--locked", "--no-dev", "--no-emit-project", "--no-header", "--format",
             "requirements-txt", "-o", str(work / "requirements.txt"), "-q")  # fmt: skip

        root = work / name
        home = root / "python"
        shutil.copytree(sys.base_prefix, home, symlinks=True,
                        ignore=shutil.ignore_patterns("__pycache__"))  # fmt: skip
        library = home / "Lib" if windows else home / "lib" / f"python{short}"
        site = library / "site-packages"
        interpreter = home / "python.exe" if windows else home / "bin" / "python3"
        # Exactly the locked versions, each checked against its recorded hash, then Kotidam
        # itself with no dependency resolution of its own.
        target = ["pip", "install", "--python", str(interpreter), "--target", str(site),
                  "--no-deps", "--no-compile", "--quiet"]  # fmt: skip
        _run(uv, *target, "--require-hashes", "-r", str(work / "requirements.txt"))
        _run(uv, *target, str(wheel))

        for unused in UNUSED:
            shutil.rmtree(library / unused, ignore_errors=True)
        for pattern in ("pip-*.dist-info", "bin", "*.dist-info/direct_url.json",
                        "*.dist-info/uv_cache.json", "*.dist-info/RECORD"):  # fmt: skip
            for path in site.glob(pattern):
                shutil.rmtree(path) if path.is_dir() else path.unlink()
        (library / "EXTERNALLY-MANAGED").unlink(missing_ok=True)
        if windows:
            for extra in ("include", "libs", "tcl", "Scripts", "Doc"):
                shutil.rmtree(home / extra, ignore_errors=True)
            for pattern in ("DLLs/tcl*.dll", "DLLs/tk*.dll", "DLLs/_tkinter*.pyd",
                            "DLLs/zlib1.dll.bak", "pythonw.exe"):  # fmt: skip
                for path in home.glob(pattern):
                    path.unlink()
        else:
            for extra in ("include", "share", "BUILD"):
                target_path = home / extra
                shutil.rmtree(target_path) if target_path.is_dir() else target_path.unlink(
                    missing_ok=True
                )
            for pattern in ("lib/pkgconfig", "lib/tcl*", "lib/tk*", "lib/itcl*", "lib/thread*",
                            "lib/libtcl*", "lib/libtk*", "lib/*.a",
                            f"lib/python{short}/config-*",
                            f"lib/python{short}/lib-dynload/_tkinter*"):  # fmt: skip
                for path in home.glob(pattern):
                    shutil.rmtree(path) if path.is_dir() and not path.is_symlink() else (
                        path.unlink()
                    )
            for path in (home / "bin").iterdir():
                if not path.name.startswith("python") or "config" in path.name:
                    path.unlink()

        licence = (
            (library / "LICENSE.txt")
            if (library / "LICENSE.txt").is_file()
            else (home / "LICENSE.txt")
        )
        launcher = "kotidam.cmd" if windows else "./kotidam"
        (root / "kotidam.cmd" if windows else root / "kotidam").write_bytes(
            (LAUNCHER_CMD if windows else LAUNCHER_SH).encode("utf-8")
        )
        if not windows:
            (root / "kotidam").chmod(0o755)
        system = {"linux": "Linux", "macos": "macOS", "windows": "Windows"}.get(
            system_tag().split("-")[0], platform.system()
        )
        warning = {
            "macOS": (
                "macOS may refuse to open it\n---------------------------\n"
                "This package is not signed with an Apple developer identity. If macOS\n"
                "says it cannot be opened, clear the download mark once, in Terminal:\n\n"
                f"    xattr -dr com.apple.quarantine {name}\n\n"
                "Check the download against SHA256SUMS first.\n"
            ),
            "Windows": (
                "Windows may warn about it\n-------------------------\n"
                "This package is not signed. If Windows SmartScreen appears, choose\n"
                "'More info' and then 'Run anyway'. Check the download against\n"
                "SHA256SUMS first.\n"
            ),
        }.get(system, "")
        start = (
            "Open this folder in a terminal (PowerShell or Command Prompt) and run:\n\n"
            "    .\\kotidam.cmd start"
            if windows
            else "Open this folder in a terminal and run:\n\n    ./kotidam start"
        )
        (root / "README.txt").write_text(
            PORTABLE_README.format(version=version, system=f"{system} ({platform.machine()})",
                                   python=platform.python_version(), start=start,
                                   name=launcher, warning=warning),
            encoding="utf-8", newline="\r\n" if windows else "\n",
        )  # fmt: skip
        shutil.copy2(REPO / "LICENSE", root / "LICENSE")
        shutil.copy2(REPO / "NOTICE", root / "NOTICE")
        (root / "THIRD-PARTY-NOTICES.txt").write_text(
            _site_notices(site, platform.python_version(),
                          licence.relative_to(root).as_posix()),
            encoding="utf-8",
        )  # fmt: skip

        # uv writes the folder it installed Python into, which is inside the builder's home
        # folder, into Python's own build notes. Python does not need it to run.
        installed_at = str(Path(sys.base_prefix)).encode()
        for path in library.glob("_sysconfigdata*.py"):
            path.write_bytes(path.read_bytes().replace(installed_at, b"/install"))
        # Nothing about the computer that built it may travel inside the package.
        private = [str(work).encode(), str(Path.home()).encode(), str(REPO).encode()]
        for path in _tree(root):
            if path.is_file() and not path.is_symlink() and path.stat().st_size < 4 << 20:
                content = path.read_bytes()
                if any(mark in content for mark in private):
                    raise ReleaseError(
                        f"{path.relative_to(root)} records a folder of the computer that "
                        "built it; the package was not written."
                    )
        archive = out / (f"{name}.zip" if windows else f"{name}.tar.gz")
        (pack_zip if windows else pack)(root, archive, epoch)
    # Written on the system that built the package, so that whoever gathers the packages
    # later can tell the one that arrived from the one that was built.
    Path(f"{archive}{BUILT_SUM}").write_text(
        f"{sha256(archive)}  {archive.name}\n", encoding="utf-8"
    )
    return archive


def _unpack(archive: Path, into: Path) -> Path:
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as bundle:
            for member in bundle.namelist():
                if member.startswith(("/", "\\")) or ".." in Path(member).parts:
                    raise ReleaseError(f"{archive.name} holds an unsafe path.")
            bundle.extractall(into)  # noqa: S202 - member names checked above
    else:
        with tarfile.open(archive) as bundle:
            bundle.extractall(into, filter="data")
    return next(p for p in into.iterdir() if p.is_dir())


def check_portable(archive: Path) -> dict[str, Any]:
    """Unpack a self-contained package and use it, with no network where that is possible."""
    if not archive.is_file():
        raise ReleaseError(f"{archive} does not exist.")
    version = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"][
        "version"
    ]
    windows = os.name == "nt"
    report: dict[str, Any] = {"package": archive.name, "bytes": archive.stat().st_size}
    with tempfile.TemporaryDirectory() as scratch:
        work = Path(scratch)
        root = _unpack(archive, work / "unpacked")
        launcher = ["cmd", "/c", str(root / "kotidam.cmd")] if windows else [str(root / "kotidam")]
        py = root / "python" / ("python.exe" if windows else "bin/python3")
        home = ["--home", str(work / "home")]
        sample = "Sample: Notes app with an AI helper"
        steps: list[tuple[str, list[str], int]] = [
            ("version", [*launcher, "--version"], 0),
            ("init", [*launcher, *home, "init", "--sample"], 0),
            ("doctor", [*launcher, *home, "doctor"], 0),
            ("lesson", [*launcher, *home, "learn", "show", "secrets"], 0),
            ("evidence", [*launcher, *home, "evidence", "export", sample, "-o",
                          str(work / "record.json")], 0),
            ("gate", [*launcher, "gate", "--record", str(work / "record.json")], 3),
            ("journey", [str(py), "-m", "tests.journey", str(work / "journey-home")], 0),
            ("where", [str(py), "-c", "import kotidam; print(kotidam.__file__)"], 0),
        ]  # fmt: skip
        clean = {k: v for k, v in os.environ.items()
                 if not k.startswith(("PYTHON", "UV_", "VIRTUAL_ENV"))}  # fmt: skip
        for name, command, expected in steps:
            wrapped, isolated = _isolated(command)
            report["no_network"] = isolated
            # The journey script lives in the source tree; Kotidam itself comes from the package.
            result = subprocess.run(  # noqa: S603
                wrapped, cwd=REPO if name in ("journey", "where") else work, env=clean,
                capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
            )  # fmt: skip
            if result.returncode != expected:
                raise ReleaseError(
                    f"Step '{name}' ended with {result.returncode}, expected {expected}:\n"
                    f"{(result.stderr or result.stdout)[-2000:]}"
                )
            report[name] = "ok"
            if name == "version" and version not in result.stdout:
                raise ReleaseError(f"The package reports {result.stdout.strip()!r}.")
            if name == "journey":
                report["journey_steps"] = len(json.loads(result.stdout))
            if name == "where":
                inside = Path(result.stdout.strip()).resolve().is_relative_to(root.resolve())
                if not inside:
                    raise ReleaseError("The journey used a Kotidam from outside the package.")
                report["used_the_packaged_copy"] = True
    return report


def collect(folder: Path, packages: list[Path]) -> dict[str, Any]:
    """Add packages built on other systems to a release folder, and list them in its manifest."""
    problems = verify(folder)
    if problems:
        raise ReleaseError("The release folder does not match its checksums: " + problems[0])
    try:
        manifest = json.loads((folder / MANIFEST).read_text(encoding="utf-8"))
        version = manifest["version"]
    except (OSError, ValueError, KeyError, TypeError):
        raise ReleaseError(f"{MANIFEST} is missing or cannot be read.") from None
    packages = [p for p in packages if not p.name.endswith(BUILT_SUM)]
    if not packages:
        raise ReleaseError("No packages were given.")
    for package in packages:
        if not re.fullmatch(rf"kotidam-{re.escape(str(version))}-[a-z]+-[a-z0-9_]+"
                            r"\.(tar\.gz|zip)", package.name):  # fmt: skip
            raise ReleaseError(f"{package.name} is not a package of version {version}.")
        # Taking a package's checksum here would only describe what arrived. It is compared
        # with the one written where the package was built and tried out.
        built = Path(f"{package}{BUILT_SUM}")
        try:
            expected = built.read_text(encoding="utf-8").split()[0]
        except (OSError, IndexError, UnicodeDecodeError):
            raise ReleaseError(
                f"{package.name} has no checksum from the system that built it."
            ) from None
        if sha256(package) != expected:
            raise ReleaseError(f"{package.name} is not the file that was built: its checksum "
                               "differs from the one written at build time.")  # fmt: skip
        shutil.copy2(package, folder / package.name)
    manifest["files"] = [
        {"name": p.relative_to(folder).as_posix(), "bytes": p.stat().st_size, "sha256": sha256(p)}
        for p in _files(folder)
        if p.name != MANIFEST
    ]
    (folder / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    write_sums(folder)
    return manifest  # type: ignore[no-any-return]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build, verify and try out a Kotidam release.")
    commands = parser.add_subparsers(dest="command", required=True)
    builder = commands.add_parser("build", help="build every release file")
    builder.add_argument("--out", default=str(REPO / "dist" / "release"))
    commands.add_parser("verify", help="check a release folder").add_argument("folder")
    commands.add_parser(
        "check-offline", help="install the offline bundle with no network and use it"
    ).add_argument("folder")
    packer = commands.add_parser("portable", help="build a self-contained package for this system")
    packer.add_argument("--out", default=str(REPO / "dist" / "packages"))
    commands.add_parser(
        "check-portable", help="unpack a self-contained package and use it"
    ).add_argument("archive")
    collector = commands.add_parser("collect", help="add packages to a release folder")
    collector.add_argument("folder")
    collector.add_argument("packages", nargs="+")
    args = parser.parse_args(argv)
    try:
        if args.command == "portable":
            archive = portable(Path(args.out))
            print(f"{sha256(archive)}  {archive}")
            return 0
        if args.command == "check-portable":
            print(json.dumps(check_portable(Path(args.archive)), indent=2))
            return 0
        if args.command == "collect":
            manifest = collect(Path(args.folder), [Path(p) for p in args.packages])
            for entry in manifest["files"]:
                print(f"  {entry['sha256'][:16]}  {entry['name']}")
            return 0
        if args.command == "build":
            manifest = build(Path(args.out))
            print(f"Built Kotidam {manifest['version']} into {args.out}")
            for entry in manifest["files"]:
                print(f"  {entry['sha256'][:16]}  {entry['name']}")
            if manifest["uncommitted_changes"]:
                print("Note: the working tree had uncommitted changes. Do not publish this "
                      "build.")  # fmt: skip
            return 0
        folder = Path(args.folder)
        if args.command == "verify":
            problems = verify(folder)
            for problem in problems:
                print(problem)
            print("Does not match." if problems else "Every file matches its checksum.")
            return 1 if problems else 0
        report = check_offline(folder)
        print(json.dumps(report, indent=2))
        if not report["no_network"]:
            print("Note: this system could not switch the network off for the check, so it "
                  "shows only that the install needs no index.")  # fmt: skip
        return 0
    except ReleaseError as exc:
        sys.stderr.write(f"release: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

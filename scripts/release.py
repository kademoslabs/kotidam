"""Build, verify and try out a Kotidam release. For maintainers; needs uv and the internet to build.

    uv run python scripts/release.py build          # writes dist/release/
    uv run python scripts/release.py verify DIR     # checks every file against the manifest
    uv run python scripts/release.py check-offline DIR   # installs and uses it with no network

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
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
SUMS = "SHA256SUMS"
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
    manifest = folder / MANIFEST
    if manifest.is_file():
        try:
            recorded = json.loads(manifest.read_text(encoding="utf-8"))["files"]
        except (ValueError, KeyError):
            return [*problems, f"{MANIFEST} cannot be read"]
        for entry in recorded:
            target = folder / entry["name"]
            if not target.is_file() or sha256(target) != entry["sha256"]:
                problems.append(f"{entry['name']}: does not match {MANIFEST}")
    return problems


def pack(folder: Path, target: Path, mtime: int) -> Path:
    """A ``.tar.gz`` whose bytes depend only on the files in it, not on when or who packed it."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for path in sorted(folder.rglob("*")):
            info = archive.gettarinfo(str(path), f"{target.name.removesuffix('.tar.gz')}/"
                                      f"{path.relative_to(folder).as_posix()}")  # fmt: skip
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = mtime
            info.mode = 0o755 if path.is_dir() else 0o644
            if path.is_file():
                with path.open("rb") as handle:
                    archive.addfile(info, handle)
            else:
                archive.addfile(info)
    import gzip

    with target.open("wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=mtime,
                                                 filename="") as zipped:  # fmt: skip
        zipped.write(buffer.getvalue())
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
        command, cwd=cwd, env=env, capture_output=True, text=True, check=False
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
                capture_output=True, text=True, check=False,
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
            cwd=work, env=clean, capture_output=True, text=True, check=False,
        )  # fmt: skip
        report["gate_on_sample_record"] = gate.returncode
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build, verify and try out a Kotidam release.")
    commands = parser.add_subparsers(dest="command", required=True)
    builder = commands.add_parser("build", help="build every release file")
    builder.add_argument("--out", default=str(REPO / "dist" / "release"))
    commands.add_parser("verify", help="check a release folder").add_argument("folder")
    commands.add_parser(
        "check-offline", help="install the offline bundle with no network and use it"
    ).add_argument("folder")
    args = parser.parse_args(argv)
    try:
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

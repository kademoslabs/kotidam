"""The scanners Kotidam knows how to run, and exactly how it runs each one.

This list is fixed in code. Nothing a user, a project file or an AI model
supplies can add a program or change an argument: each adapter builds its own
argument list from constants and from paths Kotidam itself created.

Nor can the project being scanned change what a scanner looks for. Scanners read
their own settings and ignore files from the folder they scan, and honour comments
in the code that tell them to skip a line. Each adapter names those files (``hide``),
which are then left out of the scanner's copy of the project, and switches the
comments off. What a team wants to set aside is decided in Kotidam, with a reason.

Kotidam never downloads a scanner, a rule set or a vulnerability database. It
uses what is already installed, says which version it found, and says so when
that is not the version it was tested with.
"""

from __future__ import annotations

import json
import os
import re
import shutil
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path

from kotidam import paths
from kotidam.runner.sandbox import Mount

_VERSION = re.compile(r"\b(\d+\.\d+\.\d+)\b")
CA_FILE = Path("/etc/ssl/certs/ca-certificates.crt")
DATABASE_OLD_AFTER_DAYS = 7


@dataclass
class Plan:
    """Everything needed to run one scanner once."""

    argv: list[str]
    mounts: tuple[Mount, ...]
    version_argv: list[str]
    env: dict[str, str] = field(default_factory=dict)
    output: str = "result.json"
    data_version: str = ""
    cautions: list[str] = field(default_factory=list)  # what this check does not cover
    warnings: list[str] = field(default_factory=list)  # things wrong with this particular run
    watch: Path | None = None  # the scanner's own data, which a scan must leave as it was


@dataclass(frozen=True)
class Tool:
    id: str
    program: str
    title: str
    what: str
    tested_version: str
    timeout: int
    install_hint: str
    plan: Callable[[], Plan | str]
    reports_findings: bool = True
    hide: frozenset[str] = frozenset()  # this scanner's settings files, by name, anywhere


def _search_path() -> str:
    """The folders programs are looked for in, without any that depend on where Kotidam was
    started from. An empty or relative entry would let a folder of the moment supply the
    "scanner"."""
    entries = os.environ.get("PATH", "").split(os.pathsep)
    return os.pathsep.join(entry for entry in entries if entry and Path(entry).is_absolute())


def _find(program: str) -> Path | None:
    found = shutil.which(program, path=_search_path())
    if not found:
        return None
    real = Path(found).resolve()
    if real.name == "snap":  # a snap launcher: the program itself lives under /snap
        inner = Path("/snap") / program / "current" / program
        return inner if inner.is_file() else None
    return real if os.access(real, os.X_OK) else None


def _gitleaks() -> Plan | str:
    program = _find("gitleaks")
    if program is None:
        return "Gitleaks is not installed."
    tool = "/tool/gitleaks"
    return Plan(
        argv=[tool, "dir", "/work", "--report-format", "sarif", "--report-path",
              "/out/result.json", "--redact", "--no-banner", "--no-color", "--exit-code", "0",
              # No "gitleaks:allow" comments, and an ignore list from an empty folder only.
              "--ignore-gitleaks-allow", "--gitleaks-ignore-path", "/home"],
        mounts=(Mount(program, tool),),
        version_argv=[tool, "version"],
        data_version="rules built into Gitleaks",
        cautions=["Only the files as they are now were checked, not the version history."],
    )  # fmt: skip


_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def _normal(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _needed_by(package: str, site: Path) -> list[Path] | None:
    """The files and folders in ``site`` that belong to a package and to everything it needs.

    Read from the packages' own records of what they installed and what they depend on.
    Returns None when that cannot be worked out, so that the caller shows nothing rather
    than everything.
    """
    installed = {}
    for found in metadata.distributions(path=[str(site)]):
        name = found.metadata["Name"]
        if name:
            installed[_normal(name)] = found
    wanted, queue = set(), [_normal(package)]
    while queue:
        name = queue.pop()
        if name in wanted or name not in installed:
            continue
        wanted.add(name)
        for requirement in installed[name].requires or []:
            if "extra ==" in requirement:  # an optional extra nobody asked for
                continue
            match = _NAME.match(requirement)
            if match:
                queue.append(_normal(match.group(0)))
    if _normal(package) not in wanted:
        return None
    tops = set()
    for name in wanted:
        files = installed[name].files
        if files is None:
            return None
        tops |= {file.parts[0] for file in files if file.parts and file.parts[0] != ".."}
    tops.discard("__pycache__")
    return sorted(site / top for top in tops if (site / top).exists())


def _python_mounts(link: Path) -> list[Mount] | None:
    """What a Python installed outside the system folders needs in order to start: the program,
    its standard library and its own shared libraries. Not the folder they happen to sit in,
    which for a Python built into the home folder would be far more than Python.

    ``link`` is the virtual environment's ``python``. It may reach the real program through
    other names (a folder named for the minor version that points at the exact one). Python
    looks for its library beside whichever name it was started by, so each is provided.
    """
    names, hop = [], link
    for _ in range(10):
        if not hop.is_symlink():
            break
        hop = hop.parent / hop.readlink()  # joined, not resolved: keep the name as written
        names.append(Path(os.path.normpath(hop)))
    real = link.resolve()
    base = real.parent.parent
    libraries = sorted(base.glob("lib/python3*"))
    if not libraries or not real.is_file():
        return None
    shared = sorted(p for p in base.glob("lib/libpython3*") if p.is_file())
    mounts = {str(real): real}
    for name in [real, *names]:
        if str(name).startswith("/usr/"):
            continue
        mounts[str(name)] = real
        for part in (*libraries, *shared):
            mounts[str(name.parent.parent / part.relative_to(base))] = part
    return [Mount(source, target) for target, source in sorted(mounts.items())]


def _semgrep() -> Plan | str:
    cannot = (
        "Semgrep is installed in a way Kotidam cannot run in its sandbox. "
        "Run Semgrep yourself and import the SARIF file instead."
    )
    launcher = shutil.which("semgrep", path=_search_path())
    if not launcher:
        return "Semgrep is not installed."
    real = Path(launcher).resolve()
    prefix = real.parent.parent
    helper = real.parent / "pysemgrep"
    packages = sorted(prefix.glob("lib/python3*/site-packages"))
    packages = [p for p in packages if (p / "semgrep").is_dir()]
    if not packages or not helper.is_file():
        return cannot
    rules = paths.rules_root() / "semgrep"
    pack = json.loads((rules / "pack.json").read_text(encoding="utf-8"))
    mounts = [Mount(rules, "/rules")]
    env = {"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"}
    if (prefix / "pyvenv.cfg").is_file():
        # Its own virtual environment (as pipx makes): shown whole and read-only, at the place
        # it was built for, with the Python it was built on.
        program = str(real)
        mounts.append(Mount(prefix, str(prefix)))
        env["PATH"] = f"{real.parent}:/usr/bin:/bin"
        if not str((real.parent / "python").resolve()).startswith("/usr/"):
            python = _python_mounts(real.parent / "python")
            if python is None:
                return cannot
            mounts += python
    else:
        # Installed among the user's other Python packages. Only Semgrep and what it needs are
        # shown, under a neutral name, not the whole folder of everything the user installed.
        needed = _needed_by("semgrep", packages[0])
        if needed is None:
            return cannot
        program = "/tool/bin/semgrep"
        mounts += [Mount(real, program), Mount(helper, "/tool/bin/pysemgrep")]
        mounts += [Mount(path, f"/tool/site/{path.name}") for path in needed]
        env["PATH"] = "/tool/bin:/usr/bin:/bin"
        env["PYTHONPATH"] = "/tool/site"
    if CA_FILE.is_file():  # Semgrep refuses to start without a certificate list, even offline
        mounts.append(Mount(CA_FILE, str(CA_FILE)))
    return Plan(
        argv=[program, "scan", "--config", "/rules", "--metrics=off", "--disable-version-check",
              "--sarif", "--output", "/out/result.json", "--no-git-ignore", "--disable-nosem",
              "--quiet", "/work"],
        mounts=tuple(mounts),
        version_argv=[program, "--version"],
        env=env,
        data_version=f"{pack['id']} {pack['version']}",
        cautions=[f"Checked with Kotidam's starter rules only ({pack['rules']} rules). "
                  f"They cover: {pack['covers']} Nothing else was checked."],
    )  # fmt: skip


def trivy_database() -> Path | None:
    """Where Trivy keeps its vulnerability database on this computer, if it has one."""
    candidates = []
    if os.environ.get("TRIVY_CACHE_DIR"):
        candidates.append(Path(os.environ["TRIVY_CACHE_DIR"]))
    home = Path.home()
    candidates += [home / ".cache" / "trivy", *sorted(home.glob("snap/trivy/*/.cache/trivy"))]
    for cache in candidates:
        if (cache / "db" / "trivy.db").is_file() and (cache / "db" / "metadata.json").is_file():
            return cache / "db"
    return None


# Trivy looks for "trivy.yaml" and ".trivyignore" in the folder it is started in, which is the
# project. Both are pointed at names that cannot exist, as well as being left out of the copy.
_TRIVY_COMMON = ["--offline-scan", "--skip-db-update", "--skip-java-db-update",
                 "--skip-check-update", "--cache-dir", "/tmp/trivy", "--quiet",  # noqa: S108
                 "--config", "/home/no-settings.yaml",
                 "--ignorefile", "/home/no-ignore-list"]  # fmt: skip
_TRIVY_HIDE = frozenset({"trivy.yaml", "trivy.yml", ".trivyignore", ".trivyignore.yaml",
                         ".trivyignore.yml"})  # fmt: skip


def _trivy_inventory() -> Plan | str:
    program = _find("trivy")
    if program is None:
        return "Trivy is not installed."
    tool = "/tool/trivy"
    return Plan(
        argv=[tool, "fs", *_TRIVY_COMMON, "--format", "cyclonedx", "--output",
              "/out/result.json", "/work"],
        mounts=(Mount(program, tool),),
        version_argv=[tool, "--version"],
        data_version="no database needed",
        cautions=["Lists the third-party parts named in dependency files Trivy recognises. "
                  "Parts added in other ways are not listed. Vulnerabilities are a separate "
                  "check."],
    )  # fmt: skip


def _trivy_vulnerabilities() -> Plan | str:
    program = _find("trivy")
    if program is None:
        return "Trivy is not installed."
    database = trivy_database()
    if database is None:
        return (
            "Trivy has no vulnerability database on this computer, so known vulnerabilities "
            "cannot be checked. Kotidam does not download one. To get it, run "
            "'trivy fs --download-db-only' yourself (this uses the internet), then try again."
        )
    try:
        metadata = json.loads((database / "metadata.json").read_text(encoding="utf-8"))
        updated = datetime.fromisoformat(str(metadata["UpdatedAt"])[:19]).replace(tzinfo=UTC)
    except (OSError, ValueError, KeyError, TypeError):
        return "Trivy's vulnerability database on this computer cannot be read."
    age = (datetime.now(UTC) - updated).days
    cautions = ["Checks the dependency files Trivy recognises against its database. "
                "A vulnerability not in the database is not reported."]  # fmt: skip
    warnings = []
    if age > DATABASE_OLD_AFTER_DAYS:
        warnings.append(
            f"The vulnerability database is {age} days old (from {updated:%d %B %Y}). "
            "Vulnerabilities published since then are not known to it. Update it with "
            "'trivy fs --download-db-only'."
        )  # fmt: skip
    tool = "/tool/trivy"
    return Plan(
        argv=[tool, "fs", *_TRIVY_COMMON, "--scanners", "vuln", "--format", "sarif", "--output",
              "/out/result.json", "/work"],
        # Trivy opens its database for writing even to read it, so this one folder is writable.
        # The broker fingerprints the whole folder before and after, and does not use a
        # result from a run that changed it.
        mounts=(Mount(program, tool), Mount(database, "/tmp/trivy/db", writable=True)),  # noqa: S108
        version_argv=[tool, "--version"],
        data_version=f"vulnerability database of {updated:%Y-%m-%d}",
        cautions=cautions,
        warnings=warnings,
        watch=database,
    )  # fmt: skip


TOOLS: dict[str, Tool] = {
    tool.id: tool
    for tool in (
        Tool("gitleaks", "gitleaks", "Secrets left in files",
             "Looks for passwords, keys and tokens written into your files (Gitleaks).",
             "8.30.1", 300, "Install Gitleaks from its releases page or your package manager.",
             _gitleaks, hide=frozenset({".gitleaks.toml", ".gitleaksignore"})),
        Tool("semgrep", "semgrep", "Common coding mistakes",
             "Looks for a few well-known dangerous patterns in Python code (Semgrep).",
             "1.166.0", 600, "Install Semgrep, for example with 'pipx install semgrep'.",
             _semgrep, hide=frozenset({".semgrepignore"})),
        Tool("trivy-inventory", "trivy", "List of third-party parts",
             "Lists the libraries your project depends on (Trivy).",
             "0.52.2", 300, "Install Trivy from its releases page or your package manager.",
             _trivy_inventory, reports_findings=False, hide=_TRIVY_HIDE),
        Tool("trivy-vulnerabilities", "trivy", "Known vulnerabilities in third-party parts",
             "Checks your dependencies against a database of known vulnerabilities (Trivy).",
             "0.52.2", 300, "Install Trivy from its releases page or your package manager.",
             _trivy_vulnerabilities, hide=_TRIVY_HIDE),
    )
}  # fmt: skip


def parse_version(output: str) -> str:
    """The first x.y.z in what a scanner prints about itself."""
    found = _VERSION.search(output)
    return found.group(1) if found else ""


def describe() -> list[dict[str, object]]:
    """Each scanner, whether it can be used here, and what to do if not."""
    listing: list[dict[str, object]] = []
    for tool in TOOLS.values():
        plan = tool.plan()
        listing.append({
            "id": tool.id, "title": tool.title, "what": tool.what,
            "ready": isinstance(plan, Plan),
            "problem": "" if isinstance(plan, Plan) else plan,
            "install_hint": "" if isinstance(plan, Plan) or "not installed" not in plan
            else tool.install_hint,
            "tested_version": tool.tested_version,
            "cautions": [*plan.warnings, *plan.cautions] if isinstance(plan, Plan) else [],
        })  # fmt: skip
    return listing

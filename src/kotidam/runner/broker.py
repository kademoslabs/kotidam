"""Carry out one scan from start to finish and record honestly how it ended.

The steps: copy the project's folder to a private place, start the approved
scanner on that copy inside the sandbox, read its result file as untrusted
input, store the findings, and delete the copy. Whatever goes wrong, the scan
is recorded as failed, cancelled or incomplete, and never as a clean result.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import shutil
import sqlite3
import threading
from dataclasses import replace
from pathlib import Path
from typing import Any

from kotidam import paths
from kotidam.ai.redaction import redact
from kotidam.core import findings, projects, settings, sources
from kotidam.core.scan_formats import MAX_SCAN_BYTES, ScanRejected, parse
from kotidam.runner import adapters, sandbox, snapshot


def _tail(text: str) -> str:
    """The end of a scanner's error output, safe to store and show."""
    cleaned = redact(" ".join(text.split()))[0]
    return cleaned[-300:]


DATA_MAY_GROW_BY = 64 * 1024 * 1024  # a scanner's own data folder, during one scan


def _files(path: Path) -> list[Path]:
    if not path.is_dir():
        return [path]
    return sorted(p for p in path.rglob("*") if p.is_file() and not p.is_symlink())


def _looks(path: Path) -> str:
    """What a scanner's data looks like from outside: names, sizes and times. Quick to read,
    and easy to forge, so it is only ever used to recognise data already fingerprinted."""
    seen = []
    for file in _files(path):
        info = file.stat()
        seen.append([file.relative_to(path).as_posix() if file != path else "", info.st_size,
                     info.st_mtime_ns, info.st_ino])  # fmt: skip
    return json.dumps(seen)


def _fingerprint(path: Path) -> str:
    """A fingerprint of every byte of a scanner's data. Cannot be forged by resetting a
    file's size and time, which the earlier size-and-time check could be."""
    overall = hashlib.sha256()
    for file in _files(path):
        with file.open("rb") as handle:
            digest = hashlib.file_digest(handle, "sha256").hexdigest()
        name = file.relative_to(path).as_posix() if file != path else ""
        overall.update(f"{name}\0{digest}\n".encode())
    return overall.hexdigest()


def _fingerprint_before(connection: sqlite3.Connection, path: Path) -> str:
    """The data's fingerprint, read again only if the data looks different from last time."""
    key = "scan.data." + hashlib.sha256(str(path).encode()).hexdigest()[:16]
    looks = _looks(path)
    try:
        known = json.loads(settings.get(connection, key, "{}"))
    except ValueError:
        known = {}
    if known.get("looks") == looks and isinstance(known.get("fingerprint"), str):
        return str(known["fingerprint"])
    fingerprint = _fingerprint(path)
    _remember(connection, path, fingerprint)
    return fingerprint


def _remember(connection: sqlite3.Connection, path: Path, fingerprint: str) -> None:
    key = "scan.data." + hashlib.sha256(str(path).encode()).hexdigest()[:16]
    settings.put(connection, key, json.dumps({"looks": _looks(path), "fingerprint": fingerprint}))


def _too_broad(mounts: tuple[sandbox.Mount, ...], kotidam_home: Path) -> str:
    """The first thing a scanner would be shown that is more than its own files, if any."""
    home, data = Path.home().resolve(), kotidam_home.resolve()
    for mount in mounts:
        try:
            shown = mount.source.resolve()
        except OSError:
            continue
        if shown in (home, data) or shown in home.parents or shown in data.parents:
            return str(mount.source)
    return ""


def start(connection: sqlite3.Connection, project_id: str, tool_id: str) -> str:
    """Check that a scan can begin and record it as running. Returns the scan's id."""
    if tool_id not in adapters.TOOLS:
        raise projects.Invalid("unknown check")
    ready, reason = sandbox.availability()
    if not ready:
        raise projects.Invalid(reason)
    if sources.get_source(connection, project_id) is None:
        raise projects.Invalid("choose the folder that holds this project's source code first")
    running = connection.execute(
        "SELECT 1 FROM scan WHERE project_id = ? AND status = 'running'", (project_id,)
    ).fetchone()
    if running:
        raise projects.Invalid("a scan is already running for this project")
    try:
        return findings.begin_scan(connection, project_id, tool_id)
    except sqlite3.IntegrityError:
        # Two requests arrived together; the database let only one of them start.
        raise projects.Invalid("a scan is already running for this project") from None


def execute(
    connection: sqlite3.Connection,
    kotidam_home: Path,
    project_id: str,
    scan_id: str,
    cancel: threading.Event | None = None,
) -> dict[str, Any]:
    """Run a scan that ``start`` recorded. Always leaves it finished, failed or cancelled."""
    scan = findings.get_scan(connection, project_id, scan_id)
    tool = adapters.TOOLS[scan["tool"]]
    work = kotidam_home / "run" / "scans" / scan_id
    outcome: dict[str, Any] = {"status": "failed", "detail": "The scan did not complete."}
    try:
        outcome = _execute(connection, kotidam_home, project_id, tool, work, cancel)
    except Exception as exc:  # whatever happens, the scan must not stay "running"
        outcome = {
            "status": "failed",
            "detail": f"Kotidam could not complete the scan ({type(exc).__name__}).",
        }
    except BaseException:
        # Interrupted from the keyboard or by shutdown: record that, then let it carry on up.
        _remove(work)
        interrupted = "The scan was interrupted. It says nothing about your code."
        findings.finish_scan(connection, project_id, scan_id, "cancelled", detail=interrupted)
        raise
    finally:
        _remove(work)
    try:
        return findings.finish_scan(connection, project_id, scan_id, **outcome)
    except Exception as exc:  # the result could not be stored: say so, never stay "running"
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        detail = f"Kotidam could not store the scan's result ({type(exc).__name__})."
        return findings.finish_scan(connection, project_id, scan_id, "failed", detail=detail)


def _remove(work: Path) -> None:
    """Delete a scan's scratch folder, including anything the scanner made unreadable."""

    def unlock(function: Any, path: str, _error: object) -> None:
        with contextlib.suppress(OSError):
            Path(path).parent.chmod(0o700)
            Path(path).chmod(0o700)
            function(path)

    if work.exists():
        shutil.rmtree(work, onexc=unlock)


def _execute(
    connection: sqlite3.Connection,
    kotidam_home: Path,
    project_id: str,
    tool: adapters.Tool,
    work: Path,
    cancel: threading.Event | None,
) -> dict[str, Any]:
    source = sources.get_source(connection, project_id)
    if source is None:
        return {"status": "failed", "detail": "No source folder is set for this project."}
    try:
        folder = sources.check_folder(source, kotidam_home)
    except projects.Invalid as exc:
        return {"status": "failed", "detail": f"The source folder cannot be used: {exc}."}
    plan = tool.plan()
    if isinstance(plan, str):
        return {"status": "failed", "detail": plan}
    if _too_broad(plan.mounts, kotidam_home):
        # However a scanner is installed, it is never shown the home folder or Kotidam's data.
        return {"status": "failed",
                "detail": "This scanner is installed in a place Kotidam cannot show it without "
                          "showing your other files too. Run it yourself and import its "
                          "result."}  # fmt: skip
    watched = _fingerprint_before(connection, plan.watch) if plan.watch else ""
    limits = ((plan.watch, sandbox.folder_bytes(plan.watch) + DATA_MAY_GROW_BY),) if plan.watch \
        else ()  # fmt: skip
    paths.ensure_private_dir(work)
    dirs = {name: work / name for name in ("root", "snap", "out", "empty", "probe")}
    for path in dirs.values():
        path.mkdir(mode=0o700)

    probe = sandbox.run(plan.version_argv, snapshot=dirs["empty"], out=dirs["probe"],
                        root=dirs["root"], mounts=plan.mounts, env=plan.env, timeout=60,
                        cancel=cancel, limits=limits)  # fmt: skip
    version = adapters.parse_version(probe.stdout + " " + probe.stderr)
    cautions = list(plan.cautions)
    warnings = list(plan.warnings)  # shown beside the result, not folded away
    if probe.cancelled:
        return {"status": "cancelled", "detail": "Cancelled before the scan started."}
    if not version:
        return {
            "status": "failed",
            "detail": "The scanner could not be started in the sandbox. " + _tail(probe.stderr),
        }
    if version != tool.tested_version:
        warnings.append(
            f"This is version {version} of the scanner. Kotidam was tested with "
            f"{tool.tested_version}; results may differ."
        )  # fmt: skip

    taken = snapshot.take(folder, dirs["snap"], hide=tool.hide, cancel=cancel)
    if taken.cancelled:
        return {"status": "cancelled", "detail": "Cancelled while the project was being copied."}
    common: dict[str, Any] = {
        "tool_version": version, "snapshot_digest": taken.digest, "scope": taken.scope(),
        "data_version": plan.data_version,
    }  # fmt: skip
    cautions += taken.cautions()
    if taken.files == 0:
        return {**common, "status": "failed", "cautions": cautions,
                "detail": "The source folder has no files Kotidam could copy."}  # fmt: skip
    result = sandbox.run(
        plan.argv, snapshot=dirs["snap"], out=dirs["out"], root=dirs["root"],
        mounts=plan.mounts, env=plan.env, timeout=tool.timeout, cancel=cancel, limits=limits,
    )  # fmt: skip
    if plan.watch:
        after = _fingerprint(plan.watch)
        _remember(connection, plan.watch, after)
        if after != watched:
            # A scanner has no reason to rewrite the data it checks against. A result from
            # a run that did is not used, whatever it says.
            return {**common, "status": "failed", "cautions": cautions,
                    "detail": "The scanner changed its own database during the scan, so this "
                              "result is not used. Get a fresh copy of the database and scan "
                              "again."}  # fmt: skip
    if result.over_limit:
        return {**common, "status": "failed", "cautions": cautions,
                "detail": "The scanner was stopped because it wrote more data than a scan is "
                          "allowed to."}  # fmt: skip
    if result.cancelled:
        return {**common, "status": "cancelled", "cautions": cautions,
                "detail": "You cancelled this scan. It says nothing about your code."}  # fmt: skip
    if result.timed_out:
        detail = f"The scan was stopped after {tool.timeout} seconds without finishing."
        return {**common, "status": "failed", "cautions": cautions, "detail": detail}
    output = dirs["out"] / plan.output
    if result.returncode != 0 or not output.is_file() or output.is_symlink():
        return {**common, "status": "failed", "cautions": cautions,
                "detail": "The scanner stopped with an error. " + _tail(result.stderr)}  # fmt: skip
    try:
        with output.open("rb") as handle:
            raw = handle.read(MAX_SCAN_BYTES + 1)
        # A comment in the scanned code saying "skip this line" does not hide the result.
        parsed = parse(raw, keep_suppressed=True)
    except (OSError, ScanRejected) as exc:
        return {**common, "status": "failed", "cautions": cautions,
                "detail": f"The scanner's result could not be read safely: {exc}."}  # fmt: skip
    # Name findings after the adapter, not after whatever the result file calls itself, so a
    # later run of the same adapter can recognise them.
    parsed.tool = tool.program
    parsed.findings = [replace(found, tool=tool.program) for found in parsed.findings]
    incomplete = taken.truncated or parsed.tool_reported_problem
    if taken.truncated:
        warnings.insert(0, "Only part of the folder was scanned.")
    elif parsed.tool_reported_problem:
        warnings.insert(0, "The scanner reported problems on some files; the results may be "
                           "incomplete.")  # fmt: skip
    detail = " ".join(warnings)
    return {**common, "status": "partial" if incomplete else "success", "parsed": parsed,
            "detail": detail, "cautions": cautions, "retest": tool.reports_findings,
            "file_digests": taken.file_digests}  # fmt: skip


def run_now(
    connection: sqlite3.Connection, kotidam_home: Path, project_id: str, tool_id: str
) -> dict[str, Any]:
    """Start a scan and wait for it. Used by the command line."""
    scan_id = start(connection, project_id, tool_id)
    return execute(connection, kotidam_home, project_id, scan_id)

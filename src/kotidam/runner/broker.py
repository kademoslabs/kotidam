"""Carry out one scan from start to finish and record honestly how it ended.

The steps: copy the project's folder to a private place, start the approved
scanner on that copy inside the sandbox, read its result file as untrusted
input, store the findings, and delete the copy. Whatever goes wrong, the scan
is recorded as failed, cancelled or incomplete, and never as a clean result.
"""

from __future__ import annotations

import contextlib
import shutil
import sqlite3
import threading
from dataclasses import replace
from pathlib import Path
from typing import Any

from kotidam import paths
from kotidam.ai.redaction import redact
from kotidam.core import findings, projects, sources
from kotidam.core.scan_formats import MAX_SCAN_BYTES, ScanRejected, parse
from kotidam.runner import adapters, sandbox, snapshot


def _tail(text: str) -> str:
    """The end of a scanner's error output, safe to store and show."""
    cleaned = redact(" ".join(text.split()))[0]
    return cleaned[-300:]


def _fingerprint(path: Path) -> tuple[int, int]:
    info = path.stat()
    return info.st_size, info.st_mtime_ns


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
    paths.ensure_private_dir(work)
    dirs = {name: work / name for name in ("root", "snap", "out", "empty", "probe")}
    for path in dirs.values():
        path.mkdir(mode=0o700)

    probe = sandbox.run(plan.version_argv, snapshot=dirs["empty"], out=dirs["probe"],
                        root=dirs["root"], mounts=plan.mounts, env=plan.env, timeout=60,
                        cancel=cancel)  # fmt: skip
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

    taken = snapshot.take(folder, dirs["snap"], hide=tool.hide)
    common: dict[str, Any] = {
        "tool_version": version, "snapshot_digest": taken.digest, "scope": taken.scope(),
        "data_version": plan.data_version,
    }  # fmt: skip
    cautions += taken.cautions()
    if taken.files == 0:
        return {**common, "status": "failed", "cautions": cautions,
                "detail": "The source folder has no files Kotidam could copy."}  # fmt: skip
    before = _fingerprint(plan.watch) if plan.watch else None
    result = sandbox.run(
        plan.argv, snapshot=dirs["snap"], out=dirs["out"], root=dirs["root"],
        mounts=plan.mounts, env=plan.env, timeout=tool.timeout, cancel=cancel,
    )  # fmt: skip
    if plan.watch and before != _fingerprint(plan.watch):
        warnings.append("The scanner changed its own database during the scan. "
                        "Treat this result with care and refresh the database.")  # fmt: skip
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

"""What there is to look at when deciding about a finding.

Everything here is read-only. The few lines of code around a finding are read
straight from the project's source folder at the moment of asking, shown with
likely secrets removed, and never stored. The place a finding points to comes
from a scanner's output, so it is treated as untrusted: only a file inside the
chosen folder is ever opened.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
from pathlib import Path, PurePosixPath
from typing import Any

from kotidam.ai.redaction import redact
from kotidam.core import findings, lessons, remediation, sources, triage
from kotidam.core.threats import _guidance

CONTEXT_LINES = 5
MAX_LINE_CHARS = 240
MAX_FILE_BYTES = 5 * 1024 * 1024


def _unavailable(reason: str) -> dict[str, Any]:
    return {"available": False, "reason": reason, "lines": [], "changed_since_scan": None}


def code_context(
    source: str | None, finding: dict[str, Any], scanned_digest: str
) -> dict[str, Any]:
    """A few lines around the finding, read now from the source folder."""
    if finding["kind"] == "secret":
        return _unavailable(
            "Not shown, because the line holds the secret. Open the file yourself at "
            f"{finding['path']}, line {finding['line'] or '?'}."
        )
    if not finding["path"] or not finding["line"]:
        return _unavailable("The scanner gave no file and line for this finding.")
    if not source:
        return _unavailable(
            "Save the project's source folder above to see the code here. "
            "Kotidam does not keep a copy of your code."
        )
    relative = PurePosixPath(finding["path"])
    if (
        not relative.parts  # "." names the folder, not a file in it
        or relative.is_absolute()
        or ".." in relative.parts
        or ":" in relative.parts[0]
    ):
        return _unavailable("The place this finding points to is not inside the project.")
    try:
        root = Path(source).resolve(strict=True)
        real = root.joinpath(*relative.parts).resolve(strict=True)
    except OSError:
        return _unavailable("That file is not in the source folder now.")
    if root not in real.parents:
        return _unavailable("The place this finding points to is not inside the project.")
    if not real.is_file():
        return _unavailable("That is not an ordinary file.")
    try:
        descriptor = os.open(real, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                             | getattr(os, "O_BINARY", 0))  # fmt: skip
    except OSError:
        return _unavailable("That file cannot be read.")
    try:
        with os.fdopen(descriptor, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                return _unavailable("That is not an ordinary file.")
            raw = handle.read(MAX_FILE_BYTES + 1)
    except OSError:
        return _unavailable("That file cannot be read.")
    if len(raw) > MAX_FILE_BYTES or b"\x00" in raw:
        return _unavailable("That file is too large, or is not text.")
    lines = raw.decode("utf-8", "replace").splitlines()
    target = int(finding["line"])
    if target > len(lines):
        return _unavailable("The file is shorter now than when it was scanned.")
    first = max(1, target - CONTEXT_LINES)
    last = min(len(lines), target + CONTEXT_LINES)
    shown = [
        {"n": number, "text": redact(lines[number - 1][:MAX_LINE_CHARS])[0],
         "target": number == target}
        for number in range(first, last + 1)
    ]  # fmt: skip
    changed = hashlib.sha256(raw).hexdigest() != scanned_digest if scanned_digest else None
    return {"available": True, "reason": "", "lines": shown, "changed_since_scan": changed}


def gather(connection: sqlite3.Connection, project_id: str, finding_id: str) -> dict[str, Any]:
    """Everything shown on a finding's evidence view."""
    finding = triage.get_finding(connection, project_id, finding_id)
    seen = triage.observations(connection, project_id, finding_id)
    scan = findings.get_scan(connection, project_id, finding["last_scan_id"])
    related = [*finding["requirements"], *finding["suggested_requirements"]]
    explanation = connection.execute(
        "SELECT summary, checks, model, prompt_version, created_at FROM finding_explanation "
        "WHERE finding_id = ?",
        (finding_id,),
    ).fetchone()
    scanned_digest = seen[0]["file_digest"] if seen else ""
    lesson = lessons.for_finding(finding)
    return {
        "finding": finding,
        "code": code_context(sources.get_source(connection, project_id), finding, scanned_digest),
        "observations": seen,
        "limits": scan["cautions"],
        "severity_note": (
            "The severity shown is the scanner's own rating of this kind of problem in general. "
            "How much it matters in your application is for you to judge."
        ),
        "how_to_fix": remediation.for_finding(finding),
        "lesson": lessons.title_of(lesson) if lesson else None,
        "guidance": [
            {"requirement": r["id"], "citation": r["citation"], **note}
            for r in related
            for note in _guidance(connection, r["id"])
        ],
        "history": triage.history(connection, project_id, finding_id),
        "explanation": (
            {**dict(explanation), "checks": json.loads(explanation["checks"])}
            if explanation
            else None
        ),
    }

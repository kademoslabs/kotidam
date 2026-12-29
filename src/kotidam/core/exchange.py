"""Export a project's requirements record, and import one again.

Exports are plain JSON or Markdown files written locally. Nothing is sent
anywhere. An import is treated as untrusted input: strictly validated, size
limited, and refused if it mentions a requirement the catalogue does not hold.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

import kotidam
from kotidam.core import audit, projects
from kotidam.core.profile import Profile
from kotidam.standards import InvalidRequirementId, parse_requirement_id
from kotidam.storage.database import utc_now

FORMAT = "kotidam-project"
SCHEMA_VERSION = 1
MAX_IMPORT_BYTES = 5 * 1024 * 1024
_MAX_ROWS = 5000


class ImportRejected(Exception):
    """Raised when an import file cannot be accepted."""


def _check_time(text: str) -> None:
    """A time in an import must be a real one, with its zone, and not ahead of the clock."""
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        raise ImportRejected(f"'{text[:40]}' is not a date and time") from None
    if when.tzinfo is None:
        raise ImportRejected(f"'{text[:40]}' does not say which time zone it is in")
    if when > datetime.now(UTC) + timedelta(days=1):
        raise ImportRejected(f"'{text[:40]}' is in the future")


class _Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    requirement: str = Field(max_length=40)
    applicability: Literal["applicable", "not_applicable", "unknown"]
    rationale: str = Field(max_length=projects.MAX_TEXT)
    decided_by: Literal["rule", "user"]
    rule_id: str | None = Field(default=None, max_length=60)
    decided_at: str = Field(max_length=40)


class _Verification(BaseModel):
    model_config = ConfigDict(extra="forbid")
    requirement: str = Field(max_length=40)
    status: Literal["pass", "fail", "stale"]
    method: Literal["automated_test", "manual_review", "design_evidence"]
    evidence: str = Field(min_length=1, max_length=projects.MAX_TEXT)
    updated_at: str = Field(max_length=40)


class _Standard(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(max_length=40)
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")


class _ProjectPart(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=projects.MAX_NAME)
    description: str = Field(max_length=projects.MAX_TEXT)
    profile: Profile
    target_level: Literal[1, 2, 3]


class _Export(BaseModel):
    model_config = ConfigDict(extra="forbid")
    format: Literal["kotidam-project"]
    schema_version: Literal[1]
    kotidam_version: str = Field(max_length=40)
    exported_at: str = Field(max_length=40)
    project: _ProjectPart
    standards: list[_Standard] = Field(max_length=10)
    decisions: list[_Decision] = Field(max_length=_MAX_ROWS)
    verifications: list[_Verification] = Field(max_length=_MAX_ROWS)


def export_json(connection: sqlite3.Connection, project_id: str) -> dict[str, Any]:
    """The project's complete requirements record as a JSON-ready dictionary."""
    project = projects.get_project(connection, project_id)
    rows = projects.list_requirements(connection, project_id)
    standards = [
        {"id": row["id"], "digest": row["digest"]}
        for row in connection.execute(
            "SELECT s.id, s.digest FROM standard s JOIN project_standard ps "
            "ON ps.standard_id = s.id WHERE ps.project_id = ? ORDER BY s.id",
            (project_id,),
        )
    ]
    document = {
        "format": FORMAT,
        "schema_version": SCHEMA_VERSION,
        "kotidam_version": kotidam.__version__,
        "exported_at": utc_now(),
        "project": {
            "name": project["name"],
            "description": project["description"],
            "profile": project["profile"],
            "target_level": project["target_level"],
        },
        "standards": standards,
        "decisions": [
            {
                "requirement": r["id"],
                "applicability": r["applicability"],
                "rationale": r["rationale"],
                "decided_by": r["decided_by"],
                "rule_id": r["rule_id"],
                "decided_at": r["decided_at"],
            }
            for r in rows
        ],
        "verifications": [
            {
                "requirement": r["id"],
                "status": r["verification"],
                "method": r["method"],
                "evidence": r["evidence"],
                "updated_at": r["verified_at"],
            }
            for r in rows
            if r["verification"] != "not_assessed"
        ],
    }
    audit.record(connection, "project.exported", project_id=project_id, format="json")
    return document


def import_json(connection: sqlite3.Connection, raw: bytes) -> dict[str, Any]:
    """Create a new project from an exported file. All or nothing."""
    if len(raw) > MAX_IMPORT_BYTES:
        raise ImportRejected("file is too large to be a Kotidam export")
    try:
        document = _Export.model_validate(json.loads(raw.decode("utf-8")))
    except (ValueError, ValidationError, RecursionError) as exc:
        raise ImportRejected(f"not a valid Kotidam export: {_brief(exc)}") from exc

    installed = {
        r["id"]: r["digest"] for r in connection.execute("SELECT id, digest FROM standard")
    }
    for standard in document.standards:
        if installed.get(standard.id) != standard.digest:
            raise ImportRejected(
                f"the export was made against {standard.id} with different content from the "
                "copy installed here; it cannot be imported safely"
            )
    allowed_standards = {s.id for s in document.standards}
    known: dict[str, sqlite3.Row] = {}
    mentioned = [d.requirement for d in document.decisions]
    mentioned += [v.requirement for v in document.verifications]
    for requirement_id in mentioned:
        if requirement_id in known:
            continue
        try:
            parse_requirement_id(requirement_id)
        except InvalidRequirementId as exc:
            raise ImportRejected(f"malformed requirement identifier: {exc}") from exc
        row = connection.execute(
            "SELECT standard_id, removed, level FROM requirement WHERE id = ?", (requirement_id,)
        ).fetchone()
        if row is None or row["removed"] or row["standard_id"] not in allowed_standards:
            raise ImportRejected(f"{requirement_id} is not a requirement in the catalogue")
        known[requirement_id] = row
    if len({d.requirement for d in document.decisions}) != len(document.decisions):
        raise ImportRejected("the export lists a requirement twice")
    by_requirement = {d.requirement: d for d in document.decisions}
    for verification in document.verifications:
        decision = by_requirement.get(verification.requirement)
        if decision is None:
            raise ImportRejected(f"{verification.requirement} is verified but has no decision")
        if verification.status != "stale" and decision.applicability != "applicable":
            raise ImportRejected(f"{verification.requirement} is verified but not applicable")
    for decision in document.decisions:
        if decision.applicability == "not_applicable" and (
            len(decision.rationale.strip()) < projects.MIN_EXCLUSION_RATIONALE
        ):
            raise ImportRejected(f"{decision.requirement} is excluded without a reason")
    for when in [d.decided_at for d in document.decisions] + [
        v.updated_at for v in document.verifications
    ]:
        _check_time(when)

    project = projects.create_project(
        connection,
        document.project.name,
        document.project.profile,
        description=document.project.description,
        target_level=document.project.target_level,
    )
    project_id = project["id"]
    # What Kotidam's own rules decide for this profile. A file may say "a rule decided this"
    # about anything; that is believed only where the rules really do give the same answer.
    by_rule = {
        row["requirement_id"]: (row["applicability"], row["rule_id"])
        for row in connection.execute(
            "SELECT requirement_id, applicability, rule_id FROM applicability_decision "
            "WHERE project_id = ? AND decided_by = 'rule'", (project_id,),
        )
    }  # fmt: skip
    connection.execute("BEGIN IMMEDIATE")
    try:
        for decision in document.decisions:
            from_rule = decision.decided_by == "rule" and by_rule.get(decision.requirement) == (
                decision.applicability, decision.rule_id,
            )  # fmt: skip
            connection.execute(
                "UPDATE applicability_decision SET applicability = ?, rationale = ?, "
                "decided_by = ?, rule_id = ?, decided_at = ? "
                "WHERE project_id = ? AND requirement_id = ?",
                (
                    decision.applicability,
                    decision.rationale,
                    "rule" if from_rule else "user",
                    decision.rule_id if from_rule else None,
                    decision.decided_at,
                    project_id,
                    decision.requirement,
                ),
            )
        for verification in document.verifications:
            if known[verification.requirement]["level"] > document.project.target_level:
                continue
            connection.execute(
                "INSERT INTO verification VALUES (?, ?, ?, ?, ?, ?)",
                (
                    project_id,
                    verification.requirement,
                    verification.status,
                    verification.method,
                    verification.evidence,
                    verification.updated_at,
                ),
            )
        audit.record(
            connection,
            "project.imported",
            project_id=project_id,
            decisions=len(document.decisions),
            verifications=len(document.verifications),
        )
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        projects.delete_project(connection, project_id)
        raise
    return projects.get_project(connection, project_id)


def _brief(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        first = exc.errors()[0]
        return f"{'.'.join(str(p) for p in first['loc'])}: {first['msg']}"
    return type(exc).__name__


def markdown_cell(text: str) -> str:
    """Make arbitrary text inert in a Markdown document: no markup, links, HTML or new rows."""
    return _cell(text)


def _cell(text: str) -> str:
    """Make arbitrary text safe inside a Markdown table cell."""
    escaped = (
        text.replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")
    )
    for char in "`*_[]":
        escaped = escaped.replace(char, "\\" + char)
    return " ".join(escaped.split())


_LABELS = {
    "applicable": "Applies",
    "not_applicable": "Does not apply",
    "unknown": "To be decided",
    "not_assessed": "Not assessed",
    "pass": "Met",
    "fail": "Not met",
    "stale": "Out of date",
}


def export_markdown(connection: sqlite3.Connection, project_id: str) -> str:
    """A human-readable requirements checklist for the project."""
    project = projects.get_project(connection, project_id)
    counts = projects.summary(connection, project_id)
    rows = projects.list_requirements(connection, project_id)
    standards = {
        row["id"]: row
        for row in connection.execute("SELECT id, name, version, licence, source FROM standard")
    }
    a, v = counts["applicability"], counts["verification_of_applicable"]
    lines = [
        f"# Security requirements: {_cell(project['name'])}",
        "",
        f"Exported {utc_now()} by Kotidam {kotidam.__version__}. "
        f"Target level: {project['target_level']}.",
        "",
        "**This is a working record, not a statement of compliance.** "
        "A requirement counts as met only where evidence is listed.",
        "",
        "| | Count |",
        "|---|---:|",
        f"| Requirements at this level | {counts['requirements']} |",
        f"| Apply | {a['applicable']} |",
        f"| Do not apply | {a['not_applicable']} |",
        f"| To be decided | {a['unknown']} |",
        f"| Met, with evidence | {v['pass']} |",
        f"| Not met | {v['fail']} |",
        f"| Evidence out of date | {v['stale']} |",
        f"| Not assessed | {v['not_assessed']} |",
    ]
    current_standard = current_chapter = None
    for row in rows:
        if row["standard_id"] != current_standard:
            current_standard, current_chapter = row["standard_id"], None
            standard = standards[current_standard]
            lines += ["", f"## {standard['name']} {standard['version']}"]
        if row["chapter_id"] != current_chapter:
            current_chapter = row["chapter_id"]
            lines += [
                "",
                f"### {row['chapter_id']} {_cell(row['chapter_name'])}",
                "",
                "| Requirement | Level | Applies? | Reason | Status | Evidence |",
                "|---|:---:|---|---|---|---|",
            ]
        citation = parse_requirement_id(row["id"]).citation()
        status = _LABELS[row["verification"]] if row["applicability"] == "applicable" else "—"
        lines.append(
            f"| `{citation}` {_cell(row['text'])} | {row['level']} | "
            f"{_LABELS[row['applicability']]} | {_cell(row['rationale'])} | {status} | "
            f"{_cell(row['evidence']) or '—'} |"
        )
    lines += ["", "---", "", "Requirement text is quoted from:", ""]
    for standard_id in dict.fromkeys(row["standard_id"] for row in rows):
        standard = standards[standard_id]
        lines.append(
            f"- {standard['name']} {standard['version']}, {standard['source']}, "
            f"licensed {standard['licence']}."
        )
    lines.append("")
    audit.record(connection, "project.exported", project_id=project_id, format="markdown")
    return "\n".join(lines)


def dumps(document: dict[str, Any]) -> str:
    """Serialise an export with stable formatting."""
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"

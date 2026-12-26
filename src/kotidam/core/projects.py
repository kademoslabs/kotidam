"""Projects, their applicability decisions and their verification results.

Every function that touches project data takes the project id and includes it
in the query itself, so one project can never read or change another's records.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from typing import Any

from kotidam.core import audit
from kotidam.core.profile import Profile, suggest_level
from kotidam.core.rules import decide, standards_in_scope
from kotidam.storage.database import utc_now

APPLICABILITY = ("applicable", "not_applicable", "unknown")
VERIFICATION = ("not_assessed", "pass", "fail", "stale")
METHODS = ("automated_test", "manual_review", "design_evidence")
MAX_NAME = 120
MAX_TEXT = 4000
MIN_EXCLUSION_RATIONALE = 10


class NotFound(Exception):
    """Raised when a project or requirement does not exist (or is not in this project)."""


class Invalid(Exception):
    """Raised when a requested change breaks a rule of the data model."""


def _clean(text: str, limit: int, name: str) -> str:
    cleaned = text.strip()
    if len(cleaned) > limit:
        raise Invalid(f"{name} is longer than {limit} characters")
    if any(ord(ch) < 32 and ch not in "\n\t" for ch in cleaned):
        raise Invalid(f"{name} contains control characters")
    return cleaned


def _installed_standard_ids(connection: sqlite3.Connection, short_names: list[str]) -> list[str]:
    """The newest installed version of each named standard."""
    ids = []
    for short_name in short_names:
        row = connection.execute(
            "SELECT id FROM standard WHERE short_name = ? ORDER BY imported_at DESC, id DESC",
            (short_name,),
        ).fetchone()
        if row is None:
            raise Invalid(f"standard {short_name} is not installed; run 'kotidam init'")
        ids.append(row["id"])
    return ids


def _apply_rules(
    connection: sqlite3.Connection, project_id: str, profile: Profile, target_level: int
) -> list[str]:
    """Create or refresh rule-made decisions. Returns ids whose applicability changed.

    Decisions a person has made are never overwritten.
    """
    changed: list[str] = []
    now = utc_now()
    rows = connection.execute(
        "SELECT r.id, s.short_name, r.section_id, d.applicability, d.decided_by, d.rule_id, "
        "d.rationale FROM requirement r JOIN standard s ON s.id = r.standard_id "
        "JOIN project_standard ps ON ps.standard_id = s.id AND ps.project_id = ? "
        "LEFT JOIN applicability_decision d ON d.requirement_id = r.id AND d.project_id = ? "
        "WHERE r.removed = 0 AND r.chapter_id <> 'AC' AND r.level <= ?",
        (project_id, project_id, target_level),
    ).fetchall()
    for row in rows:
        if row["decided_by"] == "user":
            continue
        outcome = decide(profile, row["short_name"], row["section_id"])
        if row["applicability"] is None:
            connection.execute(
                "INSERT INTO applicability_decision VALUES (?, ?, ?, ?, 'rule', ?, ?)",
                (
                    project_id,
                    row["id"],
                    outcome.applicability,
                    outcome.rationale,
                    outcome.rule_id,
                    now,
                ),
            )
        elif (row["applicability"], row["rule_id"], row["rationale"]) != (
            outcome.applicability,
            outcome.rule_id,
            outcome.rationale,
        ):
            connection.execute(
                "UPDATE applicability_decision SET applicability = ?, rationale = ?, "
                "rule_id = ?, decided_at = ? WHERE project_id = ? AND requirement_id = ?",
                (
                    outcome.applicability,
                    outcome.rationale,
                    outcome.rule_id,
                    now,
                    project_id,
                    row["id"],
                ),
            )
            if row["applicability"] != outcome.applicability:
                changed.append(row["id"])
    return changed


def _mark_stale(connection: sqlite3.Connection, project_id: str, requirement_ids: list[str]) -> int:
    """Evidence gathered before a scope change can no longer be relied on."""
    count = 0
    for requirement_id in requirement_ids:
        cursor = connection.execute(
            "UPDATE verification SET status = 'stale', updated_at = ? "
            "WHERE project_id = ? AND requirement_id = ? AND status IN ('pass', 'fail')",
            (utc_now(), project_id, requirement_id),
        )
        count += cursor.rowcount
    return count


def create_project(
    connection: sqlite3.Connection,
    name: str,
    profile: Profile,
    *,
    description: str = "",
    target_level: int | None = None,
    is_sample: bool = False,
) -> dict[str, Any]:
    """Create a project and generate its requirements list from the profile."""
    name = _clean(name, MAX_NAME, "name")
    if not name:
        raise Invalid("a project needs a name")
    description = _clean(description, MAX_TEXT, "description")
    suggested, rationale = suggest_level(profile)
    level = suggested if target_level is None else target_level
    if level not in (1, 2, 3):
        raise Invalid("target level must be 1, 2 or 3")
    project_id = str(uuid.uuid4())
    now = utc_now()
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute(
            "INSERT INTO project VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                project_id,
                name,
                description,
                profile.model_dump_json(),
                level,
                suggested,
                rationale,
                int(is_sample),
                now,
                now,
            ),
        )
        for standard_id in _installed_standard_ids(connection, standards_in_scope(profile)):
            connection.execute(
                "INSERT INTO project_standard VALUES (?, ?)", (project_id, standard_id)
            )
        _apply_rules(connection, project_id, profile, level)
        audit.record(
            connection,
            "project.created",
            project_id=project_id,
            target_level=level,
            suggested_level=suggested,
        )
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise
    return get_project(connection, project_id)


def get_project(connection: sqlite3.Connection, project_id: str) -> dict[str, Any]:
    """One project with its profile and the standards it is assessed against."""
    row = connection.execute("SELECT * FROM project WHERE id = ?", (project_id,)).fetchone()
    if row is None:
        raise NotFound("project not found")
    project = dict(row)
    project["profile"] = json.loads(project["profile"])
    project["is_sample"] = bool(project["is_sample"])
    project["standards"] = [
        r["standard_id"]
        for r in connection.execute(
            "SELECT standard_id FROM project_standard WHERE project_id = ? ORDER BY standard_id",
            (project_id,),
        )
    ]
    return project


def list_projects(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    """All projects, newest first, with their summary counts."""
    ids = [
        r["id"] for r in connection.execute("SELECT id FROM project ORDER BY created_at DESC, id")
    ]
    return [{**get_project(connection, i), "summary": summary(connection, i)} for i in ids]


def update_project(
    connection: sqlite3.Connection,
    project_id: str,
    *,
    profile: Profile | None = None,
    target_level: int | None = None,
) -> dict[str, Any]:
    """Change the profile or target level and refresh the rule-made decisions.

    Verification results for requirements whose applicability changes become stale.
    """
    current = get_project(connection, project_id)
    new_profile = profile or Profile(**current["profile"])
    level = current["target_level"] if target_level is None else target_level
    if level not in (1, 2, 3):
        raise Invalid("target level must be 1, 2 or 3")
    suggested, rationale = suggest_level(new_profile)
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute(
            "UPDATE project SET profile = ?, target_level = ?, suggested_level = ?, "
            "level_rationale = ?, updated_at = ? WHERE id = ?",
            (new_profile.model_dump_json(), level, suggested, rationale, utc_now(), project_id),
        )
        wanted = set(_installed_standard_ids(connection, standards_in_scope(new_profile)))
        for standard_id in wanted - set(current["standards"]):
            connection.execute(
                "INSERT INTO project_standard VALUES (?, ?)", (project_id, standard_id)
            )
        changed = _apply_rules(connection, project_id, new_profile, level)
        stale = _mark_stale(connection, project_id, changed)
        audit.record(
            connection,
            "project.updated",
            project_id=project_id,
            target_level=level,
            decisions_changed=len(changed),
            verifications_made_stale=stale,
        )
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise
    return get_project(connection, project_id)


def delete_project(connection: sqlite3.Connection, project_id: str) -> None:
    """Delete a project and everything derived from it."""
    get_project(connection, project_id)
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute("DELETE FROM project WHERE id = ?", (project_id,))
        audit.record(connection, "project.deleted", project_id=project_id)
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise


_REQUIREMENT_QUERY = (
    "SELECT r.id, r.local_id, r.standard_id, r.chapter_id, r.chapter_name, r.section_id, "
    "r.section_name, r.level, r.text, d.applicability, d.rationale, d.decided_by, d.rule_id, "
    "d.decided_at, coalesce(v.status, 'not_assessed') AS verification, v.method, "
    "coalesce(v.evidence, '') AS evidence, v.updated_at AS verified_at, "
    "EXISTS (SELECT 1 FROM guidance g WHERE g.requirement_id = r.id) AS has_guidance "
    "FROM applicability_decision d "
    "JOIN requirement r ON r.id = d.requirement_id "
    "JOIN project p ON p.id = d.project_id "
    "LEFT JOIN verification v ON v.project_id = d.project_id AND v.requirement_id = r.id "
    "WHERE d.project_id = ? AND r.level <= p.target_level AND r.removed = 0 "
)


def list_requirements(
    connection: sqlite3.Connection,
    project_id: str,
    *,
    applicability: str | None = None,
    verification: str | None = None,
    standard: str | None = None,
    chapter: str | None = None,
    only_ids: list[str] | None = None,
) -> list[dict[str, Any]]:
    """The project's requirements at its target level, optionally filtered."""
    get_project(connection, project_id)
    sql, params = _REQUIREMENT_QUERY, [project_id]
    if applicability is not None:
        if applicability not in APPLICABILITY:
            raise Invalid("unknown applicability filter")
        sql += "AND d.applicability = ? "
        params.append(applicability)
    if verification is not None:
        if verification not in VERIFICATION:
            raise Invalid("unknown verification filter")
        sql += "AND coalesce(v.status, 'not_assessed') = ? "
        params.append(verification)
    if standard is not None:
        sql += "AND r.standard_id = ? "
        params.append(standard)
    if chapter is not None:
        sql += "AND r.chapter_id = ? "
        params.append(chapter)
    rows = [
        dict(row)
        for row in connection.execute(sql + "ORDER BY r.standard_id DESC, r.position", params)
    ]
    if only_ids is not None:
        by_id = {row["id"]: row for row in rows}
        rows = [by_id[i] for i in only_ids if i in by_id]
    for row in rows:
        row["has_guidance"] = bool(row["has_guidance"])
    return rows


def get_project_requirement(
    connection: sqlite3.Connection, project_id: str, requirement_id: str
) -> dict[str, Any]:
    """One requirement as it stands in a project, with any plain-language guidance."""
    row = connection.execute(
        _REQUIREMENT_QUERY + "AND r.id = ?", (project_id, requirement_id)
    ).fetchone()
    if row is None:
        get_project(connection, project_id)
        raise NotFound("requirement is not part of this project at its target level")
    requirement = dict(row)
    requirement["has_guidance"] = bool(requirement["has_guidance"])
    requirement["guidance"] = [
        dict(g)
        for g in connection.execute(
            "SELECT g.pack_id, g.summary, g.why, g.how, p.licence, p.title FROM guidance g "
            "JOIN guidance_pack p ON p.id = g.pack_id WHERE g.requirement_id = ? "
            "ORDER BY g.pack_id",
            (requirement_id,),
        )
    ]
    return requirement


def set_applicability(
    connection: sqlite3.Connection,
    project_id: str,
    requirement_id: str,
    applicability: str,
    rationale: str,
) -> dict[str, Any]:
    """Record a person's applicability decision. Exclusions need a written reason."""
    if applicability not in APPLICABILITY:
        raise Invalid(f"applicability must be one of {', '.join(APPLICABILITY)}")
    rationale = _clean(rationale, MAX_TEXT, "rationale")
    if applicability == "not_applicable" and len(rationale) < MIN_EXCLUSION_RATIONALE:
        raise Invalid("say why this requirement does not apply (at least a short sentence)")
    before = get_project_requirement(connection, project_id, requirement_id)
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute(
            "UPDATE applicability_decision SET applicability = ?, rationale = ?, "
            "decided_by = 'user', rule_id = NULL, decided_at = ? "
            "WHERE project_id = ? AND requirement_id = ?",
            (applicability, rationale, utc_now(), project_id, requirement_id),
        )
        stale = 0
        if before["applicability"] != applicability:
            stale = _mark_stale(connection, project_id, [requirement_id])
        audit.record(
            connection,
            "applicability.changed",
            project_id=project_id,
            requirement=requirement_id,
            before=before["applicability"],
            after=applicability,
            verification_made_stale=bool(stale),
        )
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise
    return get_project_requirement(connection, project_id, requirement_id)


def set_verification(
    connection: sqlite3.Connection,
    project_id: str,
    requirement_id: str,
    status: str,
    method: str | None = None,
    evidence: str = "",
) -> dict[str, Any]:
    """Record whether a requirement has been shown to be met, with the evidence."""
    if status not in ("not_assessed", "pass", "fail"):
        raise Invalid("status must be not_assessed, pass or fail")
    evidence = _clean(evidence, MAX_TEXT, "evidence")
    before = get_project_requirement(connection, project_id, requirement_id)
    if status != "not_assessed":
        if before["applicability"] != "applicable":
            raise Invalid(
                "only an applicable requirement can be verified; decide applicability first"
            )
        if method not in METHODS:
            raise Invalid(f"say how it was checked: {', '.join(METHODS)}")
        if not evidence:
            raise Invalid("point to the evidence (a test name, document or review record)")
    else:
        method, evidence = None, ""
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute(
            "INSERT INTO verification VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (project_id, requirement_id) DO UPDATE SET status = excluded.status, "
            "method = excluded.method, evidence = excluded.evidence, "
            "updated_at = excluded.updated_at",
            (project_id, requirement_id, status, method, evidence, utc_now()),
        )
        audit.record(
            connection,
            "verification.changed",
            project_id=project_id,
            requirement=requirement_id,
            before=before["verification"],
            after=status,
            method=method,
        )
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise
    return get_project_requirement(connection, project_id, requirement_id)


def summary(connection: sqlite3.Connection, project_id: str) -> dict[str, Any]:
    """Counts by applicability and verification, and the single next step to take."""
    rows = connection.execute(
        "SELECT d.applicability, coalesce(v.status, 'not_assessed') AS status, count(*) AS n "
        "FROM applicability_decision d JOIN requirement r ON r.id = d.requirement_id "
        "JOIN project p ON p.id = d.project_id "
        "LEFT JOIN verification v ON v.project_id = d.project_id AND v.requirement_id = r.id "
        "WHERE d.project_id = ? AND r.level <= p.target_level AND r.removed = 0 "
        "GROUP BY d.applicability, status",
        (project_id,),
    ).fetchall()
    applicability = dict.fromkeys(APPLICABILITY, 0)
    verification = dict.fromkeys(VERIFICATION, 0)
    for row in rows:
        applicability[row["applicability"]] += row["n"]
        if row["applicability"] == "applicable":
            verification[row["status"]] += row["n"]
    return {
        "requirements": sum(applicability.values()),
        "applicability": applicability,
        "verification_of_applicable": verification,
        "next_step": _next_step(applicability, verification),
    }


def _next_step(applicability: dict[str, int], verification: dict[str, int]) -> dict[str, str]:
    """Exactly one suggested action, in plain language."""
    if applicability["unknown"]:
        n = applicability["unknown"]
        return {
            "action": "review_unknown",
            "text": f"Decide whether {n} requirement{'s' if n != 1 else ''} we could not place "
            "apply to your application.",
        }
    if verification["stale"]:
        n = verification["stale"]
        return {
            "action": "review_stale",
            "text": f"Re-check {n} requirement{'s' if n != 1 else ''} with out-of-date evidence.",
        }
    if verification["fail"]:
        n = verification["fail"]
        return {
            "action": "fix_failed",
            "text": f"Fix {n} requirement{'s' if n != 1 else ''} recorded as not met.",
        }
    if verification["not_assessed"]:
        n = verification["not_assessed"]
        return {
            "action": "verify",
            "text": f"Start checking the {n} applicable requirement{'s' if n != 1 else ''} "
            "that have not been assessed yet.",
        }
    return {
        "action": "export",
        "text": "Every applicable requirement has been assessed. Export the record.",
    }

"""Scans, findings and the dependency inventory of a project.

A *scan* is one run of a scanner or one imported result file. A *finding* is
something a scan reported. The same finding seen again is updated, not added
twice. A scan that failed, was cancelled or was incomplete is stored as
exactly that: Kotidam never presents "no findings" unless a scan finished.

Nothing here decides that a requirement is met. A finding can point at a
requirement; a person still records the verdict.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import UTC, datetime
from typing import Any

import kotidam
from kotidam.core import audit, projects
from kotidam.core.scan_formats import SEVERITIES, ParsedScan, parse
from kotidam.standards import parse_requirement_id
from kotidam.storage.database import utc_now

STATUSES = ("running", "success", "partial", "failed", "cancelled")
STATUS_WORDS = {
    "running": "Running",
    "success": "Finished",
    "partial": "Incomplete",
    "failed": "Failed",
    "cancelled": "Cancelled",
}
_A = "asvs:5.0.0:"
# Which requirement a kind of finding usually bears on. A pointer, not a verdict.
_BY_CWE = {
    "CWE-89": [_A + "V1.2.4"],
    "CWE-78": [_A + "V1.2.5"],
    "CWE-79": [_A + "V1.2.1"],
    "CWE-916": [_A + "V11.4.2"],
    "CWE-327": [_A + "V11.4.1"],
    "CWE-328": [_A + "V11.4.1"],
    "CWE-489": [_A + "V13.4.2"],
    "CWE-798": [_A + "V13.3.1"],
    "CWE-639": [_A + "V8.2.2"],
    "CWE-22": [_A + "V5.3.2"],
}
_BY_KIND = {"secret": [_A + "V13.3.1"], "dependency": [_A + "V15.2.1"], "code": []}
INVENTORY_REQUIREMENT = _A + "V15.1.2"


def suggested_requirements(finding: sqlite3.Row | dict[str, Any]) -> list[str]:
    """Requirements this finding usually bears on."""
    return [*_BY_CWE.get(finding["cwe"], []), *_BY_KIND[finding["kind"]]]


# --- recording -------------------------------------------------------------------------------


def begin_scan(
    connection: sqlite3.Connection, project_id: str, tool: str, *, kind: str = "run"
) -> str:
    """Note that a scan has started. It stays "running" until it is finished or fails."""
    projects.get_project(connection, project_id)
    scan_id = str(uuid.uuid4())
    connection.execute(
        "INSERT INTO scan (id, project_id, kind, tool, status, started_at) "
        "VALUES (?, ?, ?, ?, 'running', ?)",
        (scan_id, project_id, kind, tool, utc_now()),
    )
    return scan_id


def finish_scan(
    connection: sqlite3.Connection,
    project_id: str,
    scan_id: str,
    status: str,
    *,
    parsed: ParsedScan | None = None,
    detail: str = "",
    cautions: list[str] | None = None,
    tool_version: str = "",
    snapshot_digest: str = "",
    scope: dict[str, Any] | None = None,
    data_version: str = "",
    source_digest: str = "",
    retest: bool = False,
    file_digests: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Store how a scan ended and, if it produced results, what it found.

    With ``retest`` (a scanner Kotidam ran itself, that finished), findings
    this tool reported before and does not report now are marked "not seen".
    An import never does that: Kotidam cannot know what an imported file covered.
    """
    if status not in STATUSES[1:]:
        raise ValueError(status)
    row = connection.execute(
        "SELECT * FROM scan WHERE id = ? AND project_id = ?", (scan_id, project_id)
    ).fetchone()
    if row is None:
        raise projects.NotFound("scan not found in this project")
    now = utc_now()
    notes = [*(cautions or []), *(parsed.notes if parsed else [])]
    new_findings = 0
    connection.execute("BEGIN IMMEDIATE")
    try:
        seen: set[str] = set()
        observed: list[tuple[Any, ...]] = []
        if parsed is not None and status in ("success", "partial"):
            for item in parsed.findings:
                fingerprint = item.fingerprint()
                if fingerprint in seen:
                    continue
                seen.add(fingerprint)
                existing = connection.execute(
                    "SELECT id FROM finding WHERE project_id = ? AND fingerprint = ?",
                    (project_id, fingerprint),
                ).fetchone()
                finding_id = existing["id"] if existing else str(uuid.uuid4())
                # What this scan saw, kept as its own record whatever is decided later.
                observed.append((finding_id, scan_id, item.severity, item.line,
                                 (file_digests or {}).get(item.path, ""), now))  # fmt: skip
                if existing:
                    connection.execute(
                        "UPDATE finding SET state = 'present', last_scan_id = ?, title = ?, "
                        "message = ?, severity = ?, fixed_version = ?, updated_at = ? WHERE id = ?",
                        (scan_id, item.title, item.message, item.severity, item.fixed_version,
                         now, existing["id"]),
                    )  # fmt: skip
                    continue
                connection.execute(
                    "INSERT INTO finding (id, project_id, fingerprint, tool, rule_id, kind, title, "
                    "message, severity, cwe, cve, path, line, package, package_version, "
                    "fixed_version, first_scan_id, last_scan_id, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (finding_id, project_id, fingerprint, item.tool, item.rule_id,
                     item.kind, item.title, item.message, item.severity, item.cwe, item.cve,
                     item.path, item.line, item.package, item.package_version,
                     item.fixed_version, scan_id, scan_id, now, now),
                )  # fmt: skip
                new_findings += 1
            connection.executemany(
                "INSERT OR REPLACE INTO finding_observation VALUES (?, ?, ?, ?, ?, ?)", observed
            )
            for component in parsed.components:
                connection.execute(
                    "INSERT INTO component VALUES (?, ?, ?, ?, ?, ?)",
                    (scan_id, component.name, component.version, component.type, component.purl,
                     component.licences),
                )  # fmt: skip
            if retest and row["kind"] == "run" and status == "success":
                connection.execute(
                    "UPDATE finding SET state = 'not_seen', updated_at = ? WHERE project_id = ? "
                    "AND tool = ? AND state = 'present' AND last_scan_id <> ?",
                    (now, project_id, parsed.tool, scan_id),
                )
        connection.execute(
            "UPDATE scan SET status = ?, detail = ?, cautions = ?, tool_version = ?, format = ?, "
            "snapshot_digest = ?, scope = ?, data_version = ?, source_digest = ?, "
            "findings_count = ?, components_count = ?, finished_at = ?, tool = ? WHERE id = ?",
            (status, detail[:600], json.dumps(notes), tool_version or (parsed.tool_version
             if parsed else ""), parsed.format if parsed else "", snapshot_digest,
             json.dumps(scope or {}), data_version, source_digest, len(seen),
             len(parsed.components) if parsed and status in ("success", "partial") else 0,
             now, row["tool"] if row["kind"] == "run" or parsed is None else parsed.tool,
             scan_id),
        )  # fmt: skip
        audit.record(connection, "scan.finished", project_id=project_id, scan=scan_id,
                     tool=row["tool"], kind=row["kind"], status=status, findings=len(seen),
                     new=new_findings)  # fmt: skip
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise
    return get_scan(connection, project_id, scan_id)


def import_scan(connection: sqlite3.Connection, project_id: str, raw: bytes) -> dict[str, Any]:
    """Store the findings in a result file made elsewhere.

    Importing the same file again changes nothing. The file itself is not kept:
    only its fingerprint and the normalised findings.
    """
    projects.get_project(connection, project_id)
    source_digest = hashlib.sha256(raw).hexdigest()
    parsed = parse(raw)  # raises ScanRejected
    earlier = connection.execute(
        "SELECT id FROM scan WHERE project_id = ? AND source_digest = ? AND kind = 'import'",
        (project_id, source_digest),
    ).fetchone()
    if earlier:
        return {**get_scan(connection, project_id, earlier["id"]), "already_imported": True}
    scan_id = begin_scan(connection, project_id, parsed.tool, kind="import")
    cautions = [
        "Imported from a file. Kotidam did not run this scan and cannot tell what was "
        "scanned, when, or with which settings."
    ]
    status = "partial" if parsed.tool_reported_problem else "success"
    detail = "The tool reported problems while scanning; the results may be incomplete." * (
        status == "partial"
    )
    try:
        finished = finish_scan(
            connection, project_id, scan_id, status, parsed=parsed, detail=detail,
            cautions=cautions, source_digest=source_digest,
        )  # fmt: skip
    except Exception:
        # Nothing was stored. Do not leave a scan that looks as if it were still running.
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        connection.execute("DELETE FROM scan WHERE id = ?", (scan_id,))
        raise
    return {**finished, "already_imported": False}


def abandon_running(connection: sqlite3.Connection) -> int:
    """Mark scans left "running" by a stopped server as failed. Called when Kotidam starts."""
    cursor = connection.execute(
        "UPDATE scan SET status = 'failed', finished_at = ?, "
        "detail = 'Kotidam stopped while this scan was running. Run it again.' "
        "WHERE status = 'running'",
        (utc_now(),),
    )
    return cursor.rowcount


# --- reading ---------------------------------------------------------------------------------


def _age_days(timestamp: str) -> int:
    try:
        then = datetime.fromisoformat(timestamp)
    except ValueError:
        return 0
    return max(0, (datetime.now(UTC) - then).days)


def _scan(row: sqlite3.Row, latest_digest: str) -> dict[str, Any]:
    scan = dict(row)
    scan["cautions"] = json.loads(scan["cautions"])
    scan["scope"] = json.loads(scan["scope"])
    scan["status_word"] = STATUS_WORDS[row["status"]]
    scan["age_days"] = _age_days(row["started_at"])
    # The code has changed since this scan looked at it.
    scan["stale"] = bool(
        row["kind"] == "run" and row["snapshot_digest"] and latest_digest
        and row["snapshot_digest"] != latest_digest
    )  # fmt: skip
    scan["conclusive"] = row["status"] == "success" and not scan["stale"]
    return scan


def _latest_digest(connection: sqlite3.Connection, project_id: str) -> str:
    # Newest means recorded last, not the latest clock time: a clock that is set back must
    # not make an old scan look like the current one.
    row = connection.execute(
        "SELECT snapshot_digest FROM scan WHERE project_id = ? AND snapshot_digest <> '' "
        "ORDER BY rowid DESC LIMIT 1",
        (project_id,),
    ).fetchone()
    return str(row["snapshot_digest"]) if row else ""


def list_scans(connection: sqlite3.Connection, project_id: str) -> list[dict[str, Any]]:
    """The project's scans, newest first."""
    projects.get_project(connection, project_id)
    latest = _latest_digest(connection, project_id)
    rows = connection.execute(
        "SELECT * FROM scan WHERE project_id = ? ORDER BY rowid DESC LIMIT 200",
        (project_id,),
    )
    return [_scan(row, latest) for row in rows]


def get_scan(connection: sqlite3.Connection, project_id: str, scan_id: str) -> dict[str, Any]:
    """One scan."""
    row = connection.execute(
        "SELECT * FROM scan WHERE id = ? AND project_id = ?", (scan_id, project_id)
    ).fetchone()
    if row is None:
        raise projects.NotFound("scan not found in this project")
    return _scan(row, _latest_digest(connection, project_id))


def delete_scan(connection: sqlite3.Connection, project_id: str, scan_id: str) -> None:
    """Remove a scan record and the findings only it reported."""
    scan = get_scan(connection, project_id, scan_id)
    if scan["status"] == "running":
        raise projects.Invalid("cancel the scan before removing it")
    connection.execute("BEGIN IMMEDIATE")
    try:
        # Findings no other scan reported go with the scan. Decisions people made about
        # them would go too, with their history, so that is refused instead of done quietly.
        going = connection.execute(
            "SELECT count(*) FROM finding WHERE first_scan_id = ? AND last_scan_id = ?",
            (scan_id, scan_id),
        ).fetchone()[0]
        decided = connection.execute(
            "SELECT count(*) FROM finding_review WHERE finding_id IN "
            "(SELECT id FROM finding WHERE first_scan_id = ? AND last_scan_id = ?)",
            (scan_id, scan_id),
        ).fetchone()[0]
        if decided:
            raise projects.Invalid(
                f"{decided} of the findings only this scan reported "
                f"{'has a decision' if decided == 1 else 'have decisions'}. Removing the scan "
                "would erase them. Scan again so that a newer scan carries them, or reopen "
                "those findings first"
            )
        # A finding seen first by this scan and again later belongs to the later scan now.
        connection.execute(
            "UPDATE finding SET first_scan_id = last_scan_id WHERE first_scan_id = ? "
            "AND last_scan_id <> ?", (scan_id, scan_id),
        )  # fmt: skip
        connection.execute(
            "UPDATE finding SET last_scan_id = first_scan_id WHERE last_scan_id = ? "
            "AND first_scan_id <> ?", (scan_id, scan_id),
        )  # fmt: skip
        connection.execute("DELETE FROM scan WHERE id = ?", (scan_id,))
        audit.record(connection, "scan.deleted", project_id=project_id, scan=scan_id,
                     tool=scan["tool"], kind=scan["kind"], findings_removed=going)  # fmt: skip
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise


def _finding(
    connection: sqlite3.Connection, row: sqlite3.Row, in_project: dict[str, str]
) -> dict[str, Any]:
    finding = dict(row)
    linked = [
        dict(r)
        for r in connection.execute(
            "SELECT r.id, r.text FROM finding_requirement fr JOIN requirement r "
            "ON r.id = fr.requirement_id WHERE fr.finding_id = ? ORDER BY r.position",
            (row["id"],),
        )
    ]
    for requirement in linked:
        requirement["citation"] = parse_requirement_id(requirement["id"]).citation()
    finding["requirements"] = linked
    linked_ids = {r["id"] for r in linked}
    finding["suggested_requirements"] = [
        {
            "id": rid,
            "citation": parse_requirement_id(rid).citation(),
            "text": connection.execute(
                "SELECT text FROM requirement WHERE id = ?", (rid,)
            ).fetchone()["text"],
        }
        for rid in suggested_requirements(row)
        if in_project.get(rid) in ("applicable", "unknown") and rid not in linked_ids
    ]
    return finding


def _in_project(connection: sqlite3.Connection, project_id: str) -> dict[str, str]:
    return {r["id"]: r["applicability"] for r in projects.list_requirements(connection, project_id)}


def list_findings(
    connection: sqlite3.Connection, project_id: str, *, include_not_seen: bool = True
) -> list[dict[str, Any]]:
    """Everything the scans reported, most serious first."""
    projects.get_project(connection, project_id)
    order = " ".join(f"WHEN '{s}' THEN {i}" for i, s in enumerate(SEVERITIES))
    rows = connection.execute(
        f"SELECT f.*, s.status AS scan_status, s.started_at AS last_seen_at FROM finding f "  # noqa: S608
        f"JOIN scan s ON s.id = f.last_scan_id WHERE f.project_id = ? "
        f"{'' if include_not_seen else "AND f.state = 'present' "}"
        # What is there now comes first, so the limit can never cut it off.
        f"ORDER BY f.state = 'present' DESC, CASE f.severity {order} END, "
        "f.tool, f.path, f.line, f.rule_id "
        "LIMIT 5000",
        (project_id,),
    ).fetchall()
    in_project = _in_project(connection, project_id)
    return [_finding(connection, row, in_project) for row in rows]


def get_finding(connection: sqlite3.Connection, project_id: str, finding_id: str) -> dict[str, Any]:
    """One finding with its links."""
    row = connection.execute(
        "SELECT f.*, s.status AS scan_status, s.started_at AS last_seen_at FROM finding f "
        "JOIN scan s ON s.id = f.last_scan_id WHERE f.id = ? AND f.project_id = ?",
        (finding_id, project_id),
    ).fetchone()
    if row is None:
        raise projects.NotFound("finding not found in this project")
    return _finding(connection, row, _in_project(connection, project_id))


def link_requirement(
    connection: sqlite3.Connection, project_id: str, finding_id: str, requirement_id: str
) -> dict[str, Any]:
    """Say that a finding bears on a requirement.

    If that requirement was recorded as met while the finding is still there,
    its evidence is marked out of date: the two cannot both be right.
    """
    finding = get_finding(connection, project_id, finding_id)
    requirement = projects.get_project_requirement(connection, project_id, requirement_id)
    if requirement["applicability"] == "not_applicable":
        raise projects.Invalid(
            "that requirement is marked as not applying to this project; change that first"
        )
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute(
            "INSERT OR IGNORE INTO finding_requirement VALUES (?, ?)", (finding_id, requirement_id)
        )
        stale = 0
        if finding["state"] == "present" and requirement["verification"] == "pass":
            stale = projects._mark_stale(connection, project_id, [requirement_id])
        audit.record(connection, "finding.linked", project_id=project_id, finding=finding_id,
                     requirement=requirement_id, evidence_made_stale=stale)  # fmt: skip
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise
    return get_finding(connection, project_id, finding_id)


def unlink_requirement(
    connection: sqlite3.Connection, project_id: str, finding_id: str, requirement_id: str
) -> dict[str, Any]:
    """Remove a link between a finding and a requirement."""
    get_finding(connection, project_id, finding_id)
    connection.execute(
        "DELETE FROM finding_requirement WHERE finding_id = ? AND requirement_id = ?",
        (finding_id, requirement_id),
    )
    audit.record(connection, "finding.unlinked", project_id=project_id, finding=finding_id,
                 requirement=requirement_id)  # fmt: skip
    return get_finding(connection, project_id, finding_id)


def inventory(connection: sqlite3.Connection, project_id: str) -> dict[str, Any]:
    """The third-party parts listed by the most recent scan that produced an inventory."""
    projects.get_project(connection, project_id)
    row = connection.execute(
        "SELECT * FROM scan WHERE project_id = ? AND components_count > 0 "
        "ORDER BY rowid DESC LIMIT 1",
        (project_id,),
    ).fetchone()
    if row is None:
        return {"scan": None, "components": []}
    components = [
        dict(c)
        for c in connection.execute(
            "SELECT name, version, type, purl, licences FROM component WHERE scan_id = ? "
            "ORDER BY name, version",
            (row["id"],),
        )
    ]
    return {"scan": _scan(row, _latest_digest(connection, project_id)), "components": components}


def summary(connection: sqlite3.Connection, project_id: str) -> dict[str, Any]:
    """Where the project's checks stand, and the single next step.

    "Nothing found" is only ever said about a tool whose latest scan finished
    and whose code has not changed since.
    """
    scans = list_scans(connection, project_id)
    latest: dict[str, dict[str, Any]] = {}
    for scan in scans:
        latest.setdefault(f"{scan['tool']}:{'inventory' if scan['components_count'] else ''}", scan)
    counts = dict.fromkeys(SEVERITIES, 0)
    for row in connection.execute(
        "SELECT severity, count(*) AS n FROM finding WHERE project_id = ? AND state = 'present' "
        "GROUP BY severity",
        (project_id,),
    ):
        counts[row["severity"]] = row["n"]
    present = sum(counts.values())
    troubled = [s for s in latest.values() if s["status"] in ("failed", "cancelled", "partial")]
    stale = [s for s in latest.values() if s["stale"]]
    running = [s for s in scans if s["status"] == "running"]
    if running:
        step = {"action": "wait", "text": "A scan is running."}
    elif not scans:
        step = {"action": "first_scan",
                "text": "Run a check on your code, or import results from a scanner you "
                        "already use."}  # fmt: skip
    elif troubled:
        step = {"action": "rerun",
                "text": f"The latest {troubled[0]['tool']} scan did not finish properly. "
                        "It says nothing about your code; run it again."}  # fmt: skip
    elif stale:
        step = {
            "action": "rescan",
            "text": "Your code changed since it was last scanned. Scan again.",
        }
    elif present:
        serious = counts["critical"] + counts["high"]
        step = {"action": "review",
                "text": f"Look at the {present} finding{'s' if present != 1 else ''}"
                        + (f", starting with the {serious} most serious." if serious
                           else ".")}  # fmt: skip
    else:
        step = {"action": "none",
                "text": "The scans that finished found nothing. That covers only what those "
                        "scanners check; it is not proof that the code is secure."}  # fmt: skip
    return {
        "scans": len(scans),
        "present": present,
        "by_severity": counts,
        "not_seen": connection.execute(
            "SELECT count(*) FROM finding WHERE project_id = ? AND state = 'not_seen'",
            (project_id,),
        ).fetchone()[0],
        "needs_attention": len(troubled) + len(stale),
        "next_step": step,
    }


# --- export ----------------------------------------------------------------------------------


def export_json(connection: sqlite3.Connection, project_id: str) -> dict[str, Any]:
    """Scans, findings and inventory as one JSON-ready report."""
    project = projects.get_project(connection, project_id)
    document = {
        "format": "kotidam-findings",
        "schema_version": 1,
        "kotidam_version": kotidam.__version__,
        "exported_at": utc_now(),
        "project": project["name"],
        "notice": "A working record of what scanners reported. A scan that did not finish says "
                  "nothing about the code. This is not a statement of compliance.",
        "scans": [
            {k: s[k] for k in ("id", "kind", "tool", "tool_version", "format", "status", "detail",
                               "cautions", "snapshot_digest", "scope", "data_version",
                               "source_digest", "findings_count", "components_count",
                               "started_at", "finished_at", "stale")}
            for s in list_scans(connection, project_id)
        ],
        "findings": [
            {**{k: f[k] for k in ("id", "tool", "rule_id", "kind", "title", "message", "severity",
                                  "cwe",
                                  "cve", "path", "line", "package", "package_version",
                                  "fixed_version", "state", "first_scan_id", "last_scan_id")},
             "requirements": [r["id"] for r in f["requirements"]]}
            for f in list_findings(connection, project_id)
        ],
        "inventory": inventory(connection, project_id)["components"],
    }  # fmt: skip
    audit.record(connection, "findings.exported", project_id=project_id, format="json")
    return document


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note",
                "info": "note", "unknown": "warning"}  # fmt: skip


def export_sarif(connection: sqlite3.Connection, project_id: str) -> dict[str, Any]:
    """Findings still present, as SARIF 2.1.0, one run per original tool.

    Inventory, scan states and requirement links have no place in SARIF and are
    left out; the JSON export has them.
    """
    listed = list_findings(connection, project_id, include_not_seen=False)
    runs: dict[str, dict[str, Any]] = {}
    for f in listed:
        run = runs.setdefault(
            f["tool"],
            {"tool": {"driver": {"name": f["tool"], "rules": []}}, "results": [],
             "properties": {"exportedBy": f"kotidam {kotidam.__version__}"}},
        )  # fmt: skip
        rules = run["tool"]["driver"]["rules"]
        if all(rule["id"] != f["rule_id"] for rule in rules):
            rule: dict[str, Any] = {"id": f["rule_id"], "shortDescription": {"text": f["title"]}}
            if f["cwe"]:
                rule["properties"] = {"tags": [f["cwe"]]}
            rules.append(rule)
        result: dict[str, Any] = {
            "ruleId": f["rule_id"],
            "level": _SARIF_LEVEL[f["severity"]],
            "message": {"text": f["message"]},
            "properties": {"kotidamSeverity": f["severity"]},
        }
        if f["path"]:
            location: dict[str, Any] = {"artifactLocation": {"uri": f["path"]}}
            if f["line"]:
                location["region"] = {"startLine": f["line"]}
            result["locations"] = [{"physicalLocation": location}]
        run["results"].append(result)
    audit.record(connection, "findings.exported", project_id=project_id, format="sarif")
    return {"version": "2.1.0", "runs": list(runs.values())}

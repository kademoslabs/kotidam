"""Deciding what to do about a finding, and noticing when a decision stops holding.

A scanner reports; a person decides. Every decision needs a written reason.
Calling something a false alarm or fixed needs evidence. Accepting a risk needs
an owner and an end date, and is never counted as fixed. Nothing here is ever
decided by a program or a model: Kotidam only *suggests* that two findings may
be the same, and flags a decision for another look when what it rested on has
changed.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, date, datetime, timedelta
from typing import Any

from kotidam.core import audit, findings, projects
from kotidam.core.scan_formats import SEVERITIES
from kotidam.storage.database import utc_now

STATES = {
    "open": "Not decided",
    "needs_investigation": "Needs investigation",
    "confirmed": "Confirmed, to fix",
    "mitigated": "Fixed",
    "false_positive": "False alarm",
    "accepted_risk": "Risk accepted",
    "duplicate": "Duplicate",
}
NEEDS_EVIDENCE = ("false_positive", "mitigated")
MAX_ACCEPTANCE_DAYS = 366
_RANK = {severity: index for index, severity in enumerate(SEVERITIES)}  # 0 is most serious


def _today() -> date:
    return datetime.now(UTC).date()


# --- reading ---------------------------------------------------------------------------------


def _attention(finding: dict[str, Any], review: sqlite3.Row, current_digest: str) -> list[str]:
    """Reasons a decision should be looked at again. Empty when it still stands."""
    reasons = []
    state = review["state"]
    if review["expires_on"] and date.fromisoformat(review["expires_on"]) < _today():
        reasons.append(f"The acceptance ended on {review['expires_on']}.")
    if state in ("false_positive", "accepted_risk", "mitigated", "duplicate"):
        if review["at_state"] == "not_seen" and finding["state"] == "present":
            reasons.append("A scan reports this again after it had stopped being reported.")
        if _RANK[finding["severity"]] < _RANK.get(review["at_severity"], 99):
            reasons.append(
                f"The scanner now rates this {finding['severity']}; it was "
                f"{review['at_severity']} when decided."
            )
    if state in ("false_positive", "accepted_risk") and (
        review["at_file_digest"] and current_digest and review["at_file_digest"] != current_digest
    ):
        reasons.append("The file has changed since this was decided.")
    if (
        state == "mitigated"
        and finding["state"] == "present"
        and finding["last_scan_id"] != review["at_scan_id"]
    ):
        reasons.append("A later scan still reports this, so the fix is not confirmed.")
    return reasons


def _review(connection: sqlite3.Connection, finding: dict[str, Any]) -> dict[str, Any]:
    """The decision about one finding, in the form the page and exports use."""
    row = connection.execute(
        "SELECT * FROM finding_review WHERE finding_id = ?", (finding["id"],)
    ).fetchone()
    if row is None:
        return {"state": "open", "label": STATES["open"], "attention": [], "settled": False,
                "fix_confirmed": False}  # fmt: skip
    latest = connection.execute(
        "SELECT file_digest FROM finding_observation WHERE finding_id = ? AND scan_id = ?",
        (finding["id"], finding["last_scan_id"]),
    ).fetchone()
    attention = _attention(finding, row, latest["file_digest"] if latest else "")
    review = {k: row[k] for k in ("state", "rationale", "evidence", "owner", "expires_on",
                                  "duplicate_of", "decided_at", "at_snapshot",
                                  "at_tool_version", "at_severity")}  # fmt: skip
    review["label"] = STATES[row["state"]]
    review["attention"] = attention
    # "Needs investigation" and "confirmed" are still work to do, not an end state.
    review["settled"] = not attention and row["state"] not in ("needs_investigation", "confirmed")
    # A fix counts as confirmed only when a finished scan of newer code stops reporting it.
    review["fix_confirmed"] = row["state"] == "mitigated" and finding["state"] == "not_seen"
    return review


def list_findings(connection: sqlite3.Connection, project_id: str) -> list[dict[str, Any]]:
    """Every finding with the decision about it."""
    listed = findings.list_findings(connection, project_id)
    for finding in listed:
        finding["review"] = _review(connection, finding)
    return listed


def get_finding(connection: sqlite3.Connection, project_id: str, finding_id: str) -> dict[str, Any]:
    """One finding with the decision about it and suggestions of what it may duplicate."""
    finding = findings.get_finding(connection, project_id, finding_id)
    finding["review"] = _review(connection, finding)
    finding["candidates"] = candidates(connection, project_id, finding)
    return finding


def history(
    connection: sqlite3.Connection, project_id: str, finding_id: str
) -> list[dict[str, Any]]:
    """Every decision made about a finding, oldest first."""
    findings.get_finding(connection, project_id, finding_id)
    return [
        dict(row)
        for row in connection.execute(
            "SELECT at, state, rationale, evidence, owner, expires_on, duplicate_of, cause "
            "FROM finding_review_history WHERE finding_id = ? ORDER BY id",
            (finding_id,),
        )
    ]


def observations(
    connection: sqlite3.Connection, project_id: str, finding_id: str
) -> list[dict[str, Any]]:
    """Each time a scan reported this finding, newest first."""
    findings.get_finding(connection, project_id, finding_id)
    return [
        dict(row)
        for row in connection.execute(
            "SELECT o.seen_at, o.severity, o.line, o.file_digest, s.kind, s.tool, s.tool_version, "
            "s.data_version, s.snapshot_digest FROM finding_observation o "
            "JOIN scan s ON s.id = o.scan_id WHERE o.finding_id = ? ORDER BY o.seen_at DESC",
            (finding_id,),
        )
    ]


# --- suggestions that two findings are the same -------------------------------------------------


def _file_digest(connection: sqlite3.Connection, finding_id: str) -> str:
    """The fingerprint of the file when a scan Kotidam ran last saw this finding there."""
    row = connection.execute(
        "SELECT file_digest FROM finding_observation WHERE finding_id = ? AND file_digest <> '' "
        "ORDER BY seen_at DESC LIMIT 1",
        (finding_id,),
    ).fetchone()
    return str(row["file_digest"]) if row else ""


def candidates(
    connection: sqlite3.Connection, project_id: str, finding: dict[str, Any]
) -> list[dict[str, Any]]:
    """Other findings that may be this one seen again. Only ever a suggestion.

    Kotidam does not keep the code a finding pointed at, so it cannot tell a
    finding that moved from a new one of the same kind in the same file. It
    therefore never merges anything by itself.
    """
    suggestions: list[dict[str, Any]] = []
    rows = connection.execute(
        "SELECT f.* FROM finding f LEFT JOIN finding_review r ON r.finding_id = f.id "
        "WHERE f.project_id = ? AND f.id <> ? AND coalesce(r.state, '') <> 'duplicate' "
        "ORDER BY f.created_at",
        (project_id, finding["id"]),
    ).fetchall()
    digest = _file_digest(connection, finding["id"])
    for other in rows:
        reason = ""
        same_tool = other["tool"] == finding["tool"]
        if finding["kind"] == "dependency":
            if (
                not same_tool
                and finding["cve"]
                and (other["cve"], other["package"], other["package_version"])
                == (finding["cve"], finding["package"], finding["package_version"])
            ):
                reason = f"{other['tool']} reports the same vulnerability in the same package."
            elif (
                same_tool
                and finding["cve"]
                and (other["cve"], other["package"]) == (finding["cve"], finding["package"])
                and other["state"] != finding["state"]
            ):
                reason = (
                    f"The same vulnerability in {other['package']} {other['package_version']}. "
                    "The version changed and it is still reported."
                )
        elif other["path"] and other["path"] == finding["path"]:
            if same_tool and other["rule_id"] == finding["rule_id"]:
                if other["state"] != finding["state"]:
                    reason = (
                        f"The same rule in the same file, at line {other['line'] or '?'}. "
                        "It may be this finding before or after the code moved."
                    )
            elif (
                not same_tool
                and finding["cwe"]
                and other["cwe"] == finding["cwe"]
                and other["line"] == finding["line"]
            ):
                reason = f"{other['tool']} reports the same weakness on the same line."
        elif (
            same_tool
            and digest
            and other["path"]
            and (other["rule_id"], other["line"]) == (finding["rule_id"], finding["line"])
            and other["state"] != finding["state"]
            and _file_digest(connection, other["id"]) == digest
        ):
            reason = (
                f"The same rule on the same line of {other['path']}, whose contents were "
                "identical. The file was probably renamed or moved."
            )
        if reason:
            suggestions.append({"id": other["id"], "title": other["title"], "tool": other["tool"],
                                "line": other["line"], "state": other["state"],
                                "reason": reason})  # fmt: skip
    return suggestions[:20]


# --- deciding --------------------------------------------------------------------------------


def _log(connection: sqlite3.Connection, finding_id: str, cause: str, **fields: Any) -> None:
    connection.execute(
        "INSERT INTO finding_review_history (finding_id, at, state, rationale, evidence, owner, "
        "expires_on, duplicate_of, cause) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (finding_id, utc_now(), fields.get("state", "open"), fields.get("rationale", ""),
         fields.get("evidence", ""), fields.get("owner", ""), fields.get("expires_on"),
         fields.get("duplicate_of"), cause),
    )  # fmt: skip


def _store(
    connection: sqlite3.Connection, project_id: str, finding: dict[str, Any], cause: str,
    **fields: Any,
) -> None:  # fmt: skip
    scan = connection.execute(
        "SELECT s.snapshot_digest, s.tool_version, o.file_digest FROM scan s "
        "LEFT JOIN finding_observation o ON o.scan_id = s.id AND o.finding_id = ? WHERE s.id = ?",
        (finding["id"], finding["last_scan_id"]),
    ).fetchone()
    connection.execute(
        "INSERT OR REPLACE INTO finding_review (finding_id, project_id, state, rationale, "
        "evidence, owner, expires_on, duplicate_of, decided_at, at_scan_id, at_snapshot, "
        "at_tool_version, at_severity, at_file_digest, at_state) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (finding["id"], project_id, fields["state"], fields["rationale"], fields["evidence"],
         fields["owner"], fields["expires_on"], fields["duplicate_of"], utc_now(),
         finding["last_scan_id"], scan["snapshot_digest"], scan["tool_version"],
         finding["severity"], scan["file_digest"] or "", finding["state"]),
    )  # fmt: skip
    _log(connection, finding["id"], cause, **fields)


def decide(
    connection: sqlite3.Connection,
    project_id: str,
    finding_id: str,
    state: str,
    rationale: str,
    *,
    evidence: str = "",
    owner: str = "",
    expires_on: str | None = None,
    duplicate_of: str | None = None,
    carry_decision: bool = False,
) -> dict[str, Any]:
    """Record a person's decision about a finding.

    With ``carry_decision`` on a duplicate, an earlier decision about this
    finding is copied to the one it duplicates, if that one has none. This is
    how a decision follows a finding the scanner now reports at a new line.
    """
    finding = findings.get_finding(connection, project_id, finding_id)
    if state not in STATES or state == "open":
        raise projects.Invalid("unknown decision")
    rationale = projects._clean(rationale, 1000, "reason")
    evidence = projects._clean(evidence, 1000, "evidence")
    owner = projects._clean(owner, 80, "owner")
    if len(rationale) < 10:
        raise projects.Invalid("say why, in at least a few words")
    if state in NEEDS_EVIDENCE and len(evidence) < 10:
        raise projects.Invalid(
            "say what you checked: a test, a file and line, or what you did to confirm it"
        )
    if state == "accepted_risk":
        if not owner:
            raise projects.Invalid("name who accepts this risk")
        try:
            until = date.fromisoformat(expires_on or "")
        except ValueError:
            raise projects.Invalid("give the date this acceptance ends, as YYYY-MM-DD") from None
        if until <= _today():
            raise projects.Invalid("the end date must be in the future")
        if until > _today() + timedelta(days=MAX_ACCEPTANCE_DAYS):
            raise projects.Invalid("accept a risk for at most one year, then look again")
        expires_on = until.isoformat()
    else:
        expires_on = None
    carried: sqlite3.Row | None = None
    if state == "duplicate":
        if not duplicate_of or duplicate_of == finding_id:
            raise projects.Invalid("choose the finding this one duplicates")
        findings.get_finding(connection, project_id, duplicate_of)  # same project, or not found
        target_review = connection.execute(
            "SELECT state FROM finding_review WHERE finding_id = ?", (duplicate_of,)
        ).fetchone()
        if target_review is not None and target_review["state"] == "duplicate":
            raise projects.Invalid("that finding is itself marked as a duplicate")
        pointed_at = connection.execute(
            "SELECT 1 FROM finding_review WHERE duplicate_of = ?", (finding_id,)
        ).fetchone()
        if pointed_at:
            raise projects.Invalid("other findings are marked as duplicates of this one")
        if carry_decision and target_review is None:
            carried = connection.execute(
                "SELECT * FROM finding_review WHERE finding_id = ? AND state <> 'duplicate'",
                (finding_id,),
            ).fetchone()
    else:
        duplicate_of = None
    connection.execute("BEGIN IMMEDIATE")
    try:
        if carried is not None:
            target = findings.get_finding(connection, project_id, str(duplicate_of))
            _store(connection, project_id, target, "carried over", state=carried["state"],
                   rationale=carried["rationale"], evidence=carried["evidence"],
                   owner=carried["owner"], expires_on=carried["expires_on"],
                   duplicate_of=None)  # fmt: skip
        _store(connection, project_id, finding, "decided", state=state, rationale=rationale,
               evidence=evidence, owner=owner, expires_on=expires_on,
               duplicate_of=duplicate_of)  # fmt: skip
        audit.record(connection, "finding.decided", project_id=project_id, finding=finding_id,
                     state=state, carried=carried is not None)  # fmt: skip
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise
    return get_finding(connection, project_id, finding_id)


def reopen(connection: sqlite3.Connection, project_id: str, finding_id: str) -> dict[str, Any]:
    """Withdraw the decision about a finding. The history keeps what was decided."""
    findings.get_finding(connection, project_id, finding_id)
    connection.execute("BEGIN IMMEDIATE")
    try:
        removed = connection.execute(
            "DELETE FROM finding_review WHERE finding_id = ?", (finding_id,)
        ).rowcount
        if removed:
            _log(connection, finding_id, "reopened")
            audit.record(connection, "finding.reopened", project_id=project_id,
                         finding=finding_id)  # fmt: skip
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise
    return get_finding(connection, project_id, finding_id)


# --- summary and export ----------------------------------------------------------------------


def summary(connection: sqlite3.Connection, project_id: str) -> dict[str, Any]:
    """The checks summary, with decisions taken into account.

    A risk that was accepted is counted as accepted, never as fixed.
    """
    result = findings.summary(connection, project_id)
    listed = [f for f in list_findings(connection, project_id) if f["state"] == "present"]
    to_review = [f for f in listed if not f["review"]["settled"]]
    look_again = [f for f in listed if f["review"]["attention"]]
    by_state = dict.fromkeys(STATES, 0)
    for finding in listed:
        by_state[finding["review"]["state"]] += 1
    result["reviews"] = {
        "to_review": len(to_review),
        "look_again": len(look_again),
        "by_state": by_state,
        "fixes_confirmed": connection.execute(
            "SELECT count(*) FROM finding f JOIN finding_review r ON r.finding_id = f.id "
            "WHERE f.project_id = ? AND r.state = 'mitigated' AND f.state = 'not_seen'",
            (project_id,),
        ).fetchone()[0],
    }
    if result["next_step"]["action"] in ("review", "none") and listed:
        if look_again:
            n = len(look_again)
            text = (f"{n} earlier decision{'s need' if n != 1 else ' needs'} another look: "
                    "something they rested on has changed.")  # fmt: skip
            result["next_step"] = {"action": "look_again", "text": text}
        elif to_review:
            n = len(to_review)
            serious = sum(f["severity"] in ("critical", "high") for f in to_review)
            text = f"Decide what to do about {n} finding{'s' if n != 1 else ''}" + (
                f", starting with the {serious} most serious." if serious else "."
            )
            result["next_step"] = {"action": "review", "text": text}
        else:
            result["next_step"] = {
                "action": "none",
                "text": "Every current finding has a decision. Accepted risks are not fixes; "
                        "they come back for review when they end.",
            }  # fmt: skip
    return result


def export_json(connection: sqlite3.Connection, project_id: str) -> dict[str, Any]:
    """The findings report with each decision, its history and what each scan saw."""
    document = findings.export_json(connection, project_id)
    document["schema_version"] = 2
    document["notice"] += (
        " A risk that was accepted is not fixed. A fix is confirmed only when a later scan "
        "run by Kotidam no longer reports the finding."
    )
    for entry in document["findings"]:
        finding = findings.get_finding(connection, project_id, entry["id"])
        entry["review"] = _review(connection, finding)
        entry["review_history"] = history(connection, project_id, entry["id"])
        entry["observations"] = observations(connection, project_id, entry["id"])
    return document


def export_sarif(connection: sqlite3.Connection, project_id: str) -> dict[str, Any]:
    """SARIF with decisions attached. Only a standing false alarm is marked as suppressed."""
    document = findings.export_sarif(connection, project_id)
    reviews = {
        (f["tool"], f["rule_id"], f["path"], f["line"]): f["review"]
        for f in list_findings(connection, project_id)
        if f["state"] == "present"
    }
    for run in document["runs"]:
        tool = run["tool"]["driver"]["name"]
        for result in run["results"]:
            place = (result.get("locations") or [{}])[0].get("physicalLocation", {})
            key = (tool, result["ruleId"], place.get("artifactLocation", {}).get("uri", ""),
                   place.get("region", {}).get("startLine"))  # fmt: skip
            review = reviews.get(key)
            if review is None:
                continue
            result["properties"]["kotidamReview"] = review["state"]
            result["properties"]["kotidamNeedsAnotherLook"] = bool(review["attention"])
            if review["state"] == "false_positive" and review["settled"]:
                result["suppressions"] = [
                    {"kind": "external", "status": "accepted",
                     "justification": review["rationale"]}
                ]  # fmt: skip
    return document

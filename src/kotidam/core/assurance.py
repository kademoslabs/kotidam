"""The assurance record: one file that says where a project stands, and how that is known.

It gathers what the rest of Kotidam already keeps (scope, the exact standards,
decisions about requirements, threats, scans, findings and their decisions) with
the dates and the stated owners, and the result of the release gate.

The file carries a SHA-256 checksum of its own content. The checksum shows that
the file was not damaged or edited by accident. It is **not a signature**: anyone
able to edit the file can also recompute the checksum.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import date, datetime
from typing import Any

import kotidam
from kotidam.ai.redaction import redact_record
from kotidam.core import audit, design, exchange, findings, gate, projects, threats, triage
from kotidam.standards import parse_requirement_id
from kotidam.storage.database import utc_now

FORMAT = "kotidam-assurance"
SCHEMA_VERSION = 1
MAX_RECORD_BYTES = 32 * 1024 * 1024
NOTICE = (
    "A working record of decisions and evidence kept in Kotidam. It is not a statement of "
    "compliance or a certificate, and counts in it are not a measure of maturity. Kotidam "
    "does not check that the evidence people point to is true. Names of owners are as typed; "
    "Kotidam has one local user and does not verify who anyone is."
)
_LABELS = {"applicable": "Applies", "not_applicable": "Does not apply", "unknown": "To be decided",
           "pass": "Met", "fail": "Not met", "stale": "Evidence out of date",
           "not_assessed": "Not assessed"}  # fmt: skip


class RecordRejected(Exception):
    """A file that is not a usable assurance record, said as one plain sentence."""


class _Cleaner:
    """Removes secret-looking text from what people typed, and counts what it removed."""

    def __init__(self) -> None:
        self.removed = 0

    def __call__(self, text: str | None) -> str:
        cleaned, count = redact_record(text or "")
        self.removed += count
        return cleaned


def _digest(content: dict[str, Any]) -> str:
    canonical = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _requirements(
    connection: sqlite3.Connection, project_id: str, clean: _Cleaner
) -> dict[str, Any]:
    rows = projects.list_requirements(connection, project_id)
    counts = projects.summary(connection, project_id)
    return {
        "counts": {
            "at_this_level": counts["requirements"],
            **counts["applicability"],
            "of_applicable": counts["verification_of_applicable"],
        },
        "decisions": [
            {
                "requirement": row["id"],
                "citation": parse_requirement_id(row["id"]).citation(),
                "applicability": row["applicability"],
                "reason": clean(row["rationale"]),
                "decided_by": row["decided_by"],
                "rule": row["rule_id"],
                "decided_at": row["decided_at"],
                "verification": row["verification"],
                "method": row["method"],
                "evidence": clean(row["evidence"]),
                "verified_at": row["verified_at"],
            }
            for row in rows
        ],
    }


def _designs(
    connection: sqlite3.Connection, project_id: str, clean: _Cleaner
) -> list[dict[str, Any]]:
    described = []
    for item in design.list_designs(connection, project_id):
        record = design.get_design(connection, project_id, item["id"])
        described.append({
            "name": record["name"],
            "fingerprint": record["digest"],
            "updated_at": record["updated_at"],
            "unanswered_questions": len(record["gaps"]),
            "snapshots": design.list_snapshots(connection, project_id, item["id"]),
            "threats": [
                {
                    "title": threat["title"],
                    "category": threat["category"],
                    "suggested_by": threat["source"],
                    "about": threat["target_name"],
                    "decision": threat["disposition"],
                    "reason": clean(threat["rationale"]),
                    "owner": threat["owner"],
                    "likelihood": threat["likelihood"],
                    "impact": threat["impact"],
                    "risk": threat["risk"],
                    "needs_another_look": threat["stale"],
                    "reviewed_at": threat["reviewed_at"],
                    "requirements": [r["id"] for r in threat["requirements"]],
                    "planned_checks": [
                        {"method": task["method"], "what": clean(task["description"]),
                         "expected_evidence": clean(task["expected_evidence"])}
                        for task in threat["tasks"]
                    ],
                }
                for threat in threats.list_threats(connection, project_id, item["id"])
            ],
        })  # fmt: skip
    return described


def _scans(connection: sqlite3.Connection, project_id: str) -> list[dict[str, Any]]:
    keys = ("kind", "tool", "tool_version", "format", "status", "detail", "cautions",
            "snapshot_digest", "scope", "data_version", "source_digest", "findings_count",
            "components_count", "started_at", "finished_at")  # fmt: skip
    return [
        {**{key: scan[key] for key in keys}, "code_changed_since": scan["stale"]}
        for scan in findings.list_scans(connection, project_id)
    ]


def _findings(
    connection: sqlite3.Connection, project_id: str, clean: _Cleaner
) -> list[dict[str, Any]]:
    keys = ("id", "tool", "rule_id", "kind", "title", "severity", "cwe", "cve", "path", "line",
            "package", "package_version", "fixed_version", "state")  # fmt: skip
    listed = []
    for finding in triage.list_findings(connection, project_id):
        review = finding["review"]
        listed.append({
            **{key: finding[key] for key in keys},
            "requirements": [r["id"] for r in finding["requirements"]],
            "decision": {
                "state": review["state"],
                "reason": clean(review.get("rationale")),
                "what_was_checked": clean(review.get("evidence")),
                "owner": review.get("owner", ""),
                "until": review.get("expires_on"),
                "decided_at": review.get("decided_at"),
                "needs_another_look": list(review["attention"]),
                "fix_confirmed": review["fix_confirmed"],
            },
        })  # fmt: skip
    return listed


def _unresolved(content: dict[str, Any]) -> dict[str, Any]:
    """What is still open, pulled together so a reader does not have to count."""
    present = [f for f in content["findings"] if f["state"] == "present"]
    undecided = [
        f for f in present if f["decision"]["state"] in ("open", "needs_investigation", "confirmed")
    ]
    by_severity: dict[str, int] = {}
    for finding in undecided:
        by_severity[finding["severity"]] = by_severity.get(finding["severity"], 0) + 1
    all_threats = [t for d in content["designs"] for t in d["threats"]]
    decisions = content["requirements"]["decisions"]
    return {
        "findings_without_a_settled_decision": by_severity,
        "accepted_risks": [
            {"finding": f["title"], "severity": f["severity"], "owner": f["decision"]["owner"],
             "until": f["decision"]["until"]}
            for f in present if f["decision"]["state"] == "accepted_risk"
        ],
        "fixes_not_yet_confirmed": sum(
            f["decision"]["state"] == "mitigated" and not f["decision"]["fix_confirmed"]
            for f in present
        ),
        "threats_without_a_decision": sum(t["decision"] == "open" for t in all_threats),
        "threats_accepted": [
            {"threat": t["title"], "owner": t["owner"], "risk": t["risk"]}
            for t in all_threats if t["decision"] == "accept"
        ],
        "threat_decisions_needing_another_look": sum(t["needs_another_look"] for t in all_threats),
        "requirements_to_be_decided": [
            d["requirement"] for d in decisions if d["applicability"] == "unknown"
        ],
        "requirements_not_met": [
            d["requirement"] for d in decisions
            if d["applicability"] == "applicable" and d["verification"] == "fail"
        ],
        "requirements_excluded": [
            {"requirement": d["requirement"], "reason": d["reason"], "decided_by": d["decided_by"]}
            for d in decisions if d["applicability"] == "not_applicable"
        ],
    }  # fmt: skip


def build(
    connection: sqlite3.Connection, project_id: str, policy: gate.Policy | None = None,
    *, generated_at: str | None = None,
) -> dict[str, Any]:  # fmt: skip
    """The assurance record for one project, ready to be written as JSON."""
    policy = policy or gate.default_policy()
    project = projects.get_project(connection, project_id)
    generated_at = generated_at or utc_now()
    clean = _Cleaner()
    content: dict[str, Any] = {
        "generated_at": generated_at,
        "kotidam_version": kotidam.__version__,
        "notice": NOTICE,
        "project": {
            "name": project["name"],
            "description": clean(project["description"]),
            "what_it_is": project["profile"],
            "target_level": project["target_level"],
            "created_at": project["created_at"],
        },
        "standards": [
            dict(row)
            for row in connection.execute(
                "SELECT s.id, s.name, s.version, s.digest, s.licence, s.source FROM standard s "
                "JOIN project_standard ps ON ps.standard_id = s.id WHERE ps.project_id = ? "
                "ORDER BY s.id",
                (project_id,),
            )
        ],
        "requirements": _requirements(connection, project_id, clean),
        "designs": _designs(connection, project_id, clean),
        "scans": _scans(connection, project_id),
        "findings": _findings(connection, project_id, clean),
    }
    content["unresolved"] = _unresolved(content)
    found = gate.facts(connection, project_id)
    content["facts"] = found
    content["policy"] = gate.policy_document(policy)
    content["gate"] = gate.evaluate(found, policy, datetime.fromisoformat(generated_at).date())
    content["provenance"] = {
        "requirements_placed_by_rule": sum(
            d["decided_by"] == "rule" for d in content["requirements"]["decisions"]
        ),
        "requirements_placed_by_a_person": sum(
            d["decided_by"] == "user" for d in content["requirements"]["decisions"]
        ),
        "ai": "Nothing written by an AI model is part of this record, and none was read to "
              "produce the gate result. Threats first suggested by a model are marked "
              "suggested_by: ai; their decisions were made by a person.",
        "secret_looking_text_removed": clean.removed,
    }  # fmt: skip
    audit.record(connection, "assurance.exported", project_id=project_id,
                 outcome=content["gate"]["outcome"])  # fmt: skip
    return {
        "format": FORMAT,
        "schema_version": SCHEMA_VERSION,
        "integrity": _integrity(content),
        "content": content,
    }


def _integrity(content: dict[str, Any]) -> dict[str, str]:
    return {
        "algorithm": "sha256",
        "of": "content",
        "digest": _digest(content),
        "note": "A checksum, not a signature.",
    }


def dumps(record: dict[str, Any]) -> str:
    """Serialise a record with stable formatting."""
    return json.dumps(record, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def verify(raw: bytes) -> dict[str, Any]:
    """Read a record and check its checksum. Returns the content."""
    if len(raw) > MAX_RECORD_BYTES:
        raise RecordRejected("The file is larger than 32 MB.")
    try:
        record = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_repeats,
                            parse_constant=_no_constants)  # fmt: skip
    except RecordRejected:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise RecordRejected("The file is not readable JSON.") from None
    if not isinstance(record, dict) or record.get("format") != FORMAT:
        raise RecordRejected("The file is not a Kotidam assurance record.")
    if set(record) != {"format", "schema_version", "integrity", "content"}:
        raise RecordRejected("The record has parts outside what its checksum covers.")
    if record.get("schema_version") != SCHEMA_VERSION:
        raise RecordRejected("The record was written by a version of Kotidam this one cannot read.")
    content, integrity = record.get("content"), record.get("integrity")
    if not isinstance(content, dict) or not isinstance(integrity, dict):
        raise RecordRejected("The record is missing its content or its checksum.")
    if integrity.get("algorithm") != "sha256" or integrity.get("digest") != _digest(content):
        raise RecordRejected(
            "The checksum does not match: the record was changed or damaged after it was written."
        )
    if integrity != _integrity(content):
        raise RecordRejected("The record's checksum section has text Kotidam did not write.")
    facts, written = content.get("facts"), content.get("generated_at")
    if not isinstance(facts, dict) or not isinstance(written, str):
        raise RecordRejected("The record is missing the facts the gate needs.")
    try:
        datetime.fromisoformat(written)
    except ValueError:
        raise RecordRejected("The record's date cannot be read.") from None
    project = content.get("project")
    if (
        not isinstance(project, dict)
        or not isinstance(project.get("name"), str)
        or not isinstance(content.get("kotidam_version"), str)
    ):
        raise RecordRejected("The record does not say which project or version wrote it.")
    try:
        agrees = _agrees(content)
    except (KeyError, TypeError, ValueError, AttributeError):
        raise RecordRejected("The record is not in the expected form.") from None
    if not agrees:
        raise RecordRejected(
            "The parts of the record written for people do not match the facts the release "
            "check reads, so it is not a record as Kotidam wrote it."
        )
    return content


def _agrees(content: dict[str, Any]) -> bool:
    """Whether what a person reads in the record says the same as what the gate reads.

    The two are written from the same data in one go, so they differ only if somebody
    changed one of them afterwards and worked out the checksum again.
    """
    facts = content["facts"]
    read = {
        d["requirement"]: {"applicability": d["applicability"], "verification": d["verification"]}
        for d in content["requirements"]["decisions"]
    }
    present = {f["id"]: f["severity"] for f in content["findings"] if f["state"] == "present"}
    if (
        read != facts["requirements"]
        or present != {f["id"]: f["severity"] for f in facts["findings"]}
        or content["unresolved"] != _unresolved(content)
    ):
        return False
    if content["kotidam_version"] != kotidam.__version__:
        return True  # another version may word or weigh a check differently
    policy = gate.Policy.model_validate(content["policy"])
    written = datetime.fromisoformat(content["generated_at"]).date()
    return bool(gate.evaluate(facts, policy, written)["outcome"] == content["gate"]["outcome"])


def _no_repeats(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """JSON lets a name appear twice, and readers disagree about which one counts."""
    made = dict(pairs)
    if len(made) != len(pairs):
        raise RecordRejected("The record names the same thing twice.")
    return made


def _no_constants(name: str) -> Any:
    raise RecordRejected(f"The record holds '{name}', which is not a number.")


def check(
    raw: bytes, policy: gate.Policy | None = None, today: date | None = None
) -> dict[str, Any]:
    """Run the gate on a record written earlier. Needs no database."""
    content = verify(raw)
    written = datetime.fromisoformat(content["generated_at"]).date()
    try:
        result = gate.evaluate(content["facts"], policy, today, recorded_on=written)
    except (KeyError, TypeError, ValueError, AttributeError):
        raise RecordRejected("The facts in the record are not in the expected form.") from None
    result["record"] = {"project": content["project"]["name"],
                        "generated_at": content["generated_at"],
                        "kotidam_version": content["kotidam_version"]}  # fmt: skip
    return result


# --- a readable version ----------------------------------------------------------------------


def _cell(text: object) -> str:
    """Text from a person or a scanner, made inert for a Markdown document."""
    return exchange.markdown_cell(str(text if text is not None else ""))


def markdown(record: dict[str, Any]) -> str:
    """The record as a document a person can read. The JSON file is the one to keep."""
    c = record["content"]
    result, counts = c["gate"], c["requirements"]["counts"]
    of = counts["of_applicable"]
    lines = [
        f"# Assurance record: {_cell(c['project']['name'])}",
        "",
        f"Written {c['generated_at']} by Kotidam {c['kotidam_version']}. "
        f"Target level {c['project']['target_level']}. "
        f"Checksum of the record this page was made from: `{record['integrity']['digest']}`. "
        "It belongs to this export alone: a JSON file exported separately is a new record "
        "with its own checksum. To keep something that can be checked later, export JSON.",
        "",
        f"**{c['notice']}**",
        "",
        "## Release gate",
        "",
        f"**{result['outcome_word']}.** {result['summary']} "
        f"Policy fingerprint `{result['policy_digest'][:16]}`.",
        "",
        "| Check | Result | Detail |",
        "|---|---|---|",
    ]
    for check_ in result["checks"]:
        if check_["outcome"] == "skipped":
            continue
        detail = check_["detail"]
        if "exception" in check_:
            e = check_["exception"]
            detail += f" Excepted until {e['expires']} by {e['owner']}: {e['reason']}"
        lines.append(f"| {check_['title']} | {check_['outcome_word']} | {_cell(detail)} |")
    lines += ["", "## Standards", ""]
    for standard in c["standards"]:
        lines.append(
            f"- {standard['name']} {standard['version']}, licensed "
            f"{standard['licence']}. Fingerprint `{standard['digest'][:16]}`."
        )
    lines += [
        "",
        "## Requirements",
        "",
        "| | Count |",
        "|---|---:|",
        f"| At this level | {counts['at_this_level']} |",
        f"| Apply | {counts['applicable']} |",
        f"| Do not apply | {counts['not_applicable']} |",
        f"| To be decided | {counts['unknown']} |",
        f"| Met, with evidence | {of['pass']} |",
        f"| Not met | {of['fail']} |",
        f"| Evidence out of date | {of['stale']} |",
        f"| Not assessed | {of['not_assessed']} |",
        "",
        "These are counts, not a score. A requirement counts as met only where a person "
        "recorded evidence; Kotidam does not check that evidence.",
    ]
    assessed = [
        d
        for d in c["requirements"]["decisions"]
        if d["applicability"] == "applicable" and d["verification"] != "not_assessed"
    ]
    if assessed:
        lines += ["", "### Assessed", "", "| Requirement | Status | How | Evidence | When |",
                  "|---|---|---|---|---|"]  # fmt: skip
        for d in assessed:
            lines.append(f"| `{d['citation']}` | {_LABELS[d['verification']]} | "
                         f"{_cell(d['method'])} | {_cell(d['evidence'])} | "
                         f"{_cell(d['verified_at'])} |")  # fmt: skip
    excluded = c["unresolved"]["requirements_excluded"]
    by_person = [d for d in excluded if d["decided_by"] == "user"]
    lines += ["", "### Excluded", "",
              f"{len(excluded)} requirements are recorded as not applying, {len(by_person)} of "
              "them by a person's decision. Each has its reason in the JSON record."]  # fmt: skip
    if by_person:
        lines += ["", "| Requirement | Reason |", "|---|---|"]
        for d in by_person:
            citation = parse_requirement_id(d["requirement"]).citation()
            lines.append(f"| `{citation}` | {_cell(d['reason'])} |")
    lines += ["", "## Design and threats", ""]
    if not c["designs"]:
        lines += ["No design has been drawn.", ""]
    for item in c["designs"]:
        lines += [f"### {_cell(item['name'])}", "",
                  f"Fingerprint `{item['fingerprint'][:16]}`, last changed {item['updated_at']}. "
                  f"{len(item['snapshots'])} snapshots. "
                  f"{item['unanswered_questions']} questions about the design are unanswered.",
                  "", "| Threat | About | Decision | Owner | Risk | Reviewed |",
                  "|---|---|---|---|---|---|"]  # fmt: skip
        for threat in item["threats"]:
            decision = threat["decision"].replace("_", " ")
            if threat["needs_another_look"]:
                decision += " (needs another look)"
            if threat["suggested_by"] == "ai":
                decision += " (first suggested by an AI model)"
            lines.append(f"| {_cell(threat['title'])} | {_cell(threat['about'])} | {decision} | "
                         f"{_cell(threat['owner']) or '—'} | {threat['risk'] or '—'} | "
                         f"{_cell(threat['reviewed_at']) or '—'} |")  # fmt: skip
        lines.append("")
    lines += ["## Scans", ""]
    if not c["scans"]:
        lines.append("No scan has been run or imported. That is not the same as nothing found.")
    else:
        lines += ["| Scanner | Version | Started | How it ended | Findings | Limits |",
                  "|---|---|---|---|---:|---|"]  # fmt: skip
        for scan in c["scans"]:
            ended = findings.STATUS_WORDS[scan["status"]]
            if scan["code_changed_since"]:
                ended += " (the code has changed since)"
            lines.append(f"| {_cell(scan['tool'])} | {_cell(scan['tool_version']) or '—'} | "
                         f"{scan['started_at']} | {ended} | {scan['findings_count']} | "
                         f"{_cell('; '.join(scan['cautions'])) or '—'} |")  # fmt: skip
    lines += ["", "## Findings", ""]
    present = [f for f in c["findings"] if f["state"] == "present"]
    if not present:
        lines.append("No finding is currently reported. That covers only what the scans above "
                     "looked for.")  # fmt: skip
    else:
        lines += ["| Severity | Finding | Where | Decision | Owner | Until |",
                  "|---|---|---|---|---|---|"]  # fmt: skip
        for f in present:
            d = f["decision"]
            where = f["path"] + (f":{f['line']}" if f["line"] else "") or f["package"]
            state = triage.STATES[d["state"]]
            if d["needs_another_look"]:
                state += " (needs another look)"
            lines.append(f"| {f['severity']} | {_cell(f['title'])} | {_cell(where)} | {state} | "
                         f"{_cell(d['owner']) or '—'} | {d['until'] or '—'} |")  # fmt: skip
    gone = len(c["findings"]) - len(present)
    lines += ["", f"{gone} earlier findings are no longer reported by the scanners.",
              "", "---", "",
              f"{c['provenance']['ai']} "
              f"{c['provenance']['secret_looking_text_removed']} pieces of secret-looking text "
              "were removed from what people typed.", ""]  # fmt: skip
    return "\n".join(lines)

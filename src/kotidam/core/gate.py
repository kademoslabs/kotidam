"""The release gate: fixed rules that say whether a project's record is fit to release on.

Three outcomes, kept apart on purpose:

- **pass**: nothing the policy blocks on, and nothing missing.
- **fail**: something is known to be wrong (a serious finding with no settled decision,
  a requirement recorded as not met, an acceptance that has run out).
- **incomplete**: Kotidam cannot say, because something has not been decided, not been
  checked, or is out of date. Missing information is never read as a pass.

The gate is a pure function of *facts* and a *policy*. Facts are read from the
database, or from an assurance bundle written earlier, so the same rules can run
on a build server that has no database. Nothing here reads AI output, and nothing
here changes a record.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from kotidam.core import design, findings, projects, sources, threats, triage
from kotidam.core.scan_formats import SEVERITIES
from kotidam.standards import parse_requirement_id

FORMAT = "kotidam-policy"
SCHEMA_VERSION = 1
FACTS_VERSION = 1
MAX_POLICY_BYTES = 64 * 1024
MAX_EXCEPTION_DAYS = 366
EXIT_CODES = {"pass": 0, "fail": 1, "incomplete": 3}
OUTCOME_WORDS = {
    "pass": "Passes",
    "fail": "Blocked",
    "incomplete": "Cannot say yet",
    "excepted": "Excepted",
    "skipped": "Not asked for",
}
# Checks in the order they are reported, with the sentence shown as their title.
CHECKS = {
    "record.current": "The record being checked is recent",
    "requirements.decided": "Every requirement has been placed: it applies or it does not",
    "requirements.required": "Requirements the policy names are met, with evidence",
    "requirements.not_met": "No applicable requirement is recorded as not met",
    "requirements.evidence_current": "No evidence is out of date",
    "requirements.assessed": "Every applicable requirement has been assessed",
    "design.present": "The project has a design",
    "threats.decided": "Every threat has a decision",
    "threats.current": "No threat decision is waiting for another look",
    "scans.present": "The code has been scanned",
    "scans.finished": "The latest scan by each scanner finished",
    "scans.current": "The latest scans are recent and match the code they looked at",
    "findings.serious": "No serious finding is without a settled decision",
    "findings.expired": "No accepted risk has run out",
    "findings.accepted": "No serious finding is merely accepted",
    "findings.fix_unconfirmed": "Fixes of serious findings are confirmed by a later scan",
    "findings.look_again": "No decision about a finding is waiting for another look",
}


class PolicyError(Exception):
    """A policy file that cannot be used, said as one plain sentence."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class _Findings(_Strict):
    block_severity: Literal["critical", "high", "medium", "low", "none"] = "high"
    allow_accepted_risk: bool = True


class _Requirements(_Strict):
    required: Annotated[list[str], Field(max_length=500)] = []
    block_not_met: bool = True
    require_all_assessed: bool = False


class _Threats(_Strict):
    require_design: bool = False


class _Scans(_Strict):
    require: bool = True
    max_age_days: Annotated[int, Field(ge=1, le=366)] = 30
    # A result file made elsewhere says nothing Kotidam can check about which code was
    # scanned, or when. It counts unless the policy says otherwise, and is always pointed out.
    accept_imported: bool = True


class _Record(_Strict):
    max_age_days: Annotated[int, Field(ge=1, le=366)] = 30


class _Exception(_Strict):
    check: str
    reason: Annotated[str, Field(min_length=10, max_length=500)]
    owner: Annotated[str, Field(min_length=1, max_length=80)]
    expires: Annotated[str, Field(pattern=r"^\d{4}-\d{2}-\d{2}$")]


class Policy(_Strict):
    """What a release must satisfy. Every field has a default, so an empty policy is valid."""

    format: Literal["kotidam-policy"] = "kotidam-policy"
    schema_version: Literal[1] = 1
    findings: _Findings = _Findings()
    requirements: _Requirements = _Requirements()
    threats: _Threats = _Threats()
    scans: _Scans = _Scans()
    record: _Record = _Record()
    exceptions: Annotated[list[_Exception], Field(max_length=50)] = []


def default_policy() -> Policy:
    """The policy used when none is given."""
    return Policy()


class _NoRepeats(yaml.SafeLoader):
    """Reads YAML, refusing a setting written twice. YAML itself keeps the last one silently,
    so a second "findings:" lower down could quietly replace a strict one above it."""


def _mapping(loader: _NoRepeats, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
    seen: set[Any] = set()
    for key_node, _value in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.YAMLError(f"'{key}' is written twice")
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep)


_NoRepeats.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def _validated(document: object) -> Policy:
    if document is None:
        document = {}
    if not isinstance(document, dict):
        raise PolicyError("The policy must be a set of named settings.")
    exceptions = document.get("exceptions")
    if isinstance(exceptions, list):
        # "expires: 2027-01-31" without quotes is read by YAML as a date, not as text.
        document = {**document, "exceptions": [
            {**item, "expires": item["expires"].isoformat()}
            if isinstance(item, dict) and type(item.get("expires")) is date else item
            for item in exceptions
        ]}  # fmt: skip
    try:
        policy = Policy.model_validate(document)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(part) for part in first["loc"]) or "policy"
        raise PolicyError(f"The policy is not valid at '{where}': {first['msg']}.") from None
    for requirement in policy.requirements.required:
        try:
            parse_requirement_id(requirement)
        except ValueError:
            raise PolicyError(
                f"'{requirement}' is not a requirement identifier. "
                "Write it in full, for example asvs:5.0.0:V6.2.1."
            ) from None
    for item in policy.exceptions:
        if item.check not in CHECKS:
            raise PolicyError(f"There is no check called '{item.check}'.")
        try:
            date.fromisoformat(item.expires)
        except ValueError:
            raise PolicyError(f"'{item.expires}' is not a date.") from None
    return policy


def parse_policy(raw: bytes) -> Policy:
    """Read a policy written as YAML or JSON. Anything unexpected is refused."""
    if len(raw) > MAX_POLICY_BYTES:
        raise PolicyError("The policy file is larger than 64 KiB.")
    try:
        document = yaml.load(raw.decode("utf-8"), Loader=_NoRepeats)  # noqa: S506 (a SafeLoader)
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        twice = f" ({exc})" if "written twice" in str(exc) else ""
        raise PolicyError(f"The policy file is not readable YAML or JSON{twice}.") from None
    return _validated(document)


def load_policy(path: Path) -> Policy:
    """Read a policy file from disk."""
    try:
        if path.stat().st_size > MAX_POLICY_BYTES:
            raise PolicyError("The policy file is larger than 64 KiB.")
        return parse_policy(path.read_bytes())
    except OSError as exc:
        raise PolicyError(f"Cannot read the policy file: {exc.strerror or exc}.") from None


def policy_document(policy: Policy) -> dict[str, Any]:
    """The policy with every default written out."""
    return policy.model_dump()


def policy_digest(policy: Policy) -> str:
    """A fingerprint of the policy, so a result can say exactly which rules produced it."""
    canonical = json.dumps(policy_document(policy), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# --- facts -----------------------------------------------------------------------------------


def facts(connection: sqlite3.Connection, project_id: str) -> dict[str, Any]:
    """Everything the gate looks at, as plain data.

    Only stored decisions and scan records are read. Explanations and suggestions
    written by an AI model live in other tables, which this function never opens.
    """
    rows = projects.list_requirements(connection, project_id)
    requirements = {
        row["id"]: {"applicability": row["applicability"], "verification": row["verification"]}
        for row in rows
    }
    designs = design.list_designs(connection, project_id)
    accepted = unplanned = 0
    for item in designs:
        summary = threats.summary(connection, project_id, item["id"])
        accepted += summary["by_disposition"]["accept"]
        unplanned += summary["mitigations_without_checks"]
    latest: dict[str, dict[str, Any]] = {}
    # The code as it is on disk right now, where that can be read. Without this, a change
    # made after the last scan went unnoticed until somebody happened to scan again.
    now = sources.current_digest(connection, project_id)
    for scan in findings.list_scans(connection, project_id):
        what = "inventory" if scan["components_count"] else "findings"
        changed = scan["stale"] or bool(
            now and scan["kind"] == "run" and scan["snapshot_digest"]
            and scan["snapshot_digest"] != now
        )  # fmt: skip
        latest.setdefault(f"{scan['tool']}:{what}", {
            "tool": scan["tool"], "what": what, "kind": scan["kind"], "status": scan["status"],
            "started_at": scan["started_at"], "code_changed_since": changed,
        })  # fmt: skip
    present = []
    listed = triage.list_findings(connection, project_id)
    reviews = {finding["id"]: finding["review"] for finding in listed}
    for finding in listed:
        if finding["state"] != "present":
            continue
        review = finding["review"]
        if review["state"] == "duplicate":
            # "The same as that one" settles nothing by itself: this finding stands exactly
            # where the one it duplicates stands, and is undecided if that one is.
            same = reviews.get(review.get("duplicate_of") or "")
            review = {**(same or {"state": "open"}), "attention": review["attention"]}
        present.append({
            "id": finding["id"], "title": finding["title"], "severity": finding["severity"],
            "path": finding["path"], "line": finding["line"], "decision": review["state"],
            "expires_on": review.get("expires_on"), "owner": review.get("owner", ""),
            "attention": list(review["attention"]),
        })  # fmt: skip
    return {
        "facts_version": FACTS_VERSION,
        "requirements": requirements,
        "designs": {
            "count": len(designs),
            "threats": sum(item["threats"] for item in designs),
            "undecided": sum(item["open_threats"] for item in designs),
            "look_again": sum(item["stale_threats"] for item in designs),
            "accepted": accepted,
            "mitigations_without_checks": unplanned,
        },
        "scans": sorted(latest.values(), key=lambda s: (s["tool"], s["what"])),
        "findings": present,
        "source_changed_at": sources.changed_at(connection, project_id),
    }


# --- evaluation ------------------------------------------------------------------------------


def _n(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def _serious(severity: str, threshold: str) -> bool:
    """At or above the threshold. A finding of unknown severity is treated as serious."""
    if threshold == "none":
        return False
    if severity == "unknown":
        return True
    return SEVERITIES.index(severity) <= SEVERITIES.index(threshold)


def _where(finding: dict[str, Any]) -> str:
    place = finding["path"] + (f":{finding['line']}" if finding["line"] else "")
    return f"{finding['severity']}: {finding['title']}" + (f" ({place})" if place else "")


def _age_days(timestamp: str, today: date) -> int:
    try:
        return (today - datetime.fromisoformat(timestamp).date()).days
    except ValueError:
        return 10**6  # a date that cannot be read is treated as very old, never as fresh


def _run_checks(
    found: dict[str, Any], policy: Policy, today: date, recorded_on: date | None
) -> dict[str, dict[str, Any]]:
    """Each check's own outcome, before exceptions are applied."""
    results: dict[str, dict[str, Any]] = {}

    def put(check: str, outcome: str, detail: str, items: list[str] | None = None) -> None:
        results[check] = {"outcome": outcome, "detail": detail, "items": (items or [])[:50]}

    if recorded_on is None:
        put("record.current", "skipped", "Read from Kotidam's own data just now.")
    else:
        age = (today - recorded_on).days
        if age > policy.record.max_age_days:
            put("record.current", "incomplete",
                f"This record was written {age} days ago; the policy allows "
                f"{policy.record.max_age_days}. Export it again.")  # fmt: skip
        elif age < 0:
            put("record.current", "incomplete", "This record is dated in the future.")
        else:
            put("record.current", "pass", f"Written {_n(age, 'day', 'days')} ago.")

    requirements = found["requirements"]
    applicable = [r for r, s in requirements.items() if s["applicability"] == "applicable"]
    by_status: dict[str, list[str]] = {"pass": [], "fail": [], "stale": [], "not_assessed": []}
    for requirement in applicable:
        by_status[requirements[requirement]["verification"]].append(requirement)
    undecided = [r for r, s in requirements.items() if s["applicability"] == "unknown"]
    if undecided:
        put("requirements.decided", "incomplete",
            f"{_n(len(undecided), 'requirement is', 'requirements are')} still to be decided.",
            undecided)  # fmt: skip
    elif not applicable:
        # Every requirement set aside is a project with nothing to check. That is how an
        # export edited by hand looks, not how a real application looks.
        put("requirements.decided", "incomplete",
            "No requirement applies to this project. Decide which ones do.")  # fmt: skip
    else:
        put("requirements.decided", "pass",
            f"{_n(len(applicable), 'requirement applies', 'requirements apply')}.")  # fmt: skip

    required = policy.requirements.required
    if not required:
        put("requirements.required", "skipped", "The policy names no required requirements.")
    else:
        wrong, missing = [], []
        for requirement in required:
            state = requirements.get(requirement)
            if state is None:
                wrong.append(f"{requirement}: not part of this project at its level")
            elif state["applicability"] == "not_applicable":
                wrong.append(f"{requirement}: excluded from this project, but the policy needs it")
            elif state["applicability"] == "unknown":
                missing.append(f"{requirement}: not yet decided whether it applies")
            elif state["verification"] == "fail":
                wrong.append(f"{requirement}: recorded as not met")
            elif state["verification"] == "stale":
                missing.append(f"{requirement}: its evidence is out of date")
            elif state["verification"] == "not_assessed":
                missing.append(f"{requirement}: no evidence recorded")
        if wrong:
            put("requirements.required", "fail",
                f"{len(wrong)} of {len(required)} required requirements are not met.",
                wrong + missing)  # fmt: skip
        elif missing:
            put("requirements.required", "incomplete",
                f"{len(missing)} of {len(required)} required requirements have no current "
                "evidence.", missing)  # fmt: skip
        else:
            put("requirements.required", "pass",
                f"All {len(required)} are recorded as met, with evidence.")  # fmt: skip

    if not policy.requirements.block_not_met:
        put(
            "requirements.not_met",
            "skipped",
            f"{len(by_status['fail'])} recorded as not met; the policy does not block on this.",
        )
    elif by_status["fail"]:
        put("requirements.not_met", "fail",
            f"{_n(len(by_status['fail']), 'requirement is', 'requirements are')} recorded as "
            "not met.", by_status["fail"])  # fmt: skip
    else:
        put("requirements.not_met", "pass", "None.")

    if by_status["stale"]:
        put("requirements.evidence_current", "incomplete",
            f"{_n(len(by_status['stale']), 'requirement has', 'requirements have')} evidence "
            "that is out of date.", by_status["stale"])  # fmt: skip
    else:
        put("requirements.evidence_current", "pass", "None.")

    waiting = len(by_status["not_assessed"])
    if not policy.requirements.require_all_assessed:
        put("requirements.assessed", "skipped",
            f"{waiting} of {len(applicable)} applicable requirements are not assessed. "
            "The policy does not ask for all of them.")  # fmt: skip
    elif waiting:
        put("requirements.assessed", "incomplete",
            f"{waiting} of {len(applicable)} applicable requirements are not assessed.",
            by_status["not_assessed"])  # fmt: skip
    else:
        put("requirements.assessed", "pass", f"All {len(applicable)} have been assessed.")

    designs = found["designs"]
    if designs["count"]:
        put("design.present", "pass", _n(designs["count"], "design", "designs") + ".")
    elif policy.threats.require_design:
        put("design.present", "incomplete", "No design has been drawn.")
    else:
        put("design.present", "skipped", "No design; the policy does not ask for one.")
    if not designs["count"]:
        put("threats.decided", "skipped", "There is no design, so there are no threats.")
        put("threats.current", "skipped", "There is no design, so there are no threats.")
    else:
        if designs["undecided"]:
            put("threats.decided", "incomplete",
                f"{_n(designs['undecided'], 'threat is', 'threats are')} waiting for a "
                "decision.")  # fmt: skip
        else:
            put(
                "threats.decided",
                "pass",
                f"All {designs['threats']} have a decision; {designs['accepted']} accepted.",
            )
        if designs["look_again"]:
            put("threats.current", "incomplete",
                f"{_n(designs['look_again'], 'decision needs', 'decisions need')} another look "
                "because the design changed.")  # fmt: skip
        else:
            put("threats.current", "pass", "None.")

    scans = found["scans"]
    if scans:
        put("scans.present", "pass", _n(len(scans), "kind of scan", "kinds of scan") + ".")
    elif policy.scans.require:
        put(
            "scans.present",
            "incomplete",
            "No scan has been run or imported. That is not the same as nothing found.",
        )
    else:
        put("scans.present", "skipped", "No scan; the policy does not ask for one.")
    if not scans:
        put("scans.finished", "skipped", "There are no scans.")
        put("scans.current", "skipped", "There are no scans.")
    else:
        unfinished = [f"{s['tool']}: {findings.STATUS_WORDS[s['status']].lower()}"
                      for s in scans if s["status"] != "success"]  # fmt: skip
        if unfinished:
            put(
                "scans.finished",
                "incomplete",
                "A scan that did not finish says nothing about the code.",
                unfinished,
            )
        else:
            put("scans.finished", "pass", "All finished.")
        old, imported = [], []
        for scan in scans:
            age = _age_days(scan["started_at"], today)
            if scan["code_changed_since"]:
                old.append(f"{scan['tool']}: the code changed after this scan")
            elif age > policy.scans.max_age_days:
                old.append(f"{scan['tool']}: {age} days old; the policy allows "
                           f"{policy.scans.max_age_days}")  # fmt: skip
            elif age < -1:
                old.append(f"{scan['tool']}: dated in the future")
            elif scan.get("kind") == "import":
                part = " (list of components)" if scan.get("what") == "inventory" else ""
                imported.append(f"{scan['tool']}{part}: imported from a file. Kotidam cannot tell "
                                "which code it looked at, or when")  # fmt: skip
        moved = found.get("source_changed_at") or ""
        notes = list(imported)
        if moved and 0 <= _age_days(moved, today) <= policy.scans.max_age_days:
            # Not a failure: folders do move. But a reader should know before trusting
            # "nothing found", because findings from the earlier folder are no longer listed.
            notes.append(f"The project was pointed at a different folder on {moved[:10]}. "
                         "Findings from the earlier folder are no longer reported")  # fmt: skip
        if old:
            put("scans.current", "incomplete", "Scan again before relying on these.", old)
        elif imported and not policy.scans.accept_imported:
            put("scans.current", "incomplete",
                "The policy does not accept results Kotidam did not produce itself.",
                imported)  # fmt: skip
        elif notes:
            put("scans.current", "pass",
                f"None older than {policy.scans.max_age_days} days (for an imported file, "
                "counted from the day of import). Worth knowing:", notes)  # fmt: skip
        else:
            put("scans.current", "pass",
                f"None older than {policy.scans.max_age_days} days.")  # fmt: skip

    threshold = policy.findings.block_severity
    listed = found["findings"]
    expired = [f for f in listed if f["decision"] == "accepted_risk" and f["expires_on"]
               and date.fromisoformat(f["expires_on"]) < today]  # fmt: skip
    expired_ids = {f["id"] for f in expired}
    serious = [f for f in listed if _serious(f["severity"], threshold)]
    unsettled = [f for f in serious
                 if f["decision"] in ("open", "needs_investigation", "confirmed")]  # fmt: skip
    if threshold == "none":
        put("findings.serious", "skipped", "The policy does not block on any severity.")
    elif unsettled:
        put("findings.serious", "fail",
            f"{_n(len(unsettled), 'finding', 'findings')} rated {threshold} or above "
            f"{'has' if len(unsettled) == 1 else 'have'} no settled decision.",
            [_where(f) for f in unsettled])  # fmt: skip
    else:
        put("findings.serious", "pass", f"None rated {threshold} or above.")

    if expired:
        put("findings.expired", "fail",
            f"{_n(len(expired), 'accepted risk has', 'accepted risks have')} run out.",
            [f"{_where(f)}, ended {f['expires_on']}" for f in expired])  # fmt: skip
    else:
        put("findings.expired", "pass", "None.")

    standing = [f for f in serious if f["decision"] == "accepted_risk"
                and f["id"] not in expired_ids]  # fmt: skip
    notes = [f"{_where(f)}, accepted by {f['owner']} until {f['expires_on']}" for f in standing]
    if threshold == "none":
        put("findings.accepted", "skipped", "The policy does not block on any severity.")
    elif not standing:
        put("findings.accepted", "pass", "None.")
    elif policy.findings.allow_accepted_risk:
        put("findings.accepted", "pass",
            f"{_n(len(standing), 'serious finding is', 'serious findings are')} accepted for "
            "now. Accepted is not fixed.", notes)  # fmt: skip
    else:
        put("findings.accepted", "fail",
            f"{_n(len(standing), 'serious finding is', 'serious findings are')} accepted, and "
            "the policy does not allow that.", notes)  # fmt: skip

    unconfirmed = [f for f in serious if f["decision"] == "mitigated"]
    if threshold == "none":
        put("findings.fix_unconfirmed", "skipped", "The policy does not block on any severity.")
    elif unconfirmed:
        put("findings.fix_unconfirmed", "incomplete",
            f"{_n(len(unconfirmed), 'fix is', 'fixes are')} recorded but the scanner still "
            "reports the finding. Scan again to confirm.",
            [_where(f) for f in unconfirmed])  # fmt: skip
    else:
        put("findings.fix_unconfirmed", "pass", "None waiting.")

    again = [f for f in listed if f["attention"] and f["id"] not in expired_ids]
    if again:
        put("findings.look_again", "incomplete",
            f"{_n(len(again), 'decision needs', 'decisions need')} another look.",
            [f"{_where(f)}: {f['attention'][0]}" for f in again])  # fmt: skip
    else:
        put("findings.look_again", "pass", "None.")
    return results


def evaluate(
    found: dict[str, Any], policy: Policy | None = None, today: date | None = None,
    recorded_on: date | None = None,
) -> dict[str, Any]:  # fmt: skip
    """Apply the policy to the facts. The same inputs always give the same result.

    ``recorded_on`` is the day the facts were written down, when they come from
    an exported record and not from the database.
    """
    policy = policy or default_policy()
    today = today or datetime.now(UTC).date()
    if found.get("facts_version") != FACTS_VERSION:
        raise PolicyError("These facts were written by a version of Kotidam this one cannot read.")
    results = _run_checks(found, policy, today, recorded_on)
    exceptions: dict[str, _Exception] = {}
    for item in policy.exceptions:
        ends = date.fromisoformat(item.expires)
        if ends > today + timedelta(days=MAX_EXCEPTION_DAYS):
            raise PolicyError(
                f"The exception for '{item.check}' ends more than a year from now. "
                "Give it a nearer date."
            )
        exceptions[item.check] = item
    checks = []
    for check, title in CHECKS.items():
        result = {"id": check, "title": title, **results[check]}
        allowed = exceptions.get(check)
        if allowed is not None and result["outcome"] in ("fail", "incomplete"):
            if date.fromisoformat(allowed.expires) < today:
                result["detail"] += f" The exception for this ended on {allowed.expires}."
            else:
                result["exception"] = {
                    "was": result["outcome"],
                    "reason": allowed.reason,
                    "owner": allowed.owner,
                    "expires": allowed.expires,
                }
                result["outcome"] = "excepted"
        result["outcome_word"] = OUTCOME_WORDS[result["outcome"]]
        checks.append(result)
    outcomes = {check["outcome"] for check in checks}
    outcome = "fail" if "fail" in outcomes else "incomplete" if "incomplete" in outcomes else "pass"
    blocking = [c for c in checks if c["outcome"] in ("fail", "incomplete")]
    excepted = [c for c in checks if c["outcome"] == "excepted"]
    if outcome == "pass":
        text = "Nothing in this record blocks a release under this policy."
        if excepted:
            text += f" {_n(len(excepted), 'check is', 'checks are')} excepted for now."
    elif outcome == "fail":
        failed = sum(c["outcome"] == "fail" for c in checks)
        text = f"{_n(failed, 'check', 'checks')} found something that blocks a release."
    else:
        text = (f"{_n(len(blocking), 'check', 'checks')} cannot be answered yet. "
                "Missing information is not a pass.")  # fmt: skip
    return {
        "outcome": outcome,
        "outcome_word": OUTCOME_WORDS[outcome],
        "exit_code": EXIT_CODES[outcome],
        "summary": text,
        "evaluated_for": today.isoformat(),
        "policy_digest": policy_digest(policy),
        "checks": checks,
        "notice": "This is a check of the record kept in Kotidam against fixed rules. It is not "
                  "a statement of compliance, and it does not prove the code is secure.",
    }  # fmt: skip


def check_project(
    connection: sqlite3.Connection, project_id: str, policy: Policy | None = None,
    today: date | None = None,
) -> dict[str, Any]:  # fmt: skip
    """Evaluate one project as it stands now."""
    return evaluate(facts(connection, project_id), policy, today)

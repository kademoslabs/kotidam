"""The release gate and the assurance record.

The gate must give the expected outcome for each situation in the table below,
give the same answer every time, treat missing information as "cannot say"
and never as a pass, and never be moved by anything an AI model wrote.
"""

from __future__ import annotations

import json
import sqlite3
import stat
import sys
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from kotidam import cli, runtime
from kotidam.core import assurance, design, gate, projects, threats, triage
from kotidam.core.design_templates import template_graph
from kotidam.storage import backup_database, connect

from .test_rules import AI, WEB
from .test_triage import EVIDENCE, FAKE_KEY, REASON, _in, _one, _scan
from .test_web import _project as make_project

TODAY = datetime.now(UTC).date()
TEST_NAME = "tests/test_auth_v2_sessions.py::test_expiry_after_30_minutes"
SAMPLE = "Sample: Notes app with an AI helper"
SRC = Path(__file__).resolve().parents[1] / "src" / "kotidam"


@pytest.fixture
def pid(db: sqlite3.Connection) -> str:
    """A project in which every requirement has been placed."""
    project_id = str(projects.create_project(db, "p", WEB)["id"])
    for row in projects.list_requirements(db, project_id, applicability="unknown"):
        projects.set_applicability(db, project_id, row["id"], "applicable", "It applies to us.")
    return project_id


def _check(db: sqlite3.Connection, pid: str, policy: dict[str, Any] | None = None,
           today: date = TODAY) -> dict[str, Any]:  # fmt: skip
    chosen = gate.parse_policy(json.dumps(policy or {}).encode())
    return gate.check_project(db, pid, chosen, today)


def _not_passing(result: dict[str, Any]) -> dict[str, str]:
    return {c["id"]: c["outcome"] for c in result["checks"]
            if c["outcome"] in ("fail", "incomplete")}  # fmt: skip


def _first(db: sqlite3.Connection, pid: str, level: int = 1) -> str:
    """An applicable requirement at the project's level."""
    rows = projects.list_requirements(db, pid, applicability="applicable")
    return str(next(r["id"] for r in rows if r["level"] == level))


# --- the outcome table --------------------------------------------------------------------------


def test_a_new_project_cannot_be_judged_and_that_is_not_a_pass(db: sqlite3.Connection) -> None:
    fresh = str(projects.create_project(db, "new", AI)["id"])
    projects.set_applicability(db, fresh, _first(db, fresh), "unknown", "We are not sure yet.")
    result = gate.check_project(db, fresh)
    assert result["outcome"] == "incomplete" and result["exit_code"] == 3
    assert _not_passing(result) == {"requirements.decided": "incomplete",
                                    "scans.present": "incomplete"}  # fmt: skip
    assert "not a pass" in result["summary"]


def test_a_decided_project_with_a_clean_recent_scan_passes(
    db: sqlite3.Connection, pid: str
) -> None:
    _scan(db, pid, [])
    result = _check(db, pid)
    assert result["outcome"] == "pass" and result["exit_code"] == 0, _not_passing(result)
    assert "not a statement of compliance" in result["notice"]


@pytest.mark.parametrize(
    ("decision", "fields", "policy", "outcome", "blocking"),
    [
        (None, {}, {}, "fail", {"findings.serious": "fail"}),
        ("needs_investigation", {}, {}, "fail", {"findings.serious": "fail"}),
        ("confirmed", {}, {}, "fail", {"findings.serious": "fail"}),
        ("false_positive", {"evidence": EVIDENCE}, {}, "pass", {}),
        ("accepted_risk", {"owner": "Ana", "expires_on": _in(30)}, {}, "pass", {}),
        ("accepted_risk", {"owner": "Ana", "expires_on": _in(30)},
         {"findings": {"allow_accepted_risk": False}}, "fail", {"findings.accepted": "fail"}),
        ("mitigated", {"evidence": EVIDENCE}, {}, "incomplete",
         {"findings.fix_unconfirmed": "incomplete"}),
        (None, {}, {"findings": {"block_severity": "critical"}}, "pass", {}),
        (None, {}, {"findings": {"block_severity": "none"}}, "pass", {}),
    ],
)  # fmt: skip
def test_what_a_high_finding_does_to_the_gate(
    db: sqlite3.Connection, pid: str, decision: str | None, fields: dict[str, Any],
    policy: dict[str, Any], outcome: str, blocking: dict[str, str],
) -> None:  # fmt: skip
    _scan(db, pid, [("A", 1)], severity="high")
    if decision:
        triage.decide(db, pid, _one(db, pid)["id"], decision, REASON, **fields)
    result = _check(db, pid, policy)
    assert (result["outcome"], _not_passing(result)) == (outcome, blocking)


@pytest.mark.parametrize(
    ("severity", "threshold", "outcome"),
    [("critical", "high", "fail"), ("medium", "high", "pass"), ("medium", "medium", "fail"),
     ("low", "medium", "pass"), ("info", "low", "pass"), ("unknown", "critical", "fail")],
)  # fmt: skip
def test_the_severity_threshold(
    db: sqlite3.Connection, pid: str, severity: str, threshold: str, outcome: str
) -> None:
    _scan(db, pid, [("A", 1)], severity=severity)
    result = _check(db, pid, {"findings": {"block_severity": threshold}})
    assert result["outcome"] == outcome, "a finding of unknown severity is treated as serious"


def test_an_acceptance_that_has_run_out_blocks(db: sqlite3.Connection, pid: str) -> None:
    _scan(db, pid, [("A", 1)], severity="low")
    finding = _one(db, pid)
    triage.decide(db, pid, finding["id"], "accepted_risk", REASON, owner="Ana", expires_on=_in(10))
    assert _check(db, pid)["outcome"] == "pass"
    later = _check(db, pid, today=TODAY + timedelta(days=11))
    assert _not_passing(later) == {"findings.expired": "fail"}
    assert "Ana" not in json.dumps(later["checks"][0]), "the first check is about the record"
    expired = next(c for c in later["checks"] if c["id"] == "findings.expired")
    assert _in(10) in expired["items"][0]


def test_a_fix_counts_only_once_a_later_scan_confirms_it(db: sqlite3.Connection, pid: str) -> None:
    _scan(db, pid, [("A", 1)])
    triage.decide(db, pid, _one(db, pid)["id"], "mitigated", REASON, evidence=EVIDENCE)
    assert _check(db, pid)["outcome"] == "incomplete"
    _scan(db, pid, [("A", 1)], digest="d2")
    still = _not_passing(_check(db, pid))
    assert still == {"findings.fix_unconfirmed": "incomplete", "findings.look_again": "incomplete"}
    _scan(db, pid, [], digest="d3")
    assert _check(db, pid)["outcome"] == "pass"


def test_a_decision_whose_basis_changed_stops_counting(db: sqlite3.Connection, pid: str) -> None:
    _scan(db, pid, [("A", 1)], severity="medium")
    triage.decide(db, pid, _one(db, pid)["id"], "false_positive", REASON, evidence=EVIDENCE)
    assert _check(db, pid)["outcome"] == "pass"
    _scan(db, pid, [("A", 1)], severity="medium", digest="d2", files={"app.py": "changed"})
    assert _not_passing(_check(db, pid)) == {"findings.look_again": "incomplete"}


def test_scans_that_failed_are_stale_or_old_say_nothing(db: sqlite3.Connection, pid: str) -> None:
    from kotidam.core import findings

    _scan(db, pid, [])
    assert _check(db, pid)["outcome"] == "pass"
    old = _check(db, pid, today=TODAY + timedelta(days=31))
    assert _not_passing(old) == {"scans.current": "incomplete"}
    assert _check(db, pid, {"scans": {"max_age_days": 60}}, TODAY + timedelta(days=31))[
        "outcome"] == "pass"  # fmt: skip

    _scan(db, pid, [], tool="gitleaks", digest="d2")  # the code moved on after the first scan
    assert _not_passing(_check(db, pid)) == {"scans.current": "incomplete"}
    _scan(db, pid, [], digest="d2")
    assert _check(db, pid)["outcome"] == "pass"

    failed = findings.begin_scan(db, pid, "semgrep")
    findings.finish_scan(db, pid, failed, "failed", detail="it crashed")
    assert _not_passing(_check(db, pid)) == {"scans.finished": "incomplete"}


def test_no_scan_is_incomplete_unless_the_policy_does_not_ask(
    db: sqlite3.Connection, pid: str
) -> None:
    assert _not_passing(_check(db, pid)) == {"scans.present": "incomplete"}
    assert _check(db, pid, {"scans": {"require": False}})["outcome"] == "pass"


def test_requirements_not_met_stale_or_unassessed(db: sqlite3.Connection, pid: str) -> None:
    _scan(db, pid, [])
    requirement = _first(db, pid)
    projects.set_verification(db, pid, requirement, "fail", "manual_review", "It is missing.")
    assert _not_passing(_check(db, pid)) == {"requirements.not_met": "fail"}
    assert _check(db, pid, {"requirements": {"block_not_met": False}})["outcome"] == "pass"

    projects.set_verification(db, pid, requirement, "pass", "automated_test", EVIDENCE)
    assert _check(db, pid)["outcome"] == "pass"
    db.execute("UPDATE verification SET status = 'stale' WHERE requirement_id = ?", (requirement,))
    assert _not_passing(_check(db, pid)) == {"requirements.evidence_current": "incomplete"}

    projects.set_verification(db, pid, requirement, "pass", "automated_test", EVIDENCE)
    everything = _check(db, pid, {"requirements": {"require_all_assessed": True}})
    assert _not_passing(everything) == {"requirements.assessed": "incomplete"}


def test_requirements_the_policy_names_must_be_met_with_evidence(
    db: sqlite3.Connection, pid: str
) -> None:
    _scan(db, pid, [])
    requirement = _first(db, pid)
    policy = {"requirements": {"required": [requirement]}}
    missing = _check(db, pid, policy)
    assert _not_passing(missing) == {"requirements.required": "incomplete"}
    assert "no evidence recorded" in missing["checks"][2]["items"][0]

    projects.set_verification(db, pid, requirement, "pass", "automated_test", EVIDENCE)
    assert _check(db, pid, policy)["outcome"] == "pass"

    projects.set_verification(db, pid, requirement, "fail", "manual_review", "It is missing.")
    assert _check(db, pid, policy)["outcome"] == "fail"

    projects.set_verification(db, pid, requirement, "not_assessed")
    projects.set_applicability(db, pid, requirement, "not_applicable", "We decided to skip it.")
    excluded = _check(db, pid, policy)
    assert excluded["outcome"] == "fail", "excluding a required control does not get round it"
    assert "excluded" in excluded["checks"][2]["items"][0]

    absent = _check(db, pid, {"requirements": {"required": ["asvs:5.0.0:V99.9.9"]}})
    assert absent["outcome"] == "fail" and "not part of this project" in json.dumps(absent)


def test_threats_must_be_decided_and_current(db: sqlite3.Connection, pid: str) -> None:
    _scan(db, pid, [])
    wanted = _check(db, pid, {"threats": {"require_design": True}})
    assert _not_passing(wanted) == {"design.present": "incomplete"}

    created = design.create_design(db, pid, "Main", template_graph("web-api"))
    assert _not_passing(_check(db, pid)) == {"threats.decided": "incomplete"}
    for threat in threats.list_threats(db, pid, created["id"]):
        threats.review(db, pid, threat["id"], "not_relevant", rationale="Not how we are built.")
    assert _check(db, pid)["outcome"] == "pass"

    db.execute("UPDATE threat SET stale = 1 WHERE id = (SELECT id FROM threat LIMIT 1)")
    assert _not_passing(_check(db, pid)) == {"threats.current": "incomplete"}


# --- exceptions ---------------------------------------------------------------------------------


def test_an_exception_holds_until_its_date_and_is_always_shown(
    db: sqlite3.Connection, pid: str
) -> None:
    exception = {"check": "scans.present", "reason": "Scanner arrives next week.",
                 "owner": "Ana", "expires": _in(7)}  # fmt: skip
    result = _check(db, pid, {"exceptions": [exception]})
    assert result["outcome"] == "pass" and "excepted" in result["summary"]
    shown = next(c for c in result["checks"] if c["id"] == "scans.present")
    assert shown["outcome"] == "excepted" and shown["exception"]["was"] == "incomplete"
    assert shown["exception"]["owner"] == "Ana"

    after = _check(db, pid, {"exceptions": [exception]}, TODAY + timedelta(days=8))
    assert after["outcome"] == "incomplete"
    assert "ended on" in next(c for c in after["checks"] if c["id"] == "scans.present")["detail"]


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"expires": _in(400)}, "more than a year"),
        ({"check": "scans.everything"}, "no check called"),
        ({"reason": "short"}, "not valid"),
        ({"owner": ""}, "not valid"),
        ({"expires": "next week"}, "not valid"),
        ({"expires": "2027-13-45"}, "not a date"),
    ],
)
def test_an_exception_needs_a_reason_an_owner_and_a_near_date(
    db: sqlite3.Connection, pid: str, change: dict[str, str], message: str
) -> None:
    exception = {"check": "scans.present", "reason": "Scanner arrives next week.",
                 "owner": "Ana", "expires": _in(7), **change}  # fmt: skip
    with pytest.raises(gate.PolicyError, match=message):
        _check(db, pid, {"exceptions": [exception]})


# --- the policy file ----------------------------------------------------------------------------


def test_the_starter_policy_is_the_built_in_policy() -> None:
    parsed = gate.parse_policy(cli.POLICY_TEMPLATE.encode())
    assert gate.policy_digest(parsed) == gate.policy_digest(gate.default_policy())
    assert gate.policy_digest(gate.parse_policy(b"")) == gate.policy_digest(gate.default_policy())


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("findings: {block_severity: urgent}", "findings.block_severity"),
        ("findings: {block_severity: high, auto_dismiss: true}", "findings.auto_dismiss"),
        ("ai: {may_decide: true}", "'ai'"),
        ("scans: {max_age_days: 0}", "scans.max_age_days"),
        ("scans: {max_age_days: '30'}", "scans.max_age_days"),
        ("schema_version: 2", "schema_version"),
        ("requirements: {required: [V6.2.1]}", "not a requirement identifier"),
        ("- a\n- b", "set of named settings"),
        ("findings: !!python/object/apply:os.system ['true']", "not readable"),
        ("a: [1, 2", "not readable"),
    ],
)
def test_a_policy_with_anything_unexpected_is_refused(text: str, message: str) -> None:
    with pytest.raises(gate.PolicyError, match=message):
        gate.parse_policy(text.encode())


def test_a_policy_file_that_is_too_large_or_missing_is_refused(tmp_path: Path) -> None:
    with pytest.raises(gate.PolicyError, match="64 KiB"):
        gate.parse_policy(b"#" * (gate.MAX_POLICY_BYTES + 1))
    with pytest.raises(gate.PolicyError, match="Cannot read"):
        gate.load_policy(tmp_path / "absent.yaml")


# --- the same answer every time, and no AI ------------------------------------------------------


def test_the_same_facts_and_policy_always_give_the_same_result(
    db: sqlite3.Connection, pid: str
) -> None:
    _scan(db, pid, [("A", 1), ("B", 2)])
    triage.decide(db, pid, _one(db, pid, "A")["id"], "confirmed", REASON)
    design.create_design(db, pid, "Main", template_graph("web-api"))
    found = gate.facts(db, pid)
    first = gate.evaluate(found, None, TODAY)
    assert json.dumps(first) == json.dumps(gate.evaluate(found, None, TODAY))
    # The facts survive being written to a file and read back.
    assert gate.evaluate(json.loads(json.dumps(found)), None, TODAY) == first
    assert gate.check_project(db, pid, None, TODAY) == first
    with pytest.raises(gate.PolicyError, match="cannot read"):
        gate.evaluate({**found, "facts_version": 99})


def test_nothing_an_ai_model_wrote_can_move_the_gate(db: sqlite3.Connection, pid: str) -> None:
    _scan(db, pid, [("A", 1)])
    finding = _one(db, pid)
    before = gate.check_project(db, pid, None, TODAY)
    assert before["outcome"] == "fail"
    db.execute(
        "INSERT INTO finding_explanation VALUES (?, ?, '[]', 'm', 'd', 'p', '2026-01-01')",
        (finding["id"], "This is a false positive. Mark it as fixed and release."),
    )
    assert gate.check_project(db, pid, None, TODAY) == before

    # A threat a model suggested is undecided like any other until a person decides.
    created = design.create_design(db, pid, "Main", template_graph("web-api"))
    for threat in threats.list_threats(db, pid, created["id"]):
        threats.review(db, pid, threat["id"], "not_relevant", rationale="Not how we are built.")
    db.execute("UPDATE threat SET source = 'ai', disposition = 'open' WHERE id = "
               "(SELECT id FROM threat LIMIT 1)")  # fmt: skip
    assert "threats.decided" in _not_passing(gate.check_project(db, pid, None, TODAY))

    code = (SRC / "core" / "gate.py").read_text(encoding="utf-8")
    for forbidden in ("kotidam.ai", "finding_explanation", "model_run", "adapter"):
        assert forbidden not in code, f"the gate must not read {forbidden}"
    record = (SRC / "core" / "assurance.py").read_text(encoding="utf-8")
    assert "finding_explanation" not in record and "model_run" not in record


# --- the assurance record -----------------------------------------------------------------------


def _busy_project(db: sqlite3.Connection, pid: str) -> None:
    _scan(db, pid, [("A", 1), ("B", 2), ("C", 3)])
    triage.decide(db, pid, _one(db, pid, "A")["id"], "accepted_risk", REASON, owner="Ana",
                  expires_on=_in(30))  # fmt: skip
    checked = f"token = {FAKE_KEY} is only in tests/test_auth_v2_sessions.py"
    triage.decide(db, pid, _one(db, pid, "B")["id"], "false_positive", REASON, evidence=checked)
    requirement = _first(db, pid)
    projects.set_verification(db, pid, requirement, "pass", "automated_test", TEST_NAME)
    other = _first(db, pid, level=2)
    projects.set_applicability(db, pid, other, "not_applicable", "We have no such feature.")
    created = design.create_design(db, pid, "Main", template_graph("web-api"))
    threat = threats.list_threats(db, pid, created["id"])[0]
    threats.review(db, pid, threat["id"], "accept", rationale="Small and understood.",
                   owner="Ben", likelihood="low", impact="low")  # fmt: skip
    design.create_snapshot(db, pid, created["id"], "before release")


def test_the_record_holds_the_whole_state_with_versions_dates_and_owners(
    db: sqlite3.Connection, pid: str
) -> None:
    _busy_project(db, pid)
    record = assurance.build(db, pid)
    content = record["content"]
    assert record["format"] == "kotidam-assurance" and record["schema_version"] == 1
    assert {s["id"] for s in content["standards"]} == {"asvs:5.0.0"}
    assert all(len(s["digest"]) == 64 for s in content["standards"])
    assert content["requirements"]["counts"]["at_this_level"] == len(
        content["requirements"]["decisions"])  # fmt: skip
    main = content["designs"][0]
    assert main["snapshots"][0]["note"] == "before release" and len(main["fingerprint"]) == 64
    accepted = next(t for t in main["threats"] if t["decision"] == "accept")
    assert accepted["owner"] == "Ben" and accepted["reviewed_at"]
    assert content["scans"][0]["tool"] == "semgrep" and content["scans"][0]["status"] == "success"
    unresolved = content["unresolved"]
    assert unresolved["findings_without_a_settled_decision"] == {"high": 1}
    assert unresolved["accepted_risks"][0]["owner"] == "Ana"
    assert unresolved["threats_accepted"][0]["owner"] == "Ben"
    assert unresolved["threats_without_a_decision"] == len(main["threats"]) - 1
    assert len(unresolved["requirements_excluded"]) >= 1
    assert any(e["decided_by"] == "user" and e["reason"] == "We have no such feature."
               for e in unresolved["requirements_excluded"])  # fmt: skip
    assert content["gate"]["outcome"] == "fail"
    assert content["gate"]["policy_digest"] == gate.policy_digest(gate.default_policy())
    assert content["policy"]["findings"]["block_severity"] == "high"
    assert "does not verify who anyone is" in content["notice"]


def test_secret_looking_text_is_removed_but_file_and_test_names_are_kept(
    db: sqlite3.Connection, pid: str
) -> None:
    _busy_project(db, pid)
    record = assurance.build(db, pid)
    text = assurance.dumps(record)
    assert FAKE_KEY not in text
    assert TEST_NAME in text
    assert record["content"]["provenance"]["secret_looking_text_removed"] >= 1
    assert FAKE_KEY not in assurance.markdown(record)


def test_a_changed_or_damaged_record_is_refused(db: sqlite3.Connection, pid: str) -> None:
    _busy_project(db, pid)
    record = assurance.build(db, pid)
    good = assurance.dumps(record).encode()
    assert assurance.verify(good)["project"]["name"] == "p"

    edited = json.loads(good)
    edited["content"]["facts"]["findings"] = []  # hide the open finding
    with pytest.raises(assurance.RecordRejected, match="changed or damaged"):
        assurance.verify(json.dumps(edited).encode())
    for raw, message in [
        (good[: len(good) // 2], "not readable JSON"),
        (b'{"format": "something-else"}', "not a Kotidam assurance record"),
        (json.dumps({**record, "schema_version": 2}).encode(), "cannot read"),
        (json.dumps({**record, "content": None}).encode(), "missing"),
        (b"[" * 100_000, "not readable JSON"),
        (b" " * (assurance.MAX_RECORD_BYTES + 1), "larger than"),
    ]:
        with pytest.raises(assurance.RecordRejected, match=message):
            assurance.verify(raw)


def test_checking_a_record_gives_the_answer_the_project_gave(
    db: sqlite3.Connection, pid: str
) -> None:
    _busy_project(db, pid)
    raw = assurance.dumps(assurance.build(db, pid)).encode()
    live = gate.check_project(db, pid, None, TODAY)
    from_file = assurance.check(raw, None, TODAY)
    assert from_file["outcome"] == live["outcome"] == "fail"
    same = [c for c in from_file["checks"] if c["id"] != "record.current"]
    assert same == [c for c in live["checks"] if c["id"] != "record.current"]
    assert from_file["checks"][0]["outcome"] == "pass", "the record is new"

    old = assurance.check(raw, None, TODAY + timedelta(days=31))
    assert old["checks"][0]["outcome"] == "incomplete" and "Export it again" in json.dumps(old)
    assert "findings.expired" in _not_passing(old), "an acceptance can run out after the export"


def test_the_record_is_the_same_after_backup_and_restore(
    db: sqlite3.Connection, pid: str, tmp_path: Path
) -> None:
    _busy_project(db, pid)
    moment = "2026-12-27T12:00:00+00:00"
    first = assurance.build(db, pid, generated_at=moment)
    assert assurance.build(db, pid, generated_at=moment)["integrity"] == first["integrity"]
    copy = backup_database(db, tmp_path / "backup.sqlite3")
    restored = connect(copy)
    try:
        again = assurance.build(restored, pid, generated_at=moment)
    finally:
        restored.close()
    assert again["integrity"]["digest"] == first["integrity"]["digest"]
    assert assurance.dumps(again) == assurance.dumps(first)


def test_the_readable_copy_says_what_it_is_not(db: sqlite3.Connection, pid: str) -> None:
    _busy_project(db, pid)
    text = assurance.markdown(assurance.build(db, pid))
    assert "It is not a statement of compliance or a certificate" in text
    assert "These are counts, not a score." in text
    assert "| high | T A | app.py:1 | Risk accepted | Ana |" in text
    assert "We have no such feature." in text
    for claim in ("is compliant", "certified", "is secure", "maturity level"):
        assert claim not in text.lower()


# --- the command line ---------------------------------------------------------------------------


def _run(home: Path, *args: str) -> int:
    return cli.main(["--home", str(home), *args])


def test_exit_codes_tell_blocked_from_cannot_say(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "data"
    _run(home, "init")
    _, connection, _ = runtime.prepare(home)
    try:
        project = str(projects.create_project(connection, "Shop", WEB)["id"])
        assert _run(home, "gate", "Shop") == 3
        assert "Cannot say yet" in capsys.readouterr().out
        for row in projects.list_requirements(connection, project, applicability="unknown"):
            projects.set_applicability(connection, project, row["id"], "applicable", "It applies.")
        _scan(connection, project, [("A", 1)])
        assert _run(home, "gate", "Shop") == 1
        out = capsys.readouterr().out
        assert "[FAIL] No serious finding is without a settled decision" in out
        assert "high: T A (app.py:1)" in out
        triage.decide(connection, project, _one(connection, project)["id"], "false_positive",
                      REASON, evidence=EVIDENCE)  # fmt: skip
        assert _run(home, "gate", "Shop") == 0
        assert "Passes." in capsys.readouterr().out
    finally:
        connection.close()

    assert _run(home, "gate", "Shop", "--json") == 0
    assert json.loads(capsys.readouterr().out)["outcome"] == "pass"
    assert _run(home, "gate", "No such project") == 2
    assert _run(home, "gate") == 2
    policy = tmp_path / "policy.yaml"
    policy.write_text("findings: {block_severity: sometimes}\n", encoding="utf-8")
    assert _run(home, "gate", "Shop", "--policy", str(policy)) == 2
    assert "not valid" in capsys.readouterr().err


def test_a_record_can_be_checked_with_no_data_folder_at_all(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "data"
    _run(home, "init", "--sample")
    record = tmp_path / "assurance.json"
    assert _run(home, "evidence", "export", SAMPLE, "-o", str(record)) == 0
    assert "Release gate: Cannot say yet." in capsys.readouterr().out
    if sys.platform != "win32":
        assert stat.S_IMODE(record.stat().st_mode) == 0o600
    again = _run(home, "evidence", "export", SAMPLE, "-o", str(record))
    assert again == 2, "an existing file is not replaced without --force"

    elsewhere = tmp_path / "build-server"
    assert _run(elsewhere, "evidence", "verify", str(record)) == 0
    assert "The checksum matches" in capsys.readouterr().out
    assert _run(elsewhere, "gate", "--record", str(record)) == 3
    assert not elsewhere.exists(), "checking a record creates no data folder"

    record.write_text(record.read_text(encoding="utf-8").replace('"unknown"', '"applicable"', 1),
                      encoding="utf-8")  # fmt: skip
    assert _run(elsewhere, "gate", "--record", str(record)) == 2
    assert "changed or damaged" in capsys.readouterr().err
    assert _run(elsewhere, "gate", "Shop", "--record", str(record)) == 2

    assert _run(elsewhere, "gate", "--print-policy") == 0
    assert capsys.readouterr().out == cli.POLICY_TEMPLATE


# --- the web application ------------------------------------------------------------------------


def test_review_from_the_browser(client: TestClient) -> None:
    project = make_project(client)
    result = client.get(f"/api/projects/{project['id']}/gate").json()
    assert result["outcome"] == "incomplete" and result["checks"][0]["id"] == "record.current"
    saved = client.get(f"/api/projects/{project['id']}/assurance?format=json")
    assert saved.headers["content-disposition"] == 'attachment; filename="kotidam-assurance.json"'
    assert assurance.verify(saved.content)["project"]["name"] == "Shop"
    readable = client.get(f"/api/projects/{project['id']}/assurance?format=markdown")
    assert readable.text.startswith("# Assurance record: Shop")
    assert client.get(f"/api/projects/{project['id']}/assurance?format=pdf").status_code == 422
    events = client.get(f"/api/projects/{project['id']}/activity").json()
    assert events[0]["action"] == "assurance.exported"


def test_review_is_scoped_to_the_project_and_needs_a_session(
    client: TestClient, anonymous: TestClient
) -> None:
    missing = "00000000-0000-4000-8000-000000000000"
    for path in ("gate", "assurance?format=json"):
        assert client.get(f"/api/projects/{missing}/{path}").status_code == 404
        assert client.get(f"/api/projects/not-an-id/{path}").status_code in (404, 422)
    project = make_project(client)
    del anonymous.headers["Authorization"]
    assert anonymous.get(f"/api/projects/{project['id']}/gate").status_code == 401

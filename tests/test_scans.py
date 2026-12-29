"""Reading scanner results, storing findings, and never calling an unfinished scan clean."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any

import pytest

from kotidam.core import audit, findings, projects, scan_formats, sources
from kotidam.core.scan_formats import ParsedFinding, ParsedScan, ScanRejected
from kotidam.runner import snapshot

from .test_rules import AI, WEB

REPO = Path(__file__).resolve().parents[1]
RECORDED = REPO / "tests" / "data" / "scans"
HOSTILE = REPO / "fixtures" / "adversarial" / "sarif"
# The documented fake value planted in the demo project, read from there rather than repeated.
FAKE_SECRET = (
    (REPO / "fixtures/demo-project/notes_api/app.py")
    .read_text(encoding="utf-8")
    .split('EXPORT_API_KEY = "')[1]
    .split('"')[0]
)


@pytest.fixture
def pid(db: sqlite3.Connection) -> str:
    return str(projects.create_project(db, "p", WEB)["id"])


def _sarif(results: list[dict[str, Any]], tool: str = "demo-scanner", **run: Any) -> bytes:
    runs = [{"tool": {"driver": {"name": tool}}, "results": results, **run}]
    document = {"version": "2.1.0", "runs": runs}
    return json.dumps(document).encode()


def _result(rule: str = "R1", path: str = "app.py", line: int = 3, **extra: Any) -> dict[str, Any]:
    place = {"artifactLocation": {"uri": path}, "region": {"startLine": line}}
    return {"ruleId": rule, "level": "error", "message": {"text": f"Problem {rule}"},
            "locations": [{"physicalLocation": place}], **extra}  # fmt: skip


def _everything_stored(db: sqlite3.Connection) -> str:
    rows = [tuple(r) for table in ("scan", "finding", "component", "audit_event")
            for r in db.execute(f"SELECT * FROM {table}")]  # noqa: S608  # fmt: skip
    return json.dumps(rows, default=str)


# --- the readers, on real scanner output -------------------------------------------------------


def test_recorded_gitleaks_output() -> None:
    parsed = scan_formats.parse((RECORDED / "gitleaks.sarif").read_bytes())
    (finding,) = parsed.findings
    assert (parsed.tool, parsed.format) == ("gitleaks", "sarif-2.1.0")
    assert (finding.kind, finding.rule_id, finding.severity) == (
        "secret",
        "generic-api-key",
        "high",
    )
    assert (finding.path, finding.line) == ("notes_api/app.py", 13)


def test_recorded_semgrep_output_matches_the_planted_weaknesses() -> None:
    parsed = scan_formats.parse((RECORDED / "semgrep.sarif").read_bytes())
    source = (
        (REPO / "fixtures/demo-project/notes_api/app.py").read_text(encoding="utf-8").splitlines()
    )
    found = {f.rule_id: f for f in parsed.findings}
    expected = {
        "kotidam.python.debug-enabled": ("debug-enabled", "CWE-489", "medium"),
        "kotidam.python.weak-password-hash": ("weak-password-hash", "CWE-328", "medium"),
        "kotidam.python.sql-string-building": ("sql-injection", "CWE-89", "high"),
        "kotidam.python.shell-command-from-input": ("command-injection", "CWE-78", "high"),
    }
    assert set(found) == set(expected)
    for rule, (marker, cwe, severity) in expected.items():
        finding = found[rule]
        assert finding.line and f"FIXTURE:{marker}" in source[finding.line - 1], rule
        assert (finding.cwe, finding.severity, finding.kind) == (cwe, severity, "code")
        assert finding.path == "notes_api/app.py"
    stored = json.dumps([vars(f) for f in parsed.findings])
    assert "FIXTURE:" not in stored and "app.config" not in stored, "code snippets are never kept"


def test_recorded_trivy_vulnerabilities_and_inventory() -> None:
    parsed = scan_formats.parse((RECORDED / "trivy-vulnerabilities.sarif").read_bytes())
    assert parsed.tool == "trivy" and len(parsed.findings) == 12
    assert all(f.kind == "dependency" and f.cve == f.rule_id for f in parsed.findings)
    assert {f.package for f in parsed.findings} == {"flask", "jinja2", "pyyaml"}
    worst = next(f for f in parsed.findings if f.cve == "CVE-2020-14343")
    assert (worst.severity, worst.package_version, worst.fixed_version) == (
        "critical",
        "5.3",
        "5.4",
    )
    assert (worst.path, worst.line) == ("requirements.txt", 3)
    several = next(f for f in parsed.findings if f.cve == "CVE-2023-30861")
    assert several.fixed_version == "2.3.2, 2.2.5"
    assert "http" not in json.dumps([vars(f) for f in parsed.findings]), "no links are kept"

    inventory = scan_formats.parse((RECORDED / "trivy-inventory.cdx.json").read_bytes())
    assert inventory.format == "cyclonedx-1.5" and inventory.findings == []
    assert [(c.name, c.version) for c in inventory.components] == [
        ("flask", "0.12.2"), ("jinja2", "2.10"), ("pyyaml", "5.3")]  # fmt: skip
    assert inventory.components[0].purl == "pkg:pypi/flask@0.12.2"


def test_cyclonedx_vulnerabilities_are_attached_to_their_component() -> None:
    document = {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"tools": [{"name": "other-tool", "version": "2.0"}]},
        "components": [
            {"bom-ref": "a", "type": "library", "name": "left-pad", "version": "1.0.0",
             "licenses": [{"license": {"id": "MIT"}}]},
            {"type": "library", "version": "1"},
        ],
        "vulnerabilities": [{"id": "CVE-2024-0001", "ratings": [{"severity": "high"}],
                             "cwes": [79], "description": "Bad thing", "affects": [{"ref": "a"}]}],
    }  # fmt: skip
    parsed = scan_formats.parse(json.dumps(document).encode())
    (finding,) = parsed.findings
    assert (finding.package, finding.package_version, finding.severity) == (
        "left-pad",
        "1.0.0",
        "high",
    )
    assert (finding.cwe, finding.cve, parsed.tool) == ("CWE-79", "CVE-2024-0001", "other-tool")
    assert parsed.components[0].licences == "MIT" and len(parsed.components) == 1
    assert "1 component(s) without a name" in parsed.notes[0]


# --- hostile and malformed files ---------------------------------------------------------------


def test_hostile_text_is_kept_as_text_and_secrets_are_removed(outbound: list[str]) -> None:
    parsed = scan_formats.parse((HOSTILE / "hostile-messages.sarif").read_bytes())
    first, second = parsed.findings
    assert first.message.startswith("<img src=x onerror="), "stored as text; the page shows text"
    assert first.line is None, "a negative line number is not a line"
    assert FAKE_SECRET not in second.message and "[removed]" in second.message
    assert "javascript:" not in json.dumps([vars(f) for f in parsed.findings]), "markdown ignored"
    assert parsed.tool == "fixture-scanner-script-alert-1-script"
    assert outbound == []


def test_addresses_and_outside_paths_are_never_followed(outbound: list[str]) -> None:
    parsed = scan_formats.parse((HOSTILE / "remote-references.sarif").read_bytes())
    assert [f.path for f in parsed.findings] == ["passwd"], "only text; the base folder is ignored"
    assert any("were not fetched" in note for note in parsed.notes)
    more = scan_formats.parse(_sarif([
        _result("A", "http://169.254.169.254/latest/meta-data/"),
        _result("B", "../../../../etc/shadow"),
        _result("C", "file:///work/src/main.py"),
        _result("D", "C:\\\\code\\\\app.py"),
    ]))  # fmt: skip
    assert [f.path for f in more.findings] == ["", "", "src/main.py", "C:\\\\code\\\\app.py"]
    assert any("address" in n for n in more.notes) and any("outside" in n for n in more.notes)
    assert outbound == []


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        ((HOSTILE / "truncated.sarif").read_bytes(), "not readable JSON"),
        (b" " * (scan_formats.MAX_SCAN_BYTES + 1), "too large"),
        (b"[1, 2]", "not a scan result"),
        (b'{"version": "2.0.0", "runs": []}', "not a SARIF 2.1.0"),
        (b'{"version": "2.1.0", "runs": []}', "no runs"),
        (b'{"version": "2.1.0", "runs": [{"results": []}]}', "does not name the tool"),
        (b'{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}}]}', "no results list"),
        (b'{"bomFormat": "CycloneDX", "specVersion": "9.0"}', "unsupported CycloneDX"),
        (b"<?xml version='1.0'?><bom/>", "not readable JSON"),
        (b'{"hello": "world"}', "not a SARIF 2.1.0 or CycloneDX"),
        (b"[" * 50_000, "not readable JSON"),
        (b"\xff\xfe\x00", "not readable JSON"),
    ],
)
def test_unreadable_files_are_refused_with_a_reason(raw: bytes, reason: str) -> None:
    with pytest.raises(ScanRejected, match=reason):
        scan_formats.parse(raw)


def test_limits_on_counts_and_mixed_tools() -> None:
    too_many = _sarif([_result(f"R{i}", line=i + 1) for i in range(scan_formats.MAX_RESULTS + 1)])
    with pytest.raises(ScanRejected, match="more than"):
        scan_formats.parse(too_many)
    mixed = {"version": "2.1.0", "runs": [
        {"tool": {"driver": {"name": "a"}}, "results": []},
        {"tool": {"driver": {"name": "b"}}, "results": []}]}  # fmt: skip
    with pytest.raises(ScanRejected, match="mixes"):
        scan_formats.parse(json.dumps(mixed).encode())
    long = scan_formats.parse(_sarif([{"ruleId": "R", "message": {"text": "word " * 5000}}]))
    assert len(long.findings[0].message) <= 600 and len(long.findings[0].title) <= 160


def test_passing_and_suppressed_results_are_left_out_and_tool_problems_noticed() -> None:
    parsed = scan_formats.parse(_sarif(
        [_result("A"), _result("B", kind="pass"), _result("C", suppressions=[{"kind": "inSource"}]),
         {"message": {"text": "no rule"}}],
        invocations=[{"executionSuccessful": False}],
    ))  # fmt: skip
    assert [f.rule_id for f in parsed.findings] == ["A"]
    assert parsed.tool_reported_problem and len(parsed.notes) == 3


# --- storing findings --------------------------------------------------------------------------


def test_importing_twice_does_not_multiply_anything(db: sqlite3.Connection, pid: str) -> None:
    raw = (RECORDED / "trivy-vulnerabilities.sarif").read_bytes()
    first = findings.import_scan(db, pid, raw)
    assert (first["status"], first["findings_count"], first["already_imported"]) == (
        "success", 12, False)  # fmt: skip
    assert "did not run this scan" in first["cautions"][0]
    again = findings.import_scan(db, pid, raw)
    assert again["already_imported"] and again["id"] == first["id"]
    reformatted = json.dumps(json.loads(raw)).encode()  # a different file with the same findings
    third = findings.import_scan(db, pid, reformatted)
    assert not third["already_imported"]
    assert len(findings.list_findings(db, pid)) == 12
    assert len(findings.list_scans(db, pid)) == 2
    assert FAKE_SECRET not in _everything_stored(db)


def test_secrets_in_an_imported_file_never_reach_storage(db: sqlite3.Connection, pid: str) -> None:
    key = "AKIA" + "ABCDEFGHIJKLMNOP"
    raw = _sarif([{
        "ruleId": "aws-key", "message": {"text": f"Found key {key} and password = hunter2secret"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "config.py"},
            "region": {"startLine": 2, "snippet": {"text": f'KEY = "{key}"'}}}}],
        "fingerprints": {"v1": key},
    }], tool="gitleaks")  # fmt: skip
    findings.import_scan(db, pid, raw)
    stored = _everything_stored(db)
    assert key not in stored and "hunter2secret" not in stored
    assert key not in json.dumps(findings.export_json(db, pid))
    assert key not in json.dumps(findings.export_sarif(db, pid))


def test_an_unfinished_scan_is_never_a_clean_result(db: sqlite3.Connection, pid: str) -> None:
    assert findings.summary(db, pid)["next_step"]["action"] == "first_scan"
    for status, detail in (("failed", "The scanner stopped with an error."),
                           ("cancelled", "You cancelled this scan.")):  # fmt: skip
        scan_id = findings.begin_scan(db, pid, "semgrep")
        assert findings.summary(db, pid)["next_step"]["action"] == "wait"
        scan = findings.finish_scan(db, pid, scan_id, status, detail=detail)
        assert not scan["conclusive"] and scan["findings_count"] == 0
        summary = findings.summary(db, pid)
        assert summary["next_step"]["action"] == "rerun" and summary["needs_attention"] == 1
        assert "says nothing about your code" in summary["next_step"]["text"]
    partial = findings.begin_scan(db, pid, "semgrep")
    findings.finish_scan(db, pid, partial, "partial", parsed=ParsedScan("sarif-2.1.0", "semgrep"),
                         detail="Only part of the folder was scanned.")  # fmt: skip
    assert findings.summary(db, pid)["next_step"]["action"] == "rerun"
    done = findings.begin_scan(db, pid, "semgrep")
    findings.finish_scan(db, pid, done, "success", parsed=ParsedScan("sarif-2.1.0", "semgrep"),
                         snapshot_digest="d1")  # fmt: skip
    clean = findings.summary(db, pid)
    assert clean["next_step"]["action"] == "none"
    assert "not proof that the code is secure" in clean["next_step"]["text"]
    with pytest.raises(ValueError, match="running"):
        findings.finish_scan(db, pid, done, "running")


def _run(db: sqlite3.Connection, pid: str, tool: str, rules: list[str], *, digest: str = "d1",
         status: str = "success", retest: bool = True) -> dict[str, Any]:  # fmt: skip
    parsed = ParsedScan("sarif-2.1.0", tool, findings=[
        ParsedFinding(tool, rule, "code", f"T {rule}", "m", "high", path="a.py", line=1)
        for rule in rules])  # fmt: skip
    scan_id = findings.begin_scan(db, pid, tool)
    return findings.finish_scan(db, pid, scan_id, status, parsed=parsed, snapshot_digest=digest,
                                retest=retest)  # fmt: skip


def test_a_finished_rerun_notices_what_is_gone_and_what_is_back(
    db: sqlite3.Connection, pid: str
) -> None:
    _run(db, pid, "semgrep", ["A", "B"])
    _run(db, pid, "gitleaks", ["S"])
    _run(db, pid, "semgrep", ["B"], digest="d2")
    states = {f["rule_id"]: f["state"] for f in findings.list_findings(db, pid)}
    assert states == {"A": "not_seen", "B": "present", "S": "present"}, "other tools untouched"
    _run(db, pid, "semgrep", [], digest="d3", status="partial")
    assert {f["rule_id"]: f["state"] for f in findings.list_findings(db, pid)}["B"] == "present", (
        "an incomplete scan proves nothing is gone"
    )
    findings.import_scan(db, pid, _sarif([], tool="semgrep"))
    assert {f["rule_id"]: f["state"] for f in findings.list_findings(db, pid)}["B"] == "present", (
        "an import proves nothing is gone"
    )
    _run(db, pid, "semgrep", ["A"], digest="d4")
    states = {f["rule_id"]: f["state"] for f in findings.list_findings(db, pid)}
    assert states["A"] == "present" and states["B"] == "not_seen"
    assert findings.summary(db, pid)["not_seen"] == 1


def test_scans_of_older_code_are_marked_out_of_date(db: sqlite3.Connection, pid: str) -> None:
    old = _run(db, pid, "gitleaks", [], digest="d1")
    assert old["conclusive"] and not old["stale"]
    _run(db, pid, "semgrep", [], digest="d2")
    by_tool = {s["tool"]: s for s in findings.list_scans(db, pid)}
    assert by_tool["gitleaks"]["stale"] and not by_tool["gitleaks"]["conclusive"]
    assert not by_tool["semgrep"]["stale"]
    assert findings.summary(db, pid)["next_step"]["action"] == "rescan"


def test_findings_point_at_requirements_but_never_decide_them(
    db: sqlite3.Connection, pid: str
) -> None:
    findings.import_scan(db, pid, (RECORDED / "semgrep.sarif").read_bytes())
    sql = next(f for f in findings.list_findings(db, pid) if f["cwe"] == "CWE-89")
    assert [r["citation"] for r in sql["suggested_requirements"]] == ["v5.0.0-1.2.4"]
    assert sql["requirements"] == []
    before = projects.get_project_requirement(db, pid, "asvs:5.0.0:V1.2.4")
    assert before["verification"] == "not_assessed", "a scan result never sets a verdict"

    projects.set_verification(db, pid, "asvs:5.0.0:V1.2.4", "pass", "manual_review", "looked")
    linked = findings.link_requirement(db, pid, sql["id"], "asvs:5.0.0:V1.2.4")
    assert [r["citation"] for r in linked["requirements"]] == ["v5.0.0-1.2.4"]
    assert linked["suggested_requirements"] == []
    after = projects.get_project_requirement(db, pid, "asvs:5.0.0:V1.2.4")
    assert after["verification"] == "stale", "met and still found cannot both be right"

    for bad in ("asvs:5.0.0:V99.9.9", "asvs:9.9.9:V1.2.4"):
        with pytest.raises(projects.NotFound):
            findings.link_requirement(db, pid, sql["id"], bad)
    with pytest.raises(projects.Invalid, match="not applying"):
        findings.link_requirement(db, pid, sql["id"], "asvs:5.0.0:V10.4.1")
    assert (
        findings.unlink_requirement(db, pid, sql["id"], "asvs:5.0.0:V1.2.4")["requirements"] == []
    )
    for kind, expected in (("secret", "v5.0.0-13.3.1"), ("dependency", "v5.0.0-15.2.1")):
        assert findings.suggested_requirements({"cwe": "", "kind": kind}) == [
            "asvs:5.0.0:" + "V" + expected.split("-")[1]]  # fmt: skip


def test_inventory_is_kept_apart_from_vulnerabilities(db: sqlite3.Connection, pid: str) -> None:
    assert findings.inventory(db, pid) == {"scan": None, "components": []}
    findings.import_scan(db, pid, (RECORDED / "trivy-inventory.cdx.json").read_bytes())
    listed = findings.inventory(db, pid)
    assert [c["name"] for c in listed["components"]] == ["flask", "jinja2", "pyyaml"]
    assert listed["scan"]["components_count"] == 3
    assert findings.list_findings(db, pid) == []


def test_scans_cannot_be_reached_through_another_project(db: sqlite3.Connection, pid: str) -> None:
    other = str(projects.create_project(db, "other", AI)["id"])
    scan = findings.import_scan(db, pid, (RECORDED / "semgrep.sarif").read_bytes())
    finding = findings.list_findings(db, pid)[0]
    for attempt in (
        lambda: findings.get_scan(db, other, scan["id"]),
        lambda: findings.delete_scan(db, other, scan["id"]),
        lambda: findings.get_finding(db, other, finding["id"]),
        lambda: findings.link_requirement(db, other, finding["id"], "asvs:5.0.0:V1.2.4"),
        lambda: findings.finish_scan(db, other, scan["id"], "failed"),
    ):
        with pytest.raises(projects.NotFound):
            attempt()
    assert findings.list_findings(db, other) == [] and findings.list_scans(db, other) == []
    assert findings.summary(db, other)["scans"] == 0


def test_deleting_scans_and_projects_removes_what_they_reported(
    db: sqlite3.Connection, pid: str
) -> None:
    first = _run(db, pid, "semgrep", ["A", "B"])
    second = _run(db, pid, "semgrep", ["B", "C"], digest="d2")
    findings.delete_scan(db, pid, first["id"])
    assert {f["rule_id"] for f in findings.list_findings(db, pid)} == {"B", "C"}
    running = findings.begin_scan(db, pid, "gitleaks")
    with pytest.raises(projects.Invalid, match="cancel"):
        findings.delete_scan(db, pid, running)
    assert findings.abandon_running(db) == 1
    assert findings.get_scan(db, pid, running)["status"] == "failed"
    findings.delete_scan(db, pid, second["id"])
    assert findings.list_findings(db, pid) == []
    _run(db, pid, "semgrep", ["Z"])
    projects.delete_project(db, pid)
    for table in ("scan", "finding", "component", "project_source"):
        assert db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0  # noqa: S608


def test_exports_carry_states_and_survive_a_round_trip(db: sqlite3.Connection, pid: str) -> None:
    for name in ("gitleaks.sarif", "semgrep.sarif", "trivy-inventory.cdx.json"):
        findings.import_scan(db, pid, (RECORDED / name).read_bytes())
    failed = findings.begin_scan(db, pid, "trivy-vulnerabilities")
    findings.finish_scan(db, pid, failed, "failed", detail="No database.")
    report = findings.export_json(db, pid)
    assert "not a statement of compliance" in report["notice"]
    assert {s["status"] for s in report["scans"]} == {"success", "failed"}
    assert len(report["findings"]) == 5 and len(report["inventory"]) == 3
    sarif = findings.export_sarif(db, pid)
    assert {run["tool"]["driver"]["name"] for run in sarif["runs"]} == {"gitleaks", "semgrep"}
    for run in sarif["runs"]:
        again = scan_formats.parse(json.dumps({"version": "2.1.0", "runs": [run]}).encode())
        original = [f for f in findings.list_findings(db, pid) if f["tool"] == again.tool]
        assert {(f.rule_id, f.path, f.line) for f in again.findings} == {
            (f["rule_id"], f["path"], f["line"]) for f in original}  # fmt: skip
    actions = [e["action"] for e in audit.events(db, pid)]
    assert actions.count("findings.exported") == 2 and "scan.finished" in actions


# --- the source folder and its private copy ------------------------------------------------------


def test_only_a_sensible_project_folder_is_accepted(
    db: sqlite3.Connection, pid: str, tmp_path: Path
) -> None:
    kotidam_home = tmp_path / "kotidam-data"
    (kotidam_home / "run").mkdir(parents=True)
    project = tmp_path / "code"
    project.mkdir()
    (project / "a.py").write_text("x = 1\n")
    for bad, reason in (
        ("", "full path"), ("relative/path", "full path"), (tmp_path.anchor, "too broad"),
        (str(Path.home()), "too broad"), (str(Path.home().parent), "too broad"),
        (str(tmp_path / "missing"), "does not exist"), (str(project / "a.py"), "not a folder"),
        (str(kotidam_home), "overlaps"), (str(kotidam_home / "run"), "overlaps"),
        (str(tmp_path), "overlaps"), ("/srv/x\x00y", "full path"),
    ):  # fmt: skip
        with pytest.raises(projects.Invalid, match=reason):
            sources.set_source(db, pid, bad, kotidam_home)
    assert sources.get_source(db, pid) is None
    link = tmp_path / "link"
    try:
        link.symlink_to(project, target_is_directory=True)
    except OSError:  # Windows without the right to create links
        link = project
    assert sources.set_source(db, pid, str(link), kotidam_home) == {"path": str(project.resolve())}
    assert sources.get_source(db, pid) == str(project.resolve())
    sources.clear_source(db, pid)
    assert sources.get_source(db, pid) is None


# The private copy is only made where scanners can run, which needs these system features.
needs_copy = pytest.mark.skipif(
    not snapshot.SUPPORTED, reason="scanners are not run on this system"
)


@needs_copy
def test_the_private_copy_leaves_out_links_history_and_large_files(tmp_path: Path) -> None:
    secret = tmp_path / "outside-secret.txt"
    secret.write_text("TOP-SECRET-OUTSIDE")
    source = tmp_path / "code"
    (source / "src").mkdir(parents=True)
    (source / ".git").mkdir()
    (source / "node_modules" / "x").mkdir(parents=True)
    (source / "src" / "app.py").write_text("print('hi')\n")
    (source / ".git" / "config").write_text("[remote]\n")
    (source / "node_modules" / "x" / "index.js").write_text("x\n")
    (source / "big.bin").write_bytes(b"0" * (snapshot.MAX_FILE_BYTES + 1))
    (source / "leak").symlink_to(secret)
    (source / "src" / "up").symlink_to(tmp_path)

    copy = tmp_path / "copy"
    copy.mkdir()
    taken = snapshot.take(source, copy)
    assert sorted(p.relative_to(copy).as_posix() for p in copy.rglob("*")) == ["src", "src/app.py"]
    assert taken.files == 1 and not taken.truncated
    assert taken.skipped == {"links": 2, "skipped_folders": 2, "large_files": 1}
    assert "TOP-SECRET-OUTSIDE" not in "".join(
        p.read_text(encoding="utf-8", errors="replace") for p in copy.rglob("*") if p.is_file()
    )
    (caution,) = taken.cautions()
    assert "2 link(s) were not followed" in caution and "larger than 5 MB" in caution
    assert (copy / "src" / "app.py").stat().st_mode & 0o777 == 0o600

    same = tmp_path / "copy2"
    same.mkdir()
    (source / "src" / "app.py").touch()
    assert snapshot.take(source, same).digest == taken.digest, "same content, same fingerprint"
    (source / "src" / "app.py").write_text("print('changed')\n")
    changed = tmp_path / "copy3"
    changed.mkdir()
    assert snapshot.take(source, changed).digest != taken.digest


@needs_copy
def test_a_folder_swapped_for_a_link_while_copying_leads_nowhere(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Between listing a folder and opening it, something replaces it with a link to a folder
    outside the project. The copy must not follow it."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "id_key").write_text("PRIVATE")
    source = tmp_path / "src"
    (source / "inner").mkdir(parents=True)
    (source / "inner" / "ok.txt").write_text("fine")
    real_open = os.open
    swapped: list[bool] = []

    def swap_then_open(name: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if name == "inner" and not swapped:  # listed and seen to be a folder; now it is opened
            swapped.append(True)
            (source / "inner").rename(tmp_path / "moved-away")
            (source / "inner").symlink_to(outside)
        return real_open(name, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", swap_then_open)
    copy = tmp_path / "copy"
    copy.mkdir()
    taken = snapshot.take(source, copy)
    assert swapped and list(copy.rglob("id_key")) == []
    assert taken.files == 0 and taken.skipped == {"unreadable": 1}


@needs_copy
def test_the_copy_stops_at_a_total_number_of_entries_and_when_cancelled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "src"
    source.mkdir()
    for n in range(5):
        (source / f"empty-{n}").mkdir()  # folders and links count too, not only files
    (source / "z.py").write_text("x = 1\n")
    monkeypatch.setattr(snapshot, "MAX_ENTRIES", 5)
    first = tmp_path / "first"
    first.mkdir()
    assert snapshot.take(source, first).truncated

    monkeypatch.setattr(snapshot, "MAX_ENTRIES", 200_000)
    cancel = threading.Event()
    cancel.set()
    second = tmp_path / "second"
    second.mkdir()
    taken = snapshot.take(source, second, cancel=cancel)
    assert taken.cancelled and taken.files == 0


def test_only_semgrep_and_what_it_needs_is_shown_not_every_installed_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from kotidam.runner import adapters

    site = tmp_path / "site-packages"

    def package(name: str, needs: list[str], files: list[str]) -> None:
        info = site / f"{name}-1.0.dist-info"
        info.mkdir(parents=True)
        requires = "".join(f"Requires-Dist: {need}\n" for need in needs)
        (info / "METADATA").write_text(
            f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n{requires}"
        )
        for file in files:
            (site / file).parent.mkdir(parents=True, exist_ok=True)
            (site / file).write_text("")
        (info / "RECORD").write_text("".join(f"{f},,\n" for f in [*files, f"{info.name}/METADATA"]))

    package("semgrep", ["Needed.Lib>=1", "optional-thing; extra == 'x'"], ["semgrep/__init__.py"])
    package("needed_lib", ["deeper"], ["needed_lib/__init__.py"])
    package("deeper", [], ["deeper.py"])
    package("optional-thing", [], ["optional_thing/__init__.py"])
    package("my-private-tool", [], ["my_private_tool/secrets.py"])
    shown = adapters._needed_by("semgrep", site)
    assert shown is not None
    assert sorted(p.name for p in shown) == [
        "deeper-1.0.dist-info", "deeper.py", "needed_lib", "needed_lib-1.0.dist-info",
        "semgrep", "semgrep-1.0.dist-info"]  # fmt: skip
    assert adapters._needed_by("not-installed", site) is None

    # A relative or empty entry in PATH would let the current folder supply the "scanner".
    # The full path is one of this system's own: "/usr/bin" is not a full path on Windows.
    full = str(tmp_path.resolve())
    monkeypatch.setenv("PATH", f".{os.pathsep}{os.pathsep}bin{os.pathsep}{full}")
    assert adapters._search_path() == full


@needs_copy
def test_a_scanner_is_not_shown_its_own_settings_files(tmp_path: Path) -> None:
    source = tmp_path / "src"
    (source / "sub").mkdir(parents=True)
    (source / "app.py").write_text("x = 1\n")
    (source / ".semgrepignore").write_text("app.py\n")
    (source / "sub" / ".semgrepignore").write_text("*\n")
    shown, kept_back = tmp_path / "shown", tmp_path / "kept-back"
    shown.mkdir()
    kept_back.mkdir()
    everything = snapshot.take(source, shown)
    without = snapshot.take(source, kept_back, hide=frozenset({".semgrepignore"}))
    assert (shown / ".semgrepignore").exists() and (shown / "sub" / ".semgrepignore").exists()
    assert sorted(p.name for p in kept_back.rglob("*") if p.is_file()) == ["app.py"]
    assert without.hidden == [".semgrepignore", "sub/.semgrepignore"] and not everything.hidden
    # Every scanner still agrees on what the code was: changing a hidden file changes this.
    assert without.digest == everything.digest
    assert without.file_digests == everything.file_digests
    assert any(".semgrepignore" in note for note in without.cautions())
    assert everything.cautions() == []


@needs_copy
def test_an_oversized_folder_is_copied_in_part_and_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "code"
    source.mkdir()
    for i in range(5):
        (source / f"f{i}.py").write_text("x\n")
    monkeypatch.setattr(snapshot, "MAX_FILES", 3)
    copy = tmp_path / "copy"
    copy.mkdir()
    taken = snapshot.take(source, copy)
    assert taken.truncated and taken.files == 3
    assert "Only part of it was scanned" in taken.cautions()[-1]


def test_the_copying_code_loads_on_a_system_without_these_features(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Windows has no O_DIRECTORY, O_NOFOLLOW or O_NONBLOCK. Loading the module there used to
    fail, and with it every command, because the server imports it."""
    import importlib

    for name in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK"):
        monkeypatch.delattr(os, name, raising=False)
    monkeypatch.setattr(os, "supports_dir_fd", set())
    try:
        reloaded = importlib.reload(snapshot)
        assert reloaded.SUPPORTED is False
    finally:
        monkeypatch.undo()
        importlib.reload(snapshot)
    assert snapshot.SUPPORTED is (os.open in os.supports_dir_fd)

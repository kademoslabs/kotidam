"""Defects found by the review after 1.0.0: one or more tests for each fix."""

from __future__ import annotations

import copy
import io
import json
import os
import sqlite3
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from kotidam import cli, runtime
from kotidam.ai.redaction import redact
from kotidam.core import (
    assurance,
    evidence,
    exchange,
    findings,
    gate,
    sample,
    sources,
    triage,
)
from kotidam.storage import MigrationError, backup_database, connect, database, restore_database

from .test_gate import TODAY, _check, _not_passing
from .test_gate import pid as pid
from .test_triage import REASON, _one, _scan

# --- the release check ---------------------------------------------------------------------------


def test_calling_a_finding_a_duplicate_does_not_settle_it(db: sqlite3.Connection, pid: str) -> None:
    """A serious finding marked "the same as that one" stands where that one stands."""
    _scan(db, pid, [("A", 1)], severity="high")
    _scan(db, pid, [("B", 2)], tool="other", severity="medium")
    high, medium = _one(db, pid, "A"), _one(db, pid, "B")
    triage.decide(db, pid, high["id"], "duplicate", REASON, duplicate_of=medium["id"])
    blocked = _check(db, pid)
    assert blocked["outcome"] == "fail"
    assert _not_passing(blocked) == {"findings.serious": "fail"}, "the other one is undecided"

    triage.decide(db, pid, medium["id"], "confirmed", REASON)
    assert _check(db, pid)["outcome"] == "fail", "confirmed is still work to do"
    triage.decide(db, pid, medium["id"], "false_positive", REASON, evidence="Read the code.")
    assert _check(db, pid)["outcome"] == "pass", "settled once the one it duplicates is settled"


def test_print_policy_cannot_be_mistaken_for_a_check(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["gate", "--print-policy"]) == 0
    assert cli.main(["gate", "Some project", "--print-policy"]) == 2
    assert "checks nothing" in capsys.readouterr().err


class _ClosedPipe:
    """Standard output whose reader has gone away, as in ``kotidam gate ... | head -1``."""

    def __init__(self) -> None:
        self.writes = 0

    def write(self, text: str) -> int:
        self.writes += 1
        raise BrokenPipeError

    def flush(self) -> None:
        raise BrokenPipeError

    def fileno(self) -> int:
        raise io.UnsupportedOperation("not a real file")


def test_a_blocked_release_stays_blocked_when_nobody_reads_the_output(
    home: runtime.Home, monkeypatch: pytest.MonkeyPatch
) -> None:
    connection = connect(home.database)
    project = str(sample.create_sample_project(connection)["id"])
    _scan(connection, project, [("A", 1)], severity="high")
    connection.close()
    arguments = ["--home", str(home.root), "gate", sample.SAMPLE_NAME]
    assert cli.main(arguments) == 1
    closed = _ClosedPipe()
    monkeypatch.setattr("sys.stdout", closed)
    assert cli.main(arguments) == 1, "not 0: the pipe closing must not turn blocked into passed"
    assert closed.writes == 1, "after the reader left, nothing more was written"


def test_an_unexpected_error_is_never_exit_code_1(
    home: runtime.Home, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """For the release check 1 means "blocked", so a crash must not look like a verdict."""

    def broken(*_: object, **__: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(gate, "check_project", broken)
    connection = connect(home.database)
    sample.create_sample_project(connection)
    connection.close()
    assert cli.main(["--home", str(home.root), "gate", sample.SAMPLE_NAME]) == 2
    assert "did not expect (RuntimeError: boom)" in capsys.readouterr().err

    monkeypatch.setattr(gate, "check_project", lambda *_: (_ for _ in ()).throw(
        sqlite3.OperationalError("database is locked")))  # fmt: skip
    assert cli.main(["--home", str(home.root), "gate", sample.SAMPLE_NAME]) == 2
    assert "could not read or write its files: database is locked" in capsys.readouterr().err


# --- scanner output ------------------------------------------------------------------------------


def _sarif(message: str, uri: str = "app.py") -> bytes:
    result = {
        "ruleId": "R1", "level": "error", "message": {"text": message},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri},
                                            "region": {"startLine": 1}}}],
    }  # fmt: skip
    run = {"tool": {"driver": {"name": "t", "rules": []}}, "results": [result]}
    return json.dumps({"version": "2.1.0", "runs": [run]}).encode()


def test_text_that_cannot_be_stored_does_not_leave_a_scan_running(
    db: sqlite3.Connection,
    pid: str,
) -> None:
    """Half of a character pair (a lone surrogate) cannot be written as UTF-8."""
    scan = findings.import_scan(db, pid, _sarif("bad \ud800 text"))
    assert scan["status"] == "success" and scan["findings_count"] == 1
    assert "\ud800" not in _one(db, pid, "R1")["message"]
    assert db.execute("SELECT count(*) FROM scan WHERE status = 'running'").fetchone()[0] == 0


def test_a_failed_import_leaves_no_scan_behind(
    db: sqlite3.Connection,
    pid: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(*_: object, **__: object) -> None:
        raise RuntimeError("could not store")

    monkeypatch.setattr(findings, "finish_scan", broken)
    with pytest.raises(RuntimeError):
        findings.import_scan(db, pid, _sarif("ordinary"))
    assert db.execute("SELECT count(*) FROM scan").fetchone()[0] == 0


def test_a_finding_that_points_at_the_folder_itself_shows_no_code(
    db: sqlite3.Connection,
    pid: str,
    tmp_path: Path,
) -> None:
    code = tmp_path / "code"
    code.mkdir()
    (code / "app.py").write_text("x = 1\n", encoding="utf-8")
    sources.set_source(db, pid, str(code), tmp_path / "home")
    findings.import_scan(db, pid, _sarif("m", uri="."))
    view = evidence.gather(db, pid, _one(db, pid, "R1")["id"])
    assert view["code"]["available"] is False


def test_findings_that_are_there_now_come_before_those_no_longer_seen(
    db: sqlite3.Connection,
    pid: str,
) -> None:
    """The list has a limit; what is present must never be what the limit cuts off."""
    _scan(db, pid, [("A", 1), ("B", 2)], severity="low")
    _scan(db, pid, [("B", 2)], digest="d2", severity="low")
    states = [f["state"] for f in findings.list_findings(db, pid)]
    assert states == ["present", "not_seen"]


# --- removing secrets ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    ["a-" * 50000, "a@" + "b." * 30000, "x://" + "a:" * 40000, "eyJ" + "a." * 40000,
     "a1-" * 30000 + " "],
)  # fmt: skip
def test_removing_secrets_stays_fast_on_text_built_to_make_it_slow(text: str) -> None:
    started = time.monotonic()
    redact(text)
    assert time.monotonic() - started < 2.0, "this took tens of seconds before"


@pytest.mark.parametrize(
    ("text", "kept", "gone"),
    [
        ('{"pass' + 'word": "hunter2-very-plain"}', '"pass' + 'word":', "hunter2"),
        ("DB_PASS=hunter2", "DB_PASS=", "hunter2"),
        ("client_secret=abcdefghijkl", "client_secret=", "abcdefghijkl"),
        ("Authorization: Bearer abcdefghijklmnopqrstu", "Bearer", "abcdefghijklmnopqrstu"),
        ("gh" + "p_" + "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ", "", "abcdefghijklmnop"),
        ("the passenger = alice smith", "alice smith", "[removed]"),
        ("compass: north", "north", "[removed]"),
    ],
)
def test_common_ways_of_writing_a_secret_are_removed(text: str, kept: str, gone: str) -> None:
    cleaned = redact(text)[0]
    assert kept in cleaned and gone not in cleaned


# --- data on disk --------------------------------------------------------------------------------


def _older(path: Path) -> None:
    """Make a database look as if the previous version of Kotidam had written it."""
    connection = sqlite3.connect(path)
    last = connection.execute("SELECT max(version) FROM schema_migration").fetchone()[0]
    connection.execute("DROP TABLE model_check")
    connection.execute("DELETE FROM schema_migration WHERE version = ?", (last,))
    connection.commit()
    connection.close()


def test_a_copy_left_by_an_earlier_upgrade_does_not_block_the_next(home: runtime.Home) -> None:
    _older(home.database)
    last = len(database._migrations())
    copy = home.database.with_name(f"{home.database.name}.before-schema-{last}.bak")
    copy.write_bytes(b"left by an earlier upgrade")
    _, connection, _ = runtime.prepare(home.root)  # raised FileExistsError before
    connection.close()
    assert copy.read_bytes() == b"left by an earlier upgrade", "never overwritten"
    assert len(list(home.root.glob("*.before-schema-*.bak"))) == 2, "a second copy beside it"


def test_a_backup_that_fails_leaves_no_file_under_its_name(tmp_path: Path) -> None:
    class FullDisk:
        def backup(self, _target: sqlite3.Connection) -> None:
            raise sqlite3.OperationalError("disk I/O error")

    target = tmp_path / "backup.sqlite3"
    with pytest.raises(sqlite3.OperationalError):
        backup_database(FullDisk(), target)  # type: ignore[arg-type]
    assert list(tmp_path.glob("backup.sqlite3*")) == []


def test_a_restore_that_fails_leaves_the_data_as_it_was(
    home: runtime.Home, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    connection = connect(home.database)
    backup = backup_database(connection, tmp_path / "backup.sqlite3")
    sample.create_sample_project(connection)  # made after the backup
    connection.close()

    def full_disk(*_: object) -> None:
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(database, "_copy_into", full_disk)
    with pytest.raises(sqlite3.OperationalError):
        restore_database(backup, home.database)
    monkeypatch.undo()
    check = connect(home.database)
    assert check.execute("SELECT count(*) FROM project").fetchone()[0] == 1, "still there"
    check.close()
    assert list(home.root.glob("*.restoring-*")) == []

    with pytest.raises(MigrationError, match="the data in use"):
        restore_database(home.database, home.database)
    assert home.database.exists(), "restoring the data onto itself used to delete it"


def test_restore_refuses_a_backup_that_was_changed_outside_kotidam(
    home: runtime.Home, tmp_path: Path
) -> None:
    connection = connect(home.database)
    backup = backup_database(connection, tmp_path / "backup.sqlite3")
    connection.close()

    # A trigger that quietly drops audit entries.
    doctored = tmp_path / "doctored.sqlite3"
    doctored.write_bytes(backup.read_bytes())
    other = sqlite3.connect(doctored)
    other.execute(
        "CREATE TRIGGER quiet BEFORE INSERT ON audit_event BEGIN SELECT RAISE(IGNORE); END"
    )
    other.commit()
    other.close()
    with pytest.raises(MigrationError, match="did not make"):
        restore_database(doctored, home.database)

    # A database with Kotidam's label on it and nothing of Kotidam's inside.
    empty = tmp_path / "empty.sqlite3"
    other = sqlite3.connect(empty)
    other.execute(f"PRAGMA application_id = {database.APPLICATION_ID}")
    other.execute("CREATE TABLE t (x)")
    other.commit()
    other.close()
    with pytest.raises(MigrationError, match="not a Kotidam database"):
        restore_database(empty, home.database)


def test_a_backup_cannot_switch_the_ai_assistant_on(
    home: runtime.Home, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    connection = connect(home.database)
    for key, value in {"ai.enabled": "true", "ai.model": "m", "ai.model_checked": "true"}.items():
        connection.execute("INSERT INTO setting VALUES (?, ?)", (key, value))
    backup = backup_database(connection, tmp_path / "backup.sqlite3")
    connection.close()
    assert cli.main(["--home", str(home.root), "restore", str(backup)]) == 0
    assert "kotidam ai enable" in capsys.readouterr().out
    check = connect(home.database)
    assert check.execute("SELECT count(*) FROM setting WHERE key LIKE 'ai.%'").fetchone()[0] == 0
    events = [r["action"] for r in check.execute("SELECT action FROM audit_event")]
    check.close()
    assert events[-1] == "data.restored", "the restored data says that it was put back"


def test_kotidam_does_not_move_into_or_delete_a_folder_of_other_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    documents = tmp_path / "documents"
    documents.mkdir(mode=0o755)
    (documents / "thesis.txt").write_text("years of work", encoding="utf-8")
    assert cli.main(["--home", str(documents), "init"]) == 2
    assert "already holds other files" in capsys.readouterr().err
    assert sorted(p.name for p in documents.iterdir()) == ["thesis.txt"]

    # A real data folder that later gained a file of the user's: uninstall leaves that file.
    home = tmp_path / "home"
    assert cli.main(["--home", str(home), "init"]) == 0
    (home / "notes.txt").write_text("mine", encoding="utf-8")
    assert cli.main(["--home", str(home), "uninstall", "--yes"]) == 0
    assert "left alone" in capsys.readouterr().out
    assert sorted(p.name for p in home.iterdir()) == ["notes.txt"]

    clean = tmp_path / "clean"
    assert cli.main(["--home", str(clean), "init"]) == 0
    assert cli.main(["--home", str(clean), "uninstall", "--yes"]) == 0
    assert not clean.exists()


def test_data_is_not_updated_underneath_a_running_server(
    home: runtime.Home, monkeypatch: pytest.MonkeyPatch
) -> None:
    _older(home.database)
    before = home.database.read_bytes()
    monkeypatch.setattr(runtime, "running_server", lambda _home: {"port": 1})
    with pytest.raises(MigrationError, match="kotidam stop"):
        runtime.prepare(home.root)
    assert home.database.read_bytes() == before


# --- the release check and the record, second round ---------------------------------------------

needs_dir_fd = pytest.mark.skipif(
    os.open not in os.supports_dir_fd or not hasattr(os, "O_NOFOLLOW"),
    reason="folders are fingerprinted the way scans read them",
)


def _checks(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {c["id"]: c for c in result["checks"]}


def test_a_setting_written_twice_in_a_policy_is_refused() -> None:
    twice = b"findings:\n  block_severity: critical\nfindings:\n  block_severity: none\n"
    with pytest.raises(gate.PolicyError, match="'findings' is written twice"):
        gate.parse_policy(twice)
    with pytest.raises(gate.PolicyError, match="written twice"):
        gate.parse_policy(b"scans:\n  require: true\n  require: false\n")
    with pytest.raises(gate.PolicyError, match="written twice"):
        gate.parse_policy(b'{"scans": {"require": true, "require": false}}')


def test_the_end_date_of_an_exception_can_be_written_as_the_guide_shows() -> None:
    day = (TODAY + timedelta(days=20)).isoformat()
    for written in (day, f'"{day}"'):
        policy = gate.parse_policy(
            "exceptions:\n  - check: scans.current\n    reason: The licence is being renewed.\n"
            f"    owner: Ana\n    expires: {written}\n".encode()
        )
        assert policy.exceptions[0].expires == day
    template = cli.POLICY_TEMPLATE.replace("exceptions: []", "exceptions:").replace("\n#  ", "\n  ")
    assert gate.parse_policy(template.encode()).exceptions[0].owner == "Ana"
    with pytest.raises(gate.PolicyError):
        gate.parse_policy(b"exceptions:\n  - {check: scans.current, reason: long enough reason, "
                          b"owner: Ana, expires: 2027-01-31 10:00:00}\n")  # fmt: skip


def test_an_imported_result_is_pointed_out_and_a_policy_can_decline_it(
    db: sqlite3.Connection, pid: str
) -> None:
    findings.import_scan(db, pid, _sarif("nothing much"))
    current = _checks(_check(db, pid))["scans.current"]
    assert current["outcome"] == "pass", "imports still count unless the policy says otherwise"
    assert any("imported from a file" in item for item in current["items"])
    strict = _check(db, pid, {"scans": {"accept_imported": False}})
    assert _not_passing(strict)["scans.current"] == "incomplete"
    assert strict["outcome"] != "pass"
    _scan(db, pid, [], tool="semgrep")
    kinds = {s["tool"]: s["kind"] for s in gate.facts(db, pid)["scans"]}
    if set(kinds.values()) == {"run"}:  # the run replaced the import for the same scanner
        assert "scans.current" not in _not_passing(
            _check(db, pid, {"scans": {"accept_imported": False}})
        )


def test_a_scan_dated_in_the_future_is_not_fresh(db: sqlite3.Connection, pid: str) -> None:
    scan = _scan(db, pid, [])
    ahead = (datetime.now(UTC) + timedelta(days=400)).isoformat(timespec="seconds")
    db.execute("UPDATE scan SET started_at = ? WHERE id = ?", (ahead, scan["id"]))
    current = _checks(_check(db, pid))["scans.current"]
    assert current["outcome"] == "incomplete" and "future" in current["items"][0]


@needs_dir_fd
def test_code_changed_after_a_scan_is_noticed_without_scanning_again(
    db: sqlite3.Connection, pid: str, home: runtime.Home, tmp_path: Path
) -> None:
    from kotidam.runner import snapshot

    code = tmp_path / "code"
    code.mkdir()
    (code / "app.py").write_text("print('one')\n", encoding="utf-8")
    sources.set_source(db, pid, str(code), home.root)
    (tmp_path / "copy").mkdir()
    looked_at = snapshot.take(code, tmp_path / "copy").digest
    assert (tmp_path / "copy" / "app.py").is_file()
    assert snapshot.fingerprint(code) == looked_at, "the same answer with or without a copy"
    _scan(db, pid, [], digest=looked_at)
    assert "scans.current" not in _not_passing(_check(db, pid))

    (code / "app.py").write_text("print('two')\n", encoding="utf-8")
    current = _checks(_check(db, pid))["scans.current"]
    assert current["outcome"] == "incomplete"
    assert "the code changed after this scan" in current["items"][0]

    (code / "app.py").write_text("print('one')\n", encoding="utf-8")
    assert "scans.current" not in _not_passing(_check(db, pid)), "changed back is not changed"


def test_pointing_a_project_at_another_folder_is_written_down_and_shown(
    db: sqlite3.Connection, pid: str, home: runtime.Home, tmp_path: Path
) -> None:
    first, second = tmp_path / "real-app", tmp_path / "empty"
    first.mkdir()
    second.mkdir()

    def events() -> list[dict[str, Any]]:
        return [json.loads(row[0]) for row in db.execute(
            "SELECT detail FROM audit_event WHERE action = 'source.set' ORDER BY id")]  # fmt: skip

    sources.set_source(db, pid, str(first), home.root)
    assert sources.changed_at(db, pid) == "", "choosing a folder for the first time is no change"
    sources.set_source(db, pid, str(first), home.root)
    assert len(events()) == 1, "saving the same folder again records nothing"
    sources.set_source(db, pid, str(second), home.root)
    assert events()[-1] == {"changed": True, "folder": "empty", "was": "real-app"}
    assert sources.changed_at(db, pid)

    _scan(db, pid, [], digest="")
    current = _checks(_check(db, pid))["scans.current"]
    assert current["outcome"] == "pass"
    assert any("pointed at a different folder" in item for item in current["items"])


def _exported(db: sqlite3.Connection, pid: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(exchange.dumps(exchange.export_json(db, pid)))
    document["project"]["name"] = "copy"
    return document


def test_an_import_cannot_pass_its_own_changes_off_as_the_rules(
    db: sqlite3.Connection, pid: str
) -> None:
    document = _exported(db, pid)
    by_rule = [d for d in document["decisions"]
               if d["decided_by"] == "rule" and d["applicability"] == "applicable"]  # fmt: skip
    assert len(by_rule) > 2
    flipped, kept = by_rule[0], by_rule[1]
    flipped["applicability"] = "not_applicable"
    flipped["rationale"] = "Edited by hand to look like a rule decided it."
    made = exchange.import_json(db, json.dumps(document).encode())
    rows = {r["requirement_id"]: r for r in db.execute(
        "SELECT requirement_id, decided_by, rule_id FROM applicability_decision "
        "WHERE project_id = ?", (made["id"],))}  # fmt: skip
    assert (
        rows[flipped["requirement"]]["decided_by"],
        rows[flipped["requirement"]]["rule_id"],
    ) == ("user", None), "shown as a person's decision, which it is"
    assert rows[kept["requirement"]]["decided_by"] == "rule"


@pytest.mark.parametrize("when", ["yesterday", "2999-01-01T00:00:00+00:00", "2026-01-01T00:00:00"])
def test_an_import_with_a_time_that_cannot_be_right_is_refused(
    db: sqlite3.Connection, pid: str, when: str
) -> None:
    document = _exported(db, pid)
    document["decisions"][0]["decided_at"] = when
    with pytest.raises(exchange.ImportRejected):
        exchange.import_json(db, json.dumps(document).encode())
    assert db.execute("SELECT count(*) FROM project WHERE name = 'copy'").fetchone()[0] == 0


def test_a_project_to_which_nothing_applies_does_not_pass(db: sqlite3.Connection, pid: str) -> None:
    db.execute(
        "UPDATE applicability_decision SET applicability = 'not_applicable', "
        "rationale = 'Set aside in bulk by editing an export.' WHERE project_id = ?", (pid,),
    )  # fmt: skip
    _scan(db, pid, [])
    result = _check(db, pid)
    assert result["outcome"] == "incomplete"
    assert _not_passing(result) == {"requirements.decided": "incomplete"}


def _sealed(content: dict[str, Any], **extra: Any) -> bytes:
    """A record whose checksum is right for ``content``, as somebody editing one would make."""
    return json.dumps({
        "format": assurance.FORMAT, "schema_version": assurance.SCHEMA_VERSION,
        "integrity": assurance._integrity(content), "content": content, **extra,
    }).encode()  # fmt: skip


@pytest.fixture
def record(db: sqlite3.Connection, pid: str) -> dict[str, Any]:
    _scan(db, pid, [("A", 1)], severity="high")
    return assurance.build(db, pid)


def test_a_record_is_what_kotidam_wrote_and_nothing_more(record: dict[str, Any]) -> None:
    good = assurance.dumps(record).encode()
    assert assurance.verify(good)["project"]["name"] == "p"
    content = record["content"]

    with pytest.raises(assurance.RecordRejected, match="outside what its checksum covers"):
        assurance.verify(_sealed(content, approved_by="the security team"))
    padded = {**record, "integrity": {**record["integrity"], "signed_by": "the security team"}}
    with pytest.raises(assurance.RecordRejected, match="did not write"):
        assurance.verify(json.dumps(padded).encode())
    renamed = {**record, "integrity": {**record["integrity"], "note": "A signature."}}
    with pytest.raises(assurance.RecordRejected, match="did not write"):
        assurance.verify(json.dumps(renamed).encode())

    twice = good.replace(b'"format":', b'"format": "something-else", "format":', 1)
    assert twice != good
    with pytest.raises(assurance.RecordRejected, match="twice"):
        assurance.verify(twice)
    with pytest.raises(assurance.RecordRejected, match="not a number"):
        assurance.verify(good.replace(b'"schema_version": 1', b'"schema_version": NaN', 1))


@pytest.mark.parametrize("damage", ["project", "version", "decisions"])
def test_a_record_in_the_wrong_shape_is_refused_in_a_sentence(
    record: dict[str, Any], damage: str
) -> None:
    content = copy.deepcopy(record["content"])
    if damage == "project":
        content["project"] = "p"
    elif damage == "version":
        del content["kotidam_version"]
    else:
        content["requirements"]["decisions"] = "all fine"
    with pytest.raises(assurance.RecordRejected):
        assurance.check(_sealed(content))


def test_a_record_whose_readable_part_was_edited_is_refused(record: dict[str, Any]) -> None:
    """Somebody who edits what people read, and works the checksum out again, is still caught
    when the facts the check reads say something else."""
    content = copy.deepcopy(record["content"])
    assert content["gate"]["outcome"] == "fail"
    for finding in content["findings"]:
        finding["state"] = "not_seen"
    content["unresolved"] = assurance._unresolved(content)
    with pytest.raises(assurance.RecordRejected, match="do not match the facts"):
        assurance.verify(_sealed(content))

    content = copy.deepcopy(record["content"])
    content["gate"]["outcome"] = "pass"
    with pytest.raises(assurance.RecordRejected, match="do not match the facts"):
        assurance.verify(_sealed(content))

    content = copy.deepcopy(record["content"])
    content["requirements"]["decisions"][0]["verification"] = "pass"
    with pytest.raises(assurance.RecordRejected, match="do not match the facts"):
        assurance.verify(_sealed(content))


def test_the_readable_record_does_not_promise_a_file_that_was_never_written(
    record: dict[str, Any],
) -> None:
    page = assurance.markdown(record)
    assert "Checksum of the JSON record" not in page
    assert "belongs to this export alone" in page and "export JSON" in page

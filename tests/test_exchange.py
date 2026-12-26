"""Search, knowledge packs, and export/import of a project's record."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from kotidam import paths
from kotidam.core import exchange, guidance, projects
from kotidam.core.search import expand, search_requirements, to_match_expression

from .test_rules import AI, WEB

REPO = Path(__file__).resolve().parents[1]


def _pack(tmp_path: Path, **changes: Any) -> Path:
    document: dict[str, Any] = {
        "format": "kotidam-guidance-pack",
        "schema_version": 1,
        "id": "team-notes",
        "version": "1.0.0",
        "title": "Team notes",
        "licence": "CC-BY-SA-4.0",
        "source": "Written for a test",
        "entries": [
            {
                "requirement": "asvs:5.0.0:V8.2.2",
                "summary": "Check who owns the record first.",
                "why": "Otherwise one customer can read another's data.",
                "how": "Filter every query by the owner of the record.",
            }
        ],
    }
    document.update(changes)
    path = tmp_path / "pack.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


# --- search ----------------------------------------------------------------------------


def test_search_finds_requirements_and_never_returns_the_appendix(db: sqlite3.Connection) -> None:
    hits = search_requirements(db, "parameterized database queries", limit=5)
    assert hits[0]["id"] == "asvs:5.0.0:V1.2.4"
    everything = search_requirements(db, "code generation model output", limit=50)
    assert everything and all(":AC." not in hit["id"] for hit in everything)


def test_everyday_words_are_expanded_with_security_terms(db: sqlite3.Connection) -> None:
    assert "session" in expand("how long can someone stay logged in")
    plain = search_requirements(db, "stop one customer reading another customer's records",
                                limit=5, synonyms=False)  # fmt: skip
    helped = search_requirements(
        db, "stop one customer reading another customer's records", limit=5
    )
    assert "asvs:5.0.0:V8.2.2" not in [h["id"] for h in plain]
    assert "V8" in {h["section_id"].split(".")[0] for h in helped}


@pytest.mark.parametrize(
    "text",
    ['"unbalanced', "password OR NOT (", "NEAR(a b)", "col:umn*", "'; DROP TABLE x; --", "*"],
)
def test_search_syntax_cannot_be_injected(db: sqlite3.Connection, text: str) -> None:
    expression = to_match_expression(text)
    assert expression is None or all(
        part.startswith('"') and part.endswith('"') for part in expression.split(" OR ")
    )
    search_requirements(db, text)
    assert db.execute("SELECT count(*) FROM requirement").fetchone()[0] == 628


def test_search_respects_project_scope(db: sqlite3.Connection) -> None:
    only_asvs = search_requirements(db, "prompt injection", standards=["asvs:5.0.0"], limit=20)
    assert all(hit["standard_id"] == "asvs:5.0.0" for hit in only_asvs)
    level_one = search_requirements(db, "password", max_level=1, limit=20)
    assert level_one and all(hit["level"] == 1 for hit in level_one)
    assert search_requirements(db, "the of and") == []


# --- knowledge packs ---------------------------------------------------------------------


def test_built_in_pack_is_valid_and_cites_only_real_requirements(db: sqlite3.Connection) -> None:
    results = guidance.import_builtin_packs(db, paths.guidance_root())
    assert [r["id"] for r in results] == ["kotidam-starter"] and results[0]["entries"] >= 20
    pack = guidance.list_packs(db)[0]
    assert pack["licence"] == "CC-BY-SA-4.0" and len(pack["digest"]) == 64
    again = guidance.import_builtin_packs(db, paths.guidance_root())
    assert again[0]["changed"] is False


def test_guidance_is_shown_beside_the_original_text_never_instead(db: sqlite3.Connection) -> None:
    guidance.import_builtin_packs(db, paths.guidance_root())
    project = projects.create_project(db, "p", WEB)
    requirement = projects.get_project_requirement(db, project["id"], "asvs:5.0.0:V8.2.2")
    assert requirement["text"].startswith("Verify that the application ensures that data-specific")
    assert requirement["guidance"][0]["licence"] == "CC-BY-SA-4.0"
    original = db.execute("SELECT text FROM requirement WHERE id = 'asvs:5.0.0:V8.2.2'").fetchone()
    assert original["text"] == requirement["text"]


def test_removing_a_pack_removes_what_came_from_it_and_it_stays_removed(
    db: sqlite3.Connection,
) -> None:
    guidance.import_builtin_packs(db, paths.guidance_root())
    assert guidance.remove_pack(db, "kotidam-starter") >= 20
    assert db.execute("SELECT count(*) FROM guidance").fetchone()[0] == 0
    assert guidance.import_builtin_packs(db, paths.guidance_root()) == []
    assert guidance.list_packs(db) == []
    with pytest.raises(guidance.PackError, match="no pack named"):
        guidance.remove_pack(db, "kotidam-starter")
    guidance.import_pack(db, paths.guidance_root() / "kotidam-starter.json")
    assert len(guidance.import_builtin_packs(db, paths.guidance_root())) == 1


def test_new_pack_version_replaces_the_old_one(db: sqlite3.Connection, tmp_path: Path) -> None:
    guidance.import_pack(db, _pack(tmp_path))
    result = guidance.import_pack(db, _pack(tmp_path, version="1.1.0"))
    assert result["changed"] and [p["version"] for p in guidance.list_packs(db)] == ["1.1.0"]
    assert db.execute("SELECT count(*) FROM guidance").fetchone()[0] == 1


@pytest.mark.parametrize(
    "changes",
    [
        {"format": "something-else"},
        {"id": "../../etc"},
        {"schema_version": 2},
        {"extra": "field"},
        {"entries": []},
        {"entries": [{"requirement": "asvs:5.0.0:V99.1.1", "summary": "x" * 20,
                      "why": "y" * 20, "how": "z" * 20}]},
        {"entries": [{"requirement": "asvs:9.9.9:V1.2.4", "summary": "x" * 20,
                      "why": "y" * 20, "how": "z" * 20}]},
        {"entries": [{"requirement": "aisvs:1.01:C10.2.6", "summary": "x" * 20,
                      "why": "y" * 20, "how": "z" * 20}]},
    ],
)  # fmt: skip
def test_bad_packs_are_refused_whole(
    db: sqlite3.Connection, tmp_path: Path, changes: dict[str, Any]
) -> None:
    with pytest.raises(guidance.PackError):
        guidance.import_pack(db, _pack(tmp_path, **changes))
    assert guidance.list_packs(db) == []


def test_oversized_or_non_json_pack_is_refused(db: sqlite3.Connection, tmp_path: Path) -> None:
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (guidance.MAX_PACK_BYTES + 1))
    junk = tmp_path / "junk.json"
    junk.write_bytes(b"\xff\xfe not json")
    for path in (big, junk):
        with pytest.raises(guidance.PackError):
            guidance.import_pack(db, path)


# --- export and import ----------------------------------------------------------------------


def _worked_project(db: sqlite3.Connection) -> str:
    pid = str(projects.create_project(db, "Notes | <b>app</b>", AI, description="d")["id"])
    projects.set_verification(db, pid, "asvs:5.0.0:V8.2.2", "pass", "automated_test", "t.py::a")
    projects.set_verification(db, pid, "aisvs:1.01:C7.1.1", "fail", "manual_review", "gap | #12")
    projects.set_applicability(
        db, pid, "asvs:5.0.0:V3.4.1", "not_applicable", "Only ever served on a private network."
    )
    return pid


def _comparable(db: sqlite3.Connection, pid: str) -> list[tuple[Any, ...]]:
    return [
        (r["id"], r["applicability"], r["rationale"], r["decided_by"], r["rule_id"],
         r["verification"], r["method"], r["evidence"])
        for r in projects.list_requirements(db, pid)
    ]  # fmt: skip


def test_export_then_import_reproduces_the_record_exactly(db: sqlite3.Connection) -> None:
    pid = _worked_project(db)
    document = exchange.export_json(db, pid)
    copy = exchange.import_json(db, exchange.dumps(document).encode("utf-8"))
    assert copy["id"] != pid
    assert _comparable(db, copy["id"]) == _comparable(db, pid)
    assert copy["profile"] == projects.get_project(db, pid)["profile"]
    second = exchange.export_json(db, copy["id"])
    for volatile in ("exported_at",):
        document.pop(volatile), second.pop(volatile)
    assert second == document


def test_export_contains_no_local_paths_or_identifiers(db: sqlite3.Connection) -> None:
    pid = _worked_project(db)
    text = exchange.dumps(exchange.export_json(db, pid)) + exchange.export_markdown(db, pid)
    assert pid not in text and str(Path.home()) not in text


def test_markdown_export_is_honest_and_escapes_user_text(db: sqlite3.Connection) -> None:
    markdown = exchange.export_markdown(db, _worked_project(db))
    assert "not a statement of compliance" in markdown
    assert "Notes \\| &lt;b&gt;app&lt;/b&gt;" in markdown and "<b>" not in markdown
    assert "gap \\| #12" in markdown
    assert "`v5.0.0-8.2.2`" in markdown and "`v1.01-C7.1.1`" in markdown
    assert "licensed CC-BY-SA-4.0" in markdown
    for line in markdown.splitlines():
        if line.startswith("| `v"):
            assert line.count(" | ") == 5, line


def test_updating_scope_never_rewrites_what_a_person_recorded(db: sqlite3.Connection) -> None:
    pid = _worked_project(db)
    before = projects.get_project_requirement(db, pid, "asvs:5.0.0:V8.2.2")
    projects.update_project(db, pid, target_level=3)
    after = projects.get_project_requirement(db, pid, "asvs:5.0.0:V8.2.2")
    assert (after["verification"], after["evidence"], after["verified_at"]) == (
        before["verification"], before["evidence"], before["verified_at"],
    )  # fmt: skip
    kept = projects.get_project_requirement(db, pid, "asvs:5.0.0:V3.4.1")
    assert kept["rationale"] == "Only ever served on a private network."


def test_import_rejects_oversize_and_adversarial_files(db: sqlite3.Connection) -> None:
    with pytest.raises(exchange.ImportRejected, match="too large"):
        exchange.import_json(db, b" " * (exchange.MAX_IMPORT_BYTES + 1))
    for name in sorted((REPO / "fixtures" / "adversarial").rglob("*")):
        if name.is_file() and name.stat().st_size < exchange.MAX_IMPORT_BYTES:
            with pytest.raises(exchange.ImportRejected):
                exchange.import_json(db, name.read_bytes())
    assert projects.list_projects(db) == []

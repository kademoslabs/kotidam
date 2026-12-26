"""Applicability rules: three synthetic profiles must produce the expected scope."""

from __future__ import annotations

import sqlite3
from collections import Counter
from pathlib import Path

import pytest
from pydantic import ValidationError

from kotidam.core import audit, projects
from kotidam.core.profile import Profile, questionnaire, suggest_level
from kotidam.core.rules import RULES, decide, standards_in_scope
from kotidam.standards import load_aisvs, load_asvs

WEB = Profile(
    browser_ui="yes", http_api="yes", sign_in="passwords", oauth="no",
    self_contained_tokens="no", file_handling="yes", graphql="no", websocket="no",
    webrtc="no", native_code="no", data_sensitivity="moderate", criticality="moderate",
    ai="none",
)  # fmt: skip
API = Profile(
    browser_ui="no", http_api="yes", sign_in="external", oauth="yes",
    self_contained_tokens="yes", file_handling="no", graphql="no", websocket="no",
    webrtc="no", native_code="no", data_sensitivity="high", criticality="high", ai="none",
)  # fmt: skip
AI = Profile(
    browser_ui="yes", http_api="yes", sign_in="passwords", oauth="no",
    self_contained_tokens="no", file_handling="no", graphql="no", websocket="yes",
    webrtc="no", native_code="no", data_sensitivity="high", criticality="moderate",
    ai="uses_ai", ai_rag="yes", ai_agents="no", ai_mcp="no", ai_training="no",
)  # fmt: skip


def _scope(db: sqlite3.Connection, profile: Profile, level: int = 2) -> dict[str, str]:
    project = projects.create_project(db, "p", profile, target_level=level)
    return {
        r["section_id"]: r["applicability"] for r in projects.list_requirements(db, project["id"])
    }


def test_every_rule_points_at_real_sections(standards_root: Path) -> None:
    sections = {
        "asvs": set(load_asvs(standards_root).section_ids()),
        "aisvs": set(load_aisvs(standards_root).section_ids()),
    }
    assert len({rule.id for rule in RULES}) == len(RULES)
    for rule in RULES:
        for prefix in rule.prefixes:
            covered = [
                s for s in sections[rule.standard]
                if s == prefix or s.startswith(prefix + ".") or prefix == "C"
            ]  # fmt: skip
            assert covered, f"{rule.id}: {prefix} covers no section"
        Profile().feature(rule.feature)  # the feature must exist


def test_prefix_matching_does_not_confuse_c1_with_c10() -> None:
    profile = Profile(ai="uses_ai", ai_training="no", ai_mcp="yes", ai_rag="yes", ai_agents="yes")
    assert decide(profile, "aisvs", "C1.1").applicability == "not_applicable"
    assert decide(profile, "aisvs", "C10.1").applicability == "applicable"
    assert decide(profile, "aisvs", "C11.1").applicability == "applicable"


def test_web_profile_scope(db: sqlite3.Connection) -> None:
    scope = _scope(db, WEB)
    assert not [s for s in scope if s.startswith("C")], "no AISVS without AI"
    for section in ("V1.2", "V2.2", "V3.4", "V4.1", "V5.2", "V6.2", "V7.2", "V8.2", "V11.5"):
        assert scope[section] == "applicable", section
    for section in ("V1.4", "V4.3", "V4.4", "V6.8", "V7.6", "V9.1", "V10.4", "V17.1"):
        assert scope[section] == "not_applicable", section
    assert "unknown" not in scope.values()


def test_api_profile_scope(db: sqlite3.Connection) -> None:
    scope = _scope(db, API, level=3)
    for section in ("V4.1", "V6.8", "V7.6", "V9.1", "V10.3", "V6.3"):
        assert scope[section] == "applicable", section
    for section in ("V3.4", "V5.2", "V6.2", "V17.1"):
        assert scope[section] == "not_applicable", section


def test_ai_profile_scope(db: sqlite3.Connection) -> None:
    scope = _scope(db, AI)
    for section in ("C2.1", "C7.1", "C8.1", "C5.2", "C12.1", "V4.4"):
        assert scope[section] == "applicable", section
    for section in ("C1.1", "C3.5", "C9.2", "C10.1"):
        assert scope[section] == "not_applicable", section


def test_not_sure_keeps_requirements_visible_as_unknown(db: sqlite3.Connection) -> None:
    scope = _scope(db, Profile())
    assert Counter(scope.values())["not_applicable"] == 0
    assert scope["V10.4"] == "unknown"
    assert scope["C9.2"] == "unknown"
    assert scope["V8.2"] == "applicable"


def test_no_sign_in_is_flagged_for_review_not_excluded(db: sqlite3.Connection) -> None:
    scope = _scope(db, WEB.model_copy(update={"sign_in": "none"}))
    assert scope["V6.3"] == "unknown"
    assert scope["V7.2"] == "unknown"
    assert scope["V6.2"] == "not_applicable"  # no passwords is a definite answer


def test_broad_no_outranks_narrow_yes() -> None:
    profile = Profile(ai="none", ai_rag="yes")
    assert profile.feature("ai_rag") == "no"
    assert standards_in_scope(profile) == ["asvs"]


def test_every_exclusion_carries_a_reason_and_a_rule(db: sqlite3.Connection) -> None:
    project = projects.create_project(db, "p", WEB, target_level=2)
    excluded = projects.list_requirements(db, project["id"], applicability="not_applicable")
    assert excluded
    for requirement in excluded:
        assert requirement["decided_by"] == "rule"
        assert requirement["rule_id"].startswith("R-")
        assert requirement["rationale"].startswith("You said")


def test_same_answers_always_give_the_same_scope(db: sqlite3.Connection) -> None:
    assert _scope(db, AI) == _scope(db, AI)


def test_level_decides_how_many_requirements_are_listed(db: sqlite3.Connection) -> None:
    counts = {}
    for level in (1, 2, 3):
        project = projects.create_project(db, f"l{level}", WEB, target_level=level)
        counts[level] = projects.summary(db, project["id"])["requirements"]
    assert counts == {1: 70, 2: 253, 3: 345}


def test_level_suggestion_explains_itself() -> None:
    assert suggest_level(WEB)[0] == 2
    assert suggest_level(API)[0] == 3
    low = WEB.model_copy(update={"data_sensitivity": "low", "criticality": "low"})
    assert suggest_level(low)[0] == 1
    level, reason = suggest_level(Profile())
    assert level == 2 and "not sure" in reason


def test_profile_rejects_unknown_fields_and_values() -> None:
    with pytest.raises(ValidationError):
        Profile(browser_ui="maybe")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        Profile(is_admin="yes")  # type: ignore[call-arg]


def test_questionnaire_covers_every_profile_field() -> None:
    asked = {q["name"] for step in questionnaire() for q in step["questions"]}
    assert asked == set(Profile.model_fields)


def test_user_exclusion_needs_a_reason(db: sqlite3.Connection) -> None:
    project = projects.create_project(db, "p", WEB)
    rid = "asvs:5.0.0:V8.2.2"
    with pytest.raises(projects.Invalid, match="say why"):
        projects.set_applicability(db, project["id"], rid, "not_applicable", "n/a")
    changed = projects.set_applicability(
        db, project["id"], rid, "not_applicable", "Single-user tool with no shared records."
    )
    assert (changed["applicability"], changed["decided_by"]) == ("not_applicable", "user")


def test_verification_needs_method_and_evidence_and_applicability(db: sqlite3.Connection) -> None:
    project = projects.create_project(db, "p", WEB)
    pid, rid = project["id"], "asvs:5.0.0:V8.2.2"
    with pytest.raises(projects.Invalid, match="how it was checked"):
        projects.set_verification(db, pid, rid, "pass")
    with pytest.raises(projects.Invalid, match="evidence"):
        projects.set_verification(db, pid, rid, "pass", "automated_test", "  ")
    with pytest.raises(projects.Invalid, match="only an applicable"):
        projects.set_verification(db, pid, "asvs:5.0.0:V10.4.1", "pass", "manual_review", "x")
    done = projects.set_verification(db, pid, rid, "pass", "automated_test", "tests/test_access.py")
    assert done["verification"] == "pass"


def test_changing_scope_makes_evidence_stale_and_keeps_user_decisions(
    db: sqlite3.Connection,
) -> None:
    project = projects.create_project(db, "p", WEB)
    pid = project["id"]
    projects.set_verification(db, pid, "asvs:5.0.0:V5.2.1", "pass", "manual_review", "review #1")
    projects.set_applicability(
        db, pid, "asvs:5.0.0:V3.4.1", "not_applicable", "Served only over loopback."
    )
    projects.update_project(db, pid, profile=WEB.model_copy(update={"file_handling": "no"}))
    after = projects.get_project_requirement(db, pid, "asvs:5.0.0:V5.2.1")
    assert (after["applicability"], after["verification"]) == ("not_applicable", "stale")
    kept = projects.get_project_requirement(db, pid, "asvs:5.0.0:V3.4.1")
    assert (kept["applicability"], kept["decided_by"]) == ("not_applicable", "user")
    assert projects.summary(db, pid)["verification_of_applicable"]["pass"] == 0


def test_turning_ai_on_later_adds_aisvs(db: sqlite3.Connection) -> None:
    project = projects.create_project(db, "p", WEB)
    assert project["standards"] == ["asvs:5.0.0"]
    updated = projects.update_project(db, project["id"], profile=AI)
    assert updated["standards"] == ["aisvs:1.01", "asvs:5.0.0"]
    assert projects.summary(db, project["id"])["requirements"] == 253 + 167


def test_projects_cannot_see_each_others_records(db: sqlite3.Connection) -> None:
    one = projects.create_project(db, "one", WEB)
    two = projects.create_project(db, "two", API, target_level=1)
    rid = "asvs:5.0.0:V8.2.3"  # level 2: in project one, not in project two
    projects.set_verification(db, one["id"], rid, "fail", "manual_review", "found a gap")
    with pytest.raises(projects.NotFound):
        projects.get_project_requirement(db, two["id"], rid)
    with pytest.raises(projects.NotFound):
        projects.set_verification(db, two["id"], rid, "pass", "manual_review", "x")
    with pytest.raises(projects.NotFound):
        projects.list_requirements(db, "no-such-project")
    assert projects.summary(db, two["id"])["verification_of_applicable"]["fail"] == 0


def test_deleting_a_project_removes_its_records_but_keeps_the_audit_trail(
    db: sqlite3.Connection,
) -> None:
    project = projects.create_project(db, "p", AI)
    pid = project["id"]
    projects.set_verification(db, pid, "asvs:5.0.0:V8.2.2", "pass", "manual_review", "ok")
    projects.delete_project(db, pid)
    for table in ("applicability_decision", "verification", "project_standard"):
        query = f"SELECT count(*) FROM {table} WHERE project_id = ?"  # noqa: S608
        assert db.execute(query, (pid,)).fetchone()[0] == 0
    actions = [e["action"] for e in audit.events(db, pid)]
    assert actions[0] == "project.deleted" and "project.created" in actions


def test_summary_gives_exactly_one_next_step(db: sqlite3.Connection) -> None:
    unsure = projects.create_project(db, "u", Profile())
    assert projects.summary(db, unsure["id"])["next_step"]["action"] == "review_unknown"
    clear = projects.create_project(db, "c", WEB)
    assert projects.summary(db, clear["id"])["next_step"]["action"] == "verify"
    projects.set_verification(db, clear["id"], "asvs:5.0.0:V8.2.2", "fail", "manual_review", "gap")
    assert projects.summary(db, clear["id"])["next_step"]["action"] == "fix_failed"


def test_hostile_text_is_stored_as_data_and_limited(db: sqlite3.Connection) -> None:
    project = projects.create_project(db, "'; DROP TABLE project; --", WEB)
    assert projects.get_project(db, project["id"])["name"] == "'; DROP TABLE project; --"
    with pytest.raises(projects.Invalid):
        projects.create_project(db, "x" * 121, WEB)
    with pytest.raises(projects.Invalid):
        projects.create_project(db, "bad\x00name", WEB)
    with pytest.raises(projects.Invalid):
        projects.set_applicability(db, project["id"], "asvs:5.0.0:V8.2.2", "unknown", "x" * 4001)

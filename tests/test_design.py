"""Designs, deterministic threat suggestions, review rules, staleness and import safety."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from kotidam.core import audit, design, design_exchange, projects, threats
from kotidam.core.design_templates import TEMPLATES, list_templates, template_graph

from .test_rules import AI, WEB

REPO = Path(__file__).resolve().parents[1]
HOSTILE = REPO / "fixtures" / "adversarial" / "designs"
GOOD_REASON = "Handled by the gateway; see the linked requirement."


@pytest.fixture
def pid(db: sqlite3.Connection) -> str:
    return str(projects.create_project(db, "p", AI)["id"])


def _design(db: sqlite3.Connection, pid: str, template: str = "web-api") -> dict[str, Any]:
    return design.create_design(db, pid, "Main", template_graph(template), source="template")


def _keys(db: sqlite3.Connection, pid: str, did: str) -> set[str]:
    return {t["key"] for t in threats.list_threats(db, pid, did)}


def _by_key(db: sqlite3.Connection, pid: str, did: str, key: str) -> dict[str, Any]:
    return next(t for t in threats.list_threats(db, pid, did) if t["key"] == key)


def _edit(db: sqlite3.Connection, pid: str, did: str, change: Any) -> dict[str, Any]:
    document = design.get_design(db, pid, did)["graph"]
    change(document)
    return design.save_design(db, pid, did, design.parse_graph(document))


def _item(document: dict[str, Any], kind: str, item_id: str) -> dict[str, Any]:
    found: dict[str, Any] = next(i for i in document[kind] if i["id"] == item_id)
    return found


# --- the rules ---------------------------------------------------------------------------


def test_every_rule_points_at_real_level_two_requirements(db: sqlite3.Connection) -> None:
    assert len({rule.id for rule in threats.RULES}) == len(threats.RULES) >= 20
    for rule in threats.RULES:
        assert rule.category in threats.CATEGORIES
        assert rule.requirements, rule.id
        for requirement_id in rule.requirements:
            row = db.execute(
                "SELECT level, removed FROM requirement WHERE id = ?", (requirement_id,)
            ).fetchone()
            assert row is not None, f"{rule.id}: {requirement_id} is not in the catalogue"
            assert not row["removed"] and row["level"] <= 2, f"{rule.id}: {requirement_id}"


EXPECTED = {
    "web-api": {
        "present": {
            "TR-INPUT:f-requests", "TR-ACCESS:f-requests", "TR-STORE-INJECTION:f-queries",
            "TR-THIRD-PARTY-DATA:f-email", "TR-FLOOD:web-app", "TR-NO-TRACE:web-app",
            "TR-DATA-AT-REST:database", "TR-DEPENDENCY:email",
            "TR-TRANSIT-INTERNAL:f-queries", "TR-TRANSIT-INTERNAL:f-results",
        },
        "absent_rules": {"TR-TRANSIT", "TR-SPOOF-USER", "TR-TENANT", "TR-AI-INJECTION"},
    },
    "multi-tenant": {
        "present": {
            "TR-TENANT:service", "TR-TENANT:worker", "TR-TENANT:database", "TR-TENANT:files",
            "TR-SPOOF-SERVICE:f-partner", "TR-THIRD-PARTY-TRUST:f-partner",
            "TR-TRANSIT-INTERNAL:f-jobs", "TR-ACCESS:f-staff", "TR-DATA-AT-REST:files",
        },
        "absent_rules": {"TR-AI-ACTIONS", "TR-SPOOF-USER"},
    },
    "ai-service": {
        "present": {
            "TR-AI-INJECTION:f-prompt", "TR-AI-INJECTION:f-retrieval", "TR-AI-OUTPUT:f-completion",
            "TR-AI-OUTPUT:f-tool", "TR-AI-DATA:f-prompt", "TR-AI-RETRIEVAL:f-retrieval",
            "TR-AI-ACTIONS:model", "TR-AI-NO-TRACE:model", "TR-AI-SUPPLY:model",
            "TR-THIRD-PARTY-DATA:f-tool", "TR-INPUT:f-question",
        },
        "absent_rules": {"TR-TENANT", "TR-SPOOF-USER"},
    },
}  # fmt: skip


@pytest.mark.parametrize("template", sorted(TEMPLATES))
def test_each_starter_design_gets_the_expected_threats(
    db: sqlite3.Connection, pid: str, template: str
) -> None:
    created = _design(db, pid, template)
    keys = _keys(db, pid, created["id"])
    missing = EXPECTED[template]["present"] - keys
    assert not missing, f"not suggested: {sorted(missing)}"
    for rule in EXPECTED[template]["absent_rules"]:
        assert not [k for k in keys if k.split(":")[0] == rule], rule
    listed = threats.list_threats(db, pid, created["id"])
    assert all(t["disposition"] == "open" and t["source"] == "rule" for t in listed)
    assert all(t["check"] and t["category_label"] and t["target_name"] for t in listed)


def test_the_same_diagram_always_gives_the_same_suggestions() -> None:
    graph = template_graph("ai-service")
    assert threats.suggestions(graph) == threats.suggestions(template_graph("ai-service"))
    assert [t["id"] for t in list_templates()] == ["web-api", "multi-tenant", "ai-service"]


def test_suggested_requirements_are_limited_to_the_project(db: sqlite3.Connection) -> None:
    no_ai = str(projects.create_project(db, "w", WEB)["id"])
    created = _design(db, no_ai, "ai-service")
    threat = _by_key(db, no_ai, created["id"], "TR-AI-INJECTION:f-prompt")
    assert threat["suggested_requirements"] == [], "this project does not use the AI standard"
    with_ai = str(projects.create_project(db, "a", AI)["id"])
    created = _design(db, with_ai, "ai-service")
    threat = _by_key(db, with_ai, created["id"], "TR-AI-INJECTION:f-prompt")
    assert {r["citation"] for r in threat["suggested_requirements"]} >= {"v1.01-C2.1.3"}


def test_risk_rubric() -> None:
    assert threats.risk_rating("high", "high") == "high"
    assert threats.risk_rating("medium", "high") == "high"
    assert threats.risk_rating("low", "high") == "medium"
    assert threats.risk_rating("medium", "medium") == "medium"
    assert threats.risk_rating("low", "medium") == "low"
    assert threats.risk_rating(None, "high") is None


# --- what the diagram does not say ----------------------------------------------------------


def test_missing_information_is_listed_not_hidden(db: sqlite3.Connection, pid: str) -> None:
    empty = design.create_design(db, pid, "Empty", design.parse_graph({"schema_version": 1}))
    assert "empty" in empty["gaps"][0]["text"]
    bare = design.parse_graph({
        "schema_version": 1,
        "elements": [{"id": "api", "type": "process", "name": "API"},
                     {"id": "db", "type": "store", "name": "DB"},
                     {"id": "bot", "type": "ai_model", "name": "Bot"}],
        "flows": [{"id": "f", "source": "api", "target": "bot", "name": "ask"}],
    })  # fmt: skip
    texts = " ".join(gap["text"] for gap in design.gaps(bare))
    for expected in ("No trust boundaries", "DB has no data flows", "whether API handles sensitive",
                     "whether API serves several", "whether Bot can take actions",
                     "whether 'ask' is encrypted", "Nothing writes to DB"):  # fmt: skip
        assert expected in texts, expected
    assert design.gaps(template_graph("multi-tenant")) != [], "the template leaves one unknown"


def test_unknown_never_suppresses_a_threat() -> None:
    document = json.loads(design.canonical(template_graph("web-api")))
    _item(document, "flows", "f-requests").update(encrypted="unknown", authenticated="unknown")
    keys = set(threats.suggestions(design.parse_graph(document)))
    assert {"TR-TRANSIT:f-requests", "TR-SPOOF-USER:f-requests"} <= keys


# --- review ------------------------------------------------------------------------------------


def test_a_review_needs_a_reason_an_owner_and_a_risk(db: sqlite3.Connection, pid: str) -> None:
    did = _design(db, pid)["id"]
    tid = _by_key(db, pid, did, "TR-INPUT:f-requests")["id"]
    with pytest.raises(projects.Invalid, match="give a reason"):
        threats.review(db, pid, tid, "not_relevant", rationale="no")
    with pytest.raises(projects.Invalid, match="who owns"):
        threats.review(db, pid, tid, "mitigate", rationale=GOOD_REASON)
    with pytest.raises(projects.Invalid, match="how likely"):
        threats.review(db, pid, tid, "accept", rationale=GOOD_REASON, owner="Ama")
    with pytest.raises(projects.Invalid):
        threats.review(db, pid, tid, "approved", rationale=GOOD_REASON)
    done = threats.review(db, pid, tid, "mitigate", rationale=GOOD_REASON, owner="Platform team",
                          likelihood="medium", impact="high")  # fmt: skip
    assert (done["disposition"], done["risk"], done["owner"]) == (
        "mitigate",
        "high",
        "Platform team",
    )
    assert done["reviewed_at"] and not done["stale"]
    reopened = threats.review(db, pid, tid, "open")
    assert (reopened["rationale"], reopened["owner"], reopened["reviewed_at"]) == ("", "", None)


def test_the_database_itself_refuses_an_unexplained_review(
    db: sqlite3.Connection, pid: str
) -> None:
    did = _design(db, pid)["id"]
    tid = _by_key(db, pid, did, "TR-INPUT:f-requests")["id"]
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("UPDATE threat SET disposition = 'accept' WHERE id = ?", (tid,))
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            "UPDATE threat SET disposition = 'mitigate', rationale = 'long enough reason' "
            "WHERE id = ?", (tid,),
        )  # fmt: skip


def test_links_resolve_to_real_requirements_in_this_project(
    db: sqlite3.Connection, pid: str
) -> None:
    did = _design(db, pid)["id"]
    tid = _by_key(db, pid, did, "TR-STORE-INJECTION:f-queries")["id"]
    linked = threats.link_requirement(db, pid, tid, "asvs:5.0.0:V1.2.4")
    assert [r["citation"] for r in linked["requirements"]] == ["v5.0.0-1.2.4"]
    assert linked["suggested_requirements"] == []
    threats.link_requirement(db, pid, tid, "asvs:5.0.0:V1.2.4")  # linking twice is harmless
    for bad in ("asvs:5.0.0:V99.9.9", "asvs:9.9.9:V1.2.4", "asvs:5.0.0:V1.2.10"):
        with pytest.raises(projects.NotFound):
            threats.link_requirement(db, pid, tid, bad)
    with pytest.raises(projects.Invalid, match="not applying"):
        threats.link_requirement(db, pid, tid, "asvs:5.0.0:V10.4.1")
    assert threats.unlink_requirement(db, pid, tid, "asvs:5.0.0:V1.2.4")["requirements"] == []


def test_a_planned_check_needs_a_method_and_expected_evidence(
    db: sqlite3.Connection, pid: str
) -> None:
    did = _design(db, pid)["id"]
    tid = _by_key(db, pid, did, "TR-STORE-INJECTION:f-queries")["id"]
    with pytest.raises(projects.Invalid):
        threats.add_task(db, pid, tid, method="hope", description="d", expected_evidence="e")
    with pytest.raises(projects.Invalid):
        threats.add_task(db, pid, tid, method="manual_review", description="d",
                         expected_evidence="  ")  # fmt: skip
    planned = threats.add_task(
        db, pid, tid, method="automated_test", description="Query builder test with hostile input",
        expected_evidence="tests/test_queries.py passing in CI",
        requirement_id="asvs:5.0.0:V1.2.4",
    )  # fmt: skip
    task = planned["tasks"][0]
    assert (task["method"], task["requirement_id"]) == ("automated_test", "asvs:5.0.0:V1.2.4")
    assert threats.summary(db, pid, did)["by_disposition"]["open"] > 0
    assert threats.delete_task(db, pid, tid, task["id"])["tasks"] == []


def test_people_can_add_threats_and_only_those_can_be_deleted(
    db: sqlite3.Connection, pid: str
) -> None:
    did = _design(db, pid)["id"]
    with pytest.raises(projects.Invalid, match="not in the diagram"):
        threats.add_threat(db, pid, did, category="tampering", title="Made-up part",
                           description="", target_kind="element", target_id="ghost")  # fmt: skip
    mine = threats.add_threat(
        db,
        pid,
        did,
        category="tampering",
        title="Admin page left open",
        description="x",
        target_kind="element",
        target_id="web-app",
    )
    assert mine["source"] == "user"
    threats.delete_threat(db, pid, mine["id"])
    suggested = _by_key(db, pid, did, "TR-FLOOD:web-app")
    with pytest.raises(projects.Invalid, match="kept for the record"):
        threats.delete_threat(db, pid, suggested["id"])


def test_summary_gives_one_next_step(db: sqlite3.Connection, pid: str) -> None:
    did = _design(db, pid)["id"]
    assert threats.summary(db, pid, did)["next_step"]["action"] == "review_open"
    for threat in threats.list_threats(db, pid, did):
        threats.review(db, pid, threat["id"], "mitigate", rationale=GOOD_REASON, owner="Team",
                       likelihood="low", impact="low")  # fmt: skip
    step = threats.summary(db, pid, did)
    assert step["next_step"]["action"] == "plan_checks" and step["mitigations_without_checks"] > 0


# --- a changed design is never silently approved --------------------------------------------------


def _reviewed(db: sqlite3.Connection, pid: str, did: str, key: str) -> str:
    tid = str(_by_key(db, pid, did, key)["id"])
    threats.review(db, pid, tid, "mitigate", rationale=GOOD_REASON, owner="Team",
                   likelihood="medium", impact="medium")  # fmt: skip
    return tid


def test_changing_a_data_flow_invalidates_its_reviews_and_linked_evidence(
    db: sqlite3.Connection, pid: str
) -> None:
    did = _design(db, pid)["id"]
    tid = _reviewed(db, pid, did, "TR-STORE-INJECTION:f-queries")
    threats.link_requirement(db, pid, tid, "asvs:5.0.0:V1.2.4")
    projects.set_verification(db, pid, "asvs:5.0.0:V1.2.4", "pass", "automated_test", "t.py")
    other = _reviewed(db, pid, did, "TR-THIRD-PARTY-DATA:f-email")

    saved = _edit(db, pid, did, lambda d: _item(d, "flows", "f-queries").update(authenticated="no"))
    assert saved["changes"]["reviews_made_stale"] >= 1
    assert saved["changes"]["evidence_made_stale"] == 1
    changed = threats.get_threat(db, pid, tid)
    assert changed["stale"] and "changed around this" in changed["stale_reason"]
    assert changed["disposition"] == "mitigate", "the old decision is kept, flagged, not erased"
    requirement = projects.get_project_requirement(db, pid, "asvs:5.0.0:V1.2.4")
    assert requirement["verification"] == "stale"
    assert not threats.get_threat(db, pid, other)["stale"], "unrelated reviews are untouched"
    assert threats.summary(db, pid, did)["next_step"]["action"] == "review_stale"

    again = threats.review(db, pid, tid, "mitigate", rationale=GOOD_REASON, owner="Team",
                           likelihood="medium", impact="medium")  # fmt: skip
    assert not again["stale"]


def test_moving_a_part_across_a_trust_boundary_invalidates_reviews(
    db: sqlite3.Connection, pid: str
) -> None:
    did = _design(db, pid)["id"]
    flow_review = _reviewed(db, pid, did, "TR-STORE-INJECTION:f-queries")
    element_review = _reviewed(db, pid, did, "TR-DATA-AT-REST:database")
    _edit(db, pid, did, lambda d: _item(d, "elements", "database").update(boundary="third-party"))
    assert threats.get_threat(db, pid, flow_review)["stale"]
    assert threats.get_threat(db, pid, element_review)["stale"]
    assert "TR-TRANSIT:f-queries" in _keys(db, pid, did), "the new exposure is suggested"
    _edit(db, pid, did, lambda d: _item(d, "elements", "database").update(boundary="ours"))
    assert not threats.get_threat(db, pid, flow_review)["stale"], "undoing the change clears it"


def test_renaming_or_moving_boxes_on_screen_changes_nothing(
    db: sqlite3.Connection, pid: str
) -> None:
    did = _design(db, pid)["id"]
    tid = _reviewed(db, pid, did, "TR-STORE-INJECTION:f-queries")
    before = design.get_design(db, pid, did)["digest"]

    def tidy(document: dict[str, Any]) -> None:
        _item(document, "elements", "database").update(name="Orders DB", x=900, y=10)
        _item(document, "flows", "f-queries").update(name="SQL", description="reads and writes")
        _item(document, "boundaries", "ours").update(name="Production")

    saved = _edit(db, pid, did, tidy)
    assert saved["digest"] == before and saved["changes"]["reviews_made_stale"] == 0
    assert not threats.get_threat(db, pid, tid)["stale"]


def test_removed_parts_withdraw_open_suggestions_but_keep_reviews(
    db: sqlite3.Connection, pid: str
) -> None:
    did = _design(db, pid)["id"]
    kept = _reviewed(db, pid, did, "TR-THIRD-PARTY-DATA:f-email")

    def remove_email(document: dict[str, Any]) -> None:
        document["flows"] = [f for f in document["flows"] if f["id"] != "f-email"]
        document["elements"] = [e for e in document["elements"] if e["id"] != "email"]

    saved = _edit(db, pid, did, remove_email)
    assert saved["changes"]["withdrawn"] >= 1
    assert "TR-DEPENDENCY:email" not in _keys(db, pid, did)
    old = threats.get_threat(db, pid, kept)
    assert old["stale"] and "removed" in old["stale_reason"]
    assert old["target_name"] == "(removed from the design)"
    with pytest.raises(projects.Invalid, match="is gone"):
        threats.review(db, pid, kept, "mitigate", rationale=GOOD_REASON, owner="T",
                       likelihood="low", impact="low")  # fmt: skip
    closed = threats.review(
        db, pid, kept, "not_relevant", rationale="The email service was removed."
    )
    assert not closed["stale"]


def test_a_fixed_design_flags_the_old_review_for_closing(db: sqlite3.Connection, pid: str) -> None:
    did = _design(db, pid, "multi-tenant")["id"]
    tid = _reviewed(db, pid, did, "TR-TRANSIT-INTERNAL:f-jobs")
    _edit(db, pid, did, lambda d: _item(d, "flows", "f-jobs").update(encrypted="yes"))
    threat = threats.get_threat(db, pid, tid)
    assert threat["stale"]


# --- snapshots ---------------------------------------------------------------------------------


def test_snapshots_are_numbered_fixed_copies_that_can_be_compared(
    db: sqlite3.Connection, pid: str
) -> None:
    did = _design(db, pid)["id"]
    first = design.create_snapshot(db, pid, did, "before launch")
    assert first["number"] == 1

    def change(document: dict[str, Any]) -> None:
        _item(document, "flows", "f-queries").update(encrypted="yes")
        document["elements"].append({"id": "cache", "type": "store", "name": "Cache",
                                     "boundary": "ours"})  # fmt: skip
        document["flows"] = [f for f in document["flows"] if f["id"] != "f-email"]

    _edit(db, pid, did, change)
    second = design.create_snapshot(db, pid, did)
    assert second["number"] == 2 and second["digest"] != first["digest"]
    assert [s["number"] for s in design.list_snapshots(db, pid, did)] == [1, 2]
    changes = design.compare(db, pid, did, 1, 2)
    assert changes["meaning_changed"]
    assert changes["elements"]["added"] == [{"id": "cache", "name": "Cache"}]
    assert changes["flows"]["removed"] == [{"id": "f-email", "name": "Messages to send"}]
    assert changes["flows"]["changed"] == [{"id": "f-queries", "name": "Queries",
                                            "fields": ["encrypted"]}]  # fmt: skip
    assert not design.compare(db, pid, did, 2)["meaning_changed"]
    with pytest.raises(projects.NotFound):
        design.compare(db, pid, did, 7)
    actions = [e["action"] for e in audit.events(db, pid)]
    assert actions.count("design.snapshot") == 2 and "design.changed" in actions


# --- isolation and deletion -----------------------------------------------------------------------


def test_designs_and_threats_cannot_be_reached_through_another_project(
    db: sqlite3.Connection, pid: str
) -> None:
    other = str(projects.create_project(db, "other", WEB)["id"])
    did = _design(db, pid)["id"]
    tid = _by_key(db, pid, did, "TR-FLOOD:web-app")["id"]
    for attempt in (
        lambda: design.get_design(db, other, did),
        lambda: design.save_design(db, other, did, template_graph("web-api")),
        lambda: design.delete_design(db, other, did),
        lambda: design.create_snapshot(db, other, did),
        lambda: threats.list_threats(db, other, did),
        lambda: threats.get_threat(db, other, tid),
        lambda: threats.review(db, other, tid, "not_relevant", rationale=GOOD_REASON),
        lambda: threats.link_requirement(db, other, tid, "asvs:5.0.0:V1.2.4"),
        lambda: design_exchange.export_json(db, other, did),
    ):
        with pytest.raises(projects.NotFound):
            attempt()
    assert design.list_designs(db, other) == []


def test_deleting_removes_everything_derived(db: sqlite3.Connection, pid: str) -> None:
    did = _design(db, pid)["id"]
    tid = _reviewed(db, pid, did, "TR-STORE-INJECTION:f-queries")
    threats.link_requirement(db, pid, tid, "asvs:5.0.0:V1.2.4")
    threats.add_task(db, pid, tid, method="manual_review", description="d", expected_evidence="e")
    design.create_snapshot(db, pid, did)
    second = _design(db, pid, "ai-service")["id"]
    design.delete_design(db, pid, did)
    for table in ("threat", "design_snapshot"):
        query = f"SELECT count(*) FROM {table} WHERE design_id = ?"  # noqa: S608
        assert db.execute(query, (did,)).fetchone()[0] == 0
    assert db.execute("SELECT count(*) FROM verification_task").fetchone()[0] == 0
    assert db.execute("SELECT count(*) FROM threat_requirement").fetchone()[0] == 0
    assert [d["id"] for d in design.list_designs(db, pid)] == [second]
    projects.delete_project(db, pid)
    assert db.execute("SELECT count(*) FROM design").fetchone()[0] == 0
    assert db.execute("SELECT count(*) FROM threat").fetchone()[0] == 0


# --- export and import ----------------------------------------------------------------------------


@pytest.mark.parametrize("template", sorted(TEMPLATES))
def test_export_then_import_preserves_every_part_and_flow(
    db: sqlite3.Connection, pid: str, template: str
) -> None:
    did = _design(db, pid, template)["id"]
    _reviewed(db, pid, did, sorted(_keys(db, pid, did))[0])
    document = design_exchange.export_json(db, pid, did)
    raw = json.dumps(document).encode("utf-8")
    result = design_exchange.import_json(db, pid, raw)
    copy = result["design"]
    original = design.get_design(db, pid, did)
    assert copy["id"] != did and copy["graph"] == original["graph"]
    assert copy["digest"] == original["digest"] and copy["source"].startswith(
        "imported file sha256:"
    )
    assert _keys(db, pid, copy["id"]) == _keys(db, pid, did)
    assert all(t["disposition"] == "open" for t in threats.list_threats(db, pid, copy["id"])), (
        "reviews are never imported as if already made"
    )
    assert "were not imported" in result["not_imported"][0]


def test_hostile_design_files_are_refused_without_touching_the_network(
    db: sqlite3.Connection, pid: str, outbound: list[str]
) -> None:
    files = sorted(p for p in HOSTILE.iterdir() if p.suffix == ".json")
    assert len(files) >= 10
    for path in files:
        with pytest.raises(design.DesignInvalid):
            design_exchange.import_json(db, pid, path.read_bytes())
    with pytest.raises(design.DesignInvalid, match="too large"):
        design_exchange.import_json(db, pid, b" " * (design.MAX_DESIGN_BYTES + 1))
    for junk in (b"\xff\xfe", b"[]", b'"text"', b"{}"):
        with pytest.raises(design.DesignInvalid):
            design_exchange.import_json(db, pid, junk)
    assert design.list_designs(db, pid) == []
    assert outbound == []


def test_markdown_summary_is_honest_and_escapes_user_text(db: sqlite3.Connection, pid: str) -> None:
    did = _design(db, pid, "ai-service")["id"]
    _edit(db, pid, did, lambda d: _item(d, "elements", "app").update(name="Chat | <b>app</b>"))
    tid = _reviewed(db, pid, did, "TR-AI-INJECTION:f-prompt")
    threats.link_requirement(db, pid, tid, "aisvs:1.01:C2.1.3")
    threats.add_task(db, pid, tid, method="evidence_collection", description="Collect filter logs",
                     expected_evidence="Weekly report")  # fmt: skip
    markdown = design_exchange.export_markdown(db, pid, did)
    assert "Nothing here is a statement of compliance" in markdown
    assert "Chat \\| &lt;b&gt;app&lt;/b&gt;" in markdown and "<b>" not in markdown
    assert "`v1.01-C2.1.3`" in markdown and "Check (Evidence collection)" in markdown
    assert "**Will be mitigated**" in markdown and "**Not reviewed**" in markdown
    assert "## Not yet stated" in markdown


def test_diagram_limits_are_enforced() -> None:
    for bad in (
        {"schema_version": 1, "elements": [{"id": "A B", "type": "process", "name": "x"}]},
        {"schema_version": 1, "elements": [{"id": "a", "type": "process", "name": "x" * 81}]},
        {"schema_version": 1, "elements": [{"id": "a", "type": "process", "name": "x", "x": -1}]},
        {"schema_version": 1, "elements": [{"id": "a", "type": "process", "name": "x",
                                            "boundary": "nowhere"}]},
        {"schema_version": 1, "elements": [{"id": "a", "type": "process", "name": "x"}],
         "flows": [{"id": "f", "source": "a", "target": "a", "name": "loop"}]},
        {"schema_version": 3},
    ):  # fmt: skip
        with pytest.raises(design.DesignInvalid):
            design.parse_graph(bad)


def test_threats_carry_plain_language_help_for_their_requirements(
    db: sqlite3.Connection, pid: str
) -> None:
    from kotidam import paths
    from kotidam.core import guidance

    guidance.import_builtin_packs(db, paths.guidance_root())
    did = _design(db, pid)["id"]
    threat = _by_key(db, pid, did, "TR-STORE-INJECTION:f-queries")
    (suggested,) = threat["suggested_requirements"]
    assert suggested["guidance"][0]["licence"] == "CC-BY-SA-4.0"
    assert suggested["guidance"][0]["summary"] and suggested["guidance"][0]["how"]
    linked = threats.link_requirement(db, pid, threat["id"], "asvs:5.0.0:V1.2.4")
    assert linked["requirements"][0]["guidance"][0]["why"]
    flood = _by_key(db, pid, did, "TR-FLOOD:web-app")
    assert all(r["guidance"] == [] for r in flood["suggested_requirements"]), "no help written yet"


def test_a_failed_save_leaves_the_design_exactly_as_it_was(
    db: sqlite3.Connection, pid: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    did = _design(db, pid)["id"]
    before = design.get_design(db, pid, did)
    events = len(audit.events(db, pid))

    def broken(*_: object) -> dict[str, int]:
        raise RuntimeError("disk full")

    monkeypatch.setattr(threats, "sync", broken)
    changed = template_graph("multi-tenant")
    with pytest.raises(RuntimeError):
        design.save_design(db, pid, did, changed)
    with pytest.raises(RuntimeError):
        design.create_design(db, pid, "Second", changed)
    assert design.get_design(db, pid, did) == before
    assert len(design.list_designs(db, pid)) == 1
    assert len(audit.events(db, pid)) == events
    assert not db.in_transaction

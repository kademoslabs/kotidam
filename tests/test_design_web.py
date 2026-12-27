"""Designs and threats through the web API, and the optional AI design review."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from kotidam.ai import threat_review
from kotidam.ai.adapter import NullAdapter
from kotidam.ai.ollama import OllamaAdapter
from kotidam.core import audit, design, projects, threats
from kotidam.core.design_templates import template_graph
from kotidam.storage import connect, migrate, open_database

from .test_ai import FakeOllama
from .test_rules import AI
from .test_web import WEB_PROFILE

HOSTILE = Path(__file__).resolve().parents[1] / "fixtures" / "adversarial" / "designs"
JSON = {"Content-Type": "application/json"}
REASON = "Covered by the API gateway configuration."


def _setup(client: TestClient, template: str = "web-api") -> tuple[str, str]:
    profile = {**WEB_PROFILE, "ai": "uses_ai"}
    pid = client.post("/api/projects", json={"name": "Shop", "profile": profile}).json()["id"]
    created = client.post(
        f"/api/projects/{pid}/designs", json={"name": "Main", "template": template}
    )
    assert created.status_code == 201, created.text
    return pid, created.json()["id"]


def test_design_journey_offline_without_ai(client: TestClient, outbound: list[str]) -> None:
    meta = client.get("/api/design-templates").json()
    assert [t["id"] for t in meta["templates"]] == ["web-api", "multi-tenant", "ai-service"]
    assert "spoofing" in meta["categories"]
    pid, did = _setup(client)
    base = f"/api/projects/{pid}"
    detail = client.get(f"{base}/designs/{did}").json()
    assert detail["summary"]["next_step"]["action"] == "review_open" and detail["snapshots"] == []
    listed = client.get(f"{base}/designs/{did}/threats").json()
    threat = next(t for t in listed if t["key"] == "TR-STORE-INJECTION:f-queries")
    tid = threat["id"]

    refused = client.put(f"{base}/threats/{tid}/review", json={"disposition": "mitigate"})
    assert refused.status_code == 422 and "reason" in refused.json()["error"]
    reviewed = client.put(f"{base}/threats/{tid}/review", json={
        "disposition": "mitigate", "rationale": REASON, "owner": "Ama",
        "likelihood": "medium", "impact": "high"})  # fmt: skip
    assert reviewed.status_code == 200 and reviewed.json()["risk"] == "high"
    linked = client.post(f"{base}/threats/{tid}/requirements",
                         json={"requirement": "asvs:5.0.0:V1.2.4"})  # fmt: skip
    assert linked.json()["requirements"][0]["citation"] == "v5.0.0-1.2.4"
    for invented in ("asvs:5.0.0:V99.9.9", "V1.2.4", "aisvs:1.01:C10.2.6"):
        bad = client.post(f"{base}/threats/{tid}/requirements", json={"requirement": invented})
        assert bad.status_code == 404, invented
    check = client.post(f"{base}/threats/{tid}/checks", json={
        "method": "automated_test", "description": "Hostile input test",
        "expected_evidence": "CI run", "requirement": "asvs:5.0.0:V1.2.4"})  # fmt: skip
    assert check.status_code == 201 and len(check.json()["tasks"]) == 1
    no_evidence = client.post(
        f"{base}/threats/{tid}/checks",
        json={"method": "manual_review", "description": "Look at it"},
    )
    assert no_evidence.status_code == 422

    assert client.post(f"{base}/designs/{did}/snapshots", json={"note": "v1"}).json()["number"] == 1
    graph = detail["graph"]
    next(f for f in graph["flows"] if f["id"] == "f-queries")["authenticated"] = "no"
    saved = client.put(f"{base}/designs/{did}", json={"graph": graph})
    assert saved.status_code == 200 and saved.json()["changes"]["reviews_made_stale"] == 1
    assert client.get(f"{base}/threats/{tid}/review").status_code == 405
    stale = next(t for t in client.get(f"{base}/designs/{did}/threats").json() if t["id"] == tid)
    assert stale["stale"]
    changes = client.get(f"{base}/designs/{did}/compare?before=1").json()
    assert changes["flows"]["changed"][0]["fields"] == ["authenticated"]

    exported = client.get(f"{base}/designs/{did}/export?format=json")
    assert exported.headers["content-disposition"].endswith('"kotidam-design.json"')
    again = client.post(f"{base}/designs/import", content=exported.text, headers=JSON)
    assert again.status_code == 201 and again.json()["design"]["graph"] == graph
    assert (
        "Nothing here is a statement"
        in client.get(f"{base}/designs/{did}/export?format=markdown").text
    )

    review = client.post(f"{base}/designs/{did}/ai-review", json={}).json()
    assert review["added"] == [] and "switched off" in review["notice"]
    assert client.delete(f"{base}/threats/{tid}").status_code == 422
    assert client.delete(f"{base}/designs/{did}").status_code == 204
    assert client.get(f"{base}/designs/{did}").status_code == 404
    assert outbound == []


def test_design_routes_need_a_session_and_the_right_project(
    client: TestClient, anonymous: TestClient
) -> None:
    pid, did = _setup(client)
    other = client.post("/api/projects", json={"name": "Other", "profile": WEB_PROFILE}).json()[
        "id"
    ]
    tid = client.get(f"/api/projects/{pid}/designs/{did}/threats").json()[0]["id"]
    for path in (
        f"/api/projects/{other}/designs/{did}",
        f"/api/projects/{other}/designs/{did}/threats",
        f"/api/projects/{pid}/designs/not-a-design",
        f"/api/projects/{pid}/designs/../../x",
    ):
        assert client.get(path).status_code == 404, path
    wrong = client.put(f"/api/projects/{other}/threats/{tid}/review",
                       json={"disposition": "not_relevant", "rationale": REASON})  # fmt: skip
    assert wrong.status_code == 404
    token = client.headers.pop("Authorization")
    assert client.get(f"/api/projects/{pid}/designs").status_code == 401
    assert client.post(f"/api/projects/{pid}/designs", json={"name": "x"}).status_code == 401
    client.headers["Authorization"] = token
    del anonymous


def test_hostile_design_input_over_the_api(client: TestClient, outbound: list[str]) -> None:
    pid, did = _setup(client)
    base = f"/api/projects/{pid}/designs"
    for path in sorted(p for p in HOSTILE.iterdir() if p.suffix == ".json"):
        response = client.post(f"{base}/import", content=path.read_bytes(), headers=JSON)
        assert response.status_code == 422, path.name
    big = client.post(f"{base}/import", content=b" " * (design.MAX_DESIGN_BYTES + 1), headers=JSON)
    assert big.status_code == 413
    bad_graph = client.put(
        f"{base}/{did}",
        json={
            "graph": {
                "schema_version": 1,
                "elements": [
                    {
                        "id": "a",
                        "type": "process",
                        "name": "<script>alert(1)</script>",
                        "onclick": "x",
                    }
                ],
            }
        },
    )
    assert bad_graph.status_code == 422
    assert client.post(base, json={"name": "x", "template": "../../etc"}).status_code == 422
    scripted = client.put(f"{base}/{did}", json={"graph": {"schema_version": 1, "elements": [
        {"id": "a", "type": "process", "name": "<script>alert(1)</script>"}]}})  # fmt: skip
    assert scripted.status_code == 200, "odd names are data, returned as JSON text"
    assert scripted.headers["content-type"] == "application/json"
    assert len(client.get(base).json()) == 1
    assert outbound == []


def test_an_m1_database_is_upgraded_with_a_safety_copy(tmp_path: Path) -> None:
    path = tmp_path / "kotidam.sqlite3"
    old = connect(path)
    old.execute("CREATE TABLE schema_migration (version INTEGER PRIMARY KEY, name TEXT NOT NULL, "
                "checksum TEXT NOT NULL, applied_at TEXT NOT NULL)")  # fmt: skip
    migrate(old)
    old.execute("DELETE FROM schema_migration WHERE version >= 2")
    for undo in (
        "DROP TRIGGER audit_event_no_update",
        "DROP TRIGGER audit_event_no_delete",
        "DROP INDEX scan_one_running_per_project",
        "ALTER TABLE model_run DROP COLUMN input_tokens",
        "ALTER TABLE model_run DROP COLUMN output_tokens",
        "DROP TABLE model_check",
    ):
        old.execute(undo)
    for table in ("lesson_result", "finding_explanation", "finding_review_history",
                  "finding_review",
                  "finding_observation",
                  "finding_requirement", "component", "finding", "scan", "project_source",
                  "verification_task", "threat_requirement", "threat", "design_snapshot",
                  "design"):  # fmt: skip
        old.execute(f"DROP TABLE {table}")
    old.close()
    path.chmod(0o600)
    upgraded = open_database(path)
    assert upgraded.execute("SELECT count(*) FROM design").fetchone()[0] == 0
    assert upgraded.execute("SELECT count(*) FROM scan").fetchone()[0] == 0
    assert (tmp_path / "kotidam.sqlite3.before-schema-2.bak").exists()


# --- optional AI review ----------------------------------------------------------------------


@pytest.fixture
def reviewed_design(db: sqlite3.Connection) -> tuple[str, str]:
    pid = str(projects.create_project(db, "p", AI)["id"])
    did = design.create_design(db, pid, "Main", template_graph("ai-service"))["id"]
    return pid, str(did)


def _say(fake: FakeOllama, items: list[dict[str, Any]]) -> None:
    fake.say({"threats": items})


GOOD = {
    "target": "ticketing",
    "category": "spoofing",
    "title": "Forged ticket updates from a look-alike system",
    "description": "A system imitating the ticketing service could feed false ticket data.",
}


def test_ai_is_off_by_default_for_design_review(
    db: sqlite3.Connection, reviewed_design: tuple[str, str]
) -> None:
    pid, did = reviewed_design
    result = threat_review.suggest(db, pid, did, NullAdapter())
    assert result == {"added": [], "dropped": 0,
                      "notice": "The AI assistant is switched off. The rule-based suggestions "
                                "are complete without it."}  # fmt: skip
    assert db.execute("SELECT count(*) FROM model_run").fetchone()[0] == 0


def test_ai_suggestions_are_labelled_unreviewed_and_stay_on_record_when_rejected(
    db: sqlite3.Connection,
    reviewed_design: tuple[str, str],
    ollama: FakeOllama,
    outbound: list[str],
) -> None:
    pid, did = reviewed_design
    before = len(threats.list_threats(db, pid, did))
    _say(ollama, [GOOD])
    result = threat_review.suggest(db, pid, did, OllamaAdapter("tiny", ollama.port))
    assert len(result["added"]) == 1 and result["dropped"] == 0
    added = threats.get_threat(db, pid, result["added"][0])
    assert (added["source"], added["disposition"], added["target_id"]) == (
        "ai",
        "open",
        "ticketing",
    )
    assert len(threats.list_threats(db, pid, did)) == before + 1

    with pytest.raises(projects.Invalid, match="kept for the record"):
        threats.delete_threat(db, pid, added["id"])
    rejected = threats.review(
        db,
        pid,
        added["id"],
        "not_relevant",
        rationale="Ticket updates are verified by signature already.",
    )
    assert rejected["disposition"] == "not_relevant" and rejected["source"] == "ai"
    events = [e for e in audit.events(db, pid) if e["action"] == "threat.reviewed"]
    assert events[0]["detail"]["source"] == "ai" and events[0]["detail"]["after"] == "not_relevant"

    (request,) = ollama.chat_requests()
    assert set(request) == {"model", "stream", "format", "options", "messages"}
    targets = request["format"]["properties"]["threats"]["items"]["properties"]["target"]["enum"]
    assert "ticketing" in targets and "f-prompt" in targets
    run = db.execute("SELECT outcome, prompt_version FROM model_run").fetchone()
    assert tuple(run) == ("accepted", "design-review-1")
    assert outbound == []


def test_ai_cannot_invent_architecture_or_requirements_or_change_anything(
    db: sqlite3.Connection,
    reviewed_design: tuple[str, str],
    ollama: FakeOllama,
) -> None:
    pid, did = reviewed_design
    graph_before = design.get_design(db, pid, did)["graph"]
    listed_before = threats.list_threats(db, pid, did)
    existing = listed_before[0]
    _say(ollama, [
        {**GOOD, "target": "payments-db"},
        {**GOOD, "title": "Violates V6.2.1 password rule", "description": "See C2.1.3 here."},
        {**GOOD, "target": existing["target_id"], "title": existing["title"]},
        GOOD,
        GOOD,
    ])  # fmt: skip
    result = threat_review.suggest(db, pid, did, OllamaAdapter("tiny", ollama.port))
    assert len(result["added"]) == 1 and result["dropped"] == 4
    assert design.get_design(db, pid, did)["graph"] == graph_before
    after = {t["id"]: t for t in threats.list_threats(db, pid, did)}
    for threat in listed_before:
        assert after[threat["id"]]["disposition"] == threat["disposition"]


@pytest.mark.parametrize(
    "content",
    [
        "I think your design is fine!",
        {"threats": [{**GOOD, "category": "vibes"}]},
        {"threats": [{**GOOD, "mitigated": True}]},
        {"threats": [GOOD] * 7},
        {"threats": [GOOD], "delete_design": True},
        {"threats": [{**GOOD, "title": "x" * 161}]},
        "[" * 20000,
    ],
)
def test_malformed_ai_replies_add_nothing(
    db: sqlite3.Connection,
    reviewed_design: tuple[str, str],
    ollama: FakeOllama,
    content: object,
) -> None:
    pid, did = reviewed_design
    before = len(threats.list_threats(db, pid, did))
    ollama.say(content)
    result = threat_review.suggest(db, pid, did, OllamaAdapter("tiny", ollama.port))
    assert result["added"] == [] and "discarded" in result["notice"]
    assert len(threats.list_threats(db, pid, did)) == before
    assert db.execute("SELECT outcome FROM model_run").fetchone()[0] == "rejected"


def test_secrets_in_names_do_not_reach_the_model_and_missing_model_is_explained(
    db: sqlite3.Connection,
    reviewed_design: tuple[str, str],
    ollama: FakeOllama,
) -> None:
    pid, did = reviewed_design
    document = design.get_design(db, pid, did)["graph"]
    key = "sk" + "_test_" + "9a8b7c6d5e4f3a2b1c0d"
    document["elements"][0]["name"] = f"App token={key}"
    design.save_design(db, pid, did, design.parse_graph(document))
    _say(ollama, [])
    result = threat_review.suggest(db, pid, did, OllamaAdapter("tiny", ollama.port))
    assert result["notice"] == "The AI assistant had nothing to add."
    assert key not in json.dumps(ollama.chat_requests())
    missing = threat_review.suggest(db, pid, did, OllamaAdapter("absent", ollama.port))
    assert "ollama pull absent" in missing["notice"] and missing["added"] == []

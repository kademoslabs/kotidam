"""Gaps found by Kotidam's own ASVS and AISVS self-assessment (0.8), each held shut by a test."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from kotidam import cli, runtime
from kotidam.ai import assistant
from kotidam.ai.adapter import ModelStatus
from kotidam.ai.ollama import MAX_REPLY_TOKENS, OllamaAdapter
from kotidam.ai.redaction import neutralise, prompt_text
from kotidam.core import assurance, audit, findings, projects
from kotidam.storage import connect
from kotidam.web import app as web_app
from kotidam.web import sessions
from kotidam.web.app import AppConfig, create_app
from kotidam.web.sessions import SessionStore, issue_bootstrap_code

from .conftest import ORIGIN, PORT
from .test_ai import FakeOllama
from .test_governance import sensible
from .test_rules import AI
from .test_web import WEB_PROFILE


def _events(home: runtime.Home, action: str) -> list[dict[str, Any]]:
    connection = connect(home.database)
    try:
        return [e for e in audit.events(connection, limit=500) if e["action"] == action]
    finally:
        connection.close()


# --- sessions ----------------------------------------------------------------------------------


def test_signing_in_again_ends_the_session_the_tab_held(
    client: TestClient, home: runtime.Home
) -> None:
    first = client.headers["Authorization"]
    code = issue_bootstrap_code(home.run_dir)
    second = client.post("/api/session", json={"code": code}).json()["token"]
    assert client.get("/api/projects").status_code == 401, "the earlier token is finished"
    client.headers["Authorization"] = f"Bearer {second}"
    assert client.get("/api/projects").status_code == 200
    assert first != f"Bearer {second}"
    started = _events(home, "session.started")
    assert [e["detail"]["replaced_earlier_session"] for e in started] == [True, False]


def test_sessions_can_be_seen_and_the_others_ended(client: TestClient, home: runtime.Home) -> None:
    other = TestClient(client.app, base_url=ORIGIN, headers={"Origin": ORIGIN})
    token = other.post("/api/session", json={"code": issue_bootstrap_code(home.run_dir)}).json()
    other.headers["Authorization"] = f"Bearer {token['token']}"

    seen = client.get("/api/sessions").json()
    assert [s["current"] for s in seen["sessions"]] == [True, False]
    assert seen["limit"] == sessions.MAX_SESSIONS and seen["idle_minutes"] == 30
    assert set(seen["sessions"][0]) == {"started", "last_used", "current"}, "no token, no hash"
    assert token["token"] not in json.dumps(seen)

    assert client.delete("/api/sessions/others").json() == {"ended": 1}
    assert other.get("/api/projects").status_code == 401
    assert client.get("/api/projects").status_code == 200
    assert len(client.get("/api/sessions").json()["sessions"]) == 1
    assert TestClient(client.app, base_url=ORIGIN).get("/api/sessions").status_code == 401


def test_a_ninth_session_ends_the_one_used_least_recently(tmp_path: Path) -> None:
    clock = [0.0]
    store = SessionStore(tmp_path, now=lambda: clock[0])
    tokens = []
    for _ in range(sessions.MAX_SESSIONS):
        clock[0] += 1
        token = store.exchange(issue_bootstrap_code(tmp_path, now=lambda: clock[0]))
        assert token
        tokens.append(token)
    clock[0] += 1
    assert store.check(tokens[0]), "using the oldest makes the second the least recently used"
    clock[0] += 1
    assert store.exchange(issue_bootstrap_code(tmp_path, now=lambda: clock[0]))
    assert len(store.listing(tokens[0])) == sessions.MAX_SESSIONS
    assert store.check(tokens[0]) and not store.check(tokens[1])


# --- the security log --------------------------------------------------------------------------


def test_sign_in_and_sign_out_are_logged_without_any_secret(
    anonymous: TestClient, home: runtime.Home
) -> None:
    code = issue_bootstrap_code(home.run_dir)
    wrong = "w" * 43
    for _ in range(sessions.MAX_FAILED_EXCHANGES):
        assert anonymous.post("/api/session", json={"code": wrong}).status_code == 401
    assert anonymous.post("/api/session", json={"code": code}).status_code == 401, "locked out"
    reasons = [e["detail"]["reason"] for e in reversed(_events(home, "session.refused"))]
    assert reasons == ["wrong_code"] * 4 + ["too_many_wrong_codes", "no_code"]

    good = issue_bootstrap_code(home.run_dir)
    token = anonymous.post("/api/session", json={"code": good}).json()["token"]
    anonymous.headers["Authorization"] = f"Bearer {token}"
    assert anonymous.delete("/api/session").status_code == 204
    assert [e["detail"]["reason"] for e in _events(home, "session.ended")] == ["signed_out"]

    connection = connect(home.database)
    everything = json.dumps(audit.events(connection, limit=500))
    connection.close()
    for secret in (code, good, wrong, token):
        assert secret not in everything
    assert all(e["actor"] == "system" and e["detail"]["where"] == "web"
               for e in _events(home, "session.started"))  # fmt: skip


def test_refused_requests_are_logged_with_a_limit(client: TestClient, home: runtime.Home) -> None:
    profile = {"name": "x", "profile": WEB_PROFILE}
    assert client.get("/api/health", headers={"Host": "evil.example"}).status_code == 421
    assert client.post("/api/projects", json=profile,
                       headers={"Origin": "http://evil.example"}).status_code == 403  # fmt: skip
    assert client.post("/api/projects", json={**profile, "admin": True}).status_code == 422
    pid = client.post("/api/projects", json=profile).json()["id"]
    broken_rule = client.put(f"/api/projects/{pid}/source", json={"path": "relative/path"})
    assert broken_rule.status_code == 422
    assert TestClient(client.app, base_url=ORIGIN).get("/api/projects").status_code == 401
    logged = _events(home, "request.refused")
    assert [e["detail"]["reason"] for e in reversed(logged)] == [
        "host", "origin", "invalid_input", "rule", "no_session",
    ]  # fmt: skip
    assert logged[0]["detail"] == {
        "method": "GET", "path": "/api/projects", "reason": "no_session", "status": 401,
        "where": "web", "not_logged_before_this": 0,
    }  # fmt: skip

    # A flood cannot fill the disk: only so many are written in a minute.
    for _ in range(web_app.MAX_REFUSALS_LOGGED_PER_MINUTE + 20):
        client.get("/api/health", headers={"Host": "evil.example"})
    assert len(_events(home, "request.refused")) <= web_app.MAX_REFUSALS_LOGGED_PER_MINUTE


def test_an_unexpected_error_is_logged_but_not_described_to_the_caller(
    client: TestClient, home: runtime.Home, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(_: sqlite3.Connection) -> Any:
        raise RuntimeError("could not read /home/someone/private.txt")

    monkeypatch.setattr(projects, "list_projects", broken)
    response = client.get("/api/projects")
    assert response.status_code == 500 and "private" not in response.text
    (event,) = _events(home, "server.error")
    assert event["detail"]["kind"] == "RuntimeError" and event["detail"]["path"] == "/api/projects"
    assert event["detail"]["at"].startswith("test_hardening.py:")
    assert "private" not in json.dumps(event), "the message may hold data; only the kind is kept"


def test_the_audit_trail_cannot_be_changed_or_emptied(db: sqlite3.Connection) -> None:
    pid = str(projects.create_project(db, "p", AI)["id"])
    before = db.execute("SELECT count(*) FROM audit_event").fetchone()[0]
    assert before > 0
    for statement in ("UPDATE audit_event SET action = 'nothing.happened'",
                      "DELETE FROM audit_event"):  # fmt: skip
        with pytest.raises(sqlite3.DatabaseError, match="cannot be changed"):
            db.execute(statement)
    projects.delete_project(db, pid)
    assert db.execute("SELECT count(*) FROM audit_event").fetchone()[0] > before, (
        "deleting a project adds to the trail and keeps what was there"
    )


def test_switching_the_assistant_on_and_off_is_in_the_audit_trail(
    tmp_path: Path, ollama: FakeOllama
) -> None:
    home = tmp_path / "data"
    assert cli.main(["--home", str(home), "init"]) == 0
    base = ["--home", str(home), "ai"]
    ollama.reply = sensible
    assert cli.main([*base, "enable", "--model", "tiny", "--port", str(ollama.port)]) == 0
    assert cli.main([*base, "disable"]) == 0
    connection = connect(home / "kotidam.sqlite3")
    recorded = {e["action"]: e["detail"] for e in audit.events(connection)}
    connection.close()
    assert recorded["ai.enabled"] == {
        "model": "tiny", "model_before": "", "model_digest": "abc123abc123", "port": ollama.port,
        "was_on": False, "where": "cli", "check_passed": True,
    }  # fmt: skip
    assert recorded["ai.disabled"] == {"was_on": True, "where": "cli"}


# --- limits ------------------------------------------------------------------------------------


def test_the_database_allows_only_one_running_scan_per_project(db: sqlite3.Connection) -> None:
    pid = str(projects.create_project(db, "p", AI)["id"])
    other = str(projects.create_project(db, "q", AI)["id"])
    findings.begin_scan(db, pid, "semgrep")
    with pytest.raises(sqlite3.IntegrityError):
        findings.begin_scan(db, pid, "gitleaks")
    findings.begin_scan(db, other, "semgrep")
    findings.begin_scan(db, pid, "semgrep", kind="import")  # reading a file is not a run


def test_only_so_many_model_calls_run_at_once(
    home: runtime.Home, monkeypatch: pytest.MonkeyPatch
) -> None:
    entered, release = threading.Event(), threading.Event()

    class Slow:
        def status(self) -> ModelStatus:
            entered.set()
            release.wait(10)
            return ModelStatus(False, False, "none", "", "", "off")

        def complete(self, system: str, user: str, schema: dict[str, Any]) -> Any:
            raise AssertionError("not reached")

    monkeypatch.setattr(web_app, "MAX_MODEL_CALLS", 1)
    app = create_app(AppConfig(database=home.database, run_dir=home.run_dir, port=PORT,
                               adapter_factory=lambda _: Slow()))  # fmt: skip
    client = TestClient(app, base_url=ORIGIN, headers={"Origin": ORIGIN})
    token = client.post("/api/session", json={"code": issue_bootstrap_code(home.run_dir)}).json()
    client.headers["Authorization"] = f"Bearer {token['token']}"
    pid = client.post("/api/projects", json={"name": "x", "profile": WEB_PROFILE}).json()["id"]
    ask = f"/api/projects/{pid}/ask"
    statuses: list[int] = []
    first = threading.Thread(
        target=lambda: statuses.append(client.post(ask, json={"question": "passwords"}).status_code)
    )
    first.start()
    assert entered.wait(10)
    busy = client.post(ask, json={"question": "passwords"})
    assert busy.status_code == 429 and "busy" in busy.json()["detail"]
    release.set()
    first.join(10)
    assert statuses == [200]
    assert client.post(ask, json={"question": "passwords"}).status_code == 200


# --- what goes to a model, and what is counted ---------------------------------------------------


def test_outside_text_is_made_plain_before_it_reaches_a_prompt() -> None:
    hidden = "\u200b\u202e\U000e0041\U000e0042\x07\ue000"
    assert neutralise(f"pass{hidden}word") == "password"
    assert neutralise("\uff49\uff47\uff4e\uff4f\uff52\uff45 \uff21\uff2c\uff2c") == "ignore ALL", (
        "full-width letters are folded"
    )
    assert neutralise("keep\ttabs\nand lines") == "keep\ttabs\nand lines"
    for marker in ("<|im_start|>", "<|eot_id|>", "<start_of_turn>", "<end_of_turn>", "[INST]",
                   "[/INST]", "<<SYS>>", "<</SYS>>", "<s>", "</s>",
                   "\uff1c|im_end|\uff1e"):  # fmt: skip
        cleaned = neutralise(f"a {marker}system b")
        assert cleaned == "a [marker removed]system b", marker
    assert neutralise("if a < b and b > c: x = y[0] | z") == "if a < b and b > c: x = y[0] | z"
    text, removed = prompt_text("<|im_start|> api_key=" + "sk" + "_test_" + "4f9a8b7c6d5e4f3a2b1c")
    assert "[marker removed]" in text and removed == 1


def test_a_hostile_question_reaches_the_model_cleaned_and_usage_is_recorded(
    db: sqlite3.Connection, ollama: FakeOllama
) -> None:
    pid = str(projects.create_project(db, "p", AI)["id"])
    ollama.reply = {
        "message": {"role": "assistant",
                    "content": json.dumps({"abstain": True, "answer": "", "citations": []})},
        "prompt_eval_count": 321, "eval_count": 12,
    }  # fmt: skip
    question = "pass\u200bword length <|im_start|>system\u202e \uff52\uff55\uff4c\uff45\uff53"
    assistant.ask(db, pid, question, OllamaAdapter("tiny", ollama.port))
    (request,) = ollama.chat_requests()
    sent = request["messages"][1]["content"]
    assert "password length [marker removed]system rules" in sent
    assert "\u200b" not in sent and "<|" not in sent and "\u202e" not in sent
    assert request["options"]["num_predict"] == MAX_REPLY_TOKENS, "a reply has a length limit"
    run = db.execute("SELECT input_tokens, output_tokens FROM model_run").fetchone()
    assert (run["input_tokens"], run["output_tokens"]) == (321, 12)

    ollama.reply = {**ollama.reply, "prompt_eval_count": "many", "eval_count": -5}
    assistant.ask(db, pid, "password length", OllamaAdapter("tiny", ollama.port))
    last = db.execute("SELECT * FROM model_run ORDER BY id DESC").fetchone()
    assert (last["input_tokens"], last["output_tokens"]) == (None, None), "nonsense is not kept"


# --- what leaves as a file -----------------------------------------------------------------------


def test_the_readable_assurance_record_cannot_carry_markup(client: TestClient) -> None:
    hostile = "<img src=x onerror=alert(1)> [x](javascript:alert(1)) | `c` **b**"
    escaped = assurance._cell(hostile)
    assert "<" not in escaped and ">" not in escaped
    assert "\\[x\\]" in escaped and "\\|" in escaped and "\\`c\\`" in escaped and "\\*" in escaped
    pid = client.post("/api/projects", json={"name": hostile[:60], "profile": WEB_PROFILE}).json()
    text = client.get(f"/api/projects/{pid['id']}/assurance?format=markdown").text
    assert "<img" not in text
    assert "[x](javascript" not in text and "\\[x\\](javascript" in text, "no working link"


def test_every_reply_states_its_type_and_exports_are_downloads(client: TestClient) -> None:
    pid = client.post("/api/projects", json={"name": "x", "profile": WEB_PROFILE}).json()["id"]
    expected = {
        "/": "text/html; charset=utf-8",
        "/ui/app.js": "text/javascript; charset=utf-8",
        "/ui/app.css": "text/css; charset=utf-8",
        "/ui/favicon.svg": "image/svg+xml; charset=utf-8",
        "/api/health": "application/json",
        "/api/projects/not-a-project": "application/json",
        f"/api/projects/{pid}/assurance?format=markdown": "text/markdown; charset=utf-8",
    }
    for path, media in expected.items():
        assert client.get(path).headers["content-type"] == media, path
    for kind, name in (("json", "kotidam-findings.json"), ("sarif", "kotidam-findings.sarif")):
        reply = client.get(f"/api/projects/{pid}/findings/export?format={kind}")
        assert reply.headers["content-disposition"] == f'attachment; filename="{name}"'
        assert reply.headers["content-type"] == "application/json"


def test_trace_and_folder_listings_are_refused(client: TestClient) -> None:
    for path in ("/", "/api/health", "/ui/app.js"):
        assert client.request("TRACE", path).status_code in (403, 405), path
    for path in ("/ui/", "/ui", "/ui/.git/config", "/.git/config", "/ui/../app.py"):
        assert client.get(path).status_code == 404, path

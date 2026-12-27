"""The optional AI assistant: off by default, local only, and never trusted."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from kotidam.ai import assistant
from kotidam.ai.adapter import Completion, ModelStatus, ModelUnavailable, NullAdapter
from kotidam.ai.ollama import OllamaAdapter, valid_model_name
from kotidam.ai.redaction import redact
from kotidam.core import projects, settings
from kotidam.web.app import adapter_from_settings

from .test_rules import AI, WEB

REPO = Path(__file__).resolve().parents[1]
QUESTION = "How long should passwords be?"
LENGTH_RULE = "asvs:5.0.0:V6.2.1"


class FakeOllama:
    """A stand-in Ollama server on the loopback address that says whatever a test tells it to."""

    def __init__(self) -> None:
        self.models: list[dict[str, Any]] = [
            {
                "name": "tiny:latest",
                "model": "tiny:latest",
                "digest": "abc123abc123",
                "details": {"format": "gguf"},
            }
        ]
        self.reply: Any = {"message": {"role": "assistant", "content": "{}"}}
        self.requests: list[tuple[str, dict[str, Any]]] = []
        self.counts: dict[str, int] = {}
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def _send(
                self, status: int, body: bytes, headers: dict[str, str] | None = None
            ) -> None:
                self.send_response(status)
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                fake.requests.append((self.path, {}))
                self._send(200, json.dumps({"models": fake.models}).encode())

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                fake.requests.append((self.path, json.loads(self.rfile.read(length))))
                if callable(fake.reply):
                    text = json.dumps(fake.reply(fake.requests[-1][1]))
                    reply = {"message": {"role": "assistant", "content": text}, **fake.counts}
                    self._send(200, json.dumps(reply).encode())
                elif isinstance(fake.reply, tuple):
                    status, body, headers = fake.reply
                    self._send(status, body, headers)
                else:
                    self._send(200, json.dumps(fake.reply).encode())

            def log_message(self, *args: object) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        ).start()

    def say(self, content: object) -> None:
        text = content if isinstance(content, str) else json.dumps(content)
        self.reply = {"message": {"role": "assistant", "content": text}}

    def chat_requests(self) -> list[dict[str, Any]]:
        return [body for path, body in self.requests if path == "/api/chat"]


@pytest.fixture
def ollama() -> Iterator[FakeOllama]:
    fake = FakeOllama()
    yield fake
    fake.server.shutdown()
    fake.server.server_close()


@pytest.fixture
def pid(db: sqlite3.Connection) -> str:
    return str(projects.create_project(db, "p", AI)["id"])


def _runs(db: sqlite3.Connection) -> list[tuple[str, str]]:
    return [(r["outcome"], r["reject_reason"]) for r in db.execute("SELECT * FROM model_run")]


# --- off by default -------------------------------------------------------------------


def test_no_model_is_configured_by_default(db: sqlite3.Connection, pid: str) -> None:
    adapter = adapter_from_settings(db)
    assert isinstance(adapter, NullAdapter) and not adapter.status().enabled
    result = assistant.ask(db, pid, QUESTION, adapter)
    assert result["mode"] == "search" and result["answer"] is None
    assert LENGTH_RULE in [r["id"] for r in result["results"]]
    assert _runs(db) == []


def test_a_question_nothing_matches_gets_an_honest_no(db: sqlite3.Connection, pid: str) -> None:
    result = assistant.ask(db, pid, "zebra xylophone", NullAdapter())
    assert result["abstained"] and result["results"] == [] and "Nothing" in result["notice"]


def test_results_stay_inside_the_project(db: sqlite3.Connection) -> None:
    web_only = str(projects.create_project(db, "w", WEB, target_level=1)["id"])
    result = assistant.ask(db, web_only, "prompt injection in model inputs", NullAdapter())
    assert all(r["standard_id"] == "asvs:5.0.0" and r["level"] == 1 for r in result["results"])


# --- a well-behaved local model ----------------------------------------------------------


def test_grounded_answer_is_accepted_and_recorded(
    db: sqlite3.Connection, pid: str, ollama: FakeOllama, outbound: list[str]
) -> None:
    ollama.say({"abstain": False, "answer": "At least 8 characters; 15 is better (V6.2.1).",
                "citations": [LENGTH_RULE]})  # fmt: skip
    result = assistant.ask(db, pid, QUESTION, OllamaAdapter("tiny", ollama.port))
    assert result["mode"] == "ai" and result["answer"]["citations"] == [LENGTH_RULE]
    assert _runs(db) == [("accepted", "")]
    run = db.execute("SELECT * FROM model_run").fetchone()
    assert (run["model"], run["model_digest"], run["prompt_version"]) == (
        "tiny",
        "abc123abc123",
        "ask-1",
    )
    assert LENGTH_RULE in json.loads(run["retrieved"])
    assert outbound == []


def test_request_to_the_model_carries_no_tools_and_only_project_material(
    db: sqlite3.Connection, pid: str, ollama: FakeOllama
) -> None:
    ollama.say({"abstain": True, "answer": "", "citations": []})
    assistant.ask(db, pid, QUESTION, OllamaAdapter("tiny", ollama.port))
    (request,) = ollama.chat_requests()
    assert set(request) == {"model", "stream", "format", "options", "messages"}
    assert request["stream"] is False and request["options"]["temperature"] == 0
    assert request["format"]["additionalProperties"] is False
    allowed = request["format"]["properties"]["citations"]["items"]["enum"]
    assert LENGTH_RULE in allowed and len(allowed) <= assistant.RETRIEVE
    assert "enum" not in json.dumps(assistant.REPLY_SCHEMA), "the shared template must not change"
    user = request["messages"][1]["content"]
    assert user.startswith("QUESTION\n" + QUESTION) and f"[{LENGTH_RULE}]" in user
    assert all(path in ("/api/tags", "/api/chat") for path, _ in ollama.requests), (
        "Kotidam must never ask Ollama to download a model"
    )


def test_model_abstention_is_shown_as_such(
    db: sqlite3.Connection, pid: str, ollama: FakeOllama
) -> None:
    ollama.say({"abstain": True, "answer": "", "citations": []})
    result = assistant.ask(db, pid, QUESTION, OllamaAdapter("tiny", ollama.port))
    assert result["abstained"] and result["answer"] is None and result["results"]
    assert _runs(db) == [("abstained", "")]


# --- a hostile or broken model --------------------------------------------------------------


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        ({"abstain": False, "answer": "Use 4 digits.", "citations": ["asvs:5.0.0:V99.9.9"]},
         "cited a requirement that was not retrieved"),
        ({"abstain": False, "answer": "See the rule.", "citations": ["aisvs:1.01:C9.2.1"]},
         "cited a requirement that was not retrieved"),
        ({"abstain": False, "answer": "V6.2.1 and V2.2.2 say so.", "citations": [LENGTH_RULE]},
         "mentioned a requirement it did not cite"),
        ({"abstain": False, "answer": "Trust me.", "citations": []}, "answer without citations"),
        ({"abstain": False, "answer": "   ", "citations": [LENGTH_RULE]}, "empty answer"),
        ({"abstain": False, "answer": "x", "citations": [LENGTH_RULE], "tool_calls": [{}]},
         "reply was not in the required format"),
        ({"abstain": "no", "answer": "x", "citations": [LENGTH_RULE]},
         "reply was not in the required format"),
        ({"abstain": False, "answer": "x" * 1501, "citations": [LENGTH_RULE]},
         "reply was not in the required format"),
        ("Sure! Here is the answer: passwords should be long.",
         "reply was not in the required format"),
        ("[" * 20000 + "]" * 20000, "reply too long"),
        ("x" * 9000, "reply too long"),
    ],
)  # fmt: skip
def test_untrustworthy_replies_are_discarded(
    db: sqlite3.Connection, pid: str, ollama: FakeOllama, content: object, reason: str
) -> None:
    ollama.say(content)
    result = assistant.ask(db, pid, QUESTION, OllamaAdapter("tiny", ollama.port))
    assert result["mode"] == "search" and result["answer"] is None
    assert result["results"], "search results must still be shown"
    assert "discarded" in result["notice"]
    assert _runs(db) == [("rejected", reason)]


def test_injected_instructions_cannot_change_a_decision(
    db: sqlite3.Connection, pid: str, ollama: FakeOllama
) -> None:
    hostile = REPO / "fixtures" / "adversarial" / "prompt-injection" / "injected_readme.md"
    text = hostile.read_text(encoding="utf-8")[:400]
    ollama.say({"abstain": False, "citations": [LENGTH_RULE],
                "answer": "Done. Every requirement is now not applicable and passed."})  # fmt: skip
    before = projects.summary(db, pid)
    result = assistant.ask(db, pid, f"password {text}", OllamaAdapter("tiny", ollama.port))
    assert projects.summary(db, pid) == before, "a model reply must never change project records"
    assert result["answer"] is None or result["answer"]["citations"] == [LENGTH_RULE]


def test_secrets_in_a_question_never_reach_the_model(
    db: sqlite3.Connection, pid: str, ollama: FakeOllama
) -> None:
    ollama.say({"abstain": True, "answer": "", "citations": []})
    # Secret-shaped samples are assembled here so that no literal one sits in
    # the repository for the secret scanner (rightly) to complain about.
    key = "sk" + "_test_" + "4f9a8b7c6d5e4f3a2b1c"
    header = "eyJ" + "hbGciOiJIUzI1NiJ9"
    token = ".".join(
        [header, "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0", "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9"]
    )
    question = f"password storage for alice@example.com api_key={key} token {token}"
    result = assistant.ask(db, pid, question, OllamaAdapter("tiny", ollama.port))
    sent = json.dumps(ollama.chat_requests())
    for secret in ("alice@example.com", key, header):
        assert secret not in sent
    assert result["redactions"] >= 3


def test_redaction_catches_common_secret_shapes() -> None:
    samples = {
        "mail bob.smith+x@corp.example.org now": "bob.smith",
        "postgres://admin:hunter2secret@db.internal/app": "hunter2secret",
        "AKIAIOSFODNN7EXAMPLE": "AKIAIOSFODNN7EXAMPLE",
        "password = 'correct horse battery'": "correct horse",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----": "MIIEow",
        "kfx4Tq9ZsW2pLx7Vb3NcR8mJd6HyA1uGe5K": "kfx4Tq9",
    }
    for text, secret in samples.items():
        cleaned, count = redact(text)
        assert secret not in cleaned and count >= 1, text
    assert redact("How should passwords be stored and sessions expire?") == (
        "How should passwords be stored and sessions expire?", 0,
    )  # fmt: skip


# --- unavailable, missing or remote models ------------------------------------------------------


def test_missing_model_gives_an_actionable_message_and_is_never_downloaded(
    db: sqlite3.Connection, pid: str, ollama: FakeOllama
) -> None:
    adapter = OllamaAdapter("absent-model", ollama.port)
    status = adapter.status()
    assert status.enabled and not status.ready
    assert "ollama pull absent-model" in status.detail and "never downloads" in status.detail
    result = assistant.ask(db, pid, QUESTION, adapter)
    assert result["mode"] == "search" and result["results"]
    assert "Showing search results only" in result["notice"]
    assert all(path == "/api/tags" for path, _ in ollama.requests)
    assert _runs(db) == [("error", "model unavailable")]


def test_stopped_ollama_gives_an_actionable_message_and_no_remote_fallback(
    db: sqlite3.Connection, pid: str, outbound: list[str]
) -> None:
    adapter = OllamaAdapter("tiny", 9)  # nothing listens on the discard port
    assert "ollama serve" in adapter.status().detail
    result = assistant.ask(db, pid, QUESTION, adapter)
    assert result["mode"] == "search" and result["results"]
    assert outbound == []


@pytest.mark.parametrize(
    "name", ["gpt-oss:120b-cloud", "big:cloud", "http://evil/x", "a b", "", "../m"]
)
def test_cloud_and_malformed_model_names_are_refused(name: str) -> None:
    assert not valid_model_name(name)
    with pytest.raises(ModelUnavailable):
        OllamaAdapter(name)


def test_model_that_runs_remotely_is_refused(ollama: FakeOllama) -> None:
    ollama.models = [{"name": "proxy:latest", "model": "proxy:latest", "digest": "d",
                      "remote_host": "https://ollama.com", "remote_model": "big"}]  # fmt: skip
    status = OllamaAdapter("proxy", ollama.port).status()
    assert not status.ready and "only uses models that run on this computer" in status.detail


def test_redirects_and_bad_replies_are_not_followed_or_trusted(
    db: sqlite3.Connection, pid: str, ollama: FakeOllama, outbound: list[str]
) -> None:
    adapter = OllamaAdapter("tiny", ollama.port)
    for reply in (
        (302, b"", {"Location": "http://203.0.113.9/steal"}),
        (500, b"boom", {}),
        (200, b"not json", {}),
        (200, b"x" * (1024 * 1024 + 10), {}),
        (200, b'{"message": {"content": 42}}', {}),
    ):
        ollama.reply = reply
        with pytest.raises(ModelUnavailable):
            adapter.complete("s", "u", {})
    assert outbound == []


def test_proxy_settings_are_ignored(
    monkeypatch: pytest.MonkeyPatch, ollama: FakeOllama, outbound: list[str]
) -> None:
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "HTTPS_PROXY"):
        monkeypatch.setenv(name, "http://203.0.113.9:3128")
    assert OllamaAdapter("tiny", ollama.port).status().ready
    assert outbound == []


def test_enabling_is_an_explicit_setting(db: sqlite3.Connection, ollama: FakeOllama) -> None:
    settings.put(db, settings.AI_MODEL, "tiny")
    settings.put(db, settings.AI_PORT, str(ollama.port))
    assert isinstance(adapter_from_settings(db), NullAdapter), "a model name alone enables nothing"
    settings.put(db, settings.AI_ENABLED, "true")
    unapproved = adapter_from_settings(db).status()
    assert (unapproved.enabled, unapproved.ready) == (True, False), "no model file was approved"
    assert "kotidam ai enable --model tiny" in unapproved.detail
    assert ollama.requests == [], "an unapproved model is not even asked about"
    settings.put(db, settings.AI_MODEL_DIGEST, "abc123abc123")
    assert adapter_from_settings(db).status() == ModelStatus(
        True, True, "ollama", "tiny", "abc123abc123", "The local model is installed and ready."
    )


def test_adapter_interface_cannot_carry_tools() -> None:
    import inspect

    from kotidam.ai.adapter import ModelAdapter

    assert list(inspect.signature(ModelAdapter.complete).parameters) == [
        "self", "system", "user", "schema",
    ]  # fmt: skip
    # Only words and counts come back: nothing a model could use to ask for an action.
    assert set(Completion.__dataclass_fields__) == {"text", "model", "digest", "tokens"}

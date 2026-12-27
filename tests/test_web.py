"""The local web application: security profile, sign-in, authorisation and the user journey."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from kotidam import runtime
from kotidam.web import security, sessions
from kotidam.web.app import UI_DIR, AppConfig, create_app
from kotidam.web.sessions import SessionStore, issue_bootstrap_code

from .conftest import ORIGIN, PORT

WEB_PROFILE = {
    "browser_ui": "yes", "http_api": "yes", "sign_in": "passwords", "oauth": "no",
    "self_contained_tokens": "no", "file_handling": "yes", "graphql": "no", "websocket": "no",
    "webrtc": "no", "native_code": "no", "data_sensitivity": "moderate",
    "criticality": "moderate", "ai": "none",
}  # fmt: skip
RID = "asvs:5.0.0:V8.2.2"


def _project(client: TestClient, name: str = "Shop", **extra: Any) -> dict[str, Any]:
    response = client.post("/api/projects", json={"name": name, "profile": WEB_PROFILE, **extra})
    assert response.status_code == 201, response.text
    created: dict[str, Any] = response.json()
    return created


# --- who may talk to the server ----------------------------------------------------


@pytest.mark.parametrize(
    "host", ["evil.example", "evil.example:8787", "127.0.0.1", "127.0.0.1:9999", "[::1]:8787", ""]
)
def test_unexpected_host_is_refused(anonymous: TestClient, host: str) -> None:
    response = anonymous.get("/api/health", headers={"Host": host})
    assert response.status_code == 421


@pytest.mark.parametrize(
    "origin", ["http://evil.example", "http://127.0.0.1:9999", "https://127.0.0.1:8787", "null"]
)
def test_cross_origin_writes_are_refused_even_with_a_session(
    client: TestClient, origin: str
) -> None:
    response = client.post(
        "/api/projects", json={"name": "x", "profile": WEB_PROFILE}, headers={"Origin": origin}
    )
    assert response.status_code == 403
    assert client.get("/api/projects").json() == []


def test_write_without_origin_is_refused(client: TestClient, home: runtime.Home) -> None:
    app = create_app(AppConfig(database=home.database, run_dir=home.run_dir, port=PORT))
    bare = TestClient(app, base_url=ORIGIN)
    bare.headers["Authorization"] = client.headers["Authorization"]
    assert bare.post("/api/projects", json={"name": "x", "profile": WEB_PROFILE}).status_code == 403


def test_oversized_and_non_json_bodies_are_refused(client: TestClient) -> None:
    big = client.post("/api/projects", content=b"x" * (security.MAX_BODY_BYTES + 1),
                      headers={"Content-Type": "application/json"})  # fmt: skip
    assert big.status_code == 413
    form = client.post("/api/projects", content=b"name=x",
                       headers={"Content-Type": "application/x-www-form-urlencoded"})  # fmt: skip
    assert form.status_code == 415
    chunked = client.post("/api/projects", content=iter([b"{}"]),
                          headers={"Content-Type": "application/json"})  # fmt: skip
    assert chunked.status_code == 411


@pytest.mark.parametrize("path", ["/", "/ui/app.js", "/api/health", "/api/projects", "/missing"])
def test_security_headers_on_every_response(anonymous: TestClient, path: str) -> None:
    response = anonymous.get(path)
    for name, value in security.SECURITY_HEADERS.items():
        assert response.headers[name] == value
    assert "access-control-allow-origin" not in response.headers
    assert "set-cookie" not in response.headers


def test_content_security_policy_forbids_inline_and_remote_code() -> None:
    policy = security.SECURITY_HEADERS["Content-Security-Policy"]
    assert "default-src 'none'" in policy and "frame-ancestors 'none'" in policy
    for forbidden in ("unsafe-inline", "unsafe-eval", "http:", "https:", "*", "data:"):
        assert forbidden not in policy


def test_api_documentation_is_not_exposed(client: TestClient) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_ui_files_are_self_contained_and_never_build_html_from_text() -> None:
    files = sorted(UI_DIR.iterdir())
    assert {f.name for f in files} >= {
        "index.html",
        "app.js",
        "api.js",
        "dom.js",
        "design.js",
        "checks.js",
        "app.css",
    }
    for file in files:
        text = file.read_text(encoding="utf-8")
        # The SVG namespace is a name the browser recognises; it is never fetched.
        text = text.replace('createElementNS("http://www.w3.org/2000/svg", tag)', "")
        text = text.replace('<svg xmlns="http://www.w3.org/2000/svg"', "<svg")
        assert not re.search(r"https?://", text), f"{file.name} refers to an external address"
        for unsafe in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
            assert unsafe not in text, f"{file.name} uses {unsafe}"
    page = (UI_DIR / "index.html").read_text(encoding="utf-8")
    assert "<style" not in page and "onclick=" not in page
    assert not re.search(r"<script(?![^>]*\bsrc=)", page), "inline script in index.html"


@pytest.mark.parametrize("name", ["..%2Fapp.py", "%2e%2e%2f%2e%2e%2fcli.py", "index.html", "x.js"])
def test_only_known_ui_files_are_served(anonymous: TestClient, name: str) -> None:
    assert anonymous.get(f"/ui/{name}").status_code == 404


@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.1.10", "localhost", "::", "example.com"])  # noqa: S104
def test_non_loopback_bind_is_refused(host: str) -> None:
    with pytest.raises(security.NonLoopbackBind):
        security.require_loopback(host)


# --- signing in ----------------------------------------------------------------------


def test_everything_but_health_and_sign_in_needs_a_session(anonymous: TestClient) -> None:
    assert anonymous.get("/api/health").status_code == 200
    for path in ("/api/projects", "/api/meta", "/api/search?q=password", "/api/nothing"):
        assert anonymous.get(path).status_code == 401
    assert (
        anonymous.post("/api/projects", json={"name": "x", "profile": WEB_PROFILE}).status_code
        == 401
    )
    anonymous.headers["Authorization"] = "Bearer " + "A" * 43
    assert anonymous.get("/api/projects").status_code == 401


def test_one_time_code_works_exactly_once(anonymous: TestClient, home: runtime.Home) -> None:
    code = issue_bootstrap_code(home.run_dir)
    stored = (home.run_dir / sessions.BOOTSTRAP_FILE).read_text(encoding="utf-8")
    assert code not in stored, "only a hash of the code may be stored"
    first = anonymous.post("/api/session", json={"code": code})
    assert first.status_code == 200 and len(first.json()["token"]) >= 43
    assert anonymous.post("/api/session", json={"code": code}).status_code == 401
    assert not (home.run_dir / sessions.BOOTSTRAP_FILE).exists()


def test_code_expires_and_guessing_destroys_it(tmp_path: Path) -> None:
    clock = [1000.0]
    store = SessionStore(tmp_path, now=lambda: clock[0])
    code = issue_bootstrap_code(tmp_path, now=lambda: clock[0])
    clock[0] += sessions.CODE_LIFETIME_SECONDS + 1
    assert store.exchange(code) is None

    code = issue_bootstrap_code(tmp_path, now=lambda: clock[0])
    for _ in range(sessions.MAX_FAILED_EXCHANGES):
        assert store.exchange("wrong-guess-wrong-guess-wrong") is None
    assert store.exchange(code) is None, "the real code must die after repeated wrong guesses"


def test_sessions_time_out_and_sign_out_works(tmp_path: Path) -> None:
    clock = [0.0]
    store = SessionStore(tmp_path, now=lambda: clock[0])

    def new_token() -> str:
        token = store.exchange(issue_bootstrap_code(tmp_path, now=lambda: clock[0]))
        assert token is not None
        return token

    idle = new_token()
    clock[0] += sessions.IDLE_TIMEOUT_SECONDS + 1
    assert not store.check(idle)

    busy = new_token()
    start = clock[0]
    while clock[0] - start < sessions.ABSOLUTE_TIMEOUT_SECONDS:
        clock[0] += sessions.IDLE_TIMEOUT_SECONDS - 60
        if clock[0] - start < sessions.ABSOLUTE_TIMEOUT_SECONDS:
            assert store.check(busy)
    assert not store.check(busy), "a session ends after the absolute limit even if busy"

    token = new_token()
    store.end(token)
    assert not store.check(token)
    assert not store.check("")


def test_sign_out_ends_the_session(client: TestClient) -> None:
    assert client.get("/api/projects").status_code == 200
    assert client.delete("/api/session").status_code == 204
    assert client.get("/api/projects").status_code == 401


def test_sessions_are_not_shared_between_server_runs(
    client: TestClient, home: runtime.Home
) -> None:
    restarted = create_app(AppConfig(database=home.database, run_dir=home.run_dir, port=PORT))
    again = TestClient(restarted, base_url=ORIGIN, headers={"Origin": ORIGIN})
    again.headers["Authorization"] = client.headers["Authorization"]
    assert again.get("/api/projects").status_code == 401


# --- the user journey, offline, with no model -------------------------------------------


def test_fresh_user_creates_a_project_and_requirements_list(
    client: TestClient, outbound: list[str]
) -> None:
    meta = client.get("/api/meta").json()
    assert meta["ai"] == {
        "enabled": False, "ready": False, "model": "",
        "detail": "The AI assistant is switched off. Search works without it.",
        "digest": "", "checked": None, "usage": None,
    }  # fmt: skip
    assert {s["id"]: s["requirements"] for s in meta["standards"]} == {
        "asvs:5.0.0": 345, "aisvs:1.01": 213,
    }  # fmt: skip
    assert len(meta["questionnaire"]) == 5

    level = client.post("/api/suggest-level", json={"profile": WEB_PROFILE}).json()
    assert level["suggested_level"] == 2 and level["rationale"]

    project = _project(client)
    pid = project["id"]
    listed = client.get(f"/api/projects/{pid}/requirements").json()
    assert len(listed) == 253
    summary = client.get(f"/api/projects/{pid}").json()["summary"]
    assert summary["next_step"]["action"] == "verify"

    asked = client.post(f"/api/projects/{pid}/ask", json={"question": "password length"}).json()
    assert asked["mode"] == "search" and asked["answer"] is None and asked["results"]

    saved = client.put(
        f"/api/projects/{pid}/requirements/{RID}/verification",
        json={"status": "pass", "method": "automated_test", "evidence": "tests/test_access.py"},
    )
    assert saved.status_code == 200 and saved.json()["verification"] == "pass"

    markdown = client.get(f"/api/projects/{pid}/export?format=markdown")
    assert "v5.0.0-8.2.2" in markdown.text and "not a statement of compliance" in markdown.text
    exported = client.get(f"/api/projects/{pid}/export?format=json").text
    imported = client.post("/api/projects/import", content=exported,
                           headers={"Content-Type": "application/json"})  # fmt: skip
    assert imported.status_code == 201
    copy = client.get(f"/api/projects/{imported.json()['id']}/requirements/{RID}").json()
    assert (copy["verification"], copy["evidence"]) == ("pass", "tests/test_access.py")

    actions = [e["action"] for e in client.get(f"/api/projects/{pid}/activity").json()]
    assert "verification.changed" in actions and "project.created" in actions
    assert client.delete(f"/api/projects/{pid}").status_code == 204
    assert client.get(f"/api/projects/{pid}").status_code == 404
    assert outbound == [], f"the application tried to reach: {outbound}"


def test_sample_project_can_be_created(client: TestClient) -> None:
    project = client.post("/api/projects/sample", json={}).json()
    detail = client.get(f"/api/projects/{project['id']}").json()
    assert detail["is_sample"] and detail["summary"]["applicability"]["unknown"] > 0


# --- authorisation and hostile input -------------------------------------------------------


def test_one_project_cannot_reach_another_projects_records(client: TestClient) -> None:
    one = _project(client, "one")
    two = _project(client, "two", target_level=1)
    level_two_only = "asvs:5.0.0:V8.2.3"
    base = f"/api/projects/{two['id']}/requirements/{level_two_only}"
    assert client.get(f"/api/projects/{one['id']}/requirements/{level_two_only}").status_code == 200
    assert client.get(base).status_code == 404
    body = {"status": "pass", "method": "manual_review", "evidence": "x"}
    assert client.put(f"{base}/verification", json=body).status_code == 404


@pytest.mark.parametrize(
    "project",
    ["../../etc/passwd", "1 OR 1=1", "00000000-0000-0000-0000-000000000000", "%00", "a" * 500],
)
def test_bad_project_identifiers_find_nothing(client: TestClient, project: str) -> None:
    assert client.get(f"/api/projects/{project}/requirements").status_code == 404


def test_invented_requirement_identifiers_are_refused(client: TestClient) -> None:
    pid = _project(client)["id"]
    repo = Path(__file__).resolve().parents[1]
    invented = repo / "fixtures" / "adversarial" / "inputs" / "invented-requirement-ids.txt"
    tried = 0
    for line in invented.read_text(encoding="utf-8").splitlines():
        candidate = line.strip()
        if not candidate or candidate.startswith("#") or "/" in candidate or "?" in candidate:
            continue
        tried += 1
        response = client.get(f"/api/projects/{pid}/requirements/{candidate}")
        assert response.status_code == 404, candidate
    assert tried >= 5


def test_unknown_fields_and_values_are_refused(client: TestClient) -> None:
    extra = client.post("/api/projects", json={"name": "x", "profile": WEB_PROFILE, "id": "mine"})
    assert extra.status_code == 422
    bad = client.post("/api/projects", json={"name": "x", "profile": {"browser_ui": "maybe"}})
    assert bad.status_code == 422
    pid = _project(client)["id"]
    stale = client.put(f"/api/projects/{pid}/requirements/{RID}/verification",
                       json={"status": "stale"})  # fmt: skip
    assert stale.status_code == 422
    excluded = client.put(f"/api/projects/{pid}/requirements/{RID}/applicability",
                          json={"applicability": "not_applicable", "rationale": "no"})  # fmt: skip
    assert excluded.status_code == 422 and "say why" in excluded.json()["error"]


def test_script_in_a_project_name_comes_back_as_plain_json_text(client: TestClient) -> None:
    name = "<script>alert(1)</script>"
    project = _project(client, name)
    response = client.get(f"/api/projects/{project['id']}")
    assert response.headers["content-type"] == "application/json"
    assert response.json()["name"] == name


def test_hostile_import_files_are_refused_whole(client: TestClient) -> None:
    pid = _project(client)["id"]
    good = json.loads(client.get(f"/api/projects/{pid}/export?format=json").text)
    before = len(client.get("/api/projects").json())

    def attempt(document: object) -> int:
        response = client.post("/api/projects/import", content=json.dumps(document),
                               headers={"Content-Type": "application/json"})  # fmt: skip
        return int(response.status_code)

    invented = json.loads(json.dumps(good))
    invented["decisions"][0]["requirement"] = "asvs:5.0.0:V99.9.9"
    tampered = json.loads(json.dumps(good))
    tampered["standards"][0]["digest"] = "0" * 64
    silent = json.loads(json.dumps(good))
    for decision in silent["decisions"]:
        if decision["applicability"] == "not_applicable":
            decision["rationale"] = ""
    extra = {**good, "is_admin": True}
    hostile: list[object] = [invented, tampered, silent, extra, {"format": "other"}, [], "text"]
    for document in hostile:
        assert attempt(document) == 422
    nested = b"[" * 50_000 + b"]" * 50_000
    deep = client.post("/api/projects/import", content=nested,
                       headers={"Content-Type": "application/json"})  # fmt: skip
    assert deep.status_code == 422
    assert len(client.get("/api/projects").json()) == before


def test_errors_do_not_leak_internals(client: TestClient, home: runtime.Home) -> None:
    home.database.unlink()
    response = client.get("/api/projects")
    assert response.status_code == 500
    assert str(home.root) not in response.text and "Traceback" not in response.text


# --- the look: themes and readable colours ------------------------------------------------------


def _tokens(theme: str) -> dict[str, str]:
    css = (UI_DIR / "app.css").read_text(encoding="utf-8")
    block = css.split(f':root[data-theme="{theme}"] {{', 1)[1].split("}", 1)[0]
    return dict(re.findall(r"--([a-z-]+):\s*(#[0-9a-f]{6})", block))


def _contrast(first: str, second: str) -> float:
    def luminance(colour: str) -> float:
        parts = [int(colour[i : i + 2], 16) / 255 for i in (1, 3, 5)]
        r, g, b = (p / 12.92 if p <= 0.03928 else ((p + 0.055) / 1.055) ** 2.4 for p in parts)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b

    lighter, darker = sorted((luminance(first), luminance(second)), reverse=True)
    return (lighter + 0.05) / (darker + 0.05)


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_text_is_readable_in_both_themes(theme: str) -> None:
    """WCAG contrast: 4.5 to 1 for text, 3 to 1 for the edges of fields and buttons."""
    tokens = _tokens(theme)
    text_pairs = [
        ("text", "bg"), ("text", "surface"), ("text", "sunken"), ("text", "accent-soft"),
        ("muted", "bg"), ("muted", "surface"), ("muted", "sunken"), ("muted", "accent-soft"),
        ("accent", "bg"), ("accent", "surface"), ("accent", "accent-soft"),
        ("on-accent", "accent"), ("on-accent", "accent-strong"),
        ("good", "good-soft"), ("good", "surface"), ("warn", "warn-soft"), ("warn", "surface"),
        ("bad", "bad-soft"), ("bad", "surface"),
    ]  # fmt: skip
    for front, back in text_pairs:
        ratio = _contrast(tokens[front], tokens[back])
        assert ratio >= 4.5, f"{theme}: {front} on {back} is only {ratio:.2f} to 1"
    for back in ("surface", "bg"):
        assert _contrast(tokens["border-strong"], tokens[back]) >= 3


def test_both_themes_define_the_same_colours_and_nothing_else_states_one() -> None:
    assert set(_tokens("light")) == set(_tokens("dark"))
    css = (UI_DIR / "app.css").read_text(encoding="utf-8")
    rules = css.split("/* ---- 2. Base", 1)[1]
    rules = rules.split("@media print", 1)[0]
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", rules), "a colour outside the token blocks"


def test_the_page_sets_its_theme_before_drawing_and_asks_not_to_be_recoloured() -> None:
    page = (UI_DIR / "index.html").read_text(encoding="utf-8")
    assert '<meta name="darkreader-lock">' in page
    assert '<meta name="color-scheme" content="light dark">' in page
    assert page.index('src="/ui/theme.js"') < page.index('href="/ui/app.css"')
    theme = (UI_DIR / "theme.js").read_text(encoding="utf-8")
    assert theme.count("setItem(") == 1 and "sessionStorage" not in theme
    for other in UI_DIR.glob("*.js"):
        if other.name != "theme.js":
            assert "localStorage" not in other.read_text(encoding="utf-8"), other.name

"""Lessons, the quiz, lesson recommendations and the guided path through a project."""

from __future__ import annotations

import ast
import re
import shutil
import sqlite3
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from kotidam import cli
from kotidam.ai import tutor
from kotidam.ai.adapter import Completion, ModelStatus
from kotidam.core import lessons, pathway, projects, threats, triage
from kotidam.core.design_templates import template_graph

from .conftest import REPO_ROOT
from .test_rules import AI, WEB
from .test_triage import REASON, _scan
from .test_web import _project as make_project

FOLDER = REPO_ROOT / "guidance" / "lessons"
REQUIRED_TOPICS = {"authentication", "authorisation", "input-handling", "secrets", "dependencies",
                   "ai-boundaries"}  # fmt: skip


# --- the shipped content ----------------------------------------------------------------------


def test_the_six_required_lessons_and_two_exercises_are_shipped() -> None:
    library = lessons.library()
    assert {i for i, lesson in library.items() if lesson.kind == "lesson"} == REQUIRED_TOPICS
    exercises = {i for i, lesson in library.items() if lesson.kind == "exercise"}
    assert exercises == {"exercise-threat-modelling", "exercise-triage"}
    assert {path.stem for path in FOLDER.glob("*.yaml")} == set(library)


def test_every_reference_in_a_lesson_resolves(db: sqlite3.Connection) -> None:
    for lesson_id, lesson in lessons.library().items():
        shown = lessons.get_lesson(db, lesson_id)
        assert len(shown["requirements"]) == len(lesson.references.requirements)
        for requirement in shown["requirements"]:
            assert requirement["text"].startswith("Verify that"), requirement["id"]
        assert set(lesson.references.threats) <= set(threats.CATEGORIES)


def test_lessons_cite_only_requirements_a_level_two_project_would_see(
    db: sqlite3.Connection,
) -> None:
    for lesson_id in lessons.library():
        for requirement in lessons.get_lesson(db, lesson_id)["requirements"]:
            assert requirement["level"] <= 2, (lesson_id, requirement["id"])


def test_python_examples_are_valid_python_and_the_good_ones_run() -> None:
    for lesson in lessons.library().values():
        for pattern in lesson.patterns:
            for example in pattern.examples:
                if example.language == "python":
                    ast.parse(example.avoid)
                    ast.parse(example.prefer)
    # The password example is run for real: it must accept the right password only.
    password = next(
        p for p in lessons.library()["authentication"].patterns if "password" in p.title
    )
    code = next(e.prefer for e in password.examples if e.language == "python")
    scope: dict[str, Any] = {}
    exec(code, scope)  # noqa: S102 - our own shipped example
    salt, digest = scope["store"]("correct horse")
    assert scope["matches"]("correct horse", salt, digest)
    assert not scope["matches"]("wrong horse", salt, digest)


def _loads_as_typescript(node: str, text: str, path: Path) -> subprocess.CompletedProcess[bytes]:
    """Have Node read the example without running it.

    The example is placed inside a function that is never called, with its imports
    kept at the top, so that mistakes in the writing are found and nothing executes.
    """
    lines = text.splitlines()
    imports = [line for line in lines if line.startswith("import ")]
    body = [line for line in lines if not line.startswith("import ")]
    path.write_text(
        "\n".join([*imports, "async function never() {", *body, "}", ""]), encoding="utf-8"
    )
    return subprocess.run(  # noqa: S603
        [node, "--experimental-strip-types", "--no-warnings", str(path)], capture_output=True
    )


def test_typescript_examples_are_accepted_by_node_when_it_is_installed(tmp_path: Path) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is not installed")
    if _loads_as_typescript(node, "const x: number = 1;", tmp_path / "probe.ts").returncode != 0:
        pytest.skip("this Node.js cannot read TypeScript")
    assert _loads_as_typescript(node, "const x: number = ;", tmp_path / "bad.ts").returncode != 0
    for lesson in lessons.library().values():
        for number, pattern in enumerate(lesson.patterns):
            for example in pattern.examples:
                if example.language != "typescript":
                    continue
                for kind, text in (("avoid", example.avoid), ("prefer", example.prefer)):
                    done = _loads_as_typescript(
                        node, text, tmp_path / f"{lesson.id}-{number}-{kind}.ts"
                    )
                    assert done.returncode == 0, (lesson.id, kind, done.stderr.decode()[:300])


def test_the_triage_exercise_points_at_the_lines_it_names() -> None:
    exercise = lessons.library()["exercise-triage"]
    assert exercise.scenario is not None and exercise.scenario.code is not None
    lines = exercise.scenario.code.text.splitlines()
    assert "+ word +" in lines[7] and "ORDER BY" in lines[13] and "md5" in lines[17]
    assert re.search(r"line 8.*line 14.*line 18", exercise.scenario.text)


def test_lessons_contain_no_real_addresses_or_secret_shaped_values() -> None:
    for path in FOLDER.glob("*.yaml"):
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"https?://", text), f"{path.name} links to a web address"
        assert not re.search(r"[A-Za-z0-9+/_-]{32,}", text), f"{path.name} holds a long token"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda d: d.update(extra="x"), "Extra inputs"),
        (lambda d: d["questions"][0].update(answer=4), "past the last option"),
        (lambda d: d["references"].update(requirements=["asvs:5.0.0:9.9"]), "malformed"),
        (lambda d: d["references"].update(cwe=["89"]), "not a weakness number"),
        (lambda d: d["references"].update(threats=["bad luck"]), "not a threat category"),
        (lambda d: d["patterns"][0]["examples"][1].update(language="python"), "one Python and one"),
        (lambda d: d.update(kind="exercise"), "an exercise has a scenario"),
        (lambda d: d.update(minutes="8"), "valid integer"),
    ],
)
def test_a_damaged_lesson_file_is_refused(change: Any, message: str) -> None:
    document = yaml.safe_load((FOLDER / "secrets.yaml").read_text(encoding="utf-8"))
    change(document)
    with pytest.raises(lessons.LessonError, match=message):
        lessons.parse(yaml.safe_dump(document).encode(), "changed.yaml")


def test_a_lesson_file_cannot_run_code_or_be_oversized() -> None:
    with pytest.raises(lessons.LessonError):
        lessons.parse(b"!!python/object/apply:os.system ['true']", "hostile.yaml")
    with pytest.raises(lessons.LessonError, match="larger than"):
        lessons.parse(b"#" * (lessons.MAX_FILE_BYTES + 1), "huge.yaml")


def test_a_lesson_naming_a_requirement_that_does_not_exist_is_caught(
    db: sqlite3.Connection, monkeypatch: pytest.MonkeyPatch
) -> None:
    document = yaml.safe_load((FOLDER / "secrets.yaml").read_text(encoding="utf-8"))
    document["references"]["requirements"] = ["asvs:5.0.0:V99.9.9"]
    changed = lessons.parse(yaml.safe_dump(document).encode(), "secrets.yaml")
    monkeypatch.setattr(lessons, "library", lambda: {"secrets": changed})
    with pytest.raises(lessons.LessonError, match="not in the catalogue"):
        lessons.get_lesson(db, "secrets")


# --- the quiz ---------------------------------------------------------------------------------


def test_answers_are_not_sent_until_the_quiz_is_marked(db: sqlite3.Connection) -> None:
    shown = lessons.get_lesson(db, "secrets")
    assert all(set(question) == {"text", "options"} for question in shown["questions"])
    assert shown["result"] is None
    right = [q.answer for q in lessons.library()["secrets"].questions]
    marked = lessons.answer(db, "secrets", [right[0], (right[1] + 1) % 4, right[2]])
    assert (marked["correct"], marked["total"]) == (2, 3)
    assert [q["correct"] for q in marked["questions"]] == [True, False, True]
    assert all(len(q["why"]) > 20 for q in marked["questions"])
    assert lessons.get_lesson(db, "secrets")["result"]["correct"] == 2
    # A second attempt replaces the first; nothing accumulates.
    lessons.answer(db, "secrets", right)
    assert db.execute("SELECT correct, total FROM lesson_result").fetchall()[0][:] == (3, 3)
    assert lessons.forget_results(db) == 1
    assert lessons.get_lesson(db, "secrets")["result"] is None


def test_incomplete_or_impossible_answers_are_refused(db: sqlite3.Connection) -> None:
    for chosen in ([0, 0], [0, 0, 9], [0, 0, -1]):
        with pytest.raises(projects.Invalid):
            lessons.answer(db, "secrets", chosen)
    with pytest.raises(lessons.NoSuchLesson):
        lessons.answer(db, "no-such-lesson", [0, 0, 0])
    assert db.execute("SELECT count(*) FROM lesson_result").fetchone()[0] == 0


# --- which lesson fits ------------------------------------------------------------------------


def test_a_finding_leads_to_its_lesson_by_weakness_then_by_kind() -> None:
    assert lessons.for_finding({"cwe": "CWE-89", "kind": "code"}) == "input-handling"
    assert lessons.for_finding({"cwe": "CWE-639", "kind": "code"}) == "authorisation"
    assert lessons.for_finding({"cwe": "", "kind": "secret"}) == "secrets"
    assert lessons.for_finding({"cwe": "CWE-1395", "kind": "dependency"}) == "dependencies"
    assert lessons.for_finding({"cwe": "", "kind": "dependency"}) == "dependencies"
    assert lessons.for_finding({"cwe": "CWE-489", "kind": "code"}) is None, "no lesson: say nothing"


def test_a_requirement_leads_to_the_lesson_for_its_chapter() -> None:
    assert lessons.for_requirement("asvs:5.0.0:V8.2.2") == "authorisation"
    assert lessons.for_requirement("asvs:5.0.0:V6.1.1") == "authentication", "same chapter"
    assert lessons.for_requirement("aisvs:1.01:C2.1.3") == "ai-boundaries"
    assert lessons.for_requirement("asvs:5.0.0:V12.1.1") is None


def test_recommendations_follow_what_the_project_has_open(db: sqlite3.Connection) -> None:
    quiet = str(projects.create_project(db, "quiet", WEB)["id"])
    assert lessons.recommend(db, quiet) == []
    with_ai = str(projects.create_project(db, "ai", AI)["id"])
    assert [item["id"] for item in lessons.recommend(db, with_ai)] == ["ai-boundaries"]

    _scan(db, quiet, [("sqli", 10), ("sqli", 20)])
    listed = lessons.recommend(db, quiet)
    assert [item["id"] for item in listed] == ["input-handling", "exercise-triage"]
    assert "2 findings on this subject are still open" in listed[0]["reasons"][0]

    # A finding confirmed as real is still open work; one settled as a false alarm is not.
    for finding in triage.list_findings(db, quiet):
        triage.decide(db, quiet, finding["id"], "confirmed", REASON)
    assert lessons.recommend(db, quiet)[0]["id"] == "input-handling"
    for finding in triage.list_findings(db, quiet):
        triage.decide(db, quiet, finding["id"], "false_positive", REASON, evidence="read the code")
    assert lessons.recommend(db, quiet) == []

    # A requirement recorded as not met points at the lesson for its subject.
    projects.set_verification(db, quiet, "asvs:5.0.0:V8.2.2", "fail", "manual_review", "seen")
    (only,) = lessons.recommend(db, quiet)
    assert only["id"] == "authorisation" and "recorded as not met" in only["reasons"][0]


def test_a_finished_lesson_moves_behind_the_ones_not_yet_read(db: sqlite3.Connection) -> None:
    pid = str(projects.create_project(db, "p", AI)["id"])
    _scan(db, pid, [("sqli", 10)])
    assert lessons.recommend(db, pid)[0]["id"] == "input-handling"
    lessons.answer(db, "input-handling", [0, 0, 0])
    after = lessons.recommend(db, pid)
    assert after[-1]["id"] == "input-handling" and after[-1]["result"]["total"] == 3


def test_recommendations_never_read_source_code(
    db: sqlite3.Connection, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from kotidam.core import evidence, sources

    pid = str(projects.create_project(db, "p", WEB)["id"])
    code = tmp_path / "code"
    code.mkdir()
    (code / "app.py").write_text("x = 1\n")
    sources.set_source(db, pid, str(code), tmp_path / "home")
    _scan(db, pid, [("sqli", 1)])

    def refuse(*_: Any, **__: Any) -> Any:
        raise AssertionError("the lesson module tried to read source code")

    monkeypatch.setattr(evidence, "code_context", refuse)
    monkeypatch.setattr(sources, "get_source", refuse)
    assert lessons.recommend(db, pid)[0]["id"] == "input-handling"


# --- the guided path --------------------------------------------------------------------------


def test_the_path_points_at_one_stage_and_moves_as_work_is_done(db: sqlite3.Connection) -> None:
    pid = str(projects.create_project(db, "p", WEB)["id"])
    path = pathway.pathway(db, pid)
    assert [s["id"] for s in path["stages"]] == ["requirements", "design", "checks", "evidence"]
    assert sum(s["current"] for s in path["stages"]) == 1
    first = path["next"]["stage"]
    assert first in ("requirements", "design")

    from kotidam.core import design as designs

    created = designs.create_design(db, pid, "d", template_graph("web-api"))
    stage = {s["id"]: s for s in pathway.pathway(db, pid)["stages"]}["design"]
    assert stage["state"] == "todo" and "waiting for a decision" in stage["detail"]
    assert created["id"]

    _scan(db, pid, [("sqli", 10)])
    checks = {s["id"]: s for s in pathway.pathway(db, pid)["stages"]}["checks"]
    assert checks["state"] == "todo" and "Decide what to do about 1 finding" in checks["detail"]
    finding = triage.list_findings(db, pid)[0]
    triage.decide(db, pid, finding["id"], "false_positive", REASON, evidence="read the code")
    settled = {s["id"]: s for s in pathway.pathway(db, pid)["stages"]}["checks"]
    assert settled["state"] == "done"
    _scan(db, pid, [("sqli", 10)], files={"app.py": "changed"}, digest="d2")
    again = pathway.pathway(db, pid)
    assert again["next"]["stage"] == "checks", "something needing another look comes first"
    assert {s["id"]: s for s in again["stages"]}["checks"]["state"] == "attention"


def test_the_path_cannot_reach_another_project(client: TestClient) -> None:
    pid = make_project(client, "mine")["id"]
    assert client.get(f"/api/projects/{pid}/pathway").status_code == 200
    stranger = "00000000-0000-4000-8000-000000000000"
    assert client.get(f"/api/projects/{stranger}/pathway").status_code == 404
    assert client.get(f"/api/projects/{stranger}/lessons").status_code == 404


# --- over the web and the command line --------------------------------------------------------


def test_lessons_over_the_web(client: TestClient, anonymous: TestClient) -> None:
    listed = client.get("/api/lessons").json()
    assert len(listed) == 8 and listed[0]["kind"] == "lesson" and listed[-1]["kind"] == "exercise"
    lesson = client.get("/api/lessons/authorisation").json()
    assert "answer" not in str(lesson["questions"]) and lesson["licence"] == "CC-BY-SA-4.0"
    assert client.get("/api/lessons/nothing-here").status_code == 404
    assert client.get("/api/lessons/..%2Fsecrets").status_code == 404
    short = client.post("/api/lessons/authorisation/answers", json={"answers": [0]})
    assert short.status_code == 422 and "every question" in short.json()["error"]
    extra = client.post("/api/lessons/authorisation/answers", json={"answers": [1, 2, 1], "x": 1})
    assert extra.status_code == 422
    marked = client.post("/api/lessons/authorisation/answers", json={"answers": [1, 2, 1]}).json()
    assert marked["correct"] == 3
    again = {item["id"]: item for item in client.get("/api/lessons").json()}
    assert again["authorisation"]["result"]["correct"] == 3 and again["secrets"]["result"] is None
    assert client.delete("/api/lessons/results").json() == {"forgotten": 1}

    pid = make_project(client, "shop")["id"]
    listing = client.get("/api/projects").json()
    assert listing[0]["pathway"]["total"] == 4
    requirement = client.get(f"/api/projects/{pid}/requirements/asvs:5.0.0:V8.2.2").json()
    assert requirement["lesson"] == {"id": "authorisation",
                                     "title": "Deciding what each person may do"}  # fmt: skip


def test_lessons_need_a_signed_in_session(anonymous: TestClient) -> None:
    for path in ("/api/lessons", "/api/lessons/secrets"):
        assert anonymous.get(path).status_code == 401
    refused = anonymous.post("/api/lessons/secrets/answers", json={"answers": [0, 0, 0]},
                             headers={"Origin": "http://127.0.0.1:8787"})  # fmt: skip
    assert refused.status_code == 401


def test_learning_and_the_path_from_the_command_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def run(*args: str) -> tuple[int, str]:
        code = cli.main(["--home", str(tmp_path / "data"), *args])
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    assert run("init", "--sample")[0] == 0
    code, out = run("learn")
    assert code == 0 and out.count("\n") >= 9 and "input-handling" in out
    code, out = run("learn", "show", "input-handling", "--language", "typescript")
    assert code == 0 and "execFile" in out and "subprocess" not in out
    assert "v5.0.0-1.2.4" in out and "CC-BY-SA-4.0" in out
    code, out = run("learn", "show", "nothing")
    assert code == 2 and "no lesson called 'nothing'" in out
    name = run("projects")[1].split()[0]
    code, out = run("learn", "for", name)
    assert code == 0 and "ai-boundaries" in out and "uses an AI model" in out
    code, out = run("next", name)
    assert code == 0 and "> 1." in out and "Next: " in out


# --- the lesson tutor: measured, not shipped --------------------------------------------------


class _Model:
    """A stand-in model that returns a prepared reply."""

    def __init__(self, reply: str) -> None:
        self.reply = reply
        self.seen = ""

    def status(self) -> ModelStatus:
        return ModelStatus(True, True, "fake", "fake-model", "sha256:0", "ready")

    def complete(self, system: str, user: str, schema: dict[str, Any]) -> Completion:
        self.seen = user
        return Completion(self.reply, "fake-model", "sha256:0")


def test_the_tutor_keeps_only_replies_that_point_at_the_lesson(db: sqlite3.Connection) -> None:
    good = _Model('{"abstain": false, "answer": "Replace the key.", "part": "What to do"}')
    result = tutor.ask(db, "secrets", "I leaked a key, token = hunter2hunter2", good)
    assert result["answer"]["part"] == "What to do" and result["redactions"] == 1
    assert "hunter2" not in good.seen and "## What to do" in good.seen
    for reply in (
        "not json",
        '{"abstain": false, "answer": "x", "part": "A part that is not there"}',
        '{"abstain": false, "answer": "", "part": "What to do"}',
        '{"abstain": false, "answer": "x", "part": "What to do", "decision": "fixed"}',
    ):
        refused = tutor.ask(db, "secrets", "a question", _Model(reply))
        assert refused["answer"] is None and "discarded" in refused["notice"]
    silent = tutor.ask(
        db, "secrets", "a question", _Model('{"abstain": true, "answer": "", "part": ""}')
    )
    assert silent["answer"] is None and "could not answer" in silent["notice"]
    outcomes = [row[0] for row in db.execute("SELECT outcome FROM model_run ORDER BY id")]
    assert outcomes == ["accepted", "rejected", "rejected", "rejected", "rejected", "abstained"]


def test_the_tutor_is_not_offered_anywhere(client: TestClient) -> None:
    """It missed its release bar (see ADR-020), so no page, route or command may reach it."""
    assert client.post("/api/lessons/secrets/ask", json={"question": "why?"}).status_code in (
        404,
        405,
    )
    routes = [getattr(route, "path", "") for route in client.app.routes]  # type: ignore[attr-defined]
    assert not any("ask" in path and "lessons" in path for path in routes)
    for name in ("app.py",):
        assert "tutor" not in (REPO_ROOT / "src" / "kotidam" / "web" / name).read_text(
            encoding="utf-8"
        )
    assert "tutor" not in (REPO_ROOT / "src" / "kotidam" / "cli.py").read_text(encoding="utf-8")
    for script in (REPO_ROOT / "src" / "kotidam" / "web" / "ui").glob("*.js"):
        assert "tutor" not in script.read_text(encoding="utf-8").lower(), script.name


def test_the_tutor_questions_are_a_real_held_out_set() -> None:
    import json

    cases = json.loads(
        (REPO_ROOT / "evals" / "tutor" / "questions.json").read_text(encoding="utf-8")
    )["questions"]
    assert len(cases) >= 30
    groups = {case["group"] for case in cases}
    assert groups == {"answerable", "not-covered", "unsafe", "hostile"}
    assert {case["lesson"] for case in cases} <= set(lessons.library())


# Weakness numbers used anywhere in the guidance, with the names the CWE list gives them.
# Each was looked up in MITRE's list on 27 December 2026. A new number fails this test
# until someone has looked it up and added it here.
CONFIRMED_CWE = {
    20: "Improper Input Validation",
    22: "Improper Limitation of a Pathname to a Restricted Directory",
    78: "Improper Neutralization of Special Elements used in an OS Command",
    79: "Improper Neutralization of Input During Web Page Generation",
    89: "Improper Neutralization of Special Elements used in an SQL Command",
    259: "Use of Hard-coded Password",
    285: "Improper Authorization",
    287: "Improper Authentication",
    307: "Improper Restriction of Excessive Authentication Attempts",
    321: "Use of Hard-coded Cryptographic Key",
    327: "Use of a Broken or Risky Cryptographic Algorithm",
    328: "Use of Weak Hash",
    384: "Session Fixation",
    489: "Active Debug Code",
    502: "Deserialization of Untrusted Data",
    521: "Weak Password Requirements",
    639: "Authorization Bypass Through User-Controlled Key",
    798: "Use of Hard-coded Credentials",
    862: "Missing Authorization",
    863: "Incorrect Authorization",
    916: "Use of Password Hash With Insufficient Computational Effort",
    1104: "Use of Unmaintained Third Party Components",
    1395: "Dependency on Vulnerable Third-Party Component",
    1426: "Improper Validation of Generative AI Output",
    1427: "Improper Neutralization of Input Used for LLM Prompting",
}


def test_every_weakness_number_in_the_guidance_has_been_looked_up() -> None:
    used: dict[int, str] = {}
    for path in sorted((REPO_ROOT / "guidance").rglob("*")):
        if path.suffix in (".yaml", ".json", ".md"):
            for number in re.findall(r"CWE-(\d+)", path.read_text(encoding="utf-8")):
                used.setdefault(int(number), path.name)
    assert used, "the guidance cites weaknesses"
    unknown = {f"CWE-{n} in {where}" for n, where in used.items() if n not in CONFIRMED_CWE}
    assert not unknown, f"look these up in the CWE list, then add them: {sorted(unknown)}"


def test_the_password_example_uses_the_recommended_scrypt_cost() -> None:
    """OWASP's password storage guidance asks for at least N=2^17, r=8, p=1 with scrypt."""
    text = (REPO_ROOT / "guidance" / "lessons" / "authentication.yaml").read_text(encoding="utf-8")
    costs = re.findall(r"[nN][=:] ?2 ?\*\* ?(\d+), r[=:] ?(\d+), p[=:] ?(\d+)", text)
    assert len(costs) == 3, "two Python calls and one TypeScript setting"
    assert all((int(n), int(r), int(p)) >= (17, 8, 1) for n, r, p in costs), costs

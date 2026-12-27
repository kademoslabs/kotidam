"""Short lessons and exercises, and which of them fits what a project is working on.

Lessons are fixed text written by the project and shipped with it. They are read
from local files, checked strictly, and need no model and no network. A lesson
is recommended from facts Kotidam already holds about a project (the weakness
number of a finding, the category of a threat, the chapter of a requirement).
Source code is never read to choose a lesson.
"""

from __future__ import annotations

import re
import sqlite3
from functools import lru_cache
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from kotidam import paths
from kotidam.core import projects, threats, triage
from kotidam.standards import InvalidRequirementId, parse_requirement_id
from kotidam.storage.database import utc_now

FOLDER = "lessons"
LICENCE = "CC-BY-SA-4.0"
SOURCE = "Written by the Kotidam project."
LANGUAGES = {"python": "Python", "typescript": "TypeScript"}
MAX_FILE_BYTES = 64 * 1024
_ID = r"^[a-z][a-z0-9-]{2,40}$"
_CWE = re.compile(r"^CWE-[1-9]\d{0,4}$")


class LessonError(Exception):
    """Raised when a lesson file cannot be used."""


class NoSuchLesson(Exception):
    """Raised when a lesson is asked for that does not exist."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class _Section(_Strict):
    heading: str = Field(min_length=3, max_length=80)
    text: str = Field(min_length=20, max_length=3000)


class _Example(_Strict):
    language: Literal["python", "typescript"]
    avoid: str = Field(min_length=5, max_length=1500)
    prefer: str = Field(min_length=5, max_length=1500)


class _Pattern(_Strict):
    title: str = Field(min_length=5, max_length=120)
    why: str = Field(min_length=10, max_length=400)
    examples: list[_Example] = Field(min_length=2, max_length=2)


class _Code(_Strict):
    language: Literal["python", "typescript"]
    text: str = Field(min_length=5, max_length=3000)


class _Scenario(_Strict):
    text: str = Field(min_length=20, max_length=2000)
    code: _Code | None = None


class _References(_Strict):
    requirements: list[str] = Field(min_length=1, max_length=12)
    cwe: list[str] = Field(max_length=12)
    threats: list[str] = Field(max_length=6)
    finding_kinds: list[Literal["code", "secret", "dependency"]] = Field(max_length=3)


class _Question(_Strict):
    text: str = Field(min_length=10, max_length=400)
    options: list[str] = Field(min_length=2, max_length=5)
    answer: int = Field(ge=0, le=4)
    why: str = Field(min_length=20, max_length=700)


class Lesson(_Strict):
    format: Literal["kotidam-lesson"]
    schema_version: Literal[1]
    id: str = Field(pattern=_ID)
    kind: Literal["lesson", "exercise"]
    title: str = Field(min_length=5, max_length=100)
    topic: str = Field(min_length=3, max_length=60)
    minutes: int = Field(ge=1, le=30)
    summary: str = Field(min_length=20, max_length=400)
    sections: list[_Section] = Field(min_length=1, max_length=6)
    scenario: _Scenario | None = None
    patterns: list[_Pattern] = Field(max_length=6)
    review: list[str] = Field(min_length=3, max_length=8)
    references: _References
    questions: list[_Question] = Field(min_length=3, max_length=8)


def parse(raw: bytes, name: str) -> Lesson:
    """Check one lesson file. Anything unexpected is an error, never ignored."""
    if len(raw) > MAX_FILE_BYTES:
        raise LessonError(f"{name} is larger than {MAX_FILE_BYTES // 1024} KiB")
    try:
        lesson = Lesson.model_validate(yaml.safe_load(raw.decode("utf-8")))
    except (ValueError, ValidationError, yaml.YAMLError, RecursionError) as exc:
        raise LessonError(f"{name} is not a valid lesson: {exc}") from exc
    for question in lesson.questions:
        if question.answer >= len(question.options):
            raise LessonError(f"{name}: an answer points past the last option")
    for pattern in lesson.patterns:
        if {example.language for example in pattern.examples} != set(LANGUAGES):
            raise LessonError(f"{name}: each pattern needs one Python and one TypeScript example")
    for requirement in lesson.references.requirements:
        try:
            parse_requirement_id(requirement)
        except InvalidRequirementId as exc:
            raise LessonError(f"{name}: {exc}") from exc
    for cwe in lesson.references.cwe:
        if not _CWE.match(cwe):
            raise LessonError(f"{name}: {cwe!r} is not a weakness number")
    for category in lesson.references.threats:
        if category not in threats.CATEGORIES:
            raise LessonError(f"{name}: {category!r} is not a threat category")
    if (lesson.kind == "exercise") != (lesson.scenario is not None):
        raise LessonError(f"{name}: an exercise has a scenario and a lesson does not")
    return lesson


@lru_cache(maxsize=1)
def library() -> dict[str, Lesson]:
    """Every shipped lesson by its id: lessons first, then exercises, each in file order."""
    folder = paths.guidance_root() / FOLDER
    found: dict[str, Lesson] = {}
    for path in sorted(folder.glob("*.yaml")):
        lesson = parse(path.read_bytes(), path.name)
        if lesson.id != path.stem:
            raise LessonError(f"{path.name} must be named after its id")
        found[lesson.id] = lesson
    ordered = sorted(found.values(), key=lambda item: (item.kind != "lesson", item.id))
    return {lesson.id: lesson for lesson in ordered}


def _get(lesson_id: str) -> Lesson:
    lesson = library().get(lesson_id)
    if lesson is None:
        raise NoSuchLesson("no such lesson")
    return lesson


def title_of(lesson_id: str) -> dict[str, str]:
    """A pointer to a lesson: enough to show a link to it."""
    lesson = _get(lesson_id)
    return {"id": lesson.id, "title": lesson.title}


def _results(connection: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    return {
        row["lesson_id"]: {"correct": row["correct"], "total": row["total"],
                           "completed_at": row["completed_at"]}
        for row in connection.execute("SELECT * FROM lesson_result")
    }  # fmt: skip


def _card(lesson: Lesson, result: dict[str, Any] | None) -> dict[str, Any]:
    return {"id": lesson.id, "kind": lesson.kind, "title": lesson.title, "topic": lesson.topic,
            "minutes": lesson.minutes, "summary": lesson.summary, "result": result}  # fmt: skip


def list_lessons(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    """The catalogue: one short entry per lesson, with the latest quiz result if any."""
    results = _results(connection)
    return [_card(lesson, results.get(lesson.id)) for lesson in library().values()]


def _requirement(connection: sqlite3.Connection, requirement_id: str) -> dict[str, Any]:
    row = connection.execute(
        "SELECT id, text, level FROM requirement WHERE id = ? AND removed = 0", (requirement_id,)
    ).fetchone()
    if row is None:
        raise LessonError(f"a lesson refers to {requirement_id}, which is not in the catalogue")
    return dict(row)


def get_lesson(connection: sqlite3.Connection, lesson_id: str) -> dict[str, Any]:
    """One lesson in full, with its requirements quoted. Quiz answers are left out."""
    lesson = _get(lesson_id)
    body = lesson.model_dump(exclude={"format", "schema_version", "questions", "references"})
    body["questions"] = [{"text": q.text, "options": q.options} for q in lesson.questions]
    body["requirements"] = [
        _requirement(connection, item) for item in lesson.references.requirements
    ]
    body["cwe"] = lesson.references.cwe
    body["result"] = _results(connection).get(lesson.id)
    body["licence"] = LICENCE
    body["source"] = SOURCE
    return body


def answer(connection: sqlite3.Connection, lesson_id: str, chosen: list[int]) -> dict[str, Any]:
    """Mark a quiz, explain each answer and remember the score on this computer."""
    lesson = _get(lesson_id)
    if len(chosen) != len(lesson.questions):
        raise projects.Invalid("Answer every question before checking.")
    marked = []
    for question, choice in zip(lesson.questions, chosen, strict=True):
        if not 0 <= choice < len(question.options):
            raise projects.Invalid("One of the answers is not among the choices.")
        marked.append({"chosen": choice, "answer": question.answer,
                       "correct": choice == question.answer, "why": question.why})  # fmt: skip
    correct = sum(1 for item in marked if item["correct"])
    now = utc_now()
    connection.execute(
        "INSERT INTO lesson_result (lesson_id, correct, total, completed_at) VALUES (?, ?, ?, ?) "
        "ON CONFLICT (lesson_id) DO UPDATE SET correct = excluded.correct, "
        "total = excluded.total, completed_at = excluded.completed_at",
        (lesson.id, correct, len(marked), now),
    )
    return {"lesson": lesson.id, "correct": correct, "total": len(marked), "questions": marked,
            "completed_at": now}  # fmt: skip


def forget_results(connection: sqlite3.Connection) -> int:
    """Erase every quiz result. Returns how many were erased."""
    return int(connection.execute("DELETE FROM lesson_result").rowcount)


# --- which lesson fits ---------------------------------------------------------------------


def for_finding(finding: dict[str, Any]) -> str | None:
    """The lesson about this kind of finding, chosen by weakness number, then by kind."""
    by_kind = None
    for lesson in library().values():
        if lesson.kind != "lesson":
            continue
        if finding.get("cwe") and finding["cwe"] in lesson.references.cwe:
            return lesson.id
        if finding.get("kind") in lesson.references.finding_kinds and by_kind is None:
            by_kind = lesson.id
    return by_kind


def for_requirement(requirement_id: str) -> str | None:
    """The lesson that cites this requirement or, failing that, one from the same chapter."""
    wanted = parse_requirement_id(requirement_id)
    same_chapter = None
    for lesson in library().values():
        if lesson.kind != "lesson":
            continue
        for cited in lesson.references.requirements:
            if cited == requirement_id:
                return lesson.id
            other = parse_requirement_id(cited)
            if (other.standard, other.version) == (wanted.standard, wanted.version) and (
                other.local.split(".")[0] == wanted.local.split(".")[0]
            ):
                same_chapter = same_chapter or lesson.id
    return same_chapter


def _plural(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def recommend(connection: sqlite3.Connection, project_id: str) -> list[dict[str, Any]]:
    """Lessons that fit what this project has open, most relevant first, each with its reasons.

    Only stored facts are used: findings awaiting a decision, threats awaiting a
    decision, requirements recorded as not met, and whether the project uses AI.
    """
    project = projects.get_project(connection, project_id)
    weight: dict[str, int] = {}
    reasons: dict[str, list[str]] = {}

    def add(lesson_id: str | None, points: int, reason: str) -> None:
        if lesson_id is None:
            return
        weight[lesson_id] = weight.get(lesson_id, 0) + points
        reasons.setdefault(lesson_id, []).append(reason)

    waiting: dict[str, int] = {}
    for finding in triage.list_findings(connection, project_id):
        if finding["state"] == "present" and not finding["review"]["settled"]:
            lesson_id = for_finding(finding)
            if lesson_id:
                waiting[lesson_id] = waiting.get(lesson_id, 0) + 1
    for lesson_id, count in waiting.items():
        add(lesson_id, 3 * count,
            f"{_plural(count, 'finding', 'findings')} on this subject "
            f"{'is' if count == 1 else 'are'} still open.")  # fmt: skip
    if waiting:
        add("exercise-triage", 1, "It practises deciding about scanner findings.")

    open_threats: dict[str, int] = {}
    for row in connection.execute(
        "SELECT category, count(*) AS n FROM threat WHERE project_id = ? AND "
        "(disposition = 'open' OR stale = 1) GROUP BY category",
        (project_id,),
    ):
        open_threats[row["category"]] = row["n"]
    for lesson in library().values():
        if lesson.kind != "lesson":
            continue
        count = sum(open_threats.get(category, 0) for category in lesson.references.threats)
        if count:
            # A threat is a question about the design; a finding is about code that exists.
            add(lesson.id, min(count, 3),
                f"{_plural(count, 'threat', 'threats')} in your design "
                f"{'touches' if count == 1 else 'touch'} this subject.")  # fmt: skip
    if open_threats:
        add("exercise-threat-modelling", 1, "It practises finding threats in a design.")

    failed: dict[str, int] = {}
    for row in connection.execute(
        "SELECT requirement_id FROM verification WHERE project_id = ? AND status = 'fail'",
        (project_id,),
    ):
        lesson_id = for_requirement(row["requirement_id"])
        if lesson_id:
            failed[lesson_id] = failed.get(lesson_id, 0) + 1
    for lesson_id, count in failed.items():
        add(lesson_id, 2 * count,
            f"{_plural(count, 'requirement', 'requirements')} on this subject "
            f"{'is' if count == 1 else 'are'} recorded as not met.")  # fmt: skip

    if project["profile"].get("ai") not in (None, "none", "unknown"):
        add("ai-boundaries", 1, "This project uses an AI model.")

    results = _results(connection)
    order = list(library())
    chosen = sorted(weight, key=lambda item: (item in results, -weight[item], order.index(item)))
    return [
        {**_card(_get(lesson_id), results.get(lesson_id)), "reasons": reasons[lesson_id]}
        for lesson_id in chosen
        if lesson_id in library()
    ]

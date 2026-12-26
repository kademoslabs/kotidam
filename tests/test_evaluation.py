"""The standards-question evaluation: floors that must hold without any model."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from kotidam.ai.adapter import NullAdapter
from kotidam.evaluation import evaluate

QUESTIONS = Path(__file__).resolve().parents[1] / "evals" / "standards_questions.json"


def test_search_only_evaluation_meets_its_floors(db: sqlite3.Connection) -> None:
    questions = json.loads(QUESTIONS.read_text(encoding="utf-8"))["questions"]
    assert len(questions) >= 30
    report = evaluate(db, questions, NullAdapter())
    assert report["emitted_ids"] > 100
    assert report["emitted_ids_resolving"] == report["emitted_ids"], "every ID must be real"
    # Measured at 31 of 34 when written. The floor guards against regressions;
    # it is not a target, and the question set must not be tuned to raise it.
    assert report["search"]["relevant_in_top_5"] >= 29
    assert report["model"] is None

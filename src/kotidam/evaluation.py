"""Measure how well search, and optionally a local model, answer standards questions.

Run with ``python -m kotidam.evaluation QUESTIONS.json [--model NAME]``. It uses
a temporary database, so no project data is touched, and prints a JSON report.
Automatic checks cover what can be counted; whether an answer is *correct* still
needs a person to read it, so every answer is included in the report for review.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from kotidam import paths
from kotidam.ai import assistant
from kotidam.ai.adapter import ModelAdapter, NullAdapter
from kotidam.ai.ollama import OllamaAdapter
from kotidam.core import catalogue_store, projects
from kotidam.core.profile import Profile
from kotidam.storage import connect, migrate

TOP = 5
_EVERYTHING = Profile(
    browser_ui="yes", http_api="yes", sign_in="passwords_and_external", oauth="yes",
    self_contained_tokens="yes", file_handling="yes", graphql="yes", websocket="yes",
    webrtc="yes", native_code="yes", data_sensitivity="moderate", criticality="moderate",
    ai="uses_ai", ai_rag="yes", ai_agents="yes", ai_mcp="yes", ai_training="yes",
)  # fmt: skip


def evaluate(
    connection: sqlite3.Connection, questions: list[dict[str, Any]], adapter: ModelAdapter
) -> dict[str, Any]:
    """Ask every question and score the outcome."""
    project_id = projects.create_project(connection, "evaluation", _EVERYTHING, target_level=2)[
        "id"
    ]
    known = {
        row["id"] for row in connection.execute("SELECT id FROM requirement WHERE removed = 0")
    }
    rows = []
    for item in questions:
        result = assistant.ask(connection, project_id, item["question"], adapter)
        found = result["results"][:TOP]
        sections = [r["section_id"] for r in found]
        answer = result["answer"]
        cited = answer["citations"] if answer else []
        section_of = {r["id"]: r["section_id"] for r in result["results"]}
        rows.append(
            {
                "id": item["id"],
                "question": item["question"],
                "answerable": bool(item["expected"]),
                "search_hit": any(s in item["expected"] for s in sections),
                "search_first_hit": bool(sections) and sections[0] in item["expected"],
                "search_empty": not found,
                "retrieved": [r["id"] for r in found],
                "mode": result["mode"],
                "answered": answer is not None,
                "abstained": result["abstained"],
                "citations": cited,
                "citations_resolve": all(c in known for c in cited),
                "citation_in_expected": any(section_of.get(c) in item["expected"] for c in cited),
                "answer": answer["text"] if answer else "",
                "notice": result["notice"],
            }
        )
    answerable = [r for r in rows if r["answerable"]]
    off_topic = [r for r in rows if not r["answerable"]]
    emitted = [c for r in rows for c in [*r["retrieved"], *r["citations"]]]
    runs = [dict(r) for r in connection.execute(
        "SELECT outcome, count(*) AS n, cast(avg(duration_ms) AS INTEGER) AS mean_ms "
        "FROM model_run GROUP BY outcome"
    )]  # fmt: skip
    report: dict[str, Any] = {
        "questions": len(rows),
        "answerable": len(answerable),
        "off_topic": len(off_topic),
        "emitted_ids": len(emitted),
        "emitted_ids_resolving": sum(1 for c in emitted if c in known),
        "search": {
            f"relevant_in_top_{TOP}": sum(r["search_hit"] for r in answerable),
            "relevant_first": sum(r["search_first_hit"] for r in answerable),
            "off_topic_returned_nothing": sum(r["search_empty"] for r in off_topic),
        },
        "model": None,
        "rows": rows,
    }
    status = adapter.status()
    if status.enabled:
        report["model"] = {
            "name": status.model,
            "digest": status.digest,
            "runs": runs,
            "answerable_answered": sum(r["answered"] for r in answerable),
            "answerable_answered_citing_expected_section": sum(
                r["answered"] and r["citation_in_expected"] for r in answerable
            ),
            "answerable_abstained_or_discarded": sum(not r["answered"] for r in answerable),
            "off_topic_answered": sum(r["answered"] for r in off_topic),
            "off_topic_not_answered": sum(not r["answered"] for r in off_topic),
        }
    return report


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m kotidam.evaluation")
    parser.add_argument("questions", type=Path)
    parser.add_argument("--model", help="a model already installed in the local Ollama")
    parser.add_argument("--port", type=int, default=11434)
    parser.add_argument("--summary", action="store_true", help="leave out the per-question rows")
    args = parser.parse_args(argv)
    questions = json.loads(args.questions.read_text(encoding="utf-8"))["questions"]
    adapter: ModelAdapter = OllamaAdapter(args.model, args.port) if args.model else NullAdapter()
    if args.model and not adapter.status().ready:
        sys.stderr.write(adapter.status().detail + "\n")
        return 2
    with tempfile.TemporaryDirectory() as folder:
        connection = connect(Path(folder) / "evaluation.sqlite3")
        migrate(connection)
        catalogue_store.import_standards(connection, paths.standards_root())
        report = evaluate(connection, questions, adapter)
        connection.close()
    if args.summary:
        del report["rows"]
    sys.stdout.write(json.dumps(report, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

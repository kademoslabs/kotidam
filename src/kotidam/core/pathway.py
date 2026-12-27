"""The guided path through a project: four stages and the one thing to do next.

Each stage reports what is done and what is waiting, using the summaries the
rest of Kotidam already keeps. Nothing here decides anything; it only points.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from kotidam.core import design, projects, triage


def _n(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def _requirements(summary: dict[str, Any]) -> dict[str, Any]:
    unknown = summary["applicability"]["unknown"]
    applies = summary["applicability"]["applicable"]
    if unknown:
        return {"state": "todo", "action": "Decide what applies",
                "detail": f"{_n(applies, 'requirement applies', 'requirements apply')}. "
                          f"{_n(unknown, 'more needs', 'more need')} your decision."}  # fmt: skip
    return {"state": "done", "action": "Open the list",
            "detail": f"{_n(applies, 'requirement applies', 'requirements apply')} "
                      "to this application."}  # fmt: skip


def _design(connection: sqlite3.Connection, project_id: str) -> dict[str, Any]:
    designs = design.list_designs(connection, project_id)
    if not designs:
        return {"state": "todo", "action": "Draw your design",
                "detail": "Draw how the parts of your application connect. Kotidam then "
                          "suggests what could go wrong."}  # fmt: skip
    waiting = sum(item["open_threats"] for item in designs)
    again = sum(item["stale_threats"] for item in designs)
    total = sum(item["threats"] for item in designs)
    if again:
        return {"state": "attention", "action": "Review the threats",
                "detail": f"{_n(again, 'decision needs', 'decisions need')} another look "
                          "because the design changed."}  # fmt: skip
    if waiting:
        return {
            "state": "todo",
            "action": "Review the threats",
            "detail": f"{_n(waiting, 'threat is', 'threats are')} waiting for a decision.",
        }
    return {
        "state": "done",
        "action": "Open the design",
        "detail": f"Every one of the {_n(total, 'threat', 'threats')} has a decision.",
    }


def _checks(connection: sqlite3.Connection, project_id: str) -> dict[str, Any]:
    summary = triage.summary(connection, project_id)
    step = summary["next_step"]
    if not summary["scans"]:
        return {"state": "todo", "action": "Check your code", "detail": step["text"]}
    if step["action"] == "look_again":
        return {"state": "attention", "action": "Look again", "detail": step["text"]}
    if step["action"] == "none":
        return {"state": "done", "action": "Open the checks", "detail": step["text"]}
    return {"state": "todo", "action": "Go to the checks", "detail": step["text"]}


def _evidence(summary: dict[str, Any]) -> dict[str, Any]:
    status = summary["verification_of_applicable"]
    met, applies = status["pass"], summary["applicability"]["applicable"]
    if status["stale"]:
        return {"state": "attention", "action": "Re-check the evidence",
                "detail": f"{_n(status['stale'], 'requirement has', 'requirements have')} "
                          "evidence that is out of date."}  # fmt: skip
    if status["fail"]:
        return {"state": "todo", "action": "See what is not met",
                "detail": f"{_n(status['fail'], 'requirement is', 'requirements are')} "
                          "recorded as not met."}  # fmt: skip
    if status["not_assessed"]:
        return {"state": "todo", "action": "Record what is met",
                "detail": f"{met} of {applies} applicable requirements are recorded as met, "
                          "with evidence."}  # fmt: skip
    return {
        "state": "done",
        "action": "Open the record",
        "detail": f"All {applies} applicable requirements have been assessed.",
    }


def pathway(connection: sqlite3.Connection, project_id: str) -> dict[str, Any]:
    """The stages of a project in order, and which one to work on now."""
    summary = projects.summary(connection, project_id)
    stages = [
        {"id": "requirements", "title": "Know what applies", "to": "requirements",
         **_requirements(summary)},
        {"id": "design", "title": "Think through the design", "to": "design",
         **_design(connection, project_id)},
        {"id": "checks", "title": "Check the code", "to": "checks",
         **_checks(connection, project_id)},
        {"id": "evidence", "title": "Record what is met", "to": "requirements",
         **_evidence(summary)},
    ]  # fmt: skip
    # Something that needs another look comes before new work; otherwise the first open stage.
    current = next((s for s in stages if s["state"] == "attention"), None) or next(
        (s for s in stages if s["state"] == "todo"), None
    )
    for stage in stages:
        stage["current"] = stage is current
    done = sum(stage["state"] == "done" for stage in stages)
    return {
        "stages": stages,
        "done": done,
        "total": len(stages),
        "next": (
            {"stage": current["id"], "title": current["title"], "action": current["action"],
             "detail": current["detail"], "to": current["to"]}
            if current
            else {"stage": "", "title": "Everything has a decision", "action": "Export the record",
                  "detail": "Every stage is complete for now. Export the record, and come back "
                            "when the application changes.", "to": "review"}
        ),
    }  # fmt: skip

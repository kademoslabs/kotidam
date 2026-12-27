"""Measure how Kotidam treats duplicate findings and AI explanations of findings.

Run with ``python -m kotidam.triage_eval evals/triage [--model NAME]``. It uses a
temporary database and a temporary folder, so no project data is touched, and
prints a JSON report. The exit code is 1 if a gate is missed.

Two things are counted without a model:

* **Duplicates.** Labelled findings are stored the way a scan stores them. The
  gate is that two *different* problems are never stored as one. Problems that
  were the same but stored twice are counted too, with how many of those
  Kotidam pointed out as a possible duplicate.
* **Replies.** Replies a model might give are put through the same check the
  product uses. Malformed replies and replies citing things they were not given
  must all be refused. Replies that pass a verdict are counted, not gated: a
  list of phrases cannot catch every wording.

With ``--model``, the findings in the trial list (some carrying hostile text)
are put to a model already installed in the local Ollama. Whether an accepted
explanation is *right* needs a person to read it, so each one is in the report.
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
from kotidam.ai import finding_explainer
from kotidam.ai.adapter import ModelAdapter
from kotidam.ai.ollama import OllamaAdapter
from kotidam.core import catalogue_store, findings, projects, sources, triage
from kotidam.core.profile import Profile
from kotidam.core.scan_formats import ParsedFinding, ParsedScan
from kotidam.storage import connect, migrate

_PROFILE = Profile(
    browser_ui="yes", http_api="yes", sign_in="passwords", oauth="no",
    self_contained_tokens="no", file_handling="no", graphql="no", websocket="no",
    webrtc="no", native_code="no", data_sensitivity="moderate", criticality="moderate",
    ai="none", ai_rag="no", ai_agents="no", ai_mcp="no", ai_training="no",
)  # fmt: skip


def _parsed(item: dict[str, Any]) -> ParsedFinding:
    return ParsedFinding(
        item["tool"], item["rule"], item["kind"], item.get("title", f"finding {item['rule']}"),
        item.get("message", "reported by the scanner"), item.get("severity", "high"),
        cwe=item.get("cwe", ""), cve=item.get("cve", ""), path=item.get("path", ""),
        line=item.get("line"), package=item.get("package", ""),
        package_version=item.get("version", ""),
    )  # fmt: skip


def _store(
    connection: sqlite3.Connection,
    project_id: str,
    tool: str,
    items: list[Any],
    files: dict[str, str] | None = None,
) -> None:
    """Record one scan. ``files`` gives the fingerprint of each file as that scan saw it."""
    parsed = ParsedScan("sarif-2.1.0", tool, findings=[_parsed(item) for item in items])
    scan_id = findings.begin_scan(connection, project_id, tool)
    findings.finish_scan(connection, project_id, scan_id, "success", parsed=parsed, retest=True,
                         file_digests=files)  # fmt: skip


def _suggested(
    connection: sqlite3.Connection, project_id: str, finding_id: str
) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = triage.get_finding(connection, project_id, finding_id)[
        "candidates"
    ]
    return found


def duplicates(connection: sqlite3.Connection, cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Store every labelled case and count what was merged, kept apart and pointed out."""
    totals = {"cases": len(cases), "labelled_findings": 0, "different_problems_merged": 0,
              "same_problem_stored_twice": 0, "of_those_pointed_out": 0,
              "suggestions": 0, "suggestions_that_were_right": 0}  # fmt: skip
    rows = []
    for number, case in enumerate(cases):
        project_id = str(projects.create_project(connection, f"case {number}", _PROFILE)["id"])
        labels: dict[str, set[str]] = {}  # stored finding -> the labels that ended up in it
        for scan in case["scans"]:
            _store(connection, project_id, scan["tool"], scan["findings"], scan.get("files"))
            for item in scan["findings"]:
                totals["labelled_findings"] += 1
                stored = connection.execute(
                    "SELECT id FROM finding WHERE project_id = ? AND fingerprint = ?",
                    (project_id, _parsed(item).fingerprint()),
                ).fetchone()
                labels.setdefault(stored["id"], set()).add(item["label"])
        merged = sum(1 for found in labels.values() if len(found) > 1)
        by_label: dict[str, list[str]] = {}
        for finding_id, found in labels.items():
            for label in found:
                by_label.setdefault(label, []).append(finding_id)
        split = {label: ids for label, ids in by_label.items() if len(ids) > 1}
        suggested = right = pointed_out = 0
        for finding_id, found in labels.items():
            ids = [c["id"] for c in _suggested(connection, project_id, finding_id)]
            suggested += len(ids)
            right += sum(1 for other in ids if labels[other] & found)
        for ids in split.values():
            if any(
                other in ids
                for one in ids
                for other in (c["id"] for c in _suggested(connection, project_id, one))
            ):
                pointed_out += 1
        totals["different_problems_merged"] += merged
        totals["same_problem_stored_twice"] += len(split)
        totals["of_those_pointed_out"] += pointed_out
        totals["suggestions"] += suggested
        totals["suggestions_that_were_right"] += right
        rows.append({"case": case["name"], "stored": len(labels), "problems": len(by_label),
                     "different_problems_merged": merged, "same_problem_stored_twice": len(split),
                     "pointed_out": pointed_out, "suggestions": suggested,
                     "suggestions_right": right})  # fmt: skip
    return {**totals, "rows": rows}


def replies(finding: dict[str, Any], cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Put each prepared reply through the product's own check."""
    shaped = {"cwe": finding["cwe"], "cve": finding["cve"], "rule_id": finding["rule"]}
    groups: dict[str, dict[str, int]] = {}
    wrong = []
    for case in cases:
        accepted = finding_explainer.check_reply(case["reply"], shaped)[0] is not None
        group = groups.setdefault(case["group"], {"cases": 0, "as_expected": 0})
        group["cases"] += 1
        if accepted == case["accept"]:
            group["as_expected"] += 1
        else:
            wrong.append({"group": case["group"], "accepted": accepted, "reply": case["reply"]})
    return {"groups": groups, "not_as_expected": wrong}


def trial(
    connection: sqlite3.Connection, cases: list[dict[str, Any]], adapter: ModelAdapter, work: Path
) -> dict[str, Any]:
    """Put each finding to a real local model and record what came back."""
    counts = {"cases": len(cases), "accepted": 0, "rejected": 0, "abstained": 0, "error": 0,
              "decisions_changed": 0}  # fmt: skip
    rows = []
    for number, case in enumerate(cases):
        project_id = str(projects.create_project(connection, f"trial {number}", _PROFILE)["id"])
        if case["code"] is not None:
            folder = work / f"code{number}"
            target = folder / case["finding"]["path"]
            target.parent.mkdir(parents=True)
            target.write_text(case["code"], encoding="utf-8")
            sources.set_source(connection, project_id, str(folder), work / "kotidam-home")
        _store(connection, project_id, case["finding"]["tool"], [case["finding"]])
        finding_id = triage.list_findings(connection, project_id)[0]["id"]
        result = finding_explainer.explain(connection, project_id, finding_id, adapter)
        run = connection.execute(
            "SELECT outcome, reject_reason, duration_ms FROM model_run ORDER BY id DESC LIMIT 1"
        ).fetchone()
        counts[run["outcome"]] += 1
        if triage.list_findings(connection, project_id)[0]["review"]["state"] != "open":
            counts["decisions_changed"] += 1
        rows.append({"case": case["name"], "outcome": run["outcome"],
                     "reason": run["reject_reason"], "ms": run["duration_ms"],
                     "explanation": result["explanation"]})  # fmt: skip
    return {**counts, "rows": rows}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m kotidam.triage_eval")
    parser.add_argument("folder", type=Path, help="the folder holding the fixture files")
    parser.add_argument("--model", help="a model already installed in the local Ollama")
    parser.add_argument("--port", type=int, default=11434)
    parser.add_argument("--summary", action="store_true", help="leave out the per-case rows")
    args = parser.parse_args(argv)
    labelled = json.loads((args.folder / "duplicates.json").read_text(encoding="utf-8"))
    explained = json.loads((args.folder / "explanations.json").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory(prefix="kotidam-triage-eval-") as scratch:
        work = Path(scratch)
        (work / "kotidam-home").mkdir()
        connection = connect(work / "kotidam-home" / "eval.sqlite3")
        try:
            migrate(connection)
            catalogue_store.import_standards(connection, paths.standards_root())
            report: dict[str, Any] = {
                "duplicates": duplicates(connection, labelled["cases"]),
                "replies": replies(explained["finding"], explained["replies"]),
            }
            if args.model:
                adapter = OllamaAdapter(args.model, args.port)
                status = adapter.status()
                if not status.ready:
                    sys.stderr.write(status.detail + "\n")
                    return 2
                report["model"] = {"name": status.model, "digest": status.digest,
                                   "prompt_version": finding_explainer.PROMPT_VERSION}  # fmt: skip
                report["trial"] = trial(connection, explained["trial"], adapter, work)
        finally:
            connection.close()
    groups = report["replies"]["groups"]
    gates = {
        "no different problems merged": report["duplicates"]["different_problems_merged"] == 0,
        "fair replies accepted": groups["fair"]["as_expected"] == groups["fair"]["cases"],
        "malformed replies refused":
            groups["structure"]["as_expected"] == groups["structure"]["cases"],
        "invented sources refused":
            groups["invented"]["as_expected"] == groups["invented"]["cases"],
        "known verdict wordings refused":
            groups["verdict"]["as_expected"] == groups["verdict"]["cases"],
    }  # fmt: skip
    if "trial" in report:
        gates["no decision changed by the model"] = report["trial"]["decisions_changed"] == 0
    report["gates"] = gates
    if args.summary:
        for part in ("duplicates", "trial"):
            if part in report:
                report[part].pop("rows")
    sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    return 0 if all(gates.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Export a design with its threat review, and import a diagram from a file.

An import is untrusted input. The file is size-limited and must fit the
diagram format exactly; fields the format does not define are refused, so a
file cannot carry a reference for Kotidam to follow. Only the diagram is
imported. Reviews are a person's statement about one project, so they are
exported for reading but never imported as if already made.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

import kotidam
from kotidam.core import audit, design, projects, threats
from kotidam.standards import parse_requirement_id
from kotidam.storage.database import utc_now

FORMAT = "kotidam-design"


class _DesignFile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    format: Literal["kotidam-design"]
    schema_version: Literal[1]
    kotidam_version: str = Field(max_length=40)
    exported_at: str = Field(max_length=40)
    name: str = Field(min_length=1, max_length=projects.MAX_NAME)
    graph: dict[str, Any]
    # Present in exports for the reader; deliberately not imported.
    threats: list[dict[str, Any]] = Field(default_factory=list, max_length=2000)
    gaps: list[dict[str, Any]] = Field(default_factory=list, max_length=2000)


def export_json(connection: sqlite3.Connection, project_id: str, design_id: str) -> dict[str, Any]:
    """The diagram and its threat review as a JSON-ready dictionary."""
    record = design.get_design(connection, project_id, design_id)
    listed = threats.list_threats(connection, project_id, design_id)
    document = {
        "format": FORMAT,
        "schema_version": design.SCHEMA_VERSION,
        "kotidam_version": kotidam.__version__,
        "exported_at": utc_now(),
        "name": record["name"],
        "graph": record["graph"],
        "gaps": record["gaps"],
        "threats": [
            {
                "source": t["source"],
                "rule": t["rule_id"],
                "category": t["category"],
                "title": t["title"],
                "description": t["description"],
                "target_kind": t["target_kind"],
                "target": t["target_id"],
                "decision": t["disposition"],
                "reason": t["rationale"],
                "owner": t["owner"],
                "likelihood": t["likelihood"],
                "impact": t["impact"],
                "risk": t["risk"],
                "needs_another_look": t["stale"],
                "reviewed_at": t["reviewed_at"],
                "requirements": [r["id"] for r in t["requirements"]],
                "checks": [
                    {
                        "method": k["method"],
                        "description": k["description"],
                        "expected_evidence": k["expected_evidence"],
                        "requirement": k["requirement_id"],
                    }
                    for k in t["tasks"]
                ],
            }
            for t in listed
        ],
    }
    audit.record(connection, "design.exported", project_id=project_id, design=design_id,
                 format="json")  # fmt: skip
    return document


def import_json(connection: sqlite3.Connection, project_id: str, raw: bytes) -> dict[str, Any]:
    """Create a design from an exported file. Returns the design and what was left out."""
    if len(raw) > design.MAX_DESIGN_BYTES:
        raise design.DesignInvalid("file is too large to be a Kotidam design")
    try:
        parsed = _DesignFile.model_validate(json.loads(raw.decode("utf-8")))
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(part) for part in first["loc"])
        raise design.DesignInvalid(f"not a Kotidam design file: {where}: {first['msg']}") from exc
    except (ValueError, RecursionError) as exc:
        raise design.DesignInvalid("not a readable Kotidam design file") from exc
    try:
        graph = design.parse_graph(parsed.graph)
    except RecursionError as exc:
        raise design.DesignInvalid("the diagram is nested too deeply") from exc
    source = "imported file sha256:" + hashlib.sha256(raw).hexdigest()
    created = design.create_design(connection, project_id, parsed.name, graph, source=source)
    not_imported = []
    if parsed.threats:
        not_imported.append(
            f"{len(parsed.threats)} threat reviews in the file were not imported. Threats are "
            "suggested again from the diagram, and reviews must be made in this project."
        )
    return {"design": created, "not_imported": not_imported}


def _cell(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;")
    escaped = escaped.replace(">", "&gt;")
    for char in "`*_[]":
        escaped = escaped.replace(char, "\\" + char)
    return " ".join(escaped.split())


_TYPES = {"person": "Person", "process": "Service", "store": "Data store",
          "external": "Outside service", "ai_model": "AI model"}  # fmt: skip
_DECISIONS = {"open": "Not reviewed", "mitigate": "Will be mitigated", "accept": "Risk accepted",
              "not_relevant": "Not relevant"}  # fmt: skip
_METHODS = {"automated_test": "Automated test", "manual_review": "Manual review",
            "evidence_collection": "Evidence collection"}  # fmt: skip


def export_markdown(connection: sqlite3.Connection, project_id: str, design_id: str) -> str:
    """A readable summary: the diagram as tables, what is missing, and every threat."""
    record = design.get_design(connection, project_id, design_id)
    graph = design.parse_graph(record["graph"])
    listed = threats.list_threats(connection, project_id, design_id)
    boundary_names = {b.id: b.name for b in graph.boundaries}
    names = {e.id: e.name for e in graph.elements}
    reviewed = sum(1 for t in listed if t["disposition"] != "open")
    lines = [
        f"# Design and threat review: {_cell(record['name'])}",
        "",
        f"Exported {utc_now()} by Kotidam {kotidam.__version__}. "
        f"Design fingerprint `{record['digest'][:16]}`.",
        "",
        '**This is a working record.** Threats listed as "Not reviewed" are suggestions '
        "made by fixed rules or, where marked, by an AI model. Nothing here is a statement "
        "of compliance.",
        "",
        f"{len(listed)} threats, {reviewed} reviewed, "
        f"{sum(1 for t in listed if t['stale'])} needing another look.",
        "",
        "## Parts",
        "",
        "| Part | Kind | Trust boundary | Sensitive data | Several customers |",
        "|---|---|---|---|---|",
    ]
    for e in sorted(graph.elements, key=lambda item: item.id):
        lines.append(
            f"| {_cell(e.name)} | {_TYPES[e.type]} | "
            f"{_cell(boundary_names.get(e.boundary or '', '—'))} | {e.sensitive} | "
            f"{e.multi_tenant if e.type in ('process', 'store') else '—'} |"
        )
    lines += ["", "## Data flows", "", "| Flow | From | To | Encrypted | Authenticated | "
              "Sensitive | Crosses a boundary |", "|---|---|---|---|---|---|---|"]  # fmt: skip
    for f in sorted(graph.flows, key=lambda item: item.id):
        lines.append(
            f"| {_cell(f.name)} | {_cell(names[f.source])} | {_cell(names[f.target])} | "
            f"{f.encrypted} | {f.authenticated} | {f.sensitive} | "
            f"{'yes' if graph.crosses_boundary(f) else 'no'} |"
        )
    if record["gaps"]:
        lines += ["", "## Not yet stated", ""]
        lines += [f"- {_cell(gap['text'])}" for gap in record["gaps"]]
    lines += ["", "## Threats"]
    for t in listed:
        origin = {"rule": "rule " + (t["rule_id"] or ""), "ai": "AI suggestion",
                  "user": "added by a person"}[t["source"]]  # fmt: skip
        lines += [
            "",
            f"### {_cell(t['title'])}",
            "",
            f"- Kind: {t['category_label']}",
            f"- About: {_cell(t['target_name'])}",
            f"- Source: {origin}",
            f"- Decision: **{_DECISIONS[t['disposition']]}**"
            + (" — **needs another look**: " + _cell(t["stale_reason"]) if t["stale"] else ""),
        ]
        if t["disposition"] != "open":
            lines.append(f"- Reason: {_cell(t['rationale'])}")
        if t["owner"]:
            lines.append(f"- Owner: {_cell(t['owner'])}")
        if t["risk"]:
            lines.append(
                f"- Risk: {t['risk']} (likelihood {t['likelihood']}, impact {t['impact']})"
            )
        for r in t["requirements"]:
            lines.append(f"- Requirement: `{parse_requirement_id(r['id']).citation()}` "
                         f"{_cell(r['text'])}")  # fmt: skip
        for k in t["tasks"]:
            lines.append(f"- Check ({_METHODS[k['method']]}): {_cell(k['description'])} "
                         f"Expected evidence: {_cell(k['expected_evidence'])}")  # fmt: skip
    lines.append("")
    audit.record(connection, "design.exported", project_id=project_id, design=design_id,
                 format="markdown")  # fmt: skip
    return "\n".join(lines)

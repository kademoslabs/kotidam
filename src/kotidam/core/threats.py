"""Threat suggestions for a design, and their review by a person.

Suggestions come from fixed rules that look at the diagram: "data crosses a
trust boundary without encryption", "an AI model can take actions". The same
diagram always gives the same suggestions. A suggestion is only a prompt to
think; nothing counts as dealt with until a person has reviewed it, given a
reason and named an owner. When the diagram changes around a reviewed threat,
the review is marked as needing another look.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from kotidam.core import audit, projects
from kotidam.core.design import Element, Flow, Graph, get_design, parse_graph
from kotidam.standards import parse_requirement_id
from kotidam.storage.database import utc_now

CATEGORIES = {
    "spoofing": "Pretending to be someone or something else",
    "tampering": "Changing data or behaviour without permission",
    "repudiation": "Doing something that cannot be traced afterwards",
    "information_disclosure": "Exposing information to the wrong people",
    "denial_of_service": "Making the application unavailable",
    "elevation_of_privilege": "Gaining access that was never granted",
}
DISPOSITIONS = ("open", "mitigate", "accept", "not_relevant")
LEVELS = ("low", "medium", "high")
METHODS = ("automated_test", "manual_review", "evidence_collection")
MIN_RATIONALE = 10
_A, _C = "asvs:5.0.0:", "aisvs:1.01:"


def risk_rating(likelihood: str | None, impact: str | None) -> str | None:
    """Combine likelihood and impact into one rating.

    High if both are at least medium and one is high; low if neither is above
    medium and one is low; otherwise medium. A simple, stated rubric, not a score.
    """
    if likelihood not in LEVELS or impact not in LEVELS:
        return None
    pair = {likelihood, impact}
    if "high" in pair and "low" not in pair:
        return "high"
    if "low" in pair and "high" not in pair:
        return "low"
    return "medium"


@dataclass(frozen=True)
class Rule:
    """One way a diagram can suggest a threat."""

    id: str
    kind: str  # "flow" or "element"
    category: str
    title: str
    description: str
    check: str
    requirements: tuple[str, ...]
    applies: Callable[[Graph, Any], bool]


def _into(graph: Graph, element: Element) -> list[Flow]:
    return [f for f in graph.flows if f.target == element.id]


def _type(graph: Graph, element_id: str) -> str:
    return graph.element(element_id).type


def _exposed(graph: Graph, element: Element) -> bool:
    """True if anything reaches the element from a person or from across a boundary."""
    return any(
        graph.crosses_boundary(f) or _type(graph, f.source) == "person"
        for f in _into(graph, element)
    )


RULES: tuple[Rule, ...] = (
    Rule(
        "TR-TRANSIT",
        "flow",
        "information_disclosure",
        "Data sent from {source} to {target} could be read or changed on the way",
        "'{name}' leaves one trusted area and enters another, and it is not confirmed to be "
        "encrypted. Anyone on the path between them could read or alter it.",
        "Is this connection encrypted end to end, and does each side check who it is talking to?",
        (_A + "V12.2.1", _A + "V12.1.1", _A + "V12.3.1"),
        lambda g, f: g.crosses_boundary(f) and f.encrypted != "yes",
    ),
    Rule(
        "TR-TRANSIT-INTERNAL",
        "flow",
        "information_disclosure",
        "Sensitive data moving from {source} to {target} is not confirmed to be encrypted",
        "'{name}' carries sensitive data inside one trusted area without confirmed encryption. "
        "An attacker who gets a foothold inside could read it.",
        "Is traffic between internal parts encrypted too?",
        (_A + "V12.3.3", _A + "V12.3.1"),
        lambda g, f: not g.crosses_boundary(f) and f.sensitive == "yes" and f.encrypted != "yes",
    ),
    Rule(
        "TR-SPOOF-USER",
        "flow",
        "spoofing",
        "Someone could pretend to be a legitimate user of {target}",
        "People reach {target} through '{name}', and it is not confirmed that they must prove "
        "who they are. An attacker could act as another person.",
        "How do people sign in, how is guessing stopped, and is the session checked on every "
        "request?",
        (_A + "V6.3.1", _A + "V6.3.3", _A + "V7.2.1"),
        lambda g, f: (
            _type(g, f.source) == "person"
            and _type(g, f.target) != "person"
            and f.authenticated != "yes"
        ),
    ),
    Rule(
        "TR-SPOOF-SERVICE",
        "flow",
        "spoofing",
        "Another system could pretend to be {source} when calling {target}",
        "'{name}' crosses a trust boundary between systems, and it is not confirmed that the "
        "caller is authenticated. A rogue system could send requests in its place.",
        "Does {target} verify each calling system with its own, non-default credential?",
        (_A + "V13.2.1", _A + "V13.2.3"),
        lambda g, f: (
            g.crosses_boundary(f)
            and _type(g, f.source) not in ("person",)
            and _type(g, f.target) in ("process", "store", "ai_model")
            and f.authenticated != "yes"
        ),
    ),
    Rule(
        "TR-INPUT",
        "flow",
        "tampering",
        "Harmful input could reach {target} through '{name}'",
        "{target} receives data from outside its own trusted area. If that data is used "
        "without checking, it can change what {target} does.",
        "Is every input checked on the server against what is expected, and encoded before it "
        "is shown or used?",
        (_A + "V2.2.1", _A + "V2.2.2", _A + "V1.2.1"),
        lambda g, f: (
            _type(g, f.target) == "process"
            and (g.crosses_boundary(f) or _type(g, f.source) == "person")
        ),
    ),
    Rule(
        "TR-STORE-INJECTION",
        "flow",
        "tampering",
        "A crafted request could change the commands {source} sends to {target}",
        "{source} builds queries for {target}. If outside input becomes part of a query, an "
        "attacker can read, change or delete data.",
        "Are all queries parameterised, with no query text built from input?",
        (_A + "V1.2.4",),
        lambda g, f: _type(g, f.source) == "process" and _type(g, f.target) == "store",
    ),
    Rule(
        "TR-ACCESS",
        "flow",
        "elevation_of_privilege",
        "A user could reach functions or records in {target} that are not theirs",
        "People use {target} directly. Without a check on the server for every function and "
        "every record, changing an address or an identifier can expose someone else's data.",
        "Is permission checked on the server for each function and each record, denying by "
        "default?",
        (_A + "V8.2.1", _A + "V8.2.2", _A + "V8.3.1"),
        lambda g, f: _type(g, f.source) == "person" and _type(g, f.target) == "process",
    ),
    Rule(
        "TR-THIRD-PARTY-DATA",
        "flow",
        "information_disclosure",
        "More data than necessary could be shared with {target}",
        "'{name}' sends data to an outside service that you do not control, and it is not "
        "ruled out that the data is sensitive.",
        "Exactly which fields are sent, is that the minimum, and is {target} on an approved "
        "list of destinations?",
        (_A + "V14.2.3", _A + "V13.2.4", _A + "V14.1.1"),
        lambda g, f: _type(g, f.target) == "external" and f.sensitive != "no",
    ),
    Rule(
        "TR-THIRD-PARTY-TRUST",
        "flow",
        "tampering",
        "{target} could act on wrong or harmful data from {source}",
        "Data arriving from an outside service is outside your control. It may be wrong, or "
        "the service may be impersonated.",
        "Is the outside service's identity verified, and is its data checked like any other input?",
        (_A + "V2.2.1", _A + "V12.3.2"),
        lambda g, f: _type(g, f.source) == "external" and _type(g, f.target) == "process",
    ),
    Rule(
        "TR-FLOOD",
        "element",
        "denial_of_service",
        "{name} could be overwhelmed by too many or too costly requests",
        "{name} can be reached from outside its trusted area. Automated or expensive requests "
        "could slow it down or stop it for everyone.",
        "Are there limits on request rate and on the cost of each request?",
        (_A + "V2.4.1", _A + "V15.2.2"),
        lambda g, e: e.type == "process" and _exposed(g, e),
    ),
    Rule(
        "TR-NO-TRACE",
        "element",
        "repudiation",
        "Actions in {name} could not be traced to who performed them",
        "If sign-ins, refused access and important actions are not recorded, misuse cannot be "
        "investigated and a person can deny what they did.",
        "Are sign-ins and failed access attempts logged with who, what and when?",
        (_A + "V16.3.1", _A + "V16.3.2", _A + "V16.2.1"),
        lambda g, e: e.type == "process" and _exposed(g, e),
    ),
    Rule(
        "TR-DATA-AT-REST",
        "element",
        "information_disclosure",
        "Data kept in {name} could be exposed through the store itself, a backup or a copy",
        "{name} is not ruled out as holding sensitive data. Anyone who reaches the store or its "
        "backups could read it.",
        "Which data here is sensitive, how is it protected and how long is it kept?",
        (_A + "V14.1.1", _A + "V14.1.2", _A + "V14.2.4"),
        lambda g, e: e.type == "store" and e.sensitive != "no",
    ),
    Rule(
        "TR-TENANT",
        "element",
        "information_disclosure",
        "One customer could see or affect another customer's data in {name}",
        "{name} serves several separate customers. A missing check or a shared identifier can "
        "mix their data.",
        "Is every operation limited to the customer it belongs to, and is that tested?",
        (_A + "V8.4.1", _A + "V8.2.2"),
        lambda g, e: e.type in ("process", "store") and e.multi_tenant == "yes",
    ),
    Rule(
        "TR-DEPENDENCY",
        "element",
        "denial_of_service",
        "A failure or compromise of {name} would affect your application",
        "Your application depends on an outside service. If it is slow, down or taken over, "
        "your application inherits the problem.",
        "What happens when {name} does not answer, and are calls limited to approved destinations?",
        (_A + "V13.2.4", _A + "V12.3.2"),
        lambda g, e: (
            e.type == "external" and any(f.target == e.id or f.source == e.id for f in g.flows)
        ),
    ),
    Rule(
        "TR-AI-INJECTION",
        "flow",
        "tampering",
        "Text reaching {target} through '{name}' could carry instructions that take over the model",
        "A language model cannot reliably tell instructions from content. Text from users, "
        "documents or other systems can redirect what it does (prompt injection).",
        "Is everything that reaches the model treated as untrusted and screened, with system "
        "instructions kept above user content?",
        (_C + "C2.1.3", _C + "C2.1.6", _C + "C2.1.1"),
        lambda g, f: _type(g, f.target) == "ai_model",
    ),
    Rule(
        "TR-AI-OUTPUT",
        "flow",
        "tampering",
        "Output from {source} could be wrong or crafted, and {target} might trust it",
        "A model's answer can be mistaken, harmful, or shaped by an attacker through its "
        "inputs. Whatever receives it must not treat it as trusted.",
        "Is model output checked against an expected format and length, and screened, before "
        "it is used or shown?",
        (_C + "C7.1.1", _C + "C7.1.2", _C + "C7.3.1"),
        lambda g, f: _type(g, f.source) == "ai_model",
    ),
    Rule(
        "TR-AI-DATA",
        "flow",
        "information_disclosure",
        "Sensitive data sent to {target} could be revealed in a later answer",
        "'{name}' is not ruled out as carrying sensitive data into the model. The model, its "
        "logs or its provider could expose it.",
        "Is sensitive data removed before it reaches the model, and are answers filtered for "
        "data the asker may not see?",
        (_C + "C5.2.4", _C + "C7.3.2", _C + "C8.2.1"),
        lambda g, f: _type(g, f.target) == "ai_model" and f.sensitive != "no",
    ),
    Rule(
        "TR-AI-RETRIEVAL",
        "flow",
        "information_disclosure",
        "{target} could retrieve documents the person asking is not allowed to see",
        "The model reads from {source}. If retrieval ignores who is asking, the answer can "
        "contain another person's or customer's information.",
        "Does every retrieval apply the asker's own permissions and scope?",
        (_C + "C5.2.2", _C + "C8.1.3", _C + "C8.1.1"),
        lambda g, f: _type(g, f.source) == "store" and _type(g, f.target) == "ai_model",
    ),
    Rule(
        "TR-AI-ACTIONS",
        "element",
        "elevation_of_privilege",
        "{name} could take a harmful action if it is tricked or mistaken",
        "{name} can call tools or act on other systems. A manipulated or confused model could "
        "delete, send or change things without anyone intending it.",
        "Do privileged or irreversible actions wait for a person's approval, and does each tool "
        "run with the least access it needs?",
        (_C + "C9.2.1", _C + "C9.3.1", _C + "C9.3.5"),
        lambda g, e: e.type == "ai_model" and e.can_act == "yes",
    ),
    Rule(
        "TR-AI-NO-TRACE",
        "element",
        "repudiation",
        "What {name} was asked and what it answered could not be reconstructed later",
        "Without a record of AI interactions, a harmful answer or action cannot be investigated.",
        "Are AI requests and responses logged with the model used and the session they belong to?",
        (_C + "C12.1.1", _C + "C12.1.3"),
        lambda g, e: e.type == "ai_model",
    ),
    Rule(
        "TR-AI-SUPPLY",
        "element",
        "tampering",
        "The model behind {name} could have been altered or come from an untrusted source",
        "Model files are code-like artefacts. One from an unknown source, or changed on the "
        "way, can behave maliciously.",
        "Do you know where the model came from, and can its integrity be verified?",
        (_C + "C6.1.2", _C + "C6.1.3", _C + "C3.1.1"),
        lambda g, e: e.type == "ai_model",
    ),
)
_RULES_BY_ID = {rule.id: rule for rule in RULES}


def _element_meaning(element: Element) -> dict[str, Any]:
    return {
        "type": element.type,
        "boundary": element.boundary,
        "sensitive": element.sensitive,
        "multi_tenant": element.multi_tenant,
        "can_act": element.can_act,
    }


def _flow_meaning(graph: Graph, flow: Flow) -> dict[str, Any]:
    return {
        "encrypted": flow.encrypted,
        "authenticated": flow.authenticated,
        "sensitive": flow.sensitive,
        "source": _element_meaning(graph.element(flow.source)),
        "target": _element_meaning(graph.element(flow.target)),
        "ends": [flow.source, flow.target],
    }


def context_digest(graph: Graph, kind: str, target_id: str) -> str | None:
    """Fingerprint of the part of the diagram a threat depends on; ``None`` if it is gone.

    For a flow: the flow and both of its ends. For an element: the element and
    every flow that touches it. Names, descriptions and positions are left out.
    """
    if kind == "flow":
        flow = next((f for f in graph.flows if f.id == target_id), None)
        if flow is None:
            return None
        part: Any = _flow_meaning(graph, flow)
    else:
        element = next((e for e in graph.elements if e.id == target_id), None)
        if element is None:
            return None
        touching = sorted(
            (f.id, _flow_meaning(graph, f))
            for f in graph.flows
            if target_id in (f.source, f.target)
        )
        part = {"self": _element_meaning(element), "flows": touching}
    return hashlib.sha256(json.dumps(part, sort_keys=True).encode("utf-8")).hexdigest()


def suggestions(graph: Graph) -> dict[str, dict[str, Any]]:
    """Every threat the rules suggest for a diagram, by stable key."""
    found: dict[str, dict[str, Any]] = {}
    for rule in RULES:
        items: list[Any] = list(graph.flows if rule.kind == "flow" else graph.elements)
        for item in items:
            if not rule.applies(graph, item):
                continue
            if rule.kind == "flow":
                names = {
                    "name": item.name,
                    "source": graph.element(item.source).name,
                    "target": graph.element(item.target).name,
                }
            else:
                names = {"name": item.name, "source": item.name, "target": item.name}
            digest = context_digest(graph, rule.kind, item.id)
            found[f"{rule.id}:{item.id}"] = {
                "rule_id": rule.id,
                "category": rule.category,
                "title": rule.title.format(**names),
                "description": rule.description.format(**names),
                "target_kind": rule.kind,
                "target_id": item.id,
                "context_digest": digest,
            }
    return found


def sync(
    connection: sqlite3.Connection, project_id: str, design_id: str, graph: Graph
) -> dict[str, int]:
    """Bring the stored threats in line with the diagram. Runs inside the caller's transaction.

    * New suggestions are added as open.
    * Unreviewed suggestions that no longer apply are withdrawn.
    * A reviewed threat is never removed or re-approved: if the diagram around
      it changed, or it no longer applies, it is marked as needing another look.
      Evidence recorded for requirements linked to it is marked out of date.
    """
    wanted = suggestions(graph)
    now = utc_now()
    counts = {"suggested": 0, "withdrawn": 0, "reviews_made_stale": 0, "evidence_made_stale": 0}
    newly_stale: list[str] = []
    rows = connection.execute(
        "SELECT * FROM threat WHERE design_id = ? AND project_id = ?", (design_id, project_id)
    ).fetchall()
    seen: set[str] = set()
    for row in rows:
        seen.add(row["key"])
        current = context_digest(graph, row["target_kind"], row["target_id"])
        suggestion = wanted.get(row["key"])
        if row["disposition"] == "open":
            if row["source"] == "rule":
                if suggestion is None:
                    connection.execute("DELETE FROM threat WHERE id = ?", (row["id"],))
                    counts["withdrawn"] += 1
                else:
                    connection.execute(
                        "UPDATE threat SET title = ?, description = ?, context_digest = ? "
                        "WHERE id = ?",
                        (suggestion["title"], suggestion["description"],
                         suggestion["context_digest"], row["id"]),
                    )  # fmt: skip
                continue
            stale, reason = (
                (1, "The part of the design this refers to has been removed.")
                if current is None
                else (0, "")
            )
        elif current is None:
            stale, reason = 1, "The part of the design this refers to has been removed."
        elif row["source"] == "rule" and suggestion is None:
            stale, reason = 1, "The design no longer suggests this threat. Confirm and close it."
        elif current != row["context_digest"]:
            stale, reason = 1, "The design changed around this since it was reviewed."
        else:
            stale, reason = 0, ""
        if (stale, reason) != (row["stale"], row["stale_reason"]):
            connection.execute(
                "UPDATE threat SET stale = ?, stale_reason = ?, updated_at = ? WHERE id = ?",
                (stale, reason, now, row["id"]),
            )
            if stale and not row["stale"] and row["disposition"] != "open":
                counts["reviews_made_stale"] += 1
                newly_stale.append(row["id"])
    for key, suggestion in wanted.items():
        if key in seen:
            continue
        connection.execute(
            "INSERT INTO threat (id, project_id, design_id, key, source, rule_id, category, "
            "title, description, target_kind, target_id, context_digest, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, 'rule', ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (str(uuid.uuid4()), project_id, design_id, key, suggestion["rule_id"],
             suggestion["category"], suggestion["title"], suggestion["description"],
             suggestion["target_kind"], suggestion["target_id"], suggestion["context_digest"],
             now, now),
        )  # fmt: skip
        counts["suggested"] += 1
    for threat_id in newly_stale:
        linked = [
            r["requirement_id"]
            for r in connection.execute(
                "SELECT requirement_id FROM threat_requirement WHERE threat_id = ?", (threat_id,)
            )
        ]
        counts["evidence_made_stale"] += projects._mark_stale(connection, project_id, linked)
    return counts


# --- reading ---------------------------------------------------------------------------------


def _get_row(connection: sqlite3.Connection, project_id: str, threat_id: str) -> sqlite3.Row:
    row: sqlite3.Row | None = connection.execute(
        "SELECT * FROM threat WHERE id = ? AND project_id = ?", (threat_id, project_id)
    ).fetchone()
    if row is None:
        raise projects.NotFound("threat not found in this project")
    return row


def _guidance(connection: sqlite3.Connection, requirement_id: str) -> list[dict[str, Any]]:
    """Plain-language help for a requirement, from the installed guidance packs."""
    return [
        dict(row)
        for row in connection.execute(
            "SELECT g.summary, g.why, g.how, p.title, p.licence FROM guidance g "
            "JOIN guidance_pack p ON p.id = g.pack_id WHERE g.requirement_id = ? ORDER BY p.id",
            (requirement_id,),
        )
    ]


def _describe(
    connection: sqlite3.Connection, row: sqlite3.Row, graph: Graph, in_project: dict[str, str]
) -> dict[str, Any]:
    threat = dict(row)
    threat["stale"] = bool(threat["stale"])
    threat["category_label"] = CATEGORIES[row["category"]]
    threat["risk"] = risk_rating(row["likelihood"], row["impact"])
    rule = _RULES_BY_ID.get(row["rule_id"] or "")
    threat["check"] = rule.check if rule else ""
    items = graph.flows if row["target_kind"] == "flow" else graph.elements
    target = next((i for i in items if i.id == row["target_id"]), None)
    threat["target_name"] = target.name if target else "(removed from the design)"
    linked = [
        dict(r)
        for r in connection.execute(
            "SELECT r.id, r.text, r.level, r.section_name FROM threat_requirement tr "
            "JOIN requirement r ON r.id = tr.requirement_id WHERE tr.threat_id = ? "
            "ORDER BY r.standard_id DESC, r.position",
            (row["id"],),
        )
    ]
    for requirement in linked:
        requirement["citation"] = parse_requirement_id(requirement["id"]).citation()
        requirement["guidance"] = _guidance(connection, requirement["id"])
    threat["requirements"] = linked
    linked_ids = {r["id"] for r in linked}
    threat["suggested_requirements"] = [
        {
            "id": rid,
            "citation": parse_requirement_id(rid).citation(),
            "text": connection.execute(
                "SELECT text FROM requirement WHERE id = ?", (rid,)
            ).fetchone()["text"],
            "guidance": _guidance(connection, rid),
        }
        for rid in (rule.requirements if rule else ())
        if in_project.get(rid) in ("applicable", "unknown") and rid not in linked_ids
    ]
    threat["tasks"] = [
        dict(r)
        for r in connection.execute(
            "SELECT id, requirement_id, method, description, expected_evidence, created_at "
            "FROM verification_task WHERE threat_id = ? ORDER BY created_at, id",
            (row["id"],),
        )
    ]
    return threat


def _project_requirements(connection: sqlite3.Connection, project_id: str) -> dict[str, str]:
    return {r["id"]: r["applicability"] for r in projects.list_requirements(connection, project_id)}


def list_threats(
    connection: sqlite3.Connection, project_id: str, design_id: str
) -> list[dict[str, Any]]:
    """The design's threats: those needing attention first."""
    design = get_design(connection, project_id, design_id)
    graph = parse_graph(design["graph"])
    in_project = _project_requirements(connection, project_id)
    rows = connection.execute(
        "SELECT * FROM threat WHERE design_id = ? AND project_id = ? "
        "ORDER BY stale DESC, disposition = 'open' DESC, category, title, id",
        (design_id, project_id),
    ).fetchall()
    return [_describe(connection, row, graph, in_project) for row in rows]


def get_threat(connection: sqlite3.Connection, project_id: str, threat_id: str) -> dict[str, Any]:
    """One threat with its links and verification tasks."""
    row = _get_row(connection, project_id, threat_id)
    design = get_design(connection, project_id, row["design_id"])
    return _describe(
        connection, row, parse_graph(design["graph"]), _project_requirements(connection, project_id)
    )


def summary(connection: sqlite3.Connection, project_id: str, design_id: str) -> dict[str, Any]:
    """Counts for a design and the single next step."""
    get_design(connection, project_id, design_id)
    counts = dict.fromkeys(DISPOSITIONS, 0)
    stale = 0
    for row in connection.execute(
        "SELECT disposition, stale, count(*) AS n FROM threat WHERE design_id = ? "
        "GROUP BY disposition, stale",
        (design_id,),
    ):
        counts[row["disposition"]] += row["n"]
        stale += row["n"] if row["stale"] else 0
    unplanned = connection.execute(
        "SELECT count(*) FROM threat t WHERE t.design_id = ? AND t.disposition = 'mitigate' "
        "AND NOT EXISTS (SELECT 1 FROM verification_task v WHERE v.threat_id = t.id)",
        (design_id,),
    ).fetchone()[0]

    def plural(n: int, word: str) -> str:
        return f"{n} {word}{'' if n == 1 else 's'}"

    if stale:
        step = {
            "action": "review_stale",
            "text": f"Look again at {plural(stale, 'threat')} affected by a design change.",
        }
    elif counts["open"]:
        step = {"action": "review_open",
                "text": f"Review {plural(counts['open'], 'suggested threat')}: decide whether "
                        "each matters and what you will do about it."}  # fmt: skip
    elif unplanned:
        step = {
            "action": "plan_checks",
            "text": f"Say how you will check the mitigation for {plural(unplanned, 'threat')}.",
        }
    else:
        step = {"action": "snapshot", "text": "Every threat is reviewed. Save a snapshot."}
    return {"threats": sum(counts.values()), "by_disposition": counts, "stale": stale,
            "mitigations_without_checks": unplanned, "next_step": step}  # fmt: skip


# --- changing --------------------------------------------------------------------------------


def review(
    connection: sqlite3.Connection,
    project_id: str,
    threat_id: str,
    disposition: str,
    *,
    rationale: str = "",
    owner: str = "",
    likelihood: str | None = None,
    impact: str | None = None,
) -> dict[str, Any]:
    """Record a person's decision about a threat.

    Every decision needs a reason. Mitigating or accepting a risk also needs an
    owner and a likelihood and impact. Reviewing clears "needs another look".
    """
    if disposition not in DISPOSITIONS:
        raise projects.Invalid(f"decision must be one of {', '.join(DISPOSITIONS)}")
    row = _get_row(connection, project_id, threat_id)
    design = get_design(connection, project_id, row["design_id"])
    graph = parse_graph(design["graph"])
    rationale = projects._clean(rationale, projects.MAX_TEXT, "reason")
    owner = projects._clean(owner, 80, "owner")
    if disposition == "open":
        rationale, owner, likelihood, impact = "", "", None, None
    else:
        if len(rationale) < MIN_RATIONALE:
            raise projects.Invalid("give a reason for this decision (at least a short sentence)")
        if disposition in ("mitigate", "accept"):
            if not owner:
                raise projects.Invalid("name who owns this (a person or a team)")
            if likelihood not in LEVELS or impact not in LEVELS:
                raise projects.Invalid("say how likely it is and how bad it would be")
        else:
            likelihood, impact = None, None
    current = context_digest(graph, row["target_kind"], row["target_id"])
    if current is None and disposition in ("mitigate", "accept"):
        raise projects.Invalid(
            "the part of the design this refers to is gone; mark it as not relevant instead"
        )
    now = utc_now()
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute(
            "UPDATE threat SET disposition = ?, rationale = ?, owner = ?, likelihood = ?, "
            "impact = ?, context_digest = ?, stale = 0, stale_reason = '', reviewed_at = ?, "
            "updated_at = ? WHERE id = ? AND project_id = ?",
            (disposition, rationale, owner, likelihood, impact,
             current or row["context_digest"], None if disposition == "open" else now, now,
             threat_id, project_id),
        )  # fmt: skip
        audit.record(connection, "threat.reviewed", project_id=project_id, threat=threat_id,
                     source=row["source"], rule=row["rule_id"], before=row["disposition"],
                     after=disposition, design_digest=design["digest"])  # fmt: skip
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise
    return get_threat(connection, project_id, threat_id)


def add_threat(
    connection: sqlite3.Connection,
    project_id: str,
    design_id: str,
    *,
    category: str,
    title: str,
    description: str,
    target_kind: str,
    target_id: str,
    source: str = "user",
) -> dict[str, Any]:
    """Add a threat the rules did not suggest. It must point at something in the diagram."""
    if category not in CATEGORIES:
        raise projects.Invalid("unknown threat category")
    if target_kind not in ("element", "flow") or source not in ("user", "ai"):
        raise projects.Invalid("a threat must refer to an element or a flow")
    design = get_design(connection, project_id, design_id)
    digest = context_digest(parse_graph(design["graph"]), target_kind, target_id)
    if digest is None:
        raise projects.Invalid("that element or flow is not in the diagram")
    title = projects._clean(title, 160, "title")
    description = projects._clean(description, 800, "description")
    if len(title) < 5:
        raise projects.Invalid("give the threat a short title")
    threat_id = str(uuid.uuid4())
    now = utc_now()
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute(
            "INSERT INTO threat (id, project_id, design_id, key, source, category, title, "
            "description, target_kind, target_id, context_digest, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (threat_id, project_id, design_id, f"{source}:{threat_id}", source, category, title,
             description, target_kind, target_id, digest, now, now),
        )  # fmt: skip
        audit.record(connection, "threat.added", project_id=project_id, threat=threat_id,
                     source=source)  # fmt: skip
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise
    return get_threat(connection, project_id, threat_id)


def delete_threat(connection: sqlite3.Connection, project_id: str, threat_id: str) -> None:
    """Remove a threat a person added. Suggestions are closed by review, never deleted."""
    row = _get_row(connection, project_id, threat_id)
    if row["source"] != "user":
        raise projects.Invalid(
            "suggested threats are kept for the record; mark this one as not relevant instead"
        )
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute("DELETE FROM threat WHERE id = ?", (threat_id,))
        audit.record(connection, "threat.deleted", project_id=project_id, threat=threat_id)
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise


def link_requirement(
    connection: sqlite3.Connection, project_id: str, threat_id: str, requirement_id: str
) -> dict[str, Any]:
    """Say that a requirement mitigates a threat. The requirement must be in the project."""
    _get_row(connection, project_id, threat_id)
    requirement = projects.get_project_requirement(connection, project_id, requirement_id)
    if requirement["applicability"] == "not_applicable":
        raise projects.Invalid(
            "that requirement is marked as not applying to this project; change that first"
        )
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute(
            "INSERT OR IGNORE INTO threat_requirement VALUES (?, ?)", (threat_id, requirement_id)
        )
        audit.record(connection, "threat.linked", project_id=project_id, threat=threat_id,
                     requirement=requirement_id)  # fmt: skip
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise
    return get_threat(connection, project_id, threat_id)


def unlink_requirement(
    connection: sqlite3.Connection, project_id: str, threat_id: str, requirement_id: str
) -> dict[str, Any]:
    """Remove a link between a threat and a requirement."""
    _get_row(connection, project_id, threat_id)
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute(
            "DELETE FROM threat_requirement WHERE threat_id = ? AND requirement_id = ?",
            (threat_id, requirement_id),
        )
        audit.record(connection, "threat.unlinked", project_id=project_id, threat=threat_id,
                     requirement=requirement_id)  # fmt: skip
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise
    return get_threat(connection, project_id, threat_id)


def add_task(
    connection: sqlite3.Connection,
    project_id: str,
    threat_id: str,
    *,
    method: str,
    description: str,
    expected_evidence: str,
    requirement_id: str | None = None,
) -> dict[str, Any]:
    """Plan how a mitigation will be checked and what proof is expected."""
    _get_row(connection, project_id, threat_id)
    if method not in METHODS:
        raise projects.Invalid(f"say how it will be checked: {', '.join(METHODS)}")
    description = projects._clean(description, 600, "description")
    expected_evidence = projects._clean(expected_evidence, 600, "expected evidence")
    if not description or not expected_evidence:
        raise projects.Invalid("describe the check and the evidence it should produce")
    if requirement_id is not None:
        projects.get_project_requirement(connection, project_id, requirement_id)
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute(
            "INSERT INTO verification_task VALUES (?, ?, ?, ?, ?, ?, ?)",
            (str(uuid.uuid4()), threat_id, requirement_id, method, description,
             expected_evidence, utc_now()),
        )  # fmt: skip
        audit.record(connection, "threat.check_planned", project_id=project_id, threat=threat_id,
                     method=method)  # fmt: skip
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise
    return get_threat(connection, project_id, threat_id)


def delete_task(
    connection: sqlite3.Connection, project_id: str, threat_id: str, task_id: str
) -> dict[str, Any]:
    """Remove a planned check."""
    _get_row(connection, project_id, threat_id)
    connection.execute(
        "DELETE FROM verification_task WHERE id = ? AND threat_id = ?", (task_id, threat_id)
    )
    return get_threat(connection, project_id, threat_id)

"""Designs: data-flow diagrams of an application, their revisions and comparisons.

A diagram is a small graph: *elements* (people, services, data stores, outside
services, AI models), the *flows* of data between them, and *trust boundaries*
that group elements which trust each other. It is stored as one versioned JSON
document. Its *meaning* (everything except where things are drawn and what
they are called) has a fingerprint, so Kotidam can tell a real design change
from a tidy-up.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from kotidam.core import audit, projects
from kotidam.storage.database import utc_now

SCHEMA_VERSION = 1
MAX_DESIGN_BYTES = 512 * 1024
_ID = r"^[a-z0-9][a-z0-9-]{0,39}$"
Tri = Literal["yes", "no", "unknown"]
ElementType = Literal["person", "process", "store", "external", "ai_model"]


class DesignInvalid(Exception):
    """Raised when a diagram does not fit the format or contradicts itself."""


class Element(BaseModel):
    """One box on the diagram."""

    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=_ID)
    type: ElementType
    name: str = Field(min_length=1, max_length=80)
    description: str = Field(default="", max_length=400)
    boundary: str | None = Field(default=None, pattern=_ID)
    sensitive: Tri = "unknown"  # handles or holds sensitive data
    multi_tenant: Tri = "unknown"  # serves several separate customers
    can_act: Tri = "unknown"  # an AI model that can call tools or take actions
    x: int = Field(default=0, ge=0, le=4000)
    y: int = Field(default=0, ge=0, le=4000)


class Boundary(BaseModel):
    """A trust boundary: everything inside is trusted to the same degree."""

    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=_ID)
    name: str = Field(min_length=1, max_length=80)
    description: str = Field(default="", max_length=400)


class Flow(BaseModel):
    """Data moving from one element to another."""

    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=_ID)
    source: str = Field(pattern=_ID)
    target: str = Field(pattern=_ID)
    name: str = Field(min_length=1, max_length=80)
    description: str = Field(default="", max_length=400)
    encrypted: Tri = "unknown"
    authenticated: Tri = "unknown"
    sensitive: Tri = "unknown"


class Graph(BaseModel):
    """A whole diagram."""

    model_config = ConfigDict(extra="forbid")
    schema_version: Literal[1] = 1
    elements: list[Element] = Field(default_factory=list, max_length=100)
    boundaries: list[Boundary] = Field(default_factory=list, max_length=30)
    flows: list[Flow] = Field(default_factory=list, max_length=300)

    def element(self, element_id: str) -> Element:
        """The element with this id."""
        return next(e for e in self.elements if e.id == element_id)

    def crosses_boundary(self, flow: Flow) -> bool:
        """True when a flow's two ends are in different trust boundaries."""
        return self.element(flow.source).boundary != self.element(flow.target).boundary


def parse_graph(document: object) -> Graph:
    """Check a diagram against the format and against itself.

    Only identifiers inside the document are followed. Nothing in a diagram can
    name a file or an address for Kotidam to fetch.
    """
    try:
        graph = Graph.model_validate(document)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(part) for part in first["loc"])
        raise DesignInvalid(f"{where}: {first['msg']}") from exc
    for kind, items in (
        ("element", graph.elements),
        ("boundary", graph.boundaries),
        ("flow", graph.flows),
    ):
        ids = [item.id for item in items]
        if len(set(ids)) != len(ids):
            raise DesignInvalid(f"two {kind} entries share an id")
    element_ids = {e.id for e in graph.elements}
    boundary_ids = {b.id for b in graph.boundaries}
    for element in graph.elements:
        if element.boundary is not None and element.boundary not in boundary_ids:
            raise DesignInvalid(f"{element.id} is in a boundary that does not exist")
    for flow in graph.flows:
        if flow.source not in element_ids or flow.target not in element_ids:
            raise DesignInvalid(f"flow {flow.id} connects something that does not exist")
        if flow.source == flow.target:
            raise DesignInvalid(f"flow {flow.id} starts and ends at the same place")
    return graph


def to_document(graph: Graph) -> dict[str, Any]:
    """The diagram as plain data, in a stable order."""
    document = graph.model_dump()
    for key in ("elements", "boundaries", "flows"):
        document[key].sort(key=lambda item: item["id"])
    return document


def canonical(graph: Graph) -> str:
    """The diagram as text that is identical for identical diagrams."""
    return json.dumps(to_document(graph), sort_keys=True, ensure_ascii=False)


_LAYOUT_AND_LABELS = ("x", "y", "name", "description")


def meaning(graph: Graph) -> dict[str, Any]:
    """The diagram without positions, names and descriptions."""
    document = to_document(graph)
    for key in ("elements", "boundaries", "flows"):
        for item in document[key]:
            for field in _LAYOUT_AND_LABELS:
                item.pop(field, None)
    return document


def digest(graph: Graph) -> str:
    """Fingerprint of the diagram's meaning. Moving or renaming a box does not change it."""
    text = json.dumps(meaning(graph), sort_keys=True)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def gaps(graph: Graph) -> list[dict[str, str]]:
    """Things the diagram does not say yet, which a reviewer should know are missing."""
    found: list[dict[str, str]] = []

    def add(target: str, text: str) -> None:
        found.append({"target": target, "text": text})

    if not graph.elements:
        add("", "The diagram is empty. Add the parts of your application.")
        return found
    if not graph.boundaries:
        add("", "No trust boundaries are drawn, so Kotidam cannot tell which data flows "
                "leave a trusted area. Add at least 'Internet' and 'Our systems'.")  # fmt: skip
    connected = {f.source for f in graph.flows} | {f.target for f in graph.flows}
    for element in graph.elements:
        if element.id not in connected:
            add(element.id, f"{element.name} has no data flows. Is something missing?")
        if graph.boundaries and element.boundary is None:
            add(element.id, f"{element.name} is not inside any trust boundary.")
        if element.type in ("process", "store") and element.sensitive == "unknown":
            add(element.id, f"It is not stated whether {element.name} handles sensitive data.")
        if element.type in ("process", "store") and element.multi_tenant == "unknown":
            add(element.id, f"It is not stated whether {element.name} serves several customers.")
        if element.type == "ai_model" and element.can_act == "unknown":
            add(element.id, f"It is not stated whether {element.name} can take actions or call "
                            "tools.")  # fmt: skip
    for flow in graph.flows:
        for field, words in (("encrypted", "encrypted"), ("authenticated", "authenticated")):
            if getattr(flow, field) == "unknown":
                add(flow.id, f"It is not stated whether '{flow.name}' is {words}.")
    stores = [e for e in graph.elements if e.type == "store"]
    for store in stores:
        if not any(f.target == store.id for f in graph.flows):
            add(store.id, f"Nothing writes to {store.name}. How does data get there?")
    return found


def diff(before: Graph, after: Graph) -> dict[str, Any]:
    """What changed between two diagrams, by kind: added, removed and changed ids."""
    result: dict[str, Any] = {}
    a, b = to_document(before), to_document(after)
    for key in ("elements", "boundaries", "flows"):
        old = {item["id"]: item for item in a[key]}
        new = {item["id"]: item for item in b[key]}
        changed = []
        for item_id in sorted(old.keys() & new.keys()):
            fields = sorted(
                f
                for f in old[item_id]
                if old[item_id][f] != new[item_id][f] and f not in ("x", "y")
            )
            if fields:
                changed.append({"id": item_id, "name": new[item_id]["name"], "fields": fields})
        result[key] = {
            "added": [{"id": i, "name": new[i]["name"]} for i in sorted(new.keys() - old.keys())],
            "removed": [{"id": i, "name": old[i]["name"]} for i in sorted(old.keys() - new.keys())],
            "changed": changed,
        }
    result["meaning_changed"] = digest(before) != digest(after)
    return result


# --- storage ---------------------------------------------------------------------------


def _row_to_design(row: sqlite3.Row) -> dict[str, Any]:
    design = dict(row)
    design["graph"] = json.loads(design["graph"])
    return design


def get_design(connection: sqlite3.Connection, project_id: str, design_id: str) -> dict[str, Any]:
    """One design. The project is part of the question, so designs cannot leak across projects."""
    row = connection.execute(
        "SELECT * FROM design WHERE id = ? AND project_id = ?", (design_id, project_id)
    ).fetchone()
    if row is None:
        projects.get_project(connection, project_id)
        raise projects.NotFound("design not found in this project")
    design = _row_to_design(row)
    design["gaps"] = gaps(parse_graph(design["graph"]))
    return design


def list_designs(connection: sqlite3.Connection, project_id: str) -> list[dict[str, Any]]:
    """The project's designs with counts of threats awaiting attention."""
    projects.get_project(connection, project_id)
    rows = connection.execute(
        "SELECT d.id, d.name, d.updated_at, "
        "(SELECT count(*) FROM threat t WHERE t.design_id = d.id) AS threats, "
        "(SELECT count(*) FROM threat t WHERE t.design_id = d.id AND t.disposition = 'open') "
        "AS open_threats, "
        "(SELECT count(*) FROM threat t WHERE t.design_id = d.id AND t.stale = 1) AS stale_threats "
        "FROM design d WHERE d.project_id = ? ORDER BY d.created_at, d.id",
        (project_id,),
    )
    return [dict(row) for row in rows]


def create_design(
    connection: sqlite3.Connection,
    project_id: str,
    name: str,
    graph: Graph,
    *,
    source: str = "",
) -> dict[str, Any]:
    """Create a design and work out its first threat suggestions."""
    from kotidam.core import threats

    projects.get_project(connection, project_id)
    name = projects._clean(name, projects.MAX_NAME, "name")
    if not name:
        raise projects.Invalid("a design needs a name")
    design_id = str(uuid.uuid4())
    now = utc_now()
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute(
            "INSERT INTO design VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (design_id, project_id, name, canonical(graph), digest(graph), source[:200], now, now),
        )
        threats.sync(connection, project_id, design_id, graph)
        audit.record(connection, "design.created", project_id=project_id, design=design_id,
                     source=source[:200])  # fmt: skip
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise
    return get_design(connection, project_id, design_id)


def save_design(
    connection: sqlite3.Connection,
    project_id: str,
    design_id: str,
    graph: Graph,
    *,
    name: str | None = None,
) -> dict[str, Any]:
    """Store a changed diagram and re-examine its threats.

    Reviews of anything the change touched are marked as needing another look;
    they are never silently kept as approved.
    """
    from kotidam.core import threats

    current = get_design(connection, project_id, design_id)
    new_name = current["name"] if name is None else projects._clean(name, projects.MAX_NAME, "name")
    if not new_name:
        raise projects.Invalid("a design needs a name")
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute(
            "UPDATE design SET name = ?, graph = ?, digest = ?, updated_at = ? "
            "WHERE id = ? AND project_id = ?",
            (new_name, canonical(graph), digest(graph), utc_now(), design_id, project_id),
        )
        outcome = threats.sync(connection, project_id, design_id, graph)
        if current["digest"] != digest(graph):
            audit.record(connection, "design.changed", project_id=project_id, design=design_id,
                         changes=outcome)  # fmt: skip
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise
    return {**get_design(connection, project_id, design_id), "changes": outcome}


def delete_design(connection: sqlite3.Connection, project_id: str, design_id: str) -> None:
    """Delete a design with its snapshots, threats, links and verification tasks."""
    get_design(connection, project_id, design_id)
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute(
            "DELETE FROM design WHERE id = ? AND project_id = ?", (design_id, project_id)
        )
        audit.record(connection, "design.deleted", project_id=project_id, design=design_id)
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise


# --- snapshots ------------------------------------------------------------------------------


def create_snapshot(
    connection: sqlite3.Connection, project_id: str, design_id: str, note: str = ""
) -> dict[str, Any]:
    """Keep an unchangeable, numbered copy of the diagram as it is now."""
    design = get_design(connection, project_id, design_id)
    note = projects._clean(note, 300, "note")
    connection.execute("BEGIN IMMEDIATE")
    try:
        number = connection.execute(
            "SELECT coalesce(max(number), 0) + 1 FROM design_snapshot WHERE design_id = ?",
            (design_id,),
        ).fetchone()[0]
        connection.execute(
            "INSERT INTO design_snapshot VALUES (?, ?, ?, ?, ?, ?)",
            (design_id, number, json.dumps(design["graph"], sort_keys=True), design["digest"],
             note, utc_now()),
        )  # fmt: skip
        audit.record(connection, "design.snapshot", project_id=project_id, design=design_id,
                     number=number, digest=design["digest"])  # fmt: skip
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise
    return {"number": number, "digest": design["digest"], "note": note}


def list_snapshots(
    connection: sqlite3.Connection, project_id: str, design_id: str
) -> list[dict[str, Any]]:
    """The design's snapshots, oldest first."""
    get_design(connection, project_id, design_id)
    rows = connection.execute(
        "SELECT number, digest, note, created_at FROM design_snapshot WHERE design_id = ? "
        "ORDER BY number",
        (design_id,),
    )
    return [dict(row) for row in rows]


def _graph_at(
    connection: sqlite3.Connection, project_id: str, design_id: str, number: int | None
) -> Graph:
    """The diagram in a snapshot, or the working diagram when ``number`` is ``None``."""
    design = get_design(connection, project_id, design_id)
    if number is None:
        return parse_graph(design["graph"])
    row = connection.execute(
        "SELECT graph FROM design_snapshot WHERE design_id = ? AND number = ?", (design_id, number)
    ).fetchone()
    if row is None:
        raise projects.NotFound("no such snapshot")
    return parse_graph(json.loads(row["graph"]))


def compare(
    connection: sqlite3.Connection,
    project_id: str,
    design_id: str,
    before: int,
    after: int | None = None,
) -> dict[str, Any]:
    """What changed from one snapshot to another, or to the working diagram."""
    return diff(
        _graph_at(connection, project_id, design_id, before),
        _graph_at(connection, project_id, design_id, after),
    )

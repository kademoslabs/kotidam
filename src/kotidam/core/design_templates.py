"""Starter diagrams, so nobody has to begin with an empty page.

Each is an invented but typical architecture. They are starting points to
edit, and they double as the fixtures the threat rules are tested against.
"""

from __future__ import annotations

from typing import Any

from kotidam.core.design import Graph, parse_graph


def _e(
    id: str, type: str, name: str, boundary: str | None, x: int, y: int, **flags: str
) -> dict[str, Any]:
    return {"id": id, "type": type, "name": name, "boundary": boundary, "x": x, "y": y, **flags}


def _f(id: str, source: str, target: str, name: str, **flags: str) -> dict[str, Any]:
    return {"id": id, "source": source, "target": target, "name": name, **flags}


_INTERNET = {"id": "internet", "name": "Internet", "description": "Anyone; not trusted."}
_OURS = {"id": "ours", "name": "Our systems", "description": "Servers and data we run."}
_THIRD = {"id": "third-party", "name": "Other companies",
          "description": "Services run by someone else."}  # fmt: skip

TEMPLATES: dict[str, dict[str, Any]] = {
    "web-api": {
        "title": "Web application with an API",
        "summary": "People use a browser; a server stores data in a database and sends email "
                   "through an outside service.",
        "graph": {
            "schema_version": 1,
            "boundaries": [_INTERNET, _OURS, _THIRD],
            "elements": [
                _e("user", "person", "User", "internet", 60, 160),
                _e("web-app", "process", "Web application", "ours", 340, 160,
                   sensitive="yes", multi_tenant="no"),
                _e("database", "store", "Database", "ours", 620, 80,
                   sensitive="yes", multi_tenant="no"),
                _e("email", "external", "Email service", "third-party", 620, 320),
            ],
            "flows": [
                _f("f-requests", "user", "web-app", "Pages and API requests",
                   encrypted="yes", authenticated="yes", sensitive="yes"),
                _f("f-responses", "web-app", "user", "Pages and data",
                   encrypted="yes", authenticated="yes", sensitive="yes"),
                _f("f-queries", "web-app", "database", "Queries",
                   encrypted="unknown", authenticated="yes", sensitive="yes"),
                _f("f-results", "database", "web-app", "Records",
                   encrypted="unknown", authenticated="yes", sensitive="yes"),
                _f("f-email", "web-app", "email", "Messages to send",
                   encrypted="yes", authenticated="yes", sensitive="unknown"),
            ],
        },
    },
    "multi-tenant": {
        "title": "Service used by several customers",
        "summary": "Customer staff and other systems call one shared service; each customer's "
                   "data must stay separate.",
        "graph": {
            "schema_version": 1,
            "boundaries": [_INTERNET, _OURS, _THIRD],
            "elements": [
                _e("staff", "person", "Customer staff", "internet", 60, 80),
                _e("partner", "external", "Customer's own system", "third-party", 60, 340),
                _e("service", "process", "Shared service", "ours", 340, 180,
                   sensitive="yes", multi_tenant="yes"),
                _e("worker", "process", "Background worker", "ours", 620, 340,
                   sensitive="yes", multi_tenant="yes"),
                _e("database", "store", "Shared database", "ours", 620, 80,
                   sensitive="yes", multi_tenant="yes"),
                _e("files", "store", "File storage", "ours", 880, 340,
                   sensitive="yes", multi_tenant="yes"),
            ],
            "flows": [
                _f("f-staff", "staff", "service", "Web requests",
                   encrypted="yes", authenticated="yes", sensitive="yes"),
                _f("f-partner", "partner", "service", "API calls",
                   encrypted="yes", authenticated="unknown", sensitive="yes"),
                _f("f-queries", "service", "database", "Queries",
                   encrypted="yes", authenticated="yes", sensitive="yes"),
                _f("f-records", "database", "service", "Records",
                   encrypted="yes", authenticated="yes", sensitive="yes"),
                _f("f-jobs", "service", "worker", "Jobs",
                   encrypted="no", authenticated="no", sensitive="yes"),
                _f("f-files", "worker", "files", "Generated files",
                   encrypted="yes", authenticated="yes", sensitive="yes"),
            ],
        },
    },
    "ai-service": {
        "title": "Application with an AI assistant",
        "summary": "A chat feature answers questions from your documents using a language model "
                   "hosted by another company, and can call a tool.",
        "graph": {
            "schema_version": 1,
            "boundaries": [_INTERNET, _OURS, _THIRD],
            "elements": [
                _e("user", "person", "User", "internet", 40, 180),
                _e("app", "process", "Chat application", "ours", 320, 180,
                   sensitive="yes", multi_tenant="no"),
                _e("documents", "store", "Document index", "ours", 620, 60,
                   sensitive="yes", multi_tenant="no"),
                _e("model", "ai_model", "Language model", "third-party", 580, 360,
                   can_act="yes", sensitive="unknown"),
                _e("ticketing", "external", "Ticketing system", "third-party", 880, 360),
            ],
            "flows": [
                _f("f-question", "user", "app", "Questions",
                   encrypted="yes", authenticated="yes", sensitive="unknown"),
                _f("f-answer", "app", "user", "Answers",
                   encrypted="yes", authenticated="yes", sensitive="unknown"),
                _f("f-prompt", "app", "model", "Prompt with question and documents",
                   encrypted="yes", authenticated="yes", sensitive="yes"),
                _f("f-completion", "model", "app", "Model output",
                   encrypted="yes", authenticated="yes", sensitive="unknown"),
                _f("f-retrieval", "documents", "model", "Retrieved passages",
                   encrypted="yes", authenticated="yes", sensitive="yes"),
                _f("f-index", "app", "documents", "Documents to index",
                   encrypted="unknown", authenticated="yes", sensitive="yes"),
                _f("f-tool", "model", "ticketing", "Create or update tickets",
                   encrypted="yes", authenticated="yes", sensitive="unknown"),
            ],
        },
    },
}  # fmt: skip


def template_graph(template_id: str) -> Graph:
    """A fresh copy of a starter diagram."""
    return parse_graph(TEMPLATES[template_id]["graph"])


def list_templates() -> list[dict[str, str]]:
    """The starter diagrams on offer."""
    return [
        {"id": template_id, "title": t["title"], "summary": t["summary"]}
        for template_id, t in TEMPLATES.items()
    ]

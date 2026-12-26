"""A ready-made sample project so a new user can look around before answering anything."""

from __future__ import annotations

import sqlite3
from typing import Any

from kotidam.core import projects
from kotidam.core.profile import Profile

SAMPLE_NAME = "Sample: Notes app with an AI helper"
SAMPLE_PROFILE = Profile(
    browser_ui="yes",
    http_api="yes",
    sign_in="passwords",
    oauth="no",
    self_contained_tokens="no",
    file_handling="yes",
    graphql="no",
    websocket="no",
    webrtc="no",
    native_code="no",
    data_sensitivity="moderate",
    criticality="moderate",
    ai="uses_ai",
    ai_rag="yes",
    ai_agents="unknown",
    ai_mcp="no",
    ai_training="no",
)


def create_sample_project(connection: sqlite3.Connection) -> dict[str, Any]:
    """Create the sample project (an invented application; no real data)."""
    project = projects.create_project(
        connection,
        SAMPLE_NAME,
        SAMPLE_PROFILE,
        description=(
            "An invented web application where people sign in with a password, keep notes, "
            "upload attachments and ask an AI helper questions about their notes. "
            "One answer was left as 'not sure' so you can see how open questions look."
        ),
        is_sample=True,
    )
    projects.set_verification(
        connection,
        project["id"],
        "asvs:5.0.0:V6.2.1",
        "pass",
        "automated_test",
        "Example evidence: tests/test_signup.py::test_short_password_is_refused",
    )
    return projects.get_project(connection, project["id"])

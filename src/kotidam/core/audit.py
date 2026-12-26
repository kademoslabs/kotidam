"""An append-only record of who changed what, and when.

Details are stored as JSON and must never contain secrets or source code.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from kotidam.storage.database import utc_now


def record(
    connection: sqlite3.Connection,
    action: str,
    *,
    project_id: str | None = None,
    actor: str = "user",
    **detail: Any,
) -> None:
    """Add one audit event."""
    connection.execute(
        "INSERT INTO audit_event (at, project_id, actor, action, detail) VALUES (?, ?, ?, ?, ?)",
        (utc_now(), project_id, actor, action, json.dumps(detail, sort_keys=True)),
    )


def events(
    connection: sqlite3.Connection, project_id: str | None = None, limit: int = 200
) -> list[dict[str, Any]]:
    """Recent events, newest first, optionally for one project."""
    if project_id is None:
        rows = connection.execute("SELECT * FROM audit_event ORDER BY id DESC LIMIT ?", (limit,))
    else:
        rows = connection.execute(
            "SELECT * FROM audit_event WHERE project_id = ? ORDER BY id DESC LIMIT ?",
            (project_id, limit),
        )
    return [{**dict(row), "detail": json.loads(row["detail"])} for row in rows]

"""Small local settings kept in the database."""

from __future__ import annotations

import sqlite3

AI_ENABLED = "ai.enabled"
AI_MODEL = "ai.model"
AI_PORT = "ai.port"
# The exact model file that was checked and approved. A different one is refused.
AI_MODEL_DIGEST = "ai.model_digest"
# Whether that model passed the acceptance check ("true"), or was switched on without it.
AI_MODEL_CHECKED = "ai.model_checked"
# The last unexpected model file seen, so that one change is written to the audit trail once.
AI_CHANGE_SEEN = "ai.change_seen"
DEFAULT_AI_PORT = 11434


def get(connection: sqlite3.Connection, key: str, default: str = "") -> str:
    """One setting, or the default when it has never been set."""
    row = connection.execute("SELECT value FROM setting WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def put(connection: sqlite3.Connection, key: str, value: str) -> None:
    """Store one setting."""
    connection.execute(
        "INSERT INTO setting VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        (key, value),
    )

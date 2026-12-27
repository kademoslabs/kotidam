"""The folder that holds a project's source code.

Kotidam reads this folder only to make a private copy for a scan. Choosing it
is a deliberate act, and some choices are refused because they would sweep in
far more than one project: the whole disk, a home folder, or Kotidam's own data.
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

from kotidam.core import audit, projects
from kotidam.storage.database import utc_now


def check_folder(text: str, kotidam_home: Path) -> Path:
    """Turn what the user typed into a real folder, or explain why it cannot be used."""
    text = text.strip()
    if not text or len(text) > 1000 or "\x00" in text or "\n" in text:
        raise projects.Invalid("give the full path of the folder that holds the source code")
    path = Path(text).expanduser()
    if not path.is_absolute():
        raise projects.Invalid(
            "give the full path, starting from the top (for example /home/you/my-app)"
        )
    try:
        real = path.resolve(strict=True)
    except OSError:
        raise projects.Invalid("that folder does not exist") from None
    if not real.is_dir():
        raise projects.Invalid("that is a file, not a folder")
    if not os.access(real, os.R_OK | os.X_OK):
        raise projects.Invalid("that folder cannot be read")
    home = Path.home().resolve()
    data = kotidam_home.resolve()
    if real == home or real in home.parents or real == Path(real.anchor):
        raise projects.Invalid(
            "that folder is too broad: choose the folder of one project, not a whole home folder"
        )
    if real == data or data in real.parents or real in data.parents:
        raise projects.Invalid("that folder overlaps Kotidam's own data folder")
    return real


def set_source(
    connection: sqlite3.Connection, project_id: str, text: str, kotidam_home: Path
) -> dict[str, str]:
    """Remember which folder holds this project's source code."""
    projects.get_project(connection, project_id)
    real = check_folder(text, kotidam_home)
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute(
            "INSERT INTO project_source VALUES (?, ?, ?) ON CONFLICT (project_id) "
            "DO UPDATE SET path = excluded.path, set_at = excluded.set_at",
            (project_id, str(real), utc_now()),
        )
        audit.record(connection, "source.set", project_id=project_id)
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise
    return {"path": str(real)}


def get_source(connection: sqlite3.Connection, project_id: str) -> str | None:
    """The project's source folder, if one has been chosen."""
    projects.get_project(connection, project_id)
    row = connection.execute(
        "SELECT path FROM project_source WHERE project_id = ?", (project_id,)
    ).fetchone()
    return str(row["path"]) if row else None


def clear_source(connection: sqlite3.Connection, project_id: str) -> None:
    """Forget the source folder. Past scan results are kept."""
    projects.get_project(connection, project_id)
    connection.execute("DELETE FROM project_source WHERE project_id = ?", (project_id,))
    audit.record(connection, "source.cleared", project_id=project_id)

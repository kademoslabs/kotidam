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
        before = connection.execute(
            "SELECT path FROM project_source WHERE project_id = ?", (project_id,)
        ).fetchone()
        if before is not None and before["path"] == str(real):
            connection.execute("COMMIT")
            return {"path": str(real)}
        connection.execute(
            "INSERT INTO project_source VALUES (?, ?, ?) ON CONFLICT (project_id) "
            "DO UPDATE SET path = excluded.path, set_at = excluded.set_at",
            (project_id, str(real), utc_now()),
        )
        # Scanning a different folder makes earlier findings stop being reported, which
        # looks the same as fixing them. The change is written down so that it can be seen.
        audit.record(connection, "source.set", project_id=project_id,
                     changed=before is not None, folder=real.name,
                     was=Path(before["path"]).name if before is not None else "")  # fmt: skip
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


def current_digest(connection: sqlite3.Connection, project_id: str) -> str:
    """The fingerprint of the project's code as it is on disk now, to compare with what a
    scan looked at. Empty when there is no folder, it cannot be read, or this system cannot
    read it the way scans do (scans run on Linux only)."""
    from kotidam.runner import snapshot  # here, so that this module stays light to import

    if not snapshot.SUPPORTED:
        return ""

    row = connection.execute(
        "SELECT path FROM project_source WHERE project_id = ?", (project_id,)
    ).fetchone()
    if row is None or not Path(row["path"]).is_dir():
        return ""
    return snapshot.fingerprint(Path(row["path"]))


def changed_at(connection: sqlite3.Connection, project_id: str) -> str:
    """When the project was last pointed at a different folder. Empty if it never was."""
    row = connection.execute(
        "SELECT at FROM audit_event WHERE project_id = ? AND action = 'source.set' "
        "AND json_extract(detail, '$.changed') = 1 ORDER BY id DESC LIMIT 1",
        (project_id,),
    ).fetchone()
    return str(row["at"]) if row else ""

"""Knowledge packs: plain-language guidance attached to requirements.

A pack is a single JSON file with its own licence and source. It is imported
from a local file only, validated strictly, and can be removed again together
with everything that came from it. Guidance never replaces the standard's text.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from kotidam.core import audit
from kotidam.standards import InvalidRequirementId, parse_requirement_id
from kotidam.storage.database import utc_now

MAX_PACK_BYTES = 2 * 1024 * 1024
_ID = r"^[a-z0-9][a-z0-9-]{2,62}$"
_REMOVED_PREFIX = "pack.removed:"


class PackError(Exception):
    """Raised when a knowledge pack cannot be accepted."""


class _Entry(BaseModel):
    model_config = ConfigDict(extra="forbid")
    requirement: str = Field(max_length=40)
    summary: str = Field(min_length=10, max_length=400)
    why: str = Field(min_length=10, max_length=1200)
    how: str = Field(min_length=10, max_length=2000)


class _Pack(BaseModel):
    model_config = ConfigDict(extra="forbid")
    format: str = Field(pattern=r"^kotidam-guidance-pack$")
    schema_version: int = Field(ge=1, le=1)
    id: str = Field(pattern=_ID)
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    title: str = Field(min_length=3, max_length=120)
    licence: str = Field(min_length=2, max_length=60)
    source: str = Field(min_length=2, max_length=300)
    entries: list[_Entry] = Field(min_length=1, max_length=2000)


def import_pack(connection: sqlite3.Connection, path: Path) -> dict[str, Any]:
    """Validate a pack file and store it. Re-importing identical content changes nothing.

    A newer version of a pack replaces the older one completely.
    """
    if path.stat().st_size > MAX_PACK_BYTES:
        raise PackError(f"pack is larger than {MAX_PACK_BYTES // 1024} KiB")
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    try:
        pack = _Pack.model_validate(json.loads(raw.decode("utf-8")))
    except (ValueError, ValidationError, RecursionError) as exc:
        raise PackError(f"pack is not valid: {exc}") from exc
    seen: set[str] = set()
    for entry in pack.entries:
        try:
            parse_requirement_id(entry.requirement)
        except InvalidRequirementId as exc:
            raise PackError(f"pack refers to a malformed requirement: {exc}") from exc
        row = connection.execute(
            "SELECT removed FROM requirement WHERE id = ?", (entry.requirement,)
        ).fetchone()
        if row is None or row["removed"]:
            raise PackError(f"pack refers to {entry.requirement}, which is not in the catalogue")
        if entry.requirement in seen:
            raise PackError(f"pack has two entries for {entry.requirement}")
        seen.add(entry.requirement)
    existing = connection.execute(
        "SELECT digest, version FROM guidance_pack WHERE id = ?", (pack.id,)
    ).fetchone()
    if existing and existing["digest"] != digest and existing["version"] == pack.version:
        # What a version of a pack says, and where it came from, is fixed once it is installed.
        raise PackError(
            f"pack {pack.id} {pack.version} is already installed with different content; "
            "a changed pack needs a new version number"
        )
    if existing and existing["digest"] == digest:
        return {
            "id": pack.id,
            "version": pack.version,
            "entries": len(pack.entries),
            "changed": False,
        }
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute("DELETE FROM guidance_pack WHERE id = ?", (pack.id,))
        connection.execute("DELETE FROM setting WHERE key = ?", (_REMOVED_PREFIX + pack.id,))
        connection.execute(
            "INSERT INTO guidance_pack VALUES (?, ?, ?, ?, ?, ?, ?)",
            (pack.id, pack.version, pack.title, pack.licence, pack.source, digest, utc_now()),
        )
        connection.executemany(
            "INSERT INTO guidance VALUES (?, ?, ?, ?, ?)",
            [(pack.id, e.requirement, e.summary, e.why, e.how) for e in pack.entries],
        )
        audit.record(
            connection,
            "pack.imported",
            actor="user",
            pack=pack.id,
            version=pack.version,
            digest=digest,
            entries=len(pack.entries),
        )
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise
    return {"id": pack.id, "version": pack.version, "entries": len(pack.entries), "changed": True}


def remove_pack(connection: sqlite3.Connection, pack_id: str) -> int:
    """Remove a pack and every guidance entry derived from it. Returns entries removed."""
    count = connection.execute(
        "SELECT count(*) FROM guidance WHERE pack_id = ?", (pack_id,)
    ).fetchone()[0]
    connection.execute("BEGIN IMMEDIATE")
    try:
        cursor = connection.execute("DELETE FROM guidance_pack WHERE id = ?", (pack_id,))
        if cursor.rowcount == 0:
            connection.execute("ROLLBACK")
            raise PackError(f"no pack named {pack_id} is installed")
        # Remember the choice so a built-in pack is not quietly installed again.
        connection.execute(
            "INSERT OR REPLACE INTO setting VALUES (?, 'true')", (_REMOVED_PREFIX + pack_id,)
        )
        audit.record(connection, "pack.removed", actor="user", pack=pack_id, entries=count)
        connection.execute("COMMIT")
    except sqlite3.Error:
        connection.execute("ROLLBACK")
        raise
    return int(count)


def list_packs(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    """Installed packs with their provenance and entry counts."""
    rows = connection.execute(
        "SELECT p.*, (SELECT count(*) FROM guidance g WHERE g.pack_id = p.id) AS entries "
        "FROM guidance_pack p ORDER BY p.id"
    )
    return [dict(row) for row in rows]


def import_builtin_packs(connection: sqlite3.Connection, root: Path) -> list[dict[str, Any]]:
    """Import the packs shipped with Kotidam, except any the user has removed."""
    if not root.is_dir():
        return []
    removed = {
        row["key"][len(_REMOVED_PREFIX) :]
        for row in connection.execute(
            "SELECT key FROM setting WHERE key LIKE ?", (_REMOVED_PREFIX + "%",)
        )
    }
    results = []
    for path in sorted(root.glob("*.json")):
        if path.stem in removed:
            continue
        result = import_pack(connection, path)
        if result["id"] != path.stem:
            raise PackError(f"built-in pack {path.name} must be named after its id")
        results.append(result)
    return results

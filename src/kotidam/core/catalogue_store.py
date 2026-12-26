"""Load the pinned standards into the database, and read them back.

Importing is idempotent: running it again with unchanged files changes nothing.
A standard version, once imported, is never rewritten; a different digest for
the same version is refused.
"""

from __future__ import annotations

import hashlib
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kotidam.standards import Catalogue, load_aisvs, load_asvs, verify_manifest
from kotidam.storage.database import utc_now


class CatalogueConflict(Exception):
    """Raised when an already imported standard version no longer matches its files."""


@dataclass(frozen=True)
class ImportResult:
    """What an import did for one standard."""

    standard_id: str
    requirements: int
    newly_imported: bool


def _standard_digest(entry: dict[str, Any]) -> str:
    """One digest for a standard: the hash of its files' paths and digests, in order."""
    joined = "\n".join(f"{f['path']}:{f['sha256']}" for f in entry["files"])
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()


def import_standards(connection: sqlite3.Connection, root: Path) -> list[ImportResult]:
    """Verify the pinned files, then import every standard not already present."""
    manifest = verify_manifest(root)
    catalogues: dict[str, Catalogue] = {
        "asvs": load_asvs(root),
        "aisvs": load_aisvs(root, include_appendix_c=True),
    }
    results: list[ImportResult] = []
    for entry in manifest["standards"]:
        catalogue = catalogues[entry["id"]]
        if catalogue.version != entry["version"]:
            raise CatalogueConflict(f"manifest and parser disagree on {entry['id']} version")
        standard_id = f"{entry['id']}:{entry['version']}"
        digest = _standard_digest(entry)
        existing = connection.execute(
            "SELECT digest FROM standard WHERE id = ?", (standard_id,)
        ).fetchone()
        if existing:
            if existing["digest"] != digest:
                raise CatalogueConflict(
                    f"{standard_id} is already imported with different content; "
                    "a published version must never change"
                )
            results.append(ImportResult(standard_id, len(catalogue.requirements), False))
            continue
        connection.execute("BEGIN IMMEDIATE")
        try:
            connection.execute(
                "INSERT INTO standard VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    standard_id,
                    entry["name"],
                    entry["id"],
                    entry["version"],
                    entry["licence"],
                    entry["source"],
                    entry["tag"],
                    digest,
                    utc_now(),
                ),
            )
            for position, requirement in enumerate(catalogue.requirements):
                connection.execute(
                    "INSERT INTO requirement VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        str(requirement.id),
                        standard_id,
                        requirement.id.local,
                        requirement.chapter_id,
                        requirement.chapter_name,
                        requirement.section_id,
                        requirement.section_name,
                        requirement.level,
                        requirement.text,
                        int(requirement.removed),
                        position,
                    ),
                )
                if not requirement.removed:
                    connection.execute(
                        "INSERT INTO requirement_search VALUES (?, ?, ?)",
                        (
                            str(requirement.id),
                            f"{requirement.chapter_name} {requirement.section_name}",
                            requirement.text,
                        ),
                    )
            connection.execute("COMMIT")
        except Exception:
            connection.execute("ROLLBACK")
            raise
        results.append(ImportResult(standard_id, len(catalogue.requirements), True))
    return results


def list_standards(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    """Every imported standard with its provenance and active requirement count."""
    rows = connection.execute(
        "SELECT s.*, (SELECT count(*) FROM requirement r WHERE r.standard_id = s.id "
        "AND r.removed = 0 AND r.chapter_id <> 'AC') AS requirements "
        "FROM standard s ORDER BY s.id"
    )
    return [dict(row) for row in rows]


def get_requirement(connection: sqlite3.Connection, requirement_id: str) -> dict[str, Any] | None:
    """One requirement by its fully qualified identifier, or ``None``."""
    row = connection.execute("SELECT * FROM requirement WHERE id = ?", (requirement_id,)).fetchone()
    return dict(row) if row else None

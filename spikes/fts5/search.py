"""Build a SQLite full-text index of ASVS and AISVS requirements and query it.

The question is whether SQLite's built-in FTS5 search is good enough for looking
up requirements, so that the first release needs no separate database server and
no embedding model.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterable
from pathlib import Path

from kotidam.standards import Requirement, load_aisvs, load_asvs

_WORD = re.compile(r"[A-Za-z0-9]+")
_MAX_TERMS = 32
# Very common words carry no meaning for ranking and are dropped from queries.
_STOP_WORDS = frozenset(
    [
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "do",
        "for",
        "from",
        "how",
        "i",
        "in",
        "is",
        "it",
        "of",
        "on",
        "or",
        "our",
        "should",
        "that",
        "the",
        "to",
        "we",
        "what",
        "when",
        "which",
        "with",
    ]
)


def load_requirements(standards_root: Path) -> list[Requirement]:
    """All active requirements from both standards, including AISVS Appendix C."""
    asvs = load_asvs(standards_root)
    aisvs = load_aisvs(standards_root, include_appendix_c=True)
    return [*asvs.active(), *aisvs.active()]


def build_index(connection: sqlite3.Connection, requirements: Iterable[Requirement]) -> int:
    """Create the search table and fill it. Returns the number of rows indexed."""
    connection.execute(
        "CREATE VIRTUAL TABLE requirement_search USING fts5("
        "requirement_id UNINDEXED, section, body, tokenize = 'porter unicode61')"
    )
    rows = [(str(r.id), f"{r.chapter_name} {r.section_name}", r.text) for r in requirements]
    # Values are always passed as parameters, never built into the SQL text.
    connection.executemany("INSERT INTO requirement_search VALUES (?, ?, ?)", rows)
    connection.commit()
    return len(rows)


def to_match_expression(text: str) -> str | None:
    """Turn free text into a safe FTS5 query.

    FTS5 has its own query language (AND, NOT, NEAR, column filters, ``*``).
    User text must never be interpreted as that language, so only plain words are
    kept, each one is quoted, and they are combined with OR.
    """
    words = [w.lower() for w in _WORD.findall(text)]
    terms = list(dict.fromkeys(w for w in words if w not in _STOP_WORDS))[:_MAX_TERMS]
    if not terms:
        return None
    return " OR ".join(f'"{term}"' for term in terms)


def search(connection: sqlite3.Connection, text: str, limit: int = 5) -> list[str]:
    """Return the identifiers of the best-matching requirements, best first."""
    expression = to_match_expression(text)
    if expression is None:
        return []
    cursor = connection.execute(
        "SELECT requirement_id FROM requirement_search WHERE requirement_search MATCH ? "
        "ORDER BY bm25(requirement_search, 0.0, 2.0, 1.0) LIMIT ?",
        (expression, limit),
    )
    return [row[0] for row in cursor]

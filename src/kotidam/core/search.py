"""Keyword search over the requirements catalogue.

Search runs on SQLite's built-in full-text index. Because keyword search does
not understand meaning, everyday words are expanded with a small, reviewed list
of security terms ("logged in" also searches for "session").
"""

from __future__ import annotations

import re
import sqlite3
from typing import Any

_WORD = re.compile(r"[A-Za-z0-9]+")
MAX_QUERY_CHARS = 500
_MAX_TERMS = 48
_STOP_WORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "been",
        "by",
        "can",
        "do",
        "does",
        "for",
        "from",
        "has",
        "have",
        "how",
        "i",
        "if",
        "in",
        "into",
        "is",
        "it",
        "its",
        "my",
        "of",
        "on",
        "or",
        "our",
        "should",
        "so",
        "some",
        "that",
        "the",
        "their",
        "them",
        "then",
        "there",
        "these",
        "they",
        "this",
        "to",
        "up",
        "us",
        "was",
        "we",
        "what",
        "when",
        "where",
        "which",
        "who",
        "why",
        "will",
        "with",
        "you",
        "your",
        "someone",
        "something",
        "somebody",
        "one",
        "another",
        "other",
        "others",
    }
)

# Everyday wording -> terms the standards use. Phrases are matched on whole words.
# The list was written from general security vocabulary and the questions missed
# in the M0 search spike; it was not tuned on the M1 evaluation set.
SYNONYMS: dict[str, tuple[str, ...]] = {
    "long": ("length", "minimum"),
    "short": ("length", "minimum"),
    "logged in": ("session", "authentication"),
    "log in": ("authentication", "session"),
    "login": ("authentication", "session"),
    "sign in": ("authentication",),
    "signed in": ("session", "authentication"),
    "log out": ("session", "termination", "logout"),
    "customer": ("user", "tenant", "authorization"),
    "customers": ("users", "tenant", "authorization"),
    "records": ("data", "object", "access"),
    "reading": ("access", "authorization"),
    "permission": ("authorization", "access"),
    "permissions": ("authorization", "access"),
    "embedded": ("frame", "ancestors", "embedding"),
    "iframe": ("frame", "ancestors"),
    "clickjacking": ("frame", "ancestors"),
    "makes up": ("fabricated", "attribution", "hallucination", "reliability"),
    "invents": ("fabricated", "attribution", "hallucination"),
    "references": ("attribution", "sources", "citations"),
    "chatbot": ("model", "response", "generated"),
    "assistant": ("model", "agent"),
    "ai": ("model", "agent"),
    "deletes": ("irreversible", "action", "approval"),
    "without asking": ("approval", "human", "explicit"),
    "hidden instructions": ("prompt", "injection", "untrusted"),
    "trick": ("injection", "untrusted", "adversarial"),
    "api key": ("secret", "secrets", "credential"),
    "api keys": ("secret", "secrets", "credentials"),
    "passwords stored": ("password", "hash", "derivation"),
    "libraries": ("components", "third", "party", "dependencies"),
    "outdated": ("update", "remediation", "components"),
    "upload": ("file", "upload"),
    "uploads": ("file", "upload"),
    "encrypt": ("encryption", "cipher", "tls"),
    "encrypted": ("encryption", "cipher", "tls"),
    "https": ("tls", "certificate"),
    "error messages": ("error", "generic", "message"),
    "logs": ("log", "logging"),
    "brute force": ("credential", "stuffing", "rate", "limiting"),
    "guessing": ("brute", "force", "rate", "limiting"),
    "two factor": ("multi", "factor", "authentication"),
    "2fa": ("multi", "factor", "authentication"),
    "mfa": ("multi", "factor", "authentication"),
    "sql": ("database", "queries", "parameterized", "injection"),
    "xss": ("output", "encoding", "html", "script"),
    "csrf": ("cross", "origin", "requests", "forgery"),
    "cookies": ("cookie",),
    "timeout": ("inactivity", "lifetime", "session"),
    "expire": ("lifetime", "timeout", "expiration"),
    "random": ("cryptographically", "secure", "random"),
    "tools": ("tool", "agent", "sandbox"),
    "memory": ("memory", "vectors", "retrieval"),
    "documents": ("retrieval", "rag", "document"),
}


def _words(text: str) -> list[str]:
    return [w.lower() for w in _WORD.findall(text[:MAX_QUERY_CHARS])]


def expand(text: str) -> list[str]:
    """The search terms for a piece of text: its own words, plus synonyms."""
    words = _words(text)
    joined = " " + " ".join(words) + " "
    terms = [w for w in words if w not in _STOP_WORDS]
    for phrase, additions in SYNONYMS.items():
        if f" {phrase} " in joined:
            terms.extend(additions)
    return list(dict.fromkeys(terms))[:_MAX_TERMS]


def to_match_expression(text: str, *, synonyms: bool = True) -> str | None:
    """Turn free text into a safe full-text query.

    Only plain words survive, each is quoted, and they are joined with OR, so
    nothing the user types can be read as query syntax.
    """
    terms = expand(text) if synonyms else [w for w in _words(text) if w not in _STOP_WORDS]
    terms = list(dict.fromkeys(terms))[:_MAX_TERMS]
    if not terms:
        return None
    return " OR ".join(f'"{term}"' for term in terms)


def search_requirements(
    connection: sqlite3.Connection,
    text: str,
    *,
    limit: int = 10,
    standards: list[str] | None = None,
    max_level: int | None = None,
    synonyms: bool = True,
) -> list[dict[str, Any]]:
    """The best-matching requirements, best first. Appendix C is never returned."""
    expression = to_match_expression(text, synonyms=synonyms)
    if expression is None:
        return []
    limit = max(1, min(limit, 50))
    sql = (
        "SELECT r.id, r.local_id, r.standard_id, r.chapter_name, r.section_id, r.section_name, "
        "r.level, r.text FROM requirement_search f JOIN requirement r ON r.id = f.requirement_id "
        "WHERE requirement_search MATCH ? AND r.chapter_id <> 'AC' "
    )
    params: list[Any] = [expression]
    if standards:
        sql += f"AND r.standard_id IN ({', '.join('?' for _ in standards)}) "
        params.extend(standards)
    if max_level is not None:
        sql += "AND r.level <= ? "
        params.append(max_level)
    sql += "ORDER BY bm25(requirement_search, 0.0, 2.0, 1.0) LIMIT ?"
    params.append(limit)
    return [dict(row) for row in connection.execute(sql, params)]

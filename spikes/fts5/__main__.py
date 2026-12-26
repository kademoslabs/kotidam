"""Measure the FTS5 spike: ``python -m spikes.fts5``. Prints a JSON report."""

from __future__ import annotations

import json
import sqlite3
import statistics
import tempfile
import time
from pathlib import Path

from spikes.fts5.search import build_index, load_requirements, search

STANDARDS = Path(__file__).resolve().parents[2] / "standards"

# Queries that use the same words as the standard.
KEYWORD_QUERIES: dict[str, set[str]] = {
    "SameSite cookie attribute": {"asvs:5.0.0:V3.3.2"},
    "Strict-Transport-Security header": {"asvs:5.0.0:V3.4.1"},
    "GraphQL introspection": {"asvs:5.0.0:V4.3.2"},
    "minimum password length": {"asvs:5.0.0:V6.2.1"},
    "session inactivity timeout": {"asvs:5.0.0:V7.3.1", "asvs:5.0.0:V7.1.1"},
    "log injection encoding": {"asvs:5.0.0:V16.4.1"},
    "software bill of materials": {"asvs:5.0.0:V15.1.2"},
    "kill-switch halt inference": {"aisvs:1.01:C9.6.1"},
    "human approval irreversible actions": {"aisvs:1.01:C9.2.1"},
    "RAG attribution sources": {"aisvs:1.01:C7.4.1", "aisvs:1.01:C7.4.2"},
    "model output schema validation": {"aisvs:1.01:C7.1.1"},
    "MCP Origin and Host header": {"aisvs:1.01:C10.3.3"},
}

# Questions phrased the way a developer might ask, without the standard's vocabulary.
PARAPHRASE_QUERIES: dict[str, set[str]] = {
    "stop one customer reading another customer's records": {
        "asvs:5.0.0:V8.2.2",
        "asvs:5.0.0:V8.4.1",
    },
    "how long can someone stay logged in": {"asvs:5.0.0:V7.3.1", "asvs:5.0.0:V7.3.2"},
    "hidden instructions inside a document trick the assistant": {
        "aisvs:1.01:C2.1.3",
        "aisvs:1.01:C2.1.6",
    },
    "the chatbot makes up references": {"aisvs:1.01:C7.4.2", "aisvs:1.01:C7.2.1"},
    "keep API keys out of the repository": {"asvs:5.0.0:V13.3.1"},
    "website embedded inside a malicious page": {"asvs:5.0.0:V3.4.6"},
    "old vulnerable libraries": {"asvs:5.0.0:V15.2.1", "asvs:5.0.0:V15.1.1"},
    "the AI deletes something without asking": {"aisvs:1.01:C9.2.1"},
}


def hit_rate(connection: sqlite3.Connection, queries: dict[str, set[str]]) -> dict[str, object]:
    """Share of queries with an expected requirement in the top five results."""
    misses = [q for q, expected in queries.items() if not expected & set(search(connection, q))]
    return {"queries": len(queries), "hits": len(queries) - len(misses), "missed": misses}


def main() -> None:
    """Build the index on disk, time it, and report accuracy on both query sets."""
    requirements = load_requirements(STANDARDS)
    with tempfile.TemporaryDirectory() as directory:
        database = Path(directory) / "spike.sqlite3"
        connection = sqlite3.connect(database)
        started = time.perf_counter()
        rows = build_index(connection, requirements)
        build_ms = (time.perf_counter() - started) * 1000
        queries = [*KEYWORD_QUERIES, *PARAPHRASE_QUERIES]
        timings = []
        for _ in range(50):
            for query in queries:
                started = time.perf_counter()
                search(connection, query)
                timings.append((time.perf_counter() - started) * 1000)
        report = {
            "sqlite_version": sqlite3.sqlite_version,
            "requirements_indexed": rows,
            "index_build_ms": round(build_ms, 1),
            "database_kib": round(database.stat().st_size / 1024),
            "query_median_ms": round(statistics.median(timings), 3),
            "query_p95_ms": round(statistics.quantiles(timings, n=20)[18], 3),
            "keyword_top5": hit_rate(connection, KEYWORD_QUERIES),
            "paraphrase_top5": hit_rate(connection, PARAPHRASE_QUERIES),
        }
        connection.close()
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

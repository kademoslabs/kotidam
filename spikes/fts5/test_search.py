"""Tests for the FTS5 spike: results resolve, and query text cannot inject FTS syntax."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from kotidam.standards import parse_requirement_id
from spikes.fts5.search import build_index, load_requirements, search, to_match_expression

STANDARDS = Path(__file__).resolve().parents[2] / "standards"


@pytest.fixture(scope="module")
def connection() -> Iterator[sqlite3.Connection]:
    database = sqlite3.connect(":memory:")
    build_index(database, load_requirements(STANDARDS))
    yield database
    database.close()


def test_every_active_requirement_is_indexed(connection: sqlite3.Connection) -> None:
    count = connection.execute("SELECT count(*) FROM requirement_search").fetchone()[0]
    assert count == 345 + 213 + 69


def test_results_are_fully_qualified_identifiers(connection: sqlite3.Connection) -> None:
    results = search(connection, "session timeout")
    assert results
    for identifier in results:
        parse_requirement_id(identifier)


def test_exact_vocabulary_finds_the_requirement(connection: sqlite3.Connection) -> None:
    assert "asvs:5.0.0:V4.3.2" in search(connection, "GraphQL introspection")
    assert "aisvs:1.01:C9.6.1" in search(connection, "kill-switch halt inference")


@pytest.mark.parametrize(
    "text",
    [
        'password" OR requirement_id:"asvs',
        "NEAR(password secret, 5)",
        "body: password NOT session",
        "pass* AND (",
        "'; DROP TABLE requirement_search; --",
        '"""',
        "*",
        "\x00\x01 password",
    ],
)
def test_query_syntax_in_user_text_is_neutralised(
    connection: sqlite3.Connection, text: str
) -> None:
    search(connection, text)  # must not raise an FTS5 syntax error
    assert connection.execute("SELECT count(*) FROM requirement_search").fetchone()[0] == 627
    expression = to_match_expression(text)
    if expression is not None:
        assert all(part.startswith('"') and part.endswith('"') for part in expression.split(" OR "))


def test_empty_or_wordless_query_returns_nothing(connection: sqlite3.Connection) -> None:
    assert search(connection, "") == []
    assert search(connection, "?!…") == []
    assert search(connection, "the of and") == []


def test_number_of_query_terms_is_bounded() -> None:
    expression = to_match_expression(" ".join(f"word{i}" for i in range(500)))
    assert expression is not None
    assert expression.count(" OR ") == 31

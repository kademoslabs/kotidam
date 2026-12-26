"""Create fixtures that are too large or too deeply nested to keep in the repository.

Run by tests, which write the output to a temporary directory.
"""

from __future__ import annotations

import json
from pathlib import Path


def write_oversized_sarif(path: Path, megabytes: int = 64) -> Path:
    """Write a syntactically valid SARIF file of roughly ``megabytes`` MiB."""
    result = json.dumps({"ruleId": "FX900", "message": {"text": "x" * 1000}})
    head = '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"fixture"}},"results":['
    with path.open("w", encoding="utf-8") as handle:
        handle.write(head)
        target = megabytes * 1024 * 1024
        written = len(head)
        first = True
        while written < target:
            chunk = result if first else "," + result
            handle.write(chunk)
            written += len(chunk)
            first = False
        handle.write("]}]}")
    return path


def write_deeply_nested_json(path: Path, depth: int = 100_000) -> Path:
    """Write JSON nested far deeper than any real scan result."""
    path.write_text("[" * depth + "]" * depth, encoding="utf-8")
    return path

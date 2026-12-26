"""Remove things that look like secrets or personal details before a model sees them."""

from __future__ import annotations

import re

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private-key",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S
        ),
    ),
    ("url-credentials", re.compile(r"\b([a-z][a-z0-9+.-]*://)[^\s/@:]+:[^\s/@]+@")),
    ("email", re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")),
    ("jwt", re.compile(r"\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{4,}\b")),
    ("aws-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "assigned-secret",
        re.compile(
            r"(?i)\b((?:password|passwd|pwd|secret|token|api[_-]?key|apikey|auth)\w*\s*[:=]\s*)"
            r"(\"[^\"\n]{4,}\"|'[^'\n]{4,}'|[^\s,;]{4,})"
        ),
    ),
    ("long-token", re.compile(r"\b(?=[\w+/=-]*\d)(?=[\w+/=-]*[A-Za-z])[\w+/=-]{24,}\b")),
)


def redact(text: str) -> tuple[str, int]:
    """Replace likely secrets with a marker. Returns the cleaned text and how many were removed.

    Redaction is a safety net, not a guarantee: it catches common shapes only.
    """
    total = 0
    for name, pattern in _PATTERNS:
        if name in ("url-credentials", "assigned-secret"):
            text, count = pattern.subn(lambda m: f"{m.group(1)}[removed]", text)
        else:
            text, count = pattern.subn("[removed]", text)
        total += count
    return text, total

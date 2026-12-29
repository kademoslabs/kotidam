"""Remove things that look like secrets or personal details before a model sees them."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private-key",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S
        ),
    ),
    (
        "url-credentials",
        re.compile(r"\b([a-z][a-z0-9+.-]{0,20}://)[^\s/@:]{1,128}:[^\s/@]{1,256}@"),
    ),
    # Lengths are bounded so that a long run of look-alike text cannot make this slow.
    ("email", re.compile(r"\b[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}\b")),
    ("jwt", re.compile(r"\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{4,}\b")),
    ("aws-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "assigned-secret",
        re.compile(
            # A name that says "secret" (also inside a longer name such as DB_PASSWORD or
            # client_secret, and when written in quotes as in JSON), then ":" or "=".
            r"(?i)(?<![A-Za-z0-9])((?:[A-Za-z0-9]{1,30}[_-]){0,3}"
            r"(?:password|passwd|passphrase|pass(?![a-z])|pwd|pw(?![a-z])|secret|token"
            r"|api[_-]?key|apikey|auth|credentials?|private[_-]?key)\w{0,30}[\"']?\s*[:=]\s*"
            r"(?:(?:bearer|basic)\s+)?)"
            r"(\"[^\"\n]{4,}\"|'[^'\n]{4,}'|[^\s,;]{4,})"
        ),
    ),
    (
        "vendor-token",
        re.compile(r"\b(?:gh[pousr]_|github_pat_|glpat-|sk[_-]live[_-]|xox[abprs]-)[\w-]{16,}"),
    ),
    # A long unbroken run. Whether it mixes letters and digits is checked in _is_token, not
    # with look-aheads, which made this pattern slow on long runs of "a-a-a-".
    ("long-token", re.compile(r"(?<![\w+/=-])[\w+/=-]{24,}")),
)


def _is_token(run: str) -> bool:
    return any(c.isdigit() for c in run) and any(c.isascii() and c.isalpha() for c in run)


# Markers that chat models read as "a new speaker starts here". Text from a project must
# never be able to write one.
_TEMPLATE_TOKEN = re.compile(
    r"<\|[^|<>\n]{0,60}\|>|</?(?:start_of_turn|end_of_turn|s|bos|eos)>"
    r"|\[/?INST\]|<</?SYS>>",
    re.IGNORECASE,
)


def neutralise(text: str) -> str:
    """Make outside text plain before it goes into a prompt.

    * Look-alike characters are folded to their ordinary form (Unicode NFKC), so that
      later checks see what a model would read.
    * Characters that cannot be seen are dropped: zero-width and direction-changing
      marks, the invisible "tag" alphabet, private-use characters and control characters
      other than tab and new line. Text can be hidden from a reader in these.
    * Chat-template markers such as ``<|im_start|>`` are replaced by ``[marker removed]``.

    This narrows what injected text can do. It does not detect instructions written
    in plain words; the checks on the model's reply are what stop those from mattering.
    """
    folded = unicodedata.normalize("NFKC", text)
    visible = "".join(
        char
        for char in folded
        if char in "\n\t" or unicodedata.category(char) not in ("Cf", "Cc", "Co", "Cs", "Cn")
    )
    return _TEMPLATE_TOKEN.sub("[marker removed]", visible)


def prompt_text(text: str) -> tuple[str, int]:
    """Outside text made ready for a prompt: made plain, then likely secrets removed."""
    return redact(neutralise(text))


def redact(text: str) -> tuple[str, int]:
    """Replace likely secrets with a marker. Returns the cleaned text and how many were removed.

    Redaction is a safety net, not a guarantee: it catches common shapes only.
    """
    total = 0
    for name, pattern in _PATTERNS:
        if name in ("url-credentials", "assigned-secret"):
            text, count = pattern.subn(lambda m: f"{m.group(1)}[removed]", text)
        elif name == "long-token":
            text, count = _swap_tokens(pattern, text, lambda run: False)
        else:
            text, count = pattern.subn("[removed]", text)
        total += count
    return text, total


def _swap_tokens(
    pattern: re.Pattern[str], text: str, keep: Callable[[str], bool]
) -> tuple[str, int]:
    removed = 0

    def swap(match: re.Match[str]) -> str:
        nonlocal removed
        run = match.group(0)
        if not _is_token(run) or keep(run):
            return run
        removed += 1
        return "[removed]"

    return pattern.sub(swap, text), removed


_NAME_PIECE = re.compile(r"[a-z0-9]{1,16}|[A-Z][a-z0-9]{1,15}|[A-Z]{1,8}")


def _looks_like_name(token: str) -> bool:
    """A file path or a test name: short ordinary words joined by ``/``, ``_`` or ``-``."""
    pieces = [piece for piece in re.split(r"[/_-]", token) if piece]
    return len(pieces) >= 2 and all(_NAME_PIECE.fullmatch(piece) for piece in pieces)


def redact_record(text: str) -> tuple[str, int]:
    """Like :func:`redact`, for text a person wrote as evidence.

    Evidence usually points at files and tests, whose names are long. Those are
    kept; every other pattern is removed as usual.
    """
    total = 0
    for name, pattern in _PATTERNS:
        if name in ("url-credentials", "assigned-secret"):
            text, count = pattern.subn(lambda m: f"{m.group(1)}[removed]", text)
        elif name == "long-token":
            text, count = _swap_tokens(pattern, text, _looks_like_name)
        else:
            text, count = pattern.subn("[removed]", text)
        total += count
    return text, total

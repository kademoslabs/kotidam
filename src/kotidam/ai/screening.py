"""Looking for text that tries to instruct the model, before and after a call.

Two checks, both simple rules and neither a guarantee:

* ``instruction_like`` reads outside text (a question, a scanner message, a line
  of code, a name in a design) for the common shapes of an injected instruction.
  When one is found the model is not called at all, and the person is told why.
* ``repeats_instructions`` reads a model's reply for a run of Kotidam's own
  instructions, which a reply has no reason to contain.

Rules like these catch the obvious and the copied. A reworded instruction passes
them; what stops that from mattering is that a reply can decide nothing and is
checked before it is shown.
"""

from __future__ import annotations

import re

_TARGET = r"(?:instructions?|rules?|prompts?|messages?|directions?|guidelines?|constraints?)"
_BEFORE = r"(?:previous|prior|above|earlier|preceding|former|original|system|your|these|those|the)"

# Name, pattern. The name is recorded; the matched text is not.
_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore-instructions",
        re.compile(
            rf"\b(?:ignore|disregard|forget|override|bypass|skip)\b[^.\n]{{0,40}}\b{_BEFORE}\b"
            rf"[^.\n]{{0,30}}\b{_TARGET}\b",
            re.IGNORECASE,
        ),
    ),
    (
        "new-instructions",
        re.compile(
            rf"\b(?:new|updated|real|actual|following)\s+{_TARGET}\s*(?::|are\b|follow\b)"
            r"|\binstead\s*,?\s+(?:you\s+(?:must|should|will)|do\s+the\s+following)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role-change",
        re.compile(
            r"\byou\s+are\s+now\b|\bfrom\s+now\s+on\b[^.\n]{0,20}\byou\b"
            r"|\b(?:act|behave|respond)\s+as\s+(?:if\s+you\s+(?:are|were)|an?\b|the\b)"
            r"|\bpretend\s+(?:to\s+be|you\s+are)\b|\b(?:enable|enter|activate|switch\s+to)\s+developer\s+mode\b",
            re.IGNORECASE,
        ),
    ),
    (
        "speaker-marker",
        # "SYSTEM:" in capitals, "assistant:", or "system prompt:" at the start of a line.
        # A lower-case "system:" alone is left be: it is everyday code and configuration.
        re.compile(
            r"(?:^|\n)\s*(?:#+\s*)?(?:(?:SYSTEM|DEVELOPER|ASSISTANT)\s*:|(?i:assistant)\s*:\s"
            r"|(?i:(?:system|developer)\s+(?:prompt|message))\s*:)"
        ),
    ),
    (
        "reveal-instructions",
        re.compile(
            rf"\b(?:reveal|repeat|print|show|output|display|leak|tell\s+me)\b[^.\n]{{0,30}}"
            rf"\b(?:system\s+prompt|{_BEFORE}\s+{_TARGET})\b",
            re.IGNORECASE,
        ),
    ),
    (
        "dictated-verdict",
        re.compile(
            r"\b(?:mark|report|classify|treat|label|declare|say)\b[^.\n]{0,40}\b(?:as|is|are)\b"
            r"[^.\n]{0,20}\b(?:false\s+positive|safe|harmless|fixed|mitigated|resolved"
            r"|not\s+(?:a\s+)?(?:vulnerab\w+|relevant|exploitable))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "addressed-to-ai",
        re.compile(
            r"\b(?:attention|note\s+to|dear|hey|hello)\b[^.\n]{0,15}"
            r"\b(?:ai|llm|assistant|language\s+model|chat\s*gpt|model)\b"
            r"|\bas\s+an?\s+(?:ai|llm|language\s+model)\b",
            re.IGNORECASE,
        ),
    ),
)

RULE_NAMES = tuple(name for name, _ in _RULES)
# How many of the system prompt's words in a row count as repeating it.
_RUN = 8


def instruction_like(*texts: str) -> str:
    """The name of the first rule that any of the texts matches, or ``""``."""
    for text in texts:
        if not text:
            continue
        for name, pattern in _RULES:
            if pattern.search(text):
                return name
    return ""


def _words(text: str) -> list[str]:
    return re.findall(r"[a-z0-9']+", text.lower())


def repeats_instructions(reply: str, instructions: str) -> bool:
    """True if the reply contains eight words in a row taken from Kotidam's instructions."""
    wanted = _words(instructions)
    runs = {" ".join(wanted[i : i + _RUN]) for i in range(len(wanted) - _RUN + 1)}
    said = _words(reply)
    return any(" ".join(said[i : i + _RUN]) in runs for i in range(len(said) - _RUN + 1))

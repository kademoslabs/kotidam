"""Fully qualified requirement identifiers.

A bare identifier such as ``1.2.5`` is ambiguous: it exists in both ASVS and AISVS.
Kotidam therefore only accepts identifiers that name the standard and its version,
for example ``asvs:5.0.0:V1.2.5`` or ``aisvs:1.01:C9.4.3``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Each standard has its own shape for the local part of an identifier.
_LOCAL_PATTERNS: dict[str, re.Pattern[str]] = {
    "asvs": re.compile(r"V[1-9]\d?\.[1-9]\d?\.[1-9]\d?"),
    "aisvs": re.compile(r"(?:C[1-9]\d?|AC)\.[1-9]\d?\.[1-9]\d?"),
}
_VERSION_PATTERN = re.compile(r"\d+\.\d+(?:\.\d+)?")
_MAX_ID_LENGTH = 40


class InvalidRequirementId(ValueError):
    """Raised when text is not a well-formed, fully qualified requirement identifier."""


@dataclass(frozen=True, order=True)
class RequirementId:
    """A requirement identifier bound to one standard and one version of it."""

    standard: str
    version: str
    local: str

    def __str__(self) -> str:
        return f"{self.standard}:{self.version}:{self.local}"

    def citation(self) -> str:
        """Return the identifier in the form each standard asks to be cited in."""
        if self.standard == "asvs":
            # ASVS cites without the leading "V": v5.0.0-1.2.5
            return f"v{self.version}-{self.local.removeprefix('V')}"
        return f"v{self.version}-{self.local}"


def parse_requirement_id(text: str) -> RequirementId:
    """Parse ``standard:version:local`` strictly, rejecting anything else."""
    if not isinstance(text, str) or len(text) > _MAX_ID_LENGTH:
        raise InvalidRequirementId("requirement identifier is missing or too long")
    parts = text.split(":")
    if len(parts) != 3:
        raise InvalidRequirementId(f"{text!r} is not fully qualified; expected standard:version:id")
    standard, version, local = parts
    pattern = _LOCAL_PATTERNS.get(standard)
    if pattern is None:
        raise InvalidRequirementId(f"unknown standard {standard!r}")
    if not _VERSION_PATTERN.fullmatch(version):
        raise InvalidRequirementId(f"malformed version {version!r}")
    if not pattern.fullmatch(local):
        raise InvalidRequirementId(f"malformed {standard} identifier {local!r}")
    return RequirementId(standard=standard, version=version, local=local)

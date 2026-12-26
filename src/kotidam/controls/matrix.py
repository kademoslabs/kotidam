"""Load and check a control matrix against a pinned standard.

A matrix records, for one standard and one target level:

* an applicability decision for every section, with a written rationale;
* optional per-requirement overrides of the section decision;
* verification results for individual requirements.

Applicability ("does this apply to us?") and verification ("have we proved it?")
are deliberately separate. A requirement with no verification entry is
``not_assessed``; it is never assumed to pass.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from kotidam.standards.catalogue import Catalogue

APPLICABILITY = frozenset({"applicable", "not_applicable", "unknown"})
VERIFICATION = frozenset({"not_assessed", "pass", "fail", "stale"})
METHODS = frozenset({"automated_test", "manual_review", "design_evidence"})
REVIEW_STATUS = frozenset({"proposed", "reviewed"})
_MIN_RATIONALE = 15
_MAX_FILE_BYTES = 512 * 1024


class MatrixError(Exception):
    """Raised when a control matrix is malformed or inconsistent with its standard."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass(frozen=True)
class Decision:
    """Whether a section or requirement applies, and why."""

    applicability: str
    rationale: str
    milestone: str | None = None


@dataclass(frozen=True)
class Verification:
    """The outcome of checking one requirement, with the evidence for it."""

    status: str
    method: str | None = None
    evidence: str | None = None


@dataclass(frozen=True)
class ControlMatrix:
    """One control matrix file, parsed but not yet validated."""

    standard: str
    version: str
    target_level: int
    profile: str
    review_status: str
    sections: dict[str, Decision]
    overrides: dict[str, Decision] = field(default_factory=dict)
    verification: dict[str, Verification] = field(default_factory=dict)

    def decision_for(self, local_id: str, section_id: str) -> Decision | None:
        """The decision that governs a requirement: its override, else its section's."""
        return self.overrides.get(local_id) or self.sections.get(section_id)

    def verification_for(self, local_id: str) -> Verification:
        """The recorded verification, or ``not_assessed`` when nothing is recorded."""
        return self.verification.get(local_id, Verification(status="not_assessed"))


def _as_mapping(value: Any, name: str, problems: list[str]) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        problems.append(f"'{name}' must be a mapping")
        return {}
    return value


def _decision(key: str, raw: Any, problems: list[str]) -> Decision | None:
    if not isinstance(raw, dict):
        problems.append(f"{key}: entry must be a mapping")
        return None
    unexpected = set(raw) - {"applicability", "rationale", "milestone"}
    if unexpected:
        problems.append(f"{key}: unexpected fields {sorted(unexpected)}")
    applicability = raw.get("applicability")
    rationale = raw.get("rationale")
    if applicability not in APPLICABILITY:
        problems.append(f"{key}: applicability must be one of {sorted(APPLICABILITY)}")
        return None
    if not isinstance(rationale, str) or len(rationale.strip()) < _MIN_RATIONALE:
        problems.append(f"{key}: a written rationale is required")
        return None
    milestone = raw.get("milestone")
    return Decision(applicability, rationale.strip(), str(milestone) if milestone else None)


def _verification(key: str, raw: Any, problems: list[str]) -> Verification | None:
    if not isinstance(raw, dict) or raw.get("status") not in VERIFICATION:
        problems.append(f"{key}: verification status must be one of {sorted(VERIFICATION)}")
        return None
    status, method, evidence = raw["status"], raw.get("method"), raw.get("evidence")
    if status != "not_assessed":
        if method not in METHODS:
            problems.append(f"{key}: a {status} result needs a method from {sorted(METHODS)}")
        if not isinstance(evidence, str) or not evidence.strip():
            problems.append(f"{key}: a {status} result needs evidence")
    return Verification(status, method, evidence)


def load_matrix(path: Path) -> ControlMatrix:
    """Read a matrix file. Structural problems are reported together, not one at a time."""
    if path.stat().st_size > _MAX_FILE_BYTES:
        raise MatrixError([f"{path.name}: file is larger than expected"])
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise MatrixError([f"{path.name}: top level must be a mapping"])
    problems: list[str] = []
    for name in ("standard", "version", "profile"):
        if not isinstance(raw.get(name), str):
            problems.append(f"'{name}' must be text")
    if raw.get("target_level") not in (1, 2, 3):
        problems.append("'target_level' must be 1, 2 or 3")
    if raw.get("review_status") not in REVIEW_STATUS:
        problems.append(f"'review_status' must be one of {sorted(REVIEW_STATUS)}")
    sections = {
        key: decision
        for key, value in _as_mapping(raw.get("sections"), "sections", problems).items()
        if (decision := _decision(str(key), value, problems)) is not None
    }
    overrides = {
        key: decision
        for key, value in _as_mapping(raw.get("overrides"), "overrides", problems).items()
        if (decision := _decision(str(key), value, problems)) is not None
    }
    verification = {
        key: result
        for key, value in _as_mapping(raw.get("verification"), "verification", problems).items()
        if (result := _verification(str(key), value, problems)) is not None
    }
    if problems:
        raise MatrixError([f"{path.name}: {p}" for p in problems])
    return ControlMatrix(
        standard=raw["standard"],
        version=str(raw["version"]),
        target_level=raw["target_level"],
        profile=raw["profile"],
        review_status=raw["review_status"],
        sections=sections,
        overrides=overrides,
        verification=verification,
    )


def validate_matrix(matrix: ControlMatrix, catalogue: Catalogue) -> None:
    """Check a matrix against its standard. Raises ``MatrixError`` listing every problem.

    Rules:
    * the matrix must name the same standard and version as the catalogue;
    * every section holding a requirement at the target level needs a decision;
    * every identifier used must exist, be in force and be within the target level;
    * a passed or failed check is only allowed on an applicable requirement.
    """
    problems: list[str] = []
    if (matrix.standard, matrix.version) != (catalogue.standard, catalogue.version):
        raise MatrixError(
            [
                f"matrix is for {matrix.standard} {matrix.version} but the catalogue is "
                f"{catalogue.standard} {catalogue.version}"
            ]
        )
    in_scope = catalogue.at_level(matrix.target_level)
    in_scope_ids = {r.id.local: r for r in in_scope}
    needed_sections = dict.fromkeys(r.section_id for r in in_scope)
    known_sections = set(catalogue.section_ids())

    for section_id in needed_sections:
        if section_id not in matrix.sections:
            problems.append(f"section {section_id} has no applicability decision")
    for section_id in matrix.sections:
        if section_id not in known_sections:
            problems.append(f"section {section_id} does not exist in {catalogue.standard}")
        elif section_id not in needed_sections:
            problems.append(f"section {section_id} has no level {matrix.target_level} requirements")

    for kind, keys in (("override", matrix.overrides), ("verification", matrix.verification)):
        for local_id in keys:
            requirement = catalogue.get(local_id)
            if requirement is None:
                problems.append(f"{kind} {local_id} does not exist in {catalogue.standard}")
            elif requirement.removed:
                problems.append(f"{kind} {local_id} refers to a removed requirement")
            elif local_id not in in_scope_ids:
                problems.append(f"{kind} {local_id} is above target level {matrix.target_level}")

    for local_id, override in matrix.overrides.items():
        requirement = in_scope_ids.get(local_id)
        section = matrix.sections.get(requirement.section_id) if requirement else None
        if section and section.applicability == override.applicability:
            problems.append(f"override {local_id} repeats its section's decision")

    for local_id, result in matrix.verification.items():
        requirement = in_scope_ids.get(local_id)
        if requirement is None or result.status == "not_assessed":
            continue
        decision = matrix.decision_for(local_id, requirement.section_id)
        if decision is None or decision.applicability != "applicable":
            problems.append(f"verification {local_id} is recorded for a non-applicable requirement")

    if problems:
        raise MatrixError(problems)


def summarise(matrix: ControlMatrix, catalogue: Catalogue) -> dict[str, Any]:
    """Count requirements at the target level by applicability and verification status."""
    applicability: Counter[str] = Counter()
    verification: Counter[str] = Counter()
    for requirement in catalogue.at_level(matrix.target_level):
        decision = matrix.decision_for(requirement.id.local, requirement.section_id)
        state = decision.applicability if decision else "unknown"
        applicability[state] += 1
        if state == "applicable":
            verification[matrix.verification_for(requirement.id.local).status] += 1
    return {
        "standard": f"{catalogue.standard} {catalogue.version}",
        "target_level": matrix.target_level,
        "profile": matrix.profile,
        "review_status": matrix.review_status,
        "requirements": sum(applicability.values()),
        "applicability": {key: applicability.get(key, 0) for key in sorted(APPLICABILITY)},
        "verification_of_applicable": {
            key: verification.get(key, 0) for key in sorted(VERIFICATION)
        },
    }

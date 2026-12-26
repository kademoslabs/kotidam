"""In-memory representation of one version of one standard."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from kotidam.standards.ids import RequirementId


@dataclass(frozen=True)
class Requirement:
    """One requirement exactly as published upstream."""

    id: RequirementId
    chapter_id: str
    chapter_name: str
    section_id: str
    section_name: str
    level: int | None
    text: str
    removed: bool = False


class DuplicateRequirement(ValueError):
    """Raised when a standard's source contains the same identifier twice."""


@dataclass(frozen=True)
class Catalogue:
    """All requirements of one pinned standard version, indexed by identifier."""

    standard: str
    version: str
    requirements: tuple[Requirement, ...]
    _by_local: dict[str, Requirement] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def build(cls, standard: str, version: str, requirements: Iterable[Requirement]) -> Catalogue:
        """Create a catalogue, refusing duplicate identifiers."""
        ordered = tuple(requirements)
        index: dict[str, Requirement] = {}
        for requirement in ordered:
            if requirement.id.local in index:
                raise DuplicateRequirement(str(requirement.id))
            index[requirement.id.local] = requirement
        return cls(standard=standard, version=version, requirements=ordered, _by_local=index)

    def get(self, local_id: str) -> Requirement | None:
        """Look up a requirement by its local identifier, such as ``V1.2.5``."""
        return self._by_local.get(local_id)

    def active(self) -> tuple[Requirement, ...]:
        """Requirements that are still in force (excludes removed placeholders)."""
        return tuple(r for r in self.requirements if not r.removed)

    def at_level(self, level: int) -> tuple[Requirement, ...]:
        """Active requirements needed to reach ``level``. Levels are cumulative."""
        return tuple(r for r in self.active() if r.level is not None and r.level <= level)

    def section_ids(self) -> tuple[str, ...]:
        """Section identifiers in published order, without repeats."""
        return tuple(dict.fromkeys(r.section_id for r in self.requirements))

"""Parsers for the pinned upstream sources.

ASVS 5.0.0 ships a JSON file. AISVS 1.01 ships no machine-readable file, so its
requirements are read from the markdown tables in the tagged source.
Both parsers are strict: unexpected input raises instead of being skipped.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from kotidam.standards.catalogue import Catalogue, Requirement
from kotidam.standards.ids import RequirementId, parse_requirement_id

ASVS_VERSION = "5.0.0"
AISVS_VERSION = "1.01"
ASVS_FILE = "OWASP_Application_Security_Verification_Standard_5.0.0_en.json"

_CHAPTER_HEADING = re.compile(r"^# (C\d{1,2}) (.+)$")
_APPENDIX_HEADING = re.compile(r"^# Appendix C: (.+)$")
_SECTION_HEADING = re.compile(r"^## ((?:C\d{1,2}|AC)\.\d{1,2}) (.+)$")
_REQUIREMENT_ROW = re.compile(
    r"^\|\s*\*\*(?P<id>(?:AC\.)?\d{1,2}\.\d{1,2}(?:\.\d{1,2})?)\*\*\s*\|(?P<text>.*)\|\s*(?P<level>[123]?)\s*\|\s*$"
)
_ANY_BOLD_ROW = re.compile(r"^\|\s*\*\*")
_REMOVED_TEXT = "Requirement removed."


class StandardParseError(ValueError):
    """Raised when a pinned source file does not have the expected structure."""


def load_asvs(root: Path) -> Catalogue:
    """Load ASVS 5.0.0 from the pinned JSON release artefact."""
    path = root / "asvs" / ASVS_VERSION / ASVS_FILE
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("Version") != ASVS_VERSION:
        raise StandardParseError(f"expected ASVS {ASVS_VERSION}, found {data.get('Version')!r}")
    requirements: list[Requirement] = []
    for chapter in data["Requirements"]:
        for section in chapter["Items"]:
            for item in section["Items"]:
                requirements.append(
                    Requirement(
                        id=parse_requirement_id(f"asvs:{ASVS_VERSION}:{item['Shortcode']}"),
                        chapter_id=chapter["Shortcode"],
                        chapter_name=chapter["Name"],
                        section_id=section["Shortcode"],
                        section_name=section["Name"],
                        level=int(item["L"]),
                        text=item["Description"],
                    )
                )
    return Catalogue.build("asvs", ASVS_VERSION, requirements)


def _clean_cell(text: str) -> str:
    """Remove table padding and the bold markers around "Verify that"."""
    return text.strip().replace("**Verify that**", "Verify that")


def parse_aisvs_markdown(markdown: str, source: str) -> list[Requirement]:
    """Parse one AISVS chapter (or Appendix C) into requirements."""
    chapter_id = chapter_name = section_id = section_name = ""
    requirements: list[Requirement] = []
    for number, line in enumerate(markdown.splitlines(), start=1):
        if match := _CHAPTER_HEADING.match(line):
            chapter_id, chapter_name = match.group(1), match.group(2).strip()
        elif match := _APPENDIX_HEADING.match(line):
            chapter_id, chapter_name = "AC", match.group(1).strip()
        elif match := _SECTION_HEADING.match(line):
            section_id, section_name = match.group(1), match.group(2).strip()
        elif match := _REQUIREMENT_ROW.match(line):
            if not chapter_id or not section_id:
                raise StandardParseError(f"{source}:{number}: requirement before any heading")
            raw_id = match.group("id")
            local = raw_id if raw_id.startswith("AC.") else f"C{raw_id}"
            if not local.startswith(f"{section_id}."):
                raise StandardParseError(
                    f"{source}:{number}: {local} is not inside section {section_id}"
                )
            text = _clean_cell(match.group("text"))
            level = match.group("level")
            removed = text == _REMOVED_TEXT
            if removed == bool(level):
                raise StandardParseError(f"{source}:{number}: level and removal state disagree")
            requirements.append(
                Requirement(
                    id=RequirementId("aisvs", AISVS_VERSION, local),
                    chapter_id=chapter_id,
                    chapter_name=chapter_name,
                    section_id=section_id,
                    section_name=section_name,
                    level=int(level) if level else None,
                    text=text,
                    removed=removed,
                )
            )
        elif _ANY_BOLD_ROW.match(line) and section_id:
            # A row that looks like a requirement but did not parse must never be dropped.
            raise StandardParseError(f"{source}:{number}: unrecognised requirement row")
    if not requirements:
        raise StandardParseError(f"{source}: no requirements found")
    return requirements


def load_aisvs(root: Path, *, include_appendix_c: bool = False) -> Catalogue:
    """Load AISVS 1.01 chapters C1 to C12, and optionally Appendix C (``AC.*``)."""
    directory = root / "aisvs" / AISVS_VERSION
    paths = sorted(directory.glob("0x10-C*.md"))
    if include_appendix_c:
        paths += sorted(directory.glob("0x92-Appendix-C_*.md"))
    requirements: list[Requirement] = []
    for path in paths:
        requirements.extend(parse_aisvs_markdown(path.read_text(encoding="utf-8"), path.name))
    return Catalogue.build("aisvs", AISVS_VERSION, requirements)

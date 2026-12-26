"""The pinned standards must match the numbers published upstream.

ASVS 5.0.0: 345 requirements (L1 70, L2 183, L3 92).
AISVS 1.01: 213 active requirements (L1 57, L2 110, L3 46), one removed
placeholder (C10.2.6) and 69 Appendix C requirements.
"""

from __future__ import annotations

import shutil
from collections import Counter
from pathlib import Path

import pytest

from kotidam.standards import (
    InvalidRequirementId,
    ManifestError,
    load_aisvs,
    load_asvs,
    parse_requirement_id,
    verify_manifest,
)
from kotidam.standards.catalogue import Catalogue, DuplicateRequirement
from kotidam.standards.loader import StandardParseError, parse_aisvs_markdown


def _levels(catalogue: Catalogue) -> Counter[int | None]:
    return Counter(r.level for r in catalogue.active())


def test_manifest_matches_pinned_files(standards_root: Path) -> None:
    manifest = verify_manifest(standards_root)
    assert [s["version"] for s in manifest["standards"]] == ["5.0.0", "1.01"]


def test_asvs_counts_match_upstream(standards_root: Path) -> None:
    asvs = load_asvs(standards_root)
    assert len(asvs.requirements) == 345
    assert _levels(asvs) == {1: 70, 2: 183, 3: 92}
    assert len({r.chapter_id for r in asvs.requirements}) == 17
    assert len(asvs.at_level(2)) == 253


def test_aisvs_counts_match_upstream(standards_root: Path) -> None:
    aisvs = load_aisvs(standards_root)
    assert len(aisvs.active()) == 213
    assert _levels(aisvs) == {1: 57, 2: 110, 3: 46}
    assert len({r.chapter_id for r in aisvs.requirements}) == 12
    assert len(aisvs.at_level(2)) == 167


def test_aisvs_removed_requirement_is_kept_as_a_tombstone(standards_root: Path) -> None:
    aisvs = load_aisvs(standards_root)
    removed = [r for r in aisvs.requirements if r.removed]
    assert [r.id.local for r in removed] == ["C10.2.6"]
    assert removed[0].level is None
    assert removed[0] not in aisvs.at_level(3)


def test_aisvs_appendix_c_is_loaded_only_on_request(standards_root: Path) -> None:
    with_appendix = load_aisvs(standards_root, include_appendix_c=True)
    appendix = [r for r in with_appendix.requirements if r.chapter_id == "AC"]
    assert len(appendix) == 69
    assert with_appendix.get("AC.1.1") is not None
    assert load_aisvs(standards_root).get("AC.1.1") is None


def test_lookup_and_citation(standards_root: Path) -> None:
    asvs = load_asvs(standards_root)
    requirement = asvs.get("V1.2.5")
    assert requirement is not None
    assert str(requirement.id) == "asvs:5.0.0:V1.2.5"
    assert requirement.id.citation() == "v5.0.0-1.2.5"
    assert parse_requirement_id("aisvs:1.01:C9.4.3").citation() == "v1.01-C9.4.3"
    assert asvs.get("V99.1.1") is None


@pytest.mark.parametrize(
    "text",
    [
        "1.2.5",  # bare: ambiguous between the two standards
        "V1.2.5",  # no standard or version
        "asvs:5.0.0",  # no requirement
        "asvs:5.0.0:C1.2.5",  # AISVS shape under ASVS
        "aisvs:1.01:V1.2.5",  # ASVS shape under AISVS
        "nist:1.0:V1.2.5",  # unknown standard
        "asvs:latest:V1.2.5",  # version must be numeric
        "asvs:5.0.0:V1.2.5; DROP TABLE x",
        "asvs:5.0.0:V1.2.5\n",
        "asvs:5.0.0:V0.1.1",
        "a" * 500,
        "",
    ],
)
def test_malformed_identifiers_are_rejected(text: str) -> None:
    with pytest.raises(InvalidRequirementId):
        parse_requirement_id(text)


def _copy_standards(standards_root: Path, tmp_path: Path) -> Path:
    target = tmp_path / "standards"
    shutil.copytree(standards_root, target)
    return target


def test_altered_file_is_refused(standards_root: Path, tmp_path: Path) -> None:
    root = _copy_standards(standards_root, tmp_path)
    victim = next((root / "aisvs" / "1.01").glob("0x10-C09-*.md"))
    victim.write_text(victim.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    with pytest.raises(ManifestError, match="checksum mismatch"):
        verify_manifest(root)


def test_missing_file_is_refused(standards_root: Path, tmp_path: Path) -> None:
    root = _copy_standards(standards_root, tmp_path)
    next((root / "aisvs" / "1.01").glob("0x10-C01-*.md")).unlink()
    with pytest.raises(ManifestError, match="missing"):
        verify_manifest(root)


def test_unlisted_file_is_refused(standards_root: Path, tmp_path: Path) -> None:
    root = _copy_standards(standards_root, tmp_path)
    (root / "aisvs" / "1.01" / "0x10-C13-Injected.md").write_text("x", encoding="utf-8")
    with pytest.raises(ManifestError, match="not listed"):
        verify_manifest(root)


def test_manifest_path_cannot_escape_the_directory(standards_root: Path, tmp_path: Path) -> None:
    root = _copy_standards(standards_root, tmp_path)
    manifest = root / "manifest.json"
    manifest.write_text(
        manifest.read_text(encoding="utf-8").replace("asvs/5.0.0/", "../", 1), encoding="utf-8"
    )
    with pytest.raises(ManifestError, match="escapes"):
        verify_manifest(root)


def test_unparseable_requirement_row_raises_instead_of_being_skipped() -> None:
    markdown = "# C1 Test\n## C1.1 Section\n| **1.1.x** | **Verify that** x. | 1 |\n"
    with pytest.raises(StandardParseError, match="unrecognised"):
        parse_aisvs_markdown(markdown, "test.md")


def test_requirement_in_wrong_section_raises() -> None:
    markdown = "# C1 Test\n## C1.1 Section\n| **2.1.1** | **Verify that** x. | 1 |\n"
    with pytest.raises(StandardParseError, match="not inside section"):
        parse_aisvs_markdown(markdown, "test.md")


def test_duplicate_identifier_raises() -> None:
    markdown = (
        "# C1 Test\n## C1.1 Section\n"
        "| **1.1.1** | **Verify that** x. | 1 |\n| **1.1.1** | **Verify that** y. | 2 |\n"
    )
    with pytest.raises(DuplicateRequirement):
        Catalogue.build("aisvs", "1.01", parse_aisvs_markdown(markdown, "test.md"))

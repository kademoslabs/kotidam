"""Kotidam's own control matrices must stay consistent with the pinned standards."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from kotidam.controls import MatrixError, load_matrix, summarise, validate_matrix
from kotidam.controls.__main__ import main
from kotidam.standards import load_aisvs, load_asvs
from tests.conftest import REPO_ROOT

CONTROLS = REPO_ROOT / "security" / "controls"

MINIMAL = """\
standard: aisvs
version: "1.01"
target_level: 1
profile: test
review_status: proposed
sections:
{sections}
overrides: {{}}
verification: {{}}
"""


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "matrix.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def _all_sections(standards_root: Path, level: int = 1) -> str:
    aisvs = load_aisvs(standards_root)
    sections = dict.fromkeys(r.section_id for r in aisvs.at_level(level))
    return "\n".join(
        f'  {s}: {{applicability: applicable, rationale: "A sufficiently long reason."}}'
        for s in sections
    )


def test_shipped_matrices_are_valid_and_cover_every_requirement(standards_root: Path) -> None:
    asvs, aisvs = load_asvs(standards_root), load_aisvs(standards_root)
    asvs_matrix = load_matrix(CONTROLS / "asvs-5.0.0.yaml")
    aisvs_matrix = load_matrix(CONTROLS / "aisvs-1.01.yaml")
    validate_matrix(asvs_matrix, asvs)
    validate_matrix(aisvs_matrix, aisvs)
    assert summarise(asvs_matrix, asvs)["requirements"] == 253
    assert summarise(aisvs_matrix, aisvs)["requirements"] == 167
    # Both standards must be assessed at the same level.
    assert asvs_matrix.target_level == aisvs_matrix.target_level


def test_command_line_check_passes_on_the_repository() -> None:
    assert main(["--standards", str(REPO_ROOT / "standards"), "--controls", str(CONTROLS)]) == 0


def test_missing_section_decision_is_reported(standards_root: Path, tmp_path: Path) -> None:
    sections = _all_sections(standards_root).replace("  C2.1:", "  # removed C2.1:", 1)
    matrix = load_matrix(_write(tmp_path, MINIMAL.format(sections=sections)))
    with pytest.raises(MatrixError, match=r"section C2\.1 has no applicability decision"):
        validate_matrix(matrix, load_aisvs(standards_root))


def test_invented_requirement_id_is_rejected(standards_root: Path, tmp_path: Path) -> None:
    text = MINIMAL.format(sections=_all_sections(standards_root)).replace(
        "overrides: {}",
        'overrides:\n  C99.9.9: {applicability: unknown, rationale: "An invented identifier."}',
    )
    with pytest.raises(MatrixError, match=r"C99\.9\.9 does not exist"):
        validate_matrix(load_matrix(_write(tmp_path, text)), load_aisvs(standards_root))


def test_removed_requirement_cannot_be_used(standards_root: Path, tmp_path: Path) -> None:
    text = (
        MINIMAL.format(sections=_all_sections(standards_root, 2))
        .replace("target_level: 1", "target_level: 2")
        .replace(
            "overrides: {}",
            'overrides:\n  C10.2.6: {applicability: unknown, rationale: "Removed upstream."}',
        )
    )
    with pytest.raises(MatrixError, match="removed requirement"):
        validate_matrix(load_matrix(_write(tmp_path, text)), load_aisvs(standards_root))


def test_exclusion_without_rationale_is_rejected(tmp_path: Path) -> None:
    text = MINIMAL.format(sections='  C2.1: {applicability: not_applicable, rationale: ""}')
    with pytest.raises(MatrixError, match="written rationale is required"):
        load_matrix(_write(tmp_path, text))


def test_unknown_applicability_value_is_rejected(tmp_path: Path) -> None:
    text = MINIMAL.format(
        sections='  C2.1: {applicability: compliant, rationale: "A sufficiently long reason."}'
    )
    with pytest.raises(MatrixError, match="applicability must be one of"):
        load_matrix(_write(tmp_path, text))


def test_pass_without_evidence_is_rejected(standards_root: Path, tmp_path: Path) -> None:
    text = MINIMAL.format(sections=_all_sections(standards_root)).replace(
        "verification: {}", "verification:\n  C2.1.1: {status: pass}"
    )
    with pytest.raises(MatrixError, match="needs evidence"):
        load_matrix(_write(tmp_path, text))


def test_pass_on_non_applicable_requirement_is_rejected(
    standards_root: Path, tmp_path: Path
) -> None:
    text = (
        MINIMAL.format(sections=_all_sections(standards_root))
        .replace(
            "overrides: {}",
            'overrides:\n  C2.1.1: {applicability: not_applicable, rationale: "Test exclusion."}',
        )
        .replace(
            "verification: {}",
            "verification:\n  C2.1.1: {status: pass, method: manual_review, evidence: reviewed}",
        )
    )
    with pytest.raises(MatrixError, match="non-applicable requirement"):
        validate_matrix(load_matrix(_write(tmp_path, text)), load_aisvs(standards_root))


def test_matrix_for_the_wrong_standard_is_rejected(standards_root: Path) -> None:
    with pytest.raises(MatrixError, match="but the catalogue is"):
        validate_matrix(load_matrix(CONTROLS / "aisvs-1.01.yaml"), load_asvs(standards_root))


def test_unassessed_requirements_are_never_counted_as_passing(standards_root: Path) -> None:
    aisvs = load_aisvs(standards_root)
    summary = summarise(load_matrix(CONTROLS / "aisvs-1.01.yaml"), aisvs)
    matrix = load_matrix(CONTROLS / "aisvs-1.01.yaml")
    recorded = sum(
        1 for r in aisvs.active() if matrix.verification_for(r.id.local).status == "pass"
    )
    counts = summary["verification_of_applicable"]
    assert counts["pass"] == recorded, "only requirements with recorded evidence may count as met"
    assert counts["pass"] + counts["not_assessed"] == summary["applicability"]["applicable"]


def test_every_test_named_as_evidence_still_exists() -> None:
    """Evidence that points at a test is only worth something while the test exists."""
    named = set()
    for matrix in (REPO_ROOT / "security" / "controls").glob("*.yaml"):
        for line in matrix.read_text(encoding="utf-8").splitlines():
            file = ""
            # "tests/a.py::test_x and ::test_y" names two tests in the same file.
            for found in re.finditer(r"((?:tests|spikes)/[\w/]+\.py)?::(test_\w+)", line):
                file = found.group(1) or file
                named.add((file, found.group(2)))
    assert len(named) >= 30
    for file, test in sorted(named):
        source = (REPO_ROOT / file).read_text(encoding="utf-8")
        assert f"def {test}(" in source, f"{file}::{test} is cited as evidence but does not exist"

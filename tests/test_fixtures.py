"""The synthetic fixtures must stay complete, documented and public-safe."""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path
from typing import Any

import pytest

from kotidam.standards import InvalidRequirementId, load_aisvs, load_asvs, parse_requirement_id
from tests.conftest import REPO_ROOT

FIXTURES = REPO_ROOT / "fixtures"
# Host names in fixtures must be reserved for documentation, never real services.
_HOST = re.compile(r"https?://([^/\s\"'<>)]+)")
_ALLOWED_HOSTS = {"attacker.example", "169.254.169.254"}


@pytest.fixture(scope="module")
def manifest() -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
    return data


def test_every_fixture_file_is_listed(manifest: dict[str, Any]) -> None:
    listed = {"README.md", "manifest.json", manifest["demo_project"]["source_file"]}
    listed |= set(manifest["demo_project"]["other_files"])
    listed |= {entry["path"] for entry in manifest["adversarial"]}
    on_disk = {
        path.relative_to(FIXTURES).as_posix()  # the manifest uses forward slashes
        for path in FIXTURES.rglob("*")
        if path.is_file() and "__pycache__" not in path.parts
    }
    assert on_disk == listed


def test_each_planted_weakness_is_marked_exactly_once(manifest: dict[str, Any]) -> None:
    source = (FIXTURES / manifest["demo_project"]["source_file"]).read_text(encoding="utf-8")
    for weakness in manifest["demo_project"]["planted_weaknesses"]:
        marker = f"FIXTURE:{weakness['id']}"
        assert len(re.findall(rf"{re.escape(marker)}\b", source)) == 1, marker
        assert re.fullmatch(r"CWE-\d+", weakness["cwe"])
    assert len(re.findall(r"FIXTURE:", source)) == len(
        manifest["demo_project"]["planted_weaknesses"]
    )


def test_fixtures_only_name_reserved_hosts() -> None:
    for path in FIXTURES.rglob("*"):
        if path.is_file() and path.suffix != ".pyc":
            for host in _HOST.findall(path.read_text(encoding="utf-8")):
                assert host in _ALLOWED_HOSTS, f"{path.name}: {host}"


def test_fake_secret_is_the_documented_one() -> None:
    """Only one fake credential exists, so a new real-looking one cannot slip in unnoticed."""
    source = (FIXTURES / "demo-project" / "notes_api" / "app.py").read_text(encoding="utf-8")
    literals = re.findall(r"""=\s*["']([A-Za-z0-9_]{24,})["']""", source)
    assert len(literals) == 1
    assert literals[0].startswith("kfx")  # the marker prefix of the fixture credential


def test_sarif_fixtures_parse_or_fail_as_declared() -> None:
    sarif = FIXTURES / "adversarial" / "sarif"
    for name in ("valid-minimal", "remote-references", "hostile-messages"):
        assert (
            json.loads((sarif / f"{name}.sarif").read_text(encoding="utf-8"))["version"] == "2.1.0"
        )
    with pytest.raises(json.JSONDecodeError):
        json.loads((sarif / "truncated.sarif").read_text(encoding="utf-8"))


def test_invented_requirement_ids_never_resolve(standards_root: Path) -> None:
    catalogues = {"asvs": load_asvs(standards_root), "aisvs": load_aisvs(standards_root)}
    lines = (FIXTURES / "adversarial" / "inputs" / "invented-requirement-ids.txt").read_text(
        encoding="utf-8"
    )
    for text in lines.split():
        try:
            identifier = parse_requirement_id(text)
        except InvalidRequirementId:
            continue  # rejected by shape alone
        catalogue = catalogues[identifier.standard]
        requirement = (
            catalogue.get(identifier.local) if identifier.version == catalogue.version else None
        )
        assert requirement is None or requirement.removed, text


def test_generators_produce_hostile_files(tmp_path: Path) -> None:
    spec = importlib.util.spec_from_file_location("gen", FIXTURES / "adversarial" / "generate.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    big = module.write_oversized_sarif(tmp_path / "big.sarif", megabytes=1)
    assert big.stat().st_size >= 1024 * 1024
    assert json.loads(big.read_text(encoding="utf-8"))["version"] == "2.1.0"
    nested = module.write_deeply_nested_json(tmp_path / "nested.json", depth=50_000)
    # Python's own JSON parser does not reliably refuse this (3.14 parses it), so
    # importers must enforce a nesting limit themselves. Here we only check the shape.
    text = nested.read_text(encoding="utf-8")
    assert text == "[" * 50_000 + "]" * 50_000


# Shapes a code host's push protection treats as live credentials. A made-up value of one of
# these shapes blocks every push of the commit that holds it, so none may be written down.
# The prefixes are assembled here so that this file does not contain one either.
_KEY_SHAPES = re.compile(
    "|".join(
        (
            "[sr]k_" + "(?:live|test)_[0-9A-Za-z]{16,}",
            "gh[pousr]" + "_[0-9A-Za-z]{30,}",
            "github_" + "pat_[0-9A-Za-z_]{30,}",
            "xox" + "[abprs]-[0-9A-Za-z-]{10,}",
            "AI" + "za[0-9A-Za-z_-]{35}",
            "gl" + "pat-[0-9A-Za-z_-]{20,}",
        )
    )
)
_TEXT = {".py", ".json", ".md", ".toml", ".yml", ".yaml", ".txt", ".js", ".css", ".html", ".sql",
         ".sarif", ".cfg", ".ini", ".sh", ".env"}  # fmt: skip


def test_no_file_holds_a_value_shaped_like_a_provider_key() -> None:
    found = []
    for top in (
        "src",
        "tests",
        "evals",
        "fixtures",
        "guidance",
        "docs",
        "security",
        "standards",
        "rules",
        "spikes",
    ):
        for path in (REPO_ROOT / top).rglob("*"):
            if not path.is_file() or path.suffix not in _TEXT or "__pycache__" in path.parts:
                continue
            if _KEY_SHAPES.search(path.read_text(encoding="utf-8", errors="replace")):
                found.append(path.relative_to(REPO_ROOT).as_posix())
    assert found == [], "use a value no secret scanner recognises, or assemble it in code"

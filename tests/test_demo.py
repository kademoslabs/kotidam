"""The demonstration in scripts/demo.py is shown to people, so it has to keep working."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent


def test_the_demonstration_runs_from_requirements_to_a_blocked_release(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    spec = importlib.util.spec_from_file_location("kotidam_demo", REPO / "scripts" / "demo.py")
    assert spec and spec.loader
    demo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(demo)

    work = tmp_path / "demo"
    assert demo.main(["--folder", str(work)]) == 0, capsys.readouterr().out
    out = capsys.readouterr().out

    # Each stage of the path is there, in order.
    stages = [f"Step {n}." for n in range(1, 7)]
    assert [out.index(s) for s in stages] == sorted(out.index(s) for s in stages)
    assert "256 apply to this application" in out
    assert "Kotidam suggested 20 threats" in out
    assert "Decide what to do about 17 findings" in out
    # The release is blocked before and after: acknowledging a problem does not clear it.
    assert out.count("Blocked. 1 check found something that blocks a release.") == 3
    assert "The checksum matches." in out and "It is not a signature." in out
    # It claims nothing it should not.
    assert "has not been independently reviewed" in out
    for word in ("compliant", "certified"):
        assert word not in out.lower()

    record = json.loads((work / "notes-api-record.json").read_text(encoding="utf-8"))
    assert record["content"]["project"]["name"] == "Demo: Notes API"
    # The planted secret's value never reaches the record or the output.
    source = (REPO / "fixtures/demo-project/notes_api/app.py").read_text(encoding="utf-8")
    planted = source.split('EXPORT_API_KEY = "')[1].split('"')[0]
    assert planted not in out and planted not in json.dumps(record)

    # A folder with something in it is refused, so nothing of the user's is overwritten.
    assert demo.main(["--folder", str(work)]) == 2

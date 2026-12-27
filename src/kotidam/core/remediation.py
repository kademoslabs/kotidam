"""Short how-to-fix notes for the kinds of weakness scanners report.

The notes are fixed text written by the project, matched to a finding by its
weakness number or kind. They are general advice shown beside a finding; they
are not produced by a model and they do not know the user's code.
"""

from __future__ import annotations

import json
from functools import lru_cache
from typing import Any

from kotidam import paths

FILE = ("remediation", "weaknesses.json")


@lru_cache(maxsize=1)
def _library() -> dict[str, Any]:
    path = paths.guidance_root().joinpath(*FILE)
    document = json.loads(path.read_text(encoding="utf-8"))
    if document.get("format") != "kotidam-remediation" or document.get("schema_version") != 1:
        raise ValueError(f"{path} is not a Kotidam how-to-fix file")
    return dict(document)


def for_finding(finding: dict[str, Any]) -> dict[str, Any] | None:
    """The note for this finding, or ``None`` when Kotidam has none for its kind."""
    library = _library()
    chosen = None
    for entry in library["entries"]:
        match = entry["match"]
        if finding["cwe"] and finding["cwe"] in match.get("cwe", []):
            chosen = entry
            break
        if match.get("kind") == finding["kind"] and chosen is None:
            chosen = entry
    if chosen is None:
        return None
    note = {key: chosen[key] for key in ("title", "lesson", "steps", "example", "verify")}
    note["steps"] = list(note["steps"])
    if finding["kind"] == "dependency" and finding["package"]:
        fixed = finding["fixed_version"]
        note["steps"].insert(
            0,
            f"{finding['package']} {finding['package_version']} is affected. "
            + (f"The scanner lists it as fixed in {fixed}." if fixed
               else "The scanner lists no fixed version."),
        )  # fmt: skip
    note["licence"] = library["licence"]
    note["source"] = library["source"]
    return note

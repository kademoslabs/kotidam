"""Integrity checking for the pinned standards files.

The manifest records the SHA-256 digest of every file under ``standards/``.
Nothing is parsed unless every listed file matches and no unlisted file is present.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

MANIFEST_NAME = "manifest.json"
_CHUNK = 1024 * 1024
_ALLOWED_UNLISTED = frozenset({MANIFEST_NAME, "README.md", "LICENSE.txt", "NOTICE.md"})


class ManifestError(Exception):
    """Raised when pinned standards files are missing, altered or unexpected."""


def sha256_file(path: Path) -> str:
    """Return the SHA-256 digest of a file, reading it in bounded chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def load_manifest(root: Path) -> dict[str, Any]:
    """Read and minimally validate ``manifest.json`` from the standards directory."""
    try:
        data = json.loads((root / MANIFEST_NAME).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ManifestError(f"cannot read standards manifest: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("standards"), list):
        raise ManifestError("standards manifest has an unexpected structure")
    return data


def verify_manifest(root: Path) -> dict[str, Any]:
    """Check every pinned file against its recorded digest and return the manifest.

    Fails closed: a missing file, a changed file or an unlisted file all raise.
    """
    manifest = load_manifest(root)
    root_resolved = root.resolve()
    listed: set[Path] = set()
    for standard in manifest["standards"]:
        for entry in standard.get("files", []):
            relative = Path(str(entry["path"]))
            target = (root / relative).resolve()
            if relative.is_absolute() or not target.is_relative_to(root_resolved):
                raise ManifestError(f"manifest path escapes the standards directory: {relative}")
            if not target.is_file():
                raise ManifestError(f"pinned file is missing: {relative}")
            actual = sha256_file(target)
            if actual != entry["sha256"]:
                raise ManifestError(
                    f"checksum mismatch for {relative}: expected {entry['sha256']}, got {actual}"
                )
            listed.add(target)
    for path in root_resolved.rglob("*"):
        if path.is_file() and path not in listed and path.name not in _ALLOWED_UNLISTED:
            raise ManifestError(
                f"file is not listed in the manifest: {path.relative_to(root_resolved)}"
            )
    return manifest

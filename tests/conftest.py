"""Shared test fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="session")
def standards_root() -> Path:
    """The directory holding the pinned standards."""
    return REPO_ROOT / "standards"

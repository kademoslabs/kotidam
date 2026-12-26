"""Where Kotidam keeps its files, and the permission rules for them.

Everything lives in one private data directory owned by the current
operating-system user. Start-up refuses to continue if that directory is
readable by anyone else.
"""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

ENV_HOME = "KOTIDAM_HOME"
ENV_STANDARDS = "KOTIDAM_STANDARDS"
ENV_GUIDANCE = "KOTIDAM_GUIDANCE"
ENV_RULES = "KOTIDAM_RULES"
DATABASE_NAME = "kotidam.sqlite3"
PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600
_REPO_ROOT = Path(__file__).resolve().parents[2]


class InsecurePermissions(Exception):
    """Raised when the data directory or a file in it is open to other users."""


def default_home() -> Path:
    """The data directory: ``$KOTIDAM_HOME`` or the platform's per-user data folder."""
    override = os.environ.get(ENV_HOME)
    if override:
        return Path(override).expanduser()
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return base / "kotidam"


def ensure_private_dir(path: Path) -> Path:
    """Create a directory only the owner can use, or tighten an existing one we own."""
    path.mkdir(mode=PRIVATE_DIR_MODE, parents=True, exist_ok=True)
    if os.name == "posix":
        path.chmod(PRIVATE_DIR_MODE)
    return path


def check_private(path: Path) -> None:
    """Fail if ``path`` is owned by someone else or accessible to group or others.

    On Windows the per-user profile folder is already private, and POSIX mode
    bits do not exist, so the check is skipped there.
    """
    if os.name != "posix":
        return
    info = path.stat()
    if info.st_uid != os.getuid():
        raise InsecurePermissions(f"{path} is not owned by the current user")
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise InsecurePermissions(
            f"{path} is accessible to other users (mode {stat.S_IMODE(info.st_mode):o}). "
            f"Fix with: chmod {'700' if path.is_dir() else '600'} '{path}'"
        )


def write_private_file(path: Path, data: bytes) -> None:
    """Write a file that is owner-only from the moment it is created."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, PRIVATE_FILE_MODE)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
    if os.name == "posix":
        path.chmod(PRIVATE_FILE_MODE)


def _bundled(name: str, env: str) -> Path:
    override = os.environ.get(env)
    if override:
        return Path(override)
    packaged = Path(__file__).resolve().parent / f"_{name}"
    return packaged if packaged.is_dir() else _REPO_ROOT / name


def standards_root() -> Path:
    """The pinned standards: packaged with the install, or the repository copy."""
    return _bundled("standards", ENV_STANDARDS)


def rules_root() -> Path:
    """The scanner rules shipped with Kotidam: packaged with the install, or the repository copy."""
    return _bundled("rules", ENV_RULES)


def guidance_root() -> Path:
    """The built-in guidance packs: packaged with the install, or the repository copy."""
    return _bundled("guidance", ENV_GUIDANCE)

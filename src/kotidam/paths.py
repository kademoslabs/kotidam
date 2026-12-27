"""Where Kotidam keeps its files, and the permission rules for them.

Everything lives in one private data directory owned by the current
operating-system user. Start-up refuses to continue if that directory is
readable by anyone else.
"""

from __future__ import annotations

import ntpath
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


def inside_windows_profile(path: str, profile: str) -> bool:
    """Whether a Windows path lies in the given user-profile folder.

    Compares the paths as Windows does: case is ignored and either slash counts.
    Works on text alone, so it can be tested on any system.
    """
    if not profile:
        return False
    target = ntpath.normcase(ntpath.normpath(path))
    base = ntpath.normcase(ntpath.normpath(profile))
    try:
        return ntpath.commonpath([target, base]) == base
    except ValueError:  # different drives, or a mix of full and partial paths
        return False


def privacy_fix(path: Path) -> str:
    """What to tell someone whose data folder is not private."""
    if os.name == "posix":
        return f"chmod {'700' if path.is_dir() else '600'} '{path}'"
    return "Keep Kotidam's data inside your own user folder: start it without --home."


def check_private(path: Path) -> None:
    """Fail if ``path`` is owned by someone else or accessible to group or others.

    Windows has no such permission bits. There, Windows itself keeps each
    person's user folder private, so the check is that the path is inside it.
    Kotidam does not read or change Windows access lists.
    """
    if os.name != "posix":
        profile = os.environ.get("USERPROFILE") or str(Path.home())
        if not inside_windows_profile(os.path.realpath(path), os.path.realpath(profile)):
            raise InsecurePermissions(
                f"{path} is outside your user folder ({profile}), so Kotidam cannot tell "
                "whether other people on this computer can read it. " + privacy_fix(path)
            )
        return
    info = path.stat()
    if info.st_uid != os.getuid():
        raise InsecurePermissions(f"{path} is not owned by the current user")
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise InsecurePermissions(
            f"{path} is accessible to other users (mode {stat.S_IMODE(info.st_mode):o}). "
            f"Fix with: {privacy_fix(path)}"
        )


def write_private_file(path: Path, data: bytes) -> None:
    """Write a file that is owner-only from the moment it is created."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    descriptor = os.open(path, flags, PRIVATE_FILE_MODE)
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

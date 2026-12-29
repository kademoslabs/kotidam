"""A private, read-only copy of a project's source folder, made for one scan.

Scanners never see the original folder. The copy leaves out things that are
not source code or that could lead elsewhere: links are never followed, and
version-control data, installed dependencies and very large files are skipped.
What was left out is counted and reported with the scan.

A scanner is also never shown its own settings files from the project (``hide``).
Scanners read such files from the folder they scan, and one line in them can
switch a check off. The project being checked must not be able to decide how it
is checked.
"""

from __future__ import annotations

import hashlib
import os
import stat
import threading
from dataclasses import dataclass, field
from pathlib import Path

SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".tox",
    ".mypy_cache", ".ruff_cache", ".pytest_cache", ".idea", ".terraform",
})  # fmt: skip
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_FILES = 20_000
MAX_TOTAL_BYTES = 300 * 1024 * 1024
MAX_ENTRIES = 200_000  # files, folders and links looked at, whether copied or not
# Windows has none of these three, nor a way to open a file through its folder. Scanners are
# not run there, so no copy is ever made there; the module must still load.
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_FOLDER = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _NOFOLLOW
SUPPORTED = os.open in os.supports_dir_fd and bool(_NOFOLLOW)


@dataclass
class Snapshot:
    digest: str = ""
    files: int = 0
    bytes: int = 0
    skipped: dict[str, int] = field(default_factory=dict)
    truncated: bool = False
    cancelled: bool = False
    file_digests: dict[str, str] = field(default_factory=dict)  # path in the project -> SHA-256
    hidden: list[str] = field(default_factory=list)  # the scanner's own settings files

    def scope(self) -> dict[str, object]:
        """What the scan covered, for the record."""
        return {"files": self.files, "bytes": self.bytes, "left_out": dict(self.skipped),
                "truncated": self.truncated}  # fmt: skip

    def cautions(self) -> list[str]:
        """Plain-language statements of what was not scanned."""
        words = {
            "links": "{n} link(s) were not followed",
            "large_files": "{n} file(s) larger than 5 MB were left out",
            "skipped_folders": "{n} folder(s) of version history, installed dependencies or "
                               "caches were left out",
            "special_files": "{n} special file(s) were left out",
            "unreadable": "{n} file(s) could not be read",
        }  # fmt: skip
        parts = [words[key].format(n=n) for key, n in sorted(self.skipped.items()) if n]
        notes = [f"Not scanned: {'; '.join(parts)}."] if parts else []
        if self.hidden:
            shown = ", ".join(self.hidden[:5]) + (", ..." if len(self.hidden) > 5 else "")
            notes.append(
                f"The project holds settings for this scanner ({shown}). Kotidam did not show "
                "them to it, so that nothing in the project can switch its checks off. Things "
                "those settings would have left out are reported."
            )
        if self.truncated:
            notes.append(
                f"The folder is larger than Kotidam copies ({MAX_FILES} files, 300 MB or "
                f"{MAX_ENTRIES} entries in all). "
                "Only part of it was scanned."
            )
        return notes


def fingerprint(source: Path) -> str:
    """The fingerprint a copy of ``source`` would have now, without making the copy.

    Empty when the folder cannot be read in full, so that nobody takes a partial answer for
    "unchanged".
    """
    taken = take(source, None)
    return "" if taken.truncated or taken.skipped.get("unreadable") else taken.digest


def take(
    source: Path,
    destination: Path | None,
    hide: frozenset[str] = frozenset(),
    cancel: threading.Event | None = None,
) -> Snapshot:
    """Copy ``source`` into the empty private folder ``destination`` and fingerprint it.

    Files named in ``hide`` are read and counted in the fingerprint like any other, so that
    every scanner agrees on what the code was, but they are not written to the copy.

    Every folder and file is opened through the folder it was listed in, and never by its
    full name. Something that swaps a folder for a link while the copy is being made can
    therefore not lead the copy outside the project.
    """
    snapshot = Snapshot()
    entries: list[tuple[str, str]] = []
    seen = 0

    def skip(reason: str) -> None:
        snapshot.skipped[reason] = snapshot.skipped.get(reason, 0) + 1

    def walk(folder: int, inside: str, target: Path | None) -> None:
        nonlocal seen
        try:
            with os.scandir(folder) as listed:
                listing = sorted(listed, key=lambda e: e.name)
        except OSError:
            skip("unreadable")
            return
        seen += len(listing)
        if seen > MAX_ENTRIES:
            snapshot.truncated = True
            return
        for entry in listing:
            if snapshot.truncated or snapshot.cancelled:
                return
            if cancel is not None and cancel.is_set():
                snapshot.cancelled = True
                return
            relative = f"{inside}{entry.name}"
            if entry.is_symlink():
                skip("links")
            elif entry.is_dir(follow_symlinks=False):
                if entry.name in SKIP_DIRS:
                    skip("skipped_folders")
                    continue
                try:
                    child = os.open(entry.name, _FOLDER, dir_fd=folder)
                except OSError:  # gone, unreadable, or replaced by a link since it was listed
                    skip("unreadable")
                    continue
                try:
                    inner = None if target is None else target / entry.name
                    if inner is not None:
                        inner.mkdir(mode=0o700)
                    walk(child, f"{relative}/", inner)
                finally:
                    os.close(child)
            elif entry.is_file(follow_symlinks=False):
                try:
                    size = os.stat(entry.name, dir_fd=folder, follow_symlinks=False).st_size
                except OSError:
                    skip("unreadable")
                    continue
                if size > MAX_FILE_BYTES:
                    skip("large_files")
                    continue
                if snapshot.files >= MAX_FILES or snapshot.bytes + size > MAX_TOTAL_BYTES:
                    snapshot.truncated = True
                    return
                written = None if target is None or entry.name in hide else target / entry.name
                digest = _copy(folder, entry.name, written)
                if digest is None:
                    skip("unreadable")
                    continue
                if entry.name in hide:
                    snapshot.hidden.append(relative)
                snapshot.files += 1
                snapshot.bytes += size
                entries.append((relative, digest))
            else:
                skip("special_files")

    try:
        top = os.open(source, _FOLDER & ~_NOFOLLOW)  # the folder the user chose, as given
    except OSError:
        skip("unreadable")
        top = -1
    if top >= 0:
        try:
            walk(top, "", destination)
        finally:
            os.close(top)
    overall = hashlib.sha256()
    for relative, digest in sorted(entries):
        overall.update(f"{relative}\0{digest}\n".encode("utf-8", "surrogateescape"))
    snapshot.digest = overall.hexdigest()
    snapshot.file_digests = dict(entries)
    return snapshot


def _copy(folder: int, name: str, target: Path | None) -> str | None:
    """Copy one regular file, opened through its folder and never through a link.

    With no target, the file is only read and fingerprinted.
    """
    digest = hashlib.sha256()
    try:
        descriptor = os.open(name, os.O_RDONLY | _NOFOLLOW | _NONBLOCK, dir_fd=folder)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            return None
        out = -1
        if target is not None:
            out = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            copied = 0
            while chunk := os.read(descriptor, 1 << 16):
                copied += len(chunk)
                if copied > MAX_FILE_BYTES:
                    if target is not None:
                        os.close(out)
                        out = -1
                        target.unlink()
                    return None
                digest.update(chunk)
                if target is not None:
                    os.write(out, chunk)
        finally:
            if out >= 0:
                os.close(out)
    except OSError:
        return None
    finally:
        os.close(descriptor)
    return digest.hexdigest()

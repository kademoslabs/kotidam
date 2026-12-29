"""Start a program where it can see one read-only folder and nothing else of yours.

Linux only. Uses unprivileged namespaces through the standard ``unshare``
tool: the program gets its own file tree (built by ``boot.sh``), no network,
no other processes, no shared memory or message queues with other programs, an
empty keyring (``seal.py``), no privileges, a time limit and size limits. Where this
cannot be set up, Kotidam does not run scanners at all; results can still be
imported.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from kotidam.runner import seal

BOOT = Path(__file__).with_name("boot.sh")
SEAL = Path(__file__).with_name("seal.py")
_NEEDED = ("unshare", "mount", "umount", "pivot_root", "setpriv", "prlimit", "sh")
_HOST_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
MAX_CAPTURE = 64 * 1024
CPU_SECONDS = 900
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_OUT_BYTES = 512 * 1024 * 1024  # everything a scanner writes to its results folder
CHECK_SPACE_EVERY = 0.5  # seconds


@dataclass(frozen=True)
class Mount:
    """A file or folder from this computer shown inside the sandbox."""

    source: Path
    target: str
    writable: bool = False

    def spec(self) -> str:
        text = f"{self.source}={self.target}"
        if "=" in str(self.source) or "\n" in text or not self.target.startswith("/"):
            raise ValueError("path cannot be shown inside the sandbox")
        return ("+" if self.writable else "") + text


@dataclass
class Result:
    returncode: int | None
    timed_out: bool
    cancelled: bool
    stdout: str
    stderr: str
    seconds: float
    over_limit: bool = False  # stopped for writing more than it is allowed to


def folder_bytes(path: Path) -> int:
    """How much a file or folder holds, without following links."""
    if not path.is_dir() or path.is_symlink():
        with contextlib.suppress(OSError):
            return path.lstat().st_size
        return 0
    total = 0
    for folder, _names, files in os.walk(path, onerror=lambda _error: None):
        for name in files:
            with contextlib.suppress(OSError):
                total += os.lstat(os.path.join(folder, name)).st_size  # noqa: PTH118
    return total


def _tool(name: str) -> str | None:
    return shutil.which(name, path=_HOST_PATH)


@lru_cache(maxsize=1)
def availability() -> tuple[bool, str]:
    """Whether scanners can be run safely here, and if not, why not."""
    if sys.platform != "linux":
        return False, "Running scanners is supported on Linux only. You can still import results."
    if not seal.supported():
        return False, (
            f"Kotidam's sandbox is not available on this kind of processor "
            f"({os.uname().machine}). You can still import results."
        )
    missing = [name for name in _NEEDED if _tool(name) is None]
    if missing:
        return False, f"Needed system tools are missing: {', '.join(missing)}."
    with tempfile.TemporaryDirectory(prefix="kotidam-probe-") as scratch:
        base = Path(scratch)
        for name in ("root", "snap", "out"):
            (base / name).mkdir()
        try:
            result = run(["/usr/bin/true"], snapshot=base / "snap", out=base / "out",
                         root=base / "root", timeout=20)  # fmt: skip
        except OSError as exc:
            return False, f"The sandbox could not be started: {exc}."
    if result.returncode != 0:
        return False, (
            "This system does not allow the unprivileged sandbox Kotidam needs "
            "(user namespaces are restricted). You can still import results."
        )
    return True, "Scanners run in a sandbox with no network and no access to your other files."


def run(
    argv: list[str],
    *,
    snapshot: Path,
    out: Path,
    root: Path,
    mounts: tuple[Mount, ...] = (),
    env: dict[str, str] | None = None,
    timeout: float = 300,
    cancel: threading.Event | None = None,
    limits: tuple[tuple[Path, int], ...] = (),
) -> Result:
    """Run ``argv`` in the sandbox. ``argv`` is a list; no shell ever interprets it.

    The size of one file is limited by the kernel. The total a scanner writes is watched from
    outside: the results folder, and each folder in ``limits`` with the most it may hold.
    A scanner that goes over is stopped.
    """
    limits = ((out, MAX_OUT_BYTES), *limits)
    inner_env = {"PATH": "/usr/bin:/bin", "HOME": "/home", "TMPDIR": "/tmp", "LANG": "C.UTF-8",  # noqa: S108
                 **(env or {})}  # fmt: skip
    command = [
        # Before anything else: an empty keyring in place of the one Kotidam inherited.
        sys.executable, "-I", "-S", str(SEAL),
        _tool("prlimit") or "prlimit", f"--cpu={CPU_SECONDS}", f"--fsize={MAX_FILE_BYTES}",
        "--core=0", "--",
        # If Kotidam itself stops, the scanner is stopped with it.
        _tool("setpriv") or "setpriv", "--pdeathsig", "KILL", "--",
        # Its own users, files, network, processes, and (--ipc) shared memory, semaphores and
        # message queues, so it cannot read or write those of the user's other programs.
        _tool("unshare") or "unshare", "--user", "--map-root-user", "--mount", "--net", "--pid",
        "--ipc", "--uts", "--fork", "--kill-child",
        _tool("sh") or "sh", str(BOOT), str(root), str(snapshot), str(out),
        *(mount.spec() for mount in mounts), "--",
        "/usr/bin/env", "-i", *(f"{key}={value}" for key, value in inner_env.items()), *argv,
    ]  # fmt: skip
    started = time.monotonic()
    timed_out = cancelled = over_limit = False
    checked = started
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        process = subprocess.Popen(  # noqa: S603
            command, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
            env={"PATH": _HOST_PATH}, cwd="/", start_new_session=True,
        )  # fmt: skip
        try:
            while process.poll() is None:
                if cancel is not None and cancel.is_set():
                    cancelled = True
                elif time.monotonic() - started > timeout:
                    timed_out = True
                elif time.monotonic() - checked > CHECK_SPACE_EVERY:
                    checked = time.monotonic()
                    over_limit = any(folder_bytes(path) > most for path, most in limits)
                if cancelled or timed_out or over_limit:
                    _kill(process)
                    break
                time.sleep(0.05)
        finally:
            if process.poll() is None:
                _kill(process)
            process.wait()
        captured = []
        for stream in (stdout, stderr):
            stream.seek(0)
            captured.append(stream.read(MAX_CAPTURE).decode("utf-8", "replace"))
    return Result(process.returncode, timed_out, cancelled, captured[0], captured[1],
                  time.monotonic() - started, over_limit)  # fmt: skip


def _kill(process: subprocess.Popen[bytes]) -> None:
    """Stop the sandbox and everything in it. Ending its first process ends them all."""
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGKILL)

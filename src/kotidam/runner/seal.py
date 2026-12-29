"""The first step of every sandboxed run: leave the session keyring behind.

Linux gives each login session a "keyring" in which programs keep keys (network file
system passwords, disk encryption keys, sign-in tickets). A new process inherits it. This
step swaps it for a new, empty one and then becomes the next program in the chain, so
that nothing started afterwards can read or use those keys.

Run as a separate program, not inside Kotidam itself, so that Kotidam's own keyring is
left as it was. If the keyring cannot be replaced, nothing further is run.

usage: python -I -S seal.py PROGRAM [ARGUMENT]...
"""

from __future__ import annotations

import ctypes
import errno
import os
import sys

# The number of the "keyctl" system call. The C library has no function for it.
KEYCTL = {"x86_64": 250, "aarch64": 219, "riscv64": 219}
JOIN_SESSION_KEYRING = 1
CANNOT_SEAL = 97


def supported() -> bool:
    """Whether this kind of processor is one the call number is known for."""
    return os.uname().machine in KEYCTL


def main(argv: list[str]) -> int:
    if len(argv) < 2 or not supported():
        return CANNOT_SEAL
    libc = ctypes.CDLL(None, use_errno=True)
    joined = libc.syscall(KEYCTL[os.uname().machine], JOIN_SESSION_KEYRING, None)
    # A kernel built without keyrings has nothing to inherit: that is as good as empty.
    if joined < 0 and ctypes.get_errno() != errno.ENOSYS:
        return CANNOT_SEAL
    os.execv(argv[1], argv[1:])  # noqa: S606  (a fixed list built by sandbox.run; no shell)
    return CANNOT_SEAL


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

"""Signing in to the local UI without a password.

``kotidam start`` creates a one-time code and hands it to the browser. The
browser exchanges it for a session token, which lives only in that browser tab
and in this server's memory. Stopping the server ends every session.

Only hashes are ever stored: the code's hash in an owner-only file, the
session tokens' hashes in memory.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
from collections.abc import Callable
from pathlib import Path

from kotidam.paths import write_private_file

CODE_LIFETIME_SECONDS = 300
MAX_FAILED_EXCHANGES = 5
IDLE_TIMEOUT_SECONDS = 30 * 60
ABSOLUTE_TIMEOUT_SECONDS = 12 * 60 * 60
MAX_SESSIONS = 8
BOOTSTRAP_FILE = "bootstrap.json"


def _digest(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def issue_bootstrap_code(run_dir: Path, now: Callable[[], float] = time.time) -> str:
    """Create a fresh one-time code, replacing any earlier one. Returns the code."""
    code = secrets.token_urlsafe(32)
    record = {"hash": _digest(code), "expires": now() + CODE_LIFETIME_SECONDS, "failures": 0}
    write_private_file(run_dir / BOOTSTRAP_FILE, json.dumps(record).encode("utf-8"))
    return code


class SessionStore:
    """Exchanges one-time codes for sessions and checks session tokens."""

    def __init__(self, run_dir: Path, now: Callable[[], float] = time.time) -> None:
        self._run_dir = run_dir
        self._now = now
        self._lock = threading.Lock()
        self._sessions: dict[str, tuple[float, float]] = {}  # token hash -> (created, last used)

    def exchange(self, code: str) -> str | None:
        """Swap a valid one-time code for a new session token. The code then stops working."""
        return self.exchange_explained(code)[0]

    def exchange_explained(self, code: str) -> tuple[str | None, str]:
        """As ``exchange``, plus why it was refused: for the security log, never for the caller.

        The reason is one of ``no_code``, ``expired``, ``wrong_code`` or ``too_many_wrong_codes``;
        it is empty on success.
        """
        path = self._run_dir / BOOTSTRAP_FILE
        with self._lock:
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
                expected, expires = str(record["hash"]), float(record["expires"])
                failures = int(record["failures"])
            except (OSError, ValueError, KeyError, TypeError):
                return None, "no_code"
            if self._now() > expires:
                path.unlink(missing_ok=True)
                return None, "expired"
            if not hmac.compare_digest(expected, _digest(code)):
                failures += 1
                if failures >= MAX_FAILED_EXCHANGES:
                    path.unlink(missing_ok=True)
                    return None, "too_many_wrong_codes"
                record["failures"] = failures
                write_private_file(path, json.dumps(record).encode("utf-8"))
                return None, "wrong_code"
            path.unlink(missing_ok=True)
            self._expire()
            if len(self._sessions) >= MAX_SESSIONS:
                oldest = min(self._sessions, key=lambda key: self._sessions[key][1])
                del self._sessions[oldest]
            token = secrets.token_urlsafe(32)
            moment = self._now()
            self._sessions[_digest(token)] = (moment, moment)
            return token, ""

    def check(self, token: str) -> bool:
        """True if the token belongs to a live session; also records the activity."""
        key = _digest(token)
        with self._lock:
            self._expire()
            session = self._sessions.get(key)
            if session is None:
                return False
            self._sessions[key] = (session[0], self._now())
            return True

    def end(self, token: str) -> bool:
        """Sign out: forget the session. True if there was one."""
        with self._lock:
            return self._sessions.pop(_digest(token), None) is not None

    def listing(self, token: str) -> list[dict[str, object]]:
        """Every live session, oldest first: when it began, when last used, and which is yours.

        No token or hash is returned; a session cannot be taken over from this list.
        """
        mine = _digest(token)
        with self._lock:
            self._expire()
            ordered = sorted(self._sessions.items(), key=lambda item: item[1])
            return [
                {"started": created, "last_used": used, "current": key == mine}
                for key, (created, used) in ordered
            ]

    def end_others(self, token: str) -> int:
        """End every session except the caller's. Returns how many were ended."""
        mine = _digest(token)
        with self._lock:
            others = [key for key in self._sessions if key != mine]
            for key in others:
                del self._sessions[key]
            return len(others)

    def _expire(self) -> None:
        moment = self._now()
        for key, (created, used) in list(self._sessions.items()):
            if moment - used > IDLE_TIMEOUT_SECONDS or moment - created > ABSOLUTE_TIMEOUT_SECONDS:
                del self._sessions[key]

"""Upload limits for log mode (stdlib only; used by audit.py, tested by test_policy.py).

Log mode forwards what strict mode would refuse, so it is the one way to send bulk data to an
arbitrary host. Traffic that strict mode allows (model APIs, registries) is never counted.
Everything else, in log mode, counts its client->server bytes (HTTP: body, URL and headers;
WebSocket messages; raw TCP data) against two limits:

  per flow    one HTTP request, or one WebSocket or TCP connection in total (default 1 MiB)
  per window  all of it together, over a rolling hour (default 16 MiB): many small requests
              to many hosts add up

Over either limit the request is refused (403) or the connection cut, with the reason.

Environment (proxy container): LOG_UPLOAD_MAX_KB, LOG_UPLOAD_HOUR_MB. A value that is not a
whole number of 0 or more means the default (a typo must not lift the limit); 0 means nothing
may be sent that way at all.
"""
from __future__ import annotations

import math
import os
import sqlite3
import time

WINDOW = 3600.0


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "")
    return int(raw) if raw.isascii() and raw.isdigit() and len(raw) <= 9 else default


def _size(n: int) -> str:
    return f"{n / 1048576:.1f} MiB" if n >= 1048576 else f"{n / 1024:.0f} KiB"


class UploadLimit:
    def __init__(self, per_flow: int, per_window: int, window: float = WINDOW,
                 state_path: str = ":memory:"):
        self.per_flow = per_flow
        self.per_window = per_window
        self.window = window
        self._flows: dict[str, int] = {}
        self.state_path = state_path
        self._db: sqlite3.Connection | None = None

    @classmethod
    def from_env(cls, state_path: str = ":memory:") -> "UploadLimit":
        return cls(_env_int("LOG_UPLOAD_MAX_KB", 1024) * 1024,
                   _env_int("LOG_UPLOAD_HOUR_MB", 16) * 1048576, state_path=state_path)

    def _connect(self) -> sqlite3.Connection:
        # Runs on the proxy's event loop: wait at most 0.2 s for another proxy process's lock
        # (a timeout raises, and the caller refuses). isolation_level=None: we issue BEGIN and
        # COMMIT ourselves. WAL + synchronous=NORMAL: no fsync per charge; a crash of the
        # proxy loses nothing, a power loss at most the last charges. If the filesystem
        # can't do WAL, journal_mode stays as it was and every charge still works.
        db = sqlite3.connect(self.state_path, timeout=0.2, isolation_level=None)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            db.execute("CREATE TABLE IF NOT EXISTS usage (second INTEGER PRIMARY KEY, bytes INTEGER NOT NULL)")
        except BaseException:
            db.close()
            raise
        return db

    def _charge_window(self, nbytes: int, now: float) -> tuple[bool, int]:
        """Reserve nbytes in the rolling window unless that would exceed it. Returns (fits,
        bytes already charged in the window). Raises sqlite3.Error (lock timeout included)."""
        if self._db is None:
            self._db = self._connect()
        db = self._db
        # Serialize expiry, check and reservation across overlapping proxy processes.
        # Round each charge's expiry up to the next second to retain the full hour.
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute("DELETE FROM usage WHERE second <= ?", (now - self.window,))
            total, = db.execute("SELECT COALESCE(SUM(bytes), 0) FROM usage").fetchone()
            fits = total + nbytes <= self.per_window
            if fits and nbytes:
                db.execute("INSERT INTO usage VALUES (?, ?) ON CONFLICT(second) "
                           "DO UPDATE SET bytes = bytes + excluded.bytes", (math.ceil(now), nbytes))
            db.execute("COMMIT")
        except BaseException:
            # Nothing was reserved. Drop the connection (rolls back) so the next charge
            # starts clean; the caller refuses this one.
            self._db = None
            db.close()
            raise
        return fits, total

    def allow(self, key: str | None, nbytes: int, now: float | None = None) -> tuple[bool, str | None]:
        """Count nbytes for flow key (None: a one-shot HTTP request). Returns (True, None) and
        records it, or (False, reason) and records nothing."""
        # Wall-clock time, not monotonic: charges are stored and must still mean something
        # after a proxy restart. A backward clock jump keeps charges longer (the safe side);
        # a forward jump ages them out early, freeing the budget sooner.
        now = time.time() if now is None else now
        flow_total = (self._flows.get(key, 0) if key is not None else 0) + nbytes
        if flow_total > self.per_flow:
            what = "request" if key is None else "connection"
            return False, (f"log mode: {_size(flow_total)} sent in one {what} to a destination strict "
                           f"mode doesn't allow (limit {_size(self.per_flow)}, LOG_UPLOAD_MAX_KB)")
        try:
            fits, total = self._charge_window(nbytes, now)
        except sqlite3.Error:
            return False, "log mode: cannot record the rolling upload budget"
        if not fits:
            return False, (f"log mode: {_size(total + nbytes)} sent in the last hour to destinations "
                           f"strict mode doesn't allow (limit {_size(self.per_window)}, LOG_UPLOAD_HOUR_MB)")
        if key is not None:
            self._flows[key] = flow_total
        return True, None

    def end(self, key: str) -> None:
        self._flows.pop(key, None)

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

import os
import time
from collections import deque

WINDOW = 3600.0


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "")
    return int(raw) if raw.isascii() and raw.isdigit() and len(raw) <= 9 else default


def _size(n: int) -> str:
    return f"{n / 1048576:.1f} MiB" if n >= 1048576 else f"{n / 1024:.0f} KiB"


class UploadLimit:
    def __init__(self, per_flow: int, per_window: int, window: float = WINDOW):
        self.per_flow = per_flow
        self.per_window = per_window
        self.window = window
        self._flows: dict[str, int] = {}
        self._recent: deque[tuple[float, int]] = deque()
        self._recent_total = 0

    @classmethod
    def from_env(cls) -> "UploadLimit":
        return cls(_env_int("LOG_UPLOAD_MAX_KB", 1024) * 1024,
                   _env_int("LOG_UPLOAD_HOUR_MB", 16) * 1048576)

    def allow(self, key: str | None, nbytes: int, now: float | None = None) -> tuple[bool, str | None]:
        """Count nbytes for flow key (None: a one-shot HTTP request). Returns (True, None) and
        records it, or (False, reason) and records nothing."""
        now = time.monotonic() if now is None else now
        while self._recent and self._recent[0][0] <= now - self.window:
            self._recent_total -= self._recent.popleft()[1]
        flow_total = (self._flows.get(key, 0) if key is not None else 0) + nbytes
        if flow_total > self.per_flow:
            what = "request" if key is None else "connection"
            return False, (f"log mode: {_size(flow_total)} sent in one {what} to a destination strict "
                           f"mode doesn't allow (limit {_size(self.per_flow)}, LOG_UPLOAD_MAX_KB)")
        if self._recent_total + nbytes > self.per_window:
            return False, (f"log mode: {_size(self._recent_total + nbytes)} sent in the last hour to "
                           f"destinations strict mode doesn't allow (limit {_size(self.per_window)}, "
                           "LOG_UPLOAD_HOUR_MB)")
        if key is not None:
            self._flows[key] = flow_total
        if nbytes:
            self._recent.append((now, nbytes))
            self._recent_total += nbytes
        return True, None

    def end(self, key: str) -> None:
        self._flows.pop(key, None)

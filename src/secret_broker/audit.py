"""The audit log: one JSON line per tool call, naming secrets but never holding a value or body.

Each line has: time (UTC), tool, outcome (ok, refused, error), the secret names used, the
destination host, the method, the HTTP status, and for a refusal a short reason code.
"""

from __future__ import annotations

import json
import os
import threading
from datetime import UTC, datetime
from pathlib import Path


class Audit:
    def __init__(self, path: Path | None) -> None:
        self.path = path
        self._lock = threading.Lock()

    def record(
        self,
        tool: str,
        outcome: str,
        *,
        secrets: list[str] | tuple[str, ...] = (),
        host: str | None = None,
        method: str | None = None,
        status: int | None = None,
        reason: str | None = None,
    ) -> None:
        entry = {
            "time": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "tool": tool,
            "outcome": outcome,
            "secrets": sorted(set(secrets)),
            "host": host,
            "method": method,
            "status": status,
            "reason": reason,
        }
        line = json.dumps({k: v for k, v in entry.items() if v not in (None, [])}) + "\n"
        if self.path is None:
            return
        with self._lock:
            descriptor = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(descriptor, line.encode("utf-8"))
            finally:
                os.close(descriptor)

"""Tamper-evident audit log.

Each entry stores the hash of the previous entry, so editing or deleting any
past entry breaks the chain from that point on and ``verify()`` reports where.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self._entries: list[dict] = []
        self._last = GENESIS
        if self.path and self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    entry = json.loads(line)
                    self._entries.append(entry)
                    self._last = entry["hash"]

    @staticmethod
    def _hash(entry: dict) -> str:
        body = {k: v for k, v in entry.items() if k != "hash"}
        return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()

    def record(self, event: dict) -> dict:
        with self._lock:
            entry = {"ts": time.time(), "prev": self._last, **event}
            entry["hash"] = self._hash(entry)
            self._entries.append(entry)
            self._last = entry["hash"]
            if self.path:
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(entry, default=str) + "\n")
            return entry

    def entries(self) -> list[dict]:
        return list(self._entries)

    def verify(self) -> tuple[bool, int | None]:
        """Return ``(True, None)`` if intact, else ``(False, index_of_first_bad_entry)``."""
        prev = GENESIS
        for i, entry in enumerate(self._entries):
            if entry.get("prev") != prev or self._hash(entry) != entry.get("hash"):
                return False, i
            prev = entry["hash"]
        return True, None

    @classmethod
    def load(cls, path: str | Path) -> "AuditLog":
        return cls(path)

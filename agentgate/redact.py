"""Redact secrets and personal data from tool output before the model sees it.

Tool results flow back into the model's context, and from there into other
tool calls or replies. Anything sensitive in a result is one prompt injection
away from leaving. Redact what the model does not need.
"""

from __future__ import annotations

import re
from typing import Any

DEFAULT_PATTERNS = {
    "email": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
    "card": r"\b\d(?:[ -]?\d){12,15}\b",
    "ssn": r"\b\d{3}-\d{2}-\d{4}\b",
    "aws_key": r"\bAKIA[0-9A-Z]{16}\b",
    "bearer": r"(?i)bearer\s+[a-z0-9._\-]{16,}",
    "private_key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
}


class Redactor:
    def __init__(self, patterns: dict[str, str] | None = None) -> None:
        self._patterns = {k: re.compile(v) for k, v in (patterns or DEFAULT_PATTERNS).items()}

    def redact(self, value: Any) -> tuple[Any, list[str]]:
        """Return ``(redacted_value, kinds_found)``. Walks dicts, lists and tuples."""
        found: list[str] = []
        return self._walk(value, found), sorted(set(found))

    def _walk(self, value: Any, found: list[str]) -> Any:
        if isinstance(value, str):
            for kind, pattern in self._patterns.items():
                if pattern.search(value):
                    found.append(kind)
                    value = pattern.sub(f"[REDACTED:{kind}]", value)
            return value
        if isinstance(value, dict):
            return {k: self._walk(v, found) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return type(value)(self._walk(v, found) for v in value)
        return value

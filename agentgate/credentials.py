"""Short-lived, narrowly scoped credentials for a single tool call.

Instead of giving an agent a long-lived API key, the gateway mints a token
bound to one agent, one tool, one exact set of arguments, and a short expiry.
The tool verifies it. A token leaked through a prompt injection is useless for
any other call and expires in seconds.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from typing import Callable


class CredentialError(Exception):
    pass


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def args_digest(args: dict) -> str:
    blob = json.dumps(args, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


class CredentialIssuer:
    def __init__(self, secret: bytes | None = None, ttl_seconds: float = 30.0,
                 clock: Callable[[], float] = time.time) -> None:
        self._secret = secret or secrets.token_bytes(32)
        self.ttl = ttl_seconds
        self.clock = clock
        self._used: set[str] = set()
        self._lock = threading.Lock()

    def issue(self, agent_id: str, tool: str, args: dict) -> str:
        claims = {
            "sub": agent_id,
            "tool": tool,
            "args": args_digest(args),
            "exp": self.clock() + self.ttl,
            "jti": secrets.token_hex(8),
        }
        body = _b64(json.dumps(claims, sort_keys=True).encode())
        sig = _b64(hmac.new(self._secret, body.encode(), hashlib.sha256).digest())
        return f"{body}.{sig}"

    def verify(self, token: str, tool: str, args: dict, single_use: bool = True) -> dict:
        """Raise CredentialError unless the token authorizes exactly this call."""
        try:
            body, sig = token.split(".")
        except (ValueError, AttributeError) as exc:
            raise CredentialError("malformed token") from exc
        expected = _b64(hmac.new(self._secret, body.encode(), hashlib.sha256).digest())
        if not isinstance(sig, str) or not hmac.compare_digest(sig.encode(), expected.encode()):
            raise CredentialError("bad signature")
        claims = json.loads(_unb64(body))
        if claims["exp"] < self.clock():
            raise CredentialError("token expired")
        if claims["tool"] != tool:
            raise CredentialError("token issued for a different tool")
        if claims["args"] != args_digest(args):
            raise CredentialError("token issued for different arguments")
        if single_use:
            # Check-and-mark atomically so two threads can't both redeem one token.
            with self._lock:
                if claims["jti"] in self._used:
                    raise CredentialError("token already used")
                self._used.add(claims["jti"])
        return claims

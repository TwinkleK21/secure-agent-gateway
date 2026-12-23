"""agentgate: a deterministic security gateway between an AI agent and its tools.

LLM reasoning is non-deterministic; the checks around a tool call should not
be. agentgate treats an agent as an autonomous API consumer and runs every
tool call through the same ordered, deterministic checks before it executes:

    identity -> allowlist -> schema -> argument rules -> rate limit -> budget
    -> human approval -> short-lived credential -> execute -> output redaction
    -> tamper-evident audit

Any check can deny the call, and every decision (allowed or denied) is audited.
"""

from .audit import AuditLog
from .credentials import CredentialIssuer, CredentialError
from .gateway import Denied, Gateway, Principal, ToolSpec
from .policy import Policy, ToolRule
from .redact import Redactor

__all__ = [
    "AuditLog",
    "CredentialIssuer",
    "CredentialError",
    "Denied",
    "Gateway",
    "Principal",
    "ToolSpec",
    "Policy",
    "ToolRule",
    "Redactor",
]

__version__ = "0.1.0"

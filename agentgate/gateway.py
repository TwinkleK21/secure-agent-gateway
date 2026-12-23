"""The gateway: every agent tool call passes through here."""

from __future__ import annotations

import copy
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Callable

from .audit import AuditLog
from .credentials import CredentialIssuer
from .policy import Policy
from .redact import Redactor
from .schema import validate

RESERVED_ARG = "credential"


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


# An approver gets (principal, tool, args) and returns True to allow.
Approver = Callable[["Principal", str, dict], bool]


class Denied(Exception):
    """The gateway refused the call. ``check`` names the layer that refused."""

    def __init__(self, check: str, reason: str) -> None:
        super().__init__(f"{check}: {reason}")
        self.check = check
        self.reason = reason


@dataclass(frozen=True)
class Principal:
    """Who is calling: the agent, the human it acts for, and the run."""

    agent_id: str
    on_behalf_of: str
    run_id: str


@dataclass
class ToolSpec:
    """A tool registered with the gateway.

    ``fn`` is called as ``fn(**args, credential=token)``. A tool that talks to
    a real system should verify the credential with the gateway's issuer.
    """

    name: str
    fn: Callable[..., Any]
    schema: dict = field(default_factory=lambda: {"type": "object"})
    redact_output: bool = True


class Gateway:
    def __init__(
        self,
        policy: Policy,
        audit: AuditLog | None = None,
        issuer: CredentialIssuer | None = None,
        redactor: Redactor | None = None,
        approver: Approver | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.policy = policy
        self.audit = audit or AuditLog()
        self.issuer = issuer or CredentialIssuer()
        self.redactor = redactor or Redactor()
        self.approver = approver
        self.clock = clock
        self._tools: dict[str, ToolSpec] = {}
        self._spend: dict[tuple[str, str], float] = defaultdict(float)
        self._calls: dict[tuple[str, str], deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def register(self, spec: ToolSpec) -> None:
        if spec.name in self._tools:
            raise ValueError(f"tool already registered: {spec.name}")
        self._tools[spec.name] = spec

    # ------------------------------------------------------------------ checks
    def _deny(self, principal: Principal, tool: str, args: dict, check: str, reason: str):
        self.audit.record({
            "decision": "deny", "check": check, "reason": reason,
            "agent": principal.agent_id, "user": principal.on_behalf_of,
            "run": principal.run_id, "tool": tool, "args": args,
        })
        raise Denied(check, reason)

    def _release(self, key: tuple[str, str], run_key: tuple[str, str],
                 stamp: float | None, amount: float) -> None:
        """Undo a reservation made in ``call``. Caller must hold ``self._lock``."""
        self._spend[run_key] -= amount
        if stamp is not None:
            try:
                self._calls[key].remove(stamp)
            except ValueError:  # already aged out of the window
                pass

    def call(self, principal: Principal, tool: str, args: dict) -> Any:
        # Work on a private copy so the caller cannot change the arguments
        # between the checks and the execution (time-of-check/time-of-use).
        if not isinstance(args, dict):
            self._deny(principal, tool, {"_raw": repr(args)}, "schema", "arguments must be an object")
        args = copy.deepcopy(args)

        # 1. Identity: the gateway only serves known agents.
        if principal.agent_id not in self.policy.agents:
            self._deny(principal, tool, args, "identity", f"unknown agent {principal.agent_id!r}")

        # 2. Allowlist: deny by default.
        rule = self.policy.rule_for(principal.agent_id, tool)
        spec = self._tools.get(tool)
        if rule is None or spec is None:
            self._deny(principal, tool, args, "allowlist", f"{principal.agent_id} may not call {tool}")

        # 3. Schema: arguments must match the tool's contract exactly.
        errors = validate(args, spec.schema)
        if RESERVED_ARG in args:
            errors.append(f"$.{RESERVED_ARG}: reserved for the gateway")
        if errors:
            self._deny(principal, tool, args, "schema", "; ".join(errors))

        # 4. Argument rules: per-agent caps tighter than the tool's own schema.
        for arg, cap in rule.arg_limits.items():
            value = args.get(arg)
            if _is_number(value) and value > cap:
                self._deny(principal, tool, args, "arg-limit", f"{arg}={value} exceeds {cap}")

        amount = 0.0
        if rule.spend_arg and rule.spend_arg in args:
            value = args[rule.spend_arg]
            if not _is_number(value) or value < 0:
                self._deny(principal, tool, args, "budget",
                           f"{rule.spend_arg} must be a non-negative number")
            amount = float(value)

        rate_key = (principal.agent_id, tool)
        run_key = (principal.agent_id, principal.run_id)
        budget = self.policy.budget_for(principal.agent_id)

        # 5 + 6. Rate limit and run budget are checked AND reserved in one
        # locked section, so two concurrent calls cannot both pass the check
        # and together overspend.
        denial: tuple[str, str] | None = None
        stamp: float | None = None
        with self._lock:
            now = self.clock()
            window = self._calls[rate_key]
            if rule.max_calls_per_minute is not None:
                while window and now - window[0] >= 60:
                    window.popleft()
            if rule.max_calls_per_minute is not None and len(window) >= rule.max_calls_per_minute:
                denial = ("rate-limit", f"over {rule.max_calls_per_minute} calls/minute")
            elif budget is not None and self._spend[run_key] + amount > budget:
                denial = ("budget", f"run would spend {self._spend[run_key] + amount:g} of {budget:g}")
            else:
                if rule.max_calls_per_minute is not None:
                    stamp = now
                    window.append(stamp)
                self._spend[run_key] += amount
        if denial:
            self._deny(principal, tool, args, *denial)

        # 7. Human approval for risky calls. A refusal (or a crashing approver)
        # releases the reservation: nothing ran.
        needs_approval = rule.requires_approval or (
            rule.approval_over is not None and amount > rule.approval_over
        )
        if needs_approval:
            try:
                approved = self.approver is not None and self.approver(principal, tool, dict(args)) is True
                reason = "human approval required and not given"
            except Exception as exc:
                approved, reason = False, f"approver failed: {type(exc).__name__}"
            if not approved:
                with self._lock:
                    self._release(rate_key, run_key, stamp, amount)
                self._deny(principal, tool, args, "approval", reason)

        # 8. Short-lived credential bound to this exact call.
        token = self.issuer.issue(principal.agent_id, tool, args)

        # 9. Execute. A tool that raises spends nothing from the budget; the
        # attempt still counts against the rate limit, because it reached the
        # downstream system.
        try:
            result = spec.fn(**copy.deepcopy(args), credential=token)
        except Exception as exc:
            with self._lock:
                self._release(rate_key, run_key, None, amount)
            self.audit.record({
                "decision": "error", "agent": principal.agent_id, "user": principal.on_behalf_of,
                "run": principal.run_id, "tool": tool, "args": args,
                "error": f"{type(exc).__name__}: {exc}",
            })
            raise

        # 10. Redact before the result re-enters the model's context.
        redacted_kinds: list[str] = []
        if spec.redact_output:
            result, redacted_kinds = self.redactor.redact(result)

        # 11. Audit the allowed call.
        self.audit.record({
            "decision": "allow", "agent": principal.agent_id, "user": principal.on_behalf_of,
            "run": principal.run_id, "tool": tool, "args": args,
            "approved": needs_approval, "spent": amount, "redacted": redacted_kinds,
        })
        return result

    def spent(self, principal: Principal) -> float:
        with self._lock:
            return self._spend.get((principal.agent_id, principal.run_id), 0.0)

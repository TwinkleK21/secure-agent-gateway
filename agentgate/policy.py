"""Policy: which agent may call which tool, under what limits."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class ToolRule:
    """Limits for one tool, for one agent.

    ``arg_limits`` caps numeric arguments, e.g. ``{"amount_cents": 10000}``.
    ``spend_arg`` names the argument that counts against the run budget.
    ``requires_approval`` routes the call to a human before it runs;
    ``approval_over`` does so only when ``spend_arg`` exceeds that value.
    ``max_calls_per_minute`` rate-limits the tool for this agent.
    """

    arg_limits: dict[str, float] = field(default_factory=dict)
    spend_arg: str | None = None
    requires_approval: bool = False
    approval_over: float | None = None
    max_calls_per_minute: int | None = None


@dataclass
class AgentPolicy:
    tools: dict[str, ToolRule] = field(default_factory=dict)
    run_budget: float | None = None  # total of all spend_arg values per run


@dataclass
class Policy:
    """Deny by default: an agent can call only the tools listed for it."""

    agents: dict[str, AgentPolicy] = field(default_factory=dict)

    def rule_for(self, agent_id: str, tool: str) -> ToolRule | None:
        agent = self.agents.get(agent_id)
        if agent is None:
            return None
        return agent.tools.get(tool)

    def budget_for(self, agent_id: str) -> float | None:
        agent = self.agents.get(agent_id)
        return agent.run_budget if agent else None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Policy":
        agents = {}
        for agent_id, spec in data.get("agents", {}).items():
            tools = {name: ToolRule(**(rule or {})) for name, rule in spec.get("tools", {}).items()}
            agents[agent_id] = AgentPolicy(tools=tools, run_budget=spec.get("run_budget"))
        return cls(agents=agents)

    @classmethod
    def from_json(cls, path: str | Path) -> "Policy":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

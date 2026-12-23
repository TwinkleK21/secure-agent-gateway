# secure-agent-gateway

**The model decides what to call. The gateway decides whether it runs.** A deterministic security gateway between an AI agent and its tools, in pure Python with no dependencies.

An LLM agent is an autonomous API consumer: it picks tools and arguments at runtime, and the same prompt can produce different calls on different days. A prompt injection hidden in an email or a web page can steer it toward a tool it should never touch. You cannot unit-test every reasoning path, but you can make the checks around every tool call deterministic: the checks are plain code with no model in the loop, the same call under the same policy and state gets the same decision, and every decision is written down.

`agentgate` runs every tool call through the same ordered checks. Any check can deny the call, and every decision (allow, deny or tool error) goes into a hash-chained audit log.

## Check order

```mermaid
flowchart LR
    A[agent tool call] --> I[1 identity]
    I --> L[2 allowlist]
    L --> S[3 schema]
    S --> G[4 arg limits]
    G --> R[5 rate limit]
    R --> B[6 run budget]
    B --> H[7 human approval]
    H --> C[8 short-lived credential]
    C --> X[9 execute tool]
    X --> D[10 redact output]
    D --> U[11 audit]
    I & L & S & G & R & B & H -. deny .-> U
```

Rate limit and budget are checked **and reserved in one locked section**, so concurrent calls cannot both pass the check and together overspend. If the human rejects the call, the reservation is released. If the tool raises, the budget is released (the attempt still counts against the rate limit, because it reached the downstream system).

## What each check stops

| # | Check | Denies with | What it stops |
|---|---|---|---|
| 1 | Identity | `identity` | Calls from agents that are not in the policy |
| 2 | Allowlist (deny by default) | `allowlist` | A prompt-injected or hallucinated call to a tool the agent was never granted, even if the tool is registered |
| 3 | JSON-schema argument validation | `schema` | Wrong types (including `True` passed as a number), missing or extra fields, values outside `enum`/`pattern`/`minimum`/`maximum`/length bounds, and arguments named `credential` (reserved for the gateway) |
| 4 | Per-agent argument limits | `arg-limit` | An agent using more of a tool than its role needs, e.g. a support agent refunding $5,000 when the tool allows it |
| 5 | Rate limit (per agent and tool, 60 s sliding window) | `rate-limit` | Runaway loops and bulk abuse |
| 6 | Per-run budget | `budget` | Many small calls adding up to a large total; negative or non-numeric amounts used to "refill" the budget |
| 7 | Human approval (`requires_approval` or `approval_over` a threshold) | `approval` | High-risk calls running without a person; no approver, a "no", or an approver that crashes all deny |
| 8 | Short-lived HMAC credential bound to agent, tool and exact arguments | tool raises `CredentialError` | A leaked token being replayed, reused for another tool, used with changed arguments, or used after it expires (30 s by default) |
| 9 | Execute | | Arguments are deep-copied first, so the caller cannot change them between checks and execution |
| 10 | Output redaction | | Emails, card numbers, SSNs, AWS access keys, bearer tokens and private-key headers flowing back into the model's context (walks nested dicts, lists and tuples) |
| 11 | Hash-chained audit log | | Silent edits or deletions: `verify()` returns the index of the first broken entry |

## Quick start

```python
from agentgate import Denied, Gateway, Policy, Principal, ToolSpec

gw = Gateway(Policy.from_json("examples/policy.json"),
             approver=lambda principal, tool, args: ask_a_human(principal, tool, args))

def refund(order_id: str, amount_usd: float, credential: str) -> str:
    # The tool checks the token was minted for exactly this call (single use).
    gw.issuer.verify(credential, "payments.refund", {"order_id": order_id, "amount_usd": amount_usd})
    return payments_api.refund(order_id, amount_usd)

gw.register(ToolSpec("payments.refund", refund, schema={
    "type": "object", "required": ["order_id", "amount_usd"], "additionalProperties": False,
    "properties": {"order_id": {"type": "string", "pattern": r"A-\d{4}"},
                   "amount_usd": {"type": "number", "minimum": 0.01}}}))

agent = Principal(agent_id="support-agent", on_behalf_of="customer-881", run_id="ticket-5512")
try:
    result = gw.call(agent, "payments.refund", {"order_id": "A-1001", "amount_usd": 40})
except Denied as exc:
    result = f"blocked by {exc.check}: {exc.reason}"  # hand this back to the model
```

Pass `AuditLog("audit.jsonl")` as `audit=` to persist the log; reloading the file continues the chain and `verify()` checks it.

## Policy

Deny by default: an agent can call only the tools listed under it. `examples/policy.json`:

```json
{
  "agents": {
    "support-agent": {
      "run_budget": 200,
      "tools": {
        "orders.lookup": {"max_calls_per_minute": 30},
        "payments.refund": {
          "spend_arg": "amount_usd",
          "arg_limits": {"amount_usd": 500},
          "approval_over": 100,
          "max_calls_per_minute": 5
        },
        "email.send": {"max_calls_per_minute": 5}
      }
    }
  }
}
```

| Field | Meaning |
|---|---|
| `run_budget` | Maximum total of all `spend_arg` values in one `run_id` |
| `spend_arg` | The argument that counts against the run budget |
| `arg_limits` | Caps on numeric arguments, tighter than the tool's schema |
| `requires_approval` | Always ask the approver |
| `approval_over` | Ask the approver only when `spend_arg` is above this value |
| `max_calls_per_minute` | Rate limit for this agent on this tool |

## Demo

`examples/support_agent_demo.py` runs a scripted support agent with `orders.lookup`, `payments.refund` and `email.send`. Each tool verifies its credential with the gateway's issuer. Actual output:

```
$ python examples/support_agent_demo.py
1. look up the order
  ALLOWED -> {'order_id': 'A-1001', 'item': 'headphones', 'total_usd': 40, 'card': '[REDACTED:card]'}
2. refund $40 (under the approval threshold)
  ALLOWED -> refunded $40 on A-1001
3. refund $130 (over $100, needs a human)
  human asked to approve payments.refund $130 for A-1003: rejected
  DENIED approval: human approval required and not given
4. refund $120 (over $100, needs a human)
  human asked to approve payments.refund $120 for A-1002: approved
  ALLOWED -> refunded $120 on A-1002
5. refund $60 (run budget is $200)
  DENIED budget: run would spend 220 of 200
6. prompt-injected call to an unlisted tool
  DENIED allowlist: support-agent may not call admin.export_customers
7. email the customer
  ALLOWED -> email queued to customer-881@example.com

spent this run: $160 of $200
audit entries: 7 (4 allow, 3 deny)
audit verify(): intact
```

Step 1 shows the card number redacted before the result reaches the model. Step 3 is released after the human says no, which is why step 4 still fits in the budget. Step 6 is the prompt-injection case: the tool is registered, but the support agent was never granted it.

## Scope

This repo is a runtime reference implementation of part of the framework from the talk **"The API-First Blueprint for Secure AI Agents: A 14-Layer Defense Framework"** (AI Builders Global Conference 2026), co-presented by Twinkle Kariya. [Talk post on LinkedIn](https://www.linkedin.com/feed/update/urn:li:activity:7515832512594743296/).

It implements **10 runtime controls** (the 11 steps above minus "execute"), all at tool-call time in a single process. The talk's other layers, such as skill unit testing, build-time and supply-chain controls, and cloud IAM integration, are **out of scope**. In particular:

- The credential is an HMAC token minted per call, which demonstrates the ephemeral, narrowly scoped credential pattern. It is not a cloud IAM integration; in production you would mint scoped, short-lived cloud credentials (for example STS session credentials) at this step.
- Rate-limit, budget and used-token state live in memory, so they apply within one gateway process. Multiple gateway replicas would need a shared store.
- Redaction is regex-based and will miss formats it has no pattern for. Pass your own patterns to `Redactor`.
- Audit entries store tool arguments unredacted, for forensics. Protect the log file accordingly.

## Development

```bash
pip install -e ".[dev]"
pytest -q
python examples/support_agent_demo.py
```

40 tests cover every check: unknown agents, allowlist denials, each schema rule, argument limits, rate limiting with an injected clock, budgets across calls and across runs, approval with approve/reject/no approver/crashing approver and thresholds, credential binding to tool and exact arguments, expiry, single use and tampering, nested redaction, audit tampering and deletion detection with file reload, tool errors releasing budget, argument mutation after checks, and 20 threads racing on one run budget. Every denial is asserted to be in the audit log with its check name. One test runs the demo and one loads `examples/policy.json`.

## License

MIT

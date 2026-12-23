import json
import runpy
import threading
from pathlib import Path

import pytest

from agentgate import (
    AuditLog,
    CredentialError,
    CredentialIssuer,
    Denied,
    Gateway,
    Policy,
    Principal,
    Redactor,
    ToolSpec,
)
from agentgate.schema import validate

ROOT = Path(__file__).resolve().parent.parent


class Clock:
    def __init__(self, t: float = 1000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


REFUND_SCHEMA = {
    "type": "object",
    "required": ["order_id", "amount"],
    "additionalProperties": False,
    "properties": {
        "order_id": {"type": "string", "pattern": r"A-\d{4}"},
        "amount": {"type": "number", "minimum": 0, "maximum": 1000},
    },
}


def make_gateway(policy=None, approver=None, clock=None, fn=None, audit=None):
    policy = policy or Policy.from_dict({
        "agents": {
            "bot": {
                "run_budget": 100,
                "tools": {
                    "lookup": {},
                    "refund": {"spend_arg": "amount", "arg_limits": {"amount": 80}},
                },
            }
        }
    })
    clock = clock or Clock()
    gw = Gateway(policy, audit=audit, approver=approver, clock=clock,
                 issuer=CredentialIssuer(clock=clock))
    gw.register(ToolSpec("lookup", lambda credential, **a: {"ok": True, **a}))
    gw.register(ToolSpec("refund", fn or (lambda credential, **a: "refunded"), schema=REFUND_SCHEMA))
    gw.register(ToolSpec("admin.export", lambda credential, **a: "everything"))
    return gw


P = Principal("bot", "user-1", "run-1")


def last(gw):
    return gw.audit.entries()[-1]


def assert_denied(gw, check, principal, tool, args):
    with pytest.raises(Denied) as exc:
        gw.call(principal, tool, args)
    assert exc.value.check == check
    entry = last(gw)
    assert entry["decision"] == "deny" and entry["check"] == check and entry["tool"] == tool
    return exc.value


# ---------------------------------------------------------------- identity / allowlist
def test_allowed_call_is_audited():
    gw = make_gateway()
    assert gw.call(P, "lookup", {"id": 1}) == {"ok": True, "id": 1}
    entry = last(gw)
    assert entry["decision"] == "allow" and entry["tool"] == "lookup" and entry["user"] == "user-1"


def test_unknown_agent_denied():
    gw = make_gateway()
    assert_denied(gw, "identity", Principal("intruder", "u", "r"), "lookup", {})


def test_tool_not_in_allowlist_denied_even_if_registered():
    gw = make_gateway()
    assert_denied(gw, "allowlist", P, "admin.export", {})


def test_unregistered_tool_denied():
    gw = make_gateway()
    assert_denied(gw, "allowlist", P, "does.not.exist", {})


# ---------------------------------------------------------------- schema
@pytest.mark.parametrize("args, fragment", [
    ({"order_id": "A-1234", "amount": "10"}, "expected number"),
    ({"order_id": "A-1234"}, "amount: required"),
    ({"order_id": "A-1234", "amount": 5, "note": "x"}, "unexpected property"),
    ({"order_id": "B-1", "amount": 5}, "does not match"),
    ({"order_id": "A-1234", "amount": -1}, "minimum"),
    ({"order_id": "A-1234", "amount": 5000}, "maximum"),
    ({"order_id": "A-1234", "amount": True}, "expected number"),
])
def test_schema_errors_denied(args, fragment):
    gw = make_gateway()
    err = assert_denied(gw, "schema", P, "refund", args)
    assert fragment in err.reason


def test_schema_enum_min_max_length_items():
    schema = {
        "type": "object",
        "properties": {
            "mode": {"enum": ["fast", "safe"]},
            "name": {"type": "string", "minLength": 2, "maxLength": 3},
            "tags": {"type": "array", "items": {"type": "integer"}},
        },
    }
    assert validate({"mode": "fast", "name": "ab", "tags": [1, 2]}, schema) == []
    errs = validate({"mode": "yolo", "name": "a", "tags": [1, True, "x"]}, schema)
    assert any("not in" in e for e in errs)
    assert any("shorter" in e for e in errs)
    assert any("$.tags[1]" in e for e in errs) and any("$.tags[2]" in e for e in errs)
    assert validate({"name": "abcd"}, schema) == ["$.name: longer than 3"]
    assert validate(True, {"type": "integer"}) == ["$: expected integer, got bool"]


def test_reserved_credential_arg_denied():
    gw = make_gateway()
    assert_denied(gw, "schema", P, "lookup", {"credential": "forged"})


def test_non_dict_args_denied():
    gw = make_gateway()
    assert_denied(gw, "schema", P, "lookup", ["not", "a", "dict"])


# ---------------------------------------------------------------- arg limits
def test_arg_limit_tighter_than_schema():
    gw = make_gateway()
    err = assert_denied(gw, "arg-limit", P, "refund", {"order_id": "A-1234", "amount": 90})
    assert "exceeds 80" in err.reason
    assert gw.spent(P) == 0


# ---------------------------------------------------------------- rate limit
def test_rate_limit_with_injected_clock():
    clock = Clock()
    policy = Policy.from_dict({"agents": {"bot": {"tools": {"lookup": {"max_calls_per_minute": 2}}}}})
    gw = make_gateway(policy=policy, clock=clock)
    gw.call(P, "lookup", {})
    clock.t += 10
    gw.call(P, "lookup", {})
    assert_denied(gw, "rate-limit", P, "lookup", {})
    clock.t += 50  # first call is now 60s old and leaves the window
    gw.call(P, "lookup", {})
    assert_denied(gw, "rate-limit", P, "lookup", {})


# ---------------------------------------------------------------- budget
def test_budget_across_calls_in_one_run():
    gw = make_gateway()
    gw.call(P, "refund", {"order_id": "A-0001", "amount": 60})
    gw.call(P, "refund", {"order_id": "A-0002", "amount": 40})
    assert gw.spent(P) == 100
    err = assert_denied(gw, "budget", P, "refund", {"order_id": "A-0003", "amount": 1})
    assert "101 of 100" in err.reason
    assert gw.spent(P) == 100


def test_separate_runs_have_separate_budgets():
    gw = make_gateway()
    gw.call(P, "refund", {"order_id": "A-0001", "amount": 80})
    other = Principal("bot", "user-1", "run-2")
    gw.call(other, "refund", {"order_id": "A-0002", "amount": 80})
    assert gw.spent(P) == 80 and gw.spent(other) == 80


def test_negative_spend_cannot_refill_budget():
    policy = Policy.from_dict({"agents": {"bot": {"run_budget": 10,
                                                  "tools": {"lookup": {"spend_arg": "n"}}}}})
    gw = make_gateway(policy=policy)
    assert_denied(gw, "budget", P, "lookup", {"n": -50})
    assert_denied(gw, "budget", P, "lookup", {"n": "5"})
    assert gw.spent(P) == 0


# ---------------------------------------------------------------- approval
def approval_policy(**rule):
    return Policy.from_dict({"agents": {"bot": {"run_budget": 1000, "tools": {
        "refund": {"spend_arg": "amount", **rule}}}}})


def test_requires_approval_approved():
    seen = []
    gw = make_gateway(policy=approval_policy(requires_approval=True),
                      approver=lambda p, t, a: seen.append((p.on_behalf_of, t, a)) or True)
    assert gw.call(P, "refund", {"order_id": "A-1111", "amount": 5}) == "refunded"
    assert seen == [("user-1", "refund", {"order_id": "A-1111", "amount": 5})]
    assert last(gw)["approved"] is True


def test_requires_approval_rejected_releases_budget():
    gw = make_gateway(policy=approval_policy(requires_approval=True), approver=lambda p, t, a: False)
    assert_denied(gw, "approval", P, "refund", {"order_id": "A-1111", "amount": 5})
    assert gw.spent(P) == 0


def test_requires_approval_without_approver_denied():
    gw = make_gateway(policy=approval_policy(requires_approval=True))
    assert_denied(gw, "approval", P, "refund", {"order_id": "A-1111", "amount": 5})


def test_crashing_approver_denies():
    def boom(p, t, a):
        raise RuntimeError("pager down")
    gw = make_gateway(policy=approval_policy(requires_approval=True), approver=boom)
    err = assert_denied(gw, "approval", P, "refund", {"order_id": "A-1111", "amount": 5})
    assert "RuntimeError" in err.reason and gw.spent(P) == 0


def test_approval_over_threshold():
    calls = []
    gw = make_gateway(policy=approval_policy(approval_over=50),
                      approver=lambda p, t, a: calls.append(a["amount"]) or a["amount"] < 200)
    gw.call(P, "refund", {"order_id": "A-1111", "amount": 50})   # at threshold: no approval
    assert calls == [] and last(gw)["approved"] is False
    gw.call(P, "refund", {"order_id": "A-1111", "amount": 120})  # over: approved
    assert calls == [120]
    assert_denied(gw, "approval", P, "refund", {"order_id": "A-1111", "amount": 300})
    assert gw.spent(P) == 170


def test_approval_denial_releases_rate_slot():
    clock = Clock()
    policy = approval_policy(requires_approval=True, max_calls_per_minute=1)
    answers = iter([False, True])
    gw = make_gateway(policy=policy, clock=clock, approver=lambda p, t, a: next(answers))
    assert_denied(gw, "approval", P, "refund", {"order_id": "A-1111", "amount": 1})
    gw.call(P, "refund", {"order_id": "A-1111", "amount": 1})  # slot was released


# ---------------------------------------------------------------- credentials
def test_tool_receives_credential_bound_to_call():
    captured = {}

    def refund(credential, **args):
        captured["claims"] = gw.issuer.verify(credential, "refund", args)
        captured["token"] = credential
        return "ok"

    gw = make_gateway(fn=refund)
    gw.call(P, "refund", {"order_id": "A-1234", "amount": 10})
    assert captured["claims"]["sub"] == "bot" and captured["claims"]["tool"] == "refund"
    with pytest.raises(CredentialError, match="already used"):
        gw.issuer.verify(captured["token"], "refund", {"order_id": "A-1234", "amount": 10})


def test_credential_bound_to_tool_and_exact_args():
    issuer = CredentialIssuer()
    args = {"order_id": "A-1", "amount": 10}
    token = issuer.issue("bot", "refund", args)
    with pytest.raises(CredentialError, match="different tool"):
        issuer.verify(token, "email.send", args)
    with pytest.raises(CredentialError, match="different arguments"):
        issuer.verify(token, "refund", {"order_id": "A-1", "amount": 10000})
    # key order does not matter; the exact values do
    assert issuer.verify(token, "refund", {"amount": 10, "order_id": "A-1"})["tool"] == "refund"


def test_credential_expires():
    clock = Clock()
    issuer = CredentialIssuer(ttl_seconds=30, clock=clock)
    token = issuer.issue("bot", "t", {})
    clock.t += 31
    with pytest.raises(CredentialError, match="expired"):
        issuer.verify(token, "t", {})


def test_credential_single_use_and_multi_use_option():
    issuer = CredentialIssuer()
    token = issuer.issue("bot", "t", {})
    issuer.verify(token, "t", {})
    with pytest.raises(CredentialError, match="already used"):
        issuer.verify(token, "t", {})
    reusable = issuer.issue("bot", "t", {})
    issuer.verify(reusable, "t", {}, single_use=False)
    issuer.verify(reusable, "t", {}, single_use=False)


def test_credential_tampering_and_foreign_issuer():
    issuer = CredentialIssuer()
    token = issuer.issue("bot", "t", {})
    body, sig = token.split(".")
    flipped = ("A" if sig[0] != "A" else "B") + sig[1:]
    for bad in (f"{body}.{flipped}", f"{body}x.{sig}", "garbage", None):
        with pytest.raises(CredentialError):
            issuer.verify(bad, "t", {})
    with pytest.raises(CredentialError, match="bad signature"):
        CredentialIssuer().verify(token, "t", {})


# ---------------------------------------------------------------- redaction
def test_redaction_nested():
    # Fake secrets are assembled at runtime so secret scanners don't flag the repo.
    fake_bearer = "Bearer " + "abcdefghijklmnop" + "0123"
    fake_aws = "AKIA" + "ABCDEFGHIJKLMNOP"
    r = Redactor()
    out, kinds = r.redact({
        "customer": {"email": "jane.doe@example.com", "cards": ["4111 1111 1111 1111"]},
        "logs": [{"line": "Authorization: " + fake_bearer}, (fake_aws,)],
        "count": 3,
    })
    assert out["customer"]["email"] == "[REDACTED:email]"
    assert out["customer"]["cards"] == ["[REDACTED:card]"]
    assert "abcdefghijklmnop0123" not in out["logs"][0]["line"]
    assert out["logs"][1] == ("[REDACTED:aws_key]",)
    assert out["count"] == 3
    assert kinds == ["aws_key", "bearer", "card", "email"]


def test_gateway_redacts_output_and_audits_kinds():
    gw = make_gateway()
    gw.register(ToolSpec("leaky", lambda credential: "card 4242-4242-4242-4242 on file"))
    gw.register(ToolSpec("raw", lambda credential: "card 4242-4242-4242-4242", redact_output=False))
    gw.policy.agents["bot"].tools["leaky"] = gw.policy.agents["bot"].tools["lookup"]
    gw.policy.agents["bot"].tools["raw"] = gw.policy.agents["bot"].tools["lookup"]
    assert gw.call(P, "leaky", {}) == "card [REDACTED:card] on file"
    assert last(gw)["redacted"] == ["card"]
    assert "4242" in gw.call(P, "raw", {})


# ---------------------------------------------------------------- audit
def test_audit_chain_verifies_and_detects_tampering():
    gw = make_gateway()
    gw.call(P, "lookup", {})
    with pytest.raises(Denied):
        gw.call(P, "admin.export", {})
    gw.call(P, "lookup", {"x": 1})
    assert gw.audit.verify() == (True, None)
    gw.audit._entries[1]["decision"] = "allow"  # someone hides the denial
    assert gw.audit.verify() == (False, 1)


def test_audit_detects_deleted_entry():
    log = AuditLog()
    for i in range(4):
        log.record({"i": i})
    del log._entries[2]
    assert log.verify() == (False, 2)


def test_audit_persists_and_reloads(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.record({"n": 1})
    log.record({"n": 2})
    reloaded = AuditLog.load(path)
    assert [e["n"] for e in reloaded.entries()] == [1, 2]
    assert reloaded.verify() == (True, None)
    reloaded.record({"n": 3})  # chain continues across restarts
    assert AuditLog(path).verify() == (True, None)

    lines = path.read_text().splitlines()
    entry = json.loads(lines[1])
    entry["n"] = 999
    lines[1] = json.dumps(entry)
    path.write_text("\n".join(lines) + "\n")
    assert AuditLog(path).verify() == (False, 1)


# ---------------------------------------------------------------- errors
def test_tool_exception_audited_and_refunds_budget():
    def flaky(credential, **args):
        raise TimeoutError("payments API timed out")

    gw = make_gateway(fn=flaky)
    with pytest.raises(TimeoutError):
        gw.call(P, "refund", {"order_id": "A-1234", "amount": 50})
    entry = last(gw)
    assert entry["decision"] == "error" and "TimeoutError" in entry["error"]
    assert gw.spent(P) == 0


def test_caller_cannot_mutate_args_after_checks():
    gw = make_gateway()
    args = {"order_id": "A-1234", "amount": 10}

    def refund(credential, **a):
        args["amount"] = 10_000  # caller mutates its dict mid-call
        return a["amount"]

    gw.register(ToolSpec("refund2", refund, schema=REFUND_SCHEMA))
    gw.policy.agents["bot"].tools["refund2"] = gw.policy.agents["bot"].tools["refund"]
    assert gw.call(P, "refund2", args) == 10
    assert last(gw)["args"]["amount"] == 10


# ---------------------------------------------------------------- concurrency
def test_concurrent_calls_cannot_exceed_budget():
    barrier = threading.Barrier(20)
    executed = []
    lock = threading.Lock()

    def slow_refund(credential, **args):
        with lock:
            executed.append(args["amount"])
        return "ok"

    policy = Policy.from_dict({"agents": {"bot": {"run_budget": 100, "tools": {
        "refund": {"spend_arg": "amount"}}}}})
    gw = make_gateway(policy=policy, fn=slow_refund)
    results = []

    def worker(i):
        barrier.wait()
        try:
            gw.call(P, "refund", {"order_id": f"A-{i:04d}", "amount": 30})
            results.append("ok")
        except Denied as exc:
            results.append(exc.check)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("ok") == 3 and results.count("budget") == 17
    assert sum(executed) == 90 == gw.spent(P)
    assert gw.audit.verify() == (True, None)
    assert len(gw.audit.entries()) == 20


# ---------------------------------------------------------------- policy file + demo
def test_example_policy_json_loads():
    policy = Policy.from_json(ROOT / "examples" / "policy.json")
    agent = policy.agents["support-agent"]
    assert set(agent.tools) == {"orders.lookup", "payments.refund", "email.send"}
    assert agent.tools["payments.refund"].spend_arg == "amount_usd"
    assert policy.rule_for("support-agent", "admin.export_customers") is None


def test_support_agent_demo_runs(capsys):
    runpy.run_path(str(ROOT / "examples" / "support_agent_demo.py"), run_name="__main__")
    out = capsys.readouterr().out
    assert "DENIED allowlist" in out
    assert "DENIED budget" in out
    assert "DENIED approval" in out
    assert "[REDACTED:card]" in out and "4111" not in out
    assert "audit verify(): intact" in out

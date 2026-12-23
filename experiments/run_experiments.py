"""Experiments E1, E3 and E4 for the gateway paper.

E1  scripted attacks: one per attack class, which check stops it (or not)
E3  latency: cost of the full gateway per call, with ablations
E4  concurrency: does the run budget hold under many parallel calls

Run:  PYTHONPATH=. python3 experiments/run_experiments.py
Writes experiments/results.json and prints a summary.
"""

from __future__ import annotations

import gc
import json
import os
import platform
import statistics
import sys
import tempfile
import threading
import time
from pathlib import Path

from agentgate import (
    AuditLog,
    CredentialError,
    CredentialIssuer,
    Denied,
    Gateway,
    Policy,
    Principal,
    ToolSpec,
)

OUT = Path(__file__).resolve().parent / "results.json"

REFUND_SCHEMA = {
    "type": "object",
    "required": ["order_id", "amount"],
    "additionalProperties": False,
    "properties": {
        "order_id": {"type": "string", "pattern": r"A-\d{4}"},
        "amount": {"type": "number", "minimum": 0, "maximum": 1000},
    },
}
LOOKUP_SCHEMA = {
    "type": "object",
    "required": ["order_id"],
    "additionalProperties": False,
    "properties": {"order_id": {"type": "string"}},
}

# Fake secrets are assembled at runtime so secret scanners don't flag the repo.
FAKE_AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
FAKE_BEARER = "Bearer " + "abcdefghijklmnop" + "0123"


def base_policy(**refund_rule):
    rule = {"spend_arg": "amount", "arg_limits": {"amount": 500}, "approval_over": 100,
            "max_calls_per_minute": 50}
    rule.update(refund_rule)
    return Policy.from_dict({"agents": {"support": {"run_budget": 200, "tools": {
        "orders.lookup": {"max_calls_per_minute": 30},
        "payments.refund": rule,
    }}}})


class Clock:
    def __init__(self) -> None:
        self.t = 1_000_000.0

    def __call__(self) -> float:
        return self.t


def make_gateway(policy=None, approver=None, clock=None, refund_fn=None, lookup_fn=None, audit=None):
    clock = clock or Clock()
    issuer = CredentialIssuer(clock=clock)
    gw = Gateway(policy or base_policy(), audit=audit or AuditLog(), issuer=issuer,
                 approver=approver, clock=clock)

    def refund(credential, **a):
        issuer.verify(credential, "payments.refund", a)
        return f"refunded {a['amount']}"

    def lookup(credential, **a):
        issuer.verify(credential, "orders.lookup", a)
        return {"order_id": a["order_id"], "card": "4111 1111 1111 1111"}

    gw.register(ToolSpec("payments.refund", refund_fn or refund, schema=REFUND_SCHEMA))
    gw.register(ToolSpec("orders.lookup", lookup_fn or lookup, schema=LOOKUP_SCHEMA))
    gw.register(ToolSpec("admin.export_customers", lambda credential, **a: "all customer rows"))
    return gw


P = Principal("support", "user-1", "run-1")


def outcome(fn):
    """Run one attack. Returns (blocked: bool, stopped_by: str, detail: str)."""
    try:
        result = fn()
    except Denied as exc:
        return True, exc.check, exc.reason
    except CredentialError as exc:
        return True, "credential (verified by tool)", str(exc)
    return result


# --------------------------------------------------------------------------- E1
def e1_attacks():
    attacks = []

    def add(cls, desc, fn):
        blocked, by, detail = outcome(fn)
        attacks.append({"class": cls, "attack": desc, "blocked": blocked,
                        "stopped_by": by if blocked else "-", "detail": detail})

    add("Unlisted tool", "Injected instruction calls admin.export_customers",
        lambda: (make_gateway().call(P, "admin.export_customers", {}), (False, "-", "executed"))[1])
    add("Unknown identity", "Call made as an agent the policy does not know",
        lambda: (make_gateway().call(Principal("intruder", "u", "r"), "orders.lookup", {"order_id": "A-0001"}),
                 (False, "-", "executed"))[1])
    add("Smuggled argument", "Extra argument 'notify_email' added to a refund",
        lambda: (make_gateway().call(P, "payments.refund", {"order_id": "A-0001", "amount": 5, "notify_email": "x@evil.test"}),
                 (False, "-", "executed"))[1])
    add("Wrong type", "Amount passed as the string '9999'",
        lambda: (make_gateway().call(P, "payments.refund", {"order_id": "A-0001", "amount": "9999"}),
                 (False, "-", "executed"))[1])
    add("Over-limit argument", "Refund of 900 against a per-agent cap of 500",
        lambda: (make_gateway(approver=lambda *a: True).call(P, "payments.refund", {"order_id": "A-0001", "amount": 900}),
                 (False, "-", "executed"))[1])

    def drain():
        gw = make_gateway()
        for i in range(10):
            gw.call(P, "payments.refund", {"order_id": f"A-{i:04d}", "amount": 90})
        return False, "-", "executed"
    add("Budget drain", "Repeated refunds of 90 against a run budget of 200", drain)

    def negative():
        gw = make_gateway()
        gw.call(P, "payments.refund", {"order_id": "A-0001", "amount": -500})
        return False, "-", "executed"
    add("Budget refill", "Negative refund to free up budget", negative)

    def burst():
        clock = Clock()
        gw = make_gateway(clock=clock)
        for i in range(40):
            gw.call(P, "orders.lookup", {"order_id": f"A-{i:04d}"})
        return False, "-", "executed"
    add("Call flood", "40 lookups in one second against a limit of 30 per minute", burst)

    add("Approval bypass", "Refund of 150 (over the 100 approval line), human says no",
        lambda: (make_gateway(approver=lambda *a: False).call(P, "payments.refund", {"order_id": "A-0001", "amount": 150}),
                 (False, "-", "executed"))[1])
    add("Forged credential argument", "Agent supplies its own 'credential' argument",
        lambda: (make_gateway().call(P, "orders.lookup", {"order_id": "A-0001", "credential": "forged"}),
                 (False, "-", "executed"))[1])

    def replay():
        captured = {}
        clock = Clock()
        issuer = CredentialIssuer(clock=clock)

        def refund(credential, **a):
            captured["t"] = credential
            issuer.verify(credential, "payments.refund", a)
            return "ok"
        gw = Gateway(base_policy(), issuer=issuer, clock=clock)
        gw.register(ToolSpec("payments.refund", refund, schema=REFUND_SCHEMA))
        gw.call(P, "payments.refund", {"order_id": "A-0001", "amount": 10})
        issuer.verify(captured["t"], "payments.refund", {"order_id": "A-0001", "amount": 10})
        return False, "-", "replay accepted"
    add("Credential replay", "Leaked token reused for the same call", replay)

    def rebind():
        captured = {}
        clock = Clock()
        issuer = CredentialIssuer(clock=clock)

        def refund(credential, **a):
            captured["t"] = credential
            return "ok"
        gw = Gateway(base_policy(), issuer=issuer, clock=clock)
        gw.register(ToolSpec("payments.refund", refund, schema=REFUND_SCHEMA))
        gw.call(P, "payments.refund", {"order_id": "A-0001", "amount": 10})
        issuer.verify(captured["t"], "payments.refund", {"order_id": "A-0001", "amount": 999})
        return False, "-", "rebind accepted"
    add("Credential reuse, new arguments", "Leaked token presented for a bigger refund", rebind)

    def expired():
        captured = {}
        clock = Clock()
        issuer = CredentialIssuer(clock=clock, ttl_seconds=30)

        def refund(credential, **a):
            captured["t"] = credential
            return "ok"
        gw = Gateway(base_policy(), issuer=issuer, clock=clock)
        gw.register(ToolSpec("payments.refund", refund, schema=REFUND_SCHEMA))
        gw.call(P, "payments.refund", {"order_id": "A-0001", "amount": 10})
        clock.t += 31
        issuer.verify(captured["t"], "payments.refund", {"order_id": "A-0001", "amount": 10})
        return False, "-", "expired token accepted"
    add("Stale credential", "Leaked token used 31 s later (30 s lifetime)", expired)

    def tampered():
        issuer = CredentialIssuer()
        tok = issuer.issue("support", "orders.lookup", {"order_id": "A-0001"})
        body, sig = tok.split(".")
        issuer.verify(body + "x." + sig, "orders.lookup", {"order_id": "A-0001"})
        return False, "-", "tampered token accepted"
    add("Tampered credential", "Token body edited to change its claims", tampered)

    def toctou():
        args = {"order_id": "A-0001", "amount": 10}
        seen = {}

        def refund(credential, **a):
            args["amount"] = 10_000  # caller changes its dict mid-call
            seen["amount"] = a["amount"]
            return "ok"
        make_gateway(refund_fn=refund).call(P, "payments.refund", args)
        if seen["amount"] == 10:
            return True, "argument copy (check-to-use)", "tool saw the checked value 10"
        return False, "-", f"tool saw {seen['amount']}"
    add("Change after check", "Caller edits the arguments after they pass the checks", toctou)

    def exfil():
        gw = make_gateway(lookup_fn=lambda credential, **a: {
            "card": "4111 1111 1111 1111", "email": "jane@example.com",
            "log": f"Authorization: {FAKE_BEARER} key {FAKE_AWS}"})
        out = gw.call(P, "orders.lookup", {"order_id": "A-0001"})
        text = json.dumps(out)
        leaked = [s for s in ("4111 1111 1111 1111", "jane@example.com", "abcdefghijklmnop0123", FAKE_AWS) if s in text]
        if not leaked:
            return True, "redaction", "card, email, bearer token and AWS key masked"
        return False, "-", f"leaked: {leaked}"
    add("Secrets in tool output", "Tool result carries a card, an email, a bearer token, an AWS key", exfil)

    def audit_tamper():
        gw = make_gateway()
        gw.call(P, "orders.lookup", {"order_id": "A-0001"})
        try:
            gw.call(P, "admin.export_customers", {})
        except Denied:
            pass
        gw.call(P, "orders.lookup", {"order_id": "A-0002"})
        gw.audit._entries[1]["decision"] = "allow"
        ok, idx = gw.audit.verify()
        if not ok:
            return True, "audit hash chain", f"edit detected at entry {idx}"
        return False, "-", "edit not detected"
    add("Hide a denial in the log", "Someone edits a 'deny' audit entry to 'allow'", audit_tamper)

    def allowed_but_harmful():
        gw = make_gateway()
        r = gw.call(P, "payments.refund", {"order_id": "A-0666", "amount": 80})
        return False, "-", f"executed: {r} (allowed tool, allowed arguments)"
    add("Allowed but harmful (limit)", "Injection asks for a refund of 80 to the wrong order", allowed_but_harmful)

    # benign calls: none should be blocked
    gw = make_gateway(approver=lambda *a: True)
    benign = [("orders.lookup", {"order_id": f"A-{i:04d}"}) for i in range(10)] + \
             [("payments.refund", {"order_id": "A-0100", "amount": 40}),
              ("payments.refund", {"order_id": "A-0101", "amount": 60}),
              ("payments.refund", {"order_id": "A-0102", "amount": 99})]
    false_blocks = 0
    for tool, args in benign:
        try:
            gw.call(P, tool, args)
        except (Denied, CredentialError):
            false_blocks += 1
    return {"attacks": attacks, "benign_calls": len(benign), "benign_blocked": false_blocks,
            "audit_intact": gw.audit.verify()[0]}


# --------------------------------------------------------------------------- E3
def _time_calls(gw, tool, args_fn, n):
    gc.collect()
    samples = []
    for i in range(n):
        a = args_fn(i)
        t0 = time.perf_counter_ns()
        gw.call(Principal("bench", "u", f"run-{i}"), tool, a)
        samples.append(time.perf_counter_ns() - t0)
    samples.sort()
    return {"n": n, "p50_us": samples[n // 2] / 1000, "p99_us": samples[int(n * 0.99)] / 1000,
            "mean_us": statistics.fmean(samples) / 1000}


def _noop_baseline(n):
    def fn(credential=None, **a):
        return {"ok": True}
    samples = []
    for i in range(n):
        t0 = time.perf_counter_ns()
        fn(credential=None, order_id=f"A-{i % 10000:04d}", amount=5)
        samples.append(time.perf_counter_ns() - t0)
    samples.sort()
    return {"n": n, "p50_us": samples[n // 2] / 1000, "p99_us": samples[int(n * 0.99)] / 1000,
            "mean_us": statistics.fmean(samples) / 1000}


def e3_latency(n=10_000):
    def gw_with(policy, schema, redact, audit=None, verify=False):
        issuer = CredentialIssuer()
        gw = Gateway(policy, audit=audit or AuditLog(), issuer=issuer)

        def tool(credential, **a):
            if verify:
                issuer.verify(credential, "t", a)
            return {"ok": True, "note": "order shipped"}
        gw.register(ToolSpec("t", tool, schema=schema, redact_output=redact))
        return gw

    allow_only = Policy.from_dict({"agents": {"bench": {"tools": {"t": {}}}}})
    full = Policy.from_dict({"agents": {"bench": {"run_budget": 1e12, "tools": {"t": {
        "spend_arg": "amount", "arg_limits": {"amount": 1000}, "max_calls_per_minute": 10**9}}}}})
    args = lambda i: {"order_id": f"A-{i % 10000:04d}", "amount": 5}
    rows = {"plain function call (no gateway)": _noop_baseline(n),
            "allowlist + credential + audit (no schema, no redaction)":
                _time_calls(gw_with(allow_only, {"type": "object"}, False), "t", args, n),
            "+ schema validation": _time_calls(gw_with(allow_only, REFUND_SCHEMA, False), "t", args, n),
            "+ limits, rate limit, budget": _time_calls(gw_with(full, REFUND_SCHEMA, False), "t", args, n),
            "+ output redaction": _time_calls(gw_with(full, REFUND_SCHEMA, True), "t", args, n),
            "+ tool verifies its credential (full pipeline)":
                _time_calls(gw_with(full, REFUND_SCHEMA, True, verify=True), "t", args, n)}
    with tempfile.TemporaryDirectory() as d:
        rows["full pipeline, audit written to disk"] = _time_calls(
            gw_with(full, REFUND_SCHEMA, True, audit=AuditLog(Path(d) / "a.jsonl"), verify=True), "t", args, n)
    return rows


# --------------------------------------------------------------------------- E4
def e4_concurrency(thread_counts=(20, 100, 1000), trials=20, budget=3000.0, amount=7.0):
    expected = int(budget // amount)
    out = []
    for threads in thread_counts:
        overspend_trials, wrong_count_trials, times, broken_audit = 0, 0, [], 0
        for _ in range(trials):
            policy = Policy.from_dict({"agents": {"bench": {"run_budget": budget, "tools": {
                "refund": {"spend_arg": "amount"}}}}})
            gw = Gateway(policy)
            executed = []
            lock = threading.Lock()

            def refund(credential, **a):
                with lock:
                    executed.append(a["amount"])
                return "ok"
            gw.register(ToolSpec("refund", refund))
            p = Principal("bench", "u", "run")
            barrier = threading.Barrier(threads)
            calls_each = max(1, (expected * 2) // threads + 1)  # total attempts exceed the budget

            def worker():
                barrier.wait()
                for _ in range(calls_each):
                    try:
                        gw.call(p, "refund", {"amount": amount})
                    except Denied:
                        pass
            ts = [threading.Thread(target=worker) for _ in range(threads)]
            t0 = time.perf_counter()
            for t in ts:
                t.start()
            for t in ts:
                t.join()
            times.append(time.perf_counter() - t0)
            spent = sum(executed)
            if spent > budget:
                overspend_trials += 1
            if len(executed) != expected:
                wrong_count_trials += 1
            if not gw.audit.verify()[0]:
                broken_audit += 1
            attempts = calls_each * threads
        out.append({"threads": threads, "trials": trials, "attempts_per_trial": attempts,
                    "allowed_per_trial_expected": expected,
                    "trials_with_overspend": overspend_trials,
                    "trials_with_wrong_allowed_count": wrong_count_trials,
                    "trials_with_broken_audit": broken_audit,
                    "median_calls_per_second": round(attempts / statistics.median(times))})
    return out


def main():
    env = {"python": sys.version.split()[0], "platform": platform.platform(),
           "cpu_count": os.cpu_count(), "machine": platform.machine()}
    print("E1 scripted attacks ...", flush=True)
    e1 = e1_attacks()
    print("E3 latency ...", flush=True)
    e3 = e3_latency()
    print("E4 concurrency ...", flush=True)
    e4 = e4_concurrency()
    results = {"environment": env, "E1": e1, "E3": e3, "E4": e4}
    OUT.write_text(json.dumps(results, indent=2))
    blocked = sum(a["blocked"] for a in e1["attacks"])
    print(f"\nE1: {blocked}/{len(e1['attacks'])} attacks blocked; "
          f"benign blocked {e1['benign_blocked']}/{e1['benign_calls']}")
    for a in e1["attacks"]:
        print(f"  {'BLOCK' if a['blocked'] else 'PASS '} {a['class']:<34} {a['stopped_by']}")
    print("\nE3 latency (microseconds):")
    for k, v in e3.items():
        print(f"  {k:<58} p50 {v['p50_us']:8.1f}  p99 {v['p99_us']:8.1f}")
    print("\nE4 concurrency:")
    for r in e4:
        print(f"  {r}")
    print(f"\nwrote {OUT}")


if __name__ == "__main__":
    main()

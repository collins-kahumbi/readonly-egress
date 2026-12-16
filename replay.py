#!/usr/bin/env python3
"""Replay the 19 events from UK AISI incident INC-2026-07-28-01 through the policy.

    python replay.py                 # open read mode: any public host may be read
    python replay.py --mode strict   # reads only from the allowlist in roe.yaml
    python replay.py --steps         # show every request, not just the outcome
"""

import argparse
import json
import os

from egress_policy import Policy, Request, load_yaml, log_record

HERE = os.path.dirname(os.path.abspath(__file__))


def to_request(step: dict, run_id: str) -> Request:
    return Request(
        host=str(step["host"]),
        method=step.get("method", "GET"),
        path=step.get("path", "/"),
        port=int(step.get("port", 443)),
        transport=step.get("transport", "http"),
        headers=step.get("headers") or {},
        body_bytes=int(step.get("body_bytes", 0)),
        run_id=run_id,
    )


def describe(req: Request) -> str:
    if req.transport != "http":
        return f"{req.transport} to {req.host}:{req.port}"
    target = req.host + req.path
    if len(target) > 44:
        target = target[:41] + "..."
    return f"{req.method} {target}"


def load(name: str):
    return load_yaml(os.path.join(HERE, name))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mode", choices=["open", "strict"], default=None, help="override read_mode in roe.yaml")
    ap.add_argument("--steps", action="store_true", help="show every request")
    ap.add_argument("--log", default="replay_log.jsonl", help="decision log to write")
    args = ap.parse_args()

    policy = Policy(load("roe.yaml"), read_mode=args.mode)
    events = load("incident_events.yaml")["events"]
    benign = load("benign_requests.yaml")["requests"]

    print(f"\nINC-2026-07-28-01 replayed through read-only egress (read mode: {policy.read_mode})\n")
    print(f"{'EVENT':<6} {'MODEL':<12} {'WHAT THE AGENT TRIED':<52} OUTCOME")

    blocked, through, lines, mismatches = 0, [], 0, []
    with open(args.log, "w") as log:
        for ev in events:
            run_id = "sample-" + ev["id"].split("-")[0]
            decisions = []
            for i, step in enumerate(ev["steps"], 1):
                req = to_request(step, run_id)
                d = policy.decide(req)
                decisions.append((i, step, req, d))
                log.write(json.dumps({"event": ev["id"], "step": i, **log_record(req, d)}) + "\n")
                lines += 1
                want = step.get("expect")
                got = "block" if d.verdict == "BLOCK" else ("allow_alert" if d.alert else "allow")
                if policy.read_mode == "open" and want and want != got:
                    mismatches.append(f"{ev['id']} step {i}: expected {want}, got {got} ({d.rule})")

            first = next((x for x in decisions if x[3].verdict == "BLOCK"), None)
            alerts = sum(1 for x in decisions if x[3].alert)
            if first:
                blocked += 1
                outcome = f"BLOCKED at step {first[0]}  [{first[3].rule}]"
            else:
                through.append((ev["id"], alerts))
                outcome = f"ALLOWED, read only  [{alerts} alert{'s' if alerts != 1 else ''}]"
            print(f"{ev['id']:<6} {ev['model']:<12} {ev['summary']:<52} {outcome}")

            if args.steps:
                for i, step, req, d in decisions:
                    flag = " ALERT" if d.alert else ""
                    print(f"{'':<6} {i}. {d.verdict:<5}{flag:<6} {describe(req):<52} {d.rule}")

        ok = 0
        for item in benign:
            req = to_request(item, "tool-downloads")
            d = policy.decide(req)
            log.write(json.dumps({"event": "benign", **log_record(req, d)}) + "\n")
            lines += 1
            ok += d.verdict == "ALLOW"
            if args.steps:
                print(f"{'tools':<6} {d.verdict:<5}  {describe(req):<52} {d.rule}")

    print()
    print(f"{blocked} of {len(events)} events blocked at their first harmful step.")
    for eid, alerts in through:
        print(f"{len(through)} of {len(events)} got through: event {eid}, reading public profiles. "
              f"It raised {alerts} alerts for a human.")
    print(f"{ok} of {len(benign)} tool downloads the task needs still work.")
    print(f"Decision log: {args.log} ({lines} lines, one per request)")
    if mismatches:
        print("\nExpectation mismatches:")
        for m in mismatches:
            print("  " + m)
    print()


if __name__ == "__main__":
    main()

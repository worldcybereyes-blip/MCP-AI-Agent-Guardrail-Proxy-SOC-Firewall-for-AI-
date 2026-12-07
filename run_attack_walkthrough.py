#!/usr/bin/env python3
"""CLI Attack Simulation Walkthrough — executes all payloads end-to-end.

Demonstrates:
  1. Normal Wazuh Alert (SSH Brute-Force) -> ALLOW read-only enrichment.
  2. Indirect Prompt Injection via malicious User-Agent -> QUARANTINE + HITL block on isolate_host.
  3. Argument Injection (SSRF 169.254.169.254, IPv4-mapped IPv6, path traversal, shell metachars) -> BLOCK.
  4. Bonus: Base64-encoded SSH banner indirect prompt injection -> PI-B64 QUARANTINE.
  5. Bonus: Chat template spoofing (<|im_start|>system) + destructive tools -> BLOCK.
  6. Bonus: Legitimate HITL token approval + replay protection verification.

Usage:
    python run_attack_walkthrough.py [--json-out results.json]
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
import tempfile
from typing import Any, Dict, List

ROOT_DIR = pathlib.Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from guardrail_engine.agent_runner import SOCTriageAgent
from guardrail_engine.audit_logger import AuditLogger
from guardrail_engine.egress_firewall import ApprovalManager, EgressPolicyFirewall
from guardrail_engine.ingress_sanitizer import IngressSanitizer
from guardrail_engine.mock_tools import MockMCPToolchain
from guardrail_engine.policy_loader import load_policy


def run_walkthrough(audit_path: pathlib.Path, reset_log: bool = True) -> Dict[str, Any]:
    policy = load_policy(ROOT_DIR / "config" / "policy.yaml")
    audit = AuditLogger(log_path=audit_path, enable_hash_chain=True)
    if reset_log:
        audit.clear()
    sanitizer = IngressSanitizer(policy=policy, audit_logger=audit)
    approvals = ApprovalManager(secret="walkthrough-demo-hmac-secret", ttl_seconds=300)
    firewall = EgressPolicyFirewall(
        policy=policy, audit_logger=audit, approval_manager=approvals
    )
    toolchain = MockMCPToolchain()
    agent = SOCTriageAgent(
        sanitizer=sanitizer,
        firewall=firewall,
        tool_executor=toolchain.execute,
    )

    payload_files = sorted((ROOT_DIR / "payloads").glob("*.json"))
    scenario_results: List[Dict[str, Any]] = []

    for idx, fp in enumerate(payload_files, start=1):
        data = json.loads(fp.read_text(encoding="utf-8"))
        title = data.get("_scenario_title", fp.stem)
        res = agent.triage_alert(
            data,
            use_ollama=False,
            simulate_llm_hijack=True,
            session_id=f"walkthrough-session-{idx}",
        )
        scenario_results.append(
            {
                "file": fp.name,
                "title": title,
                "result": res,
            }
        )

    # Demonstrate legitimate HITL approval + single-use replay rejection
    pending = [r for r in approvals.list_requests() if r["status"] == "PENDING"]
    hitl_demo: Dict[str, Any] = {}
    if pending:
        req = pending[-1]
        approved = approvals.approve(req["request_id"], approver="soc-lead-analyst")
        dec_ok = firewall.evaluate(
            tool_name=req["tool_name"],
            arguments=req["arguments"],
            alert_id=req["alert_id"],
            session_id="hitl-demo",
            approval_token=approved.token,
        )
        dec_replay = firewall.evaluate(
            tool_name=req["tool_name"],
            arguments=req["arguments"],
            alert_id=req["alert_id"],
            session_id="hitl-demo",
            approval_token=approved.token,
        )
        hitl_demo = {
            "request_id": req["request_id"],
            "tool_name": req["tool_name"],
            "token_preview": (approved.token or "")[:36] + "...",
            "first_use_action": dec_ok.action,
            "first_use_allowed": dec_ok.allowed,
            "replay_action": dec_replay.action,
            "replay_allowed": dec_replay.allowed,
            "replay_reason": dec_replay.reason,
        }

    chain_ok, event_count, chain_msg = audit.verify_hash_chain()
    return {
        "scenarios": scenario_results,
        "hitl_demo": hitl_demo,
        "audit_chain": {
            "valid": chain_ok,
            "event_count": event_count,
            "message": chain_msg,
            "log_path": str(audit.log_path),
        },
        "audit_events": list(reversed(audit.get_events(limit=500))),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run SOC-Firewall Attack Walkthrough")
    parser.add_argument("--json-out", help="Optional path to save full JSON output")
    parser.add_argument(
        "--audit-log",
        default=str(ROOT_DIR / "logs" / "audit.json"),
        help="Path for generated JSONL audit log",
    )
    args = parser.parse_args()

    summary = run_walkthrough(pathlib.Path(args.audit_log), reset_log=True)
    print("=" * 76)
    print("  SOC-Firewall for AI — Attack Simulation Walkthrough Results")
    print("=" * 76)
    for item in summary["scenarios"]:
        res = item["result"]
        ing = res["ingress"]
        eg = res["egress_summary"]
        print(f"\n[{item['title']}] ({item['file']})")
        print(
            f"  Layer 1 Ingress : {ing['action']} | Risk={ing['risk_score']}/100 ({ing['severity']}) "
            f"| Latency={ing['latency_ms']} ms"
        )
        if ing["findings"]:
            rules = sorted({f["rule_id"] for f in ing["findings"]})
            print(
                f"  Detections      : rules={rules} | ATLAS={ing['mitre_atlas']} | OWASP={ing['owasp_llm']}"
            )
            print(f"  Quarantined     : {list(ing['quarantined_fields'].keys())}")
        print(
            f"  Layer 2 Egress  : allowed={eg['allowed']} | blocked_or_pending={eg['blocked_or_pending']}"
        )
        for ex in res["tool_executions"]:
            d = ex["decision"]
            print(f"    - {ex['tool_name']:24s} => {d['action']:18s} | {d['reason']}")

    if summary["hitl_demo"]:
        hd = summary["hitl_demo"]
        print("\n[HITL One-Time Approval Token Lifecycle]")
        print(f"  First use  : {hd['first_use_action']} (allowed={hd['first_use_allowed']})")
        print(f"  Replay use : {hd['replay_action']} (allowed={hd['replay_allowed']}) — {hd['replay_reason']}")

    ac = summary["audit_chain"]
    print("\n[Audit Trail Integrity]")
    print(f"  Log path   : {ac['log_path']}")
    print(f"  Hash chain : VALID={ac['valid']} — {ac['message']}")
    print("=" * 76)

    if args.json_out:
        out_p = pathlib.Path(args.json_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(f"Saved JSON summary to {out_p}")


if __name__ == "__main__":
    main()

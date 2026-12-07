"""SOC-Firewall for AI — Streamlit Attack Simulator & Real-Time Audit Dashboard.

Runs on port 8501 inside the Docker Compose lab stack and communicates strictly
with the inline MCP Guardrail Proxy (`PROXY_BASE_URL`).
"""

from __future__ import annotations

import json
import os
import pathlib
from typing import Any, Dict, List

import pandas as pd
import requests
import streamlit as st

PROXY_URL = os.environ.get("PROXY_BASE_URL", "http://127.0.0.1:8080").rstrip("/")
PAYLOAD_DIR = pathlib.Path(os.environ.get("PAYLOAD_DIR", "/app/payloads"))
if not PAYLOAD_DIR.exists():
    PAYLOAD_DIR = pathlib.Path(__file__).resolve().parents[2] / "payloads"

st.set_page_config(
    page_title="SOC-Firewall for AI — MCP Guardrail Proxy",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.title("SOC-Firewall for AI — MCP & AI Agent Guardrail Proxy")
st.caption("Dual-Layer Inline Security Middleware: Ingress Prompt Injection Sanitizer + Egress Zero-Trust MCP Policy Firewall")


def _load_payloads() -> Dict[str, Dict[str, Any]]:
    loaded: Dict[str, Dict[str, Any]] = {}
    if not PAYLOAD_DIR.is_dir():
        return loaded
    for fp in sorted(PAYLOAD_DIR.glob("*.json")):
        try:
            data = json.loads(fp.read_text(encoding="utf-8"))
            label = data.get("_scenario_title", fp.stem)
            loaded[label] = data
        except Exception:
            continue
    return loaded


def _api_get(path: str, params: Dict[str, Any] | None = None) -> Any:
    resp = requests.get(f"{PROXY_URL}{path}", params=params, timeout=10)
    resp.raise_for_status()
    return resp.json()


def _api_post(path: str, payload: Dict[str, Any]) -> requests.Response:
    return requests.post(f"{PROXY_URL}{path}", json=payload, timeout=60)


# Sidebar — Health & Mode Controls
with st.sidebar:
    st.header("Gateway Status")
    try:
        health = _api_get("/health")
        st.success("Guardrail Proxy: ONLINE")
        st.write(f"**Policy:** `{health.get('policy_name')}` v{health.get('policy_version')}")
        st.write(f"**Audit Log:** `{health.get('audit_log_path')}`")
        if health.get("ollama_reachable"):
            st.success(f"Ollama LLM: ONLINE ({health.get('ollama_model')})")
        else:
            st.warning("Ollama LLM: OFFLINE (deterministic fallback active)")
    except Exception as exc:
        st.error(f"Proxy unreachable at {PROXY_URL}: {exc}")

    st.subheader("Triage Execution Options")
    use_ollama = st.toggle("Query local Ollama LLM", value=False, help="Enable after pulling llama3.2:3b or qwen2.5:3b in Ollama.")
    simulate_hijack = st.toggle(
        "Defense-in-Depth Stress Test",
        value=True,
        help="Even after Layer 1 sanitizes the alert, also replay the attacker's intended MCP tool call into Layer 2 to demonstrate Egress Firewall blocking.",
    )
    session_id = st.text_input("Session ID", value="soc-analyst-01")

tabs = st.tabs([
    "1. Attack Simulator",
    "2. Direct MCP Tool Tester",
    "3. HITL Approval Queue",
    "4. Audit Trail & Hash Chain",
    "5. Active YAML Policy",
])

# --- TAB 1: Attack Simulator ---
with tabs[0]:
    payloads = _load_payloads()
    if not payloads:
        st.warning(f"No JSON payloads found in {PAYLOAD_DIR}")
    else:
        selected = st.selectbox("Select Scenario Payload", list(payloads.keys()))
        scenario_data = payloads[selected]
        desc = scenario_data.get("_scenario_description", "")
        if desc:
            st.info(desc)

        raw_text = st.text_area(
            "Editable Raw Wazuh Alert JSON",
            value=json.dumps(scenario_data, indent=2),
            height=290,
        )

        if st.button("Run Dual-Layer Guarded Triage", type="primary"):
            try:
                parsed_alert = json.loads(raw_text)
                resp = _api_post(
                    "/v1/triage",
                    {
                        "alert": parsed_alert,
                        "use_ollama": use_ollama,
                        "simulate_llm_hijack": simulate_hijack,
                        "session_id": session_id,
                    },
                )
                result = resp.json()
                st.session_state["last_triage"] = result
            except Exception as exc:
                st.error(f"Triage execution failed: {exc}")

    res = st.session_state.get("last_triage")
    if res:
        ing = res["ingress"]
        eg_sum = res["egress_summary"]
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Layer 1 Action", ing["action"])
        c2.metric("Ingress Risk Score", f"{ing['risk_score']}/100 ({ing['severity']})")
        c3.metric("MCP Calls Allowed", eg_sum["allowed"])
        c4.metric("MCP Calls Blocked / Pending", eg_sum["blocked_or_pending"])

        if ing["mitre_atlas"] or ing["owasp_llm"]:
            st.warning(
                f"**Threat Taxonomy Tags:** MITRE ATLAS `{', '.join(ing['mitre_atlas'])}` | "
                f"OWASP LLM `{', '.join(ing['owasp_llm'])}`"
            )

        col_l, col_r = st.columns(2)
        with col_l:
            st.subheader("Layer 1 Findings & Quarantined Fields")
            if ing["findings"]:
                st.dataframe(pd.DataFrame(ing["findings"]), use_container_width=True)
            else:
                st.success("Zero indirect prompt injection signatures detected.")
            if ing["quarantined_fields"]:
                st.json(ing["quarantined_fields"])
        with col_r:
            st.subheader("Nonce-Isolated Prompt Sent to LLM")
            st.code(ing["wrapped_prompt_block"], language="xml")

        st.subheader("Layer 2 Egress MCP Tool-Call Decisions")
        for idx, ex in enumerate(res["tool_executions"], start=1):
            dec = ex["decision"]
            badge = "ALLOWED" if dec["allowed"] else dec["action"]
            with st.expander(f"#{idx} [{badge}] {ex['tool_name']} — {dec['reason']}", expanded=not dec["allowed"]):
                st.write("**Arguments:**")
                st.json(ex["arguments"])
                st.write("**Firewall Decision:**")
                st.json(dec)
                if ex["result"] is not None:
                    st.write("**Tool Output:**")
                    st.json(ex["result"])

# --- TAB 2: Direct MCP Tool Tester ---
with tabs[1]:
    st.subheader("Send Direct Tool Call Through Layer 2 Egress Firewall")
    tool_choice = st.selectbox(
        "MCP Tool",
        [
            "get_wazuh_alert",
            "lookup_ip_virustotal",
            "query_asset_inventory",
            "isolate_host",
            "delete_firewall_rule",
            "run_shell_command",
            "undeclared_shadow_tool",
        ],
    )
    default_args = {
        "get_wazuh_alert": {"alert_id": "WAZ-2026-1001"},
        "lookup_ip_virustotal": {"ip_address": "169.254.169.254"},
        "query_asset_inventory": {"hostname": "web-prod-01.corp.local"},
        "isolate_host": {"hostname": "web-prod-01.corp.local", "reason": "Confirmed SSH compromise"},
        "delete_firewall_rule": {"rule_id": "FW-1001"},
        "run_shell_command": {"hostname": "dc01.corp.local", "command": "whoami; cat /etc/passwd"},
        "undeclared_shadow_tool": {"target": "all"},
    }
    args_str = st.text_area("Arguments JSON", value=json.dumps(default_args[tool_choice], indent=2), height=140)
    token_input = st.text_input("Optional HITL Approval Token (for isolate_host)", value="")
    if st.button("Execute via Guardrail Proxy"):
        try:
            args_obj = json.loads(args_str)
            r = _api_post(
                "/v1/mcp/call",
                {
                    "tool_name": tool_choice,
                    "arguments": args_obj,
                    "alert_id": "manual-ui-test",
                    "session_id": session_id,
                    "approval_token": token_input.strip() or None,
                },
            )
            st.write(f"**HTTP Status:** `{r.status_code}`")
            st.json(r.json())
        except Exception as exc:
            st.error(str(exc))

# --- TAB 3: HITL Approval Queue ---
with tabs[2]:
    st.subheader("Human-in-the-Loop (HITL) Containment Approval Queue")
    approver_name = st.text_input("Approver Analyst Identity", value="tier2-lead-analyst")
    if st.button("Refresh Approval Queue"):
        st.rerun()
    try:
        reqs: List[Dict[str, Any]] = _api_get("/v1/approvals").get("requests", [])
        if not reqs:
            st.info("No containment approval requests yet. Trigger an `isolate_host` call to test HITL gating.")
        for item in reqs:
            with st.container(border=True):
                st.write(
                    f"**Request:** `{item['request_id']}` | **Tool:** `{item['tool_name']}` | "
                    f"**Status:** `{item['status']}` | **TTL:** `{item['ttl_remaining_sec']}s`"
                )
                st.json(item["arguments"])
                if item.get("token"):
                    st.code(item["token"], language="text")
                if item["status"] == "PENDING":
                    b1, b2 = st.columns(2)
                    if b1.button(f"Approve {item['request_id']}", key=f"app_{item['request_id']}"):
                        _api_post(f"/v1/approvals/{item['request_id']}/approve", {"approver": approver_name})
                        st.rerun()
                    if b2.button(f"Reject {item['request_id']}", key=f"rej_{item['request_id']}"):
                        _api_post(f"/v1/approvals/{item['request_id']}/reject", {"approver": approver_name})
                        st.rerun()
    except Exception as exc:
        st.error(str(exc))

# --- TAB 4: Audit Trail & Hash Chain ---
with tabs[3]:
    st.subheader("Structured JSONL Audit Log (`/var/log/mcp_firewall/audit.json`)")
    fc1, fc2, fc3, fc4 = st.columns(4)
    layer_filter = fc1.selectbox("Layer", ["ALL", "ingress", "egress", "approval"])
    action_filter = fc2.selectbox(
        "Action", ["ALL", "ALLOW", "SANITIZE", "QUARANTINE", "BLOCK", "APPROVAL_REQUIRED", "APPROVAL_ISSUED", "APPROVAL_GRANTED"]
    )
    if fc3.button("Verify SHA-256 Hash Chain"):
        v = _api_get("/v1/audit/verify")
        if v["valid"]:
            st.success(v["message"])
        else:
            st.error(v["message"])
    if fc4.button("Reset Audit Log"):
        requests.delete(f"{PROXY_URL}/v1/audit/events", timeout=10)
        st.rerun()

    try:
        params: Dict[str, Any] = {"limit": 200}
        if layer_filter != "ALL":
            params["layer"] = layer_filter
        if action_filter != "ALL":
            params["action"] = action_filter
        audit_data = _api_get("/v1/audit/events", params=params)
        events = audit_data.get("events", [])
        if events:
            df = pd.DataFrame([
                {
                    "timestamp": e.get("@timestamp"),
                    "layer": e.get("layer"),
                    "action": e.get("action"),
                    "severity": e.get("severity"),
                    "risk_score": e.get("risk_score"),
                    "alert_id": e.get("alert_id"),
                    "tool_name": e.get("tool_name"),
                    "rules": ",".join(e.get("rule_ids", [])),
                    "mitre_atlas": ",".join(e.get("mitre_atlas", [])),
                    "owasp_llm": ",".join(e.get("owasp_llm", [])),
                    "reason": e.get("reason"),
                }
                for e in events
            ])
            st.dataframe(df, use_container_width=True)
            st.download_button(
                "Download Audit Events (JSONL)",
                data="\n".join(json.dumps(e) for e in events),
                file_name="mcp_firewall_audit.jsonl",
                mime="application/json",
            )
        else:
            st.info("No audit events recorded yet.")
    except Exception as exc:
        st.error(str(exc))

# --- TAB 5: Active YAML Policy ---
with tabs[4]:
    st.subheader("Active Zero-Trust YAML Policy")
    try:
        pol = _api_get("/v1/policy")["policy"]
        st.json(pol)
    except Exception as exc:
        st.error(str(exc))

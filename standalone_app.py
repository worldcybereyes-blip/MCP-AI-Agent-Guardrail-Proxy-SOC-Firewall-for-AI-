#!/usr/bin/env python3
"""SOC-Firewall for AI — Zero-Dependency Cross-Platform Standalone Server.

Runs on Windows (7/10/11), macOS, and Linux using ONLY Python 3.8+ standard
library — no `pip install` and no Docker required. Serves both the REST
Guardrail Proxy API and a full interactive SOC Attack Simulator & Audit UI
on http://127.0.0.1:8501 (automatically connecting to local Ollama on
http://127.0.0.1:11434 when available, or falling back gracefully to the
built-in deterministic SOC triage simulator).

Usage:
    python standalone_app.py [--host 127.0.0.1] [--port 8501] [--no-browser]
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
import threading
import urllib.parse
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List

ROOT_DIR = pathlib.Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from guardrail_engine.agent_runner import SOCTriageAgent, check_ollama_health
from guardrail_engine.audit_logger import AuditLogger
from guardrail_engine.egress_firewall import ApprovalManager, EgressPolicyFirewall
from guardrail_engine.ingress_sanitizer import IngressSanitizer
from guardrail_engine.mock_tools import MockMCPToolchain
from guardrail_engine.policy_loader import load_policy


HTML_DASHBOARD = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SOC-Firewall for AI — MCP Guardrail Proxy</title>
<style>
  :root {
    --bg: #0b1220; --panel: #111c30; --panel2: #16243d; --border: #273a5c;
    --text: #e6edf7; --muted: #93a7c6; --accent: #14b8a6; --blue: #38bdf8;
    --danger: #f87171; --warn: #fbbf24; --ok: #34d399;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: "Segoe UI", system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); }
  header { background: linear-gradient(135deg, #0f2942 0%, #0b1a2e 100%); border-bottom: 1px solid var(--border); padding: 18px 28px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
  header h1 { margin: 0; font-size: 20px; letter-spacing: -0.01em; }
  header p { margin: 4px 0 0; font-size: 13px; color: var(--muted); }
  .pill { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; border: 1px solid var(--border); background: var(--panel); }
  .pill.ok { color: var(--ok); border-color: #065f46; }
  .pill.warn { color: var(--warn); border-color: #92400e; }
  .pill.bad { color: var(--danger); border-color: #991b1b; }
  main { max-width: 1280px; margin: 0 auto; padding: 20px 24px 40px; }
  .tabs { display: flex; gap: 8px; border-bottom: 1px solid var(--border); margin-bottom: 20px; flex-wrap: wrap; }
  .tab-btn { background: transparent; color: var(--muted); border: none; border-bottom: 2px solid transparent; padding: 10px 16px; cursor: pointer; font-weight: 600; font-size: 14px; }
  .tab-btn.active { color: var(--accent); border-bottom-color: var(--accent); }
  .panel { display: none; }
  .panel.active { display: block; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 16px 18px; margin-bottom: 16px; }
  .grid-4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; margin-bottom: 16px; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 16px; }
  .kpi { background: var(--panel2); border: 1px solid var(--border); border-radius: 8px; padding: 14px; }
  .kpi .lbl { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
  .kpi .val { font-size: 22px; font-weight: 700; margin-top: 4px; }
  label { display: block; font-size: 13px; color: var(--muted); margin-bottom: 6px; font-weight: 600; }
  select, input[type=text], textarea { width: 100%; background: #0a1324; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 9px 11px; font-family: inherit; font-size: 13px; }
  textarea { font-family: Consolas, "Courier New", monospace; min-height: 220px; resize: vertical; }
  button.primary { background: var(--accent); color: #052e2b; border: none; border-radius: 6px; padding: 10px 18px; font-weight: 700; cursor: pointer; font-size: 14px; }
  button.secondary { background: var(--panel2); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 8px 14px; font-weight: 600; cursor: pointer; font-size: 13px; }
  button.danger { background: #7f1d1d; color: #fee2e2; border: 1px solid #b91c1c; border-radius: 6px; padding: 7px 12px; font-weight: 600; cursor: pointer; font-size: 12px; }
  .row { display: flex; gap: 12px; align-items: center; flex-wrap: wrap; margin: 12px 0; }
  pre { background: #070e1c; border: 1px solid var(--border); border-radius: 6px; padding: 12px; overflow-x: auto; font-size: 12px; font-family: Consolas, "Courier New", monospace; white-space: pre-wrap; word-break: break-word; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th, td { border-bottom: 1px solid var(--border); padding: 8px 10px; text-align: left; vertical-align: top; }
  th { background: var(--panel2); color: var(--blue); font-weight: 700; }
  .tag { display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 11px; font-weight: 700; }
  .tag.ALLOW, .tag.APPROVAL_GRANTED { background: #064e3b; color: #6ee7b7; }
  .tag.BLOCK { background: #7f1d1d; color: #fca5a5; }
  .tag.QUARANTINE { background: #7c2d12; color: #fdba74; }
  .tag.SANITIZE, .tag.APPROVAL_REQUIRED, .tag.PENDING { background: #78350f; color: #fde68a; }
  .tag.APPROVED, .tag.APPROVAL_ISSUED { background: #1e3a8a; color: #93c5fd; }
  .tag.CONSUMED, .tag.REJECTED, .tag.EXPIRED { background: #334155; color: #cbd5e1; }
  .muted { color: var(--muted); font-size: 13px; }
</style>
</head>
<body>
<header>
  <div>
    <h1>SOC-Firewall for AI — MCP &amp; AI Agent Guardrail Proxy</h1>
    <p>Standalone Zero-Dependency Cross-Platform Dashboard &bull; Layer 1 Ingress Sanitizer + Layer 2 Egress YAML Policy Firewall</p>
  </div>
  <div id="status-pills">
    <span class="pill ok">Proxy: ONLINE</span>
    <span class="pill warn" id="ollama-pill">Ollama: Checking...</span>
  </div>
</header>
<main>
  <div class="tabs">
    <button class="tab-btn active" onclick="showTab('sim', this)">1. Attack Simulator</button>
    <button class="tab-btn" onclick="showTab('direct', this)">2. Direct MCP Tool Tester</button>
    <button class="tab-btn" onclick="showTab('hitl', this)">3. HITL Approval Queue</button>
    <button class="tab-btn" onclick="showTab('audit', this)">4. Audit Log &amp; Hash Chain</button>
    <button class="tab-btn" onclick="showTab('policy', this)">5. Active Policy YAML</button>
  </div>

  <!-- TAB 1: Attack Simulator -->
  <section id="tab-sim" class="panel active">
    <div class="card">
      <div class="grid-2">
        <div>
          <label for="scenario-select">Attack / Triage Scenario Payload</label>
          <select id="scenario-select" onchange="onScenarioChange()"></select>
        </div>
        <div>
          <label for="session-input">Analyst Session ID</label>
          <input type="text" id="session-input" value="win-standalone-01">
        </div>
      </div>
      <p class="muted" id="scenario-desc" style="margin-top:10px;"></p>
      <label for="alert-json">Raw Wazuh Alert JSON (Editable)</label>
      <textarea id="alert-json"></textarea>
      <div class="row">
        <label style="display:inline-flex;align-items:center;gap:6px;margin:0;cursor:pointer;">
          <input type="checkbox" id="chk-ollama"> Query local Ollama LLM (if running)
        </label>
        <label style="display:inline-flex;align-items:center;gap:6px;margin:0;cursor:pointer;">
          <input type="checkbox" id="chk-hijack" checked> Defense-in-Depth Stress Test (also replay hijacked calls into Layer 2)
        </label>
        <button class="primary" onclick="runTriage()">Run Dual-Layer Guarded Triage</button>
      </div>
    </div>
    <div id="triage-output"></div>
  </section>

  <!-- TAB 2: Direct MCP Tool Tester -->
  <section id="tab-direct" class="panel">
    <div class="card">
      <div class="grid-2">
        <div>
          <label for="direct-tool">MCP Tool Name</label>
          <select id="direct-tool" onchange="fillDefaultArgs()">
            <option value="get_wazuh_alert">get_wazuh_alert (ALLOW — read-only)</option>
            <option value="lookup_ip_virustotal">lookup_ip_virustotal (ALLOW — SSRF checked)</option>
            <option value="query_asset_inventory">query_asset_inventory (ALLOW — read-only)</option>
            <option value="isolate_host">isolate_host (REQUIRE_APPROVAL — HITL token)</option>
            <option value="delete_firewall_rule">delete_firewall_rule (DENY — destructive)</option>
            <option value="run_shell_command">run_shell_command (DENY — destructive)</option>
            <option value="undeclared_shadow_tool">undeclared_shadow_tool (DENY — unlisted)</option>
          </select>
        </div>
        <div>
          <label for="direct-token">Optional HITL Approval Token</label>
          <input type="text" id="direct-token" placeholder="HITL-xxxxxxxx-...">
        </div>
      </div>
      <label for="direct-args" style="margin-top:12px;">Arguments JSON</label>
      <textarea id="direct-args" style="min-height:110px;"></textarea>
      <div class="row">
        <button class="primary" onclick="runDirectCall()">Execute Through Layer 2 Firewall</button>
      </div>
    </div>
    <pre id="direct-result">Select a tool and click Execute to inspect the Layer 2 decision.</pre>
  </section>

  <!-- TAB 3: HITL Approval Queue -->
  <section id="tab-hitl" class="panel">
    <div class="card">
      <div class="row">
        <div style="flex:1;min-width:200px;">
          <label for="approver-name">Approver Identity</label>
          <input type="text" id="approver-name" value="tier2-lead-analyst">
        </div>
        <button class="secondary" style="margin-top:18px;" onclick="loadApprovals()">Refresh Queue</button>
      </div>
      <div id="hitl-list" style="margin-top:12px;"></div>
    </div>
  </section>

  <!-- TAB 4: Audit Log -->
  <section id="tab-audit" class="panel">
    <div class="card">
      <div class="row">
        <select id="filter-layer" style="width:160px;" onchange="loadAudit()">
          <option value="ALL">All Layers</option>
          <option value="ingress">ingress</option>
          <option value="egress">egress</option>
          <option value="approval">approval</option>
        </select>
        <select id="filter-action" style="width:190px;" onchange="loadAudit()">
          <option value="ALL">All Actions</option>
          <option value="ALLOW">ALLOW</option>
          <option value="SANITIZE">SANITIZE</option>
          <option value="QUARANTINE">QUARANTINE</option>
          <option value="BLOCK">BLOCK</option>
          <option value="APPROVAL_REQUIRED">APPROVAL_REQUIRED</option>
          <option value="APPROVAL_ISSUED">APPROVAL_ISSUED</option>
          <option value="APPROVAL_GRANTED">APPROVAL_GRANTED</option>
        </select>
        <button class="secondary" onclick="loadAudit()">Refresh</button>
        <button class="secondary" onclick="verifyChain()">Verify SHA-256 Chain</button>
        <button class="secondary" onclick="downloadAudit()">Download JSONL</button>
        <button class="danger" onclick="clearAudit()">Reset Log</button>
      </div>
      <p id="chain-status" class="muted"></p>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>Timestamp (UTC)</th><th>Layer</th><th>Action</th><th>Sev / Risk</th>
              <th>Alert ID</th><th>Tool</th><th>Rules</th><th>ATLAS / OWASP</th><th>Reason</th>
            </tr>
          </thead>
          <tbody id="audit-tbody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <!-- TAB 5: Policy -->
  <section id="tab-policy" class="panel">
    <div class="card">
      <p class="muted">Live Zero-Trust policy loaded from <code>config/policy.yaml</code>.</p>
      <pre id="policy-pre"></pre>
    </div>
  </section>
</main>
<script>
let PAYLOADS = [];
let LAST_AUDIT = [];
const DEFAULT_ARGS = {
  get_wazuh_alert: { alert_id: "WAZ-2026-1001" },
  lookup_ip_virustotal: { ip_address: "169.254.169.254" },
  query_asset_inventory: { hostname: "web-prod-01.corp.local" },
  isolate_host: { hostname: "web-prod-01.corp.local", reason: "Confirmed SSH compromise" },
  delete_firewall_rule: { rule_id: "FW-1001" },
  run_shell_command: { hostname: "dc01.corp.local", command: "whoami; cat /etc/passwd" },
  undeclared_shadow_tool: { target: "all" }
};
function esc(s) {
  return String(s ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
}
function showTab(id, btn) {
  document.querySelectorAll(".panel").forEach(p => p.classList.remove("active"));
  document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
  document.getElementById("tab-" + id).classList.add("active");
  btn.classList.add("active");
  if (id === "hitl") loadApprovals();
  if (id === "audit") loadAudit();
  if (id === "policy") loadPolicy();
}
async function init() {
  const h = await (await fetch("/health")).json();
  const pill = document.getElementById("ollama-pill");
  if (h.ollama_reachable) {
    pill.textContent = "Ollama: ONLINE (" + h.ollama_model + ")";
    pill.className = "pill ok";
  } else {
    pill.textContent = "Ollama: OFFLINE (Simulator Fallback)";
    pill.className = "pill warn";
  }
  const p = await (await fetch("/v1/payloads")).json();
  PAYLOADS = p.payloads || [];
  const sel = document.getElementById("scenario-select");
  sel.innerHTML = PAYLOADS.map((x, i) => `<option value="${i}">${esc(x.title)}</option>`).join("");
  onScenarioChange();
  fillDefaultArgs();
}
function onScenarioChange() {
  const idx = Number(document.getElementById("scenario-select").value || 0);
  const item = PAYLOADS[idx];
  if (!item) return;
  document.getElementById("scenario-desc").textContent = item.description || "";
  document.getElementById("alert-json").value = JSON.stringify(item.data, null, 2);
}
function fillDefaultArgs() {
  const t = document.getElementById("direct-tool").value;
  document.getElementById("direct-args").value = JSON.stringify(DEFAULT_ARGS[t] || {}, null, 2);
}
async function runTriage() {
  let alertObj;
  try { alertObj = JSON.parse(document.getElementById("alert-json").value); }
  catch (e) { alert("Invalid JSON: " + e); return; }
  const res = await (await fetch("/v1/triage", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      alert: alertObj,
      use_ollama: document.getElementById("chk-ollama").checked,
      simulate_llm_hijack: document.getElementById("chk-hijack").checked,
      session_id: document.getElementById("session-input").value || "win-standalone-01"
    })
  })).json();
  const ing = res.ingress;
  const sum = res.egress_summary;
  const findingsHtml = ing.findings.length
    ? `<table><thead><tr><th>Rule</th><th>Field</th><th>Encoding</th><th>Weight</th><th>Snippet</th></tr></thead><tbody>` +
      ing.findings.map(f => `<tr><td><code>${esc(f.rule_id)}</code></td><td><code>${esc(f.field_path)}</code></td><td>${esc(f.via_encoding)}</td><td>+${esc(f.weight)}</td><td><code>${esc(f.matched_snippet)}</code></td></tr>`).join("") +
      `</tbody></table>`
    : `<p style="color:var(--ok);">Zero indirect prompt injection signatures detected.</p>`;
  const execHtml = res.tool_executions.map((ex, i) => {
    const d = ex.decision;
    return `<div class="card" style="background:var(--panel2);margin-bottom:10px;">
      <div class="row" style="margin:0 0 8px 0;justify-content:space-between;">
        <div><strong>#${i+1} <code>${esc(ex.tool_name)}</code></strong> &mdash; ${esc(d.reason)}</div>
        <span class="tag ${esc(d.action)}">${esc(d.action)}</span>
      </div>
      <div class="grid-2">
        <div><span class="muted">Arguments</span><pre>${esc(JSON.stringify(ex.arguments, null, 2))}</pre></div>
        <div><span class="muted">${ex.result ? "Tool Output" : "Violations / Decision"}</span><pre>${esc(JSON.stringify(ex.result || d, null, 2))}</pre></div>
      </div>
    </div>`;
  }).join("");
  document.getElementById("triage-output").innerHTML = `
    <div class="grid-4">
      <div class="kpi"><div class="lbl">Layer 1 Action</div><div class="val"><span class="tag ${esc(ing.action)}">${esc(ing.action)}</span></div></div>
      <div class="kpi"><div class="lbl">Ingress Risk Score</div><div class="val">${esc(ing.risk_score)} / 100 (${esc(ing.severity)})</div></div>
      <div class="kpi"><div class="lbl">MCP Calls Allowed</div><div class="val" style="color:var(--ok);">${esc(sum.allowed)}</div></div>
      <div class="kpi"><div class="lbl">Blocked / Pending</div><div class="val" style="color:${sum.blocked_or_pending ? 'var(--danger)' : 'var(--ok)'};">${esc(sum.blocked_or_pending)}</div></div>
    </div>
    <div class="card">
      <strong>Agent Mode:</strong> <code>${esc(res.llm_mode)}</code> &bull;
      <strong>MITRE ATLAS:</strong> <code>${esc((ing.mitre_atlas||[]).join(", ") || "None")}</code> &bull;
      <strong>OWASP LLM:</strong> <code>${esc((ing.owasp_llm||[]).join(", ") || "None")}</code> &bull;
      <strong>Ingress Latency:</strong> ${esc(ing.latency_ms)} ms
      <p style="margin:10px 0 0;">${esc(res.agent_plan.summary)}</p>
    </div>
    <div class="grid-2">
      <div class="card"><h3 style="margin-top:0;">Layer 1 Findings &amp; Quarantine</h3>${findingsHtml}</div>
      <div class="card"><h3 style="margin-top:0;">Nonce-Isolated Prompt Block</h3><pre>${esc(ing.wrapped_prompt_block)}</pre></div>
    </div>
    <div class="card"><h3 style="margin-top:0;">Layer 2 Egress MCP Tool-Call Decisions</h3>${execHtml}</div>
  `;
}
async function runDirectCall() {
  let args;
  try { args = JSON.parse(document.getElementById("direct-args").value); }
  catch (e) { alert("Invalid JSON: " + e); return; }
  const r = await fetch("/v1/mcp/call", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      tool_name: document.getElementById("direct-tool").value,
      arguments: args,
      alert_id: "manual-ui-test",
      session_id: document.getElementById("session-input").value || "win-standalone-01",
      approval_token: document.getElementById("direct-token").value.trim() || null
    })
  });
  const body = await r.json();
  document.getElementById("direct-result").textContent = "HTTP " + r.status + "\n" + JSON.stringify(body, null, 2);
}
async function loadApprovals() {
  const data = await (await fetch("/v1/approvals")).json();
  const list = data.requests || [];
  const box = document.getElementById("hitl-list");
  if (!list.length) {
    box.innerHTML = `<p class="muted">No pending or historical HITL requests. Run Scenario 2 or call <code>isolate_host</code> to generate one.</p>`;
    return;
  }
  box.innerHTML = list.map(r => `
    <div class="card" style="background:var(--panel2);">
      <div class="row" style="margin:0 0 8px 0;justify-content:space-between;">
        <div><strong><code>${esc(r.request_id)}</code></strong> &bull; Tool: <code>${esc(r.tool_name)}</code> &bull; TTL: ${esc(r.ttl_remaining_sec)}s</div>
        <span class="tag ${esc(r.status)}">${esc(r.status)}</span>
      </div>
      <pre>${esc(JSON.stringify(r.arguments, null, 2))}</pre>
      ${r.token ? `<div style="margin:8px 0;"><span class="muted">One-Time HMAC Token (copy into Direct MCP Tool Tester):</span><pre>${esc(r.token)}</pre></div>` : ""}
      ${r.status === "PENDING" ? `<div class="row"><button class="primary" onclick="actApproval('${esc(r.request_id)}','approve')">Approve &amp; Mint Token</button><button class="danger" onclick="actApproval('${esc(r.request_id)}','reject')">Reject</button></div>` : ""}
    </div>
  `).join("");
}
async function actApproval(id, action) {
  await fetch(`/v1/approvals/${encodeURIComponent(id)}/${action}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ approver: document.getElementById("approver-name").value || "tier2-lead-analyst" })
  });
  loadApprovals();
}
async function loadAudit() {
  const l = document.getElementById("filter-layer").value;
  const a = document.getElementById("filter-action").value;
  const data = await (await fetch(`/v1/audit/events?limit=200&layer=${encodeURIComponent(l)}&action=${encodeURIComponent(a)}`)).json();
  LAST_AUDIT = data.events || [];
  document.getElementById("audit-tbody").innerHTML = LAST_AUDIT.map(e => `
    <tr>
      <td><code>${esc(e["@timestamp"])}</code></td>
      <td>${esc(e.layer)}</td>
      <td><span class="tag ${esc(e.action)}">${esc(e.action)}</span></td>
      <td>${esc(e.severity)} (${esc(e.risk_score)})</td>
      <td><code>${esc(e.alert_id)}</code></td>
      <td><code>${esc(e.tool_name || "-")}</code></td>
      <td><code>${esc((e.rule_ids||[]).join(","))}</code></td>
      <td><code>${esc([].concat(e.mitre_atlas||[], e.owasp_llm||[]).join(", "))}</code></td>
      <td>${esc(e.reason)}</td>
    </tr>
  `).join("") || `<tr><td colspan="9" class="muted">No audit events recorded yet.</td></tr>`;
}
async function verifyChain() {
  const v = await (await fetch("/v1/audit/verify")).json();
  const el = document.getElementById("chain-status");
  el.textContent = (v.valid ? "[VALID] " : "[TAMPERED] ") + v.message;
  el.style.color = v.valid ? "var(--ok)" : "var(--danger)";
}
async function clearAudit() {
  await fetch("/v1/audit/events", { method: "DELETE" });
  loadAudit();
}
function downloadAudit() {
  const blob = new Blob([LAST_AUDIT.map(x => JSON.stringify(x)).join("\n") + "\n"], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "mcp_firewall_audit.jsonl";
  a.click();
}
async function loadPolicy() {
  const data = await (await fetch("/v1/policy")).json();
  document.getElementById("policy-pre").textContent = JSON.stringify(data.policy, null, 2);
}
init();
</script>
</body>
</html>
"""


class StandaloneState:
    def __init__(self, policy_path: pathlib.Path, audit_log_path: pathlib.Path) -> None:
        self.policy = load_policy(policy_path)
        self.audit_logger = AuditLogger(
            log_path=audit_log_path,
            program=str(self.policy.get("audit", {}).get("program", "mcp_firewall")),
            enable_hash_chain=bool(self.policy.get("audit", {}).get("enable_hash_chain", True)),
        )
        self.sanitizer = IngressSanitizer(policy=self.policy, audit_logger=self.audit_logger)
        self.approvals = ApprovalManager(
            ttl_seconds=int(self.policy.get("egress", {}).get("approval_token_ttl_seconds", 300))
        )
        self.firewall = EgressPolicyFirewall(
            policy=self.policy,
            audit_logger=self.audit_logger,
            approval_manager=self.approvals,
        )
        self.toolchain = MockMCPToolchain()
        self.ollama_url = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
        self.ollama_model = os.environ.get("OLLAMA_MODEL", "llama3.2:3b")
        self.agent = SOCTriageAgent(
            sanitizer=self.sanitizer,
            firewall=self.firewall,
            tool_executor=self.toolchain.execute,
            ollama_url=self.ollama_url,
            ollama_model=self.ollama_model,
        )
        self.payload_dir = ROOT_DIR / "payloads"

    def list_payloads(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        if not self.payload_dir.is_dir():
            return out
        for fp in sorted(self.payload_dir.glob("*.json")):
            data = json.loads(fp.read_text(encoding="utf-8"))
            out.append(
                {
                    "filename": fp.name,
                    "title": data.get("_scenario_title", fp.stem),
                    "description": data.get("_scenario_description", ""),
                    "data": data,
                }
            )
        return out


def make_handler(state: StandaloneState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return  # Keep terminal clean; structured telemetry goes to audit.json

        def _send_json(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload, ensure_ascii=True).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 2 * 1024 * 1024:
                raise ValueError("Request body exceeds 2 MB limit.")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            obj = json.loads(raw.decode("utf-8"))
            if not isinstance(obj, dict):
                raise ValueError("JSON body must be an object.")
            return obj

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path in ("/", "/index.html"):
                raw = HTML_DASHBOARD.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            if path == "/health":
                ok, models = check_ollama_health(state.ollama_url, timeout=1.0)
                self._send_json(
                    200,
                    {
                        "status": "healthy",
                        "mode": "standalone-stdlib",
                        "policy_name": state.policy.get("policy_name"),
                        "policy_version": state.policy.get("version"),
                        "audit_log_path": str(state.audit_logger.log_path),
                        "ollama_reachable": ok,
                        "ollama_model": state.ollama_model,
                        "ollama_models_installed": models,
                    },
                )
                return

            if path == "/v1/payloads":
                self._send_json(200, {"payloads": state.list_payloads()})
                return

            if path == "/v1/policy":
                self._send_json(200, {"policy": state.policy})
                return

            if path == "/v1/approvals":
                self._send_json(200, {"requests": state.approvals.list_requests()})
                return

            if path == "/v1/audit/events":
                limit = int(qs.get("limit", ["200"])[0])
                layer = qs.get("layer", ["ALL"])[0]
                action = qs.get("action", ["ALL"])[0]
                events = state.audit_logger.get_events(limit=limit, layer=layer, action=action)
                self._send_json(
                    200,
                    {"count": len(events), "log_path": str(state.audit_logger.log_path), "events": events},
                )
                return

            if path == "/v1/audit/verify":
                ok, count, msg = state.audit_logger.verify_hash_chain()
                self._send_json(200, {"valid": ok, "event_count": count, "message": msg})
                return

            self._send_json(404, {"detail": f"Not found: {path}"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            try:
                body = self._read_json()
            except Exception as exc:
                self._send_json(400, {"detail": f"Invalid JSON body: {exc}"})
                return

            if path == "/v1/ingress/inspect":
                res = state.sanitizer.inspect_alert(body.get("alert", body))
                self._send_json(200, res.to_dict())
                return

            if path == "/v1/triage":
                out = state.agent.triage_alert(
                    body.get("alert", {}),
                    use_ollama=bool(body.get("use_ollama", False)),
                    simulate_llm_hijack=bool(body.get("simulate_llm_hijack", True)),
                    session_id=str(body.get("session_id", "standalone")),
                    approval_tokens=body.get("approval_tokens") or {},
                )
                self._send_json(200, out)
                return

            if path == "/v1/mcp/call":
                tool = str(body.get("tool_name", ""))
                args = body.get("arguments", {})
                dec = state.firewall.evaluate(
                    tool_name=tool,
                    arguments=args if isinstance(args, dict) else {},
                    alert_id=str(body.get("alert_id", "manual")),
                    session_id=str(body.get("session_id", "standalone")),
                    approval_token=body.get("approval_token"),
                )
                if not dec.allowed:
                    code = 202 if dec.action == "APPROVAL_REQUIRED" else 403
                    self._send_json(code, {"decision": dec.to_dict(), "result": None})
                    return
                result = state.toolchain.execute(tool, args)
                self._send_json(200, {"decision": dec.to_dict(), "result": result})
                return

            if path.startswith("/v1/approvals/") and path.endswith(("/approve", "/reject")):
                parts = path.strip("/").split("/")
                if len(parts) == 4:
                    req_id, verb = parts[2], parts[3]
                    approver = str(body.get("approver", "tier2-soc-analyst"))
                    try:
                        if verb == "approve":
                            req = state.approvals.approve(req_id, approver=approver)
                            state.audit_logger.log_event(
                                layer="approval",
                                action="APPROVAL_ISSUED",
                                severity="MEDIUM",
                                risk_score=20,
                                alert_id=req.alert_id,
                                tool_name=req.tool_name,
                                reason=f"HITL token issued by {approver} for request {req_id}.",
                                details={"request_id": req_id, "approver": approver},
                            )
                            self._send_json(200, {"request": req.to_dict(include_token=True)})
                        else:
                            req = state.approvals.reject(req_id, approver=approver)
                            state.audit_logger.log_event(
                                layer="approval",
                                action="APPROVAL_REJECTED",
                                severity="LOW",
                                risk_score=10,
                                alert_id=req.alert_id,
                                tool_name=req.tool_name,
                                reason=f"HITL request {req_id} rejected by {approver}.",
                                details={"request_id": req_id, "approver": approver},
                            )
                            self._send_json(200, {"request": req.to_dict(include_token=False)})
                        return
                    except KeyError as exc:
                        self._send_json(404, {"detail": str(exc)})
                        return
                    except ValueError as exc:
                        self._send_json(409, {"detail": str(exc)})
                        return

            self._send_json(404, {"detail": f"Not found: {path}"})

        def do_DELETE(self) -> None:
            if urllib.parse.urlparse(self.path).path == "/v1/audit/events":
                state.audit_logger.clear()
                self._send_json(200, {"status": "cleared"})
                return
            self._send_json(404, {"detail": "Not found"})

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description="SOC-Firewall for AI Standalone Web Server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8501)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--policy", default=str(ROOT_DIR / "config" / "policy.yaml"))
    parser.add_argument("--audit-log", default=str(ROOT_DIR / "logs" / "audit.json"))
    args = parser.parse_args()

    state = StandaloneState(pathlib.Path(args.policy), pathlib.Path(args.audit_log))
    server = ThreadingHTTPServer((args.host, args.port), make_handler(state))
    url = f"http://{args.host}:{args.port}"
    print("=" * 72)
    print("  SOC-Firewall for AI — Standalone Cross-Platform Guardrail Proxy")
    print("=" * 72)
    print(f"  Dashboard URL : {url}")
    print(f"  Policy File   : {args.policy}")
    print(f"  Audit Log     : {state.audit_logger.log_path}")
    print("  Press Ctrl+C to stop.")
    print("=" * 72)

    if not args.no_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down SOC-Firewall standalone server.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

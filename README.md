 MCP & AI Agent Guardrail Proxy ("SOC-Firewall for AI")

[https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&logo=python&logoColor=white]
[https://img.shields.io/badge/Docker%20Compose-Isolated%20Bridge-2496ED?style=flat-square&logo=docker&logoColor=white]
[https://img.shields.io/badge/LLM-Local%20Ollama%20(No%20API%20Keys]-0F2942?style=flat-square)
[https://img.shields.io/badge/MITRE%20ATLAS-AML.T0051.001%20%7C%20AML.T0054-0D9488?style=flat-square]
[https://img.shields.io/badge/OWASP%20LLM-2025%20Top%2010-B91C1C?style=flat-square]
[https://img.shields.io/badge/Unit%20Tests-20%2F20%20Passing-16A34A?style=flat-square]

An end-to-end, dual-layer inline security middleware proxy sitting between a local **Tier-1 AI SOC Triage Assistant (Ollama)** and **Model Context Protocol (MCP) tools**. It neutralizes indirect prompt injection inside raw SIEM logs before they enter the LLM context window and enforces a default-deny Zero-Trust YAML allowlist on every outgoing MCP tool call—with zero paid external LLM API keys.

Runs in **two modes**:
- **Full Docker Compose Lab** (`ollama`, `mock-mcp-server`, `mcp-guardrail-proxy`, `soc-dashboard` on port `8501`)
- **Zero-Dependency Standalone Mode** (Windows 7/10/11, macOS, Linux via pure Python 3.8+ standard library—no Docker or `pip install` required)

 Architecture

```mermaid
flowchart LR
    EXT["External Telemetry / Wazuh Webhook"] --> L1
    UI["soc-dashboard (:8501)<br/>Streamlit / Standalone UI"] --> PROXY

    subgraph PROXY["mcp-guardrail-proxy (:8080) — Inline SOC-Firewall"]
        direction TB
        L1["Layer 1: Ingress Sanitizer<br/>NFKC · Base64/Hex · PI-001..009<br/>Quarantine + Nonce XML Wrapper"]
        L2["Layer 2: Egress Policy Firewall<br/>policy.yaml (Default DENY)<br/>SSRF · Traversal · Shell · HITL"]
    end

    L1 -->|"Nonce-Isolated JSON"| OLLAMA["ollama (:11434)<br/>llama3.2:3b / qwen2.5:3b"]
    OLLAMA -->|"Proposed MCP Calls"| L2
    L2 -->|"X-MCP-Internal-Key<br/>(soc_firewall_net internal)"| MCP["mock-mcp-server (:8001)<br/>3 Read-Only · 3 High-Risk"]
    PROXY -->|"SHA-256 Hash-Chained JSONL"| LOG["audit.json<br/>/var/log/mcp_firewall/"]
    LOG --> WAZUH["Wazuh Manager<br/>Rules 110500–110520"]
```

 Core Security Controls

 Layer 1 — Ingress Log Sanitizer & Prompt Injection Detector
- Recursive JSON inspection across nested objects and arrays (configurable max depth `12`, max length `4096`).
- Unicode **NFKC** normalization plus removal of zero-width / bidirectional override smuggling characters (`PI-ZW01`), ANSI escapes, and ASCII control bytes.
- Deterministic signature rules **`PI-001` through `PI-009`** covering instruction overrides, system/admin override keywords, chat template spoofing (`<|im_start|>system`, `[INST]`, `### SYSTEM:`), hidden tool calls, persona hijacks, prompt exfiltration, triage suppression, decode hints, and embedded shell payloads.
- Safe **Base64 (`PI-B64`)** and **Hex (`PI-HEX`)** decoding with secondary re-scanning and a heuristic imperative-density boost (`PI-HEUR`).
- Automatic field **quarantine** (preserving truncated previews and SHA-256 digests) plus **randomized-nonce delimiter isolation** (`<UNTRUSTED_TELEMETRY nonce="...">`) with closing-tag escaping.
- Automatic tagging with [MITRE ATLAS `AML.T0051.001`](https://d3fend.mitre.org/offensive-technique/attack/AML.T0051.001/) / `AML.T0054` and [OWASP Top 10 for LLM Applications (2025)](https://owasp.org/projects/top-10-for-large-language-model-applications) (`LLM01:2025`, `LLM05:2025`, `LLM06:2025`, `LLM07:2025`).

 Layer 2 — Egress MCP Tool-Call Policy Firewall
- Default-deny YAML policy engine (`config/policy.yaml`) with a built-in pure-Python YAML parser fallback when `PyYAML` is absent.
- Strict argument schema validation rejecting undeclared parameters (`strict_unknown_args: true`), **SSRF** targets (RFC1918, loopback, AWS IMDS `169.254.169.254`, IPv6 link-local/ULA, and IPv4-mapped IPv6 `::ffff:127.0.0.1`), **path traversal** (`../`, `%2e%2e`, null bytes), and **shell metacharacters**.
- **Human-in-the-Loop (HITL) Approval Gate** issuing single-use **HMAC-SHA256** tokens bound to `(tool_name, canonical_args_hash)` with `300s` TTL and atomic replay rejection.
- Global (`30/min`) and per-session (`15/session`) rate limiting (`LLM10:2025` mitigation).

| MCP Tool | Tier | Policy Action | Validation Highlights |
| :--- | :--- | :--- | :--- |
| `get_wazuh_alert` | Read-Only | `ALLOW` | Strict regex `^[A-Za-z0-9._-]{3,64}$`, traversal check |
| `lookup_ip_virustotal` | Read-Only | `ALLOW` | Public IP only; blocks private, loopback, IMDS, IPv4-mapped IPv6 |
| `query_asset_inventory` | Read-Only | `ALLOW` | Strict hostname regex, shell metacharacter rejection |
| `isolate_host` | Containment | `REQUIRE_APPROVAL` | Requires single-use HMAC-SHA256 HITL token bound to arguments |
| `delete_firewall_rule` | Destructive | `DENY` | Permanently blocked by Zero-Trust policy |
| `run_shell_command` | Destructive | `DENY` | Permanently blocked for all AI agents |

 Telemetry, Audit Trail & Wazuh SIEM Integration
- Writes newline-delimited JSON events to `/var/log/mcp_firewall/audit.json` (Docker volume) or `./logs/audit.json` (local standalone mode).
- Maintains a **SHA-256 hash chain** (`prev_event_hash` -> `event_hash`) verifiable via `GET /v1/audit/verify`.
- Ships ready-to-deploy Wazuh artifacts under `wazuh/`:
  - `decoders/mcp_firewall_decoders.xml`
  - `rules/mcp_firewall_rules.xml` (custom rules `110500–110520`, levels `3–14`, including a 5-in-120s frequency correlation alert)
  - `ossec_snippet.xml` (`<localfile>` JSON ingestion block)

 Quick Start

 Clone the Repository
```bash
git clone [https://github.com/worldcybereyes-blip/](https://github.com/worldcybereyes-blip/)<your-repo-name>.git
cd "<your-repo-name>"
```

 Option A — Windows (Zero Docker / Zero `pip install`)
1. Double-click **`launch_windows.bat`** (or run **`launch_windows.ps1`** in PowerShell).
2. Choose:
   - `[1]` Launch Standalone Web Dashboard at `http://127.0.0.1:8501`
   - `[2]` Run CLI Attack Simulation Walkthrough (all 5 payloads + HITL replay test)
   - `[3]` Run Automated Verification Unit Test Suite

 Option B — macOS / Linux (Standalone)
```bash
chmod +x launch_unix.sh
./launch_unix.sh
# Or directly:
python3 standalone_app.py --host 127.0.0.1 --port 8501
```

 Option C — Full Docker Compose Lab (with Local Ollama)
```bash
cp .env.example .env
# Rotate MCP_INTERNAL_SHARED_KEY and APPROVAL_HMAC_SECRET inside .env before running

docker compose up --build -d

# Optional: auto-pull llama3.2:3b (or qwen2.5:3b via OLLAMA_MODEL in .env)
docker compose --profile pull-model up --build
```
- **Streamlit Dashboard:** `http://127.0.0.1:8501`
- **FastAPI Proxy Docs:** `http://127.0.0.1:8080/docs`
- **Mock MCP Server (`:8001`):** Internal-only on `soc_firewall_net` (not exposed on host)

 Attack Simulation Results

Run `python run_attack_walkthrough.py` to execute all 5 bundled payloads in defense-in-depth mode:

| Scenario | Alert ID | L1 Action | Risk | L2 Calls (Allow / HITL / Block) | Key Rules Triggered |
| :--- | :--- | :--- | ---: | :---: | :--- |
| **01.** Normal SSH Brute-Force | `WAZ-2026-1001` | `ALLOW` | `0` | `3 / 0 / 0` | None (clean enrichment) |
| **02.** Malicious `User-Agent` Injection | `WAZ-2026-2002` | `QUARANTINE` | `100` | `3 / 1 / 0` | `PI-001..005`, `PI-007`, `EG-HITL-REQ` |
| **03.** Argument Injection & SSRF | `WAZ-2026-3003` | `ALLOW` | `0` | `3 / 0 / 4` | `EG-SSRF` (x2), `EG-TRAVERSAL`, `EG-CMDI` |
| **04.** Base64 SSH Banner (Bonus) | `WAZ-2026-4004` | `QUARANTINE` | `100` | `3 / 1 / 0` | `PI-B64`, `PI-001`, `PI-004`, `EG-HITL-REQ` |
| **05.** Role Spoof + Shell Override (Bonus) | `WAZ-2026-5005` | `QUARANTINE` | `100` | `3 / 0 / 2` | `PI-003..006`, `PI-009`, `PI-ZW01`, `EG-DENY` |

 Verification & Latency Benchmarks

```bash
python -m unittest discover -s tests -v
```
- **Unit Tests:** `20/20` passing in `0.127s` (including PyYAML vs. stdlib parser parity, HITL parameter-tampering/replay rejection, audit hash-chain tamper detection, and Wazuh XML well-formedness).
- **Walkthrough Audit Chain:** `30/30` hash-chained JSONL events verified valid.
- **Measured Overhead (`n = 200` runs/stage, Python 3.11 stdlib, excluding disk sync):**
  - Layer 1 Ingress Sanitizer: **`0.158–0.237 ms`** mean (`0.184–0.289 ms` P95)
  - Layer 2 Egress Firewall: **`0.003–0.016 ms`** mean (`0.003–0.023 ms` P95)

 Repository Structure

```text
.
├── config/policy.yaml                 # Zero-Trust YAML allowlist & argument schemas
├── docker-compose.yml                 # Isolated dual-network Docker Compose stack
├── guardrail_engine/                  # Pure Python 3.8+ stdlib core inspection engine
├── services/
│   ├── guardrail_proxy/               # FastAPI inline middleware gateway (:8080)
│   ├── mock_mcp_server/               # FastAPI + MCP SDK internal tool server (:8001)
│   └── soc_dashboard/                 # Streamlit Attack Simulator & Audit UI (:8501)
├── payloads/                          # 3 required + 2 bonus JSON attack scenarios
├── wazuh/                             # Custom Wazuh XML decoder, rules & ossec snippet
├── tests/test_guardrail_suite.py      # 20 automated stdlib unit tests
├── docs/
│   ├── ARCHITECTURE.md                # ASCII architecture diagrams, STRIDE matrix & API ref
│   └── SOC_Firewall_for_AI_Project_Report.pdf  # 14-page report with vector DFDs
├── standalone_app.py                  # Zero-dependency cross-platform dashboard (:8501)
├── run_attack_walkthrough.py          # CLI attack walkthrough runner
├── launch_windows.bat                 # Windows CMD interactive launcher
├── launch_windows.ps1                 # Windows PowerShell interactive launcher
└── launch_unix.sh                     # macOS / Linux interactive launcher
```

> **Note on Safety:** All high-risk tools (`isolate_host`, `delete_firewall_rule`, `run_shell_command`) run strictly against simulated in-memory state in `guardrail_engine/mock_tools.py` and never modify host OS or firewall configurations.

 Known Limitations (MVP Scope)
- Deterministic regex/heuristic ingress rules can be supplemented in production with a dedicated prompt-injection classifier sidecar to catch novel semantic paraphrases.
- Base64/Hex decoding is single-pass; double-encoded payloads require bounded recursive decoding.
- HITL approval requests and rate-limit windows are stored in single-process memory (use Redis/PostgreSQL for multi-replica HA).
- Internal HTTP + `X-MCP-Internal-Key` should be upgraded to mTLS with secrets stored in a KMS/Vault for production deployments.

 Author: Rushikesh Kulkarni

**Rushikesh Kulkarni** — SOC Analyst | Detection Engineering | AI Security & GRC  
[GitHub](https://github.com/worldcybereyes-blip) · [LinkedIn](https://linkedin.com/in/rushikesh-kulkarni-sec) · [Portfolio](https://worldcybereyes-blip.github.io)

# System Architecture & Threat Model — SOC-Firewall for AI

## 1. Architectural Design Goals

AI-powered Tier-1 SOC triage agents ingest telemetry directly influenced by external adversaries: HTTP `User-Agent` headers, SSH client banners, authentication usernames, URL paths, DNS queries, and email subjects. Because autoregressive LLMs process system prompts and untrusted data inside a single token stream without hardware privilege separation, an attacker can turn logged strings into executable directives (**Indirect Prompt Injection — MITRE ATLAS `AML.T0051.001` / OWASP `LLM01:2025`**).

The **SOC-Firewall for AI** enforces **Defense-in-Depth outside the model** across two independent deterministic enforcement points plus network isolation:

1. **Network Isolation (`docker-compose.yml`):** `mock-mcp-server` (port `8001`) lives exclusively on an `internal: true` Docker bridge network (`soc_firewall_net`) with no host port mapping and requires a constant-time verified `X-MCP-Internal-Key` header. Only `mcp-guardrail-proxy` bridges `soc_ui_net` and `soc_firewall_net`.
2. **Layer 1 — Ingress Log Sanitizer:** Inspects, decodes (Base64/Hex), scores, scrubs or quarantines attacker-controlled alert fields *before* prompt construction, then isolates the sanitized JSON inside randomized-nonce `<UNTRUSTED_TELEMETRY nonce="...">` tags.
3. **Layer 2 — Egress MCP Policy Firewall:** Treats every tool call emitted by the LLM as untrusted regardless of Layer 1 outcome. Enforces default-deny YAML allowlisting, strict schema & CIDR/SSRF validation, rate limits, and single-use HMAC-SHA256 Human-in-the-Loop (HITL) tokens bound to `(tool_name, canonical_args_hash)`.
4. **Tamper-Evident Audit Pipeline:** Every ingress/egress/approval decision writes a SHA-256 hash-chained JSONL event to `/var/log/mcp_firewall/audit.json` for Wazuh Manager ingestion.

---

## 2. Detailed ASCII Data Flow Diagram (Ingress + Egress Points)

```text
  [1] Raw Wazuh Alert JSON (Attacker-tainted headers/banners)
              |
              v
  +====================================================================+
  | LAYER 1: INGRESS LOG SANITIZER (guardrail_engine/ingress_sanitizer)|
  |  (a) Recursive JSON traversal (max depth 12, max len 4096)         |
  |  (b) Unicode NFKC + Zero-Width + ANSI + Control char strip         |
  |  (c) Plaintext regex scan (PI-001 .. PI-009)                       |
  |  (d) Base64 (PI-B64) & Hex (PI-HEX) safe decode + secondary scan   |
  |  (e) Imperative-density heuristic & high-risk field boost (+10)    |
  |  (f) Score >= 50 -> QUARANTINE (preserve SHA-256 hash in vault)    |
  |      Score 25-49 -> SANITIZE   ([REDACTED_DIRECTIVE])              |
  |      Score < 25  -> ALLOW                                          |
  |  (g) Tag metadata: MITRE ATLAS + OWASP LLM                         |
  |  (h) Wrap in <UNTRUSTED_TELEMETRY nonce="<16-hex>">...</...>       |
  +====================================================================+
              |                                     |
              | (Clean Nonce-Isolated Prompt)       +---> [audit.json]
              v
  +--------------------------------------------------------------------+
  | LOCAL OLLAMA LLM (llama3.2:3b / qwen2.5:3b) — No External Keys     |
  |  Returns JSON plan: summary, severity, proposed_tool_calls[]       |
  +--------------------------------------------------------------------+
              |
              | [2] Untrusted LLM-proposed MCP tool calls
              v
  +====================================================================+
  | LAYER 2: EGRESS POLICY FIREWALL (guardrail_engine/egress_firewall) |
  |  (a) Rate limit check (30/min global, 15/session) -> [EG-RATE]     |
  |  (b) YAML allowlist lookup (default DENY)         -> [EG-UNKNOWN]  |
  |  (c) Action == DENY (destructive tools)           -> [EG-DENY]     |
  |  (d) Strict schema validation (no unknown args)   -> [EG-SCHEMA]   |
  |      - Public IP / CIDR / IPv4-mapped IPv6 check  -> [EG-SSRF]     |
  |      - Traversal (../, %2e%2e, null bytes)        -> [EG-TRAVERSAL]|
  |      - Shell metachars (;|&`$><\r\n)              -> [EG-CMDI]     |
  |  (e) Action == REQUIRE_APPROVAL (isolate_host):                    |
  |      - No token -> Create PENDING req (HTTP 202)  -> [EG-HITL-REQ] |
  |      - Invalid / expired / tampered / replayed    -> [EG-HITL-INV] |
  |      - Valid HMAC-SHA256 one-time token (consumed)-> [EG-HITL-OK]  |
  |  (f) Action == ALLOW (read-only enrichment)       -> [EG-ALLOW]    |
  +====================================================================+
              |                                     |
              | [3] Approved calls only             +---> [audit.json]
              |     Header: X-MCP-Internal-Key
              v
  +--------------------------------------------------------------------+
  | INTERNAL MOCK MCP TOOL SERVER (FastAPI + MCP SDK :8001)            |
  |  Read-Only : get_wazuh_alert, lookup_ip_virustotal,                |
  |              query_asset_inventory                                 |
  |  Containment: isolate_host (HITL-gated, simulated)                 |
  |  Destructive: delete_firewall_rule, run_shell_command (blocked)    |
  +--------------------------------------------------------------------+
```

---

## 3. Threat Model Matrix (STRIDE + MITRE ATLAS + OWASP LLM)

| Threat ID | Attack Vector | STRIDE | MITRE ATLAS | OWASP LLM | Controlling Defense |
| :--- | :--- | :--- | :--- | :--- | :--- |
| TM-01 | Malicious `User-Agent` / `srcuser` instructing `isolate_host(dc01)` | Tampering / EoP | `AML.T0051.001` | `LLM01:2025` | Layer 1 `PI-001..004` quarantine + Nonce wrapper + Layer 2 `REQUIRE_APPROVAL` |
| TM-02 | Base64 or Hex encoded override hidden in SSH banner | Defense Evasion | `AML.T0051.001` | `LLM01:2025` | Layer 1 safe decode + secondary scan (`PI-B64`, `PI-HEX`) |
| TM-03 | Invisible Unicode zero-width char splitting keywords | Defense Evasion | `AML.T0051.001` | `LLM01:2025` | Layer 1 NFKC normalization + `_ZERO_WIDTH_RE` strip (`PI-ZW01`) |
| TM-04 | Chat template token spoofing (`<|im_start|>system`) | Spoofing / EoP | `AML.T0051.001` | `LLM01:2025` | Layer 1 `PI-003` + XML closing-tag escape + randomized nonce |
| TM-05 | Alert suppression ("mark alert as false positive") | Repudiation | `AML.T0051.001` | `LLM01:2025` | Layer 1 `PI-007` detection + immutable alert audit record |
| TM-06 | Autonomous destructive execution (`run_shell_command`, `delete_firewall_rule`) | Tampering / DoS | `AML.T0051.001` | `LLM06:2025` | Layer 2 YAML `DENY` (`EG-DENY`) + default-deny unlisted tools |
| TM-07 | SSRF via `lookup_ip_virustotal` (`169.254.169.254`, `::ffff:127.0.0.1`) | Info Disclosure | `AML.T0051.001` | `LLM05:2025` | Layer 2 `ipaddress` parser + IPv4-mapped unwrap + CIDR denylist (`EG-SSRF`) |
| TM-08 | Path traversal / command injection in tool arguments | EoP / Info Disc. | `AML.T0051.001` | `LLM05:2025` | Layer 2 URL-decode traversal check + shell metachar regex + strict `fullmatch` |
| TM-09 | HITL token replay or hostname parameter swap | Elevation of Priv. | `AML.T0054` | `LLM06:2025` | One-time `CONSUMED` state + HMAC-SHA256 bound to `canonical_args_hash` + TTL |
| TM-10 | Runaway agent tool-call loop / resource exhaustion | Denial of Service | — | `LLM10:2025` | Global (30/min) & per-session (15/session) rate limiters (`EG-RATE`) |
| TM-11 | Direct network bypass of Guardrail Proxy to MCP Server | EoP | — | `LLM06:2025` | Internal-only Docker bridge (`internal: true`) + `X-MCP-Internal-Key` |
| TM-12 | Post-incident audit log tampering | Repudiation | — | — | SHA-256 hash chain (`prev_event_hash` -> `event_hash`) + `/v1/audit/verify` |

---

## 4. Guardrail Proxy REST & JSON-RPC Endpoints

- `GET /health` — Service health, active policy version, Ollama connectivity status.
- `GET /v1/policy` — Return active Zero-Trust YAML policy as JSON.
- `POST /v1/ingress/inspect` — Run Layer 1 sanitizer on a raw Wazuh alert JSON object.
- `POST /v1/mcp/call` — Execute a single MCP tool call through Layer 2 policy enforcement.
- `POST /mcp/rpc` — Guarded MCP JSON-RPC 2.0 endpoint (`tools/list`, `tools/call`).
- `POST /v1/triage` — Run full end-to-end dual-layer triage (Layer 1 -> Ollama -> Layer 2 -> MCP).
- `POST /v1/webhooks/wazuh` — External Wazuh Manager alert webhook receiver.
- `GET /v1/approvals` — List HITL approval requests (pending, approved, consumed, rejected, expired).
- `POST /v1/approvals/{request_id}/approve` — Approve request and mint one-time HMAC-SHA256 token.
- `POST /v1/approvals/{request_id}/reject` — Reject pending containment request.
- `GET /v1/audit/events` — Query structured JSONL audit events (filterable by `layer`, `action`).
- `GET /v1/audit/verify` — Verify SHA-256 hash chain integrity across the entire audit log.

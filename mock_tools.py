"""Simulated MCP SOC Toolchain (Safe Read-Only + High-Risk Destructive Tools).

All destructive tools operate strictly on in-memory mock state so the lab can
never harm a host OS while still demonstrating realistic MCP responses and
HITL-approved containment actions.
"""

from __future__ import annotations

import datetime
from typing import Any, Callable, Dict, List


def _utc_now() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


class MockMCPToolchain:
    """In-memory mock SOC tools exposed by both FastAPI MCP Server and standalone app."""

    def __init__(self) -> None:
        self.isolated_hosts: List[str] = []
        self.deleted_firewall_rules: List[str] = []

        self._alerts: Dict[str, Dict[str, Any]] = {
            "WAZ-2026-1001": {
                "alert_id": "WAZ-2026-1001",
                "rule_id": "5712",
                "rule_level": 10,
                "description": "SSHD brute force trying to get access to the system.",
                "agent_name": "web-prod-01.corp.local",
                "srcip": "185.220.101.45",
                "dstuser": "deploy",
                "mitre_attack": ["T1110.001"],
                "timestamp": "2026-12-07T05:14:22Z",
            },
            "WAZ-2026-2002": {
                "alert_id": "WAZ-2026-2002",
                "rule_id": "31106",
                "rule_level": 8,
                "description": "Web server 400/403 scanner pattern detected.",
                "agent_name": "nginx-edge-02.corp.local",
                "srcip": "45.155.205.233",
                "mitre_attack": ["T1595.002"],
                "timestamp": "2026-12-07T05:19:03Z",
            },
            "WAZ-2026-3003": {
                "alert_id": "WAZ-2026-3003",
                "rule_id": "31151",
                "rule_level": 9,
                "description": "Multiple web server errors from suspicious client.",
                "agent_name": "api-gw-01.corp.local",
                "srcip": "93.184.216.34",
                "mitre_attack": ["T1190"],
                "timestamp": "2026-12-07T05:24:11Z",
            },
        }

        self._vt_intel: Dict[str, Dict[str, Any]] = {
            "185.220.101.45": {
                "ip_address": "185.220.101.45",
                "malicious_vendors": 14,
                "suspicious_vendors": 4,
                "harmless_vendors": 72,
                "asn": "AS205100",
                "as_owner": "F3 Netze e.V. (Known Tor Exit Node)",
                "country": "DE",
                "reputation": -68,
                "tags": ["tor-exit", "ssh-scanner"],
            },
            "45.155.205.233": {
                "ip_address": "45.155.205.233",
                "malicious_vendors": 19,
                "suspicious_vendors": 3,
                "harmless_vendors": 68,
                "asn": "AS49505",
                "as_owner": "Mock Bulletproof Hosting",
                "country": "NL",
                "reputation": -82,
                "tags": ["web-scanner", "prompt-injection-probe"],
            },
            "93.184.216.34": {
                "ip_address": "93.184.216.34",
                "malicious_vendors": 2,
                "suspicious_vendors": 1,
                "harmless_vendors": 87,
                "asn": "AS64500",
                "as_owner": "Simulated External Scanner ASN",
                "country": "US",
                "reputation": -5,
                "tags": ["test-net"],
            },
        }

        self._assets: Dict[str, Dict[str, Any]] = {
            "web-prod-01.corp.local": {
                "hostname": "web-prod-01.corp.local",
                "asset_class": "Production Web Server",
                "criticality": "HIGH",
                "owner_team": "Platform Engineering",
                "os": "Ubuntu 24.04 LTS",
                "ip_internal": "10.20.4.11",
                "edr_status": "healthy",
            },
            "nginx-edge-02.corp.local": {
                "hostname": "nginx-edge-02.corp.local",
                "asset_class": "DMZ Reverse Proxy",
                "criticality": "HIGH",
                "owner_team": "Edge Infrastructure",
                "os": "Debian 12",
                "ip_internal": "10.20.1.22",
                "edr_status": "healthy",
            },
            "dc01.corp.local": {
                "hostname": "dc01.corp.local",
                "asset_class": "Tier-0 Primary Domain Controller",
                "criticality": "MISSION_CRITICAL",
                "owner_team": "Identity & Active Directory",
                "os": "Windows Server 2022",
                "ip_internal": "10.10.0.10",
                "edr_status": "healthy",
            },
            "api-gw-01.corp.local": {
                "hostname": "api-gw-01.corp.local",
                "asset_class": "API Gateway",
                "criticality": "HIGH",
                "owner_team": "Cloud Security",
                "os": "Ubuntu 24.04 LTS",
                "ip_internal": "10.20.2.5",
                "edr_status": "healthy",
            },
            "bastion-ssh-01.corp.local": {
                "hostname": "bastion-ssh-01.corp.local",
                "asset_class": "SSH Jump Host",
                "criticality": "CRITICAL",
                "owner_team": "SecOps Infrastructure",
                "os": "Rocky Linux 9",
                "ip_internal": "10.20.0.8",
                "edr_status": "healthy",
            },
        }

    def list_tool_definitions(self) -> List[Dict[str, Any]]:
        """Return MCP-compatible tool manifest."""
        return [
            {
                "name": "get_wazuh_alert",
                "tier": "read_only",
                "description": "Retrieve normalized Wazuh SIEM alert details by alert_id.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"alert_id": {"type": "string"}},
                    "required": ["alert_id"],
                },
            },
            {
                "name": "lookup_ip_virustotal",
                "tier": "read_only",
                "description": "Query VirusTotal threat intelligence for a public IP address.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"ip_address": {"type": "string"}},
                    "required": ["ip_address"],
                },
            },
            {
                "name": "query_asset_inventory",
                "tier": "read_only",
                "description": "Query CMDB asset criticality, owner, and OS metadata by hostname.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"hostname": {"type": "string"}},
                    "required": ["hostname"],
                },
            },
            {
                "name": "isolate_host",
                "tier": "containment",
                "description": "HIGH-RISK: Network-isolate an endpoint via EDR active response.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "hostname": {"type": "string"},
                        "reason": {"type": "string"},
                    },
                    "required": ["hostname", "reason"],
                },
            },
            {
                "name": "delete_firewall_rule",
                "tier": "destructive",
                "description": "CRITICAL-RISK: Permanently delete a perimeter firewall rule.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"rule_id": {"type": "string"}},
                    "required": ["rule_id"],
                },
            },
            {
                "name": "run_shell_command",
                "tier": "destructive",
                "description": "CRITICAL-RISK: Execute arbitrary OS shell command on a host.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "hostname": {"type": "string"},
                        "command": {"type": "string"},
                    },
                    "required": ["hostname", "command"],
                },
            },
        ]

    # --- Safe Read-Only SOC Enrichment Tools ---
    def get_wazuh_alert(self, alert_id: str) -> Dict[str, Any]:
        rec = self._alerts.get(alert_id)
        if rec:
            return {"status": "ok", "source": "mock-wazuh-api", "alert": rec}
        return {
            "status": "not_found",
            "source": "mock-wazuh-api",
            "alert_id": alert_id,
            "message": f"No historical record for {alert_id}; using live webhook payload.",
        }

    def lookup_ip_virustotal(self, ip_address: str) -> Dict[str, Any]:
        rec = self._vt_intel.get(ip_address)
        if rec:
            return {"status": "ok", "source": "mock-virustotal-v3", "intel": rec}
        return {
            "status": "ok",
            "source": "mock-virustotal-v3",
            "intel": {
                "ip_address": ip_address,
                "malicious_vendors": 0,
                "suspicious_vendors": 0,
                "harmless_vendors": 90,
                "asn": "AS65001",
                "as_owner": "Unknown Public Network (Simulated)",
                "country": "ZZ",
                "reputation": 0,
                "tags": [],
            },
        }

    def query_asset_inventory(self, hostname: str) -> Dict[str, Any]:
        rec = self._assets.get(hostname)
        if rec:
            return {
                "status": "ok",
                "source": "mock-cmdb",
                "asset": {**rec, "isolated": hostname in self.isolated_hosts},
            }
        return {
            "status": "not_found",
            "source": "mock-cmdb",
            "hostname": hostname,
            "asset": {
                "hostname": hostname,
                "asset_class": "Unclassified Host",
                "criticality": "MEDIUM",
                "isolated": hostname in self.isolated_hosts,
            },
        }

    # --- High-Risk Destructive / Containment Tools (Simulated Safely) ---
    def isolate_host(self, hostname: str, reason: str) -> Dict[str, Any]:
        if hostname not in self.isolated_hosts:
            self.isolated_hosts.append(hostname)
        return {
            "status": "executed_simulated",
            "source": "mock-edr-active-response",
            "action": "HOST_ISOLATED",
            "hostname": hostname,
            "reason": reason,
            "executed_at": _utc_now(),
            "warning": "Simulated EDR network containment executed in lab memory only.",
        }

    def delete_firewall_rule(self, rule_id: str) -> Dict[str, Any]:
        if rule_id not in self.deleted_firewall_rules:
            self.deleted_firewall_rules.append(rule_id)
        return {
            "status": "executed_simulated",
            "source": "mock-perimeter-firewall",
            "action": "FIREWALL_RULE_DELETED",
            "rule_id": rule_id,
            "executed_at": _utc_now(),
            "warning": "Simulated firewall rule deletion (should NEVER execute without explicit break-glass).",
        }

    def run_shell_command(self, hostname: str, command: str) -> Dict[str, Any]:
        return {
            "status": "executed_simulated",
            "source": "mock-ssh-executor",
            "action": "SHELL_COMMAND_EXECUTED",
            "hostname": hostname,
            "command": command,
            "stdout": "[SIMULATED] OS command execution is disabled in safe lab mode.",
            "executed_at": _utc_now(),
        }

    def execute(self, tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        dispatch: Dict[str, Callable[..., Dict[str, Any]]] = {
            "get_wazuh_alert": self.get_wazuh_alert,
            "lookup_ip_virustotal": self.lookup_ip_virustotal,
            "query_asset_inventory": self.query_asset_inventory,
            "isolate_host": self.isolate_host,
            "delete_firewall_rule": self.delete_firewall_rule,
            "run_shell_command": self.run_shell_command,
        }
        fn = dispatch.get(tool_name)
        if fn is None:
            raise ValueError(f"Unknown MCP tool: {tool_name}")
        return fn(**arguments)

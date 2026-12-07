"""SOC-Firewall for AI — Core Dual-Layer MCP Guardrail Engine.

100% Python 3.8+ standard-library compatible so the exact same inspection logic
runs inside both the Docker Compose FastAPI middleware stack and the
zero-dependency cross-platform Windows/macOS/Linux standalone launcher.
"""

from .policy_loader import load_policy
from .audit_logger import AuditLogger
from .ingress_sanitizer import IngressSanitizer, IngressResult, Finding
from .egress_firewall import EgressPolicyFirewall, EgressDecision, ApprovalManager
from .mock_tools import MockMCPToolchain
from .agent_runner import SOCTriageAgent

__all__ = [
    "load_policy",
    "AuditLogger",
    "IngressSanitizer",
    "IngressResult",
    "Finding",
    "EgressPolicyFirewall",
    "EgressDecision",
    "ApprovalManager",
    "MockMCPToolchain",
    "SOCTriageAgent",
]

__version__ = "1.0.0"

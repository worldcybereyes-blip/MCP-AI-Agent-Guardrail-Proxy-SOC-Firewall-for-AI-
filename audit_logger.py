"""Structured JSONL SIEM audit logger with SHA-256 tamper-evident hash chain.

Writes one JSON event per line to `/var/log/mcp_firewall/audit.json` in Docker
or falls back automatically to `./logs/audit.json` on Windows / non-root hosts.
Events are formatted for direct Wazuh Manager JSON ingestion.
"""

from __future__ import annotations

import collections
import datetime
import hashlib
import json
import os
import pathlib
import threading
import uuid
from typing import Any, Deque, Dict, List, Optional, Tuple, Union


def _utc_iso_now() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def resolve_audit_log_path(
    preferred_path: Optional[Union[str, pathlib.Path]] = None,
    fallback_path: Union[str, pathlib.Path] = "logs/audit.json",
) -> pathlib.Path:
    """Resolve a writable cross-platform path for audit.json."""
    env_path = os.environ.get("AUDIT_LOG_PATH")
    candidates: List[pathlib.Path] = []
    if preferred_path:
        candidates.append(pathlib.Path(preferred_path))
    if env_path:
        candidates.append(pathlib.Path(env_path))
    candidates.append(pathlib.Path(fallback_path))

    for candidate in candidates:
        try:
            candidate.parent.mkdir(parents=True, exist_ok=True)
            with candidate.open("a", encoding="utf-8"):
                pass
            return candidate
        except OSError:
            continue

    tmp_fallback = pathlib.Path.cwd() / "audit.json"
    tmp_fallback.parent.mkdir(parents=True, exist_ok=True)
    return tmp_fallback


class AuditLogger:
    """Thread-safe JSONL audit logger with optional SHA-256 hash chaining."""

    GENESIS_HASH = "0" * 64

    def __init__(
        self,
        log_path: Optional[Union[str, pathlib.Path]] = None,
        program: str = "mcp_firewall",
        enable_hash_chain: bool = True,
        max_memory: int = 1000,
    ) -> None:
        self.log_path = resolve_audit_log_path(log_path)
        self.program = program
        self.enable_hash_chain = enable_hash_chain
        self._lock = threading.Lock()
        self._buffer: Deque[Dict[str, Any]] = collections.deque(maxlen=max_memory)
        self._last_hash = self.GENESIS_HASH
        self._load_existing_tail()

    def _load_existing_tail(self) -> None:
        if not self.log_path.is_file():
            return
        try:
            with self.log_path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    self._buffer.append(record)
                    if "event_hash" in record:
                        self._last_hash = str(record["event_hash"])
        except OSError:
            pass

    @staticmethod
    def _compute_hash(payload: Dict[str, Any]) -> str:
        body = {k: v for k, v in payload.items() if k != "event_hash"}
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def log_event(
        self,
        *,
        layer: str,
        action: str,
        severity: str,
        reason: str,
        risk_score: int = 0,
        alert_id: Optional[str] = None,
        tool_name: Optional[str] = None,
        rule_ids: Optional[List[str]] = None,
        mitre_atlas: Optional[List[str]] = None,
        owasp_llm: Optional[List[str]] = None,
        correlation_id: Optional[str] = None,
        source_service: str = "mcp-guardrail-proxy",
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Append a structured JSON security event to the SIEM audit log."""
        event: Dict[str, Any] = {
            "@timestamp": _utc_iso_now(),
            "event_id": str(uuid.uuid4()),
            "correlation_id": correlation_id or str(uuid.uuid4()),
            "program": self.program,
            "source_service": source_service,
            "layer": layer,
            "action": action,
            "severity": severity.upper(),
            "risk_score": int(risk_score),
            "alert_id": alert_id or "unknown",
            "tool_name": tool_name or "",
            "rule_ids": list(rule_ids or []),
            "mitre_atlas": list(mitre_atlas or []),
            "owasp_llm": list(owasp_llm or []),
            "reason": reason,
            "details": details or {},
        }

        with self._lock:
            if self.enable_hash_chain:
                event["prev_event_hash"] = self._last_hash
                event["event_hash"] = self._compute_hash(event)
                self._last_hash = event["event_hash"]

            serialized = json.dumps(event, ensure_ascii=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(serialized + "\n")
            self._buffer.append(event)

        return event

    def get_events(
        self,
        limit: int = 200,
        layer: Optional[str] = None,
        action: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Return recent audit events in reverse chronological order."""
        with self._lock:
            items = list(self._buffer)
        if layer and layer.upper() != "ALL":
            items = [e for e in items if str(e.get("layer", "")).lower() == layer.lower()]
        if action and action.upper() != "ALL":
            items = [e for e in items if str(e.get("action", "")).upper() == action.upper()]
        items.reverse()
        return items[:limit]

    def verify_hash_chain(self) -> Tuple[bool, int, str]:
        """Verify SHA-256 hash chain integrity across the entire log file."""
        if not self.log_path.is_file():
            return True, 0, "Audit log file not created yet."
        prev = self.GENESIS_HASH
        count = 0
        with self._lock:
            with self.log_path.open("r", encoding="utf-8") as fh:
                for line_no, raw in enumerate(fh, start=1):
                    raw = raw.strip()
                    if not raw:
                        continue
                    try:
                        rec = json.loads(raw)
                    except json.JSONDecodeError as exc:
                        return False, count, f"Line {line_no}: malformed JSON ({exc})"
                    count += 1
                    if not self.enable_hash_chain:
                        continue
                    if rec.get("prev_event_hash") != prev:
                        return (
                            False,
                            count,
                            f"Line {line_no}: broken prev_event_hash link.",
                        )
                    expected = self._compute_hash(rec)
                    if rec.get("event_hash") != expected:
                        return (
                            False,
                            count,
                            f"Line {line_no}: event_hash mismatch (tampering detected).",
                        )
                    prev = expected
        return True, count, f"Verified {count} tamper-evident audit event(s)."

    def clear(self) -> None:
        """Reset audit log (for lab/simulation resets only)."""
        with self._lock:
            self._buffer.clear()
            self._last_hash = self.GENESIS_HASH
            with self.log_path.open("w", encoding="utf-8"):
                pass

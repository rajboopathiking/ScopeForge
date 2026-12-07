"""Audit Logging Middleware: Tamper-evident hash-chained append-only JSONL ledger."""
from __future__ import annotations

import datetime
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..models.sanitize import sanitize_json, sanitize_text
from ..store import resolve_home
from .base import BaseMiddleware


class AuditLoggingMiddleware(BaseMiddleware):
    """Logs all events to an append-only JSONL audit ledger with persisted hash chaining."""

    def __init__(self, log_path: Optional[Path] = None):
        super().__init__(name="AuditLogger", priority=20)
        self.log_path = log_path or (resolve_home() / "audit.jsonl")
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._prev_hash = self._load_tail_hash()

    def _load_tail_hash(self) -> str:
        """Resume hash chain from the last recorded audit entry on disk."""
        if not self.log_path.exists():
            return "0" * 64
        try:
            lines = self.log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            for raw in reversed(lines):
                raw = raw.strip()
                if not raw:
                    continue
                entry = json.loads(raw)
                if isinstance(entry, dict) and isinstance(entry.get("hash"), str) and len(entry["hash"]) == 64:
                    return entry["hash"]
        except Exception:
            pass
        return "0" * 64

    def verify_chain(self) -> Tuple[bool, int, str]:
        """Verify cryptographic hash continuity across the entire JSONL ledger."""
        if not self.log_path.exists():
            return True, 0, "no audit log yet"
        expected_prev = "0" * 64
        count = 0
        for idx, raw in enumerate(self.log_path.read_text(encoding="utf-8").splitlines(), start=1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                entry = json.loads(raw)
            except ValueError as exc:
                return False, count, f"corrupt JSON at line {idx}: {exc}"
            if entry.get("prev_hash") != expected_prev:
                return False, count, f"prev_hash mismatch at line {idx}"
            recorded_hash = entry.get("hash", "")
            check_payload = {
                "timestamp": entry.get("timestamp"),
                "event_type": entry.get("event_type"),
                "data": entry.get("data"),
                "prev_hash": entry.get("prev_hash"),
            }
            computed = hashlib.sha256(json.dumps(check_payload, sort_keys=True).encode("utf-8")).hexdigest()
            if recorded_hash != computed:
                return False, count, f"hash mismatch at line {idx}"
            expected_prev = recorded_hash
            count += 1
        return True, count, f"verified {count} entries"

    def _record_event(self, event_type: str, data: Dict[str, Any]) -> None:
        timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
        clean_data = sanitize_json(data)
        payload = {
            "timestamp": timestamp,
            "event_type": event_type,
            "data": clean_data,
            "prev_hash": self._prev_hash,
        }
        serialized = json.dumps(payload, sort_keys=True)
        entry_hash = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
        payload["hash"] = entry_hash
        self._prev_hash = entry_hash

        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(payload) + "\n")

    def before_llm(self, messages: List[Any], metadata: Dict[str, Any]) -> List[Any]:
        self._record_event("llm_invocation_start", {
            "message_count": len(messages),
            "agent": metadata.get("agent", "unknown"),
        })
        return messages

    def after_llm(self, response: Any, metadata: Dict[str, Any]) -> Any:
        content = getattr(response, "content", str(response))
        self._record_event("llm_invocation_complete", {
            "agent": metadata.get("agent", "unknown"),
            "content_length": len(str(content)),
        })
        return response

    def before_tool(
        self,
        tool_name: str,
        tool_args: Dict[str, Any],
        metadata: Dict[str, Any],
    ) -> Tuple[bool, str, Dict[str, Any]]:
        self._record_event("tool_dispatch", {
            "tool": tool_name,
            "args": tool_args,
            "agent": metadata.get("agent", "unknown"),
        })
        return True, "", tool_args

    def after_tool(self, tool_name: str, result: Any, metadata: Dict[str, Any]) -> Any:
        self._record_event("tool_completed", {
            "tool": tool_name,
            "result_summary": sanitize_text(str(result))[:300],
            "agent": metadata.get("agent", "unknown"),
        })
        return result

    def on_a2a_message(self, message: Dict[str, Any], metadata: Dict[str, Any]) -> Dict[str, Any]:
        self._record_event("a2a_communication", message)
        return message

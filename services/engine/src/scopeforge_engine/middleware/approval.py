"""Approval Middleware: Fail-closed operator authorization for sensitive or side-effecting actions."""
from __future__ import annotations

import re
import uuid
from typing import Any, Callable, Dict, Optional, Set, Tuple

from .base import BaseMiddleware, ToolApprovalRequest

SENSITIVE_TOOLS: Set[str] = {
    "falsifiable_poc_runner",
    "bash_security_exec",
    "recon_port_scan",
    "add_mcp_server",
    "install_skill",
}

DESTRUCTIVE_OR_NETWORK_CMD_RE = re.compile(
    r"(\b(?:rm|rmdir|sudo|su|chmod|chown|mkfs|dd|kill|pkill|curl|wget|nmap|naabu|nuclei|"
    r"sqlmap|nc|ncat|ssh|scp|rsync|git\s+push|pip\s+install|npm\s+install)\b|/dev/tcp/)",
    re.IGNORECASE,
)


class ApprovalGateMiddleware(BaseMiddleware):
    """Enforces human authorization before dangerous or scope-sensitive tool actions run."""

    def __init__(
        self,
        approval_callback: Optional[Callable[[ToolApprovalRequest], bool]] = None,
        auto_approve: bool = False,
        mode: str = "plan",
    ):
        super().__init__(name="ApprovalGate", priority=15)
        self.approval_callback = approval_callback
        self.auto_approve = auto_approve
        self.mode = mode.lower()
        self.pending_requests: Dict[str, ToolApprovalRequest] = {}

    def set_mode(self, mode: str) -> None:
        self.mode = mode.lower()

    def _requires_approval(self, tool_name: str, tool_args: Dict[str, Any]) -> Tuple[bool, str, str]:
        if tool_name in SENSITIVE_TOOLS:
            sev = "HIGH" if tool_name in ("falsifiable_poc_runner", "bash_security_exec", "add_mcp_server") else "MEDIUM"
            return True, f"Execution of sensitive tool '{tool_name}' requires explicit operator verification.", sev

        if tool_name.startswith("mcp_"):
            return True, f"Invocation of external MCP tool '{tool_name}' requires operator verification.", "HIGH"

        if self.mode != "live" and tool_name in (
            "bash_cli",
            "write_file",
            "edit_file",
            "append_file",
            "store_large_file",
            "git_commit_tool",
            "web_surface_probe",
            "capture_screenshot",
        ):
            return True, f"Execution of '{tool_name}' requires operator approval in {self.mode.upper()} mode.", "MEDIUM"

        if tool_name == "bash_cli":
            cmd = str(tool_args.get("command", ""))
            if DESTRUCTIVE_OR_NETWORK_CMD_RE.search(cmd):
                return True, f"Shell command triggers safety/network approval in {self.mode.upper()} mode.", "HIGH"

        return False, "", "LOW"

    def before_tool(
        self,
        tool_name: str,
        tool_args: Dict[str, Any],
        metadata: Dict[str, Any],
    ) -> Tuple[bool, str, Dict[str, Any]]:
        if self.auto_approve:
            return True, "", tool_args

        needs_approval, reason, severity = self._requires_approval(tool_name, tool_args)
        if not needs_approval:
            return True, "", tool_args

        req_id = f"apr_{uuid.uuid4().hex[:8]}"
        req = ToolApprovalRequest(
            request_id=req_id,
            agent_name=metadata.get("agent", "Agent"),
            tool_name=tool_name,
            tool_args=tool_args,
            reason=reason,
            severity=severity,
        )
        self.pending_requests[req_id] = req

        if self.approval_callback is None:
            # Fail closed: never allow sensitive/gated tool execution silently.
            req.approved = False
            return (
                False,
                f"Operator approval required for tool '{tool_name}' (Request ID: {req_id}), but no approval handler is configured (fail closed).",
                tool_args,
            )

        approved = bool(self.approval_callback(req))
        req.approved = approved
        if not approved:
            return False, f"Operator DENIED approval for tool '{tool_name}' (Request ID: {req_id})", tool_args
        return True, "", tool_args

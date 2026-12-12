"""Approval Middleware: Fail-closed operator authorization for sensitive or side-effecting actions."""
from __future__ import annotations

import difflib
import fnmatch
import hashlib
import json
import re
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from ..store import resolve_home
from .base import BaseMiddleware, ToolApprovalRequest

SENSITIVE_TOOLS: Set[str] = {
    "falsifiable_poc_runner",
    "bash_security_exec",
    "recon_port_scan",
    "add_mcp_server",
    "install_skill",
}

WORKSPACE_EDIT_TOOLS: Set[str] = {
    "edit_file",
    "write_file",
    "append_file",
    "store_large_file",
    "git_commit_tool",
}

MUTATING_TOOLS: Set[str] = WORKSPACE_EDIT_TOOLS | SENSITIVE_TOOLS | {
    "bash_cli",
    "web_surface_probe",
    "capture_screenshot",
}

VALID_PERMISSION_MODES: Tuple[str, ...] = ("default", "accept-edits", "plan-only", "auto")

DESTRUCTIVE_OR_NETWORK_CMD_RE = re.compile(
    r"(\b(?:rm|rmdir|sudo|su|chmod|chown|mkfs|dd|kill|pkill|curl|wget|nmap|naabu|nuclei|"
    r"sqlmap|nc|ncat|ssh|scp|rsync|git\s+push|pip\s+install|npm\s+install)\b|/dev/tcp/)",
    re.IGNORECASE,
)


def _match_arg_pattern(pattern: str, candidate: str) -> bool:
    if fnmatch.fnmatchcase(candidate, pattern):
        return True
    if pattern.endswith(" *") and candidate == pattern[:-2]:
        return True
    return False


class ApprovalGateMiddleware(BaseMiddleware):
    """Enforces human authorization, permission modes, and scoped allow/deny rules."""

    def __init__(
        self,
        approval_callback: Optional[Callable[[ToolApprovalRequest], bool]] = None,
        auto_approve: bool = False,
        mode: str = "plan",
        permission_mode: str = "default",
        store_root: Optional[Path] = None,
        classifier: Optional[Callable[[Dict[str, Any]], Any]] = None,
        classifier_timeout_s: float = 10.0,
    ):
        super().__init__(name="ApprovalGate", priority=15)
        self.approval_callback = approval_callback
        self.auto_approve = auto_approve
        # Optional LLM classifier for permission_mode="auto" (Claude Code-style):
        # callable(context_dict) -> "allow"|"deny"|"ask" (or {"decision":..., "reason":...}).
        # Hard-gated tools (SENSITIVE_TOOLS, mcp_*) are NEVER classifier-approved.
        self.classifier = classifier
        self.classifier_timeout_s = max(1.0, float(classifier_timeout_s))
        self._classifier_cache: Dict[str, Tuple[str, str]] = {}
        # Persisted approval decision history (observability): every human /
        # classifier / deny-rule decision is recorded; appended to
        # history_path (approvals.jsonl) when wired by the orchestrator run.
        self.approval_history: List[Dict[str, Any]] = []
        self.history_path: Optional[Path] = None

        self.mode = mode.lower()
        pm = (permission_mode or "default").lower()
        self.permission_mode = pm if pm in VALID_PERMISSION_MODES else "default"
        self.store_root = resolve_home(store_root)
        self.permissions_path = self.store_root / "permissions.json"
        self.rules: Dict[str, List[str]] = {"allow": [], "deny": []}
        self.load_rules()
        self.pending_requests: Dict[str, ToolApprovalRequest] = {}

    def record_decision(self, tool_name: str, agent: str, decision: str,
                        source: str, reason: str = "") -> None:
        rec = {"ts": time.time(), "tool": tool_name, "agent": agent,
               "decision": decision, "source": source, "reason": str(reason)[:200]}
        self.approval_history.append(rec)
        if self.history_path is not None:
            try:
                self.history_path.parent.mkdir(parents=True, exist_ok=True)
                with open(self.history_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec) + "\n")
            except OSError:
                pass

    def load_history(self) -> int:
        """Load persisted approval history from history_path (if set)."""
        if self.history_path is None or not Path(self.history_path).exists():
            return 0
        loaded: List[Dict[str, Any]] = []
        try:
            for line in Path(self.history_path).read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    loaded.append(json.loads(line))
                except ValueError:
                    continue
        except OSError:
            return 0
        if loaded:
            self.approval_history = loaded
        return len(loaded)

    def set_mode(self, mode: str) -> None:
        self.mode = mode.lower()

    def set_permission_mode(self, permission_mode: str) -> str:
        pm = (permission_mode or "").strip().lower()
        if pm not in VALID_PERMISSION_MODES:
            raise ValueError(
                f"Invalid permission mode '{permission_mode}'. Choose from: {', '.join(VALID_PERMISSION_MODES)}"
            )
        self.permission_mode = pm
        return self.permission_mode

    def load_rules(self) -> Dict[str, List[str]]:
        self.rules = {"allow": [], "deny": []}
        try:
            if self.permissions_path.exists():
                raw = json.loads(self.permissions_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    for key in ("allow", "deny"):
                        items = raw.get(key, [])
                        if isinstance(items, list):
                            self.rules[key] = [str(r).strip() for r in items if str(r).strip()]
        except Exception:
            pass
        return self.rules

    def save_rules(self) -> None:
        try:
            self.permissions_path.parent.mkdir(parents=True, exist_ok=True)
            self.permissions_path.write_text(json.dumps(self.rules, indent=2), encoding="utf-8")
        except OSError:
            pass

    def add_rule(self, kind: str, rule: str) -> bool:
        k = (kind or "").strip().lower()
        cleaned = (rule or "").strip()
        if k not in ("allow", "deny") or not cleaned:
            return False
        if cleaned not in self.rules[k]:
            self.rules[k].append(cleaned)
            self.save_rules()
        return True

    def remove_rule(self, kind: str, rule: str) -> bool:
        k = (kind or "").strip().lower()
        cleaned = (rule or "").strip()
        if k not in ("allow", "deny") or not cleaned:
            return False
        if cleaned in self.rules[k]:
            self.rules[k] = [r for r in self.rules[k] if r != cleaned]
            self.save_rules()
            return True
        return False

    def clear_rules(self, kind: Optional[str] = None) -> None:
        if kind in ("allow", "deny"):
            self.rules[kind] = []
        else:
            self.rules = {"allow": [], "deny": []}
        self.save_rules()

    def _is_hard_gated(self, tool_name: str, tool_args: Dict[str, Any]) -> bool:
        if tool_name in SENSITIVE_TOOLS or tool_name.startswith("mcp_"):
            return True
        if tool_name == "bash_cli":
            cmd = str(tool_args.get("command", ""))
            return bool(DESTRUCTIVE_OR_NETWORK_CMD_RE.search(cmd))
        return False

    def _rule_matches(self, rule: str, tool_name: str, tool_args: Dict[str, Any]) -> bool:
        r = rule.strip()
        if not r:
            return False
        if "(" in r and r.endswith(")"):
            tool_pat, arg_pat = r.split("(", 1)
            arg_pat = arg_pat[:-1].strip()
        else:
            tool_pat, arg_pat = r, ""

        if not fnmatch.fnmatchcase(tool_name, tool_pat.strip()):
            return False
        if not arg_pat:
            return True

        if "command" in tool_args:
            cmd = str(tool_args.get("command", "")).strip()
            return _match_arg_pattern(arg_pat, cmd)
        if "file_path" in tool_args:
            fpath = str(tool_args.get("file_path", "")).strip()
            return _match_arg_pattern(arg_pat, fpath) or _match_arg_pattern(arg_pat, Path(fpath).name)
        return _match_arg_pattern(arg_pat, json.dumps(tool_args, sort_keys=True))

    def suggest_rule(self, tool_name: str, tool_args: Dict[str, Any]) -> str:
        if self._is_hard_gated(tool_name, tool_args):
            return ""
        if tool_name == "bash_cli":
            cmd = str(tool_args.get("command", "")).strip()
            head = cmd.split()[0] if cmd.split() else ""
            if head and re.match(r"^[A-Za-z0-9_./:-]+$", head):
                return f"bash_cli({head} *)"
            return "bash_cli"
        return tool_name

    def _build_diff_preview(self, tool_name: str, tool_args: Dict[str, Any]) -> str:
        if tool_name not in ("edit_file", "write_file", "append_file"):
            return ""
        fpath = str(tool_args.get("file_path", "")).strip()
        if not fpath:
            return ""
        try:
            from ..sec_tools.code_tools import _validate_workspace_path

            ok_path, resolved, _ = _validate_workspace_path(fpath, write=True)
            if not ok_path:
                return ""

            if tool_name == "edit_file":
                if not resolved.is_file():
                    return ""
                target = str(tool_args.get("target_content", ""))
                replacement = str(tool_args.get("replacement_content", ""))
                replace_all = bool(tool_args.get("replace_all", False))
                original = resolved.read_text(encoding="utf-8", errors="replace")
                if not target or target not in original:
                    return ""
                updated = original.replace(target, replacement) if replace_all else original.replace(target, replacement, 1)
                diff_lines = list(
                    difflib.unified_diff(
                        original.splitlines(keepends=True),
                        updated.splitlines(keepends=True),
                        fromfile=f"a/{resolved.name}",
                        tofile=f"b/{resolved.name}",
                        n=2,
                    )
                )
            elif tool_name == "write_file":
                if bool(tool_args.get("append", False)) or int(tool_args.get("chunk_index", 0) or 0) > 0:
                    return ""
                before = (
                    resolved.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
                    if resolved.is_file()
                    else []
                )
                after = str(tool_args.get("content", "")).splitlines(keepends=True)
                diff_lines = list(
                    difflib.unified_diff(
                        before,
                        after,
                        fromfile=f"a/{resolved.name}" if before else "/dev/null",
                        tofile=f"b/{resolved.name}",
                        n=2,
                    )
                )
            else:
                addition = str(tool_args.get("content", "")).splitlines(keepends=True)
                before = (
                    resolved.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)[-3:]
                    if resolved.is_file()
                    else []
                )
                diff_lines = list(
                    difflib.unified_diff(
                        before,
                        before + addition,
                        fromfile=f"a/{resolved.name}",
                        tofile=f"b/{resolved.name}",
                        n=2,
                    )
                )
            if not diff_lines:
                return ""
            capped = "".join(line if line.endswith("\n") else f"{line}\n" for line in diff_lines[:60])
            if len(diff_lines) > 60:
                capped += "... (diff truncated)\n"
            return capped.rstrip()
        except Exception:
            return ""

    def _classify(self, tool_name: str, tool_args: Dict[str, Any], reason: str,
                  metadata: Dict[str, Any]) -> Tuple[str, str]:
        """Consult the auto-mode classifier. Returns (allow|deny|ask, reason).

        Fail-closed semantics: errors/timeouts/unknown verdicts → "ask"
        (fall through to the human approval flow). Only allow/deny verdicts
        are cached (keyed by tool+args hash for the session).
        """
        if self.classifier is None:
            return "ask", ""
        try:
            key = hashlib.sha256(json.dumps(
                {"t": tool_name, "a": tool_args}, sort_keys=True, default=str).encode()).hexdigest()
        except Exception:
            key = ""
        if key and key in self._classifier_cache:
            return self._classifier_cache[key]
        ctx = {
            "tool_name": tool_name,
            "tool_args": {str(k): str(v)[:500] for k, v in (tool_args or {}).items()},
            "reason": reason,
            "mode": self.mode,
            "permission_mode": self.permission_mode,
            "agent": metadata.get("agent", "Agent"),
        }
        try:
            with ThreadPoolExecutor(max_workers=1) as ex:
                raw = ex.submit(self.classifier, ctx).result(timeout=self.classifier_timeout_s)
        except Exception as exc:
            return "ask", f"classifier unavailable ({exc})"
        verdict, creason = "ask", ""
        if isinstance(raw, dict):
            verdict = str(raw.get("decision") or raw.get("verdict") or "ask").strip().lower()
            creason = str(raw.get("reason") or "")
        elif isinstance(raw, str):
            verdict = raw.strip().lower()
        if verdict not in ("allow", "deny", "ask"):
            verdict = "ask"
        if verdict in ("allow", "deny") and key:
            self._classifier_cache[key] = (verdict, creason)
        return verdict, creason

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
        _agent = metadata.get("agent", "Agent")
        if any(self._rule_matches(r, tool_name, tool_args) for r in self.rules.get("deny", [])):
            self.record_decision(tool_name, _agent, "deny", "deny-rule",
                                 "Blocked by scoped deny rule")
            return False, f"Blocked by scoped deny rule for '{tool_name}'.", tool_args

        if self.permission_mode == "plan-only" and (tool_name in MUTATING_TOOLS or tool_name.startswith("mcp_")):
            return (
                False,
                f"Blocked by permission mode 'plan-only': mutating tool '{tool_name}' requires switching out of plan-only.",
                tool_args,
            )

        if self.auto_approve:
            return True, "", tool_args

        hard_gated = self._is_hard_gated(tool_name, tool_args)
        if not hard_gated:
            if self.permission_mode == "accept-edits" and tool_name in WORKSPACE_EDIT_TOOLS:
                return True, "", tool_args
            if self.permission_mode == "auto":
                if self.classifier is None:
                    return True, "", tool_args
                _needs, _reason, _sev = self._requires_approval(tool_name, tool_args)
                if not _needs:
                    return True, "", tool_args
                _verdict, _creason = self._classify(tool_name, tool_args, _reason, metadata)
                if _verdict == "allow":
                    self.record_decision(tool_name, _agent, "allow", "classifier", _creason or _reason)
                    return True, "", tool_args
                if _verdict == "deny":
                    self.record_decision(tool_name, _agent, "deny", "classifier", _creason or _reason)
                    return False, f"Auto-mode classifier DENIED '{tool_name}': {_creason or _reason}", tool_args
                # "ask" → fall through to the human approval flow below.
            elif any(self._rule_matches(r, tool_name, tool_args) for r in self.rules.get("allow", [])):
                return True, "", tool_args

        # Scoped allow rules also win for classifier-"ask" fallthroughs.
        if not hard_gated and any(self._rule_matches(r, tool_name, tool_args) for r in self.rules.get("allow", [])):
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
            diff_preview=self._build_diff_preview(tool_name, tool_args),
            suggested_rule=self.suggest_rule(tool_name, tool_args),
        )
        self.pending_requests[req_id] = req

        if self.approval_callback is None:
            # Fail closed: never allow sensitive/gated tool execution silently.
            req.approved = False
            self.record_decision(tool_name, _agent, "deny", "fail-closed",
                                 "no approval handler configured")
            return (
                False,
                f"Operator approval required for tool '{tool_name}' (Request ID: {req_id}), but no approval handler is configured (fail closed).",
                tool_args,
            )

        approved = bool(self.approval_callback(req))
        req.approved = approved
        self.record_decision(tool_name, _agent, "allow" if approved else "deny", "human", reason)
        if not approved:
            return False, f"Operator DENIED approval for tool '{tool_name}' (Request ID: {req_id})", tool_args
        return True, "", tool_args


def execute_permissions_command(
    approval_gate: Optional[ApprovalGateMiddleware],
    args: List[str],
) -> str:
    """Shared `/permissions` command handler returning a formatted Markdown report."""
    if approval_gate is None:
        return "⚠️ `ApprovalGate` middleware is not active in the current pipeline."

    sub = args[0].lower() if args else "show"
    rest = " ".join(args[1:]).strip() if len(args) > 1 else ""

    if sub in ("show", "status", "list"):
        allow_lines = "\n".join(f"  - `{r}`" for r in approval_gate.rules.get("allow", [])) or "  - *(none)*"
        deny_lines = "\n".join(f"  - `{r}`" for r in approval_gate.rules.get("deny", [])) or "  - *(none)*"
        return (
            "🔐 **ScopeForge Permission Policy & Scoped Rules**\n\n"
            f"- **Permission Mode:** `{approval_gate.permission_mode}` "
            f"(valid: `{'`, `'.join(VALID_PERMISSION_MODES)}`)\n"
            f"- **Rules File:** `{approval_gate.permissions_path}`\n"
            f"- **Allow Rules (non-hard-gated):**\n{allow_lines}\n"
            f"- **Deny Rules (always override):**\n{deny_lines}\n\n"
            "*Usage:* `/permissions mode <name>`, `/permissions allow <rule>`, "
            "`/permissions deny <rule>`, `/permissions remove <allow|deny> <rule>`, `/permissions clear`, `/permissions history`"
        )

    if sub == "history":
        hist = approval_gate.approval_history or []
        if not hist:
            return "🔐 **Approval History:** *(no recorded decisions yet)*"
        lines = [
            f"- `{time.strftime('%H:%M:%S', time.localtime(r.get('ts', 0)))}` "
            f"`{r.get('tool')}` [{r.get('decision')} via {r.get('source')}] "
            f"agent={r.get('agent')} — {r.get('reason', '')}"
            for r in hist[-20:]
        ]
        return "🔐 **Approval History (latest 20):**\n" + "\n".join(lines)

    if sub == "mode":
        if not rest:
            return f"Current permission mode is `{approval_gate.permission_mode}`. Valid modes: `{'`, `'.join(VALID_PERMISSION_MODES)}`."
        try:
            new_mode = approval_gate.set_permission_mode(rest)
            return f"✓ Switched permission mode to **`{new_mode}`**."
        except ValueError as exc:
            return f"✗ {exc}"

    if sub in ("allow", "deny"):
        if not rest:
            return f"Usage: `/permissions {sub} <tool_or_pattern>` (e.g. `bash_cli(pytest *)` or `edit_file`)."
        approval_gate.add_rule(sub, rest)
        return f"✓ Added `{sub}` rule: `{rest}` (saved to `{approval_gate.permissions_path}`)."

    if sub in ("remove", "rm", "del") and len(args) >= 3 and args[1].lower() in ("allow", "deny"):
        kind = args[1].lower()
        target_rule = " ".join(args[2:]).strip()
        if approval_gate.remove_rule(kind, target_rule):
            return f"✓ Removed `{kind}` rule: `{target_rule}`."
        return f"ℹ️ Rule `{target_rule}` was not present in `{kind}` rules."

    if sub == "clear":
        kind = rest.lower() if rest.lower() in ("allow", "deny") else None
        approval_gate.clear_rules(kind=kind)
        scope_label = f"`{kind}` " if kind else "all "
        return f"✓ Cleared {scope_label}scoped permission rules."

    return (
        f"Unknown `/permissions` subcommand `{sub}`.\n"
        "Try: `/permissions show`, `/permissions mode <default|accept-edits|plan-only|auto>`, "
        "`/permissions allow <rule>`, `/permissions deny <rule>`, or `/permissions clear`."
    )

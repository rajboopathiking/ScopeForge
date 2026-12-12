"""Lifecycle hooks: deterministic user scripts at agent events.

Claude Code-style hooks for ScopeForge. Config lives in
`<home>/hooks.json` and `<workspace>/.scopeforge/hooks.json`
(workspace entries append after home entries):

```json
{
  "hooks": {
    "PreToolUse": [
      {"matcher": "bash_cli|bash_security_exec", "command": "my-guard.sh", "timeout_s": 10}
    ],
    "PostToolUse": [
      {"matcher": "edit_file|write_file", "command": "run-sast-on-change.sh"}
    ],
    "SessionStart": [{"command": "announce.sh"}],
    "Stop": [{"command": "notify.sh"}]
  }
}
```

Each hook receives a JSON payload on stdin:
- PreToolUse:  {"event", "tool_name", "tool_args", "agent"}
- PostToolUse: {"event", "tool_name", "tool_args", "agent", "result_preview"}
- SessionStart/Stop: {"event", "cwd", "mode", "run_id"}

Semantics (Claude-compatible subset):
- PreToolUse exit code 2, or stdout JSON `{"decision": "block", "reason": "..."}`,
  blocks the tool call with the reason surfaced to the model.
- Other non-zero exits / timeouts are warnings, never blocks.
- Non-empty stdout from PostToolUse/SessionStart/Stop is fed back as
  additional context (tool result appendix / engagement summary).

Hooks are the operator's own local config — trusted by definition, like
`.scopeforge/rules` — but they still run under `sandbox.clean_env()`
(workspace env preserved, secrets stripped) with per-hook timeouts.
"""
from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

EVENTS = ("SessionStart", "PreToolUse", "PostToolUse", "Stop")


@dataclass
class HookEntry:
    event: str
    command: str
    matcher: str = ""          # regex on tool_name; "" = match all
    timeout_s: float = 10.0
    source: str = ""


@dataclass
class HookResult:
    blocked: bool = False
    reason: str = ""
    outputs: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


def _load_file(path: Path) -> Dict[str, List[HookEntry]]:
    out: Dict[str, List[HookEntry]] = {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return out
    raw = data.get("hooks") if isinstance(data, dict) else None
    if not isinstance(raw, dict):
        return out
    for event, entries in raw.items():
        if event not in EVENTS or not isinstance(entries, list):
            continue
        for e in entries:
            if not isinstance(e, dict) or not str(e.get("command", "")).strip():
                continue
            out.setdefault(event, []).append(HookEntry(
                event=event,
                command=str(e["command"]).strip(),
                matcher=str(e.get("matcher", "") or ""),
                timeout_s=float(e.get("timeout_s", 10) or 10),
                source=str(path),
            ))
    return out


def load_hooks(workspace: Optional[Path] = None) -> Dict[str, List[HookEntry]]:
    """Merge home + workspace hook configs (workspace appended last)."""
    from .store import resolve_home

    ws = Path(workspace) if workspace is not None else Path.cwd()
    merged: Dict[str, List[HookEntry]] = {}
    seen_paths: set = set()
    for path in (resolve_home() / "hooks.json", ws / ".scopeforge" / "hooks.json"):
        try:
            key = str(path.resolve())
        except OSError:
            key = str(path)
        if key in seen_paths:
            continue
        seen_paths.add(key)
        for event, entries in _load_file(path).items():
            merged.setdefault(event, []).extend(entries)
    return merged


def describe_hooks(hooks: Dict[str, List[HookEntry]]) -> List[Dict[str, Any]]:
    return [{"event": ev, "matcher": h.matcher, "command": h.command,
             "timeout_s": h.timeout_s, "source": h.source}
            for ev in EVENTS for h in hooks.get(ev, [])]


def run_hooks(event: str, payload: Dict[str, Any],
              hooks: Dict[str, List[HookEntry]]) -> HookResult:
    """Run matching hooks for `event`; never raises."""
    result = HookResult()
    entries = hooks.get(event) or []
    if not entries:
        return result
    tool_name = str(payload.get("tool_name", ""))
    try:
        from .sandbox import clean_env
        env = clean_env(preserve_workspace_env=True)
    except Exception:
        env = None
    stdin_data = json.dumps({**payload, "event": event})
    for entry in entries:
        if entry.matcher:
            try:
                if not re.search(entry.matcher, tool_name):
                    continue
            except re.error:
                result.warnings.append(f"hook matcher {entry.matcher!r} is not a valid regex; skipped")
                continue
        try:
            proc = subprocess.run(
                entry.command, shell=True, input=stdin_data,
                capture_output=True, text=True,
                timeout=max(1.0, entry.timeout_s), env=env, cwd=payload.get("cwd") or None,
            )
        except subprocess.TimeoutExpired:
            result.warnings.append(f"{event} hook timed out after {entry.timeout_s}s: {entry.command[:60]}")
            continue
        except Exception as exc:
            result.warnings.append(f"{event} hook failed to run ({exc}): {entry.command[:60]}")
            continue
        stdout = (proc.stdout or "").strip()
        stderr = (proc.stderr or "").strip()
        if event == "PreToolUse":
            if proc.returncode == 2:
                result.blocked = True
                result.reason = (stderr or stdout or "blocked by PreToolUse hook")[:600]
                return result
            if stdout:
                try:
                    parsed = json.loads(stdout)
                except ValueError:
                    parsed = None
                if isinstance(parsed, dict) and parsed.get("decision") == "block":
                    result.blocked = True
                    result.reason = str(parsed.get("reason", "blocked by PreToolUse hook"))[:600]
                    return result
        if proc.returncode not in (0, 2) and stderr:
            result.warnings.append(f"{event} hook exit {proc.returncode}: {stderr[:200]}")
        if stdout:
            result.outputs.append(stdout[:3000])
    return result

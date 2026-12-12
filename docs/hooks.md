# Lifecycle Hooks

> Deterministic user scripts at agent events — Claude Code-style hooks
> (see `docs/claude-code-gap-analysis.md` #1). Hooks are enforcement, not
> suggestions: a `PreToolUse` hook that blocks *actually* blocks, even if
> the model argues otherwise in prose.

Source: `services/engine/src/scopeforge_engine/hooks.py` · wired in
`agents/graph.py` (`_invoke_tool_safely`, `run`) · list with `/hooks`.

## Configuration

`<home>/hooks.json` and `<workspace>/.scopeforge/hooks.json`
(home entries first, workspace appended):

```json
{
  "hooks": {
    "PreToolUse": [
      {"matcher": "bash_cli|bash_security_exec", "command": "./guard.sh", "timeout_s": 10}
    ],
    "PostToolUse": [
      {"matcher": "edit_file|write_file", "command": "./sast-on-change.sh"}
    ],
    "SessionStart": [{"command": "./announce.sh"}],
    "Stop": [{"command": "./notify.sh"}]
  }
}
```

- `matcher` — regex on tool name (empty = all tools; only meaningful for
  `PreToolUse`/`PostToolUse`).
- `command` — shell command; receives a JSON payload on stdin.
- `timeout_s` — per-hook timeout (default 10).

## Events & payloads

| Event | Fires | Payload (stdin JSON) |
|---|---|---|
| `SessionStart` | Once, first turn of a session (lazy) | `{event, cwd, mode, run_id}` |
| `PreToolUse` | Before policy/approval checks, every tool call | `{event, tool_name, tool_args, agent, cwd}` |
| `PostToolUse` | After successful tool execution | `{event, tool_name, tool_args, agent, cwd, result_preview}` |
| `Stop` | Finally-block at end of every turn | `{event, cwd, mode, run_id}` |

`SessionStart` stdout is injected into every agent's engagement summary;
`PostToolUse` stdout is appended to the tool result the model sees
(the classic use: run SAST/lint on edited files and feed findings back).

## Blocking semantics (PreToolUse only)

- Exit code **2** → blocked; stderr (or stdout) becomes the reason shown
  to the model: `[Hook Blocked (PreToolUse): …]`.
- Stdout JSON `{"decision": "block", "reason": "..."}` → blocked.
- Any other non-zero exit, timeout, or spawn failure → **warning only**, never blocks.
- Invalid matcher regex → warning, hook skipped.

## Safety notes

Hooks are your own local config (trusted like `.scopeforge/rules`), but they
still run under `sandbox.clean_env()` (secrets stripped, workspace env
preserved) with enforced timeouts. A hook that needs network access will
fail under a sandboxed profile in `plan` mode — by design.

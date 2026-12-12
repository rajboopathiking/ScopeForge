# Claude Code Gap Analysis — ScopeForge

> Feature-parity audit: Claude Code (v2.1.x docs) vs. ScopeForge code reality.
> Presence/absence verified by grepping `services/engine/src/scopeforge_engine`
> and `apps/terminal/src`, not by doc claims. Effort: **S** <1d · **M** 2–4d · **L** 1–2wk (single dev).

## Tier 0 — Already promised, actually broken (ROI ★★★★★)

Not Claude features — features ScopeForge advertises but didn't deliver. Fix first.

| Gap | Evidence | Effort | Status |
|---|---|---|---|
| MCP "connected" displays lie: counts config rows (incl. disabled samples); discovery failures collapse to silent `[]`, cached 60s | `cli.py` doctor/banner; `mcp_bridge.py` `_discover_cached` | S | **Fixed in 0.1.33** |
| Server added mid-turn invisible until next turn; LLM-path `add_mcp_server` never refreshes discovery | `agents/graph.py` `_add_mcp_server_func` vs TUI path | S | **Fixed in 0.1.33** (refresh + discovered-count in result) |
| MCP tools/skills never reach specialist nodes, subagents, or the `server.py` RPC agent | `graph.py` per-node tool lists; `server.py` (no MCP/skill consumption in `chat.submit`) | M | **Fixed in 0.1.33 + 1.0.0** (specialists in-process; RPC `mcp.health`/`mcp.tools`/`skills.list` + TS `mcp health/tools`, `skills` commands in 1.0.0) |
| CLI has no `/skill` or `/tools` command; TUI sidebar MCP/skills tabs are compose-time snapshots | `cli.py` dispatch; `tui/widgets/sidebar.py` | S | **Fixed in 0.1.33** |

## Tier 1 — Claude Code features ScopeForge lacks, ROI-ranked

| # | Feature | ScopeForge today | ROI | Effort | Status |
|---|---|---|---|---|---|
| 1 | **Lifecycle hooks** (`PreToolUse`/`PostToolUse`/`SessionStart`/`Stop`…) — deterministic user scripts at events; exit 2 blocks | Absent. Middleware pipeline is the natural host | ★★★★★ | M | **Implemented in 0.1.33** (`hooks.py`, `.scopeforge/hooks.json`) |
| 2 | **`auto` mode LLM classifier** reviewing borderline calls | Was rules-only blanket auto; 1.0.0 adds env-gated (`SCOPEFORGE_AUTO_CLASSIFIER=1`) LLM classifier in ApprovalGate — hard-gated tools still human-only, errors/timeouts fail closed to human ask, allow/deny cached per args-hash | ★★★★☆ | M | **Implemented in 1.0.0** |
| 3 | **`/rewind`** — roll code + conversation back to a checkpoint | Half-built: RunStore events + compaction checkpoints exist; no file-content backups, no rewind UI | ★★★★☆ | M | **Implemented in 1.0.0** |
| 4 | **Worktree isolation** per subagent/session | Absent (grep: zero); parallel agents share one workspace | ★★★★☆ | M | **Implemented in 1.0.0** |
| 5 | **Background bash + Monitor** for long-running commands | `bash_cli` foreground only; hackbot scheduler covers its own tasks | ★★★★☆ | S–M | **Implemented in 1.0.0** |
| 6 | **MCP depth**: resources, prompts, long-running tasks, `list_changed`, elicitation, sampling | Client implements `tools/list` + `tools/call` only (`mcp.py`) | ★★★★☆ | M–L | **Implemented in 1.0.0** |
| 7 | **AskUserQuestion** structured multi-choice tool | Approval modal = approve/deny + scoped rule only | ★★★☆☆ | S | **Implemented in 1.1.0** |
| 8 | **Skill invocation modes**: isolated-context skills, `allowed-tools` frontmatter | Prompt injection into supervisor only; no restrictions/fork | ★★★☆☆ | S–M | **Implemented in 1.1.0** |
| 9 | **Artifacts**: interactive HTML session output page | Zip bundle export exists (`exporter.py`); no interactive page | ★★★☆☆ | S–M | Open |
| 10 | **Fork-context subagents / session fork** | 1.1.1: `fork_context=full|summary` on invoke_subagent/spawn_subagents inherits parent snapshot (loop-entry stash); summary compacts to 16 to survive the loop's 24-msg window | ★★★☆☆ | S–M | **Implemented in 1.1.1** |
| 11 | **Plugins/marketplace**: unified bundle (skills+hooks+agents+MCP, namespaced) | Pieces exist separately; no unified manifest | ★★★☆☆ | M | Open (hooks in 0.1.33 are a prerequisite) |
| 12 | **Dynamic workflows**: scripted multi-agent orchestration + monitor UI | `spawn_subagents` + hackbot `run_loop` primitives; no user scripts/monitor | ★★★☆☆ | L | Open |
| 13 | **LSP code intelligence** (goto-def, live diagnostics) | AST `trace_code_symbols` + SAST only | ★★★☆☆ | L | Open |
| 14 | **Agent view** multi-session dashboard; cross-session messaging | Single-session TUI/CLI; A2A bus in-process only | ★★☆☆☆ | L | Open |
| 15 | Cost/usage dashboard, output styles, custom statusline, session-picker UI | Per-run budgets exist; no interactive cost/session UI | ★★☆☆☆ | S | Open |
| 16 | IDE extensions, cloud sessions/routines, computer-use, voice, notebooks | Absent | ★☆☆☆☆ | L+ | Deferred — cloud routines conflict with the fail-closed local model |

## What ScopeForge has that Claude doesn't

Deterministic scope/egress kernel with DNS pinning and SSRF/metadata blocking,
SHA-256 evidence vault + ProofGate falsifiability, **sandboxed MCP servers**
(Claude runs local MCP servers unsandboxed with user credentials), built-in
AST-taint SAST, fully offline `mock-secops`/local-model operation, and the
hackbot attack-graph/coverage/Bayesian planner. The gaps above are agent
ergonomics, not security depth.

## Recommended sequence

Tier 0 fixes → hooks (#1) → classifier auto (#2) → rewind (#3) → worktrees (#4) →
background/Monitor (#5): closes the autonomy-trust loop (act alone, safely, roll back).

**1.1.0 essential pack (done):** AskUserQuestion (#7), skill invocation controls (#8),
LLM-callable mode switch + specialist A2A messaging, MCP remote auth + roots,
proxy support, GitHub Release on tag, CI Python matrix, shell completions, update notice.

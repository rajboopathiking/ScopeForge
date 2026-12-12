# Changelog

All notable changes to ScopeForge are documented in this file.

## [1.4.1] — 2026-12-12

### Essentials: Structured Subagent Results, Run Liveness, One-Shot LSP Diagnostics
- **Structured subagent results (`agents/graph.py`)**: `_run_subagent_async(..., structured=True)` returns `{status, output, error, tokens, evidence_refs}` (evidence refs extracted from output; tokens from the subagent loop's usage). `spawn_subagents` now emits structured per-task entries (status/output/tokens/evidence_refs/error) with per-task error isolation — one failing task no longer fails the batch. Default text API (`invoke_subagent`) unchanged for compatibility; patched fakes without the new kwarg fall back gracefully. Loop-guard hashes and structured spawn share the canonical args hash.
- **Run liveness sidecars (`store.py`, `session.py`, `server.py`)**: each run writes `live.json` (pid/pgid/start-epoch identity anchor/heartbeat/surface) at ensure/bind and every `record_turn`. `run_liveness()` distinguishes running (pid alive + start-time identity match) from stale (dead or pid-reused) and paused/cancelled/closed precedence; surfaced in `list_runs_summary` (`liveness` field), `/run list|status`, and RPC `run.status`. Additive only — legacy stores without sidecars read as `unknown` where status claims active.
- **One-shot LSP diagnostics (`tools.py`, `artifact_tools.py`)**: pyright/ruff/tsc manifests (R0, JSON/text parsers, network-denied via `ConstrainedToolWrapper`) behind new `lsp_diagnostics` tool — pyright→ruff fallback for Python, tsc for TS/JS; missing binaries degrade to `{available: false, errors}` with no downloads. Diagnostics are leads only (never ProofGate-confirmed). `trace_code_symbols` enriched with `uri` (file://), `col`, and `kind` on definitions and references.
- **Tests**: 11 new tests (`test_1_4_1.py`) — structured spawn/error shapes + text compat, liveness lifecycle (running→stale→paused precedence, start-identity preservation), canned pyright/ruff/tsc parser shapes, graceful-absent diagnostics, trace enrichment, MCP inventory summary cap, cumulative-stream dedupe, nmap text parsing. Full suite: **316 Python + 38 TS green**.
- **Session-stability fixes (from live transcripts)**: `list_mcp_servers` is summary-only now (per-server tool counts + capped name samples — a 300-tool server previously dumped ~260k chars into context and poisoned the loop); cumulative-stream gateways are deduped at the loop (delta computation + chunk-content rewrite at all three streaming sites, so display *and* merged final content stay correct); `recon_port_scan` socket probes include well-known service names and `use_nmap` parses `-sV` text into structured `open_ports`/`ports` entries (service + product/version) alongside raw stdout.

## [1.4.0] — 2026-12-12

### Production Orchestration: Execution Budgets, Approval History, Stress Suite
- **Execution budgets (`execution_budget.py`, agent loop)**: four independent per-turn ceilings resolved from env — `SCOPEFORGE_MAX_TOKENS_PER_TURN`, `SCOPEFORGE_MAX_TURN_SECONDS`, `SCOPEFORGE_MAX_TOOL_CALLS_PER_TURN`, `SCOPEFORGE_MAX_COST_USD_PER_TURN` (+ optional `SCOPEFORGE_PRICE_INPUT_PER_MTOK`/`_OUTPUT_PER_MTOK` for cost estimation; unset = unlimited). Tokens/tool-calls trigger *at* the limit (no overshoot iteration). On exhaustion the loop stops scheduling, skips synthesis spend, writes a `budget_paused` checkpoint (dimension, limit, used, snapshot), and reports why. Resume is gated: `run()` refuses while the exhausted dimension's limit hasn't been explicitly raised — budgets are never silently reset (`budget_allows_resume`).
- **Approval expiry + history (`policy.py`, `middleware/approval.py`, `server.py`)**: `ApprovalLedger.grant(..., ttl_s)` with expiry purge on read (RPC `approval.respond` accepts `ttl_s`); the gate records every human/classifier/deny-rule/fail-closed decision and persists them to per-run `approvals.jsonl` (wired in `run()`), viewable via `/permissions history`. (Retry-After honoring in `models/http.py` already existed — verified, unchanged.)
- **Initial running checkpoint**: every loop writes a `running` checkpoint at entry, so cancel/kill at any point leaves recoverable state (slice checkpoints then accumulate completed-call hashes, resumed hashes preserved by union).
- **Tests**: 7 new tests (`test_execution_budgets.py`) — env resolution + cost math, token-budget stop with checkpoint content, tool-call budget, resume gate (blocked at same limit, allowed when raised), approval TTL expiry, persisted history round-trip + `/permissions history`, corrupt-checkpoint fail-soft, cancel-mid-tool recovery. Full suite: **305 Python + 38 TS green**.

## [1.3.0] — 2026-12-12

### Durable Background Execution + Run Lifecycle
- **Detached background processes (`sec_tools/code_tools.py`)**: `bash_background_run(detach=True)` survives session exit (default remains kill-on-exit via `atexit` cleanup, which now skips detached tasks). V2 sidecars record pid, pgid, start epoch, cwd, run_id, log file. After restart, `bash_background_status` reattaches by pid + start-time identity (`_proc_started_at` via `/proc` or `ps lstart`; unverifiable platforms report `identity_verified: null`); `bash_background_kill` refuses when identity proves pid reuse, otherwise kills the process group (with pid fallback when the recorded pgid is stale). Detached tasks appear in status listings with log tails.
- **Run lifecycle (`session.py`, workflow commands, `agents/graph.py`)**: `HarnessSession.pause_run` (checkpoint-on-pause + `status=paused` + audit), `resume_run` (clears paused/cancelled), `cancel_run` (`status=cancelled`). Interactive `/run pause|resume|cancel|status <id>` across CLI/TUI (resume also clears flags after hydration). `orchestrator.run()` refuses to start a paused run with an explicit resume instruction instead of executing tools.
- **Tests**: 5 new tests (`test_detach_lifecycle.py`) — detach survives cleanup + killable, sidecar reattach with identity verification, stale-identity kill refusal (pid-reuse guard), pause/resume/cancel transitions, workflow commands, paused-run execution guard. Full suite: **298 Python + 38 TS green**.

## [1.2.1] — 2026-12-12

### Context & Performance (Reliability Plan v1.2.1)
- **Persistent task ledger (`task_ledger.py`)**: append-only `task.*` events on the RunStore event log with replayed projections — tasks/steps/findings survive restart and compaction. Deterministic validation: step completion requires an evidence reference, completed steps are terminal, blocked steps must restart before completing, task completion refused with in-progress steps. Exposed as `todo_write` (create/add_step/start/complete/block/record_finding/pause/resume/complete_task) and `todo_read`; engagement summary injects the active ledger compactly every turn.
- **Fork synchronization (`agents/graph.py`)**: fork snapshot refreshes after every tool execution (mid-loop forks inherit latest messages + ledger rendering, not loop-entry state); forked subagents receive the inherited ledger in their system prompt.
- **Prompt overhead reduction**: tool-catalog cache (by tool-name tuple), project-instructions cache (path+mtime+size fingerprint), skills prompt cache (query+active+roster key, cleared on reload); `context_manager.prompt_overhead_report` baseline helper (system vs total tokens).
- **Tests**: 7 new tests (`test_task_ledger.py`) — lifecycle + evidence gate, restart replay, tool wiring + summary injection, fork ledger inheritance, mid-loop snapshot refresh, all three caches, overhead report.

## [1.2.0] — 2026-12-12

### Execution Reliability (Long-Running Reliability Plan Phases 1–4)
See `docs/long-running-reliability-plan.md`.

- **Bound HITL scope authorization (Phase 1)**: `add_authorized_scope` tool asks the operator via `ask_user_question` with a single-use binding (request_id + target + run_id + nonce, 120s TTL) echoed by CLI/TUI transports; plain/replayed/expired answers rejected fail-closed. Forbidden/metadata/private/DNS-fail targets denied before any prompt. Approval registers the scope and syncs engagement (resume-safe). Per-session ask budget (3). Supervisor rule 15: call it instead of probing unscoped targets or investigating internals.
- **Iteration slices (Phase 2)**: `max_iterations` becomes the slice size; the loop continues across slices to a per-turn ceiling (`SCOPEFORGE_MAX_ITERATIONS_PER_TURN`, default 200) executing pending tool calls instead of forced synthesis. Identical tool+args repeats warn at 3 and stop at 6 (loop guard). `checkpoint.slice` RunStore events per slice; loop stats (`iterations/slices/turn_ceiling/loop_guard_stopped`) merged into `token_usage`.
- **Token-aware context (Phase 3)**: new `context_manager.py` — chars/4 estimation (tool calls counted), priority-ordered `fit_window` (system > objective > recent, pruned middle → capped digest), budget resolution from env/cfg (defaults 24000/4000, reserve output). Loop builds the initial prompt and re-fits above 75% instead of last-24-messages slicing + per-iteration LLM compaction.
- **Checkpoint & recovery foundation (Phase 4)**: versioned v1 checkpoints in `run-state.json` (`checkpoints.py`; legacy/unknown-version loads fail soft to None). Completed side-effecting calls are recorded by content hash at slice boundaries and at supervisor completion; on resume, identical side-effecting calls are skipped (`[resume-skip]`) — never replayed. Engagement summary surfaces checkpoint status.
- **Tests**: 31 new tests across Phases 1–4 (`test_scope_auth.py`, `test_iteration_slices.py`, `test_token_context.py`, `test_checkpoint_recovery.py`). Full suite: **286 Python + 38 TS green**.

## [1.1.3] — 2026-12-12

### Session Correctness: Loopback Dev Testing, Background Lifecycle, Search Honesty
- **Loopback dev exemption (`policy.py`, `middleware/scope_gate.py`)**: in `live` mode with empty scope, literal loopback targets (`127.0.0.0/8`, `::1`, `localhost`) are allowed so agents can test their own dev servers (`curl http://127.0.0.1:8000/...` no longer blocked). Strictly literal-based: hostnames merely resolving to loopback, RFC1918, and metadata addresses remain denied; non-live modes unaffected. Also fixed pre-existing IPv6 mangling in `ScopeGateMiddleware._clean_host` (bracketed/bare IPv6 hosts were corrupted before matching).
- **Background task lifecycle (`sec_tools/code_tools.py`, CLI banner)**: tasks write pid sidecars; `atexit` cleanup kills still-running background tasks on process exit (no more orphaned servers holding ports after Ctrl+C); CLI banner warns about orphaned background tasks from dead parents with their pids.
- **Search honesty (`google_web_search`)**: provider failures are surfaced in `provider_errors` (never silent-empty results); dead DuckDuckGo HTML scrape replaced with the lite endpoint + tolerant parser (`_parse_ddg_results`); empty results now carry an explicit error telling the model not to treat them as "nothing exists".
- **Prompt discipline (`agents/graph.py`)**: supervisor + DevAgent rules — verify unfamiliar APIs via `inspect.signature`/installed docs/examples before coding against them (timeboxed archaeology, smoke-test early), macOS has no GNU `timeout` (use tool timeouts/background runs), loopback dev-server testing guidance.
- **Doctor truth (`cli.py`)**: `/doctor` force-rechecks PyPI for updates (bypasses the daily cache) and shows the running executable path, exposing PATH-shadowed stale installs.
- **Tests**: 9 new tests (`tests/test_1_1_3.py`) — loopback literal matrix (kernel + gate, DNS-to-loopback denied), bg cleanup kill, orphan detection (alive/dead pids), DDG parser shapes, search error surfacing, prompt-rule presence.

## [1.1.2] — 2026-12-12

### Resume From Anywhere + Post-Write Verification
- **Store discovery (`store.resolve_home`)**: state root is no longer cwd-only. Resolution walks cwd + up to 3 ancestors (stopping at `$HOME`) for a real-looking `.scopeforge` store (`runs/` or `providers.yaml`/`mcp.json`), so `--resume`, memory (wiki/RAG), skills, and fork snapshots work from any project subdirectory instead of silently starting empty in each new folder.
- **Global resume fallback (`session.select_resume_target`)**: when the project store has no matching run (or no runs at all), resume falls back to the global `~/.scopeforge` store and switches to it — `--resume` and explicit run IDs now work from any directory, not just where the session was created.
- **Post-write verification (`sec_tools/code_tools.py`)**: `edit_file` and completed `write_file` calls now run compile + import-smoke subprocess checks on `.py` files and append a `verification` verdict to the tool result. Import-time API hallucinations (nonexistent framework methods/classes) fail loud in the same turn with the traceback, instead of passing as "finished and tested". Timeout during import is reported as inconclusive, never silent-ok.
- **Tests**: 6 new tests (`tests/test_resume_verify.py`) — ancestor discovery, fresh-dir default, global fallback (latest + explicit ID), verification catching import hallucinations, compile-stage errors, and clean files.

## [1.1.1] — 2026-12-12

### Fork-Context Subagents (`agents/graph.py`)
- **`fork_context` on `invoke_subagent` and per-task in `spawn_subagents`**: `none` (default, fresh state as before), `full` (inherit parent messages + findings), or `summary` (compacted inheritance via `_compact_context`, sized to 16 so the header goal survives the agent loop's last-24 window). Invalid values return `[ForkError]` without executing. Composes with `worktree_name` isolation.
- **Snapshot threading**: every agent-loop entry stashes a shallow copy of `{messages, findings}` on the orchestrator; forked subagents consume that snapshot. Mock/offline deterministic subagent paths ignore fork_context (no live loop).
- **Tests**: 5 new tests (`tests/test_fork_context.py`) with a fake live model — full inheritance visible to the child, fresh start for `none`, summary compaction (header preserved, fewer messages), invalid-value rejection, tool-schema exposure.

## [1.1.0] — 2026-12-12

### Essential Gaps Closed (E1–E7)
- **AskUserQuestion (`sec_tools/code_tools.py`, CLI/TUI)**: agents can ask the operator structured questions (numbered options or free text) via `ask_user_question`, wired through `SecurityRuntimeContext.question_callback` — terminal panel + Textual `QuestionModal` transports, graceful unanswered result with no channel. Available to supervisor, specialists, and subagents.
- **Skill invocation controls (`skills/models.py`, `skills/manager.py`, `agents/graph.py`)**: frontmatter `allowed-tools` (union enforced per-turn in supervisor/dev/specialists/subagents; `ask_user_question` always exempt), `disable-model-invocation` (never auto-matched, explicit activation only), and `context: fork` isolated skills executed via the new `run_isolated_skill` tool in a fresh context with only their instructions + allowed tools. Fork skills are summarized in-prompt, never injected directly.
- **Agent self-service mode + messaging (`agents/graph.py`)**: `set_execution_mode` tool lets the model switch ScopeGate mode itself (validated, RunStore-synced); specialists (recon/audit/exploit + subagent roles) gained sender-bound `send_a2a_message`.
- **MCP session refactor + depth (`mcp.py`, `mcp_bridge.py`, `server.py`)**: single dispatcher reader thread replaces competing per-request readers (responses routed by id, notifications captured, EOF fails pending); `roots/list` answered with the workspace root; undeclared sampling declined honestly (`-32601`). HTTP MCP gains `auth_env` Bearer tokens (registry-persisted env *name*, never the secret; RPC `mcp.add` accepts `auth_env`).
- **Proxy support (`egress.py`)**: `proxy_for_host()` honors `HTTP(S)_PROXY`/`NO_PROXY`; proxied egress hosts route via the proxy (policy scope/address checks still pre-flight; DNS pinning is inapplicable through a proxy), direct hosts keep pinning. LLM clients were already proxy-aware via httpx defaults.
- **Distribution hygiene**: `publish.yml` now also creates the GitHub Release on tag pushes (`--generate-notes`); CI runs the full matrix on **Python 3.10–3.13 × {ubuntu, macos, windows}**; `scopeforge completion bash|zsh|fish` prints shell completions; CLI banner shows a once-daily cached PyPI upgrade notice.
- **Tests**: 14 new offline tests (`tests/test_1_1.py`) — question callback paths, skill frontmatter/matching/restriction filtering, isolated-skill registration, mode tool, specialist A2A, classifier env wiring, MCP roots round-trip against a stub server, `auth_env` header/registry, proxy selection, completions, version-notice cache. Full suite: **244 Python + 38 TS unit green** (local + CI), `tsc` and protocol drift check clean.

## [1.0.0] — 2026-12-12

### Stable Release: Full Claude Code Parity Sprint
Closes the top of `docs/claude-code-gap-analysis.md`. **230 Python + 38 TS unit tests green locally and in CI.**

- **Auto-mode LLM classifier (`middleware/approval.py`, `agents/graph.py`)**: `permission_mode="auto"` consults an operator-configured classifier (`SCOPEFORGE_AUTO_CLASSIFIER=1`, optional `SCOPEFORGE_CLASSIFIER_MODEL`) for non-hard-gated calls that would otherwise prompt. Hard gates (`SENSITIVE_TOOLS`, `mcp_*`, destructive/network shell) are never classifier-approved; errors/timeouts/garbage verdicts fail closed to the human approval flow; allow/deny verdicts cache per tool+args hash; scoped allow rules still win on "ask".
- **`/rewind` checkpoints (`rewind.py`, `sec_tools/code_tools.py`, CLI/TUI)**: every `edit_file`/`write_file`/`append_file` snapshots prior bytes (content-addressed blobs + JSONL manifest under `.scopeforge/rewinds/`). `/rewind [list|<batch_id>]` restores a whole batch atomically (created-by-agent files deleted); CLI + TUI parity.
- **Worktree isolation (`sec_tools/worktree_tools.py`, `agents/graph.py`)**: `worktree_create/list/remove/diff` tools manage `.scopeforge/worktrees/<name>` on `sf/<name>` branches; `invoke_subagent(..., worktree_name=)` and `spawn_subagents` per-task `worktree` run subagents with a copied `SecurityRuntimeContext` whose workspace is the worktree — parallel agents can't collide on files.
- **Background bash + Monitor (`sec_tools/code_tools.py`)**: `bash_background_run` (non-blocking, sandboxed like `bash_cli`, log-file output, hard timeout), `bash_background_status` (poll one/all with output tail), `bash_background_kill` (process-group kill). For long scans/builds/servers.
- **MCP depth (`mcp.py`, `mcp_bridge.py`, `agents/graph.py`)**: client gains `resources/list|read`, `prompts/list|get`, `tasks/get|result|cancel` over persistent stdio sessions; server notifications are captured (bounded) and `tools/list_changed` auto-refreshes discovery; exposed to agents as `mcp_list_resources`, `mcp_read_resource`, `mcp_list_prompts`, `mcp_get_prompt`, `mcp_task_action`.
- **Hackbot MCP persistence (`hackbot/mcp_server.py`)**: engine state loads/saves `<workspace>/.scopeforge/hackbot_state.json` (same file as native tools; `SCOPEFORGE_HACKBOT_STATE` override) — survives server restarts in Claude Code too.
- **RPC/TS parity (`protocol.json`, `server.py`, `apps/terminal`)**: new methods `mcp.health`, `mcp.tools`, `skills.list` (protocol regenerated, drift check green); TS terminal gains `mcp health`, `mcp tools`, and `skills` commands.
- **Tests**: 12 new offline tests (`tests/test_stable_1_0.py`) covering classifier semantics, background lifecycle, rewind round-trips via `edit_file`, worktree isolation on a temp git repo, MCP depth against a stub stdio server, RPC handlers, and hackbot state persistence across MCP restarts.

## [0.1.33] — 2026-12-12

### Claude Code Gap Closure: Tier-0 Honesty Fixes + Lifecycle Hooks
- **MCP honesty (`mcp_bridge.py`, `cli.py`, `tui/`)**: discovery failures are no longer cached for 60s (recorded in `MCPBridge.health()`, retried next call); doctor/status/banner now distinguish *registered* vs *enabled* vs *connected* (discovery-verified tool counts, surfaced errors) instead of counting config rows as "CONNECTED". LLM-path `add_mcp_server` and the mock dev path now refresh discovery immediately and report `tools_discovered` (callable from next turn); TUI `/mcp` already did this and now also refreshes the sidebar MCP tab. Sidebar Skills tab refreshes after installs.
- **Specialists get the full surface (`agents/graph.py`)**: recon/audit/exploit nodes now receive discovered MCP tools and matched skill instructions (previously supervisor/dev only); subagent resolution merges MCP tools into the role map (custom agents can allowlist `mcp_*` tools by name).
- **CLI parity (`cli.py`)**: new `/skill` (list/activate/deactivate/reload/install/toggle), `/tools` (callable built-ins + discovered MCP tools), and `/hooks` commands, with completer + help entries.
- **Lifecycle hooks (`hooks.py`)**: Claude Code-style `SessionStart`/`PreToolUse`/`PostToolUse`/`Stop` hooks from `<home>/hooks.json` + `.scopeforge/hooks.json` (matcher regex, stdin JSON payload, per-hook timeout, `clean_env` execution). `PreToolUse` exit 2 or `{"decision":"block"}` blocks before the middleware pipeline; `PostToolUse` stdout is appended to tool results (e.g. post-edit SAST); `SessionStart` stdout is injected into every node's engagement summary. See `docs/hooks.md`.
- **Docs**: `docs/claude-code-gap-analysis.md` (ROI-ranked parity backlog with live statuses), `docs/hooks.md`.
- **Tests**: 7 new offline tests (`tests/test_tier0_hooks.py`) — hook block/output/timeout semantics, bridge no-cache-on-failure + health, orchestrator hook wrapping, SessionStart injection. Full Python suite: 218 passed.

### OpenCode Go Provider Support (`models/presets.py`, `models/factory.py`, `llm_providers/factory.py`)
- **Canonical adapter presets**: `opencode-go` (OpenAI-compatible chat completions at `https://opencode.ai/zen/go/v1` — GLM/Kimi/DeepSeek/MiMo families) and `opencode-go-anthropic` (Anthropic Messages API at `https://opencode.ai/zen/go` — MiniMax/Qwen families), both Bearer/`x-api-key` via `OPENCODE_API_KEY` credential refs, wired through `build_adapter`.
- **Session routing header**: adapters gained generic `extra_headers` support; both Go presets send a per-instance `x-opencode-session` header (Zen sticky routing + prompt-cache warmth).
- **LangChain stack**: `CUSTOM` providers with an `opencode.ai` base now inherit `OPENCODE_API_KEY` and get the session header automatically (previously they hard-fell-back to mock). `/model add … https://opencode.ai/zen/go/v1` works via existing CUSTOM detection.
- **Tests**: 6 new offline tests (`tests/test_opencode_go.py`) — preset registration, header composition (auth + session), factory routing, base-URL override, and env-key inheritance (no mock fallback).

## [0.1.31] — 2026-12-12

### Autonomous Hackbot Planner (`hackbot/`, skill + MCP + agent tools)
- **Attack-Surface Graph & A\* Paths (`hackbot/graph.py`)**: Typed graph (host/service/endpoint/parameter/technology/identity/auth/data) with deterministic node IDs and idempotent ingestion; attack paths to data stores/auth boundaries via A\* with exact reverse-Dijkstra heuristic over −ln(probability) edge costs, so chained scenarios are composed from observations — not a fixed checklist.
- **Coverage Ledger (`hackbot/coverage.py`)**: Asset × 12-dimension matrix (`discovery`…`observability`) with explicit states; untouched/queued cells surface as recon-debt `coverage_gaps` so assets are never silently "done".
- **Observation-Driven Hypotheses (`hackbot/planner.py`)**: Hypotheses generated from graph patterns (object-id + auth boundary ⇒ BOLA; authed siblings beside an open endpoint ⇒ auth anomaly; URL-accepting params ⇒ SSRF; dangling CNAME ⇒ takeover; tech+version ⇒ CVE reachability), scored by expected information gain, updated Bayesian-style from falsifiable outcomes (`positive`/`negative`/`inconclusive`), pruned/ruled-out on evidence. Promotion to confirmed findings still requires `verify_finding_proof`/`ProofGate`.
- **Tool Pickup & Parallel Scheduler (`hackbot/toolpick.py`, `hackbot/scheduler.py`)**: Capability registry over real ScopeForge tools ranked by output-match, cost, egress, and footprint (passive-first, low-noise profiles); parallel execution with AIMD adaptive concurrency, per-host token-bucket pacing, jitter, timeouts, and per-host circuit breakers driven by rolling target-health metrics.
- **Engine OODA Loop (`hackbot/engine.py`)**: Observe→Orient→Decide→Act orchestration with artifact adapters (`parse_security_artifact` HAR/OpenAPI, `map_attack_surface` routes) and JSON state persistence; the engine itself performs no network I/O — live tests flow through existing gated tools only under authorized live scope.
- **Surfaces**: LangChain tools `hackbot_ingest_plan` / `hackbot_ingest_tool_result` / `hackbot_apply_result` / `hackbot_status` in `ALL_SUITE_TOOLS` (state in `.scopeforge/hackbot_state.json`); bundled `autonomous-hackbot` skill (repo `skills/` + seeded `DEFAULT_SKILLS` so it ships in the wheel); stdio MCP server `scopeforge-hackbot-mcp` (`hackbot/mcp_server.py`, stdlib-only JSON-RPC) auto-seeded disabled in `MCPBridge` — enable with `/mcp enable hackbot`, or from Claude Code / any MCP client via `claude mcp add scopeforge-hackbot -s user -- scopeforge-hackbot-mcp`.
- **Tests**: 12 new offline tests (`tests/test_hackbot.py`) covering graph search, coverage, hypothesis generation, Bayesian prune/promote, scheduler circuit breakers, the OODA loop with a fake executor, and an MCP stdio round-trip. Full Python suite: 205 passed.

### Platform/CI Robustness
- Windows sandbox env passthrough (`SYSTEMROOT`/`WINDIR`/`COMSPEC`/`PATHEXT`/`OS`/`USERPROFILE` in `sandbox.py`), UTF-8 stdio reconfiguration in the engine server, headless-CI tkinter skip in TUI clipboard, and e2e path/launcher fixes.

## [0.1.30] — 2026-12-07

### Unified Harness Workflows (`RunStore`, `EvidenceVault`, `ProofGate` & `--resume`)
- **Cross-Surface State Unification (`session.py`, `graph.py`, `cli.py`, `tui/app.py`)**: Wired interactive CLI and Textual TUI runs cleanly to durable `RunStore` events, SHA-256 `EvidenceVault` records, `ProofGate` verification, and `--run` / `--resume` session restoration (`resolve_home()` `SCOPEFORGE_HOME` isolation).
- **Workflow Slash Commands**: Added `/run`, `/resume`, `/case`, `/evidence`, `/policy`, `/coverage`, `/findings`, `/bundle`, and `/report` parity across CLI and TUI.

### Claude Code-Style Execution Core (Track 2 High-ROI Core)
- **Continuous Live Planner & Parallel Subagents (`graph.py`)**: Live LLMs stay in the continuous `supervisor` ReAct planner loop across mixed coding and security workflows (preserving `mock-secops` keyword routing and explicit `/agent` / shell / search prefixes), with `spawn_subagents` concurrency via `asyncio.gather`.
- **Structured Compaction & Hierarchical Instructions (`graph.py`, `session.py`, `cli.py`, `tui/app.py`)**: Added structured live-LLM compaction inside the ReAct loop and shared `/compact` summarization persisting `context.compact` checkpoints to `RunStore` across `--resume`, plus hierarchical `CLAUDE.md`, `SCOPEFORGE.md`, and `.scopeforge/rules/*.md` loading.
- **Read-Before-Edit Staleness Guard (`sec_tools/runtime.py`, `sec_tools/code_tools.py`)**: Snapshots file SHA-256 + mtime on `view_file`, blocks `edit_file` / `write_file` when files change externally on disk, and refreshes snapshots after successful edits.
- **Granular Permissions, Scoped Rules & Diff Previews (`middleware/approval.py`, `cli.py`, `tui/`)**: Added `--permission-mode` and `/permissions` (`default`, `accept-edits`, `plan-only`, `auto`), persistent `.scopeforge/permissions.json` `allow`/`deny` rules, unified diff previews with `[s]`/`ALLOW RULE (S)` prompts, while preserving fail-closed gates on `SENSITIVE_TOOLS`, `mcp_*`, and destructive/network shell commands.

### Packaging Hygiene
- Replaced placeholder scope example in `cli.py`, removed unused `llama-index-core` requirement (SQLite FTS5 + BM25 is built in) and accidental `sourceforge` script alias, and updated packaging docs.

## [0.1.29] — 2026-12-06

### CLI UX Alignment, Startup Warning Fix & Mock Hygiene
- **CLI Banner & Prompt Box Alignment (`cli.py`)**: Aligned welcome `Panel`, top `╭─ [MODE] ...╮`, and bottom `╰...╯` prompt rules to identical width (`_prompt_box_width()`), replaced blank empty `Scope:` output with `(none — empty scope denied; use /scope add <target>)`, corrected `"SQLite FTS5 RAG online"` label, and added `"artifacts"` to CLI `--mode` choices.
- **Startup Warning Suppression (`__init__.py`, `cli.py`)**: Set `PYDANTIC_DISABLE_PLUGINS=__all__` (and filtered Pydantic entrypoint plugin warnings) before `pydantic`/`langchain` imports so broken third-party plugins (e.g., `logfire-plugin` version skew) do not pollute terminal output on startup.
- **Offline Mock Hygiene & Test Config Isolation (`llm_providers/mock.py`, `tests/conftest.py`)**: Removed residual synthetic nginx/SQLi/CVE outputs from `MockSecOpsChatModel`, fixed typo (`reproducible`), made greeting replies concise, and isolated `SCOPEFORGE_HOME` during `pytest` runs so test suites never overwrite the workspace `.scopeforge/providers.yaml`.

## [0.1.28] — 2026-12-06

### Cross-Platform Linux Sandbox Fix & CI/PyPI Release
- **Linux `bwrap` / `unshare` Probe & `/tmp` Bind**: Added explicit `--net` / `--unshare-net` user-namespace probes in `sandbox.detect_sandbox_backend()` so unprivileged Linux hosts (e.g. Ubuntu 24.04 AppArmor runners) fall back safely to `rlimit-only` instead of failing child processes, and replaced `--tmpfs /tmp` in `bwrap` with `/tmp` binding + sensitive home dotfile masking (`.ssh`, `.aws`, `.gnupg`, `.kube`) so temp-script MCP servers work seamlessly on Linux CI.

## [0.1.27] — 2026-12-06

### Security Hardening & Kernel Unification
- **Fail-Closed Scope & Policy Integration**: Empty default `ScopeGateConfig.scopes = []` (`loader.py`), disabled prompt URL scraping (`auto_adapt=False`), removed LLM-accessible `add_authorized_scope` tool, and delegated destination + SSRF/RFC1918/metadata checks in `ScopeGateMiddleware` directly to `policy.py`. Gated `bash_cli`, `bash_security_exec`, `capture_screenshot`, target-bound `google_web_search`, and `mcp_*`.
- **Fail-Closed Approvals, Redaction & Audit Chain**: Updated `ApprovalGateMiddleware` to deny when `approval_callback is None`, wired live `ApprovalModal` handling in TUI (`tui/app.py`) and interactive confirmation in CLI (`cli.py`), implemented `RedactionMiddleware.before_llm()` scrubbing (relaxed only for local endpoints), stopped exporting `providers.yaml` secrets into global `os.environ`, and added hash-chained audit integrity (`AuditLoggingMiddleware.verify_chain()`).
- **DNS-Rebinding Pinning & Cross-Origin Header Hygiene**: Added `Decision.resolved_ips` in `policy.py`, pinned socket IP resolution via `_make_pinned_client` (`egress.py`), enabled TLS verification by default (`verify_tls=True`), fixed `action_headers()` to preserve authorized initial headers + explicit `X-Actor` while letting `strip_auth_headers()` strip credentials strictly cross-origin.
- **OS Sandboxing & Workspace Path Confinement**: Added stdlib-only `sandbox.py` (`clean_env`, `detect_sandbox_backend`, `sandbox_status`, macOS Seatbelt / Linux `bwrap`/`unshare`, POSIX rlimits) wired across `tools.py`, `code_tools.py`, `sec_tools/tools.py`, and `mcp.py`. Added `_validate_workspace_path` blocking credential dotfiles (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `.scopeforge/providers.yaml`, `.git/hooks`) and confining writes to workspace/temp directories.

### Real Security Tools, Code Intelligence & RAG/MCP Upgrades
- **Replaced Mock Outputs**: Replaced stubbed `recon_port_scan`, `web_surface_probe`, `sast_code_audit`, `cve_advisory_search`, `falsifiable_poc_runner`, and hardcoded `FIND-001`–`003` displays with real async banner/TLS/Egress inspection, lockfile + OSV/NVD lookup, real baseline-vs-variant HTTP PoC execution + `ProofGate` validation, and isolated `SecurityRuntimeContext.actor_sessions` credential injection.
- **Code Intelligence & Intra-Procedural SAST**: Added `map_attack_surface` (frameworks, HTTP routes, auth-guard hints, lockfiles, scanner availability) and `trace_code_symbols` in `artifact_tools.py`; upgraded `sast_code_audit` with Python intra-procedural taint analysis (SQLi, CMDi, SSRF, path traversal, SSTI, JWT `verify=False`, missing-auth/IDOR route detection) and JS/TS/Go sink rules; upgraded `edit_file(replace_all=...)` and `grep_search(context_lines=...)`.
- **Persistent MCP, SQLite FTS5 RAG & Parallel Tool Batches**: Added persistent stdio JSON-RPC sessions + Pydantic schemas in `mcp.py`/`mcp_bridge.py`, replaced RAG backend in `rag/engine.py` with offline SQLite FTS5 + BM25 (removing heavy SQLAlchemy/LlamaIndex import overhead), and added concurrent execution for read-only tool batches in `MultiAgentSecOpsOrchestrator`.

### Packaging & Documentation
- Synchronized package version (`0.1.27`) across `services/engine/pyproject.toml` and `scopeforge_engine/__init__.py`, added PyPI `[project.urls]`, and refreshed `README.md`, `services/engine/README.md`, `docs/tools.md`, and `docs/cybersecurity_harness_comparison.md`.
- Added `services/engine/tests/test_security_hardening.py` and updated legacy mock assertions in `test_new_suite.py` and `test_clipboard.py`.

## [0.1.26] — Previous Release
- Resolved Python 3.11 f-string syntax issue in `cli.py` (fixed missing `ProviderType` import in `0.1.27` hardening pass).

## [0.1.25] — Previous Release
- Added session resume/context UX, compact tool cards, and hardware telemetry banner.

## [0.1.24] — Previous Release
- Added rich markdown streaming, text tool extraction, plan mode approval gate foundation, and Cython Shadow import compatibility guard.

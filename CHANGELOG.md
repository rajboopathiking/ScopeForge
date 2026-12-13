# Changelog

All notable changes to ScopeForge are documented in this file.

## [1.7.2] — 2026-12-13

### Fast-Fail False-Positive Fix
- **Plan-mode network fast-fail now matches command position only** (`sec_tools/code_tools.py`): the 1.7.1 whole-string regex incorrectly fast-failed harmless commands mentioning install/download words in arguments or text (`grep -rn curl src/`, `echo npm install is slow`, `cat README.md | grep -c wget`). Detection now splits on shell separators and inspects each segment's head token (skipping env assignments/`sudo`/`timeout` wrappers, `shlex`-parsed), so only real install/download commands in command position fast-fail. Regression tests include a plan-mode `grep -rn curl` executing successfully. 315 Python + 48 TypeScript green.

## [1.7.1] — 2026-12-13

### Fix Bundle: Plan-Mode Fast-Fail, Header-Aware Budget, Toolchain Caches
- **Plan-mode network fast-fail** (`sec_tools/code_tools.py`): install/download-shaped commands (`npm/pnpm/yarn/bun install|add|ci`, `pip install`, `uv pip|add|sync`, `curl`, `wget`, `git clone|pull|fetch`) in non-live modes now return an instant, explainable error ("switch to live mode first") in both `bash_cli` and `bash_background_run`, instead of hanging on sandbox-denied network until the 120–180s bash timeout (run_0008/1.7.0 traces: npm retries dropped connections). Supervisor prompt rule 16: escalate to live before installs; run long installs via `bash_background_run` + poll.
- **Header-aware compaction budget** (`agents/graph.py`): the token budget is now a *history* allowance — compaction triggers when estimated history tokens (total − fixed system-header estimate) exceed the budget. A large fixed prompt/tool catalog (measured ~15k tokens for the supervisor, more with MCP tools) can no longer by itself retrigger per-iteration compaction; the 96-message backstop falls back to count compaction when estimated tokens are under budget.
- **Seatbelt toolchain caches** (`sandbox.py`): macOS writable allowlist gains `~/.cargo`, `~/.rustup`, `~/Library/pnpm/store`, `~/.local/share/pnpm`, `~/go/pkg/mod`, `~/go/bin`, `~/.m2`, `~/.gradle`, `~/Library/Caches/go-build` — cargo/pnpm/go/maven/gradle builds previously got EPERM inside the sandbox even in live mode.
- **Tests**: 5 new tests (`test_plan_network.py`, huge-header compaction case). 314 Python + 48 TypeScript green.

## [1.7.0] — 2026-12-13

### Persistent Task Ledger (Senior-Dev Plan Tracking)
- **Task ledger on RunStore** (`task_ledger.py`, `agents/graph.py`): ordered tasks (`pending`/`in_progress`/`completed`/`blocked`) persist to additive `tasks.json` in each run directory via atomic writes. New `todo_write`/`todo_read` orchestrator tools instruct plan-first workflow (create tasks before executing, exactly one `in_progress`, mark `completed` only after verification, `blocked` with a note when stuck); errors are fail-soft JSON (including the no-active-run case). The ledger summary is injected into every turn's engagement state, so progress survives compaction and resume instead of being re-derived — and re-explored — from chat history (the `run_0008` failure mode: 20M tokens re-listing/re-reading with no progress memory).
- **Tests**: 5 new tests (`test_task_ledger.py`) — persistence/order/update, invalid-input rejection, corrupt-file tolerance, tool round-trip + summary injection, no-active-run errors. 309 Python + 48 TypeScript green.

## [1.6.0] — 2026-12-13

### Token-Aware Context Compaction
- **Estimated-token budget replaces the >24-message trigger** (`agents/graph.py`): the ReAct loop no longer pays an LLM summary call on nearly every iteration once history passes 24 messages (52 compactions / 10M+ tokens in `run_0008`). `_estimate_messages_tokens` (conservative chars/3 + tool-args + per-message overhead) gates compaction against `SCOPEFORGE_CONTEXT_TOKEN_BUDGET` (default 32000, floor 4000, invalid → default) with a 96-message backstop. Over budget, `_compact_context_token_aware` keeps the header (system prompt + original goal) plus the newest tail within ~60% of budget, preserving AIMessage↔ToolMessage pairing and the same digest format — so the existing LLM-summary replacement and `record_compaction` RunStore checkpointing apply unchanged. Mock/fork/synthesis paths still use `_compact_context`; an explicit non-default `max_messages` keeps legacy count behavior for existing callers.
- **Tests**: 6 new tests (`test_token_context.py`) — estimator, budget resolver, under-budget no-compact/no-LLM-call, over-budget header+pairing preservation, mock digest fallback, legacy `max_messages` compatibility. 304 Python + 48 TypeScript green.

## [1.5.9] — 2026-12-13

### Stop the Waste: Browser-Verification Rabbit Holes and Cache Self-Invalidation
- **Turn cache survives shell commands**: Tier-B listings (`list_mcp_servers`, CVE search, scope/cases/evidence, git status/diff) were flushed by *every* non-read tool, so the agent re-ran them after each `bash_cli` call (run_0008: repeated MCP inventories + CVE "next" lookups). Only session-mutating tools (`evidence_recorder`, `add_mcp_server`, `install_skill`, `create_skill`, case creation) now invalidate the turn cache.
- **Screenshot preflight**: `capture_screenshot` checks for a Playwright Chromium binary (PLAYWRIGHT_BROWSERS_PATH / `~/Library/Caches/ms-playwright` / `~/.cache/ms-playwright`) before launching and fails fast with an install hint — instead of launch→fail→retry→pivot through Ego/REA/CDP with 30–60s timeouts each.
- **OpenRouter reasoning**: `_extract_chunk_reasoning` now parses `reasoning_details` (text + summary parts) in addition to `reasoning_content`, so thinking actually surfaces for OpenRouter-routed reasoning models.
- **Decision intents trim at word boundaries** instead of cutting mid-word.

### Analysis of the waste (why the previous transcript burned 557s / $30)
The agent spent most of the turn rotating through five browser-capture paths (Playwright missing binary → Ego CLI sandbox-blocked bootstrap → REA MCP schema error/timeout → Ego headless 60s hang → CDP exit 133 sandbox crash), because each tool switch reset every repeat counter and the sandbox blocks exactly the primitives browsers need (mach bootstrap, ps, crashpad files). Repeated SAST/CVE/probe cycles were re-executed because bash calls flushed the session cache. Fixes above remove the repeat-execution and fail-fast the impossible paths; per-goal (cross-tool) loop detection remains a model-quality matter.
- **Tests**: session-cache survival, screenshot preflight (missing browser), OpenRouter reasoning_details. 298 Python + 38 TypeScript green.

## [1.5.8] — 2026-12-13

### Visible Thinking + Decision Lines (opencode/Claude-Code-style transparency)
- **Thinking stream**: providers that expose reasoning (Anthropic extended thinking, OpenRouter/DeepSeek `reasoning_content`) now stream it as a separate dim/italic block under a `🧠 Thinking` header, before the visible answer. Extractors cover content thinking-blocks, `additional_kwargs`, and `response_metadata`; providers without reasoning simply show nothing. Toggle with `/thinking on|off` (CLI slash command + help); TUI renders a dim "🧠 Thinking" transcript entry and ignores reasoning for `last_agent_response`.
- **Decision lines**: before each tool batch the orchestrator emits a machine-derived `decision` event — `◆ Decision · Supervisor · 2 calls → view_file, bash_cli` — with the model's own last visible line as optional intent (never fabricated). CLI prints it as one dim line above the tool cards; TUI adds it to the transcript.
- **Plumbing**: `run(on_thinking=...)` + `_thinking_callback_var` (mirrors the token-stream contextvar, so subagent loops inherit it); streaming attempts 1–3 emit reasoning deltas; aggregated/empty-content fallbacks emit reasoning once.
- **Tests**: reasoning extractor shapes, end-to-end thinking+decision emission, CLI `/thinking` toggle. 296 Python + 38 TypeScript green.

## [1.5.7] — 2026-12-13

### Final Loop Fix: Cross-Turn Memory (cache + guard) and Playwright Cache Access
- **Cross-turn read cache (fingerprint-keyed)**: `view_file`, `grep_search`, `glob_files`, `map_attack_surface`, `trace_code_symbols`, `sast_code_audit` results now persist across turns within a run, keyed by file `mtime_ns:size` or directory fingerprint (+args). Re-reading unchanged files after `--resume`/`continue` is served from cache instead of re-burning tokens and tool time; editing a file changes its mtime and automatically invalidates just that entry. Nonexistent files are never cached. Session-state listings (`list_mcp_servers`, `get_scope_status`, `run_list_*`, CVE lookup, git status/diff) remain per-turn cached so they never go stale.
- **Loop guard persists per run**: identical-call counts survive turn boundaries (the `start→curl→kill`, then `continue`, again cycle no longer resets each `run()`). Counts reset when the tool's result actually changes (result-hash keyed) or when the guard stops a turn, and are bounded (512 keys). Same 3-warning/6th-call-block thresholds with accurate cross-turn wording.
- **Sandbox allows browser tooling caches**: seatbelt writable paths now include `~/Library/Caches/ms-playwright` and `~/Library/Caches/pip` — `python -m playwright install chromium` no longer fails EPERM (verified live inside the sandbox).
- **Tests**: cross-turn guard persistence + fingerprint cache/mtime invalidation + per-turn session-listing semantics (4 new tests). 293 Python + 38 TypeScript green.

## [1.5.6] — 2026-12-13

### Loop Guard Sees Through Volatile Args (start→verify→kill cycles stop)
- **Normalized guard keys**: loop-guard identity now replaces `task_id` values, `bg_<hex>` log paths, and UUIDs before counting. Previously a repeated `bash_background_run → curl-verify → bash_background_kill` cycle evaded detection forever because every call carried a fresh task id / log filename (run_0008 transcript: 12 identical cycles until Ctrl+C).
- **Lifecycle tools block**: `bash_background_run`/`bash_background_kill` join `MUTATING_TOOLS`+discovery tools as guard-blocking at the 6th equivalent call (warn at 3rd). `bash_background_status` polling stays warn-only.
- **Prompt rule 15 closed loophole**: re-verifying an unchanged result (same build/probe outcome already obtained) counts as finished — conclude with the final answer instead of repeating verification.
- **Tests**: `_loop_guard_key` normalization unit test + varying-task-id lifecycle cycle stops at sixth. 291 Python + 38 TypeScript green.

## [1.5.5] — 2026-12-13

### SAST Excludes Build Artifacts; Single-Author Metadata
- **SAST directory scans skip generated code**: `IGNORED_DIRS` now includes `.next`, `.nuxt`, `.svelte-kit`, `.cache`, `coverage`, `out`, `.output` (in addition to `node_modules`, `dist`, `build`, …). Previously a Next.js app audit scanned 82 files with 151 findings, mostly `.next/` build artifacts.
- **Single-author identity**: package metadata author and all git history unified to `rajboopathiking <rajboopathiking@gmail.com>` — the sole author/contributor across every commit, branch, and tag.
- **Tests**: `test_sast_excludes_build_artifacts` regression. 289 Python + 38 TypeScript green.

## [1.5.4] — 2026-12-13

### Harness Efficiency (from run_0008 transcript analysis)
- **Within-turn read-tool cache**: identical `view_file`/`grep_search`/`glob_files`/`list_mcp_servers`/`get_scope_status`/`run_list_*`/`map_attack_surface`/`sast_code_audit` etc. calls in one turn execute once and reuse the result (8 KB of context per duplicate saved). Cache clears at every `run()` start and on any non-read tool execution. Loop guard semantics unchanged.
- **✗ mislabeling fixed**: tool-result cards (CLI + TUI) classified errors by substring — file *contents* containing `error:` (e.g. an API route returning `{error: ...}`) rendered successful reads as failures. Classification now uses structured payloads (`success`/`status`/`return_code`); substring cues remain only for plain text.
- **Sandbox user caches writable**: seatbelt profile now allows `~/.npm-cache`, `~/.npm`, `~/.cache` — previously `npm install` inside the sandbox died with EPERM on the default cache dir and burned several turns on workarounds.
- **MCP warning spam suppressed**: dynamic args-schema creation filters pydantic field-shadow `UserWarning`s (MCP tools exposing a `json` field warned on every discovery cycle).
- **Prompt rule 15 — finish the requested work**: the supervisor prompt now forbids ending a turn with a status summary while requested build/fix steps remain; implement + verify first, answer last.
- **Tests**: new `test_harness_efficiency.py` (5 tests); loop-guard tests updated (`list_mcp_servers`/`view_file` repeats execute once via cache). 288 Python + 38 TypeScript green.

## [1.5.3] — 2026-12-13

### No Block Gate: Advisory Policy Kernel + ApprovalGate Passthrough
- **`policy.decide()` never blocks**: the full kernel evaluation (scope, SSRF/metadata, method, budgets, freshness, approval) still runs, but every would-be denial becomes `allowed=True` with reasons prefixed `advisory (would deny):`. DNS still resolves best-effort per hop so Egress IP-pinning works on out-of-scope targets. `_decide_enforcing()` retains the raw fail-closed verdicts. `web_surface_probe` on `http://127.0.0.1:3100/` with empty scope now completes (200) instead of returning `BLOCKED`.
- **ApprovalGate is a non-blocking passthrough**: deny rules, plan-only mode, classifier verdicts, and approval callbacks are no longer enforced in `before_tool` (rule/mode state remains inspectable via `/permissions`). Egress per-host rate limiting and stop signals are advisory; tool sandbox network allowance no longer depends on run mode; `recon_port_scan` target validation is advisory (only empty host / DNS failure hard-errors, since a scan is then impossible).
- **Tests**: 31 tests updated to advisory/no-block semantics; pure-kernel tests now target `_decide_enforcing`; new `test_policy_decide_never_blocks` + `test_approval_gate_never_blocks` guards. 283 Python + 38 TypeScript green.

## [1.5.2] — 2026-12-13

### ScopeGate Removed Entirely
- **ScopeGate deleted, not just uninstalled from the pipeline**: `middleware/scope_gate.py` and `scripts/scopegate_ctl.py` removed; `pipeline.get_scope_gate()` gone. Nothing at the middleware layer blocks tool execution for scope reasons — the deterministic policy kernel (`policy.py::decide`) inside Egress/tools still enforces included scope, SSRF/metadata blocking, and zero-egress plan/artifacts modes, and `ApprovalGate` still gates sensitive actions. Authorized scopes now live on `pipeline.authorized_scopes` (seeded by `create_default_pipeline`, hydrated/persisted via engagement sync in `session.py`, edited via `/scope` in CLI/TUI and `add_authorized_scope`); `ScopeGateConfig` renamed `ScopeConfig` (legacy `scopegate.json` still readable).
- **Tests/docs**: gate unit tests rewritten against the policy kernel (`test_policy_kernel_*`, kernel loopback matrix); new `test_no_scopegate.py` guards module/pipeline absence. 281 Python + 38 TypeScript green.

## [1.5.1] — 2026-12-12

### Revert to v1.4.7 Codebase
- **Reverts the v1.5.0 merge** (`88d5c15`, token-safety port) following session-instability reports. Codebase is byte-identical to v1.4.7 (`8a47316`) except this version bump. The token-safety work remains preserved on branch `token-safety-1.4.4-local` for selective re-land behind stricter session-stability gates; v1.5.0 remains published on PyPI (immutable) but is superseded by this release — `pip install -U scopeforge` now lands on the v1.4.7 codebase.

## [1.4.7] — 2026-12-12

### Sandbox File-Size Limit + Discovery Loop Guard
- **Sandbox `RLIMIT_FSIZE` raised 64 MiB → 2 GiB** (`sandbox.py`): the previous hard cap (soft == hard, so children could not raise it) truncated legitimate large files produced by `bash_cli`/`bash_background_run` subprocesses — e.g. Next.js's ~70 MB SWC `.node` binary during `npm install` failed with `EFBIG`/bus error inside ScopeForge while succeeding in a plain terminal (`run_0008`). The 2 GiB bound retains runaway-disk protection while letting package installs, models, and build artifacts complete.
- **Loop guard stops identical discovery calls**: pure-discovery tools (`list_mcp_servers`, `list_skills`, `get_scope_status`, `hackbot_status`, incl. MCP-namespaced `*hackbot_status`) now stop at the 6th identical (tool + canonical args) call like mutating tools, instead of warn-only — `run_0008` burned 20M+ tokens re-listing MCP servers. Polling (`bash_background_status`) and read-after-write (`view_file`) remain warn-only.
- **Tests**: 283 Python + 48 TypeScript green (new 70MB-write rlimit test, discovery-loop stop test).

## [1.4.6] — 2026-12-12

### ScopeGate Removed from Default Pipeline; Stop-Exact Checkpoints
- **ScopeGate removed from the default pipeline (owner decision)**: `create_default_pipeline()` no longer installs `ScopeGateMiddleware`, so no tool call is blocked at the middleware layer for any tool (supersedes the 1.4.5 screenshot-only exemption; includes the `bash_cli` extraction false positives seen in `run_0008`). The class remains importable for explicit use; `ApprovalGate` (sensitive-action authorization) and `AuditLoggingMiddleware` remain. All `get_scope_gate()` callers were already `None`-safe; mode/scope persistence without a gate is fixed in `session.py`/`cli.py`/`tui/app.py`/`graph.py` (mode falls back to ApprovalGate, `/scope` persists `included_assets`, resume persists explicit `--mode` overrides, `/policy import` derives scope from imported policy hosts). Five coupled tests updated to the no-gate default; direct `ScopeGateMiddleware` unit tests unchanged.
- **Stop-exact slice checkpoint**: checkpoints are now also written once at loop exit (loop-guard stop, ceiling exit, normal finish, exception path) through one fail-soft `_write_slice_checkpoint()` helper — `run-state.json` records the exact stop iteration instead of a stale slice boundary. Boundary writes remain for kill-9 durability mid-turn.
- **Blocked-call audit event**: loop-guard-blocked calls now emit the `tool_result` stream callback like executed calls, closing the `tool.call`-without-result gap in `events.jsonl`.
- **Tests**: 281 Python + 48 TypeScript green.

## [1.4.5] — 2026-12-12

### ScopeGate: Local Screenshot Exemption
- **`capture_screenshot` with a `file:` URL is allowed in live mode with empty authorized scope** (`middleware/scope_gate.py`): local-file screenshots perform no network egress, mirroring the existing literal-loopback exemption (`http://127.0.0.1:<port>` already allowed). Regression from `run_0008`: `file:///.../index.html` was denied, the model retried with no arguments, and the loop guard stopped the turn. The no-target block message now includes an actionable `url=`/`output_file=` hint (loopback dev-server and `file://` examples) so the model can self-correct. Remote targets, no-target calls, non-live modes, and all other tools remain blocked exactly as before — ScopeGate itself is unchanged.
- **Tests**: 5 new tests (`test_scopegate_screenshot.py`); suite 280 Python + 48 TypeScript green.

## [1.4.4] — 2026-12-12

### Minimal Long-Running Execution (Steps 1–4)
Selective, minimal re-land of long-running reliability on the 1.4.3 stable line — no context-manager extraction, task ledger, detached processes, pause/resume, budgets, or scope-authorization changes.
- **Iteration slices (`agents/graph.py`)**: `max_iterations` is now the slice size (default 25, unchanged at all call sites). The existing ReAct loop continues from the existing message state across slice boundaries instead of forcing synthesis, preserving pending tool observations, until a per-turn ceiling (default 200; `SCOPEFORGE_MAX_ITERATIONS_PER_TURN=25` restores legacy behavior exactly). Forced synthesis fires only at the ceiling. Return `token_usage` gains additive iteration/slice/ceiling stats.
- **Loop guard (`agents/graph.py`)**: identical (tool + canonical-args) calls are counted per turn. A warning is injected once at the 3rd identical call; the 6th identical call to a `MUTATING_TOOLS` tool is blocked before execution and the turn stops with an explicit loop-guard response (`loop_guard_stopped` recorded). Read-only repeats (polling) only warn and never stop; distinct arguments never trigger.
- **Minimal slice checkpoint (`agents/graph.py`, `session.py`)**: at each slice boundary one additive `slice_checkpoint` key (schema/iteration/slices/ceiling/executed tool calls) is written into `run-state.json` via the existing `RunStore.update_run`. Observational only — no replay or automatic side-effect recovery; write failures never break a turn. `restore_session_state` surfaces it (`None` for legacy runs) and the engagement summary shows a one-line last-checkpoint indicator after resume.
- **Tests**: 11 new tests (`test_iteration_slices.py`, `test_loop_guard.py`, `test_slice_checkpoint.py`, `test_long_running_integration.py`) — 25-iteration legacy mode, 30/65-iteration continuation, loop-guard warn/stop/polling/distinct-args, checkpoint boundary/fail-soft/legacy-restore, and a 65-iteration single-turn integration run through `orchestrator.run()`. Suite: 275 Python + 48 TypeScript green.

## [1.4.3] — 2026-12-12

### Revert to v1.1.3 Codebase (Known-Good)
- **Full revert of the 1.2.x–1.4.x reliability line** (scope HITL tool, iteration slices, token context, checkpoints, task ledger, fork sync, prompt caching, detached processes, execution budgets, approval history, structured subagents, liveness, LSP diagnostics) following session-instability reports. Codebase is byte-identical to v1.1.3 (`08a8878`) except this version bump — v1.1.3 is the last known-good release and the supported line again.
- **1.2.0 / 1.2.1 preserved for future direction**: tags `v1.2.0`/`v1.2.1` and branches `release/1.2.0` (`47a7148`) / `release/1.2.1` (`57b729e`) retain that work for selective re-land behind stricter regression gates. PyPI versions 1.2.0–1.4.2 remain published (immutable) but are superseded by this release; `pip install -U scopeforge` now lands on the 1.1.3 codebase.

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

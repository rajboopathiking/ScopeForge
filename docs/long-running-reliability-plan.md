# Long-Running Reliability Plan

> Goal: make ScopeForge a **durable agent execution system**, not a
> conversation with a tool loop. Core principle: *the agent must never depend
> on conversation history alone to remember what it is doing.* Every task has
> persistent state, explicit permissions, recoverable execution, and
> controlled budgets.
>
> This plan supersedes the relevant parts of
> [`claude-code-gap-analysis.md`](claude-code-gap-analysis.md) for execution
> reliability. Status values below are re-derived from code (Phase 0 baseline),
> not carried over from earlier line numbers.

## Current-state map (Phase 0 baseline, verified against code)

| Component | Exists today | Gap |
|---|---|---|
| Durable store | `RunStore` append-only `events.jsonl` + `run-state.json` + `engagement.json` per run; `resolve_home` ancestor discovery (≤3 levels) + global `~/.scopeforge` resume fallback (1.1.2) | No checkpoint versioning/reconciliation on resume; in-flight tool calls are not resumable |
| Supervisor loop | ReAct loop in `agents/graph.py` (`_execute_react_agent_loop`), hard cap `max_iterations=25`, forced synthesis at cap | No continuation slices; cap burns on exploration; no repeated-call loop detection |
| Context assembly | Last-24-**messages** window (`prompt_msgs`), `_compact_context` (24 msgs) + LLM compaction (`_compact_messages_with_llm`), token estimate heuristic exists in `models/types.py:estimate_tokens` but unused by the loop | Message-count ≠ tokens: one 12k-char tool output ≈ 3k tokens counts as 1 message; goal header can fall out of the window (proven by fork-summary bug, fixed by compacting to 16) |
| Task progress | Hackbot coverage ledger + hypotheses (security tasks only, `.scopeforge/hackbot_state.json`); engagement summary in prompt (mode/scope/**counts**) | No general durable task ledger (`todo_write/read`); findings list not in summary; progress lost across compaction |
| Permissions | `ApprovalGateMiddleware`: permission modes, persisted scoped rules, session grants (`ApprovalLedger`), LLM classifier for `auto` (never for hard gates), fail-closed human flow (`middleware/approval.py`, 1.0–1.1) | No LLM-callable scope registration (`_add_scope_func` in `graph.py` is **defined but never registered** — the transcript deadlock); no approval expiration/history view |
| Scope kernel | `policy.py` deterministic kernel (assets/DNS/SSRF/budgets), ScopeGate middleware, loopback dev exemption (1.1.3) | Agent cannot register a newly authorized target mid-run |
| Budgets | `BudgetTracker` (target requests, per-host rps/burst) enforced in kernel/Egress | No LLM token / wall-clock / iteration budgets; `/cost` is display-only |
| Background procs | `bash_background_run/status/kill` + pid sidecars + orphan detection + `atexit` kill-on-exit (1.1.x) | No detach mode; tasks die with the session; no reattach on resume; sidecar has pid but no start-time identity (pid-reuse unsafe) |
| Fork/subagents | `invoke_subagent`/`spawn_subagents`, `fork_context=none\|full\|summary` from loop-entry snapshot (1.1.1), worktree isolation (1.0) | Snapshot frozen at loop entry (mid-loop findings invisible); no versioned snapshot/subagent state sync |
| Verification | Post-write compile+import smoke appended to edit results (1.1.2); hooks (1.1.3 prompt discipline) | No execution-id idempotency: interrupted tool calls can replay on retry/resume |
| Observability | Audit hash-chain, run events, `/doctor` (executable path, forced update check), `/cost` | No per-iteration token accounting, no pause/cancel with checkpoint, no run-level status API beyond `run.status` |

## Architecture target (incremental, no big-bang restructure)

Laid over the existing package — new modules are *extracted* from `graph.py`
context/loop code, not a wholesale move:

```text
scopeforge_engine/
  agents/graph.py          # supervisor + specialists (loop extracted incrementally)
  context_manager.py       # NEW: token-aware window/compaction (extracted)
  task_ledger.py           # NEW: durable todos on RunStore events
  iteration_engine.py      # NEW: slices/budgets/loop-detection (extracted)
  execution_budget.py      # NEW: tokens/time/iterations/tool-calls (wraps BudgetTracker)
  checkpoints.py           # NEW: checkpoint schema + resume reconciliation (on RunStore)
  hooks.py  rewind.py  hackbot/  middleware/  sec_tools/   # existing, unchanged roles
```

RunStore remains the durable source of truth; task ledger and checkpoints are
projections/event streams on top of it (no competing database).

## Release roadmap (rescoped)

### v1.2.0 — Execution reliability (unblock)
1. **Human-in-the-loop scope authorization**: `add_authorized_scope` LLM tool
   (supervisor/dev only) whose *first* action is an explicit
   `ask_user_question` HITL prompt naming the exact target — one prompt total,
   no JIT gate injection and no double approval. On approve: deterministic
   code validates (`ScopeGateMiddleware.add_scope` — forbidden/metadata/
   private targets are refused *before* asking), registers the scope, syncs
   engagement (survives resume), and returns updated scopes; on deny/timeout/
   no user channel: fail-closed deny. Not in `SENSITIVE_TOOLS` (the HITL prompt
   *is* the approval; a second ApprovalGate prompt would double-stop), but
   rate-limited per run against prompt spam. Supervisor rule: when a target is
   unscoped, call this tool — never probe first, never investigate internals.
   ✅ **Implemented** (`_request_scope_authorization` + bound CLI/TUI echo;
   approval cryptographically bound to request_id+target+run+nonce, single-use,
   120s TTL; `tests/test_scope_auth.py` covers approve/reject/replay/unbound/
   no-channel/forbidden-fast-path/persistence/rate-limit).
2. **Iteration slices**: `MAX_ITERATIONS_PER_SLICE=25`, per-turn ceiling
   (default 200, env `SCOPEFORGE_MAX_ITERATIONS`), continuation instead of
   forced synthesis while actionable; repeated-identical-tool-call detection
   (hash tool+args, warn/stop after N repeats); checkpoint before pause.
   ✅ **Implemented** (slices continue to `SCOPEFORGE_MAX_ITERATIONS_PER_TURN` default 200; loop-guard warns at 3 / stops at 6 identical calls; `checkpoint.slice` RunStore events per slice; `tests/test_iteration_slices.py`).
3. **Token-aware context**: window/compaction keyed on estimated tokens
   (reserve output tokens; priority: system/security > objective > scope >
   task ledger > findings > recent > tool outputs). Never compact away
   security instructions or authorization state.
   ✅ **Implemented** (`context_manager.py`: chars/4 estimation, priority fit with pinned objective + digest summary, env/cfg budget resolution; loop uses fit at entry + per-iteration above 75% threshold. `tests/test_token_context.py`.)
4. **Checkpoint foundation**: `run-state.json` extended with
   `{checkpoint_version, iteration_count, tool_execution_ids, status}`;
   resume reconciles: completed tool calls (by id) are never replayed.

Acceptance: scope registration end-to-end (approve→persist→resumed scope
survives restart; reject→never registered); a ≥60-iteration task completes
without user re-prompting; compaction preserves objective + findings;
interrupt/resume integration test passes (no repeated side effects).

### v1.2.1 — Context & performance
   ✅ **Implemented** (`checkpoints.py` v1 schema in run-state; slice + supervisor-final writes; resume seed skips completed side-effecting calls by content hash. `tests/test_checkpoint_recovery.py`.)
5. **Persistent task ledger**: `todo_write`/`todo_read` tools; append-only
   events (`TASK_CREATED`, `TASK_STEP_*`, `TASK_FINDING_RECORDED`,
   `CHECKPOINT_CREATED`, `TASK_PAUSED/RESUMED/COMPLETED`) projected to
   current state; supervisor validates transitions (model cannot mark
   complete without evidence refs); ledger injected compactly each turn.
   ✅ **Implemented** (`task_ledger.py` on RunStore events; `todo_write`/`todo_read`; evidence-gated completion).
6. **Fork synchronization**: refresh `_fork_snapshot` after each successful
   tool execution (loop-internal updates, versioned copies — no shared
   mutable state between concurrent agents); include ledger + findings.
   ✅ **Implemented** (snapshot refreshed after each tool execution; ledger rendered into forked subagent prompts).
7. **Prompt overhead**: measure per-iteration tokens first (baseline in
   Phase 0 test), then cache static system/catalog components, send
   RAG/skills only when their hash changes.

Acceptance: forked subagent spawned mid-task sees latest committed findings;
ledger survives restart; measured prompt-token reduction vs baseline.

   ✅ **Implemented** (catalog cache, project-rules mtime cache, skills prompt cache; `prompt_overhead_report` baseline helper).
### v1.3.0 — Durable background execution
8. **Detach mode**: `bash_background_run(detach=True)` survives CLI exit
   (sidecar gains pid + start-time identity + run_id + log offset);
   `bash_background_status` reattaches by identity-validated pid after
   restart; `cancel` via process group. Default remains kill-on-exit.
   ✅ **Implemented** (`detach=True` survives exit; pid+pgid+start-time sidecars; identity-guarded reattach/kill).
9. **Pause/resume/cancel**: `sf pause|resume|cancel|status <run_id>`
   (CLI mirrors existing RPC verbs) with checkpoint-on-pause.

Acceptance: detached scan survives terminal close; resume discovers and
reports it; cancel actually stops it; crash (kill -9) leaves consistent state.

   ✅ **Implemented** (`pause_run/resume_run/cancel_run`, `/run pause|resume|cancel|status`, run() paused guard).
### v1.4.0 — Production orchestration
10. **Execution budgets**: iteration/token/time/tool-call/cost ceilings;
    exhaustion → stop scheduling, resolve in-flight, checkpoint, report;
    resume requires explicit budget raise (never silently reset).
   ✅ **Implemented** (`execution_budget.py` env ceilings; loop stops at ceiling, checkpoints `budget_paused`, resume gated on explicit raise).
11. **Approval history/expiry + observability**: approval ledger view,
    scoped-policy expiry, per-iteration token/cost dashboards, rate-limit
    aware backoff in scheduler/classifier paths.
   ✅ **Implemented** (ApprovalLedger TTL expiry; gate decision history persisted to approvals.jsonl + `/permissions history`; Retry-After already honored in http retries).
12. **Stress suite**: failure-injection tests (kill mid-tool, corrupt
    checkpoint, pid reuse, budget exhaustion) in CI.

Acceptance: all budgets enforced; audit trail answers "who approved what,
when" without reading raw JSONL.

## Cross-cutting rules

- **Idempotency first**: every tool execution gets an execution record keyed
  by tool-call id; resume skips completed side-effecting calls. Never replay
  because context was lost.
- **Supervisor owns state**: LLM proposes; deterministic code validates
  (permissions, budgets, ledger transitions) and persists.
- **Recovery is a feature**: every operation is pending/running/completed/
  failed/needs-human — known at all times, persisted, inspectable.
- **No big-bang refactor**: extract modules incrementally behind the existing
  loop; keep `graph.py` public behavior stable per release.
- **Measure before optimizing**: token/cost baselines in Phase 0 test;
  prompt-cache savings claimed only with provider-verified numbers.

## Testing strategy (failure injection, not just happy paths)

| Suite | Verifies |
|---|---|
| Authorization | No execution without approval; rejected scope never registers |
| Iteration | Continuation across slices without losing pending tool calls |
| Context | Objective/findings/scope survive compaction at small budgets |
| Ledger | Tasks survive restart; invalid transitions rejected |
| Idempotency | Interrupted runs never replay completed side effects |
| Forking | Mid-task fork sees latest findings, not unrelated history |
| Background | Detached tasks rediscovered after restart; pid-reuse rejected |
| Recovery | Kill -9 mid-run → resume → consistent state, no duplicates |
| Budget | Each ceiling stops safely with checkpoint + reason |
| Integration | Multi-phase authorized task: interrupt → restart → resume → report matches pre-interrupt findings |

## Phase 0 deliverables (this document)

- [x] Component map above (verified against code at 1.1.3)
- [x] Confirmed bug list (transcript chain: missing scope tool →
  archaeology spiral → iteration-cap guillotine; cwd-locked state →
  resume/memory invisibility; message-count windows → goal loss)
- [x] Test baseline: 264 Python + 38 TS unit green at 1.1.3
- [ ] Per-iteration token baseline measurement (v1.2.1 prerequisite)

   ✅ **Implemented** (`test_execution_budgets.py` failure injection: budget stops, corrupt checkpoint fail-soft, cancel-mid-tool recovery, pid-reuse guard in detach tests).
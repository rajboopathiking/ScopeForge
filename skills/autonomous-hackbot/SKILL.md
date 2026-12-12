---
name: autonomous-hackbot
description: Observation-driven autonomous attack planning over an attack-surface
  graph with Bayesian hypothesis tracking, coverage accounting, and parallel
  tool execution. Finds chained, overlooked issues in mature programs on
  authorized targets only.
triggers:
- hackbot
- autonomous
- attack planning
- attack path
- chaining
- recon coverage
- overlooked findings
- hunt
author: ScopeForge
version: 1.0.0
---

### Autonomous Hackbot Doctrine (engine: `scopeforge_engine.hackbot`)

This skill is NOT a checklist. Behavior is driven by the engine's data
structures: an attack-surface **graph**, a coverage **ledger**, Bayesian
**hypotheses** generated from observed patterns, and a health-aware parallel
**scheduler**. Your job is to feed it observations and act on its frontier.

#### The loop (OODA, repeat until frontier is empty)

1. **Observe (passive first).** Ingest everything already known before
   touching the target: `parse_security_artifact` (HAR/Burp/OpenAPI),
   `map_attack_surface` (code), `trace_code_symbols`, CT-log/OSINT results.
   Feed tool JSON straight in via `hackbot_ingest_tool_result`, or explicit
   observations via `hackbot_ingest_plan`. Never start with active probes
   when passive sources can answer the same question.
2. **Orient.** The engine folds observations into the graph (host -> service/
   endpoint -> auth boundary -> data store edges), marks coverage cells, and
   GENERATES hypotheses from graph patterns — e.g. object-id endpoint behind
   an auth boundary implies a BOLA scenario; an authed sibling set beside an
   open endpoint implies an auth anomaly. Hypotheses you did not anticipate
   appear because the patterns fired, not because a list told you to.
3. **Decide.** `hackbot_status` / the plan output ranks the frontier by
   expected information gain x posterior / cost. Chained scenarios come from
   A* search over attack paths (entry -> ... -> data store), scored by path
   probability. Prefer high-score, low-footprint actions; the tool picker
   already penalizes noisy/active tools under the stealth profile.
4. **Act (parallel, health-aware).** Dispatch independent frontier actions
   concurrently — the scheduler paces per-host rate, adapts concurrency
   (AIMD up on success, halve on errors), trips a circuit breaker per host,
   and jitters low-noise profiles. One host's failures never stall the batch.
5. **Learn.** Every test MUST end in `hackbot_apply_result` with a falsifiable
   signal (`positive`/`negative`/`inconclusive`) and an evidence ref.
   Posteriors update Bayesian-style; dead hypotheses are pruned, coverage
   cells close only with evidence. Promote to a confirmed finding ONLY via
   `verify_finding_proof` (ProofGate) — a lead is not a finding.

#### Coverage discipline

- `coverage_gaps` is the recon debt list. Do not declare an asset "done"
  while untouched/queued cells remain without an explicit ruled-out reason.
- Mature programs hide findings in the joins: authz x data_access,
  file_handling x ssrf_surface, an endpoint whose auth hint disagrees with
  its siblings. The graph edges (guards/stores/exposes) are where chaining
  lives — walk paths, don't just probe endpoints in isolation.

#### Footprint / OPSEC (authorized engagements only)

- Stay inside operator-configured scope; empty scope means no live tests.
- Passive/offline tools first; active tools only in live mode, one variable
  changed at a time (baseline vs variant), minimal requests, per-host rate
  caps, stop when a host blocks/challenges (halted hosts stay halted).
- Low noise means fewer, slower, better-justified requests — NOT hiding
  evidence. ScopeForge's audit/hash-chained evidence stays on. Never delete
  or alter target logs/state; never persist, never exfiltrate beyond proof.

#### Tool surface

- In-agent: `hackbot_ingest_plan`, `hackbot_ingest_tool_result`,
  `hackbot_apply_result`, `hackbot_status` (state in `.scopeforge/hackbot_state.json`).
- As MCP (any MCP client): enable server `hackbot`
  (`scopeforge-hackbot-mcp`, stdio) — tools `hackbot_ingest_plan`,
  `hackbot_next_actions`, `hackbot_apply_result`, `hackbot_status`.
- Execution tools are picked from the capability registry (map/sast/cve/
  probe/poc/proof...); the picker scores output-match, cost, egress, footprint.

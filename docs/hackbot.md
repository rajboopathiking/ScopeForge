# Autonomous Hackbot — Observation-Driven Attack Planning

> Deterministic planning brain for authorized security assessments. The hackbot
> does **not** replace ScopeForge's policy kernel, egress, sandbox, or
> ProofGate — it sits above them and decides *what to test next, with which
> tool, in what order*, based on what has actually been observed.

Source of truth: `services/engine/src/scopeforge_engine/hackbot/`
Skill: `skills/autonomous-hackbot/SKILL.md` (also seeded via `DEFAULT_SKILLS`)

## Why not a checklist (or just a bigger prompt)

Generic agent harnesses plan from the system prompt + whatever the model
remembers of the conversation. That loses state, skips boring-but-critical
dimensions, and promotes speculation to "findings". The hackbot instead keeps
four explicit structures, all persisted and inspectable:

| Structure | Module | Job |
|---|---|---|
| Attack-surface graph | `graph.py` | hosts, services, endpoints, params, tech, identities, auth boundaries, data stores — with `exposes`/`guards`/`stores` edges. Deterministic IDs ⇒ re-observation merges instead of duplicating. |
| Coverage ledger | `coverage.py` | asset × 12-dimension matrix (`discovery`, `fingerprint`, `authn`, `authz`, `input_validation`, `ssrf_surface`, `file_handling`, `business_logic`, `config_exposure`, `crypto_tls`, `data_access`, `observability`). Untouched cells are reported as `coverage_gaps` — recon debt you must explicitly rule out. |
| Hypothesis set | `planner.py` | scenarios **generated from graph patterns**, each with falsifiable steps (baseline vs one-variable variant), a prior, and a posterior updated Bayesian-style from test outcomes. |
| Tool capability registry | `toolpick.py` | every real ScopeForge tool declares inputs/outputs, egress class (`none`/`passive`/`active`), footprint, and cost. The picker ranks by output-match − cost − footprint. |

Attack-path chaining is graph search, not sequencing by habit: A\* from entry
nodes to goal nodes (data stores, auth boundaries, secrets) with edge cost
`−ln(probability)` and an exact reverse-Dijkstra heuristic. The cheapest
(highest-probability) paths become composed `chained_path` hypotheses in the
frontier.

The frontier itself is ranked by **expected information gain** (entropy
reduction from one falsifiable test) × posterior — the planner prefers the
test that most reduces uncertainty per unit cost/noise, and prunes hypotheses
whose posterior collapses under negative evidence.

## The loop

```text
Observe ──▶ Orient ──▶ Decide ──▶ Act (parallel) ──▶ Learn ──▶ (repeat)
(passive    graph +     frontier    scheduler:       apply_result:
 artifacts   coverage +   ranked     AIMD concurrency, posterior +
 first)      hypotheses   by IG      per-host pacing, coverage +
                              │      circuit breakers evidence refs
                              └────── halt-on-block ──┘
```

1. **Observe (passive first).** Ingest HAR/Burp/OpenAPI (`parse_security_artifact`),
   code maps (`map_attack_surface`, `trace_code_symbols`), SAST output, or
   explicit observation dicts. Use `hackbot_ingest_tool_result` for tool JSON.
2. **Orient.** Graph, coverage, and hypotheses update. Unanticipated hypotheses
   appear because patterns fired (e.g. an open endpoint among authed siblings).
3. **Decide.** `hackbot_status` / plan output = ranked frontier with tool picks.
4. **Act.** Independent actions run concurrently under the scheduler
   (`scheduler.py`): token-bucket per-host pacing, jitter, timeouts, AIMD
   concurrency (up on success, halve on error), per-host circuit breakers from
   rolling health metrics. Hosts that block/challenge are halted, not retried harder.
5. **Learn.** Every test closes with `hackbot_apply_result`
   (`positive`/`negative`/`inconclusive` + evidence ref). Confirmation still
   requires `verify_finding_proof` (ProofGate) over immutable artifacts —
   a `lead` is not a finding.

The engine performs **no network I/O itself**. Live execution remains with
ScopeForge's gated tools (`falsifiable_poc_runner`, `web_surface_probe`, …)
under authorized live scope; the default profile is passive/offline-only
(`allow_active=false`).

## Surfaces

### In-agent tools (supervisor + subagents)

`hackbot_ingest_plan`, `hackbot_ingest_tool_result`, `hackbot_apply_result`,
`hackbot_status` — registered in `ALL_SUITE_TOOLS`. State persists per
workspace at `.scopeforge/hackbot_state.json`.

### Skill

`autonomous-hackbot` — activates on triggers (`hackbot`, `attack path`,
`chaining`, `recon coverage`, `hunt`, …) or explicitly:
`/skill activate autonomous-hackbot`.

### MCP server (any MCP client)

Bundled stdio server, auto-seeded **disabled** in the bridge registry:

```bash
# Inside ScopeForge:
/mcp enable hackbot

# Inside Claude Code (user scope = all projects):
claude mcp add scopeforge-hackbot -s user -- scopeforge-hackbot-mcp
```

Tools: `hackbot_ingest_plan`, `hackbot_next_actions`, `hackbot_apply_result`,
`hackbot_status`. Stdlib-only JSON-RPC (`initialize` → `tools/list` →
`tools/call`); state is in-process for the server's lifetime in MCP mode
(persisted in native in-agent mode — see above).

## Observation schema (quick reference)

```jsonc
{"kind": "endpoint_observed", "url": "https://api.example.com/api/v1/orders/123",
 "method": "GET", "params": ["order_id"], "has_object_id": true,
 "accepts_url": false, "file_upload": false, "auth_required": true,
 "stores_to": "orders-db"}
{"kind": "technology_detected", "name": "nginx", "version": "1.24.0", "host": "api.example.com"}
{"kind": "service_observed", "host": "api.example.com", "port": 443, "banner": "nginx"}
{"kind": "host_observed", "host": "static.example.com", "dangling_cname": true}
{"kind": "finding_signal", "asset": "https://…", "title": "…", "dimension": "authz"}
```

Tool outputs are adapted automatically: HAR `exchanges`, OpenAPI `operations`,
and `map_attack_surface` `routes`/`frameworks` map to the observations above.

## Profile (low-noise, authorized engagements)

Defaults: passive-first tool preference, footprint penalty ×1.5, ≤2 req/s per
host, concurrency 4 (adaptive), jitter 0.2–1.2s, halt host on block,
`allow_active=false`. Low noise means fewer, slower, better-justified
requests inside authorized scope — ScopeForge's audit and evidence chains stay
intact; the hackbot never deletes/alters target logs or state and never persists.

## Tests

`services/engine/tests/test_hackbot.py` — 12 offline tests: graph/A\* search,
coverage gaps, hypothesis generation, Bayesian prune/promote, tool-pick
egress gating, scheduler parallelism + circuit breaker, full OODA loop with a
fake executor, state round-trip, suite registration, skill seeding, and an
MCP stdio round-trip. No network, no external binaries.

# Docs Index — ScopeForge

> Every doc is checked in and versioned with the code. Start with `setup.md` for the full quickstart.

| Doc | What it covers | Source of truth |
|---|---|---|
| **[../CHANGELOG.md](../CHANGELOG.md)** | Release history (`v1.7.2` fast-fail command-position fix; `v1.7.1` plan-mode network fast-fail, header-aware compaction budget, toolchain caches; `v1.7.0` persistent task ledger (todo_write/todo_read); `v1.6.0` token-aware context compaction; `v1.5.9` stop the waste: session-cache survives bash, screenshot preflight, OpenRouter reasoning; `v1.5.8` thinking stream + decision lines (/thinking); `v1.5.7` cross-turn read cache + per-run loop guard; `v1.5.6` loop-guard normalization stops start→verify→kill cycles; `v1.5.5` SAST excludes build artifacts + single-author metadata; `v1.5.4` harness efficiency: read-tool cache, ✗ fix, sandbox caches; `v1.5.3` no block gate — advisory kernel + ApprovalGate passthrough; `v1.5.2` ScopeGate removed entirely; `v1.5.1` revert to v1.4.7 codebase; `v1.4.7` sandbox file-size rlimit 64MiB→2GiB + discovery-tool loop guard; `v1.4.6` ScopeGate removed from default pipeline + stop-exact checkpoints; `v1.4.5` local file:// screenshots allowed in live mode; `v1.4.4` minimal long-running execution — iteration slices, loop guard, slice checkpoint; `v1.4.3` revert to v1.1.3 codebase; `v1.1.3` loopback/bg/search fixes; `v1.1.2` resume-anywhere + verification; `v1.1.1` fork-context subagents; `v1.1.0` essential gaps; `v1.0.0` stable parity sprint; `v0.1.33` Tier-0 + hooks + OpenCode Go; `v0.1.31` hackbot planner; `v0.1.30` unified `RunStore` workflows, continuous live planner, permissions & release notes) | Git tags & releases |
| **[SCOPEFORGE_MANUAL.md](SCOPEFORGE_MANUAL.md)** | **Master Guide**: Complete system manual (TUI, LangGraph, RAG, Wiki, Skills, MCP, RoE, and Benchmarks) | Entire Suite Reference |
| **[setup.md](setup.md)** | Prerequisites, quickstart, layout, daily loop, CLI, lab, providers, verification, packaging, troubleshooting | This file + `README.md` |
| **[tui_guide.md](tui_guide.md)** | Claude Code & Open Code style Textual TUI user guide, shortcuts, layout, and commands | `scopeforge_engine/tui/` |
| **[models_and_config.md](models_and_config.md)** | LLM providers (Anthropic, OpenAI, Ollama, OpenRouter, Groq), hot-swapping, and config | `scopeforge_engine/llm_providers/` |
| **[skills.md](skills.md)** | Specialized agent skills (`SKILL.md`), auto-detection triggers, and custom playbooks | `scopeforge_engine/skills/` |
| **[mcp.md](mcp.md)** | Model Context Protocol (MCP) customization, tool integration, and policy-kernel wrapping | `scopeforge_engine/mcp_bridge.py` |
| **[hackbot.md](hackbot.md)** | Autonomous hackbot planner: attack graph, coverage ledger, Bayesian hypotheses, tool pickup, parallel scheduler; agent tools, skill, MCP server | `scopeforge_engine/hackbot/` |
| **[hooks.md](hooks.md)** | Lifecycle hooks (`PreToolUse`/`PostToolUse`/`SessionStart`/`Stop`) from `hooks.json` | `scopeforge_engine/hooks.py` |
| [claude-code-gap-analysis.md](claude-code-gap-analysis.md) | Claude Code feature-parity audit, ROI-ranked backlog | This file |
| **[cybersecurity_harness_comparison.md](cybersecurity_harness_comparison.md)** | Why ScopeForge is better than generic agent harnesses for cybersecurity tasks | Architecture & Evaluation |
| [architecture.md](architecture.md) | Two-process model, JSON-RPC stdio, run store, dependency rules, diagrams | `apps/terminal` + `services/engine` + `packages/protocol-schema` |
| [threat-model.md](threat-model.md) | Assets, actors, trust boundaries, abuse cases, mitigations | `plan.md` §16 + `services/engine/src/scopeforge_engine/policy.py` |
| [authorization.md](authorization.md) | Modes (`plan`/`artifacts`/`live`), 12-step pipeline, scope matcher, budgets, capabilities | `services/engine/src/scopeforge_engine/policy.py` |
| [protocol.md](protocol.md) | NDJSON stdio, envelope, methods/events, ordering, reconnect, backpressure, cancellation | `packages/protocol-schema/protocol.json` |
| [development.md](development.md) | Dev workflow, regeneration, layout, Python/TS conventions | `scripts/generate-protocol.mjs` + `pyproject.toml` |
| [providers.md](providers.md) | Capability matrix (mock → LiteLLM), strict semantics, credentials, privacy | `services/engine/src/scopeforge_engine/models/` |
| [tools.md](tools.md) | Risk classes, approvals, sandbox, wrapper SDK, MCP, HAR/Burp/brower | `services/engine/src/scopeforge_engine/tools.py` + `mcp.py` |
| [evidence.md](evidence.md) | Originals vs derived, HTTP evidence, redaction, reports, closeout | `services/engine/src/scopeforge_engine/evidence.py` + `reports.py` |
| [packaging.md](packaging.md) | Install (npm/pipx/uv), launcher verification, SBOM/provenance, offline | `scripts/launcher.mjs` + `scripts/sbom.py` |
| [methodology.md](methodology.md) | T01–T12, concrete cases, validation, closeout | `schemas/case.schema.json` + `curriculum/coverage-catalog.json` |
| [learning.md](learning.md) | Curriculum, hints, rubric, lab authoring | `services/engine/src/scopeforge_engine/coach.py` |
| [ADR-01 … ADR-07](adr/) | Process boundary, protocol, run store, UI, provider strategy, sandbox, provider architecture | `docs/adr/*.md` |

**Plan (single source):** [`../plan.md`](../plan.md) — 23 sections, 1312 lines, implementation-ready. All docs above are projections of it.

**Verification (copy-paste):**

```bash
pnpm install --frozen-lockfile
uv sync --python 3.12 --all-extras --all-packages
pnpm generate:protocol
pnpm lint && pnpm test
uv run pytest services/engine/tests -q
python -m pytest services/engine/tests -q
node scripts/generate-protocol.mjs --check
uv run python scripts/sbom.py && ls -lh sbom.json provenance.json
```

**Repo map:** see `setup.md` §3 and `plan.md` §12.

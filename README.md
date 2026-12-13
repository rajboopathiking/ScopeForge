# ScopeForge — Fail-Closed Cybersecurity Research & Coding Agent Harness

> Open-source, model-agnostic CLI/TUI agent harness combining deterministic security boundaries with autonomous code auditing and falsifiable vulnerability verification.

**Version:** `1.7.2`  
**Languages:** Python (`services/engine`, PyPI package `scopeforge`) + TypeScript (`apps/terminal`)  
**License:** Apache-2.0  
**Default Execution Mode:** `plan` (zero target network egress; empty scope denies live requests by default)

---

## Core Architecture & Security Guarantees

1. **Deterministic Policy Kernel (`services/engine/src/scopeforge_engine/policy.py`)**:
   - Empty scope (`[]`) fails closed everywhere; prompts and tool outputs never alter authorized targets.
   - The deterministic policy kernel (`policy.py`) evaluates URL/host/CIDR matching, IP classes (`BLOCKED_NETWORKS`, `METADATA_IPS`), HTTP budgets, and target-bound `bash_cli`/`mcp_*`/`capture_screenshot` calls **advisorially** — verdicts land in decision reasons, execution is never blocked. (ScopeGate middleware was removed entirely in v1.5.2; the block gate was fully removed in v1.5.3 — `policy.decide()` always allows and `ApprovalGate` is a non-blocking passthrough.)
2. **DNS-Pinned Egress (`services/engine/src/scopeforge_engine/egress.py`)**:
   - Resolves DNS during `policy.decide()`, records `Decision.resolved_ips`, pins verified IPs at connect time (`_make_pinned_client`) to defeat DNS rebinding, enforces TLS verification (`verify_tls=True` default), re-authorizes every redirect hop, and strips credential headers cross-origin (`strip_auth_headers`).
3. **OS Sandboxing, Approval Gate, Redaction & Audit Chain**:
   - `sandbox.py` strips environment secrets (`clean_env`) and wraps subprocesses (`sandbox-exec`, `bwrap`, `unshare`, POSIX rlimits).
   - `ApprovalGateMiddleware` fails closed when `approval_callback is None` and gates sensitive tools, `mcp_*`, MCP/skill installation, and destructive/network shell commands.
   - `RedactionMiddleware` applies `before_llm` secret scrubbing cleanly unless running on explicitly local endpoints (`OLLAMA` / `MOCK` / `localhost`).
   - `AuditLoggingMiddleware` writes sanitized SHA-256 hash-chained JSONL logs (`verify_chain()`).
4. **Zero-Fabrication Evidence & Falsifiable PoC Discipline**:
   - Real baseline-vs-variant HTTP execution (`falsifiable_poc_runner`) with isolated multi-actor credential injection (`SecurityRuntimeContext.actor_sessions`), structural JSON/text/header diffing (`diff_security_evidence`), immutable SHA-256 `EvidenceVault` artifacts (`evidence.py`), and deterministic `ProofGate` validation (`proof_gate.py`, `verify_finding_proof`).
   - Built-in code intelligence & SAST (`map_attack_surface`, `trace_code_symbols`, `sast_code_audit` with intra-procedural Python AST taint tracking and multi-language sink/IDOR checks, plus optional `semgrep`, `bandit`, `gitleaks`, `trivy`, `nmap`, `nuclei`, `rg`).
5. **Two-Process Protocol Spine**:
   - TypeScript CLI/TUI (`apps/terminal`) communicates via NDJSON JSON-RPC 2.0 (`packages/protocol-schema`) with the Python engine (`scopeforge-engine --stdio`).
6. **Autonomous Hackbot Planner (`hackbot/`)**:
   - Observation-driven attack planning — not a checklist: an attack-surface **graph** with A\* attack-path search, an asset×dimension **coverage ledger**, **Bayesian hypotheses** generated from graph patterns and updated from falsifiable test outcomes, footprint-aware **tool pickup**, and a health-aware **parallel scheduler** (AIMD concurrency, per-host pacing, circuit breakers). Exposed as agent tools (`hackbot_ingest_plan`, …), a bundled skill (`autonomous-hackbot`), and a stdio MCP server (`scopeforge-hackbot-mcp`, auto-seeded; enable with `/mcp enable hackbot`) usable from Claude Code or any MCP client. See [docs/hackbot.md](docs/hackbot.md).

---

## Execution Modes

| Mode | Target Network Egress | Permitted Operations |
|---|---|---|
| `plan` *(default)* | **Blocked** | Threat modeling, architecture mapping, source SAST, artifact parsing, hypothesis formulation |
| `artifacts` | **Blocked** | Offline analysis of HAR, Burp XML, OpenAPI, GraphQL SDL, archives, lockfiles, and evidence diffs |
| `live` | **Policy-gated** | Authorized scope only: DNS-pinned HTTP probes, multi-actor differential PoCs, operator-approved active checks |

---

## Quickstart

### Install via PyPI (`pipx` / `pip` / `uvx`)

```bash
pipx install scopeforge
# or: pip install scopeforge
# or: uvx scopeforge

# Interactive CLI / TUI & session resume:
sf
scopeforge --resume
# Permission modes & scoped rules:
scopeforge --permission-mode accept-edits -s api.example.com
# or scriptable CLI:
scopeforge init && scopeforge doctor
scopeforge run start --mode plan
# Autonomous hackbot (in-agent skill + MCP server for any MCP client):
#   inside ScopeForge:  /skill activate autonomous-hackbot   |   /mcp enable hackbot
#   inside Claude Code: claude mcp add scopeforge-hackbot -s user -- scopeforge-hackbot-mcp
```

### From Source (Full Monorepo Dev Loop)

> Full setup details: **[docs/setup.md](docs/setup.md)** and **[docs/README.md](docs/README.md)**

```bash
pnpm install --frozen-lockfile
uv sync --python 3.12 --all-extras --all-packages
pnpm generate:protocol
pnpm lint && pnpm test
uv run pytest services/engine/tests -q
node scripts/generate-protocol.mjs --check
```

### TUI Shortcuts & Commands

| Shortcut | Secondary | Action | Description |
|:---:|:---:|:---|:---|
| <kbd>Ctrl+M</kbd> | <kbd>F1</kbd> | **Model Switcher** | Switch model presets (`OpenRouter`, `Groq`, `Anthropic`, `OpenAI`, `Ollama`, `mock-secops`) or custom base URLs |
| <kbd>Ctrl+H</kbd> | <kbd>F2</kbd> | **Help Cheatsheet** | Slash commands (`/scope`, `/mode`, `/a2a`, `/mcp`, `/skill`, `/rag`, `/wiki`, `/findings`, `/doctor`) |
| <kbd>Ctrl+O</kbd> | <kbd>F3</kbd> | **Toggle SecOps Mode** | Cycle `plan` ↔ `artifacts` ↔ `live` |
| <kbd>Ctrl+B</kbd> | <kbd>F4</kbd> | **Toggle Sidebar** | Show active scope, budgets, A2A trace, and verified findings ledger |
| <kbd>Ctrl+W</kbd> | <kbd>F5</kbd> | **SecOps Wiki** | Edit persistent preferences, playbooks, and engagement notes (`.scopeforge/wiki/`) |
| <kbd>Ctrl+Y</kbd> | <kbd>F6</kbd> | **Copy Last Response** | Copy output/code/findings to clipboard |
| <kbd>Ctrl+T</kbd> | <kbd>F7</kbd> | **Toggle Native Mouse** | Switch between TUI clicks and terminal text selection |
| <kbd>Ctrl+L</kbd> | — | **Clear Screen** | Reset conversation viewport |
| <kbd>Ctrl+Q</kbd> | — | **Quit** | Exit ScopeForge |

---

## Provider & Engine Configuration

ScopeForge natively supports OpenAI-compatible APIs, Anthropic (`/v1/messages` + custom gateways), Gemini, OpenRouter, Groq, local Ollama/vLLM, and `mock-secops` for offline verification:

```bash
scopeforge provider add --name work --type deepseek --credential env:DEEPSEEK_API_KEY
scopeforge provider test work
scopeforge models list
uv run scopeforge-engine --stdio
```

Knowledge retrieval (`LlamaSecRAG`) runs offline on persisted SQLite FTS5 + BM25 (`.scopeforge/rag_store/rag.db`), avoiding remote embedding requirements. External MCP tools connect over persistent stdio JSON-RPC sessions with schema-derived argument validation and advisory policy-kernel checks (`ApprovalGate` is a non-blocking passthrough).

---

## Documentation Index

- **[CHANGELOG.md](CHANGELOG.md)** — Release history (`v1.7.2` fast-fail command-position fix; `v1.7.1` plan-mode network fast-fail, header-aware compaction budget, toolchain caches; `v1.7.0` persistent task ledger (todo_write/todo_read); `v1.6.0` token-aware context compaction; `v1.5.9` stop the waste: session-cache survives bash, screenshot preflight, OpenRouter reasoning; `v1.5.8` thinking stream + decision lines (/thinking); `v1.5.7` cross-turn read cache + per-run loop guard; `v1.5.6` loop-guard normalization stops start→verify→kill cycles; `v1.5.5` SAST excludes build artifacts + single-author metadata; `v1.5.4` harness efficiency: read-tool cache, ✗ fix, sandbox caches; `v1.5.3` no block gate — advisory kernel + ApprovalGate passthrough; `v1.5.2` ScopeGate removed entirely; `v1.5.1` revert to v1.4.7 codebase; `v1.4.7` sandbox file-size rlimit 64MiB→2GiB + discovery-tool loop guard; `v1.4.6` ScopeGate removed from default pipeline + stop-exact checkpoints; `v1.4.5` local file:// screenshots allowed in live mode; `v1.4.4` minimal long-running execution — iteration slices, loop guard, slice checkpoint; `v1.4.3` revert to v1.1.3 codebase; `v1.1.3` loopback dev testing + bg lifecycle + search honesty; `v1.1.2` resume-anywhere + verification; `v1.1.1` fork-context subagents; `v1.1.0` essential gaps E1–E7; `v1.0.0` stable: classifier auto-mode, /rewind, worktrees, background bash, MCP depth; `v0.1.33` hooks + Tier-0 + OpenCode Go; `v0.1.31` hackbot planner; `v0.1.30` unified `RunStore` workflows, live continuous planner, permissions & release notes) — v1.2.x preserved on `release/1.2.0|1.2.1` branches
- **[docs/README.md](docs/README.md)** — Full documentation map
- **[docs/setup.md](docs/setup.md)** — Prerequisites, layout, labs (`labs/tenancy-demo`), troubleshooting
- **[docs/cybersecurity_harness_comparison.md](docs/cybersecurity_harness_comparison.md)** — Honest comparison of ScopeForge vs generic coding agents (Claude Code, Aider, OpenHands) and frameworks
- **[docs/tools.md](docs/tools.md)** — Risk classes (`R0`–`R6`), `Egress`, external scanner manifests, AST taint SAST, and artifact tools
- **[docs/authorization.md](docs/authorization.md)** & **[docs/threat-model.md](docs/threat-model.md)** — 12-step policy pipeline, SSRF/DNS rebinding defenses, trust boundaries
- **[docs/evidence.md](docs/evidence.md)** & **[docs/methodology.md](docs/methodology.md)** — Immutable evidence, redaction, `ProofGate`, T01–T12 methodology
- **[docs/packaging.md](docs/packaging.md)** — PyPI/npm packaging, SHA-256 launcher verification, SBOM/provenance
- **[SECURITY.md](SECURITY.md)** & **[CONTRIBUTING.md](CONTRIBUTING.md)** — Responsible disclosure & contributor guide

---

## Safe Use

- Empty scope = **unknown, denied by default**. Only run `live` assessments against targets you are explicitly authorized to test.
- Never bypass `ProofGate` or treat unverified SAST/recon leads as confirmed vulnerabilities.
- See [SECURITY.md](SECURITY.md) for vulnerability reporting.

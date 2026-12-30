<div align="center">
  <h1>ScopeForge</h1>
  <p>
    <strong>Fail-Closed Cybersecurity Research &amp; Coding Agent Harness</strong><br />
    Open-source, model-agnostic CLI/TUI harness combining deterministic security boundaries with autonomous code auditing and falsifiable vulnerability verification.
  </p>
  <p>
    <a href="https://pypi.org/project/scopeforge/"><img src="https://img.shields.io/pypi/v/scopeforge?style=flat-square&amp;color=2563eb&amp;label=PyPI" alt="PyPI Version" /></a>
    <a href="https://pypi.org/project/scopeforge/"><img src="https://img.shields.io/pypi/pyversions/scopeforge?style=flat-square&amp;color=0ea5e9&amp;label=Python" alt="Python Versions" /></a>
    <a href="https://marketplace.visualstudio.com/items?itemName=boopathiraj.scopeforge-ai"><img src="https://img.shields.io/badge/VS%20Marketplace-scopeforge--ai-007ACC?style=flat-square&amp;logo=visualstudiocode&amp;logoColor=white" alt="VS Code Marketplace" /></a>
    <a href="https://github.com/rajboopathiking/ScopeForge"><img src="https://img.shields.io/badge/GitHub-rajboopathiking%2FScopeForge-181717?style=flat-square&amp;logo=github" alt="GitHub Repository" /></a>
    <a href="https://github.com/rajboopathiking/ScopeForge/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-16a34a?style=flat-square" alt="License Apache-2.0" /></a>
  </p>
  <p>
    <a href="https://pypi.org/project/scopeforge/">PyPI Package</a> ·
    <a href="https://marketplace.visualstudio.com/items?itemName=boopathiraj.scopeforge-ai">VS Code Marketplace</a> ·
    <a href="https://github.com/rajboopathiking/ScopeForge">GitHub</a> ·
    <a href="https://github.com/rajboopathiking/ScopeForge/blob/main/docs/setup.md">Setup Guide</a> ·
    <a href="https://github.com/rajboopathiking/ScopeForge/blob/main/docs/hackbot.md">Hackbot Docs</a> ·
    <a href="https://github.com/rajboopathiking/ScopeForge/blob/main/CHANGELOG.md">Changelog</a>
  </p>
</div>

<p align="center">
  <img src="https://raw.githubusercontent.com/rajboopathiking/ScopeForge/main/assets/scopeforge-cli.png" alt="ScopeForge CLI in plan mode showing the banner, enclosed prompt box, AST taint SAST output card, Hackbot A* path, and ProofGate status" width="100%" />
</p>

**Version:** `1.7.2` · **Stack:** Python (`services/engine`, PyPI `scopeforge`) + TypeScript (`apps/terminal`) · **Default Mode:** `plan` (zero target egress)

---

## Why ScopeForge?

- **Fail-Closed by Default** — Starts in `plan` mode with zero target network egress; an empty scope (`[]`) denies live requests everywhere.
- **DNS-Pinned Egress & Sandboxing** — Defeats DNS rebinding via IP pinning (`egress.py`), re-authorizes redirects, strips cross-origin auth headers, and wraps subprocesses (`sandbox.py`).
- **Zero-Fabrication Evidence (`ProofGate`)** — Unverified SAST or recon leads never get promoted to confirmed findings; live verification requires differential baseline-vs-variant HTTP proof stored in an immutable SHA-256 `EvidenceVault`.
- **Autonomous Hackbot Planner** — Observation-driven attack-surface graph with A\* path search, Bayesian hypotheses, coverage ledger, AIMD parallel scheduling, and an MCP server (`scopeforge-hackbot-mcp`) usable in ScopeForge or Claude Code.
- **Model-Agnostic & Offline-Capable** — Works with Anthropic, OpenAI-compatible APIs, Gemini, OpenRouter, Groq, local Ollama/vLLM, and offline `LlamaSecRAG` (SQLite FTS5 + BM25).

---

## Quickstart

### Install from PyPI (`pip` / `pipx` / `uvx`)

Install the [`scopeforge` package on PyPI](https://pypi.org/project/scopeforge/):

```bash
pip install scopeforge
# or isolated CLI install:
pipx install scopeforge
# or run without installing:
uvx scopeforge
```

### Launch & Common Workflows

```bash
# Interactive CLI / TUI & session resume
sf
scopeforge --resume

# Permission modes & explicitly scoped target runs
scopeforge --permission-mode accept-edits -s api.example.com

# Scriptable CLI workflow
scopeforge init && scopeforge doctor
scopeforge run start --mode plan

# Autonomous Hackbot (inside ScopeForge TUI)
/skill activate autonomous-hackbot
/mcp enable hackbot

# Autonomous Hackbot MCP server (inside Claude Code or any MCP client)
claude mcp add scopeforge-hackbot -s user -- scopeforge-hackbot-mcp
```

### VS Code Marketplace

- **Extension Listing:** [ScopeForge AI on Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=boopathiraj.scopeforge-ai)
- **Quick Open Install:** `ext install boopathiraj.scopeforge-ai`

### From Source (Full Monorepo Dev Loop)

> Full setup details: [docs/setup.md](https://github.com/rajboopathiking/ScopeForge/blob/main/docs/setup.md) and [docs/README.md](https://github.com/rajboopathiking/ScopeForge/blob/main/docs/README.md)

```bash
pnpm install --frozen-lockfile
uv sync --python 3.12 --all-extras --all-packages
pnpm generate:protocol
pnpm lint && pnpm test
uv run pytest services/engine/tests -q
node scripts/generate-protocol.mjs --check
```

---

## Execution Modes

| Mode | Target Network Egress | Permitted Operations |
| :--- | :--- | :--- |
| `plan` *(default)* | **Blocked** | Threat modeling, architecture mapping, source SAST, artifact parsing, hypothesis formulation |
| `artifacts` | **Blocked** | Offline analysis of HAR, Burp XML, OpenAPI, GraphQL SDL, archives, lockfiles, and evidence diffs |
| `live` | **Policy-gated** | Authorized scope only: DNS-pinned HTTP probes, multi-actor differential PoCs, operator-approved active checks |

---

## Core Architecture & Security Guarantees

1. **Deterministic Policy Kernel (`services/engine/src/scopeforge_engine/policy.py`)**
   - Empty scope (`[]`) fails closed everywhere; prompts and tool outputs never alter authorized targets.
   - Evaluates URL/host/CIDR matching, IP classes (`BLOCKED_NETWORKS`, `METADATA_IPS`), HTTP budgets, and target-bound `bash_cli`, `mcp_*`, and `capture_screenshot` calls **advisorially** — verdicts land in decision reasons while execution is never blocked (`ScopeGate` middleware was removed in `v1.5.2` and the block gate in `v1.5.3`; `policy.decide()` always allows and `ApprovalGate` is a non-blocking passthrough).

2. **DNS-Pinned Egress (`services/engine/src/scopeforge_engine/egress.py`)**
   - Resolves DNS during `policy.decide()`, records `Decision.resolved_ips`, pins verified IPs at connect time (`_make_pinned_client`) to defeat DNS rebinding, enforces `verify_tls=True` by default, re-authorizes every redirect hop, and strips credential headers cross-origin (`strip_auth_headers`).

3. **OS Sandboxing, Approval Gate, Redaction & Audit Chain**
   - `sandbox.py` strips environment secrets (`clean_env`) and wraps subprocesses (`sandbox-exec`, `bwrap`, `unshare`, POSIX rlimits).
   - `ApprovalGateMiddleware` fails closed when `approval_callback is None` and gates sensitive tools, `mcp_*`, MCP/skill installation, and destructive/network shell commands.
   - `RedactionMiddleware` applies `before_llm` secret scrubbing cleanly unless running on explicitly local endpoints (`OLLAMA` / `MOCK` / `localhost`).
   - `AuditLoggingMiddleware` writes sanitized SHA-256 hash-chained JSONL logs (`verify_chain()`).

4. **Zero-Fabrication Evidence & Falsifiable PoC Discipline**
   - Real baseline-vs-variant HTTP execution (`falsifiable_poc_runner`) with isolated multi-actor credential injection (`SecurityRuntimeContext.actor_sessions`), structural JSON/text/header diffing (`diff_security_evidence`), immutable SHA-256 `EvidenceVault` artifacts (`evidence.py`), and deterministic `ProofGate` validation (`proof_gate.py`, `verify_finding_proof`).
   - Built-in code intelligence & SAST (`map_attack_surface`, `trace_code_symbols`, `sast_code_audit` with intra-procedural Python AST taint tracking and multi-language sink/IDOR checks), plus optional external scanners (`semgrep`, `bandit`, `gitleaks`, `trivy`, `nmap`, `nuclei`, `rg`).

5. **Two-Process Protocol Spine**
   - TypeScript CLI/TUI (`apps/terminal`) communicates via NDJSON JSON-RPC 2.0 (`packages/protocol-schema`) with the Python engine (`scopeforge-engine --stdio`).

6. **Autonomous Hackbot Planner (`hackbot/`)**
   - Observation-driven attack planning — not a static checklist: an attack-surface **graph** with A\* attack-path search, an asset×dimension **coverage ledger**, **Bayesian hypotheses** generated from graph patterns and updated from falsifiable test outcomes, footprint-aware **tool pickup**, and a health-aware **parallel scheduler** (AIMD concurrency, per-host pacing, circuit breakers).
   - Exposed as agent tools (`hackbot_ingest_plan`, …), a bundled skill (`autonomous-hackbot`), and a stdio MCP server (`scopeforge-hackbot-mcp`, auto-seeded; enable with `/mcp enable hackbot`). See [docs/hackbot.md](https://github.com/rajboopathiking/ScopeForge/blob/main/docs/hackbot.md).

---

## TUI Shortcuts & Slash Commands

| Primary | Secondary | Action | Description |
| :--- | :--- | :--- | :--- |
| `Ctrl+M` | `F1` | **Model Switcher** | Switch model presets (`OpenRouter`, `Groq`, `Anthropic`, `OpenAI`, `Ollama`, `mock-secops`) or custom base URLs |
| `Ctrl+H` | `F2` | **Help Cheatsheet** | Slash commands (`/scope`, `/mode`, `/a2a`, `/mcp`, `/skill`, `/rag`, `/wiki`, `/findings`, `/doctor`) |
| `Ctrl+O` | `F3` | **Toggle SecOps Mode** | Cycle `plan` ↔ `artifacts` ↔ `live` |
| `Ctrl+B` | `F4` | **Toggle Sidebar** | Show active scope, budgets, A2A trace, and verified findings ledger |
| `Ctrl+W` | `F5` | **SecOps Wiki** | Edit persistent preferences, playbooks, and engagement notes (`.scopeforge/wiki/`) |
| `Ctrl+Y` | `F6` | **Copy Last Response** | Copy output, code, or findings to clipboard |
| `Ctrl+T` | `F7` | **Toggle Native Mouse** | Switch between TUI clicks and terminal text selection |
| `Ctrl+L` | — | **Clear Screen** | Reset conversation viewport |
| `Ctrl+Q` | — | **Quit** | Exit ScopeForge |

---

## Provider & Engine Configuration

ScopeForge natively supports OpenAI-compatible APIs, Anthropic (`/v1/messages` + custom gateways), Gemini, OpenRouter, Groq, local Ollama/vLLM, and `mock-secops` for offline verification:

```bash
scopeforge provider add --name work --type deepseek --credential env:DEEPSEEK_API_KEY
scopeforge provider test work
scopeforge models list
uv run scopeforge-engine --stdio
```

- **Offline Knowledge Retrieval (`LlamaSecRAG`):** Runs locally on persisted SQLite FTS5 + BM25 (`.scopeforge/rag_store/rag.db`), avoiding remote embedding requirements.
- **External MCP Tools:** Connect over persistent stdio JSON-RPC sessions with schema-derived argument validation and advisory policy-kernel checks (`ApprovalGate` is a non-blocking passthrough).

---

## Recent Releases

- **`v1.7.2`** — Fast-fail command-position fix
- **`v1.7.1`** — Plan-mode network fast-fail, header-aware compaction budget, toolchain caches
- **`v1.7.0`** — Persistent task ledger (`todo_write` / `todo_read`)
- **`v1.6.0`** — Token-aware context compaction
- **`v1.5.9`** — Session-cache persistence across bash runs, screenshot preflight, OpenRouter reasoning
- **`v1.5.8`** — Thinking stream + decision lines (`/thinking`)

Full release history (`v0.1.30` – `v1.7.2`, with `v1.2.x` preserved on `release/1.2.0|1.2.1` branches) is tracked in [CHANGELOG.md](https://github.com/rajboopathiking/ScopeForge/blob/main/CHANGELOG.md).

---

## Documentation Index

| Guide | Topic |
| :--- | :--- |
| [docs/README.md](https://github.com/rajboopathiking/ScopeForge/blob/main/docs/README.md) | Full documentation map |
| [docs/setup.md](https://github.com/rajboopathiking/ScopeForge/blob/main/docs/setup.md) | Prerequisites, monorepo layout, labs (`labs/tenancy-demo`), troubleshooting |
| [docs/hackbot.md](https://github.com/rajboopathiking/ScopeForge/blob/main/docs/hackbot.md) | Autonomous Hackbot graph, A\* search, Bayesian hypotheses, and MCP server |
| [docs/tools.md](https://github.com/rajboopathiking/ScopeForge/blob/main/docs/tools.md) | Risk classes (`R0`–`R6`), `Egress`, external scanner manifests, AST taint SAST, and artifact tools |
| [docs/authorization.md](https://github.com/rajboopathiking/ScopeForge/blob/main/docs/authorization.md) | 12-step policy pipeline and authorization guarantees |
| [docs/threat-model.md](https://github.com/rajboopathiking/ScopeForge/blob/main/docs/threat-model.md) | SSRF / DNS rebinding defenses and trust boundaries |
| [docs/evidence.md](https://github.com/rajboopathiking/ScopeForge/blob/main/docs/evidence.md) | Immutable evidence, redaction, and `ProofGate` |
| [docs/methodology.md](https://github.com/rajboopathiking/ScopeForge/blob/main/docs/methodology.md) | `T01`–`T12` verification methodology |
| [docs/packaging.md](https://github.com/rajboopathiking/ScopeForge/blob/main/docs/packaging.md) | PyPI/npm packaging, SHA-256 launcher verification, SBOM/provenance |
| [docs/cybersecurity_harness_comparison.md](https://github.com/rajboopathiking/ScopeForge/blob/main/docs/cybersecurity_harness_comparison.md) | Honest comparison of ScopeForge vs generic coding agents (Claude Code, Aider, OpenHands) and frameworks |
| [CHANGELOG.md](https://github.com/rajboopathiking/ScopeForge/blob/main/CHANGELOG.md) | Complete release changelog |
| [SECURITY.md](https://github.com/rajboopathiking/ScopeForge/blob/main/SECURITY.md) | Responsible vulnerability disclosure |
| [CONTRIBUTING.md](https://github.com/rajboopathiking/ScopeForge/blob/main/CONTRIBUTING.md) | Contributor guide |

---

## Safe Use

- Empty scope = **unknown, denied by default**. Only run `live` assessments against targets you are explicitly authorized to test.
- Never bypass `ProofGate` or treat unverified SAST/recon leads as confirmed vulnerabilities.
- See [SECURITY.md](https://github.com/rajboopathiking/ScopeForge/blob/main/SECURITY.md) for responsible disclosure.

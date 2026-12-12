# ScopeForge

> **Fail-Closed Cybersecurity Agent Harness & Autonomous Coding Assistant**  
> Deterministic Rules of Engagement (Policy Kernel), DNS-pinned HTTP Egress, OS Sandboxing, Pre-LLM Redaction, Intra-Procedural AST Taint SAST, Falsifiable PoC Verification (`ProofGate`), and Multi-Agent LangGraph Orchestration.

[![PyPI version](https://img.shields.io/pypi/v/scopeforge.svg)](https://pypi.org/project/scopeforge/)
[![Python Versions](https://img.shields.io/pypi/pyversions/scopeforge.svg)](https://pypi.org/project/scopeforge/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Built with Textual](https://img.shields.io/badge/UI-Textual-darkviolet.svg)](https://textual.textualize.io/)
[![Orchestration LangGraph](https://img.shields.io/badge/Orchestrator-LangGraph-orange.svg)](https://langchain-ai.github.io/langgraph/)

---

## ⚡ What is ScopeForge?

**ScopeForge** (`v0.1.30`) is a model-agnostic CLI/TUI agent harness and cybersecurity research workbench built to combine modern developer terminal UX with strict security boundaries:

- **Advisory Authorization Kernel (`policy.py`)**: Empty scope / missing limits are recorded as would-deny verdicts in `Decision.reasons`; since v1.5.3 execution is never blocked. Mode verdicts (`plan` / `artifacts` zero-egress notes) are advisory; prompt text cannot mutate scope allowlists.
- **DNS-Rebinding & SSRF Defense (`egress.py`)**: Canonicalizes URLs, resolves DNS once per hop into `Decision.resolved_ips`, rejects loopback/RFC1918/link-local/cloud-metadata IPs unless an explicit lab rule permits them, pins validated IPs on the TLS/TCP socket, re-checks redirect hops, and strips `Authorization`/`Cookie`/token headers cross-origin.
- **Fail-Closed Approvals, Permission Modes & Diff Previews (`middleware/approval.py`, `sandbox.py`)**: Strips sensitive environment secrets before subprocess execution, wraps child processes with macOS Seatbelt / Linux `bwrap`/`unshare` + POSIX rlimits, scrubs credentials `before_llm`, fails closed when `ApprovalGateMiddleware` has no callback, supports granular `--permission-mode` / `/permissions` rules (`default`, `accept-edits`, `plan-only`, `auto`) with unified diff previews (never bypassing `SENSITIVE_TOOLS`, `mcp_*`, or destructive/network commands), and appends SHA-256 hash-chained audit logs.
- **Unified RunStore Sessions, Resume & Structured Compaction (`session.py`, `graph.py`)**: Persists interactive turns, `EvidenceVault` artifacts, `ProofGate` verdicts, and `context.compact` checkpoints across CLI/TUI `/run`, `/resume`, `/case`, `/evidence`, `/policy`, `/coverage`, `/findings`, `/bundle`, `/report`, and `/compact`.
- **Real Security Analysis — Never Fabricated**: Static findings come from Python intra-procedural AST taint analysis + multi-language rules + lockfile/OSV/NVD correlation (plus optional `semgrep`, `bandit`, `gitleaks`, `trivy`); dynamic findings come from baseline-vs-one-variable HTTP experiments evaluated against deterministic `ProofGate` rules with immutable SHA-256 evidence records.

---

## 🚀 Installation & Quickstart

### 1. Install via `pipx` / `pip` / `uv`

```bash
# Recommended isolated CLI install:
pipx install scopeforge

# Standard pip install:
pip install scopeforge

# Run immediately without permanent install:
uvx scopeforge
```

### 2. Optional Security Scanner Integrations

ScopeForge ships built-in Python AST taint analysis, multi-language regex/secret rules, dependency lockfile parsing, and OSV/NVD lookups out of the box. Install any of these optional CLI binaries on `PATH` to enable deeper external scanning automatically:

```bash
# Static analysis, secrets, dependencies, recon, and headless browser evidence:
semgrep | bandit | gitleaks | trivy | nmap | nuclei | rg
uv sync --extra browser   # enables Playwright capture_screenshot
```

### 3. Launch the Interactive TUI or CLI

```bash
# Interactive CLI / TUI, RunStore resume & permission modes:
sf
scopeforge --resume
scopeforge --permission-mode accept-edits -s api.example.com

# Deterministic CLI / JSON-RPC engine entrypoints:
scopeforge init && scopeforge doctor
scopeforge run start --mode plan
scopeforge-engine --stdio
```

---

## 🛡️ Security Controls & Execution Modes

| Mode | Target Egress | Allowed Operations |
|---|---|---|
| `plan` *(default)* | **Zero egress** | Threat modeling, workspace inspection, `map_attack_surface`, `trace_code_symbols`, `sast_code_audit`, `parse_security_artifact` |
| `artifacts` | **Zero egress** | Offline audit of local HAR, Burp XML, OpenAPI, GraphQL, ZIP/TAR archives, cached CVEs, and evidence diffs |
| `live` | **Policy-gated** | Authorized targets only (DNS-pinned TLS HTTP via `Egress`, actor-isolated `actor_sessions`, operator-approved active probes & PoCs) |

Core guarantees enforced below the LLM layer:
- **No LLM Self-Authorization**: Removed dynamic scope-broadening tools and disabled prompt URL auto-scraping. Scope changes require explicit operator action (`/scope add <target>` or policy config).
- **Multi-Actor Isolation**: `SecurityRuntimeContext.actor_sessions` injects per-actor `Authorization`/`Cookie`/`X-Actor` credentials at execution time without leaking secret tokens into prompts, tool outputs, or evidence logs.
- **Workspace Confinement**: File tools (`view_file`, `edit_file`, `write_file`, `append_file`, `store_large_file`, `grep_search`) block credential paths (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `.scopeforge/providers.yaml`, `.git/hooks`) and confine writes to active workspace/temp roots.

---

## 🛠️ Autonomous Security & Coding Tools

### Security Analysis & Verification
- `map_attack_surface`: Indexes languages, frameworks (FastAPI, Flask, Django, Express, Next.js, Go, stdlib `http.server`), HTTP routes, auth-guard hints, lockfiles, and available external scanners in one pass.
- `trace_code_symbols`: Resolves AST/declaration definitions and cross-file call/reference sites with exact `file:line` snippets.
- `sast_code_audit`: Intra-procedural Python AST taint tracking (SQLi, CMDi, SSRF, path traversal, SSTI, deserialization, JWT `verify=False`, weak crypto, unauthenticated/IDOR route handlers), JS/TS & Go sink checks, secret scanning, and optional `semgrep`/`bandit`.
- `cve_advisory_search`: Parses `requirements*.txt` / `package-lock.json` / manifests and queries OSV/NVD with local disk cache (offline-safe in `plan`/`artifacts` modes).
- `parse_security_artifact` & `diff_security_evidence`: Offline HAR, Burp XML, OpenAPI, GraphQL SDL, and archive parsers plus structural JSON/text evidence diffs.
- `falsifiable_poc_runner` & `verify_finding_proof`: Executes baseline vs. single-variable HTTP differential experiments over DNS-pinned `Egress`, stores SHA-256 `EvidenceVault` entries, and validates claims with `ProofGate`.
- `recon_port_scan` & `web_surface_probe`: Policy-bounded async TCP/TLS inspection and HTTP surface profiling.

### Coding, Context & Telemetry
- `view_file` (line-paged with read-before-edit staleness detection), `edit_file` (`replace_all` + snapshot refresh), `write_file` / `append_file` / `store_large_file` (chunked anti-truncation writes), `glob_files`, `grep_search` (context lines + binary skip), `git_status_tool` / `git_diff_tool` / `git_commit_tool`, `bash_cli`, `spawn_subagents` (bounded parallel subagents), `capture_screenshot`, and `google_web_search`.
- Concurrent execution in `MultiAgentSecOpsOrchestrator` for read-only parallel tool batches while preserving sequential ordering for writes, approvals, and state mutations.
- Persisted **SQLite FTS5 + BM25** security RAG (`.scopeforge/rag_store/rag.db`), persistent **SecWiki** markdown memory (`.scopeforge/wiki/`), and persistent stdio **MCP** client sessions with dynamic Pydantic argument schemas.

---

## 🤖 Multi-Agent Team & TUI Shortcuts

ScopeForge orchestrates specialized LangGraph nodes (`Supervisor`, `DevAgent`, `ReconAgent`, `AuditAgent`, `ExploitAgent`, `ReportAgent`, plus custom agents) over an A2A message bus.

| Shortcut | Secondary | Action | Description |
|:---:|:---:|:---|:---|
| <kbd>Ctrl+M</kbd> | <kbd>F1</kbd> | **Model Switcher** | Switch presets (`OpenRouter`, `Groq`, `Anthropic`, `OpenAI`, `Ollama`, `mock-secops`) or custom endpoints |
| <kbd>Ctrl+H</kbd> | <kbd>F2</kbd> | **Help Cheatsheet** | Show slash commands, shortcuts, and agent roles |
| <kbd>Ctrl+O</kbd> | <kbd>F3</kbd> | **Toggle SecOps Mode** | Cycle policy gates (`plan` ↔ `artifacts` ↔ `live`) |
| <kbd>Ctrl+B</kbd> | <kbd>F4</kbd> | **Toggle Sidebar** | Expand/collapse telemetry, scope, and verified findings ledger |
| <kbd>Ctrl+W</kbd> | <kbd>F5</kbd> | **SecOps Wiki** | View/edit persistent targets, preferences, and playbooks |
| <kbd>Ctrl+Y</kbd> | <kbd>F6</kbd> | **Copy Last Response** | Copy latest response to clipboard (`/copy findings`, `/copy code`, `/copy all`) |
| <kbd>Ctrl+T</kbd> | <kbd>F7</kbd> | **Toggle Native Mouse** | Toggle mouse reporting vs terminal text selection |
| <kbd>Ctrl+L</kbd> | — | **Clear Screen** | Clear stream and reset chat buffer |
| <kbd>Ctrl+Q</kbd> | — | **Quit** | Exit ScopeForge cleanly |

---

## ⚠️ Authorized Use & License

Only target systems and applications for which you hold explicit written authorization. Empty or omitted scope always denies live egress by default.  
Licensed under the **Apache License, Version 2.0**.

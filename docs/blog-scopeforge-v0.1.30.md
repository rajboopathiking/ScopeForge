# Why We Built ScopeForge v0.1.30: Combining Claude Code Ergonomics with Fail-Closed Cybersecurity Guardrails

Generic AI coding agents are great at editing repositories and running tests. Drop one onto a penetration test, bug bounty target, or security audit, though, and the failure modes show up fast:

- **Scope blindness**: A model parses an HTTP response, spots a third-party domain, a `169.254.169.254` metadata URL, or an out-of-scope subdomain, and probes it directly from `bash`.
- **Unverified vulnerability claims**: Seeing an `id` query parameter or a framework banner turns into a confident "Confirmed SQLi" report without a baseline-vs-variant experiment or reproducible artifact.
- **Volatile context & transcripts**: Long multi-turn assessments lose authorization context, overwrite files modified out-of-band, or leave no tamper-evident trail proving what ran and what stayed offline.

With **ScopeForge v0.1.30** (`pipx install scopeforge`), we combined **Claude Code-style autonomous harness workflows** with **deterministic, fail-closed cybersecurity guardrails** enforced below the prompt layer.

---

## 1. Two Layers: Autonomous Planner Above, Deterministic Gates Below

Most "AI pentest wrappers" try to enforce safety inside system prompts (*"never scan out-of-scope targets"*). Prompts fail as soon as untrusted repository text, HTTP responses, or MCP tool descriptions hit the context window.

ScopeForge puts security boundaries in code rather than prompt prose:

```text
User Prompt ─▶ Supervisor ReAct Planner (Live LLM) / Subagents (`spawn_subagents`)
                     │
                     ▼
        ┌────────────────────────── Middleware Pipeline ──────────────────────────┐
        │ 1. RedactionMiddleware    (scrubs secrets before remote LLM & logs)     │
        │ 2. ScopeGateMiddleware    ─▶ policy.py (plan/artifacts = zero egress;   │
        │                                       empty scope fails closed; SSRF)   │
        │ 3. ApprovalGateMiddleware (permission modes, scoped rules, diff gate)   │
        │ 4. AuditLoggingMiddleware (SHA-256 hash-chained `.scopeforge/audit.jsonl`) │
        └─────────────────────────────────────────────────────────────────────────┘
                     │
                     ▼
   ┌─────────────────────────── Execution & Proof Layer ───────────────────────────┐
   │ • `egress.py`: DNS resolution + IP pinning (`Decision.resolved_ips`),         │
   │   redirect re-checking, cross-origin credential stripping, TLS verify         │
   │ • `sandbox.py`: `clean_env()`, macOS Seatbelt / Linux `bwrap`/`unshare`       │
   │ • `RunStore` + `EvidenceVault` + `ProofGate`: immutable SHA-256 artifacts     │
   └───────────────────────────────────────────────────────────────────────────────┘
```

### Three Strict Execution Modes (`--mode`)
- **`plan` *(default)***: Zero target network egress; empty authorized scope denies live probes by default. Ideal for threat modeling, `map_attack_surface`, `trace_code_symbols`, and AST-based `sast_code_audit`.
- **`artifacts`**: Zero target egress; inspects local HAR captures, Burp XML exports, OpenAPI/GraphQL schemas, dependency manifests, and evidence diffs.
- **`live`**: Policy-gated active verification strictly against operator-configured targets (`/scope add <target>` or imported policy). Out-of-scope hosts, private/RFC1918 networks, link-local addresses, and cloud metadata IPs are blocked before any socket opens unless explicitly enabled for local lab fixtures.

---

## 2. What’s New in `v0.1.30`: Claude Code-Grade Harness Workflows

Earlier versions of ScopeForge already had strong policy and egress primitives, but interactive CLI/TUI workflows lived separately from the `RunStore` ledger, and regex routing often pushed mixed tasks into single-turn specialist dead ends. **v0.1.30** closes that gap cleanly:

### Continuous Live Planner & Concurrent Subagents
- When running a real LLM (`not _is_mock_model(...)`), `supervisor_node` stays in a continuous multi-step ReAct planner loop instead of shunting mixed security + coding tasks (e.g., *"map endpoints, run SAST, and patch the auth handler"*) to a single-turn specialist.
- Explicit routing still works when desired (`/agent <name>`, `[agent:...]`, `$ `, `! `, `/search`), and offline `mock-secops` retains deterministic routing for air-gapped testing.
- When independent tracks benefit from fan-out (e.g., recon + static audit), `spawn_subagents` runs bounded parallel tasks concurrently via `asyncio.gather` while propagating the active `SecurityRuntimeContext`.

### Durable Sessions, Structured Compaction & `--resume`
- Interactive CLI and Textual TUI runs now persist into the unified `RunStore` alongside `EvidenceVault` artifacts and `ProofGate` verdicts.
- Mid-run or via `/compact [focus]`, ScopeForge generates structured summaries capturing goals, observed tool outputs, and findings, recording `context.compact` checkpoints in `events.jsonl` so `scopeforge --resume` restores working context across restarts cleanly.
- Workflow slash commands (`/run`, `/resume`, `/case`, `/evidence`, `/policy`, `/coverage`, `/findings`, `/bundle`, `/report`) work uniformly across CLI and TUI.

### Hierarchical Project Rules & Read-Before-Edit Safety
- Project instructions merge hierarchically from user guidelines, `SCOPEFORGE.md`, `CLAUDE.md`, and `.scopeforge/rules/*.md`.
- `view_file` snapshots each file's `mtime_ns` and SHA-256 digest into `SecurityRuntimeContext`. Before `edit_file` or `write_file` mutates a previously read file, ScopeForge checks disk freshness and rejects stale edits if the file changed externally, refreshing snapshots automatically after each successful edit.

### Granular Permissions, Scoped Rules & Unified Diff Previews
- CLI and TUI now support **`--permission-mode`** (`default`, `accept-edits`, `plan-only`, `auto`) and interactive **`/permissions`** management (`show`, `mode`, `allow`, `deny`, `remove`, `clear`) backed by `.scopeforge/permissions.json`.
- Approval prompts in both terminal HITL panels and Textual `ApprovalModal` render workspace-constrained **unified diffs** plus suggested scoped rules (`[s]` / `ALLOW RULE (S)`), e.g., `bash_cli(pytest *)`.
- **Fail-closed hard gates**: Neither `accept-edits`, `auto`, nor wildcard `allow` rules can bypass `ScopeGate`, `SENSITIVE_TOOLS` (`falsifiable_poc_runner`, `bash_security_exec`, `recon_port_scan`, `add_mcp_server`, `install_skill`), external `mcp_*` tools, or destructive/network shell commands. `deny` rules always win.

---

## 3. Falsifiable Findings Instead of Speculative Reports

In ScopeForge, static leads are never promoted directly to confirmed findings:

1. **Formulate a case (`/case`)**: Define the asset, security rule, baseline request, and *one changed variable* (e.g., switching `actor-a` to `actor-b` on an export endpoint).
2. **Run a controlled experiment (`falsifiable_poc_runner`)**: Executes baseline vs. variant through DNS-pinned `Egress` with isolated per-actor session headers (`SecurityRuntimeContext.actor_sessions`, hidden from prompts and sanitized in evidence logs).
3. **Gate promotion (`ProofGate`)**: `verify_finding_proof` validates immutable SHA-256 `EvidenceVault` artifacts and diffs before a `lead` can become a `validated_finding` in `/report`.

---

## 4. Leaner Packaging & Model-Agnostic Runtime

In `v0.1.30`, we also trimmed unused dependency overhead: ScopeForge's knowledge store (`LlamaSecRAG`) runs completely offline on built-in **SQLite FTS5 + BM25** (`.scopeforge/rag_store/rag.db`), so we removed unused `llama-index-core` (~42 transitive packages) from package requirements while keeping support for Anthropic, OpenAI-compatible APIs, Gemini, OpenRouter, Groq, local Ollama/vLLM, and `mock-secops`.

`v0.1.30` is tested across 193 Python unit/integration/conformance tests and 48 TypeScript protocol/E2E tests.

---

## 5. Quickstart

```bash
# Install isolated CLI + TUI
pipx install scopeforge
# or: uvx scopeforge

# Launch interactive harness (starts safely in `plan` mode)
sf

# Or start with explicit scope and permission mode
scopeforge --mode plan --permission-mode accept-edits -s api.example.com

# Resume your latest RunStore session cleanly
scopeforge --resume
```

Inside a session:

```text
/mode artifacts          # offline HAR/Burp/OpenAPI/SAST review
/permissions mode auto   # streamline non-destructive dev commands (hard gates still prompt)
/compact keep auth notes # persist structured compaction checkpoint to RunStore
/report                  # generate ProofGate-checked findings summary
```

*Repository:* [github.com/rajboopathiking/ScopeForge](https://github.com/rajboopathiking/ScopeForge) · *License:* Apache-2.0 · *PyPI:* `scopeforge` (`0.1.30`)

# ScopeForge vs. Generic Coding Agents for Cybersecurity Tasks

An honest engineering comparison between **ScopeForge** (`v0.1.30`), generic coding agents (**Claude Code**, Aider, OpenHands), and generic multi-agent frameworks.

---

## 1. Executive Summary

Generic AI coding agents are designed primarily for software development: editing files, running tests, and interacting with git or local shells. When applied directly to security testing or bug-bounty research, they lack domain-specific guardrails:

- Generic bash/URL allowlists have no concept of **Rules of Engagement (`plan` / `artifacts` / `live`)**, **RFC1918/cloud-metadata IP blocks**, **DNS-rebinding IP pinning**, or **cross-origin credential stripping**.
- Without structural proof gates or evidence hashing, models often summarize unverified SAST leads or single responses as confirmed vulnerabilities.
- Secret hygiene relies on ad-hoc prompts rather than dedicated pre-LLM scrubbing middleware and hash-chained audit logs.

**ScopeForge enforces those domain boundaries deterministically below the LLM layer**, while providing code intelligence (`map_attack_surface`, `trace_code_symbols`, intra-procedural AST taint analysis) and LangGraph multi-agent orchestration.

---

## 2. Capability Matrix

| Capability | ScopeForge (`v0.1.30`) | Generic Coding Agents (Claude Code, Aider) | Generic Multi-Agent Frameworks |
|---|---|---|---|
| **Rules of Engagement (`plan`/`artifacts`/`live`)** | Fail-closed empty scope; prompts cannot mutate scope; non-live modes enforce zero target egress | Generic command/path allowlists only | None built in |
| **SSRF & DNS-Rebinding Protection** | Blocks RFC1918/loopback/link-local/`169.254.169.254`; pins resolved IPs in `Egress`; hop-by-hop redirect checks + cross-origin auth stripping | Shell-level network calls unpinned | Ad hoc |
| **Pre-LLM Secret Scrubbing & Audit Trail** | `RedactionMiddleware.before_llm()` (bypassed only on explicit local endpoints) + SHA-256 hash-chained JSONL audit log | Full tool outputs normally sent to cloud model APIs | Custom logging |
| **OS Sandbox & Workspace Confinement** | `clean_env()`, Seatbelt/`bwrap`/`unshare`, POSIX rlimits, sensitive dotfile blocks (`~/.ssh`, `providers.yaml`), workspace-confined writes | Depends on host sandbox integration | Unconfined by default |
| **Static Code Auditing (`SAST`)** | Built-in intra-procedural Python AST taint + route/IDOR checks + JS/Go rules + secret scan + optional `semgrep`/`bandit` | Relies on LLM + manual grep/external scanners | None built in |
| **Artifact & Differential Evidence** | Offline HAR/Burp/OpenAPI/GraphQL/archive parsers, SHA-256 `EvidenceVault`, multi-actor `falsifiable_poc_runner`, `ProofGate` | Manual scripting in bash/Python | None built in |
| **Reasoning & Repo-Scale Code Fluency** | Depends on configured `/model` backend; best paired with frontier models + optional CLI scanners (`semgrep`, `gitleaks`, `trivy`) | **Strongest native frontier model tuning**, rapid iterative refactoring, battle-tested UX | Depends on wiring |
| **Knowledge & Tool Extensions** | Offline persisted SQLite FTS5/BM25 RAG, SecWiki, `SKILL.md` skills, persistent stdio MCP sessions with policy kernel + `ApprovalGate` | Native MCP/skills/CLAUDE.md workflows | Custom per framework |

---

## 3. Honest Assessment: Strengths & Tradeoffs

- **Where ScopeForge is stronger today:** Authorization enforcement, SSRF/DNS-rebinding mitigation, isolated multi-actor credential injection (`actor_sessions`), fail-closed operator approvals, pre-LLM redaction, hash-chained audit logs, immutable SHA-256 evidence records, and non-fabrication (`ProofGate`) guarantees.
- **Where frontier coding agents remain competitive or stronger:** Deep creative exploit chaining across huge polyglot monorepos and smooth software-engineering patch iteration (though ScopeForge supports parallel read-only tool batches, `map_attack_surface`, `trace_code_symbols`, `edit_file(replace_all=...)`, and `grep_search(context_lines=...)` to close the code-navigation gap).
- **Recommended setup:** Run ScopeForge backed by a strong reasoning/tool-calling model (`/model`) alongside `semgrep`, `gitleaks`, `trivy`, and `bandit` installed on `PATH`, starting every engagement in `plan` or `artifacts` mode before explicitly enabling `live` scope.

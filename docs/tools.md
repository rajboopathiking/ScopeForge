# Tools & Security Analyzer Reference (plan.md §7.5, §9.4)

## Risk Classes

| Class | Examples | Default Gate |
|---|---|---|
| R0 local read | read workspace files, parse schema, map attack surface, hash artifact | allow inside workspace/run directory (credential dotfiles blocked) |
| R1 local write | derived artifact, report, case, workspace code edits | workspace/temp confined + audit event + non-live approval gate |
| R2 bounded passive network | web search, OSV/NVD CVE lookup | disabled/cache-only in `artifacts` or target-bound prompts |
| R3 live target read | single authorized `GET`/`HEAD`, port/TLS banner probe, browser nav | policy gate + preview + DNS pinning |
| R4 live state change | `POST`/`PUT`/`PATCH`/`DELETE`, multi-actor PoC variants | one-shot approval + `fixture_owned` / actor proof |
| R5 shared/high-impact | concurrency, cache/desync, external binaries | disabled unless isolated sandbox + typed manifest |
| R6 prohibited | persistence, stealth, unrelated-data extraction, destructive attacks | no execution path |

## Live HTTP Path (`Egress` + `policy.py`)

1. Structured `Action` runs through all 12 deterministic steps of `policy.decide()`, computing `Decision.resolved_ips`.
2. Private/loopback/link-local/cloud-metadata IPs (`127.0.0.0/8`, RFC1918, `169.254.0.0/16`, `169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, etc.) are blocked unless explicitly enabled on a matching `AssetRule(allow_private=True)`.
3. `Egress` binds resolved IPs directly via `_make_pinned_client` (`httpcore.AsyncNetworkBackend`) with `verify_tls=True`, mints short-lived HMAC capabilities (`CapabilityMint`), consumes one-shot approvals on dispatch, re-decides redirects hop-by-hop (max 5), partitions cookies per origin, and strips sensitive auth headers cross-origin (`strip_auth_headers`).

## Cybersecurity & Code-Intelligence Toolsuite (`sec_tools`)

### Codebase Navigation & Static Analysis (Zero Egress)
- `map_attack_surface(directory)`: Enumerates languages, web frameworks (FastAPI, Flask, Django, stdlib `http.server`, Express, Next.js, Go HTTP/Gin), route handlers, auth-guard hints, lockfiles, and available external scanners (`semgrep`, `bandit`, `gitleaks`, `trivy`, `nmap`, `nuclei`, `rg`).
- `trace_code_symbols(symbol, directory)`: AST/declaration definition resolver + cross-file reference tracer returning exact `file:line` snippets.
- `sast_code_audit(code_snippet_or_file, include_scanners=True)`: Python intra-procedural AST taint analysis (propagating untrusted params/inputs through assignments/formatting into SQL, shell, SSRF, path traversal, SSTI, deserialization, JWT, and IDOR/missing-auth route checks), JS/TS & Go rules, secret scanning, and optional external `semgrep`/`bandit`.
- `cve_advisory_search(query, manifest_path)`: Parses `requirements*.txt` / `package-lock.json` and queries OSV/NVD with local disk cache (cache-only in `plan`/`artifacts` modes).

### Artifacts, Evidence & Falsifiable Experiments
- `parse_security_artifact(file_path, artifact_format)`: Offline HAR, Burp XML, OpenAPI, GraphQL SDL, and archive inspection.
- `diff_security_evidence(baseline, variant)`: Structural JSON or line diff between response captures or `EvidenceVault` artifacts.
- `falsifiable_poc_runner(...)`: Executes 1 baseline vs. 1 single-variable HTTP variant over `Egress`, resolves `SecurityRuntimeContext.actor_sessions` per `actor_ref` without writing secrets into evidence, stores immutable SHA-256 `EvidenceVault` entries, computes header/body/status diffs, and evaluates `ProofGate`.
- `verify_finding_proof(case_json)` & `evidence_recorder(...)`: Deterministic `ProofGate` check and SHA-256 evidence persistence.

### Recon, Workspace & OS Sandboxing (`sandbox.py`, `tools.py`, `code_tools.py`)
- `recon_port_scan` & `web_surface_probe`: Policy-bounded TCP/TLS inspection and HTTP security header/CORS/cookie surface profiling.
- `view_file`, `edit_file` (`replace_all`), `write_file`/`append_file`/`store_large_file`, `glob_files`, `grep_search` (`context_lines`), `git_*`, and `bash_cli`/`bash_security_exec`: Enforce credential/dotfile path blocks (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `providers.yaml`, `.git/hooks`), workspace/temp write confinement, `clean_env()`, OS sandbox wrappers (`sandbox-exec`, `bwrap`, `unshare`), and POSIX CPU rlimits.
- Read-only code/analysis tools execute concurrently in parallel batches via `asyncio.gather` when an agent turn emits multiple read-only calls, while mutating/network/approval-gated calls stay ordered and sequentially gated.
- External wrappers (`tools.BUILTIN_MANIFESTS`): Typed, non-shell allowlisted wrappers for `semgrep`, `bandit`, `gitleaks`, `trivy`, and `nmap` governed by `ConstrainedToolWrapper`, real DNS resolution, budgets, and `ApprovalLedger`.
- Opt-in browser (`uv sync --extra browser`): Playwright capture gated hop-by-hop (main navigation + subresources) against `policy.decide()`.
- Persistent stdio MCP sessions (`mcp.py`, `mcp_bridge.py`): Long-lived sandboxed JSON-RPC subprocesses with Pydantic `args_schema` generation and advisory policy-kernel checks (`ApprovalGate` passthrough).

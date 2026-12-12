"""Unified RunStore session coordinator for ScopeForge CLI, TUI, and Orchestrator.

Bridges interactive LangGraph sessions (`MultiAgentSecOpsOrchestrator`, `ScopeForgeCLI`,
`ScopeForgeTUIApp`) with the durable `RunStore` / `EvidenceVault` / `ProofGate` / `Policy`
data model so runs, scopes, cases, evidence, usage, reports, and `--resume` work identically
across Python CLI/TUI and the JSON-RPC / TypeScript terminal surfaces.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .agent import coverage_report
from .db import rebuild as db_rebuild
from .evidence import EvidenceVault
from .exporter import create_export
from .middleware.pipeline import MiddlewarePipeline
from .models.sanitize import sanitize_json, sanitize_text
from .policy import Policy, policy_from_engagement
from .proof_gate import evaluate as proof_gate_evaluate
from .proof_gate import gate_result_transition
from .reports import render_closeout, render_finding_report
from .runs import CASE_RESULTS, RunStore, ValidationError
from .store import read_jsonl, resolve_home, run_liveness as _run_liveness, utcnow

CANONICAL_MODES = ("plan", "artifacts", "live")


def canonical_run_mode(mode: str | None) -> str:
    """Map CLI/TUI mode aliases onto RunStore's fail-closed modes."""
    raw = (mode or "plan").strip().lower()
    if raw == "live":
        return "live"
    if raw == "artifacts":
        return "artifacts"
    return "plan"


def _rule_to_asset(rule: Any) -> str:
    host = rule.host
    if "/" in host or host.startswith("*."):
        return host
    scheme = rule.scheme or "https"
    port = f":{rule.port}" if rule.port else ""
    path = rule.path_prefix if rule.path_prefix != "/" else ""
    return f"{scheme}://{host}{port}{path}" or host


def _rule_to_dict(rule: Any) -> dict[str, Any]:
    return {
        "host": rule.host,
        "scheme": rule.scheme,
        "port": rule.port,
        "path_prefix": rule.path_prefix,
        "allow_private": rule.allow_private,
    }


def _extract_evidence_ids(text: str) -> List[str]:
    """Extract EvidenceVault IDs (`E-001`, `evd_...`) mentioned in tool output."""
    if not text:
        return []
    found = re.findall(r"\b(E-\d{3,}|evd_[0-9a-f]{8,})\b", text)
    return list(dict.fromkeys(found))


class HarnessSession:
    """Authoritative RunStore + EvidenceVault session lifecycle manager."""

    def __init__(self, store_root: str | Path | None = None, run_id: Optional[str] = None,
                 surface: str = "python") -> None:
        self.store_root = resolve_home(store_root)
        self.store = RunStore(self.store_root)
        self.run_id: Optional[str] = run_id
        self.surface = surface
        if self.run_id:
            try:
                from .store import write_live

                write_live(self.store_root, self.run_id, self.surface)
            except Exception:
                pass

    def ensure_run(
        self,
        *,
        mode: str = "plan",
        pipeline: Optional[MiddlewarePipeline] = None,
        mission: str = "",
        program_name: str = "ScopeForge Session",
    ) -> str:
        """Bind existing `run_id` or create a new durable RunStore directory."""
        if self.run_id:
            try:
                self.store.get_run(self.run_id)
                return self.run_id
            except ValidationError:
                pass

        canon_mode = canonical_run_mode(mode)
        eng: Dict[str, Any] = {
            "program_name": program_name,
            "authorization_basis": (
                "operator-authorized interactive session"
                if canon_mode == "live"
                else f"zero-egress {canon_mode} session"
            ),
            "mode": canon_mode,
            "session_mode": (mode or "plan").lower(),
            "mission": mission[:500] if mission else "",
            "request_budget": 500 if canon_mode == "live" else 0,
        }
        run = self.store.create_run(mode=canon_mode, engagement=eng)
        self.run_id = run["run_id"]
        try:
            from .store import write_live

            write_live(self.store_root, self.run_id, self.surface)
        except Exception:
            pass
        if pipeline is not None:
            self.sync_policy_to_run(self.run_id, pipeline, session_mode=mode)
        return self.run_id

    def _switch_store(self, root: Path) -> None:
        self.store_root = Path(root)
        self.store = RunStore(self.store_root)

    def _global_fallback_root(self) -> Optional[Path]:
        """Global ~/.scopeforge root when it holds runs (resume-from-anywhere)."""
        global_root = Path.home() / ".scopeforge"
        try:
            if global_root.resolve() == self.store_root.resolve():
                return None
        except Exception:
            pass
        try:
            if RunStore(global_root).list_runs():
                return global_root
        except Exception:
            return None
        return None

    def select_resume_target(self, requested: str | bool | None = None) -> str:
        """Resolve an explicit run_id or pick the most recently updated run.

        Falls back to the global ~/.scopeforge store when the current
        (project) store has no matching run, so `--resume` works from any
        directory — not just the one where the session was created.
        """
        if isinstance(requested, str) and requested.strip() and requested.strip().lower() != "latest":
            rid = requested.strip()
            try:
                self.store.get_run(rid)
                self.run_id = rid
                return rid
            except ValidationError:
                global_root = self._global_fallback_root()
                if global_root is not None:
                    try:
                        RunStore(global_root).get_run(rid)
                    except ValidationError:
                        raise
                    self._switch_store(global_root)
                    self.run_id = rid
                    return rid
                raise

        runs = self.store.list_runs()
        if not runs:
            global_root = self._global_fallback_root()
            if global_root is not None:
                self._switch_store(global_root)
                runs = self.store.list_runs()
        if not runs:
            raise ValidationError("No previous runs found to resume in RunStore.")
        runs.sort(
            key=lambda r: (str(r.get("updated_at") or r.get("created_at") or ""), str(r.get("run_id") or "")),
            reverse=True,
        )
        rid = runs[0]["run_id"]
        self.run_id = rid
        return rid

    def sync_policy_to_run(
        self,
        run_id: str,
        pipeline: MiddlewarePipeline,
        *,
        session_mode: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Persist current ScopeGate rules/mode into engagement.json + run-state.json."""
        gate = pipeline.get_scope_gate()
        if gate is None:
            return self.store.get_engagement(run_id)

        eff_mode = (session_mode or gate.mode or "plan").lower()
        canon_mode = canonical_run_mode(eff_mode)
        eng = self.store.get_engagement(run_id)
        built = gate.build_policy()

        existing_source = str(eng.get("policy_source") or "")
        preserve_external_policy = bool(
            existing_source
            and not existing_source.startswith("operator:")
            and isinstance(eng.get("policy"), dict)
            and eng["policy"].get("include")
        )

        patch: Dict[str, Any] = {
            "mode": canon_mode,
            "session_mode": eff_mode,
        }

        if not preserve_external_policy:
            budgets = dict(eng.get("budgets") or {})
            if canon_mode == "live":
                budgets = {**built.budgets, **budgets}
                if budgets.get("requests_total") is None:
                    budgets["requests_total"] = 500
            else:
                budgets["requests_total"] = 0

            patch.update(
                {
                    "policy_source": existing_source or "operator:session",
                    "policy_retrieved_at": eng.get("policy_retrieved_at") or utcnow(),
                    "included_assets": [_rule_to_asset(r) for r in built.include],
                    "exclusions": [_rule_to_asset(r) for r in built.exclude],
                    "permitted_methods": list(built.methods_allow),
                    "prohibited_methods": list(built.methods_deny),
                    "budgets": budgets,
                    "request_budget": budgets.get("requests_total", 0),
                    "policy": {
                        "include": [_rule_to_dict(r) for r in built.include],
                        "exclude": [_rule_to_dict(r) for r in built.exclude],
                        "budgets": budgets,
                        "impact": dict(built.impact),
                    },
                }
            )
            if canon_mode == "live" and (not eng.get("authorization_basis") or "unspecified" in str(eng.get("authorization_basis"))):
                patch["authorization_basis"] = "operator-authorized interactive session"
        else:
            existing_pol = dict(eng.get("policy") or {})
            patch["policy"] = existing_pol

        updated_eng = self.store.set_engagement(run_id, patch)
        self.store.update_run(run_id, mode=canon_mode, session_mode=eff_mode)
        return updated_eng

    def hydrate_pipeline_from_run(
        self,
        run_id: str,
        pipeline: MiddlewarePipeline,
        *,
        cli_mode: Optional[str] = None,
        cli_scope: Optional[List[str]] = None,
    ) -> Tuple[str, List[str]]:
        """Apply RunStore engagement policy/mode to pipeline (explicit CLI flags win)."""
        run = self.store.get_run(run_id)
        eng = self.store.get_engagement(run_id)
        gate = pipeline.get_scope_gate()

        eff_mode = (cli_mode or eng.get("session_mode") or run.get("mode") or "plan").lower()
        canon_mode = canonical_run_mode(eff_mode)

        if gate is not None:
            if cli_scope:
                gate.authorized_scopes.clear()
                for target in cli_scope:
                    gate.add_scope(target)
                pipeline.set_mode(eff_mode)
                self.sync_policy_to_run(run_id, pipeline, session_mode=eff_mode)
            else:
                pol = policy_from_engagement({**eng, "mode": canon_mode})
                if pol.include or pol.exclude:
                    gate.set_policy(pol)
                else:
                    gate.authorized_scopes.clear()
                    for asset in eng.get("included_assets", []) or []:
                        if str(asset).strip():
                            gate.add_scope(str(asset).strip())
                pipeline.set_mode(eff_mode)
                if cli_mode:
                    self.sync_policy_to_run(run_id, pipeline, session_mode=eff_mode)
            scopes = sorted(gate.authorized_scopes)
        else:
            pipeline.set_mode(eff_mode)
            scopes = list(cli_scope or eng.get("included_assets", []) or [])

        return eff_mode, scopes

    def _next_seq(self, run_id: str) -> int:
        run = self.store.get_run(run_id)
        events = read_jsonl(self.store.run_dir(run_id) / "events.jsonl")
        max_ev_seq = max((int(e.get("seq", 0) or 0) for e in events), default=0)
        return max(int(run.get("last_seq", 0) or 0), max_ev_seq, len(events))

    def record_turn(
        self,
        run_id: str,
        *,
        user_message: str,
        assistant_message: str,
        active_agent: str,
        mode: str,
        model_name: str = "",
        tool_events: Optional[List[Dict[str, Any]]] = None,
        a2a_events: Optional[List[Dict[str, Any]]] = None,
        findings: Optional[List[Dict[str, Any]]] = None,
        token_usage: Optional[Dict[str, int]] = None,
        total_tokens: int = 0,
        estimated_cost: float = 0.0,
        forced_agent: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Persist one full orchestrator turn (events, usage, audit, and run-state)."""
        try:
            from .store import write_live

            write_live(self.store_root, run_id, self.surface)
        except Exception:
            pass
        self.store.get_run(run_id)
        canon_mode = canonical_run_mode(mode)
        seq = self._next_seq(run_id)
        added = 0

        def _emit(method: str, params: Dict[str, Any]) -> None:
            nonlocal seq, added
            seq += 1
            added += 1
            self.store.append_event(
                run_id,
                {
                    "ts": utcnow(),
                    "seq": seq,
                    "method": method,
                    "params": sanitize_json(params),
                    "run_id": run_id,
                },
            )

        _emit(
            "chat.user",
            {
                "content": sanitize_text(user_message),
                "mode": mode,
                "forced_agent": forced_agent,
            },
        )

        for evt in tool_events or []:
            etype = evt.get("type")
            if etype == "tool_call":
                _emit(
                    "tool.call",
                    {
                        "agent": evt.get("agent", active_agent),
                        "tool": evt.get("name", ""),
                        "args": evt.get("args", {}),
                    },
                )
            elif etype == "tool_result":
                res_txt = str(evt.get("result", ""))
                _emit(
                    "tool.result",
                    {
                        "agent": evt.get("agent", active_agent),
                        "tool": evt.get("name", ""),
                        "result_preview": sanitize_text(res_txt)[:1500],
                        "evidence_ids": _extract_evidence_ids(res_txt),
                    },
                )

        for a2a in a2a_events or []:
            _emit("a2a.message", dict(a2a))

        clean_findings = sanitize_json(findings or [])
        _emit(
            "chat.assistant",
            {
                "agent": active_agent,
                "content": sanitize_text(assistant_message),
                "findings": clean_findings,
            },
        )

        tu = token_usage or {}
        in_tok = int(tu.get("input_tokens", 0) or 0)
        out_tok = int(tu.get("output_tokens", 0) or 0)
        if in_tok or out_tok:
            self.store.append_usage(
                run_id,
                {
                    "ts": utcnow(),
                    "role": active_agent,
                    "model": model_name or "unknown",
                    "input_tokens": in_tok,
                    "output_tokens": out_tok,
                },
            )

        run_events = read_jsonl(self.store.run_dir(run_id) / "events.jsonl")
        run = self.store.get_run(run_id)
        stage = "test" if active_agent in ("recon", "audit", "exploit") else (
            "report" if active_agent == "report" else run.get("stage", "test")
        )
        updated = self.store.update_run(
            run_id,
            mode=canon_mode,
            session_mode=mode,
            status="active" if run.get("status") in ("draft", "paused", None) else run.get("status", "active"),
            stage=stage,
            active_agent=active_agent,
            events=len(run_events),
            last_seq=seq,
            total_tokens=total_tokens or int(run.get("total_tokens", 0) or 0) + in_tok + out_tok,
            estimated_cost=estimated_cost,
        )
        self.store.audit(
            run_id,
            "orchestrator.turn",
            f"agent={active_agent} mode={canon_mode} seq={seq} added={added}",
        )
        return updated

    def record_compaction(self, run_id: str, summary_text: str) -> None:
        """Persist a structured context compaction checkpoint into RunStore events."""
        self.store.get_run(run_id)
        seq = self._next_seq(run_id) + 1
        self.store.append_event(
            run_id,
            {
                "ts": utcnow(),
                "seq": seq,
                "method": "context.compact",
                "params": {"summary": sanitize_text(summary_text)[:8000]},
                "run_id": run_id,
            },
        )
        run = self.store.get_run(run_id)
        run_events = read_jsonl(self.store.run_dir(run_id) / "events.jsonl")
        self.store.update_run(run_id, events=len(run_events), last_seq=seq)
        self.store.audit(run_id, "context.compact", f"seq={seq} chars={len(summary_text)}")

    def restore_session_state(self, run_id: str) -> Dict[str, Any]:
        """Reconstruct conversation turns, mode, scope, findings, cases, and evidence."""
        run = self.store.get_run(run_id)
        eng = self.store.get_engagement(run_id)
        events = read_jsonl(self.store.run_dir(run_id) / "events.jsonl")
        cases = self.store.list_cases(run_id)
        vault = EvidenceVault(self.store, run_id)
        evidence = vault.list()

        history_pairs: List[Tuple[str, str]] = []
        findings: List[Dict[str, Any]] = []
        seen_finding_keys: set[str] = set()

        for ev in events:
            method = ev.get("method")
            params = ev.get("params") if isinstance(ev.get("params"), dict) else {}
            if method == "context.compact" and params.get("summary"):
                history_pairs = [
                    ("human", f"[Context Summary]\n{params['summary']}"),
                    ("ai", "Understood. Working from compacted context summary."),
                ]
            elif method == "chat.user" and params.get("content") is not None:
                history_pairs.append(("human", str(params["content"])))
            elif method == "chat.assistant" and params.get("content") is not None:
                history_pairs.append(("ai", str(params["content"])))
                for f in params.get("findings") or []:
                    if isinstance(f, dict):
                        fkey = f"{f.get('id', '')}:{f.get('title', '')}"
                        if fkey not in seen_finding_keys:
                            seen_finding_keys.add(fkey)
                            findings.append(f)

        for c in cases:
            if c.get("result") in ("validated_finding", "lead"):
                cid = str(c.get("case_id", ""))
                if cid and cid not in seen_finding_keys:
                    seen_finding_keys.add(cid)
                    findings.append(
                        {
                            "id": cid,
                            "title": f"[{c.get('check_id', 'T?')}] {c.get('hypothesis', '')[:80]}",
                            "severity": "HIGH" if c.get("result") == "validated_finding" else "MEDIUM",
                            "status": c.get("result"),
                            "target": c.get("asset", ""),
                            "description": c.get("observed_behavior") or c.get("expected_rule", ""),
                            "evidence_refs": c.get("evidence_refs", []),
                        }
                    )

        usage_rows = read_jsonl(self.store.run_dir(run_id) / "model-usage.jsonl")
        usage_tokens = sum(
            int(u.get("input_tokens", 0) or 0) + int(u.get("output_tokens", 0) or 0)
            for u in usage_rows
        )
        total_tokens = int(run.get("total_tokens", 0) or 0) or usage_tokens
        estimated_cost = float(run.get("estimated_cost", 0.0) or 0.0)

        return {
            "run_id": run_id,
            "run": run,
            "engagement": eng,
            "mode": str(eng.get("session_mode") or run.get("mode") or "plan").lower(),
            "scope": list(eng.get("included_assets", []) or []),
            "history_pairs": history_pairs,
            "findings": findings,
            "cases": cases,
            "evidence": evidence,
            "total_tokens": total_tokens,
            "estimated_cost": estimated_cost,
        }

    def restore_langchain_messages(self, run_id: str, limit: int = 20) -> List[Any]:
        """Return restored HumanMessage/AIMessage objects for LangGraph history."""
        from langchain_core.messages import AIMessage, HumanMessage

        restored = self.restore_session_state(run_id)
        msgs: List[Any] = []
        for role, content in restored["history_pairs"][-limit:]:
            if role == "human":
                msgs.append(HumanMessage(content=content))
            else:
                msgs.append(AIMessage(content=content))
        return msgs

    def list_runs_summary(self) -> List[Dict[str, Any]]:
        """List all runs sorted newest first with case/evidence counts."""
        out: List[Dict[str, Any]] = []
        for run in self.store.list_runs():
            rid = run["run_id"]
            eng = self.store.get_engagement(rid)
            cases = self.store.list_cases(rid)
            evidence = EvidenceVault(self.store, rid).list()
            out.append(
                {
                    "run_id": rid,
                    "mode": eng.get("session_mode") or run.get("mode", "plan"),
                    "status": run.get("status", "draft"),
                    "liveness": _run_liveness(self.store_root, rid, run),
                    "stage": run.get("stage", "scope"),
                    "updated_at": run.get("updated_at") or run.get("created_at") or "",
                    "events": int(run.get("events", 0) or 0),
                    "cases": len(cases),
                    "evidence": len(evidence),
                    "scope": list(eng.get("included_assets", []) or []),
                }
            )
        out.sort(key=lambda r: (str(r["updated_at"]), str(r["run_id"])), reverse=True)
        return out

    def import_policy_file(self, run_id: str, file_path: str, pipeline: MiddlewarePipeline) -> Policy:
        """Load JSON/TOML policy file, bind it to RunStore engagement, and enforce on ScopeGate."""
        p = Path(file_path)
        if not p.is_file():
            raise ValidationError(f"Policy file not found: {file_path}")
        raw_text = p.read_text(encoding="utf-8")
        if p.suffix.lower() == ".json":
            doc = json.loads(raw_text)
        elif p.suffix.lower() == ".toml":
            try:
                import tomllib
            except ImportError:
                import tomli as tomllib  # type: ignore[no-redef]
            doc = tomllib.loads(raw_text)
        else:
            raise ValidationError("Policy file must end with .json or .toml")
        if isinstance(doc, dict) and isinstance(doc.get("policy"), dict):
            doc = doc["policy"]
        policy = Policy.load(doc)
        gate = pipeline.get_scope_gate()
        if gate is not None:
            gate.set_policy(policy)
        pipeline.set_mode(policy.mode)

        self.store.set_engagement(
            run_id,
            {
                "program_name": policy.program_name,
                "policy_source": policy.policy_source or f"file:{p}",
                "policy_retrieved_at": policy.retrieved_at or utcnow(),
                "mode": policy.mode,
                "session_mode": policy.mode,
                "included_assets": [_rule_to_asset(r) for r in policy.include],
                "exclusions": [_rule_to_asset(r) for r in policy.exclude],
                "permitted_methods": policy.methods_allow,
                "prohibited_methods": policy.methods_deny,
                "budgets": policy.budgets,
                "required_headers": policy.required_headers,
                "unresolved_questions": policy.unresolved,
                "policy": {
                    "include": [_rule_to_dict(r) for r in policy.include],
                    "exclude": [_rule_to_dict(r) for r in policy.exclude],
                    "budgets": policy.budgets,
                    "impact": policy.impact,
                },
            },
        )
        self.store.update_run(run_id, mode=canonical_run_mode(policy.mode), session_mode=policy.mode)
        self.store.audit(run_id, "policy.import", str(p))
        return policy

    def evaluate_case_proof(self, run_id: str, case_id: str) -> Dict[str, Any]:
        """Run deterministic ProofGate validation for a RunStore case."""
        case = self.store.get_case(run_id, case_id)
        vault = EvidenceVault(self.store, run_id)
        refs = []
        for eid in case.get("evidence_refs", []) or []:
            try:
                refs.append(vault.get(eid))
            except ValidationError:
                continue
        return proof_gate_evaluate(case, refs)

    def promote_case(self, run_id: str, case_id: str, new_result: str, **fields: Any) -> Tuple[bool, Dict[str, Any]]:
        """Update a RunStore case; enforces ProofGate before allowing `validated_finding`."""
        if new_result not in CASE_RESULTS:
            raise ValidationError(f"bad result {new_result!r}")
        current = self.store.get_case(run_id, case_id)
        trial = {**current, **fields, "result": new_result}
        if new_result == "validated_finding":
            vault = EvidenceVault(self.store, run_id)
            refs = []
            for eid in trial.get("evidence_refs", []) or []:
                try:
                    refs.append(vault.get(eid))
                except ValidationError:
                    continue
            gate = gate_result_transition(trial, refs, "validated_finding")
            if not gate["allowed"]:
                return False, gate
        updated = self.store.update_case(run_id, case_id, result=new_result, **fields)
        return True, {"allowed": True, "verdict": updated.get("result"), "case": updated, "gaps": []}

    def build_finding_report(self, run_id: str, case_id: str, overrides: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Validate case with ProofGate and write findings/F-xxxx/report.md."""
        case = self.store.get_case(run_id, case_id)
        vault = EvidenceVault(self.store, run_id)
        refs = []
        for eid in case.get("evidence_refs", []) or []:
            try:
                refs.append(vault.get(eid))
            except ValidationError:
                continue
        gate = gate_result_transition({**case, "result": "validated_finding"}, refs, "validated_finding")
        if not gate["allowed"]:
            return {"built": False, "verdict": gate["verdict"], "gaps": gate["gaps"]}

        ov = overrides or {}
        finding = {
            "title": ov.get("title") or f"{case.get('check_id', 'Finding')} in {case.get('asset', 'target')} weakens security boundary",
            "asset_scope": ov.get("asset_scope") or f"{case.get('asset', '')} (permission: {case.get('permission_ref', 'operator')})",
            "preconditions": ov.get("preconditions") or f"Actor `{case.get('actor_ref', 'actor')}` against object `{case.get('object_ref', case.get('asset', ''))}`",
            "summary": ov.get("summary") or str(case.get("hypothesis", "")),
            "rule": ov.get("rule") or str(case.get("expected_rule", "")),
            "reproduction": ov.get("reproduction") or [
                f"Baseline: {case.get('baseline', '')}",
                f"Changed variable ({case.get('changed_variable', '')}): observe {case.get('observable_result', '')}",
                f"Stopping point honored: {case.get('stopping_point', '')}",
            ],
            "expected": ov.get("expected") or str(case.get("expected_rule", "")),
            "actual": ov.get("actual") or str(case.get("observed_behavior", "")),
            "demonstrated_impact": ov.get("demonstrated_impact") or str(case.get("observed_behavior", "")),
            "evidence": ov.get("evidence") or list(case.get("evidence_refs", []) or []),
            "remediation": ov.get("remediation") or "Enforce server-side authorization and invariant checks before returning or mutating protected state.",
            "limits": ov.get("limits") or (str(case.get("inferred_impact") or "") or f"Testing halted at stopping point: {case.get('stopping_point', '')}."),
            "severity": ov.get("severity") or "",
        }
        report_md = render_finding_report(finding)
        fdir = self.store.run_dir(run_id) / "findings"
        top = 0
        if fdir.is_dir():
            for child in fdir.iterdir():
                if child.name.startswith("F-"):
                    try:
                        top = max(top, int(child.name[2:]))
                    except ValueError:
                        continue
        fid = f"F-{top + 1:04d}"
        out_dir = fdir / fid
        out_dir.mkdir(parents=True, exist_ok=True)
        report_path = out_dir / "report.md"
        report_path.write_text(report_md, encoding="utf-8")
        self.store.audit(run_id, "report.build", f"{fid} ({case_id})")
        return {"built": True, "finding_id": fid, "path": str(report_path), "markdown": report_md}

    def close_run(self, run_id: str, *, requested: str = "", performed: str = "") -> Dict[str, Any]:
        """Generate summary.md closeout from real RunStore cases/evidence and mark closed."""
        run = self.store.get_run(run_id)
        eng = self.store.get_engagement(run_id)
        cases = self.store.list_cases(run_id)
        vault = EvidenceVault(self.store, run_id)
        ev_list = vault.list()

        validated: List[str] = []
        leads: List[str] = []
        blocked: List[str] = []
        for c in cases:
            cid = c.get("case_id", "?")
            res = c.get("result", "queued")
            hyp = str(c.get("hypothesis", ""))[:90]
            if res == "validated_finding":
                gate = self.evaluate_case_proof(run_id, cid)
                if gate["passed"]:
                    validated.append(f"{cid}: {hyp}")
                else:
                    leads.append(f"{cid} (gaps: {', '.join(gate['gaps'])})")
            elif res == "lead":
                leads.append(f"{cid}: {hyp}")
            elif res == "blocked":
                blocked.append(f"{cid}: {hyp}")

        scope_items = eng.get("included_assets", []) or []
        summary_text = render_closeout(
            {
                "run_id": run_id,
                "mode": eng.get("session_mode") or run.get("mode", "plan"),
                "egress": "policy-gated" if run.get("mode") == "live" else "none",
                "scope": ", ".join(scope_items) if scope_items else "(empty — unknown denied)",
                "scope_date": eng.get("policy_retrieved_at") or run.get("created_at") or "session",
                "requested": requested or eng.get("mission") or "interactive assessment",
                "performed": performed or f"{len(cases)} case(s), {len(ev_list)} evidence artifact(s)",
                "cases": cases,
                "findings": validated,
                "leads": "\n".join(f"- {l}" for l in leads) if leads else "(none)",
                "blocked": "\n".join(f"- {b}" for b in blocked) if blocked else "(none)",
                "locations": f"runs/{run_id}/ (evidence: {len(ev_list)}, cases: {len(cases)})",
            }
        )
        summary_path = self.store.run_dir(run_id) / "summary.md"
        summary_path.write_text(summary_text, encoding="utf-8")
        closed = self.store.update_run(
            run_id,
            status="closed",
            closed_at=utcnow(),
            stage="closeout",
        )
        self.store.audit(run_id, "run.close", f"validated={len(validated)} cases={len(cases)}")
        self.store.checkpoint(run_id)
        try:
            db_rebuild(self.store_root)
        except Exception:
            pass
        return {"run": closed, "summary_path": str(summary_path), "summary": summary_text}

    def pause_run(self, run_id: str) -> Dict[str, Any]:
        """Pause a run between turns: checkpoint + status=paused (run() refuses to start)."""
        from .checkpoints import load_checkpoint, write_checkpoint

        cp = load_checkpoint(self.store, run_id) or {}
        cp = write_checkpoint(self.store, run_id, {
            "status": "paused", "agent": cp.get("agent", "supervisor"),
            "iteration_count": int(cp.get("iteration_count", 0) or 0),
            "slices": int(cp.get("slices", 0) or 0),
            "turn_ceiling": int(cp.get("turn_ceiling", 0) or 0),
            "completed_call_hashes": list(cp.get("completed_call_hashes") or []),
            "completed_calls": list(cp.get("completed_calls") or []),
        })
        run = self.store.update_run(run_id, status="paused")
        self.store.audit(run_id, "run.pause", f"iteration={cp.get('iteration_count')}")
        return {"run": run, "checkpoint": cp}

    def resume_run(self, run_id: str) -> Dict[str, Any]:
        """Clear paused/cancelled flags so the run can execute again."""
        run = self.store.update_run(run_id, status="active", cancelled=False)
        self.store.audit(run_id, "run.resume", "")
        return run

    def cancel_run(self, run_id: str) -> Dict[str, Any]:
        run = self.store.update_run(run_id, status="cancelled", cancelled=True)
        self.store.audit(run_id, "run.cancel", "")
        return run

    def export_run(self, run_id: str, *, include_originals: bool = False) -> Dict[str, Any]:
        """Create a secret-scanned portable tar.gz export of the active run."""
        return create_export(self.store, run_id, include_originals=include_originals)

    def coverage(self, run_id: str) -> Dict[str, Any]:
        """Return T01–T12 coverage report computed from RunStore cases."""
        return coverage_report(self.store, run_id)


def _ensure_session_run(
    session: HarnessSession,
    pipeline: MiddlewarePipeline,
    current_mode: str,
) -> str:
    return session.ensure_run(mode=current_mode, pipeline=pipeline)


def execute_workflow_command(
    session: HarnessSession,
    pipeline: MiddlewarePipeline,
    raw_cmd: str,
    *,
    current_mode: str,
    current_scope: List[str],
    session_findings: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Execute RunStore/EvidenceVault/ProofGate workflow slash commands for CLI & TUI."""
    import shlex

    stripped = raw_cmd.strip()
    try:
        tokens = shlex.split(stripped)
    except ValueError:
        tokens = stripped.split()
    if not tokens:
        return {"handled": False}

    cmd = tokens[0].lower()
    args = tokens[1:]
    out: Dict[str, Any] = {
        "handled": True,
        "markdown": "",
        "run_id": session.run_id,
        "mode": None,
        "scope": None,
        "restored": None,
    }

    if cmd == "/run":
        sub = args[0].lower() if args else "status"
        if sub == "list":
            runs = session.list_runs_summary()
            if not runs:
                out["markdown"] = "No runs recorded in RunStore yet."
                return out
            lines = ["### Runs in RunStore", "| Run ID | Mode | Status | Cases | Evidence | Scope |", "|---|---|---|---:|---:|---|"]
            for r in runs[:15]:
                sc = ", ".join(r["scope"][:2]) or "(empty)"
                mark = "★ " if r["run_id"] == session.run_id else ""
                lines.append(
                    f"| `{mark}{r['run_id']}` | `{r['mode']}` | `{r['status']}` ({r.get('liveness', '?')}) | {r['cases']} | {r['evidence']} | `{sc}` |"
                )
            out["markdown"] = "\n".join(lines)
            return out

        if sub == "new":
            session.run_id = None
            rid = session.ensure_run(mode=current_mode, pipeline=pipeline)
            out["run_id"] = rid
            out["markdown"] = f"✓ Created and switched to run `{rid}` (`{current_mode}`)."
            return out

        if sub in ("use", "resume"):
            _target = args[1] if len(args) > 1 else "latest"
            res = execute_workflow_command(
                session,
                pipeline,
                f"/resume {_target}",
                current_mode=current_mode,
                current_scope=current_scope,
                session_findings=session_findings,
            )
            try:
                if res.get("run_id"):
                    session.resume_run(res["run_id"])
            except Exception:
                pass
            return res

        if sub == "status":
            rid = args[1] if len(args) > 1 else (session.run_id or _ensure_session_run(session, pipeline, current_mode))
            run = session.store.get_run(rid)
            from .checkpoints import load_checkpoint

            cp = load_checkpoint(session.store, rid)
            out["run_id"] = rid
            out["markdown"] = (
                f"### Run `{rid}`\n"
                f"- **Mode:** `{run.get('mode')}` | **Status:** `{run.get('status')}` | **Stage:** `{run.get('stage')}`\n"
                f"- **Cancelled:** `{run.get('cancelled', False)}` | **Events:** `{run.get('events', 0)}` | **Updated:** `{run.get('updated_at')}`\n"
                f"- **Checkpoint:** "
                + (f"v{cp.get('checkpoint_version')} status={cp.get('status')} iterations={cp.get('iteration_count')} completed-calls={len(cp.get('completed_call_hashes') or [])}"
                   if cp else "none")
            )
            return out

        if sub == "pause":
            rid = args[1] if len(args) > 1 else (session.run_id or _ensure_session_run(session, pipeline, current_mode))
            res = session.pause_run(rid)
            out["run_id"] = rid
            out["markdown"] = (
                f"⏸ Paused run `{rid}` — checkpoint saved "
                f"(iteration {res['checkpoint'].get('iteration_count', 0)}). "
                f"Resume with `/run resume {rid}`."
            )
            return out

        if sub == "cancel":
            rid = args[1] if len(args) > 1 else (session.run_id or _ensure_session_run(session, pipeline, current_mode))
            session.cancel_run(rid)
            out["run_id"] = rid
            out["markdown"] = f"🛑 Cancelled run `{rid}` (status=cancelled; resume to reactivate)."
            return out

        if sub == "close":
            rid = _ensure_session_run(session, pipeline, current_mode)
            res = session.close_run(rid)
            out["run_id"] = rid
            out["markdown"] = f"✓ Closed run `{rid}` and wrote `{res['summary_path']}`.\n\n{res['summary']}"
            return out

        if sub == "export":
            inc_orig = "--include-originals" in args
            rid = _ensure_session_run(session, pipeline, current_mode)
            exp = session.export_run(rid, include_originals=inc_orig)
            out["run_id"] = rid
            out["markdown"] = (
                f"✓ Exported run `{rid}` to `{exp['path']}`\n"
                f"- **SHA-256:** `{exp['sha256']}`\n"
                f"- **Files:** `{exp['files']}`"
            )
            return out

        rid = session.run_id
        if not rid:
            out["markdown"] = "No active run bound yet (one is created automatically on first turn, or use `/run new` / `/resume`)."
            return out
        run = session.store.get_run(rid)
        eng = session.store.get_engagement(rid)
        cases = session.store.list_cases(rid)
        ev = EvidenceVault(session.store, rid).list()
        out["markdown"] = (
            f"### Run `{rid}` Status\n"
            f"- **Mode:** `{eng.get('session_mode') or run.get('mode')}` | **Status:** `{run.get('status')}` | **Stage:** `{run.get('stage')}`\n"
            f"- **Scope:** `{', '.join(eng.get('included_assets', []) or []) or '(empty)'}`\n"
            f"- **Events:** `{run.get('events', 0)}` (last_seq `{run.get('last_seq', 0)}`)\n"
            f"- **Cases:** `{len(cases)}` | **Evidence Artifacts:** `{len(ev)}`"
        )
        return out

    if cmd == "/resume":
        target = args[0] if args else "latest"
        try:
            rid = session.select_resume_target(target)
            eff_mode, scopes = session.hydrate_pipeline_from_run(rid, pipeline)
            restored = session.restore_session_state(rid)
            out["run_id"] = rid
            out["mode"] = eff_mode
            out["scope"] = scopes
            out["restored"] = restored
            out["markdown"] = (
                f"✓ Resumed run `{rid}` (`{eff_mode.upper()}`)\n"
                f"- **Restored turns:** `{len(restored['history_pairs']) // 2}`\n"
                f"- **Cases:** `{len(restored['cases'])}` | **Evidence:** `{len(restored['evidence'])}`\n"
                f"- **Scope:** `{', '.join(scopes) or '(empty)'}`"
            )
        except ValidationError as exc:
            out["markdown"] = f"✗ Resume failed: {exc}"
        return out

    if cmd == "/case":
        sub = args[0].lower() if args else "list"
        rid = _ensure_session_run(session, pipeline, current_mode)
        out["run_id"] = rid

        if sub == "list":
            cases = session.store.list_cases(rid)
            if not cases:
                out["markdown"] = f"No cases recorded in run `{rid}` yet."
                return out
            lines = [f"### Cases in `{rid}`", "| Case | Check | Result | Evidence | Hypothesis |", "|---|---|---|---:|---|"]
            for c in cases:
                lines.append(
                    f"| `{c['case_id']}` | `{c.get('check_id')}` | `{c.get('result')}` | {len(c.get('evidence_refs', []))} | {str(c.get('hypothesis', ''))[:60]} |"
                )
            out["markdown"] = "\n".join(lines)
            return out

        if sub == "show" and len(args) > 1:
            try:
                case = session.store.get_case(rid, args[1])
                out["markdown"] = f"```json\n{json.dumps(case, indent=2)}\n```"
            except ValidationError as exc:
                out["markdown"] = f"✗ {exc}"
            return out

        if sub in ("verify", "promote") and len(args) > 1:
            cid = args[1]
            try:
                if sub == "promote":
                    allowed, res = session.promote_case(rid, cid, "validated_finding")
                    if allowed:
                        out["markdown"] = f"✓ ProofGate passed: `{cid}` promoted to `validated_finding`."
                    else:
                        out["markdown"] = f"✗ ProofGate refused `{cid}` (stays `{res['verdict']}`): {'; '.join(res['gaps'])}"
                else:
                    gate = session.evaluate_case_proof(rid, cid)
                    status = "PASSED" if gate["passed"] else "GAPS FOUND"
                    gaps_txt = "; ".join(gate["gaps"]) if gate["gaps"] else "none"
                    out["markdown"] = f"### ProofGate `{cid}` — {status}\n- **Allowed Verdict:** `{gate['verdict']}`\n- **Gaps:** {gaps_txt}"
            except ValidationError as exc:
                out["markdown"] = f"✗ {exc}"
            return out

        if sub == "new":
            raw_spec = stripped.split(None, 2)[2] if len(stripped.split(None, 2)) > 2 else ""
            parts = [p.strip() for p in raw_spec.split("|")]
            if len(parts) < 3:
                out["markdown"] = (
                    "Usage: `/case new <check_id> <asset> | <hypothesis> | <expected_rule> "
                    "[| <baseline> | <changed_variable> | <observable_result> | <stopping_point>]`"
                )
                return out
            head = parts[0].split(None, 1)
            check_id = head[0]
            asset = head[1] if len(head) > 1 else (current_scope[0] if current_scope else "https://authorized.example")
            try:
                created = session.store.create_case(
                    rid,
                    {
                        "check_id": check_id,
                        "asset": asset,
                        "hypothesis": parts[1],
                        "expected_rule": parts[2],
                        "baseline": parts[3] if len(parts) > 3 and parts[3] else "baseline request",
                        "changed_variable": parts[4] if len(parts) > 4 and parts[4] else "single test variable",
                        "observable_result": parts[5] if len(parts) > 5 and parts[5] else "response delta",
                        "stopping_point": parts[6] if len(parts) > 6 and parts[6] else "single verification pair",
                        "permission_ref": session.store.get_engagement(rid).get("policy_source", "operator:session"),
                    },
                )
                out["markdown"] = f"✓ Created case `{created['case_id']}` (`{created['check_id']}`) in `{rid}`."
            except ValidationError as exc:
                out["markdown"] = f"✗ Case rejected: {exc}"
            return out

        out["markdown"] = "Usage: `/case [list | show <C-XXXX> | new ... | verify <C-XXXX> | promote <C-XXXX>]`"
        return out

    if cmd == "/evidence":
        sub = args[0].lower() if args else "list"
        rid = _ensure_session_run(session, pipeline, current_mode)
        out["run_id"] = rid
        vault = EvidenceVault(session.store, rid)

        if sub == "list":
            items = vault.list()
            if not items:
                out["markdown"] = f"No evidence artifacts recorded in `{rid}` yet."
                return out
            lines = [f"### EvidenceVault `{rid}`", "| ID | Type | Bytes | Original | SHA-256 | Description |", "|---|---|---:|:---:|---|---|"]
            for m in items:
                lines.append(
                    f"| `{m['evidence_id']}` | `{m.get('source_type')}` | {m.get('byte_size', 0)} | {'yes' if m.get('original') else 'no'} | `{m['sha256'][:12]}...` | {str(m.get('description', ''))[:50]} |"
                )
            out["markdown"] = "\n".join(lines)
            return out

        if sub == "show" and len(args) > 1:
            try:
                meta = vault.get(args[1])
                raw = vault.read_bytes(args[1], derived_ok=True).decode("utf-8", "replace")[:2000]
                out["markdown"] = f"```json\n{json.dumps(meta, indent=2)}\n```\n\n```text\n{sanitize_text(raw)}\n```"
            except ValidationError as exc:
                out["markdown"] = f"✗ {exc}"
            return out

        if sub == "redact" and len(args) > 1:
            try:
                derived = vault.redact(args[1])
                out["markdown"] = f"✓ Created redacted artifact `{derived['evidence_id']}` from `{args[1]}` (`sha256:{derived['sha256'][:12]}`)."
            except ValidationError as exc:
                out["markdown"] = f"✗ {exc}"
            return out

        if sub == "verify" and len(args) > 1:
            try:
                ok = vault.verify(args[1])
                out["markdown"] = f"{'✓ Integrity verified' if ok else '✗ SHA-256 mismatch'} for `{args[1]}`."
            except ValidationError as exc:
                out["markdown"] = f"✗ {exc}"
            return out

        out["markdown"] = "Usage: `/evidence [list | show <E-xxx> | redact <E-xxx> | verify <E-xxx>]`"
        return out

    if cmd == "/policy":
        sub = args[0].lower() if args else "show"
        rid = _ensure_session_run(session, pipeline, current_mode)
        out["run_id"] = rid
        if sub == "import" and len(args) > 1:
            try:
                pol = session.import_policy_file(rid, args[1], pipeline)
                gate = pipeline.get_scope_gate()
                out["mode"] = pol.mode
                out["scope"] = sorted(gate.authorized_scopes) if gate else []
                out["markdown"] = (
                    f"✓ Imported policy `{pol.program_name}` into run `{rid}`\n"
                    f"- **Mode:** `{pol.mode.upper()}`\n"
                    f"- **Included Rules:** `{len(pol.include)}` | **Exclusions:** `{len(pol.exclude)}`\n"
                    f"- **Unresolved:** `{len(pol.unresolved)}`"
                )
            except (ValidationError, ValueError) as exc:
                out["markdown"] = f"✗ Policy rejected: {exc}"
            return out

        eng = session.store.get_engagement(rid)
        pol = policy_from_engagement(eng)
        out["markdown"] = (
            f"### Active Policy (`{rid}`)\n"
            f"- **Program:** `{pol.program_name}` (`{pol.policy_source or 'operator:session'}`)\n"
            f"- **Mode:** `{pol.mode.upper()}`\n"
            f"- **Included:** `{', '.join(eng.get('included_assets', []) or []) or '(empty)'}`\n"
            f"- **Exclusions:** `{', '.join(eng.get('exclusions', []) or []) or '(none)'}`\n"
            f"- **Budgets:** `{json.dumps(pol.budgets)}`"
        )
        return out

    if cmd == "/coverage":
        rid = _ensure_session_run(session, pipeline, current_mode)
        out["run_id"] = rid
        rep = session.coverage(rid)
        cats = rep.get("categories", [])
        tested = sum(1 for c in cats if c.get("tested_cases", 0) > 0)
        lines = [f"### T01–T12 Coverage (`{rid}` — {tested}/{len(cats)} categories exercised)", "| Category | Status | Cases | Executed |", "|---|---|---:|---:|"]
        for c in cats:
            lines.append(
                f"| `{c.get('id')}` {c.get('name', '')} | `{c.get('status', 'not_tested')}` | {c.get('total_cases', 0)} | {c.get('tested_cases', 0)} |"
            )
        out["markdown"] = "\n".join(lines)
        return out

    if cmd == "/findings":
        lines: List[str] = []
        if session.run_id:
            cases = session.store.list_cases(session.run_id)
            for c in cases:
                if c.get("result") in ("validated_finding", "lead"):
                    lines.append(
                        f"- `{c['case_id']}` [`{c['result']}`] {c.get('check_id', '')}: {c.get('hypothesis', '')} "
                        f"(evidence: `{', '.join(c.get('evidence_refs', [])) or 'none'}`)"
                    )
        for f in session_findings or []:
            fid = f.get("id", "FIND")
            if any(fid in ln for ln in lines):
                continue
            sev = str(f.get("severity", "MEDIUM")).upper()
            lines.append(f"- `{fid}` [{sev}] {f.get('title', 'Finding')}")
        out["markdown"] = "### Findings & Unresolved Leads\n" + ("\n".join(lines) if lines else "- *No validated findings or leads recorded yet.*")
        return out

    if cmd == "/bundle":
        rid = _ensure_session_run(session, pipeline, current_mode)
        exp = session.export_run(rid, include_originals="--include-originals" in args)
        out["run_id"] = rid
        out["markdown"] = (
            f"✓ Created portable redacted export for `{rid}`: `{exp['path']}`\n"
            f"- **SHA-256:** `{exp['sha256']}` (`{exp['files']}` files)"
        )
        return out

    if cmd == "/report":
        sub = args[0].lower() if args else ""
        if sub == "case" and len(args) > 1:
            rid = _ensure_session_run(session, pipeline, current_mode)
            out["run_id"] = rid
            try:
                built = session.build_finding_report(rid, args[1])
                if built["built"]:
                    out["markdown"] = f"✓ Built validated report `{built['finding_id']}` at `{built['path']}`."
                else:
                    out["markdown"] = f"✗ Report refused (`{built['verdict']}`): {'; '.join(built['gaps'])}"
            except (ValidationError, ValueError) as exc:
                out["markdown"] = f"✗ {exc}"
            return out
        if sub in ("closeout", "summary"):
            rid = _ensure_session_run(session, pipeline, current_mode)
            out["run_id"] = rid
            res = session.close_run(rid)
            out["markdown"] = res["summary"]
            return out
        out["handled"] = False
        return out

    out["handled"] = False
    return out

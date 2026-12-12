"""Hackbot LangChain tools: observation-driven autonomous attack planner.

State persists per-workspace at .scopeforge/hackbot_state.json so CLI, TUI,
subagents, and the MCP server share one attack graph / hypothesis set.
The tools themselves perform no network I/O; they plan, pick tools, and
absorb falsifiable test outcomes. Live execution stays with ScopeForge's
existing gated tools (falsifiable_poc_runner, web_surface_probe, ...) and
only when the operator has enabled live mode for the scenario.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import List

from langchain_core.tools import tool

from ..hackbot import HackbotEngine
from .runtime import get_security_context

_STATE_NAME = "hackbot_state.json"


def _state_path() -> Path:
    ctx = get_security_context()
    base = ctx.workspace if ctx is not None else Path.cwd()
    return Path(base) / ".scopeforge" / _STATE_NAME


def _load() -> HackbotEngine:
    p = _state_path()
    try:
        if p.exists():
            return HackbotEngine.from_dict(json.loads(p.read_text(encoding="utf-8")))
    except (ValueError, OSError, KeyError, TypeError):
        pass
    return HackbotEngine()


def _save(engine: HackbotEngine) -> None:
    p = _state_path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(engine.to_dict()), encoding="utf-8")
    except OSError:
        pass  # planning must never crash the agent loop


@tool
def hackbot_ingest_plan(observations_json: str, allow_active: bool = False) -> str:
    """Ingest observations (JSON list) into the hackbot attack graph and return
    the ranked action plan: hypothesis, tool pick, scenario steps, coverage gaps,
    attack paths. Set allow_active=true only for operator-authorized live tests.
    Observation kinds: endpoint_observed{url|path,method,params[],has_object_id,
    accepts_url,file_upload,auth_required,stores_to}, technology_detected{name,
    version,host}, service_observed{host,port,banner}, host_observed{host,
    dangling_cname}, finding_signal{asset,title,dimension}.
    """
    try:
        observations = json.loads(observations_json)
    except ValueError as exc:
        return json.dumps({"error": f"observations_json must be a JSON list: {exc}"})
    if not isinstance(observations, list):
        return json.dumps({"error": "observations_json must be a JSON list"})
    engine = _load()
    engine.profile["allow_active"] = bool(allow_active)
    engine.ingest([o for o in observations if isinstance(o, dict)])
    _save(engine)
    return json.dumps({
        "plan": engine.plan(limit=15),
        "coverage": engine.coverage.score(),
        "coverage_gaps": engine.coverage.gaps()[:25],
        "attack_paths": engine.graph.attack_paths(limit=3),
    }, indent=2)


@tool
def hackbot_ingest_tool_result(tool_name: str, payload: str) -> str:
    """Fold a ScopeForge tool's JSON output (parse_security_artifact,
    map_attack_surface, routes/operations/exchanges shapes) into the hackbot
    graph as observations, then return the updated plan status."""
    engine = _load()
    result = engine.ingest_tool_result(tool_name, payload)
    _save(engine)
    return json.dumps({"ingested_from": tool_name, "plan": engine.plan(limit=10),
                       "status": result}, indent=2)[:12000]


@tool
def hackbot_apply_result(hypothesis_id: str, signal: str, evidence_ref: str = "") -> str:
    """Record a falsifiable test outcome for a hypothesis.
    signal: positive (vulnerable signal observed) | negative (ruled out) |
    inconclusive. Updates posterior (Bayesian) + coverage; promotions to
    confirmed findings still require verify_finding_proof/ProofGate."""
    if signal not in ("positive", "negative", "inconclusive"):
        return json.dumps({"error": "signal must be positive|negative|inconclusive"})
    engine = _load()
    result = engine.apply_result(hypothesis_id, signal, evidence_ref)
    _save(engine)
    return json.dumps({**result, "coverage": engine.coverage.score()}, indent=2)


@tool
def hackbot_status() -> str:
    """Hackbot state: graph node counts, coverage score + gaps, hypothesis
    counts, top attack paths, halted hosts, active profile."""
    engine = _load()
    return json.dumps({**engine.status(), "plan_top": engine.plan(limit=5)}, indent=2)


ALL_HACKBOT_TOOLS: List = [
    hackbot_ingest_plan,
    hackbot_ingest_tool_result,
    hackbot_apply_result,
    hackbot_status,
]

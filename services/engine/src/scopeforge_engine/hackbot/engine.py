"""HackbotEngine: Observe -> Orient -> Decide -> Act loop over the graph.

Ingests observations (from artifacts, tool results, or the LLM), maintains
the attack graph + coverage ledger + Bayesian hypothesis set, and emits a
ranked, tool-picked action frontier. Execution is delegated to a caller
executor (ScopeForge tools in-process, or any MCP client); the engine itself
performs NO network I/O, which keeps plan/artifacts mode honest by design.

Profile defaults are low-noise for AUTHORIZED engagements: passive/offline
tools first, per-host rate caps, jitter, halt-on-block. It does not delete
logs, spoof identities, or hide from defenders — operator audit stays intact.
"""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional
from urllib.parse import urlparse

from .coverage import CoverageLedger
from .graph import AttackGraph
from .planner import Planner
from .scheduler import ParallelScheduler, Task
from .toolpick import ranked_tools

DEFAULT_PROFILE: Dict[str, Any] = {
    "passive_first": True,          # prefer none/passive egress tools
    "allow_active": False,          # live tests only when operator enables
    "max_rps_per_host": 2.0,
    "jitter_s": [0.2, 1.2],
    "max_concurrency": 4,
    "stealth_weight": 1.5,          # footprint penalty multiplier
    "halt_host_on_block": True,     # stop poking a host that blocks us
}


def host_of(target: str) -> str:
    parsed = urlparse(target if "://" in target else f"//{target}")
    return (parsed.hostname or target).lower()


@dataclass
class HackbotEngine:
    profile: Dict[str, Any] = field(default_factory=lambda: dict(DEFAULT_PROFILE))
    graph: AttackGraph = field(default_factory=AttackGraph)
    coverage: CoverageLedger = field(default_factory=CoverageLedger)
    planner: Optional[Planner] = None
    halted_hosts: set = field(default_factory=set)
    observations_log: List[Dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.planner is None:
            self.planner = Planner(self.graph)

    # -- ingestion --------------------------------------------------------
    def ingest(self, observations: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Fold observation dicts into graph+coverage, regenerate hypotheses."""
        for obs in observations:
            if not isinstance(obs, dict) or "kind" not in obs:
                continue
            self.observations_log.append(obs)
            kind = obs["kind"]
            if kind == "endpoint_observed":
                host = obs.get("host") or host_of(obs.get("url") or obs.get("path", ""))
                ep_key = obs.get("url") or obs.get("path", "")
                hn = self.graph.add_node("host", host, {"source": "endpoint"})
                en = self.graph.add_node("endpoint", ep_key, {
                    "method": obs.get("method", "GET"),
                    "params": obs.get("params", []),
                    "has_object_id": obs.get("has_object_id", False),
                    "accepts_url": obs.get("accepts_url", False),
                    "file_upload": obs.get("file_upload", False),
                    "redirect_param": obs.get("redirect_param", False),
                    "auth_required": obs.get("auth_required"),
                    "content_type": obs.get("content_type", ""),
                })
                self.graph.add_edge(hn, en, "exposes", 0.9)
                if obs.get("auth_required"):
                    an = self.graph.add_node("auth_boundary", f"auth:{host}")
                    self.graph.add_edge(an, en, "guards", 0.9)
                if obs.get("stores_to"):
                    ds = self.graph.add_node("data_store", str(obs["stores_to"]))
                    self.graph.add_edge(en, ds, "stores", 0.7)
                self.coverage.ensure_asset(ep_key)
                self.coverage.set_state(ep_key, "discovery", "observed")
                if obs.get("auth_required") is not None:
                    self.coverage.set_state(ep_key, "authn", "observed")
            elif kind == "technology_detected":
                host = obs.get("host", "")
                tn = self.graph.add_node("technology", obs.get("name", "unknown"),
                                         {"version": obs.get("version", ""), "host": host})
                if host:
                    hn = self.graph.add_node("host", host)
                    self.graph.add_edge(hn, tn, "runs", 0.9)
                    self.coverage.ensure_asset(host)
                    self.coverage.set_state(host, "fingerprint", "observed")
            elif kind == "service_observed":
                host = obs.get("host", "")
                port = obs.get("port")
                svc_key = f"{host}:{port}" if port else host
                hn = self.graph.add_node("host", host)
                sn = self.graph.add_node("service", svc_key,
                                         {"port": port, "banner": obs.get("banner", "")})
                self.graph.add_edge(hn, sn, "listens", 0.9)
                self.coverage.ensure_asset(svc_key)
                self.coverage.set_state(svc_key, "discovery", "observed")
            elif kind == "finding_signal":
                asset = obs.get("asset", "")
                self.graph.add_node("finding", obs.get("title", "signal"),
                                    {"asset": asset, "severity_hint": obs.get("severity_hint", "")})
                if asset:
                    self.coverage.ensure_asset(asset)
                    self.coverage.set_state(asset, obs.get("dimension", "discovery"), "lead",
                                            note=str(obs.get("title", ""))[:200])
            elif kind == "host_observed":
                hn = self.graph.add_node("host", obs.get("host", ""),
                                         {"dangling_cname": bool(obs.get("dangling_cname", False))})
                self.coverage.ensure_asset(hn.key)

        self.planner.generate()
        return self.status()

    def ingest_tool_result(self, tool: str, payload: str) -> Dict[str, Any]:
        """Adapt known ScopeForge tool outputs into observations."""
        try:
            data = json.loads(payload)
        except (TypeError, ValueError):
            return {"error": "payload is not JSON"}
        obs: List[Dict[str, Any]] = []
        if isinstance(data, dict):
            # parse_security_artifact: HAR exchanges / OpenAPI operations
            for ex in data.get("exchanges", []) or []:
                req = ex.get("request", {}) if isinstance(ex, dict) else {}
                url = req.get("url", "")
                obs.append({"kind": "endpoint_observed", "url": url,
                            "method": req.get("method", "GET"),
                            "params": list((req.get("params") or req.get("query") or {}).keys())
                            if isinstance(req.get("params") or req.get("query"), dict) else [],
                            "auth_required": bool(req.get("headers", {}).get("Authorization"))
                            if isinstance(req.get("headers"), dict) else None})
            for op in data.get("operations", []) or []:
                if isinstance(op, dict):
                    obs.append({"kind": "endpoint_observed", "path": op.get("path", ""),
                                "method": op.get("method", "GET"),
                                "params": op.get("params", [])})
            # map_attack_surface routes
            for r in data.get("routes", []) or []:
                if isinstance(r, dict) and r.get("path"):
                    obs.append({"kind": "endpoint_observed", "path": r["path"],
                                "method": r.get("method", "GET"),
                                "auth_required": bool(r.get("has_auth_hint"))})
            for fw in data.get("frameworks", []) or []:
                obs.append({"kind": "technology_detected", "name": str(fw)})
        elif isinstance(data, list):
            for item in data:
                if isinstance(item, dict) and ("path" in item or "url" in item):
                    obs.append({"kind": "endpoint_observed",
                                "path": item.get("path", item.get("url", "")),
                                "method": item.get("method", "GET"),
                                "params": item.get("params", [])})
        return self.ingest(obs)

    # -- planning ---------------------------------------------------------
    def plan(self, limit: int = 20) -> List[Dict[str, Any]]:
        """Ranked frontier actions with tool pickup."""
        allow_active = bool(self.profile.get("allow_active"))
        actions = []
        for hyp in self.planner.frontier(limit=limit):
            if host_of(hyp.target) in self.halted_hosts:
                continue
            tools = ranked_tools(hyp.needs_outputs, self.profile, allow_active)
            if not tools:
                continue
            top = tools[0]
            actions.append({
                "hypothesis_id": hyp.id, "kind": hyp.kind, "target": hyp.target,
                "dimension": hyp.dimension, "posterior": round(hyp.posterior, 3),
                "score": self.planner.score(hyp),
                "tool": top["tool"], "egress": top["egress"],
                "footprint": top["footprint"],
                "alternatives": [t["tool"] for t in tools[1:4]],
                "scenario": hyp.scenario,
            })
        actions.sort(key=lambda a: -a["score"])
        return actions

    def apply_result(self, hypothesis_id: str, signal: str, evidence_ref: str = "") -> Dict[str, Any]:
        hyp = self.planner.apply_signal(hypothesis_id, signal, evidence_ref)
        if hyp is None:
            return {"error": f"unknown hypothesis {hypothesis_id}"}
        state = {"positive": "lead", "negative": "ruled_out"}.get(signal)
        if state:
            asset = hyp.target.split("#")[0]
            self.coverage.ensure_asset(asset)
            self.coverage.set_state(asset, hyp.dimension, state,
                                    evidence_ref=evidence_ref)
        if signal == "positive":
            self.graph.add_node("finding", f"{hyp.kind}:{hyp.target}",
                                {"hypothesis": hypothesis_id})
        return {"hypothesis_id": hypothesis_id, "posterior": round(hyp.posterior, 3),
                "status": hyp.status}

    # -- status / persistence ----------------------------------------------
    def status(self) -> Dict[str, Any]:
        by_type: Dict[str, int] = {}
        for n in self.graph.nodes.values():
            by_type[n.type] = by_type.get(n.type, 0) + 1
        hyps = self.planner.hypotheses.values()
        return {
            "graph_nodes": by_type,
            "coverage": self.coverage.score(),
            "coverage_gaps": self.coverage.gaps()[:25],
            "hypotheses": {"open": sum(1 for h in hyps if h.status == "open"),
                           "lead": sum(1 for h in hyps if h.status == "lead"),
                           "ruled_out": sum(1 for h in hyps if h.status == "ruled_out"),
                           "total": len(self.planner.hypotheses)},
            "attack_paths": self.graph.attack_paths(limit=3),
            "halted_hosts": sorted(self.halted_hosts),
            "profile": self.profile,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {"profile": self.profile, "graph": self.graph.to_dict(),
                "coverage": self.coverage.to_dict(), "planner": self.planner.to_dict(),
                "halted_hosts": sorted(self.halted_hosts),
                "observations": self.observations_log}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "HackbotEngine":
        eng = cls(profile={**DEFAULT_PROFILE, **dict(data.get("profile") or {})})
        eng.graph = AttackGraph.from_dict(data.get("graph") or {})
        eng.coverage = CoverageLedger.from_dict(data.get("coverage") or {})
        eng.planner = Planner.from_dict(eng.graph, data.get("planner") or {})
        eng.halted_hosts = set(data.get("halted_hosts") or [])
        eng.observations_log = list(data.get("observations") or [])
        return eng

    # -- OODA execution loop ------------------------------------------------
    async def run_loop(self, executor: Callable[[Dict[str, Any]], Awaitable[Dict[str, Any]]],
                       max_rounds: int = 5, batch_size: int = 4,
                       budget_actions: int = 50) -> Dict[str, Any]:
        """executor(action) -> {"signal": positive|negative|inconclusive,
        "evidence_ref": str, "observations": [...], "waf_blocked": bool}

        Runs planned frontier actions in parallel under the scheduler
        (per-host pacing + AIMD concurrency + circuit breakers), folds
        results back into beliefs, and replans. Pure reasoning loop: no
        network happens here unless the executor does it.
        """
        scheduler = ParallelScheduler(
            max_concurrency=int(self.profile.get("max_concurrency", 4)),
            rate_per_host_rps=float(self.profile.get("max_rps_per_host", 2.0)),
            jitter_s=tuple(self.profile.get("jitter_s", [0.0, 0.0])),
        )
        executed = 0
        rounds = 0
        for rounds in range(1, max_rounds + 1):
            batch = self.plan(limit=batch_size * 2)[:batch_size]
            if not batch or executed >= budget_actions:
                break
            tasks = [Task(id=a["hypothesis_id"], host=host_of(a["target"]),
                          payload=a) for a in batch]

            async def _exec(t: Task) -> Dict[str, Any]:
                return await executor(t.payload)

            results = await scheduler.run(tasks, _exec)
            by_id = {r.task_id: r for r in results}
            for action in batch:
                executed += 1
                res = by_id.get(action["hypothesis_id"])
                if res is None or not res.ok:
                    continue
                out = res.value if isinstance(res.value, dict) else {}
                if out.get("waf_blocked") and self.profile.get("halt_host_on_block"):
                    self.halted_hosts.add(host_of(action["target"]))
                if out.get("observations"):
                    self.ingest(list(out["observations"]))
                self.apply_result(action["hypothesis_id"],
                                  str(out.get("signal", "inconclusive")),
                                  str(out.get("evidence_ref", "")))
            self.planner.generate()
        return {"rounds": rounds, "actions_executed": executed,
                "scheduler_health": scheduler.health_report(),
                "status": self.status()}

    def run_loop_sync(self, executor: Callable[[Dict[str, Any]], Dict[str, Any]],
                      **kw: Any) -> Dict[str, Any]:
        async def _a(action: Dict[str, Any]) -> Dict[str, Any]:
            return await asyncio.to_thread(executor, action)
        return asyncio.run(self.run_loop(_a, **kw))

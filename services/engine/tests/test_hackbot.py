"""Hackbot engine tests: graph, planner, Bayesian updates, scheduler, MCP stdio.

All offline: no network, no binaries. The fake executor simulates
falsifiable test outcomes so the OODA loop runs end-to-end in-process.
"""
import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from scopeforge_engine.hackbot import HackbotEngine
from scopeforge_engine.hackbot.coverage import CoverageLedger
from scopeforge_engine.hackbot.graph import AttackGraph
from scopeforge_engine.hackbot.planner import bayes_update
from scopeforge_engine.hackbot.scheduler import ParallelScheduler, Task

FIXTURE_OBSERVATIONS = [
    {"kind": "endpoint_observed", "url": "https://api.example.com/api/v1/orders/123",
     "method": "GET", "params": ["order_id"], "has_object_id": True,
     "auth_required": True, "stores_to": "orders-db"},
    {"kind": "endpoint_observed", "url": "https://api.example.com/api/v1/preview",
     "method": "GET", "params": ["url"], "accepts_url": True, "auth_required": True},
    {"kind": "endpoint_observed", "url": "https://api.example.com/api/v1/public/status",
     "method": "GET", "params": [], "auth_required": False},
    {"kind": "endpoint_observed", "url": "https://api.example.com/api/v1/files/upload",
     "method": "POST", "params": ["file"], "file_upload": True, "auth_required": True},
    {"kind": "technology_detected", "name": "nginx", "version": "1.24.0", "host": "api.example.com"},
    {"kind": "host_observed", "host": "static.example.com", "dangling_cname": True},
]


def _engine_with_fixture() -> HackbotEngine:
    e = HackbotEngine()
    e.ingest(FIXTURE_OBSERVATIONS)
    return e


def test_graph_attack_path_to_data_store():
    g = AttackGraph()
    host = g.add_node("host", "api.example.com")
    ep = g.add_node("endpoint", "/api/v1/orders/123")
    auth = g.add_node("auth_boundary", "auth:api.example.com")
    ds = g.add_node("data_store", "orders-db")
    g.add_edge(host, ep, "exposes", 0.9)
    g.add_edge(auth, ep, "guards", 0.9)
    g.add_edge(ep, ds, "stores", 0.8)
    paths = g.attack_paths()
    assert paths, "expected at least one attack path"
    assert any("orders-db" in p["path"] for p in paths)
    assert all(0 < p["probability"] <= 1 for p in paths)


def test_coverage_gaps_reported():
    led = CoverageLedger()
    led.ensure_asset("https://api.example.com/x")
    assert led.gaps(), "untouched cells must be reported as gaps"
    led.set_state("https://api.example.com/x", "discovery", "observed")
    score = led.score()
    assert score["total_cells"] == 12
    assert score["by_state"]["observed"] == 1


def test_planner_generates_observation_driven_hypotheses():
    e = _engine_with_fixture()
    kinds = {h.kind for h in e.planner.hypotheses.values()}
    assert "bola" in kinds
    assert "ssrf" in kinds
    assert "auth_missing" in kinds
    assert "upload" in kinds
    assert "takeover" in kinds
    assert "cve_reachability" in kinds
    assert "chained_path" in kinds
    # BOLA scenario is falsifiable: baseline vs variant, one variable.
    bola = next(h for h in e.planner.hypotheses.values() if h.kind == "bola")
    steps = " ".join(s["action"] for s in bola.scenario)
    assert "actor-b" in steps and "one variable" in steps


def test_plan_is_passive_by_default_and_active_when_allowed():
    e = _engine_with_fixture()
    passive_plan = e.plan(limit=20)
    for a in passive_plan:
        assert a["egress"] in ("none", "passive"), a
    e.profile["allow_active"] = True
    live_plan = e.plan(limit=20)
    tools = {a["tool"] for a in live_plan}
    # Falsifiable PoC runner becomes pickable for BOLA/SSRF-class hypotheses.
    assert "falsifiable_poc_runner" in tools or any(
        a["kind"] == "bola" for a in live_plan)


def test_bayesian_prune_and_promote():
    p = 0.45
    down = bayes_update(p, "bola", "negative")
    assert down < p
    up = bayes_update(p, "bola", "positive")
    assert up > 0.8
    # Repeated negatives prune below the ruled-out threshold.
    cur = p
    for _ in range(6):
        cur = bayes_update(cur, "bola", "negative")
    assert cur < 0.02

    e = _engine_with_fixture()
    bola = next(h for h in e.planner.hypotheses.values() if h.kind == "bola")
    e.apply_result(bola.id, "positive", "E-test-1")
    assert e.planner.hypotheses[bola.id].status == "lead"
    assert e.coverage.get(bola.target, "authz").state == "lead"


def test_engine_state_roundtrip():
    e = _engine_with_fixture()
    bola = next(h for h in e.planner.hypotheses.values() if h.kind == "bola")
    e.apply_result(bola.id, "positive", "E-1")
    blob = json.loads(json.dumps(e.to_dict()))
    e2 = HackbotEngine.from_dict(blob)
    assert "bola" in {h.kind for h in e2.planner.hypotheses.values()}
    assert e2.coverage.score()["total_cells"] == e.coverage.score()["total_cells"]


def test_ingest_tool_result_adapters():
    e = HackbotEngine()
    har_like = json.dumps({"exchanges": [
        {"request": {"url": "https://h.example.com/api/items/5?q=x", "method": "GET",
                     "params": {"q": "x"}, "headers": {"Authorization": "Bearer t"}},
         "response": {"status": 200}}]})
    e.ingest_tool_result("parse_security_artifact", har_like)
    assert e.graph.by_type("endpoint")
    routes = json.dumps({"routes": [{"path": "/api/admin/users", "method": "GET",
                                     "has_auth_hint": True}], "frameworks": ["FastAPI"]})
    e.ingest_tool_result("map_attack_surface", routes)
    assert any(n.key == "FastAPI" for n in e.graph.by_type("technology"))


@pytest.mark.asyncio
async def test_scheduler_parallel_and_circuit_breaker():
    sched = ParallelScheduler(max_concurrency=4, rate_per_host_rps=1000,
                              jitter_s=(0.0, 0.0), circuit_threshold=2,
                              circuit_cooldown_s=60)

    async def ok_exec(task):
        await asyncio.sleep(0.01)
        return {"done": task.id}

    tasks = [Task(id=f"t{i}", host="h.example.com") for i in range(6)]
    results = await sched.run(tasks, ok_exec)
    assert all(r.ok for r in results)
    assert sched.health_report()["h.example.com"]["state"] == "healthy"

    async def fail_exec(task):
        raise RuntimeError("boom")

    bad = [Task(id=f"b{i}", host="bad.example.com") for i in range(4)]
    results2 = await sched.run(bad, fail_exec)
    assert not all(r.ok for r in results2)
    assert sched.health_report()["bad.example.com"]["state"] == "circuit_open"


@pytest.mark.asyncio
async def test_run_loop_offline_end_to_end():
    e = _engine_with_fixture()
    e.profile["allow_active"] = True
    e.profile["max_rps_per_host"] = 1000
    e.profile["jitter_s"] = [0.0, 0.0]

    seen = []

    async def fake_executor(action):
        seen.append(action["kind"])
        if action["kind"] == "bola":
            return {"signal": "positive", "evidence_ref": "E-fake-bola"}
        if action["kind"] == "takeover":
            return {"signal": "negative", "evidence_ref": "E-fake-takeover"}
        return {"signal": "inconclusive"}

    out = await e.run_loop(fake_executor, max_rounds=3, batch_size=6)
    assert out["actions_executed"] > 0
    assert "bola" in seen
    bola = next(h for h in e.planner.hypotheses.values() if h.kind == "bola")
    assert bola.status == "lead"
    takeover = next(h for h in e.planner.hypotheses.values() if h.kind == "takeover")
    assert takeover.posterior < 0.6  # updated downward by negative signal


def test_hackbot_tools_registered_in_suite():
    from scopeforge_engine.sec_tools import ALL_SUITE_TOOLS, ALL_HACKBOT_TOOLS

    names = {t.name for t in ALL_SUITE_TOOLS}
    for t in ALL_HACKBOT_TOOLS:
        assert t.name in names


def test_skill_seeded_and_repo_skill_parses(tmp_path):
    from scopeforge_engine.skills.manager import SkillManager

    mgr = SkillManager(skills_dir=tmp_path / "skills")
    assert mgr.get_skill("autonomous-hackbot") is not None

    repo_skill = Path(__file__).resolve().parents[3] / "skills" / "autonomous-hackbot" / "SKILL.md"
    if repo_skill.exists():
        from scopeforge_engine.skills.models import Skill
        parsed = Skill.from_skill_file(repo_skill)
        assert parsed is not None and parsed.name == "autonomous-hackbot"
        assert "hackbot" in (parsed.description + " ".join(parsed.triggers)).lower()


def test_mcp_server_stdio_roundtrip(tmp_path):
    src = Path(__file__).resolve().parents[1] / "src"
    env = {**os.environ, "PYTHONPATH": str(src), "SCOPEFORGE_HOME": str(tmp_path)}
    proc = subprocess.Popen(
        [sys.executable, "-m", "scopeforge_engine.hackbot.mcp_server"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)
    try:
        def send(obj):
            proc.stdin.write(json.dumps(obj) + "\n")
            proc.stdin.flush()

        def recv(want_id):
            for line in proc.stdout:
                msg = json.loads(line)
                if msg.get("id") == want_id:
                    return msg
            raise AssertionError(f"no response for id={want_id}")

        send({"jsonrpc": "2.0", "id": 0, "method": "initialize",
              "params": {"protocolVersion": "2024-11-05"}})
        init = recv(0)
        assert init["result"]["serverInfo"]["name"] == "scopeforge-hackbot"
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        send({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        tools = recv(1)["result"]["tools"]
        names = {t["name"] for t in tools}
        assert {"hackbot_ingest_plan", "hackbot_status",
                "hackbot_apply_result", "hackbot_next_actions"} <= names
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
              "params": {"name": "hackbot_ingest_plan",
                         "arguments": {"observations": FIXTURE_OBSERVATIONS}}})
        call = recv(2)
        payload = json.loads(call["result"]["content"][0]["text"])
        assert payload["coverage"]["total_cells"] > 0
        assert payload["plan"], "expected a non-empty plan from fixture observations"
    finally:
        proc.kill()
        proc.wait(timeout=5)

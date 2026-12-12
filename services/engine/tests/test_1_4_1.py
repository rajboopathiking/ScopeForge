"""v1.4.1 essentials: structured subagent results, run liveness,
one-shot LSP diagnostics + enriched symbol traces. Offline (mock
provider, canned analyzer outputs, graceful-absent binaries).
"""
import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from scopeforge_engine.session import HarnessSession
from scopeforge_engine.store import read_live, run_liveness, write_live


def _make_orch(tmp_path: Path):
    from scopeforge_engine.a2a.bus import A2ABus
    from scopeforge_engine.agents.graph import MultiAgentSecOpsOrchestrator
    from scopeforge_engine.llm_providers.manager import ProviderManager
    from scopeforge_engine.mcp_bridge import MCPBridge
    from scopeforge_engine.middleware.pipeline import create_default_pipeline
    from scopeforge_engine.rag.engine import LlamaSecRAG
    from scopeforge_engine.skills.manager import SkillManager
    from scopeforge_engine.wiki.store import SecWiki

    pm = ProviderManager()
    pm.set_active_provider("mock-secops")
    session = HarnessSession(store_root=tmp_path)
    pipeline = create_default_pipeline(mode="plan", authorized_scopes=[], store_root=tmp_path)
    return MultiAgentSecOpsOrchestrator(
        provider_manager=pm, pipeline=pipeline,
        rag=LlamaSecRAG(storage_dir=tmp_path / "rag_store"),
        wiki=SecWiki(wiki_dir=tmp_path / "wiki"),
        a2a_bus=A2ABus(log_path=tmp_path / "a2a_log.jsonl"),
        skill_manager=SkillManager(skills_dir=tmp_path / "skills"),
        mcp_bridge=MCPBridge(home=tmp_path),
        store_root=tmp_path, session=session,
    )


# -- structured subagent results ---------------------------------------------

def test_structured_spawn_results(tmp_path):
    orch = _make_orch(tmp_path)
    out = asyncio.run(orch._spawn_subagents_async(
        [{"agent_name": "recon", "task": "scan scanme.org"}]))
    data = json.loads(out)
    assert data["count"] == 1
    r = data["results"][0]
    assert r["status"] in ("ok", "error")
    assert "output" in r and "tokens" in r and "evidence_refs" in r and "error" in r
    assert r["tokens"]["input_tokens"] >= 0


def test_structured_error_and_text_compat(tmp_path):
    orch = _make_orch(tmp_path)
    # Text API unchanged (default structured=False).
    txt = orch._run_subagent("recon", "scan scanme.org")
    assert isinstance(txt, str) and "[ReconAgent Results" in txt
    # Structured fork error.
    structured = asyncio.run(orch._run_subagent_async(
        "recon", "x", fork_context="bogus", structured=True))
    assert structured["status"] == "error" and "ForkError" in structured["error"]


# -- run liveness --------------------------------------------------------------

def test_liveness_sidecar_lifecycle(tmp_path):
    s = HarnessSession(store_root=tmp_path, surface="test")
    rid = s.ensure_run(mode="plan")
    live = read_live(tmp_path, rid)
    assert live is not None and live["pid"] == os.getpid() and live["surface"] == "test"
    run = s.store.get_run(rid)
    assert run_liveness(tmp_path, rid, run) == "running"

    summaries = s.list_runs_summary()
    row = next(r for r in summaries if r["run_id"] == rid)
    assert row["liveness"] == "running"

    # Dead pid → stale (not the persisted "active" lie).
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    dead_pid = proc.pid
    proc.wait(timeout=10)
    sidecar = tmp_path / "runs" / rid / "live.json"
    data = json.loads(sidecar.read_text())
    data["pid"] = dead_pid
    sidecar.write_text(json.dumps(data))
    assert run_liveness(tmp_path, rid, s.store.get_run(rid)) == "stale"

    # Paused takes precedence over liveness.
    s.pause_run(rid)
    assert run_liveness(tmp_path, rid, s.store.get_run(rid)) == "paused"


def test_write_live_preserves_start_identity(tmp_path):
    s = HarnessSession(store_root=tmp_path)
    rid = s.ensure_run(mode="plan")
    first = read_live(tmp_path, rid)
    write_live(tmp_path, rid, "python")
    second = read_live(tmp_path, rid)
    assert second["started_at"] == first["started_at"]
    assert second["heartbeat_at"] >= first["heartbeat_at"]


# -- LSP diagnostics + trace -----------------------------------------------------

def test_diagnostics_parsers():
    from scopeforge_engine.sec_tools.artifact_tools import (
        _parse_pyright_json, _parse_ruff_json, _parse_tsc_text)

    py = _parse_pyright_json({"generalDiagnostics": [
        {"file": "/x/a.py", "severity": "error", "message": "bad",
         "range": {"start": {"line": 2, "character": 4}}, "rule": "reportUndefinedVariable"}]})
    assert py[0]["line"] == 3 and py[0]["col"] == 5 and py[0]["source"] == "pyright"

    ruff = _parse_ruff_json([{"code": "F821", "message": "undefined name",
                              "location": {"row": 7, "column": 3}, "filename": "/x/a.py"}])
    assert ruff[0]["line"] == 7 and ruff[0]["rule"] == "F821"

    tsc = _parse_tsc_text("src/a.ts(3,5): error TS2322: Type 'string' is not assignable.")
    assert tsc[0]["line"] == 3 and tsc[0]["col"] == 5 and tsc[0]["rule"] == "TS2322"


def test_lsp_diagnostics_graceful(tmp_path):
    from scopeforge_engine.sec_tools.artifact_tools import lsp_diagnostics

    bad = tmp_path / "bad.py"
    bad.write_text("x = undefined_name_xyz\n", encoding="utf-8")
    out = json.loads(lsp_diagnostics.invoke({"file_path": str(bad)}))
    assert "available" in out and "diagnostics" in out
    if out["available"]:
        assert out["diagnostics"], "analyzer present but reported nothing on broken file"
        assert out["diagnostics"][0]["source"] in ("pyright", "ruff")
    else:
        assert out["errors"], "unavailable must explain per-tool errors"

    missing = json.loads(lsp_diagnostics.invoke({"file_path": str(tmp_path / "nope.py")}))
    assert "error" in missing


def test_trace_enrichment(tmp_path):
    from scopeforge_engine.sec_tools.artifact_tools import trace_code_symbols

    (tmp_path / "mod.py").write_text(
        "def greet(name):\n    return 'hi ' + name\n\nvalue = greet('bob')\n", encoding="utf-8")
    out = json.loads(trace_code_symbols.invoke(
        {"symbol": "greet", "directory": str(tmp_path)}))
    assert out["definitions"] and out["definitions"][0]["kind"] == "FunctionDef"
    d0 = out["definitions"][0]
    assert d0["uri"].startswith("file://") and d0["col"] >= 1 and d0["line"] == 1
    assert out["references"], "caller line should be a reference"
    assert all(r["kind"] == "reference" and r["col"] >= 1 for r in out["references"])


def test_lsp_manifests_registered():
    from scopeforge_engine.tools import BUILTIN_MANIFESTS

    assert {"pyright", "ruff", "tsc"} <= set(BUILTIN_MANIFESTS)
    for name in ("pyright", "ruff", "tsc"):
        m = BUILTIN_MANIFESTS[name]
        assert m.risk_class == "R0" and m.egress_needs == ()


def test_nmap_text_parsing():
    from scopeforge_engine.sec_tools.tools import WELL_KNOWN_SERVICES, _parse_nmap_text

    sample = (
        "Nmap scan report for target.local (192.168.1.5)\n"
        "PORT    STATE SERVICE    VERSION\n"
        "22/tcp  open  ssh        OpenSSH 9.6p1 Ubuntu 3ubuntu13\n"
        "80/tcp  open  http       Apache httpd 2.4.58 (Ubuntu)\n"
        "443/tcp open  https\n"
        "3306/tcp closed mysql\n"
    )
    parsed = _parse_nmap_text(sample)
    assert parsed[0] == {"port": 22, "protocol": "tcp", "state": "open",
                         "service": "ssh", "product": "OpenSSH 9.6p1 Ubuntu 3ubuntu13"}
    assert parsed[1]["product"] == "Apache httpd 2.4.58 (Ubuntu)"
    assert parsed[2]["service"] == "https" and "product" not in parsed[2]
    assert parsed[3]["state"] == "closed"
    assert WELL_KNOWN_SERVICES[443] == "https" and WELL_KNOWN_SERVICES[6379] == "redis"


def test_list_mcp_servers_summary_capped(tmp_path):
    from types import SimpleNamespace

    orch = _make_orch(tmp_path)
    fake_tools = [SimpleNamespace(name=f"mcp_rea_tool_{i}", description="x" * 500)
                  for i in range(300)]
    orch.mcp.get_langchain_tools = lambda: fake_tools
    orch.mcp.list_servers = lambda: [{"name": "rea", "enabled": True, "command": "rea-mcp"}]
    tools = {t.name: t for t in orch._get_orchestrator_tools()}
    out = tools["list_mcp_servers"].invoke({})
    data = json.loads(out)
    assert data["total_tools"] == 300
    assert data["tool_counts"].get("rea") == 300
    assert len(data["tool_samples"]["rea"]) == 20
    assert len(out) < 8000 and "x" * 100 not in out


@pytest.mark.asyncio
async def test_cumulative_stream_deduped(tmp_path):
    from unittest.mock import patch

    from langchain_core.messages import AIMessage, AIMessageChunk, HumanMessage

    from scopeforge_engine.agents.graph import _stream_callback_var
    from scopeforge_engine.llm_providers.models import LLMConfig, ProviderType

    class _CumulativeModel:
        is_mock = False
        model_name = "claude-sonnet-4-live"

        def bind_tools(self, tools):
            return self

        async def astream(self, messages, config=None):
            for text in ("Hello", "Hello wor", "Hello world"):
                yield AIMessageChunk(content=text)

        async def ainvoke(self, messages, config=None):
            return AIMessage(content="Hello world")

    orch = _make_orch(tmp_path)
    collected = []
    token = _stream_callback_var.set(lambda agent, chunk: collected.append(chunk))
    cfg = LLMConfig(name="live", provider=ProviderType.ANTHROPIC, model="claude-sonnet-4")
    state = {"messages": [HumanMessage(content="hi there friend")], "findings": []}
    try:
        with (
            patch.object(orch.provider_mgr, "get_chat_model", return_value=_CumulativeModel()),
            patch.object(orch.provider_mgr, "get_active_config", return_value=cfg),
        ):
            res = await orch._execute_react_agent_loop(
                agent_name="supervisor", system_prompt="You are ScopeForge test",
                tools=[], state=state, max_iterations=25)
    finally:
        _stream_callback_var.reset(token)
    assert "".join(collected) == "Hello world"
    assert str(res["messages"][-1].content).strip() == "Hello world"

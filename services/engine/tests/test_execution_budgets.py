"""v1.4.0 failure-injection: execution budgets, resume gate, approval
expiry/history, corrupt-checkpoint fail-soft, cancel-mid-tool recovery.
"""
import asyncio
import json
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.tools import StructuredTool

from scopeforge_engine.checkpoints import load_checkpoint, write_checkpoint
from scopeforge_engine.execution_budget import ExecutionBudget, budget_allows_resume
from scopeforge_engine.llm_providers.models import LLMConfig, ProviderType
from scopeforge_engine.policy import ApprovalLedger
from scopeforge_engine.session import HarnessSession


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
    pipeline = create_default_pipeline(mode="live", authorized_scopes=[], store_root=tmp_path)
    return MultiAgentSecOpsOrchestrator(
        provider_manager=pm, pipeline=pipeline,
        rag=LlamaSecRAG(storage_dir=tmp_path / "rag_store"),
        wiki=SecWiki(wiki_dir=tmp_path / "wiki"),
        a2a_bus=A2ABus(log_path=tmp_path / "a2a_log.jsonl"),
        skill_manager=SkillManager(skills_dir=tmp_path / "skills"),
        mcp_bridge=MCPBridge(home=tmp_path),
        store_root=tmp_path, session=session,
    )


class _UsageModel:
    """Emits echo_tool calls with fixed usage_metadata per call."""

    is_mock = False
    model_name = "claude-sonnet-4-live"

    def __init__(self, stop_after=10**9, usage=(1000, 500)):
        self.calls = 0
        self.stop_after = stop_after
        self.usage = usage

    def bind_tools(self, tools):
        return self

    def _next(self, messages):
        joined = "\n".join(str(getattr(m, "content", "") or "") for m in messages)
        if "Summarize this prior agent history" in joined:
            return AIMessage(content="### Goals\n- compacted")
        self.calls += 1
        if self.calls > self.stop_after:
            return AIMessage(content="DONE")
        return AIMessage(content="", tool_calls=[{
            "name": "echo_tool", "id": f"c{self.calls}", "args": {"n": self.calls}}],
            usage_metadata={"input_tokens": self.usage[0], "output_tokens": self.usage[1],
                            "total_tokens": self.usage[0] + self.usage[1]})

    async def ainvoke(self, messages, config=None):
        return self._next(messages)

    async def astream(self, messages, config=None):
        yield self._next(messages)


def _cfg():
    return LLMConfig(name="live", provider=ProviderType.ANTHROPIC, model="claude-sonnet-4")


def _echo(counter=None):
    def _f(n=0):
        if counter is not None:
            counter["n"] += 1
        return "ok"
    return StructuredTool.from_function(func=_f, name="echo_tool", description="echo")


async def _run_loop(orch, fake, rid, max_iterations=25):
    state = {"messages": [HumanMessage(content="do echo work now please")],
             "findings": [], "run_id": rid}
    with (
        patch.object(orch.provider_mgr, "get_chat_model", return_value=fake),
        patch.object(orch.provider_mgr, "get_active_config", return_value=_cfg()),
    ):
        return await orch._execute_react_agent_loop(
            agent_name="supervisor", system_prompt="You are ScopeForge test",
            tools=[_echo()], state=state, max_iterations=max_iterations)


def test_budget_resolve_env(monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_MAX_TOKENS_PER_TURN", "3000")
    monkeypatch.setenv("SCOPEFORGE_MAX_TURN_SECONDS", "12.5")
    monkeypatch.setenv("SCOPEFORGE_MAX_TOOL_CALLS_PER_TURN", "7")
    monkeypatch.setenv("SCOPEFORGE_MAX_COST_USD_PER_TURN", "1.25")
    monkeypatch.setenv("SCOPEFORGE_PRICE_INPUT_PER_MTOK", "3")
    monkeypatch.setenv("SCOPEFORGE_PRICE_OUTPUT_PER_MTOK", "15")
    b = ExecutionBudget.from_env()
    assert (b.max_tokens, b.max_tool_calls) == (3000, 7)
    assert b.max_duration_seconds == 12.5 and b.max_cost_usd == 1.25
    assert b.estimate_cost(1_000_000, 1_000_000) == 18.0
    monkeypatch.setenv("SCOPEFORGE_MAX_TOKENS_PER_TURN", "not-a-number")
    assert ExecutionBudget.from_env().max_tokens == 0


@pytest.mark.asyncio
async def test_token_budget_stops_and_checkpoints(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_MAX_TOKENS_PER_TURN", "3000")
    orch = _make_orch(tmp_path)
    rid = orch.session.ensure_run(mode="live", pipeline=orch.pipeline)
    fake = _UsageModel(usage=(1000, 500))  # 1500/call → stops after 2 calls
    res = await _run_loop(orch, fake, rid)
    assert fake.calls == 2
    assert res["token_usage"]["budget_exhausted"] == "tokens"
    assert "budget exhausted" in str(res["messages"][-1].content).lower()
    cp = load_checkpoint(orch.run_store, rid)
    assert cp["status"] == "budget_paused"
    assert cp["budget_stop"]["dimension"] == "tokens" and cp["budget_stop"]["limit"] == 3000


@pytest.mark.asyncio
async def test_tool_call_budget_stops(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_MAX_TOOL_CALLS_PER_TURN", "2")
    monkeypatch.delenv("SCOPEFORGE_MAX_TOKENS_PER_TURN", raising=False)
    orch = _make_orch(tmp_path)
    rid = orch.session.ensure_run(mode="live", pipeline=orch.pipeline)
    counter = {"n": 0}
    fake = _UsageModel(usage=(0, 0))
    state = {"messages": [HumanMessage(content="do echo work now please")],
             "findings": [], "run_id": rid}
    with (
        patch.object(orch.provider_mgr, "get_chat_model", return_value=fake),
        patch.object(orch.provider_mgr, "get_active_config", return_value=_cfg()),
    ):
        res = await orch._execute_react_agent_loop(
            agent_name="supervisor", system_prompt="You are ScopeForge test",
            tools=[_echo(counter)], state=state, max_iterations=25)
    assert counter["n"] == 2
    assert res["token_usage"]["budget_exhausted"] == "tool_calls"


@pytest.mark.asyncio
async def test_budget_resume_gate(tmp_path, monkeypatch):
    orch = _make_orch(tmp_path)
    rid = orch.session.ensure_run(mode="live", pipeline=orch.pipeline)
    write_checkpoint(orch.run_store, rid, {
        "status": "budget_paused", "agent": "supervisor", "iteration_count": 9,
        "completed_call_hashes": ["h1"],
        "budget_stop": {"dimension": "tokens", "limit": 3000, "reason": "exhausted"},
    })
    monkeypatch.setenv("SCOPEFORGE_MAX_TOKENS_PER_TURN", "3000")
    blocked = await orch.run("hello there friend", mode="live", run_id=rid, persist_run=True)
    assert blocked.get("budget_blocked") is True

    # Raising the dimension explicitly unblocks (never silently reset).
    monkeypatch.setenv("SCOPEFORGE_MAX_TOKENS_PER_TURN", "20000")
    allowed, _why = budget_allows_resume(
        load_checkpoint(orch.run_store, rid), ExecutionBudget.from_env())
    assert allowed is True
    proceeded = await orch.run("hello there friend", mode="live", run_id=rid, persist_run=True)
    assert proceeded.get("budget_blocked") is not True


def test_approval_expiry_and_history(tmp_path):
    ledger = ApprovalLedger()
    ledger.grant("http.request:GET:https://x", "session", ttl_s=0.05)
    assert ledger.granted("http.request:GET:https://x", "session") is True
    time.sleep(0.08)
    assert ledger.granted("http.request:GET:https://x", "session") is False
    ledger.grant("http.request:GET:https://y", "session")  # no TTL persists
    assert ledger.granted("http.request:GET:https://y", "session") is True

    from scopeforge_engine.middleware.approval import (
        ApprovalGateMiddleware, execute_permissions_command)

    gate = ApprovalGateMiddleware(mode="live", permission_mode="default",
                                  store_root=tmp_path, approval_callback=lambda req: True)
    hist_path = tmp_path / "approvals.jsonl"
    gate.history_path = hist_path
    gate.before_tool("recon_port_scan", {"target": "example.com"}, {"agent": "ReconAgent"})
    assert gate.approval_history and gate.approval_history[0]["source"] == "human"
    assert hist_path.exists()

    gate2 = ApprovalGateMiddleware(mode="live", store_root=tmp_path)
    gate2.history_path = hist_path
    assert gate2.load_history() == 1
    out = execute_permissions_command(gate2, ["history"])
    assert "recon_port_scan" in out and "human" in out


def test_corrupt_checkpoint_fails_soft(tmp_path):
    s = HarnessSession(store_root=tmp_path)
    rid = s.ensure_run(mode="plan")
    s.store.update_run(rid, checkpoint="garbage-not-a-dict")
    assert load_checkpoint(s.store, rid) is None
    s.store.update_run(rid, checkpoint={"checkpoint_version": 42, "status": "running"})
    assert load_checkpoint(s.store, rid) is None


@pytest.mark.asyncio
async def test_cancel_mid_tool_leaves_recoverable_checkpoint(tmp_path):
    orch = _make_orch(tmp_path)
    rid = orch.session.ensure_run(mode="live", pipeline=orch.pipeline)

    def _slow(n=0):
        time.sleep(3)
        return "slow-ok"

    stub = StructuredTool.from_function(func=_slow, name="echo_tool", description="slow echo")
    fake = _UsageModel(stop_after=10**9, usage=(0, 0))
    state = {"messages": [HumanMessage(content="do echo work now please")],
             "findings": [], "run_id": rid}
    cfg = _cfg()
    with (
        patch.object(orch.provider_mgr, "get_chat_model", return_value=fake),
        patch.object(orch.provider_mgr, "get_active_config", return_value=cfg),
    ):
        task = asyncio.ensure_future(orch._execute_react_agent_loop(
            agent_name="supervisor", system_prompt="You are ScopeForge test",
            tools=[stub], state=state, max_iterations=25))
        await asyncio.sleep(0.4)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    cp = load_checkpoint(orch.run_store, rid)
    assert cp is not None and cp["status"] == "running"

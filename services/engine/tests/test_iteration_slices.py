"""Phase 2 iteration slices: continuation past slice size, turn ceiling,
repeated-call loop guard, and per-slice checkpoint events. Fake live model
emits echo_tool calls; compaction prompts are answered distinctly.
"""
import json
from pathlib import Path
from unittest.mock import patch

import pytest
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.tools import StructuredTool

from scopeforge_engine.llm_providers.models import LLMConfig, ProviderType


def _make_orch(tmp_path: Path):
    from scopeforge_engine.a2a.bus import A2ABus
    from scopeforge_engine.agents.graph import MultiAgentSecOpsOrchestrator
    from scopeforge_engine.llm_providers.manager import ProviderManager
    from scopeforge_engine.mcp_bridge import MCPBridge
    from scopeforge_engine.middleware.pipeline import create_default_pipeline
    from scopeforge_engine.rag.engine import LlamaSecRAG
    from scopeforge_engine.session import HarnessSession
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


class _CountingModel:
    """Emits echo_tool calls until `stop_after`, then final text. Same-args mode for loop guard."""

    is_mock = False
    model_name = "claude-sonnet-4-live"

    def __init__(self, stop_after: int = 10**9, same_args: bool = False):
        self.calls = 0
        self.stop_after = stop_after
        self.same_args = same_args

    def bind_tools(self, tools):
        return self

    def _next(self, messages):
        joined = "\n".join(str(getattr(m, "content", "") or "") for m in messages)
        if "Summarize this prior agent history" in joined:
            return AIMessage(content="### Goals\n- compacted")
        self.calls += 1
        if self.calls > self.stop_after:
            return AIMessage(content="DONE-AFTER-CALLS")
        args = {"n": 1} if self.same_args else {"n": self.calls}
        return AIMessage(content="", tool_calls=[{
            "name": "echo_tool", "id": f"c{self.calls}", "args": args}])

    async def ainvoke(self, messages, config=None):
        return self._next(messages)

    async def astream(self, messages, config=None):
        yield self._next(messages)


def _echo_tool():
    return StructuredTool.from_function(func=lambda n=0: "ok", name="echo_tool",
                                        description="echo")


async def _run_loop(orch, fake, max_iterations=25, run_id=None):
    cfg = LLMConfig(name="live", provider=ProviderType.ANTHROPIC, model="claude-sonnet-4")
    state = {"messages": [HumanMessage(content="run echo repeatedly")],
             "findings": [], "run_id": run_id}
    with (
        patch.object(orch.provider_mgr, "get_chat_model", return_value=fake),
        patch.object(orch.provider_mgr, "get_active_config", return_value=cfg),
    ):
        return await orch._execute_react_agent_loop(
            agent_name="supervisor", system_prompt="You are ScopeForge test",
            tools=[_echo_tool()], state=state, max_iterations=max_iterations)


@pytest.mark.asyncio
async def test_continuation_past_slice_size(tmp_path, monkeypatch):
    monkeypatch.delenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", raising=False)
    orch = _make_orch(tmp_path)
    fake = _CountingModel(stop_after=40)
    res = await _run_loop(orch, fake, max_iterations=25)
    assert "DONE-AFTER-CALLS" in str(res["messages"][-1].content)
    usage = res["token_usage"]
    assert usage["iterations"] >= 40
    assert usage["turn_ceiling"] == 200
    assert usage["slices"] >= 1


@pytest.mark.asyncio
async def test_turn_ceiling_stops_loop(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", "30")
    orch = _make_orch(tmp_path)
    fake = _CountingModel(stop_after=10**9)
    res = await _run_loop(orch, fake, max_iterations=25)
    assert res["token_usage"]["iterations"] == 30
    assert res["token_usage"]["turn_ceiling"] == 30


@pytest.mark.asyncio
async def test_loop_guard_stops_repeated_calls(tmp_path, monkeypatch):
    monkeypatch.delenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", raising=False)
    orch = _make_orch(tmp_path)
    fake = _CountingModel(same_args=True)
    res = await _run_loop(orch, fake, max_iterations=25)
    assert fake.calls <= 8
    assert res["token_usage"]["loop_guard_stopped"] is True
    assert "loop guard" in str(res["messages"][-1].content).lower()


@pytest.mark.asyncio
async def test_slice_checkpoints_recorded(tmp_path, monkeypatch):
    monkeypatch.delenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", raising=False)
    orch = _make_orch(tmp_path)
    rid = orch.session.ensure_run(mode="plan", pipeline=orch.pipeline)
    fake = _CountingModel(stop_after=8)
    res = await _run_loop(orch, fake, max_iterations=5, run_id=rid)
    assert "DONE-AFTER-CALLS" in str(res["messages"][-1].content)
    events_path = orch.run_store.run_dir(rid) / "events.jsonl"
    methods = [json.loads(line).get("method") for line in events_path.read_text().splitlines() if line.strip()]
    assert methods.count("checkpoint.slice") >= 1

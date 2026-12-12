"""1.4.4 token-safety: MCP binding cap + summary, cumulative-stream dedupe,
text-repetition breaker, compaction diet, token window, execution budgets
+ resume gate, prompt caches, Anthropic cache_control. Offline (fakes/stubs).
"""
import json
import os
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from langchain_core.messages import AIMessage, AIMessageChunk, HumanMessage, SystemMessage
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


def _cfg():
    return LLMConfig(name="live", provider=ProviderType.ANTHROPIC, model="claude-sonnet-4")


# -- MCP binding cap ---------------------------------------------------------

def test_mcp_binding_cap_and_relevance(tmp_path):
    from scopeforge_engine.mcp import MCPTool
    from scopeforge_engine.mcp_bridge import MCPBridge

    bridge = MCPBridge(home=tmp_path)
    bridge.registry.add_server("rea", "rea-cmd")
    if not any(s["name"] == "hackbot" for s in bridge.registry.list_servers()):
        bridge.registry.add_server("hackbot", "scopeforge-hackbot-mcp")
    bridge.enable_server("rea")
    bridge.enable_server("hackbot")

    def fake_list(server, timeout_s=15.0):
        if server.name == "hackbot":
            return [MCPTool(name="hackbot_status", description="status",
                            input_schema={"type": "object"}, server="hackbot")]
        tools = [MCPTool(name=f"tool_{i}", description="generic utility",
                         input_schema={"type": "object"}, server="rea") for i in range(300)]
        tools.append(MCPTool(name="cutter_command", description="cut the selected media track",
                             input_schema={"type": "object"}, server="rea"))
        return tools

    bridge.client.list_tools_sync = fake_list
    capped = bridge.get_langchain_tools(query="cutter command")
    assert len(capped) <= 40
    names = [t.name for t in capped]
    assert any("hackbot_status" in n for n in names)
    assert any("cutter" in n for n in names)
    assert len(bridge.get_langchain_tools(limit=None)) == 302


def test_list_mcp_servers_summary_capped(tmp_path):
    from types import SimpleNamespace

    orch = _make_orch(tmp_path)
    orch.mcp.get_langchain_tools = lambda **kw: [
        SimpleNamespace(name=f"mcp_rea_tool_{i}", description="x" * 500) for i in range(300)]
    orch.mcp.list_servers = lambda: [{"name": "rea", "enabled": True, "command": "rea-mcp"}]
    orch.mcp.health = lambda: [{"name": "rea", "enabled": True, "tools": 300, "error": ""}]
    tools = {t.name: t for t in orch._get_orchestrator_tools()}
    out = tools["list_mcp_servers"].invoke({})
    data = json.loads(out)
    assert data["total_tools"] == 300
    assert len(out) < 8000 and "x" * 100 not in out


# -- stream dedupe + repetition breaker ---------------------------------------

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


@pytest.mark.asyncio
async def test_cumulative_stream_deduped(tmp_path):
    from scopeforge_engine.agents.graph import _stream_callback_var

    orch = _make_orch(tmp_path)
    collected = []
    token = _stream_callback_var.set(lambda agent, chunk: collected.append(chunk))
    state = {"messages": [HumanMessage(content="hi there friend")], "findings": []}
    try:
        with (
            patch.object(orch.provider_mgr, "get_chat_model", return_value=_CumulativeModel()),
            patch.object(orch.provider_mgr, "get_active_config", return_value=_cfg()),
        ):
            res = await orch._execute_react_agent_loop(
                agent_name="supervisor", system_prompt="You are ScopeForge test",
                tools=[], state=state, max_iterations=25)
    finally:
        _stream_callback_var.reset(token)
    assert "".join(collected) == "Hello world"
    assert str(res["messages"][-1].content).strip() == "Hello world"


@pytest.mark.asyncio
async def test_text_repetition_breaker(tmp_path):
    class _RepeatModel:
        is_mock = False
        model_name = "claude-sonnet-4-live"

        def __init__(self):
            self.calls = 0

        def bind_tools(self, tools):
            return self

        async def _reply(self, messages):
            self.calls += 1
            return AIMessage(content="Let me start by checking the configured servers.")

        async def ainvoke(self, messages, config=None):
            return await self._reply(messages)

        async def astream(self, messages, config=None):
            yield await self._reply(messages)

    orch = _make_orch(tmp_path)
    fake = _RepeatModel()
    state = {"messages": [HumanMessage(content="run a port scan on the configured target now")],
             "findings": []}
    with (
        patch.object(orch.provider_mgr, "get_chat_model", return_value=fake),
        patch.object(orch.provider_mgr, "get_active_config", return_value=_cfg()),
    ):
        res = await orch._execute_react_agent_loop(
            agent_name="supervisor", system_prompt="You are ScopeForge test",
            tools=[_echo()], state=state, max_iterations=25)
    assert fake.calls <= 4
    assert "repeating the same response" in str(res["messages"][-1].content)


# -- compaction diet -------------------------------------------------------------

@pytest.mark.asyncio
async def test_compaction_diet_skips_recent_llm_calls(tmp_path):
    orch = _make_orch(tmp_path)

    class _SumModel:
        def __init__(self):
            self.calls = 0

        async def ainvoke(self, messages, config=None):
            self.calls += 1
            return AIMessage(content="### summary")

    fake = _SumModel()
    msgs = [SystemMessage(content="sys")] + [HumanMessage(content=f"m{i}") for i in range(30)]
    await orch._compact_messages_with_llm(fake, list(msgs), max_messages=24)
    assert fake.calls == 1
    msgs2 = msgs + [HumanMessage(content="new1"), HumanMessage(content="new2")]
    await orch._compact_messages_with_llm(fake, list(msgs2), max_messages=24)
    assert fake.calls == 1


# -- token window ------------------------------------------------------------------

def test_fit_window_preserves_objective_and_tail():
    from scopeforge_engine.context_manager import fit_window, total_tokens

    msgs = [SystemMessage(content="You are ScopeForge. Security rules.")]
    msgs.append(HumanMessage(content="OBJECTIVE-MARKER original goal"))
    msgs += [HumanMessage(content=f"step {i} " + "x" * 800) for i in range(60)]
    msgs.append(HumanMessage(content="LAST-MESSAGE tail"))
    out = fit_window(msgs, token_budget=6000, reserve_output_tokens=1000)
    assert total_tokens(out) <= 5000
    contents = [str(m.content) for m in out]
    assert any("You are ScopeForge" in c for c in contents)
    assert any("OBJECTIVE-MARKER" in c for c in contents)
    assert any("LAST-MESSAGE" in c for c in contents)
    assert any("Context Summary" in c for c in contents)


@pytest.mark.asyncio
async def test_loop_token_window_bounds_prompt(tmp_path, monkeypatch):
    from scopeforge_engine.context_manager import total_tokens

    monkeypatch.setenv("SCOPEFORGE_CONTEXT_TOKENS", "6000")
    monkeypatch.setenv("SCOPEFORGE_RESERVED_OUTPUT_TOKENS", "1000")
    orch = _make_orch(tmp_path)
    seen = {}

    class _Capture:
        is_mock = False
        model_name = "claude-sonnet-4-live"

        def bind_tools(self, tools):
            return self

        async def astream(self, messages, config=None):
            seen["total"] = total_tokens(messages)
            seen["joined"] = "\n".join(str(getattr(m, "content", "") or "") for m in messages)
            yield AIMessageChunk(content="Done.")

        async def ainvoke(self, messages, config=None):
            return AIMessage(content="Done.")

    history = [HumanMessage(content="OBJECTIVE-MARKER original goal")] + [
        HumanMessage(content=f"step {i} " + "x" * 800) for i in range(60)]
    state = {"messages": history, "findings": []}
    with (
        patch.object(orch.provider_mgr, "get_chat_model", return_value=_Capture()),
        patch.object(orch.provider_mgr, "get_active_config", return_value=_cfg()),
    ):
        await orch._execute_react_agent_loop(
            agent_name="supervisor", system_prompt="You are ScopeForge test",
            tools=[], state=state, max_iterations=25)
    assert seen["total"] <= 5000
    assert "OBJECTIVE-MARKER" in seen["joined"]


# -- budgets + resume gate -----------------------------------------------------------

class _UsageModel:
    is_mock = False
    model_name = "claude-sonnet-4-live"

    def __init__(self, usage=(1000, 500)):
        self.calls = 0
        self.usage = usage

    def bind_tools(self, tools):
        return self

    def _next(self, messages):
        joined = "\n".join(str(getattr(m, "content", "") or "") for m in messages)
        if "Summarize this prior agent history" in joined:
            return AIMessage(content="### Goals\n- compacted")
        self.calls += 1
        return AIMessage(content="", tool_calls=[{
            "name": "echo_tool", "id": f"c{self.calls}", "args": {"n": self.calls}}],
            usage_metadata={"input_tokens": self.usage[0], "output_tokens": self.usage[1],
                            "total_tokens": self.usage[0] + self.usage[1]})

    async def ainvoke(self, messages, config=None):
        return self._next(messages)

    async def astream(self, messages, config=None):
        yield self._next(messages)


def _echo(counter=None):
    def _f(n=0):
        if counter is not None:
            counter["n"] += 1
        return "ok"
    return StructuredTool.from_function(func=_f, name="echo_tool", description="echo")


@pytest.mark.asyncio
async def test_token_budget_stops_and_checkpoints(tmp_path, monkeypatch):
    from scopeforge_engine.checkpoints import load_checkpoint

    monkeypatch.setenv("SCOPEFORGE_MAX_TOKENS_PER_TURN", "3000")
    orch = _make_orch(tmp_path)
    rid = orch.session.ensure_run(mode="live", pipeline=orch.pipeline)
    fake = _UsageModel()
    state = {"messages": [HumanMessage(content="do echo work now please")],
             "findings": [], "run_id": rid}
    with (
        patch.object(orch.provider_mgr, "get_chat_model", return_value=fake),
        patch.object(orch.provider_mgr, "get_active_config", return_value=_cfg()),
    ):
        res = await orch._execute_react_agent_loop(
            agent_name="supervisor", system_prompt="You are ScopeForge test",
            tools=[_echo()], state=state, max_iterations=25)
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
    from scopeforge_engine.checkpoints import write_checkpoint
    from scopeforge_engine.execution_budget import ExecutionBudget, budget_allows_resume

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

    monkeypatch.setenv("SCOPEFORGE_MAX_TOKENS_PER_TURN", "20000")
    from scopeforge_engine.checkpoints import load_checkpoint

    allowed, _why = budget_allows_resume(load_checkpoint(orch.run_store, rid),
                                         ExecutionBudget.from_env())
    assert allowed is True
    proceeded = await orch.run("hello there friend", mode="live", run_id=rid, persist_run=True)
    assert proceeded.get("budget_blocked") is not True


# -- approval expiry/history (ported semantics re-verified) ---------------------------

def test_approval_expiry_and_history(tmp_path):
    from scopeforge_engine.middleware.approval import (
        ApprovalGateMiddleware, execute_permissions_command)
    from scopeforge_engine.policy import ApprovalLedger

    ledger = ApprovalLedger()
    ledger.grant("http.request:GET:https://x", "session", ttl_s=0.05)
    assert ledger.granted("http.request:GET:https://x", "session") is True
    time.sleep(0.08)
    assert ledger.granted("http.request:GET:https://x", "session") is False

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


# -- prompt caches + anthropic cache_control -------------------------------------------

def test_prompt_caches(tmp_path, monkeypatch):
    from scopeforge_engine.agents.graph import _format_tools_prompt_catalog
    from scopeforge_engine.skills.manager import SkillManager

    tools = [StructuredTool.from_function(func=lambda x=0: "ok", name="echo_tool", description="echo")]
    a = _format_tools_prompt_catalog(tools)
    b = _format_tools_prompt_catalog(tools)
    assert a == b and "echo_tool" in a

    mgr = SkillManager(skills_dir=tmp_path / "skills")
    s1 = mgr.get_prompt_instructions("subdomain recon")
    s2 = mgr.get_prompt_instructions("subdomain recon")
    assert s1 == s2 and s1

    orch = _make_orch(tmp_path)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "SCOPEFORGE.md").write_text("Rules v1 alpha", encoding="utf-8")
    r1 = orch._get_project_instructions()
    r2 = orch._get_project_instructions()
    assert r1 == r2 and "Rules v1" in r1
    (tmp_path / "SCOPEFORGE.md").write_text("Rules v2 beta longer content here", encoding="utf-8")
    r3 = orch._get_project_instructions()
    assert "Rules v2" in r3


def test_anthropic_cache_control_env_gated(monkeypatch):
    from scopeforge_engine.models.anthropic_compat import AnthropicCompatAdapter
    from scopeforge_engine.models.types import CanonicalRequest, Message, TextBlock

    adapter = AnthropicCompatAdapter()
    req = CanonicalRequest(model="claude-sonnet-4", messages=[
        Message(role="system", content=[TextBlock(text="SYS")]),
        Message(role="user", content=[TextBlock(text="hi")]),
    ])
    monkeypatch.delenv("SCOPEFORGE_PROMPT_CACHE", raising=False)
    body, _forced = adapter.build_body(req)
    assert body["system"] == "SYS"
    monkeypatch.setenv("SCOPEFORGE_PROMPT_CACHE", "1")
    body2, _forced2 = adapter.build_body(req)
    assert body2["system"] == [{"type": "text", "text": "SYS",
                                "cache_control": {"type": "ephemeral"}}]

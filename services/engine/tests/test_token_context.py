"""Phase 3 token-aware context: estimation, window fitting, budget
resolution, and loop integration (fake live model captures its prompt).
"""
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

from scopeforge_engine.context_manager import (
    estimate_message_tokens,
    fit_window,
    needs_compaction,
    resolve_context_budget,
    total_tokens,
)


def _msgs(n=60, size=800):
    out = [SystemMessage(content="You are ScopeForge. Security rules apply.")]
    out.append(HumanMessage(content="OBJECTIVE-MARKER original goal"))
    for i in range(n):
        out.append(HumanMessage(content=f"step {i} " + "x" * size))
    out.append(HumanMessage(content="LAST-MESSAGE tail"))
    return out


def test_estimate_scales_and_counts_tool_calls():
    small = HumanMessage(content="hi")
    big = HumanMessage(content="x" * 4000)
    assert estimate_message_tokens(big) > estimate_message_tokens(small) * 10
    tc = AIMessage(content="", tool_calls=[{"name": "echo_tool", "id": "1", "args": {"n": "y" * 400}}])
    assert estimate_message_tokens(tc) > estimate_message_tokens(small)


def test_fit_under_budget_unchanged():
    msgs = [SystemMessage(content="sys"), HumanMessage(content="goal")]
    out = fit_window(msgs, token_budget=24000, reserve_output_tokens=4000)
    assert [m.content for m in out] == [m.content for m in msgs]


def test_fit_preserves_system_objective_and_tail():
    msgs = _msgs()
    out = fit_window(msgs, token_budget=6000, reserve_output_tokens=1000)
    assert total_tokens(out) <= 5000
    contents = [str(m.content) for m in out]
    assert any("You are ScopeForge" in c for c in contents)          # system pinned
    assert any("OBJECTIVE-MARKER" in c for c in contents)             # objective pinned
    assert any("LAST-MESSAGE" in c for c in contents)                 # recent tail kept
    assert any("Context Summary" in c for c in contents)              # pruned middle digested
    assert len(out) < len(msgs)


def test_needs_compaction_threshold():
    msgs = _msgs(n=10, size=4000)  # ~2500 tok total
    assert needs_compaction(msgs, token_budget=24000, reserve_output_tokens=4000) is False
    assert needs_compaction(msgs, token_budget=3000, reserve_output_tokens=1000) is True


def test_resolve_budget_env_and_cfg(monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_CONTEXT_TOKENS", "9000")
    monkeypatch.setenv("SCOPEFORGE_RESERVED_OUTPUT_TOKENS", "1500")
    assert resolve_context_budget(None) == (9000, 1500)
    monkeypatch.delenv("SCOPEFORGE_CONTEXT_TOKENS")
    monkeypatch.delenv("SCOPEFORGE_RESERVED_OUTPUT_TOKENS")
    assert resolve_context_budget(SimpleNamespace(max_context=12345)) == (12345, 4000)
    assert resolve_context_budget(None) == (24000, 4000)


def _make_orch(tmp_path):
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


class _CaptureModel:
    is_mock = False
    model_name = "claude-sonnet-4-live"

    def __init__(self):
        self.seen_total = None
        self.seen_joined = ""

    def bind_tools(self, tools):
        return self

    async def astream(self, messages, config=None):
        self.seen_total = total_tokens(messages)
        self.seen_joined = "\n".join(str(getattr(m, "content", "") or "") for m in messages)
        yield AIMessage(content="Done.")

    async def ainvoke(self, messages, config=None):
        return AIMessage(content="Done.")


@pytest.mark.asyncio
async def test_loop_applies_token_window(tmp_path, monkeypatch):
    from scopeforge_engine.llm_providers.models import LLMConfig, ProviderType

    monkeypatch.setenv("SCOPEFORGE_CONTEXT_TOKENS", "6000")
    monkeypatch.setenv("SCOPEFORGE_RESERVED_OUTPUT_TOKENS", "1000")
    orch = _make_orch(tmp_path)
    fake = _CaptureModel()
    cfg = LLMConfig(name="live", provider=ProviderType.ANTHROPIC, model="claude-sonnet-4")
    history = [HumanMessage(content="OBJECTIVE-MARKER original goal")] + [
        HumanMessage(content=f"step {i} " + "x" * 800) for i in range(60)]
    state = {"messages": history, "findings": []}
    with (
        patch.object(orch.provider_mgr, "get_chat_model", return_value=fake),
        patch.object(orch.provider_mgr, "get_active_config", return_value=cfg),
    ):
        res = await orch._execute_react_agent_loop(
            agent_name="supervisor", system_prompt="You are ScopeForge test",
            tools=[], state=state, max_iterations=25)
    assert fake.seen_total is not None and fake.seen_total <= 5000
    assert "OBJECTIVE-MARKER" in fake.seen_joined
    assert "Done." in str(res["messages"][-1].content)

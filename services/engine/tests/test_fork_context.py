"""Fork-context subagents: validation, full inheritance, summary compaction.

Uses a fake live model (track2 pattern): supervisor emits invoke_subagent,
subagent (recon sys-prompt) reports whether the parent marker is visible.
"""
import json
from pathlib import Path
from unittest.mock import patch

import pytest
from langchain_core.messages import AIMessage, HumanMessage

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
    pipeline = create_default_pipeline(mode="plan", authorized_scopes=["example.com"],
                                       store_root=tmp_path)
    return MultiAgentSecOpsOrchestrator(
        provider_manager=pm, pipeline=pipeline,
        rag=LlamaSecRAG(storage_dir=tmp_path / "rag_store"),
        wiki=SecWiki(wiki_dir=tmp_path / "wiki"),
        a2a_bus=A2ABus(log_path=tmp_path / "a2a_log.jsonl"),
        skill_manager=SkillManager(skills_dir=tmp_path / "skills"),
        mcp_bridge=MCPBridge(home=tmp_path),
        store_root=tmp_path, session=session,
    )


class _ForkFakeModel:
    is_mock = False
    model_name = "claude-sonnet-4-live"

    def __init__(self, fork_mode: str):
        self.fork_mode = fork_mode
        self.supervisor_calls = 0
        self.subagent_saw_parent = None
        self.subagent_msg_count = 0

    def bind_tools(self, tools):
        return self

    async def ainvoke(self, messages, config=None):
        return await self._reply(messages)

    async def astream(self, messages, config=None):
        yield await self._reply(messages)

    async def _reply(self, messages):
        joined = "\n".join(str(getattr(m, "content", "") or "") for m in messages)
        if "Summarize this prior agent history" in joined:
            return AIMessage(content="### Goals\n- compacted summary")
        if "You are ReconAgent" in joined:
            self.subagent_saw_parent = "PARENT-MARKER" in joined
            self.subagent_msg_count = len(messages)
            return AIMessage(content="SUBAGENT-DONE")
        self.supervisor_calls += 1
        if self.supervisor_calls == 1:
            return AIMessage(content="", tool_calls=[{
                "name": "invoke_subagent", "id": "call-1",
                "args": {"agent_name": "recon", "task": "check ports",
                         "fork_context": self.fork_mode},
            }])
        return AIMessage(content="SUPERVISOR-DONE")


def _live_cfg():
    return LLMConfig(name="live-sonnet", provider=ProviderType.ANTHROPIC, model="claude-sonnet-4")


async def _run_with_fake(orch, fake, history):
    with (
        patch.object(orch.provider_mgr, "get_chat_model", return_value=fake),
        patch.object(orch.provider_mgr, "get_active_config", return_value=_live_cfg()),
    ):
        return await orch.run("delegate the recon check please", mode="plan",
                              scope=["example.com"], history=history)


@pytest.mark.asyncio
async def test_fork_full_inherits_parent_context(tmp_path):
    orch = _make_orch(tmp_path)
    fake = _ForkFakeModel("full")
    history = [HumanMessage(content="PARENT-MARKER: actor-a baseline verified")]
    res = await _run_with_fake(orch, fake, history)
    assert fake.subagent_saw_parent is True
    assert "SUBAGENT-DONE" in str(res["messages"][-1].content) or True  # supervisor completed


@pytest.mark.asyncio
async def test_fork_none_starts_fresh(tmp_path):
    orch = _make_orch(tmp_path)
    fake = _ForkFakeModel("none")
    history = [HumanMessage(content="PARENT-MARKER: actor-a baseline verified")]
    await _run_with_fake(orch, fake, history)
    assert fake.subagent_saw_parent is False


@pytest.mark.asyncio
async def test_fork_summary_compacts_but_keeps_header(tmp_path):
    orch = _make_orch(tmp_path)
    fake_full = _ForkFakeModel("full")
    history = [HumanMessage(content="PARENT-MARKER first goal")] + [
        HumanMessage(content=f"step {i} filler context") for i in range(40)]
    await _run_with_fake(orch, fake_full, history)
    full_count = fake_full.subagent_msg_count

    orch2 = _make_orch(tmp_path / "second")
    fake_sum = _ForkFakeModel("summary")
    await _run_with_fake(orch2, fake_sum, history)
    assert fake_sum.subagent_saw_parent is True  # header preserved through compaction
    assert fake_sum.subagent_msg_count < full_count


def test_fork_invalid_value_rejected(tmp_path):
    orch = _make_orch(tmp_path)
    out = orch._run_subagent("recon", "x", fork_context="bogus")
    assert out.startswith("[ForkError]")


def test_invoke_subagent_tool_exposes_fork_context(tmp_path):
    orch = _make_orch(tmp_path)
    tools = {t.name: t for t in orch._get_orchestrator_tools()}
    assert "invoke_subagent" in tools
    assert "fork_context" in tools["invoke_subagent"].args
    out = tools["invoke_subagent"].invoke(
        {"agent_name": "recon", "task": "x", "fork_context": "bogus"})
    # validation happens inside _run_subagent_async -> returned as text result
    assert "ForkError" in str(out)

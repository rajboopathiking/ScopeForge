"""Phase 4 checkpoint & recovery: v1 schema round-trip, version guard,
resume-skip (no replay of completed side-effecting calls), slice content.
"""
from pathlib import Path
from unittest.mock import patch

import pytest
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.tools import StructuredTool

from scopeforge_engine.checkpoints import load_checkpoint, write_checkpoint
from scopeforge_engine.llm_providers.models import LLMConfig, ProviderType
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


def test_checkpoint_roundtrip_and_legacy(tmp_path):
    session = HarnessSession(store_root=tmp_path)
    rid = session.ensure_run(mode="live")
    assert load_checkpoint(session.store, rid) is None  # legacy: no checkpoint key
    cp = write_checkpoint(session.store, rid, {"status": "running", "iteration_count": 7,
                                                "completed_call_hashes": ["abc"]})
    assert cp["checkpoint_version"] == 1
    loaded = load_checkpoint(session.store, rid)
    assert loaded["iteration_count"] == 7 and loaded["completed_call_hashes"] == ["abc"]
    # Existing run-state fields preserved (backward compatible merge).
    run = session.store.get_run(rid)
    assert run["run_id"] == rid and "mode" in run


def test_checkpoint_unknown_version_rejected(tmp_path):
    session = HarnessSession(store_root=tmp_path)
    rid = session.ensure_run(mode="live")
    session.store.update_run(rid, checkpoint={"checkpoint_version": 99, "status": "running"})
    assert load_checkpoint(session.store, rid) is None


class _EditFakeModel:
    is_mock = False
    model_name = "claude-sonnet-4-live"

    def __init__(self, calls_to_make):
        self.calls_to_make = calls_to_make
        self.made = 0
        self.seen_joined = ""

    def bind_tools(self, tools):
        return self

    def _next(self, messages):
        joined = "\n".join(str(getattr(m, "content", "") or "") for m in messages)
        if "Summarize this prior agent history" in joined:
            return AIMessage(content="### Goals\n- compacted")
        self.seen_joined = joined
        if self.made < self.calls_to_make:
            self.made += 1
            return AIMessage(content="", tool_calls=[{
                "name": "edit_file", "id": f"c{self.made}",
                "args": {"file_path": "x.py", "target_content": "a", "replacement_content": "b", "n": self.made},
            }])
        return AIMessage(content="All done.")

    async def ainvoke(self, messages, config=None):
        return self._next(messages)

    async def astream(self, messages, config=None):
        yield self._next(messages)


def _cfg():
    return LLMConfig(name="live", provider=ProviderType.ANTHROPIC, model="claude-sonnet-4")


@pytest.mark.asyncio
async def test_resume_skips_completed_side_effecting_call(tmp_path):
    orch = _make_orch(tmp_path)
    rid = orch.session.ensure_run(mode="live", pipeline=orch.pipeline)
    counter = {"n": 0}

    def _edit(file_path="", target_content="", replacement_content="", n=0):
        counter["n"] += 1
        return "edited-ok"

    stub = StructuredTool.from_function(func=_edit, name="edit_file", description="edit stub")

    async def run_once(fake):
        state = {"messages": [HumanMessage(content="edit the file please now")],
                 "findings": [], "run_id": rid}
        with (
            patch.object(orch.provider_mgr, "get_chat_model", return_value=fake),
            patch.object(orch.provider_mgr, "get_active_config", return_value=_cfg()),
        ):
            return await orch._execute_react_agent_loop(
                agent_name="supervisor", system_prompt="You are ScopeForge test",
                tools=[stub], state=state, max_iterations=25)

    fake1 = _EditFakeModel(calls_to_make=1)
    await run_once(fake1)
    assert counter["n"] == 1

    cp = load_checkpoint(orch.run_store, rid)
    assert cp is not None and len(cp["completed_call_hashes"]) == 1
    assert cp["status"] == "completed"

    # Second segment re-emits the identical call: must be skipped, not replayed.
    fake2 = _EditFakeModel(calls_to_make=1)
    await run_once(fake2)
    assert counter["n"] == 1, "completed side-effecting call must not replay after resume"
    assert "resume-skip" in fake2.seen_joined


@pytest.mark.asyncio
async def test_slice_checkpoints_carry_completed_hashes(tmp_path):
    orch = _make_orch(tmp_path)
    rid = orch.session.ensure_run(mode="live", pipeline=orch.pipeline)
    counter = {"n": 0}

    def _edit(file_path="", target_content="", replacement_content="", n=0):
        counter["n"] += 1
        return "edited-ok"

    stub = StructuredTool.from_function(func=_edit, name="edit_file", description="edit stub")
    fake = _EditFakeModel(calls_to_make=7)
    state = {"messages": [HumanMessage(content="edit the file please now")],
             "findings": [], "run_id": rid}
    with (
        patch.object(orch.provider_mgr, "get_chat_model", return_value=fake),
        patch.object(orch.provider_mgr, "get_active_config", return_value=_cfg()),
    ):
        await orch._execute_react_agent_loop(
            agent_name="supervisor", system_prompt="You are ScopeForge test",
            tools=[stub], state=state, max_iterations=5)
    assert counter["n"] == 7
    cp = load_checkpoint(orch.run_store, rid)
    assert cp is not None
    assert len(cp["completed_call_hashes"]) == 7
    assert cp["status"] == "completed"
    assert cp["iteration_count"] >= 7

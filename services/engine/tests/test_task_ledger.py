"""v1.2.1: persistent task ledger, fork-sync refresh + ledger inheritance,
prompt caching. Offline (fake live model, tmp stores).
"""
import json
from pathlib import Path
from unittest.mock import patch

import pytest
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.tools import StructuredTool

from scopeforge_engine.llm_providers.models import LLMConfig, ProviderType
from scopeforge_engine.session import HarnessSession
from scopeforge_engine.task_ledger import (
    LedgerError, apply_operation, get_task, load_ledger, render_ledger_for_prompt)


def _store(tmp_path):
    s = HarnessSession(store_root=tmp_path)
    rid = s.ensure_run(mode="plan")
    return s, rid


def test_ledger_lifecycle_and_evidence_gate(tmp_path):
    s, rid = _store(tmp_path)
    t = apply_operation(s.store, rid, "create", goal="Audit the API")
    tid = t["task_id"]
    assert t["status"] == "active" and t["steps"] == []
    t = apply_operation(s.store, rid, "add_step", task_id=tid, title="Map endpoints")
    sid = t["steps"][0]["id"]
    t = apply_operation(s.store, rid, "add_step", task_id=tid, title="Verify IDOR")
    # Completion without evidence is rejected by deterministic validation.
    with pytest.raises(LedgerError, match="evidence"):
        apply_operation(s.store, rid, "complete", task_id=tid, step_id=sid)
    t = apply_operation(s.store, rid, "start", task_id=tid, step_id=sid)
    assert t["steps"][0]["status"] == "in_progress"
    t = apply_operation(s.store, rid, "complete", task_id=tid, step_id=sid, evidence_ref="E-101")
    assert t["steps"][0]["status"] == "completed"
    assert t["steps"][0]["evidence_refs"] == ["E-101"]
    # Completed is terminal.
    with pytest.raises(LedgerError):
        apply_operation(s.store, rid, "start", task_id=tid, step_id=sid)
    t = apply_operation(s.store, rid, "record_finding", task_id=tid, evidence_ref="E-102")
    assert t["findings"] == ["E-102"]
    # Pause/resume + complete_task guards in-progress steps.
    t = apply_operation(s.store, rid, "pause", task_id=tid)
    assert t["status"] == "paused"
    t = apply_operation(s.store, rid, "resume", task_id=tid)
    sid2 = t["steps"][1]["id"]
    apply_operation(s.store, rid, "start", task_id=tid, step_id=sid2)
    with pytest.raises(LedgerError, match="in-progress"):
        apply_operation(s.store, rid, "complete_task", task_id=tid)
    apply_operation(s.store, rid, "complete", task_id=tid, step_id=sid2, evidence_ref="E-103")
    t = apply_operation(s.store, rid, "complete_task", task_id=tid)
    assert t["status"] == "completed"


def test_ledger_survives_restart(tmp_path):
    s, rid = _store(tmp_path)
    t = apply_operation(s.store, rid, "create", goal="Persist me")
    apply_operation(s.store, rid, "add_step", task_id=t["task_id"], title="step one")
    # Fresh session object over same store: projection replays from events.
    s2 = HarnessSession(store_root=tmp_path)
    loaded = load_ledger(s2.store, rid)
    assert t["task_id"] in loaded
    assert loaded[t["task_id"]]["goal"] == "Persist me"
    assert loaded[t["task_id"]]["steps"][0]["title"] == "step one"
    rendered = render_ledger_for_prompt(loaded[t["task_id"]])
    assert "Persist me" in rendered and "step one" in rendered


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


def test_todo_tools_and_summary_injection(tmp_path):
    orch = _make_orch(tmp_path)
    tools = {t.name: t for t in orch._get_orchestrator_tools()}
    assert "todo_write" in tools and "todo_read" in tools
    rid = orch.session.ensure_run(mode="plan", pipeline=orch.pipeline)
    out = json.loads(tools["todo_write"].invoke(
        {"operation": "create", "goal": "Ship the audit"}))
    assert out["ok"] is True and out["task"]["goal"] == "Ship the audit"
    read = json.loads(tools["todo_read"].invoke({}))
    assert read["task"]["goal"] == "Ship the audit"
    summary = orch._engagement_state_summary({})
    assert "Task [" in summary and "Ship the audit" in summary


class _ForkFakeModel:
    is_mock = False
    model_name = "claude-sonnet-4-live"

    def __init__(self):
        self.saw_ledger = False
        self.saw_parent = False

    def bind_tools(self, tools):
        return self

    async def _reply(self, messages):
        joined = "\n".join(str(getattr(m, "content", "") or "") for m in messages)
        if "You are ReconAgent" in joined:
            self.saw_ledger = "Inherited task ledger" in joined and "LEDGER-GOAL-MARKER" in joined
            self.saw_parent = "PARENT-MARKER" in joined
            return AIMessage(content="SUBAGENT-DONE")
        return AIMessage(content="done")

    async def ainvoke(self, messages, config=None):
        return await self._reply(messages)

    async def astream(self, messages, config=None):
        yield await self._reply(messages)


@pytest.mark.asyncio
async def test_fork_inherits_ledger_from_snapshot(tmp_path):
    orch = _make_orch(tmp_path)
    rid = orch.session.ensure_run(mode="plan", pipeline=orch.pipeline)
    t = apply_operation(orch.run_store, rid, "create", goal="LEDGER-GOAL-MARKER audit")
    orch._fork_snapshot = {
        "messages": [HumanMessage(content="PARENT-MARKER context")],
        "findings": [],
        "task_ledger": render_ledger_for_prompt(t),
    }
    fake = _ForkFakeModel()
    cfg = LLMConfig(name="live", provider=ProviderType.ANTHROPIC, model="claude-sonnet-4")
    with (
        patch.object(orch.provider_mgr, "get_chat_model", return_value=fake),
        patch.object(orch.provider_mgr, "get_active_config", return_value=cfg),
    ):
        out = await orch._run_subagent_async("recon", "check ports", fork_context="full")
    assert "SUBAGENT-DONE" in out
    assert fake.saw_parent is True
    assert fake.saw_ledger is True


@pytest.mark.asyncio
async def test_fork_snapshot_refreshed_after_tool_execution(tmp_path):
    orch = _make_orch(tmp_path)
    rid = orch.session.ensure_run(mode="plan", pipeline=orch.pipeline)
    counter = {"n": 0}

    def _echo(text=""):
        counter["n"] += 1
        return "echo-result"

    stub = StructuredTool.from_function(func=_echo, name="echo_tool", description="echo")

    class _OneCallModel:
        is_mock = False
        model_name = "claude-sonnet-4-live"

        def __init__(self):
            self.calls = 0

        def bind_tools(self, tools):
            return self

        async def _reply(self, messages):
            self.calls += 1
            if self.calls == 1:
                return AIMessage(content="", tool_calls=[{
                    "name": "echo_tool", "id": "c1", "args": {"text": "hi"}}])
            return AIMessage(content="DONE")

        async def ainvoke(self, messages, config=None):
            return await self._reply(messages)

        async def astream(self, messages, config=None):
            yield await self._reply(messages)

    fake = _OneCallModel()
    cfg = LLMConfig(name="live", provider=ProviderType.ANTHROPIC, model="claude-sonnet-4")
    state = {"messages": [HumanMessage(content="PARENT-MARKER start")], "findings": [], "run_id": rid}
    with (
        patch.object(orch.provider_mgr, "get_chat_model", return_value=fake),
        patch.object(orch.provider_mgr, "get_active_config", return_value=cfg),
    ):
        await orch._execute_react_agent_loop(
            agent_name="supervisor", system_prompt="You are ScopeForge test",
            tools=[stub], state=state, max_iterations=25)
    assert counter["n"] == 1
    snap_msgs = orch._fork_snapshot.get("messages", [])
    assert any(isinstance(m, ToolMessage) and "echo-result" in str(m.content) for m in snap_msgs), \
        "fork snapshot must refresh mid-loop with tool outcomes, not stay at loop entry"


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


def test_prompt_overhead_report():
    from langchain_core.messages import SystemMessage

    from scopeforge_engine.context_manager import prompt_overhead_report

    msgs = [SystemMessage(content="s" * 400), HumanMessage(content="goal")]
    rep = prompt_overhead_report(msgs)
    assert rep["system_tokens"] > 0 and rep["total_tokens"] >= rep["system_tokens"]
    assert rep["message_count"] == 2

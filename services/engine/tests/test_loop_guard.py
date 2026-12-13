"""Step 2 (long-running): repeated-tool-call loop guard.

Warn once after 3 identical (tool + canonical args) calls; block the 6th
identical MUTATING call without executing it and stop the turn. Read-only
repeats (polling) warn but never stop; distinct arguments never trigger.
"""
import pytest
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.tools import StructuredTool

from scopeforge_engine.agents.graph import MultiAgentSecOpsOrchestrator
from scopeforge_engine.agents.state import AgentState

WARNING_MARKER = "Loop guard warning"


class GuardAwareModel:
    """Scripted model recording whether loop-guard warnings reached it."""

    def __init__(self, emit):
        self._emit = emit
        self.llm_calls = 0
        self.max_warnings_seen = 0

    def bind_tools(self, tools):
        return self

    async def astream(self, messages):
        self.llm_calls += 1
        warnings = sum(1 for m in messages if WARNING_MARKER in str(getattr(m, "content", "")))
        self.max_warnings_seen = max(self.max_warnings_seen, warnings)
        yield AIMessage(content=self._emit(self.llm_calls))

    async def ainvoke(self, messages):
        return AIMessage(content="compacted summary")


def _orchestrator(tool, executed: list):
    orch = MultiAgentSecOpsOrchestrator()
    orch.set_mode("live")
    gate = orch.pipeline.get_middleware("ApprovalGateMiddleware")
    if gate is not None:
        gate.set_permission_mode("accept-edits")  # let dummy edit_file execute
    return orch


async def _run(orch, model, tool):
    orch.provider_mgr.get_chat_model = lambda: model
    orch.provider_mgr.get_active_config = lambda: type(
        "C", (), {"provider": "mock", "model": "mock-guard", "name": "mock", "api_base": ""}
    )()
    state = AgentState(
        messages=[HumanMessage(content="run the sixty step verification task")],
        active_agent="supervisor",
        next_step="supervisor",
        scope=[],
        findings=[],
        a2a_log=[],
        max_iterations=25,
    )
    return await orch._execute_react_agent_loop(
        agent_name="supervisor",
        system_prompt="You are supervisor.",
        tools=[tool],
        state=state,
        max_iterations=25,
    )


@pytest.mark.asyncio
async def test_identical_mutating_calls_warn_then_stop_at_sixth(monkeypatch):
    monkeypatch.delenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", raising=False)
    executed: list[str] = []

    def _edit(target_content: str = "", replacement_content: str = "", file_path: str = "x") -> str:
        executed.append(replacement_content)
        return "edited"

    tool = StructuredTool.from_function(func=_edit, name="edit_file", description="dummy edit")
    orch = _orchestrator(tool, executed)
    model = GuardAwareModel(
        lambda n: '<tool_call>edit_file(target_content="a", replacement_content="b")</tool_call>'
    )

    stream_events: list[str] = []
    from scopeforge_engine.agents.graph import _stream_callback_var

    token = _stream_callback_var.set(lambda _agent, chunk: stream_events.append(chunk))
    try:
        result = await _run(orch, model, tool)
    finally:
        _stream_callback_var.reset(token)

    # Blocked call still emits a tool_result event (audit trail completeness).
    assert any('"tool_result"' in c and "was NOT executed" in c for c in stream_events)
    assert executed == ["b"] * 5  # 6th identical mutating call blocked, not executed
    assert model.max_warnings_seen >= 1  # warned at 3 before stopping
    assert "Stopped by loop guard" in str(result["messages"][-1].content)
    assert result["token_usage"]["loop_guard_stopped"] == 1
    assert result["token_usage"]["iterations"] == 6


@pytest.mark.asyncio
async def test_identical_discovery_calls_stop_at_sixth(monkeypatch):
    """Discovery loops (run_0008: list_mcp_servers x10) stop like mutating calls."""
    monkeypatch.delenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", raising=False)
    executed: list[int] = []

    def _list() -> str:
        executed.append(1)
        return '{"servers": []}'

    tool = StructuredTool.from_function(func=_list, name="list_mcp_servers", description="dummy list")
    orch = _orchestrator(tool, executed)
    model = GuardAwareModel(lambda n: "<tool_call>list_mcp_servers</tool_call>")

    result = await _run(orch, model, tool)

    # v1.5.4 read-cache: identical calls execute once (reused); the loop
    # guard still stops the turn at the 6th identical call.
    assert len(executed) == 1
    assert "Stopped by loop guard" in str(result["messages"][-1].content)
    assert result["token_usage"]["loop_guard_stopped"] == 1


@pytest.mark.asyncio
async def test_identical_readonly_polling_warns_but_never_stops(monkeypatch, tmp_path):
    monkeypatch.delenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", raising=False)
    executed: list[str] = []
    target = tmp_path / "x.txt"
    target.write_text("file body")

    def _view(file_path: str = "") -> str:
        executed.append(file_path)
        return "file body"

    tool = StructuredTool.from_function(func=_view, name="view_file", description="dummy view")
    orch = _orchestrator(tool, executed)
    model = GuardAwareModel(
        lambda n: f'<tool_call>view_file(file_path="{target}")</tool_call>'
        if n <= 10
        else "Done after polling."
    )

    result = await _run(orch, model, tool)

    # Fingerprint read-cache: first call executes, unchanged repeats hit cache.
    assert executed == [str(target)]
    assert model.max_warnings_seen >= 1  # warned at 3...
    assert "Done after polling." in str(result["messages"][-1].content)  # ...but never stopped
    assert result["token_usage"]["loop_guard_stopped"] == 0


@pytest.mark.asyncio
async def test_distinct_mutating_arguments_never_trigger_guard(monkeypatch):
    monkeypatch.delenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", raising=False)
    executed: list[str] = []

    def _edit(target_content: str = "", replacement_content: str = "", file_path: str = "x") -> str:
        executed.append(replacement_content)
        return "edited"

    tool = StructuredTool.from_function(func=_edit, name="edit_file", description="dummy edit")
    orch = _orchestrator(tool, executed)
    model = GuardAwareModel(
        lambda n: f'<tool_call>edit_file(target_content="a", replacement_content="v{n}")</tool_call>'
        if n <= 8
        else "Done after distinct edits."
    )

    result = await _run(orch, model, tool)

    assert executed == [f"v{n}" for n in range(1, 9)]
    assert model.max_warnings_seen == 0
    assert "Done after distinct edits." in str(result["messages"][-1].content)
    assert result["token_usage"]["loop_guard_stopped"] == 0


def test_loop_guard_key_normalizes_volatile_ids():
    from scopeforge_engine.agents.graph import _loop_guard_key

    a = _loop_guard_key("bash_background_kill", {"task_id": "bg_1eaec45d11"})
    b = _loop_guard_key("bash_background_kill", {"task_id": "bg_9f8e7d6c5b"})
    assert a == b

    c = _loop_guard_key("bash_cli", {"command": "curl -s http://127.0.0.1:3100/; cat .scopeforge/bg_tasks/bg_1eaec45d11.log"})
    d = _loop_guard_key("bash_cli", {"command": "curl -s http://127.0.0.1:3100/; cat .scopeforge/bg_tasks/bg_9f8e7d6c5b.log"})
    assert c == d

    # Genuinely different commands still differ.
    e = _loop_guard_key("bash_cli", {"command": "curl -s http://127.0.0.1:3100/api/notes"})
    assert c != e


@pytest.mark.asyncio
async def test_guard_counts_persist_across_turns_same_run(monkeypatch):
    """start→verify→kill cycles distributed across 'continue' turns still stop.

    run_0008: each turn reset the guard, so the same cycle repeated forever.
    Counts now persist per run until the tool result changes.
    """
    monkeypatch.delenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", raising=False)
    executed: list[str] = []

    def _kill(task_id: str = "") -> str:
        executed.append(task_id)
        return "killed"

    tool = StructuredTool.from_function(func=_kill, name="bash_background_kill", description="dummy kill")
    orch = _orchestrator(tool, executed)

    # Turn 1: three equivalent cycles (fresh task ids each time).
    model1 = GuardAwareModel(
        lambda n: f'<tool_call>bash_background_kill(task_id="bg_{n:08x}")</tool_call>'
        if n <= 3 else "Turn done.")
    await _run(orch, model1, tool)
    assert len(executed) == 3
    assert orch._guard_state  # counts persisted on the orchestrator

    # Turn 2 ("continue", same run): 4th and 5th execute, 6th equivalent
    # call is blocked and the turn stops.
    model2 = GuardAwareModel(
        lambda n: f'<tool_call>bash_background_kill(task_id="bg_{n + 100:08x}")</tool_call>')
    result = await _run(orch, model2, tool)
    assert len(executed) == 5  # only two more executions across the boundary
    assert "Stopped by loop guard" in str(result["messages"][-1].content)
    assert result["token_usage"]["loop_guard_stopped"] == 1


@pytest.mark.asyncio
async def test_background_lifecycle_cycle_stops_at_sixth(monkeypatch):
    """run_0008 transcript loop: start→curl→kill repeated with fresh task
    ids evaded the guard. Normalized keys + lifecycle classification must
    stop the turn at the 6th equivalent call."""
    monkeypatch.delenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", raising=False)
    executed: list[str] = []

    def _kill(task_id: str = "") -> str:
        executed.append(task_id)
        return "killed"

    tool = StructuredTool.from_function(func=_kill, name="bash_background_kill", description="dummy kill")
    orch = _orchestrator(tool, executed)
    model = GuardAwareModel(
        lambda n: f'<tool_call>bash_background_kill(task_id="bg_{n:08x}")</tool_call>'
    )

    result = await _run(orch, model, tool)

    assert len(executed) == 5  # 6th equivalent kill blocked, not executed
    assert "Stopped by loop guard" in str(result["messages"][-1].content)
    assert result["token_usage"]["loop_guard_stopped"] == 1

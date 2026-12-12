"""Step 3 (long-running): minimal slice-boundary checkpoint in RunStore.

Observational only: at each slice boundary the loop writes one additive
``slice_checkpoint`` key into ``run-state.json`` via the existing
``RunStore.update_run``. No replay/recovery. Legacy runs restore with
``slice_checkpoint is None``; checkpoint write failures never break a turn.
"""
import pytest
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.tools import StructuredTool

from scopeforge_engine.agents.graph import MultiAgentSecOpsOrchestrator
from scopeforge_engine.agents.state import AgentState


class ScriptedModel:
    def __init__(self, tool_rounds: int, call=None):
        self.tool_rounds = tool_rounds
        self.llm_calls = 0
        self._call = call or (lambda n: f'<tool_call>dummy_step(n={n})</tool_call>')

    def bind_tools(self, tools):
        return self

    async def astream(self, messages):
        self.llm_calls += 1
        if self.llm_calls <= self.tool_rounds:
            yield AIMessage(content=self._call(self.llm_calls))
        else:
            yield AIMessage(content="Done after all steps.")

    async def ainvoke(self, messages):
        return AIMessage(content="compacted summary")


def _setup(tmp_path, executed):
    orch = MultiAgentSecOpsOrchestrator(store_root=tmp_path / "home")
    orch.set_mode("live")

    def _dummy_step(n: int = 0) -> str:
        executed.append(n)
        return f'{{"step": {n}, "status": "done"}}'

    tool = StructuredTool.from_function(func=_dummy_step, name="dummy_step", description="Record one step")
    run_id = orch.run_store.create_run(mode="live")["run_id"]
    return orch, tool, run_id


def _state(run_id: str) -> AgentState:
    return AgentState(
        messages=[HumanMessage(content="run the sixty step verification task")],
        active_agent="supervisor",
        next_step="supervisor",
        scope=[],
        findings=[],
        a2a_log=[],
        max_iterations=5,
        run_id=run_id,
    )


def _wire_model(orch, model):
    orch.provider_mgr.get_chat_model = lambda: model
    orch.provider_mgr.get_active_config = lambda: type(
        "C", (), {"provider": "mock", "model": "mock-steps", "name": "mock", "api_base": ""}
    )()


@pytest.mark.asyncio
async def test_slice_boundary_writes_checkpoint_to_runstore(tmp_path, monkeypatch):
    monkeypatch.delenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", raising=False)
    executed: list[int] = []
    orch, tool, run_id = _setup(tmp_path, executed)
    _wire_model(orch, ScriptedModel(tool_rounds=12))

    result = await orch._execute_react_agent_loop(
        agent_name="supervisor",
        system_prompt="You are supervisor.",
        tools=[tool],
        state=_state(run_id),
        max_iterations=5,
    )

    assert executed == list(range(1, 13))
    assert "Done after all steps." in str(result["messages"][-1].content)
    stored = orch.run_store.get_run(run_id)
    checkpoint = stored["slice_checkpoint"]
    assert checkpoint["schema"] == 1
    # Turn-end write overwrites the last boundary (10) with the exact stop (12).
    assert checkpoint["iteration"] == 12
    assert checkpoint["slices_completed"] == 2
    assert checkpoint["slice_size"] == 5
    assert checkpoint["ceiling"] == 200
    assert checkpoint["executed_tool_calls"] == 12
    assert checkpoint["saved_at"]


@pytest.mark.asyncio
async def test_checkpoint_failure_never_breaks_turn(tmp_path, monkeypatch):
    monkeypatch.delenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", raising=False)
    executed: list[int] = []
    orch, tool, run_id = _setup(tmp_path, executed)
    _wire_model(orch, ScriptedModel(tool_rounds=7))

    def _boom(*args, **kwargs):
        raise RuntimeError("store unavailable")

    orch.run_store.update_run = _boom  # type: ignore[method-assign]

    result = await orch._execute_react_agent_loop(
        agent_name="supervisor",
        system_prompt="You are supervisor.",
        tools=[tool],
        state=_state(run_id),
        max_iterations=5,
    )

    assert executed == list(range(1, 8))  # crossed a boundary; turn unaffected
    assert "Done after all steps." in str(result["messages"][-1].content)


def test_legacy_run_restores_without_checkpoint_and_summary_line(tmp_path):
    orch, _tool, run_id = _setup(tmp_path, [])

    restored = orch.session.restore_session_state(run_id)
    assert restored["slice_checkpoint"] is None

    state = _state(run_id)
    assert "Last Slice Checkpoint" not in orch._engagement_state_summary(state)

    orch.run_store.update_run(run_id, slice_checkpoint={
        "schema": 1, "saved_at": "2026-01-01T00:00:00Z", "iteration": 25,
        "slices_completed": 1, "slice_size": 25, "ceiling": 200, "executed_tool_calls": 25,
    })
    restored = orch.session.restore_session_state(run_id)
    assert restored["slice_checkpoint"]["iteration"] == 25
    assert "iteration 25/200" in orch._engagement_state_summary(state)


@pytest.mark.asyncio
async def test_loop_guard_stop_writes_stop_exact_checkpoint(tmp_path, monkeypatch):
    """Loop-guard stop before any boundary still records the exact stop iteration."""
    monkeypatch.delenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", raising=False)
    executed: list[str] = []

    def _edit(target_content: str = "", replacement_content: str = "", file_path: str = "x") -> str:
        executed.append(replacement_content)
        return "edited"

    orch = MultiAgentSecOpsOrchestrator(store_root=tmp_path / "home")
    orch.set_mode("live")
    gate = orch.pipeline.get_middleware("ApprovalGateMiddleware")
    if gate is not None:
        gate.set_permission_mode("accept-edits")
    tool = StructuredTool.from_function(func=_edit, name="edit_file", description="dummy edit")
    run_id = orch.run_store.create_run(mode="live")["run_id"]
    _wire_model(orch, ScriptedModel(
        tool_rounds=99,
        call=lambda n: '<tool_call>edit_file(target_content="a", replacement_content="b")</tool_call>',
    ))

    result = await orch._execute_react_agent_loop(
        agent_name="supervisor",
        system_prompt="You are supervisor.",
        tools=[tool],
        state=_state(run_id),
        max_iterations=25,
    )

    assert executed == ["b"] * 5  # 6th identical mutating call blocked by loop guard
    assert "Stopped by loop guard" in str(result["messages"][-1].content)
    checkpoint = orch.run_store.get_run(run_id)["slice_checkpoint"]
    assert checkpoint["iteration"] == 6  # exact stop, not a stale earlier boundary
    assert checkpoint["slices_completed"] == 0

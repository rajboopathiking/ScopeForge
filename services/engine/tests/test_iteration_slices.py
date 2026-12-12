"""Step 1 (long-running): iteration slices + configurable per-turn ceiling.

Deterministic scripted-model tests: the model emits one distinct tool call
per round for ``tool_rounds`` rounds, then a final text answer. Verifies
continuation beyond one 25-iteration slice, the legacy kill-switch
(``SCOPEFORGE_MAX_ITERATIONS_PER_TURN=25``), and the 200 default ceiling.
"""
import pytest
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.tools import StructuredTool

from scopeforge_engine.agents.graph import MultiAgentSecOpsOrchestrator, _resolve_turn_ceiling
from scopeforge_engine.agents.state import AgentState

SLICE_NOTE = "iteration slice complete"


class ScriptedModel:
    """Stateful mock: distinct dummy_step(n) call per round, then final text."""

    def __init__(self, tool_rounds: int):
        self.tool_rounds = tool_rounds
        self.llm_calls = 0
        self.max_slice_notes_seen = 0

    def bind_tools(self, tools):
        return self

    async def astream(self, messages):
        self.llm_calls += 1
        notes = sum(1 for m in messages if SLICE_NOTE in str(getattr(m, "content", "")))
        self.max_slice_notes_seen = max(self.max_slice_notes_seen, notes)
        if self.llm_calls <= self.tool_rounds:
            yield AIMessage(content=f'<tool_call>dummy_step(n={self.llm_calls})</tool_call>')
        else:
            yield AIMessage(content="Done after all steps.")

    async def ainvoke(self, messages):
        # Compaction-summary path only; must not consume scripted rounds.
        return AIMessage(content="compacted summary")


def _build_orchestrator(executed: list[int]):
    orch = MultiAgentSecOpsOrchestrator()
    orch.set_mode("live")

    def _dummy_step(n: int = 0) -> str:
        executed.append(n)
        return f'{{"step": {n}, "status": "done"}}'

    tool = StructuredTool.from_function(func=_dummy_step, name="dummy_step", description="Record one step")
    return orch, tool


def _state() -> AgentState:
    return AgentState(
        messages=[HumanMessage(content="run the sixty step verification task")],
        active_agent="supervisor",
        next_step="supervisor",
        scope=[],
        findings=[],
        a2a_log=[],
        max_iterations=25,
    )


async def _run(model: ScriptedModel, executed: list[int], slice_size: int = 25):
    orch, tool = _build_orchestrator(executed)
    orch.provider_mgr.get_chat_model = lambda: model
    orch.provider_mgr.get_active_config = lambda: type(
        "C", (), {"provider": "mock", "model": "mock-steps", "name": "mock", "api_base": ""}
    )()
    return await orch._execute_react_agent_loop(
        agent_name="supervisor",
        system_prompt="You are supervisor.",
        tools=[tool],
        state=_state(),
        max_iterations=slice_size,
    )


def test_resolve_turn_ceiling_defaults_and_switch(monkeypatch):
    monkeypatch.delenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", raising=False)
    assert _resolve_turn_ceiling(25) == 200  # default ceiling
    assert _resolve_turn_ceiling(300) == 300  # never below one slice

    monkeypatch.setenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", "25")
    assert _resolve_turn_ceiling(25) == 25  # legacy single-slice behavior

    monkeypatch.setenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", "100")
    assert _resolve_turn_ceiling(25) == 100

    monkeypatch.setenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", "not-a-number")
    assert _resolve_turn_ceiling(25) == 25  # invalid -> legacy slice

    monkeypatch.setenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", "0")
    assert _resolve_turn_ceiling(25) == 25  # non-positive -> legacy slice


@pytest.mark.asyncio
async def test_continues_beyond_one_slice_30_iterations(monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", "200")
    executed: list[int] = []
    model = ScriptedModel(tool_rounds=30)
    result = await _run(model, executed, slice_size=25)

    assert executed == list(range(1, 31))  # all 30 steps executed, none dropped at boundary
    assert "Done after all steps." in str(result["messages"][-1].content)
    assert model.max_slice_notes_seen >= 1  # continuation note reached the model
    usage = result["token_usage"]
    assert usage["iterations"] == 30
    assert usage["slice_size"] == 25
    assert usage["slices"] == 2
    assert usage["ceiling"] == 200
    assert usage["ceiling_hit"] == 0


@pytest.mark.asyncio
async def test_legacy_mode_ceiling_25_stops_at_one_slice(monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", "25")
    executed: list[int] = []
    model = ScriptedModel(tool_rounds=60)  # would continue if allowed
    result = await _run(model, executed, slice_size=25)

    assert executed == list(range(1, 26))  # exactly one legacy slice
    usage = result["token_usage"]
    assert usage["iterations"] == 25
    assert usage["slices"] == 1
    assert usage["ceiling"] == 25
    assert usage["ceiling_hit"] == 1


@pytest.mark.asyncio
async def test_sixty_plus_iterations_complete_on_default_ceiling(monkeypatch):
    monkeypatch.delenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", raising=False)
    executed: list[int] = []
    model = ScriptedModel(tool_rounds=65)
    result = await _run(model, executed, slice_size=25)

    assert executed == list(range(1, 66))
    assert "Done after all steps." in str(result["messages"][-1].content)
    usage = result["token_usage"]
    assert usage["iterations"] == 65
    assert usage["slices"] == 3
    assert usage["ceiling"] == 200
    assert usage["ceiling_hit"] == 0

"""Step 4 (long-running): integration proof through the full supervisor path.

A single user turn submitted via ``MultiAgentSecOpsOrchestrator.run`` must
complete 65 tool iterations (3 slices of 25 under the default 200 ceiling)
without re-prompting, and leave a slice checkpoint in RunStore at the last
crossed boundary (iteration 50). Scripted model emits a distinct real
``view_file`` call per round (missing files return quickly), then finishes.
"""
import pytest
from langchain_core.messages import AIMessage

from scopeforge_engine.agents.graph import MultiAgentSecOpsOrchestrator

TOOL_ROUNDS = 65


class LongTaskModel:
    def __init__(self, tool_rounds: int = TOOL_ROUNDS):
        self.tool_rounds = tool_rounds
        self.llm_calls = 0

    def bind_tools(self, tools):
        return self

    async def astream(self, messages):
        self.llm_calls += 1
        if self.llm_calls <= self.tool_rounds:
            yield AIMessage(
                content=f'<tool_call>view_file(file_path="/tmp/sf_step_{self.llm_calls}.txt")</tool_call>'
            )
        else:
            yield AIMessage(content="Long task complete.")

    async def ainvoke(self, messages):
        return AIMessage(content="compacted summary")


@pytest.mark.asyncio
async def test_long_task_completes_beyond_25_without_reprompting(tmp_path, monkeypatch):
    monkeypatch.delenv("SCOPEFORGE_MAX_ITERATIONS_PER_TURN", raising=False)
    orch = MultiAgentSecOpsOrchestrator(store_root=tmp_path / "home")
    model = LongTaskModel()
    orch.provider_mgr.get_chat_model = lambda: model
    orch.provider_mgr.get_active_config = lambda: type(
        "C", (), {"provider": "mock", "model": "mock-long", "name": "mock", "api_base": ""}
    )()

    final_state = await orch.run(
        "complete the sixty five step verification exercise",
        mode="live",
        max_iterations=25,
    )

    assert "Long task complete." in str(final_state["messages"][-1].content)
    assert model.llm_calls >= TOOL_ROUNDS + 1  # one turn: 65 tool rounds + finish, no re-prompt
    usage = final_state["token_usage"]
    assert usage["iterations"] == TOOL_ROUNDS
    assert usage["slices"] == 3
    assert usage["ceiling"] == 200
    assert usage["ceiling_hit"] == 0
    assert usage["loop_guard_stopped"] == 0

    stored = orch.run_store.get_run(final_state["run_id"])
    # Turn-end write records the exact stop (boundaries at 25/50 protect kill -9).
    assert stored["slice_checkpoint"]["iteration"] == 65
    assert stored["slice_checkpoint"]["slices_completed"] == 2

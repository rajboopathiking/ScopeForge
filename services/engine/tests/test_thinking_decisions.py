"""Thinking-stream + decision-event visibility (v1.5.8).

The harness surfaces model reasoning (thinking) as a separate dim stream and
emits a machine-derived `decision` event (tools chosen + the model's own last
visible line as intent) before executing tool calls.
"""
import json

import pytest
from langchain_core.messages import AIMessage, AIMessageChunk, HumanMessage, ToolMessage
from langchain_core.tools import StructuredTool


def test_extract_chunk_reasoning_shapes():
    from scopeforge_engine.agents.graph import _extract_chunk_reasoning

    # OpenRouter/DeepSeek style (additional_kwargs)
    c1 = AIMessageChunk(content="", additional_kwargs={"reasoning_content": "plan A"})
    assert _extract_chunk_reasoning(c1) == "plan A"

    # response_metadata variant
    c2 = AIMessage(content="", response_metadata={"reasoning": "plan B"})
    assert _extract_chunk_reasoning(c2) == "plan B"

    # Anthropic extended-thinking content block
    c3 = AIMessage(content=[{"type": "thinking", "thinking": "plan C"}])
    assert _extract_chunk_reasoning(c3) == "plan C"

    # OpenRouter reasoning_details (text + summary parts)
    c4 = AIMessageChunk(content="", additional_kwargs={
        "reasoning_details": [
            {"type": "reasoning.text", "text": "plan D "},
            {"type": "reasoning.summary",
             "summary": [{"type": "summary.text", "text": "and E"}]},
        ]})
    assert _extract_chunk_reasoning(c4) == "plan D and E"

    # No reasoning exposed
    assert _extract_chunk_reasoning(AIMessageChunk(content="hello")) == ""


class _ReasoningModel:
    """Streams reasoning, then a tool call, then a final answer."""

    def bind_tools(self, tools):
        return self

    async def astream(self, messages):
        if not any(isinstance(m, ToolMessage) for m in messages):
            yield AIMessageChunk(content="", additional_kwargs={"reasoning_content": "I should inspect the file first. "})
            yield AIMessageChunk(content='<tool_call>view_file(file_path="/tmp/x")</tool_call>')
        else:
            yield AIMessageChunk(content="Inspected. Done.")


@pytest.mark.asyncio
async def test_thinking_stream_and_decision_event(tmp_path):
    from scopeforge_engine.agents.graph import MultiAgentSecOpsOrchestrator, _stream_callback_var
    from scopeforge_engine.agents.state import AgentState

    target = tmp_path / "x.txt"
    target.write_text("body")

    def _view(file_path: str = "") -> str:
        return "file body"

    tool = StructuredTool.from_function(func=_view, name="view_file", description="dummy view")

    orch = MultiAgentSecOpsOrchestrator()
    orch.provider_mgr.get_chat_model = lambda: _ReasoningModel()
    orch.provider_mgr.get_active_config = lambda: type(
        "C", (), {"provider": "mock", "model": "mock-reasoning", "name": "mock", "api_base": ""}
    )()

    thinking: list[str] = []
    events: list[dict] = []

    def _on_token(_agent, chunk):
        if isinstance(chunk, str) and chunk.startswith('{"__type__":'):
            try:
                events.append(json.loads(chunk))
            except Exception:
                pass

    tok = _stream_callback_var.set(_on_token)
    try:
        state = AgentState(
            messages=[HumanMessage(content="inspect the file")],
            active_agent="supervisor",
            scope=[],
            findings=[],
            a2a_log=[],
            max_iterations=5,
        )
        res = await orch._execute_react_agent_loop(
            agent_name="supervisor",
            system_prompt="You are supervisor.",
            tools=[tool],
            state=state,
            max_iterations=5,
            on_thinking=lambda _a, t: thinking.append(t),
        )
    finally:
        _stream_callback_var.reset(tok)

    assert "inspect the file first" in "".join(thinking)
    decisions = [e for e in events if e.get("__type__") == "decision"]
    assert decisions, "a decision event must precede tool execution"
    assert decisions[0]["tools"] == ["view_file"]
    assert "Inspected. Done." in str(res["messages"][-1].content)


def test_cli_thinking_toggle():
    from scopeforge_engine.cli import ScopeForgeCLI

    cli = ScopeForgeCLI()
    assert cli.show_thinking is True
    cli.handle_slash_command("/thinking off")
    assert cli.show_thinking is False
    cli.handle_slash_command("/thinking on")
    assert cli.show_thinking is True

"""Token-aware context compaction (1.6.0).

Replaces the every-iteration >24-message trigger: nothing compacts (and no
LLM summary call is made) until estimated prompt tokens exceed the budget
(default 32k, env-tunable) or a 96-message backstop trips. Over budget, the
tail is kept within ~60% of budget with header (system + goal) preserved
and AIMessage<->ToolMessage pairing intact. Explicit legacy
``max_messages`` callers keep the old message-count behavior.
"""
import pytest
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

from scopeforge_engine.agents.graph import (
    MultiAgentSecOpsOrchestrator,
    _estimate_message_tokens,
    _estimate_messages_tokens,
    _resolve_context_token_budget,
)


class CountingModel:
    def __init__(self, summary_text: str = "SUMMARY-TEXT"):
        self.ainvoke_calls = 0
        self._summary = summary_text

    async def ainvoke(self, messages):
        self.ainvoke_calls += 1
        return AIMessage(content=self._summary)


def _orch(tmp_path):
    return MultiAgentSecOpsOrchestrator(store_root=tmp_path / "home")


def _header():
    return [SystemMessage(content="system-prompt"), HumanMessage(content="original-goal")]


def _paired_history(pairs: int, content_chars: int = 600):
    msgs = list(_header())
    for i in range(pairs):
        msgs.append(AIMessage(
            content=f"step {i}",
            tool_calls=[{"id": f"call_{i}", "name": "dummy", "args": {"n": i}}],
        ))
        msgs.append(ToolMessage(content="x" * content_chars, tool_call_id=f"call_{i}", name="dummy"))
    return msgs


def _assert_pairing_valid(compacted):
    seen_calls: set[str] = set()
    for idx, m in enumerate(compacted):
        if isinstance(m, AIMessage) and getattr(m, "tool_calls", None):
            for tc in m.tool_calls:
                seen_calls.add(tc.get("id"))
        if isinstance(m, ToolMessage):
            assert m.tool_call_id in seen_calls, f"orphaned ToolMessage at {idx}: {m.tool_call_id}"


def test_estimator_counts_content_and_tool_args():
    small = HumanMessage(content="hi")
    big = HumanMessage(content="x" * 1200)
    assert _estimate_message_tokens(big) > _estimate_message_tokens(small) + 300

    plain = AIMessage(content="step")
    with_calls = AIMessage(
        content="step",
        tool_calls=[{"id": "c1", "name": "dummy", "args": {"blob": "y" * 600}}],
    )
    assert _estimate_message_tokens(with_calls) > _estimate_message_tokens(plain) + 150
    assert _estimate_messages_tokens([small, big]) == (
        _estimate_message_tokens(small) + _estimate_message_tokens(big)
    )


def test_resolve_context_token_budget_defaults_and_env(monkeypatch):
    monkeypatch.delenv("SCOPEFORGE_CONTEXT_TOKEN_BUDGET", raising=False)
    assert _resolve_context_token_budget() == 32000

    monkeypatch.setenv("SCOPEFORGE_CONTEXT_TOKEN_BUDGET", "8000")
    assert _resolve_context_token_budget() == 8000

    monkeypatch.setenv("SCOPEFORGE_CONTEXT_TOKEN_BUDGET", "not-a-number")
    assert _resolve_context_token_budget() == 32000  # invalid -> default

    monkeypatch.setenv("SCOPEFORGE_CONTEXT_TOKEN_BUDGET", "10")
    assert _resolve_context_token_budget() == 4000  # floor


@pytest.mark.asyncio
async def test_under_budget_many_small_messages_not_compacted_no_llm_call(tmp_path, monkeypatch):
    monkeypatch.delenv("SCOPEFORGE_CONTEXT_TOKEN_BUDGET", raising=False)
    orch = _orch(tmp_path)
    model = CountingModel()
    # 40+ small messages: old >24 trigger would compact (+LLM call) here.
    msgs = list(_header())
    for i in range(20):
        msgs.append(HumanMessage(content=f"step {i}"))
        msgs.append(AIMessage(content=f"done {i}"))
    assert _estimate_messages_tokens(msgs) < 32000

    result = await orch._compact_messages_with_llm(model, msgs, is_mock=False)

    assert result is msgs
    assert model.ainvoke_calls == 0


@pytest.mark.asyncio
async def test_over_budget_compacts_once_preserves_header_and_pairing(tmp_path):
    orch = _orch(tmp_path)
    model = CountingModel()
    msgs = _paired_history(pairs=30, content_chars=600)
    before = _estimate_messages_tokens(msgs)
    assert before > 2000

    compacted = await orch._compact_messages_with_llm(
        model, msgs, token_budget=2000, is_mock=False
    )

    assert model.ainvoke_calls == 1  # exactly one summary call for this compaction
    assert _estimate_messages_tokens(compacted) < before
    assert isinstance(compacted[0], SystemMessage)
    assert isinstance(compacted[1], HumanMessage)
    assert str(compacted[1].content) == "original-goal"
    assert any("SUMMARY-TEXT" in str(m.content) for m in compacted)
    assert not isinstance(compacted[3], ToolMessage)  # tail does not start orphaned
    _assert_pairing_valid(compacted)


@pytest.mark.asyncio
async def test_over_budget_mock_fallback_digest_without_llm_call(tmp_path):
    orch = _orch(tmp_path)
    model = CountingModel()
    msgs = _paired_history(pairs=30, content_chars=600)

    compacted = await orch._compact_messages_with_llm(
        model, msgs, token_budget=2000, is_mock=True
    )

    assert model.ainvoke_calls == 0
    assert len(compacted) < len(msgs)
    assert any("Context Compactor" in str(m.content) for m in compacted)
    _assert_pairing_valid(compacted)


@pytest.mark.asyncio
async def test_huge_fixed_header_alone_never_triggers_compaction(tmp_path):
    """Budget is a *history* allowance: a giant system prompt must not cause
    per-iteration compaction when history itself is small."""
    orch = _orch(tmp_path)
    model = CountingModel()
    msgs = [SystemMessage(content="s" * 200_000)]  # ~66k estimated tokens of fixed header
    for i in range(6):
        msgs.append(HumanMessage(content=f"step {i}"))
        msgs.append(AIMessage(content=f"done {i}"))

    result = await orch._compact_messages_with_llm(model, msgs, is_mock=False)

    assert result is msgs
    assert model.ainvoke_calls == 0


@pytest.mark.asyncio
async def test_explicit_legacy_max_messages_still_compacts_by_count(tmp_path):
    orch = _orch(tmp_path)
    model = CountingModel()
    msgs = list(_header())
    for i in range(14):
        msgs.append(HumanMessage(content=f"Step {i}"))
        msgs.append(AIMessage(content=f"Done step {i}"))

    compacted = await orch._compact_messages_with_llm(
        model, msgs, max_messages=10, is_mock=False
    )

    assert len(compacted) < len(msgs)
    assert any("SUMMARY-TEXT" in str(m.content) for m in compacted)

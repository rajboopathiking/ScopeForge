"""Token-aware context manager (Phase 3).

Replaces message-count windows (last-24 list slicing, count-based compaction)
with token-budgeted assembly:

- Estimate tokens per message with the same chars/4 heuristic the model
  adapters use (`models/types.py:estimate_tokens`) — never billed on, only
  used for window fitting.
- Priority retention: system/security prompt > original user objective >
  recent tail > deterministic digest of the pruned middle. Security
  instructions and the objective can never be compacted away.
- Budgets resolve from env (`SCOPEFORGE_CONTEXT_TOKENS`,
  `SCOPEFORGE_RESERVED_OUTPUT_TOKENS`) with sane defaults (24000/4000);
  per-model capacities can be passed explicitly by callers later.
"""
from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Tuple

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage, ToolMessage

DEFAULT_CONTEXT_TOKENS = 24000
DEFAULT_RESERVED_OUTPUT_TOKENS = 4000
COMPACTION_THRESHOLD = 0.75
_SUMMARY_RESERVE_TOKENS = 600


def estimate_message_tokens(msg: BaseMessage) -> int:
    """Heuristic token estimate for one LangChain message (chars/4)."""
    total = 4  # role/framing overhead
    content = getattr(msg, "content", "") or ""
    if isinstance(content, str):
        total += len(content)
    elif isinstance(content, list):
        for block in content:
            if isinstance(block, dict):
                total += len(str(block.get("text") or block.get("content") or ""))
            else:
                total += len(str(getattr(block, "text", "") or ""))
    tool_calls = getattr(msg, "tool_calls", None) or []
    if tool_calls:
        total += len(str(tool_calls))
    name = getattr(msg, "name", None)
    if name:
        total += len(str(name))
    return max(1, total // 4)


def total_tokens(messages: List[BaseMessage]) -> int:
    return sum(estimate_message_tokens(m) for m in messages)


def resolve_context_budget(cfg: Any = None) -> Tuple[int, int]:
    """(token_budget, reserved_output_tokens) from env → cfg → defaults."""
    def _env_int(name: str, default: int) -> int:
        try:
            return int(os.environ.get(name, "") or default)
        except (TypeError, ValueError):
            return default

    budget = _env_int("SCOPEFORGE_CONTEXT_TOKENS", 0)
    if budget <= 0:
        cfg_max = getattr(cfg, "max_context", None) or getattr(cfg, "context_length", None)
        try:
            budget = int(cfg_max) if cfg_max else 0
        except (TypeError, ValueError):
            budget = 0
    if budget <= 0:
        budget = DEFAULT_CONTEXT_TOKENS
    reserve = _env_int("SCOPEFORGE_RESERVED_OUTPUT_TOKENS", DEFAULT_RESERVED_OUTPUT_TOKENS)
    budget = max(4000, budget)
    reserve = max(0, min(reserve, budget - 1000))
    return budget, reserve


def _digest(pruned: List[BaseMessage], max_chars: int = 2400) -> str:
    """Deterministic digest of pruned messages (goals + recent tool results)."""
    goals: List[str] = []
    actions: List[str] = []
    for m in pruned:
        text = " ".join(str(getattr(m, "content", "") or "").splitlines()).strip()
        if not text:
            continue
        if isinstance(m, HumanMessage) and len(goals) < 3:
            goals.append(f"- {text[:200]}")
        elif isinstance(m, ToolMessage):
            actions.append(f"- {getattr(m, 'name', 'tool')}: {text[:140]}")
    parts = [f"[Context window: {len(pruned)} earlier message(s) compacted by token budget.]"]
    if goals:
        parts.append("Goals / user asks:\n" + "\n".join(goals))
    if actions:
        parts.append("Recent tool outcomes:\n" + "\n".join(actions[-8:]))
    digest = "\n".join(parts)
    return digest[:max_chars]


def fit_window(messages: List[BaseMessage], *, token_budget: int,
               reserve_output_tokens: int = DEFAULT_RESERVED_OUTPUT_TOKENS) -> List[BaseMessage]:
    """Fit `messages` (messages[0] = system) into the token budget.

    Retention priority: system prompt, first user objective, recent tail;
    pruned middle is replaced by one digest SystemMessage. Under-budget
    input is returned unchanged (same objects).
    """
    if not messages:
        return list(messages)
    avail = max(1000, int(token_budget) - int(reserve_output_tokens))
    if total_tokens(messages) <= avail:
        return list(messages)

    system = messages[0]
    used = estimate_message_tokens(system)
    rest = list(messages[1:])

    # Pin the original objective (first HumanMessage) if present.
    objective_idx = next((i for i, m in enumerate(rest) if isinstance(m, HumanMessage)), None)
    objective_tokens = estimate_message_tokens(rest[objective_idx]) if objective_idx is not None else 0

    summary_reserve = _SUMMARY_RESERVE_TOKENS
    tail_budget = avail - used - objective_tokens - summary_reserve
    tail_budget = max(0, tail_budget)

    tail: List[BaseMessage] = []
    tail_idx: List[int] = []
    acc = 0
    for i in range(len(rest) - 1, -1, -1):
        if objective_idx is not None and i == objective_idx:
            continue
        t = estimate_message_tokens(rest[i])
        if tail and acc + t > tail_budget:
            break
        tail.append(rest[i])
        tail_idx.append(i)
        acc += t
    tail.reverse()
    tail_idx.reverse()

    kept = set(tail_idx)
    if objective_idx is not None:
        kept.add(objective_idx)
    pruned = [m for i, m in enumerate(rest) if i not in kept]

    out: List[BaseMessage] = [system]
    if objective_idx is not None:
        out.append(rest[objective_idx])
    if pruned:
        digest = _digest(pruned)
        # Hard-cap the digest to the reserved summary budget.
        while digest and len(digest) // 4 > summary_reserve:
            digest = digest[: int(len(digest) * 0.8)]
        out.append(SystemMessage(content=f"[ScopeForge Context Summary]\n{digest}"))
    out.extend(tail)
    return out


def needs_compaction(messages: List[BaseMessage], *, token_budget: int,
                     reserve_output_tokens: int = DEFAULT_RESERVED_OUTPUT_TOKENS,
                     threshold: float = COMPACTION_THRESHOLD) -> bool:
    avail = max(1000, int(token_budget) - int(reserve_output_tokens))
    return total_tokens(messages) > avail * float(threshold)


def prompt_overhead_report(messages: List[BaseMessage]) -> Dict[str, Any]:
    """Baseline measurement: where prompt tokens go (system vs rest)."""
    sys_tokens = estimate_message_tokens(messages[0]) if messages else 0
    return {
        "total_tokens": total_tokens(messages),
        "system_tokens": sys_tokens,
        "message_count": len(messages),
        "avg_message_tokens": (total_tokens(messages) // len(messages)) if messages else 0,
    }

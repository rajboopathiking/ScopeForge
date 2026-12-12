"""Execution budgets (Phase 9 of the reliability plan).

Four independent per-turn ceilings for the agent loop, resolved from env:

- SCOPEFORGE_MAX_TOKENS_PER_TURN        LLM input+output tokens (provider usage)
- SCOPEFORGE_MAX_TURN_SECONDS           wall-clock seconds for one turn
- SCOPEFORGE_MAX_TOOL_CALLS_PER_TURN    executed tool calls
- SCOPEFORGE_MAX_COST_USD_PER_TURN      estimated USD (needs price envs below)
- SCOPEFORGE_PRICE_INPUT_PER_MTOK / SCOPEFORGE_PRICE_OUTPUT_PER_MTOK

0/unset = unlimited for that dimension. On exhaustion the loop stops
scheduling new work, checkpoints with `status="budget_paused"` plus the
exhausted dimension + limit + used amounts, and reports why. Resume is
gated: the same budget levels stay blocked until the operator explicitly
raises that dimension (budgets are never silently reset).
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple


def _env_float(name: str) -> float:
    try:
        return max(0.0, float(os.environ.get(name, "") or 0))
    except (TypeError, ValueError):
        return 0.0


def _env_int(name: str) -> int:
    try:
        return max(0, int(float(os.environ.get(name, "") or 0)))
    except (TypeError, ValueError):
        return 0


@dataclass
class ExecutionBudget:
    max_tokens: int = 0
    max_duration_seconds: float = 0.0
    max_tool_calls: int = 0
    max_cost_usd: float = 0.0
    price_input_per_mtok: float = 0.0
    price_output_per_mtok: float = 0.0

    @classmethod
    def from_env(cls) -> "ExecutionBudget":
        return cls(
            max_tokens=_env_int("SCOPEFORGE_MAX_TOKENS_PER_TURN"),
            max_duration_seconds=_env_float("SCOPEFORGE_MAX_TURN_SECONDS"),
            max_tool_calls=_env_int("SCOPEFORGE_MAX_TOOL_CALLS_PER_TURN"),
            max_cost_usd=_env_float("SCOPEFORGE_MAX_COST_USD_PER_TURN"),
            price_input_per_mtok=_env_float("SCOPEFORGE_PRICE_INPUT_PER_MTOK"),
            price_output_per_mtok=_env_float("SCOPEFORGE_PRICE_OUTPUT_PER_MTOK"),
        )

    def estimate_cost(self, input_tokens: int, output_tokens: int) -> float:
        if not (self.price_input_per_mtok or self.price_output_per_mtok):
            return 0.0
        return (input_tokens / 1_000_000 * self.price_input_per_mtok
                + output_tokens / 1_000_000 * self.price_output_per_mtok)

    def check(self, *, tokens_used: int, duration_s: float, tool_calls: int,
              cost_usd: float) -> Optional[Tuple[str, str]]:
        """First exhausted dimension as (dimension, reason), or None.

        Token/tool-call ceilings trigger *at* the limit (>=) so the loop
        never overshoots by an extra iteration; duration/cost trigger past it.
        """
        if self.max_tokens and tokens_used >= self.max_tokens:
            return ("tokens", f"token budget exhausted: {tokens_used} >= {self.max_tokens}")
        if self.max_duration_seconds and duration_s > self.max_duration_seconds:
            return ("duration", f"time budget exhausted: {duration_s:.1f}s > {self.max_duration_seconds}s")
        if self.max_tool_calls and tool_calls >= self.max_tool_calls:
            return ("tool_calls", f"tool-call budget exhausted: {tool_calls} >= {self.max_tool_calls}")
        if self.max_cost_usd and cost_usd > self.max_cost_usd:
            return ("cost", f"cost budget exhausted: ${cost_usd:.4f} > ${self.max_cost_usd:.4f}")
        return None

    def snapshot(self) -> Dict[str, Any]:
        return {
            "max_tokens": self.max_tokens,
            "max_duration_seconds": self.max_duration_seconds,
            "max_tool_calls": self.max_tool_calls,
            "max_cost_usd": self.max_cost_usd,
        }

    def limit_for(self, dimension: str) -> float:
        return float(getattr(self, {
            "tokens": "max_tokens", "duration": "max_duration_seconds",
            "tool_calls": "max_tool_calls", "cost": "max_cost_usd",
        }.get(dimension, ""), 0) or 0)

    def raise_hint(self, dimension: str) -> str:
        return {
            "tokens": "SCOPEFORGE_MAX_TOKENS_PER_TURN",
            "duration": "SCOPEFORGE_MAX_TURN_SECONDS",
            "tool_calls": "SCOPEFORGE_MAX_TOOL_CALLS_PER_TURN",
            "cost": "SCOPEFORGE_MAX_COST_USD_PER_TURN",
        }.get(dimension, "the corresponding SCOPEFORGE_MAX_*_PER_TURN env var")


def budget_allows_resume(checkpoint: Dict[str, Any], current: ExecutionBudget) -> Tuple[bool, str]:
    """True if the exhausted dimension's limit was explicitly raised (or removed)."""
    stop = checkpoint.get("budget_stop") or {}
    dimension = str(stop.get("dimension") or "")
    if not dimension:
        return True, ""
    old_limit = float(stop.get("limit") or 0)
    new_limit = current.limit_for(dimension)
    if new_limit == 0 or new_limit > old_limit:
        return True, ""
    return False, (
        f"budget '{dimension}' was exhausted at limit {old_limit:g}; "
        f"raise {current.raise_hint(dimension)} above that (or unset it) and resume again"
    )

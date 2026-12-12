"""Autonomous Hackbot: observation-driven attack planning engine.

Layered design (no prompt checklists):
  graph      - attack-surface graph + A* attack-path search
  coverage   - asset x dimension ledger (nothing silently skipped)
  planner    - graph-pattern hypotheses, Bayesian updates, info-gain frontier
  toolpick   - capability registry + footprint-aware tool selection
  scheduler  - parallel execution: AIMD concurrency, per-host pacing, health
  engine     - OODA loop orchestrating the above (no network I/O itself)
  mcp_server - stdio MCP server exposing the engine to any MCP client
"""
from .coverage import DIMENSIONS, CoverageLedger
from .engine import DEFAULT_PROFILE, HackbotEngine
from .graph import AttackGraph
from .planner import Planner
from .scheduler import ParallelScheduler
from .toolpick import REGISTRY as TOOL_REGISTRY

__all__ = [
    "AttackGraph", "CoverageLedger", "Planner", "ParallelScheduler",
    "HackbotEngine", "DEFAULT_PROFILE", "DIMENSIONS", "TOOL_REGISTRY",
]

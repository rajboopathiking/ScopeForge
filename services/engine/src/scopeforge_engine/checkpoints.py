"""Checkpoint & recovery foundation (Phase 4).

A checkpoint is a versioned slice of resumable execution state stored inside
the run's `run-state.json` under the `checkpoint` key (RunStore stays the
single source of truth — no parallel database):

{
  "checkpoint_version": 1,
  "run_id": str, "status": "running"|"completed"|"paused",
  "agent": str, "iteration_count": int, "slices": int,
  "turn_ceiling": int,
  "completed_call_hashes": [sha256(tool+canonical args), ...],
  "completed_calls": [{"hash": ..., "tool": ...}, ...],
  "updated_at": iso8601
}

Backward compatibility: run-states written before this feature have no
`checkpoint` key → `load_checkpoint` returns None (fresh-start semantics).
Unknown future versions also return None (fail-soft: resume proceeds without
a skip-set rather than crashing or, worse, replaying with wrong assumptions).
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from .store import utcnow

CHECKPOINT_VERSION = 1


def write_checkpoint(store, run_id: str, data: Dict[str, Any]) -> Dict[str, Any]:
    """Merge a v1 checkpoint into run-state.json (preserves other fields)."""
    cp = dict(data)
    cp["checkpoint_version"] = CHECKPOINT_VERSION
    cp["run_id"] = run_id
    cp["updated_at"] = utcnow()
    store.update_run(run_id, checkpoint=cp)
    return cp


def load_checkpoint(store, run_id: str) -> Optional[Dict[str, Any]]:
    """Load the checkpoint for a run, or None (absent/legacy/unknown version)."""
    try:
        run = store.get_run(run_id)
    except Exception:
        return None
    cp = run.get("checkpoint") if isinstance(run, dict) else None
    if not isinstance(cp, dict):
        return None
    if cp.get("checkpoint_version") != CHECKPOINT_VERSION:
        return None
    return cp


def completed_call_hashes(cp: Optional[Dict[str, Any]]) -> set:
    if not cp:
        return set()
    return set(cp.get("completed_call_hashes") or [])

"""Persistent task ledger (Phase 5 of the reliability plan).

Append-only task events on the RunStore event log (`events.jsonl`) with a
replayed projection — the ledger is derived state, RunStore remains the
source of truth. Deterministic code (this module) validates every
transition; the LLM proposes operations via `todo_write`, but e.g. a step
cannot be marked complete without an evidence reference, and completed
steps are terminal.

Event methods: task.created, task.step_added, task.step_started,
task.step_completed, task.step_blocked, task.finding_recorded,
task.paused, task.resumed, task.completed.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from .store import read_jsonl, utcnow


class LedgerError(ValueError):
    pass


def _events(store, run_id: str) -> List[Dict[str, Any]]:
    try:
        raw = read_jsonl(store.run_dir(run_id) / "events.jsonl")
    except Exception:
        return []
    return [e for e in raw if isinstance(e, dict) and str(e.get("method", "")).startswith("task.")]


def _project(events: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    tasks: Dict[str, Dict[str, Any]] = {}
    for e in events:
        method = str(e.get("method", ""))
        p = e.get("params") or {}
        tid = p.get("task_id")
        if method == "task.created" and tid:
            tasks[tid] = {
                "task_id": tid, "goal": p.get("goal", ""), "status": "active",
                "steps": [], "findings": [],
                "created_at": e.get("ts", ""), "updated_at": e.get("ts", ""),
            }
            continue
        t = tasks.get(tid or "")
        if t is None:
            continue
        t["updated_at"] = e.get("ts", t.get("updated_at", ""))
        if method == "task.step_added":
            t["steps"].append({"id": p.get("step_id"), "title": p.get("title", ""),
                                "status": "pending", "evidence_refs": [], "reason": ""})
        elif method == "task.step_started":
            _set_step(t, p.get("step_id"), "in_progress")
        elif method == "task.step_completed":
            s = _set_step(t, p.get("step_id"), "completed")
            if s is not None and p.get("evidence_ref"):
                s["evidence_refs"].append(p["evidence_ref"])
        elif method == "task.step_blocked":
            s = _set_step(t, p.get("step_id"), "blocked")
            if s is not None:
                s["reason"] = p.get("reason", "")
        elif method == "task.finding_recorded":
            if p.get("ref"):
                t["findings"].append(p["ref"])
        elif method == "task.paused":
            t["status"] = "paused"
        elif method == "task.resumed":
            t["status"] = "active"
        elif method == "task.completed":
            t["status"] = "completed"
    return tasks


def _set_step(task: Dict[str, Any], step_id: Any, status: str) -> Optional[Dict[str, Any]]:
    for s in task["steps"]:
        if s["id"] == step_id:
            s["status"] = status
            return s
    return None


def load_ledger(store, run_id: str) -> Dict[str, Dict[str, Any]]:
    """Replay all task events for a run → {task_id: projection}."""
    return _project(_events(store, run_id))


def get_task(store, run_id: str, task_id: str = "") -> Optional[Dict[str, Any]]:
    tasks = load_ledger(store, run_id)
    if task_id:
        return tasks.get(task_id)
    # Latest non-completed task wins; else the most recent task overall.
    ordered = list(tasks.values())
    for t in reversed(ordered):
        if t["status"] != "completed":
            return t
    return ordered[-1] if ordered else None


def _append(store, run_id: str, method: str, params: Dict[str, Any]) -> None:
    store.append_event(run_id, {"ts": utcnow(), "method": method, "params": params})


def apply_operation(store, run_id: str, operation: str, *, task_id: str = "",
                    goal: str = "", step_id: str = "", title: str = "",
                    evidence_ref: str = "", reason: str = "") -> Dict[str, Any]:
    """Validate + append one ledger operation; returns the task projection."""
    op = (operation or "").strip().lower()
    tasks = load_ledger(store, run_id)

    def _task() -> Dict[str, Any]:
        t = tasks.get(task_id) if task_id else get_task(store, run_id)
        if t is None:
            raise LedgerError(f"task {task_id or '(latest)'!r} not found — create one first")
        return t

    def _step(t: Dict[str, Any]) -> Dict[str, Any]:
        for s in t["steps"]:
            if s["id"] == step_id:
                return s
        raise LedgerError(f"step {step_id!r} not found in task {t['task_id']}")

    if op == "create":
        if not goal.strip():
            raise LedgerError("create requires a non-empty goal")
        n = len(tasks) + 1
        tid = task_id or f"task_{n:03d}"
        if tid in tasks:
            raise LedgerError(f"task {tid!r} already exists")
        _append(store, run_id, "task.created", {"task_id": tid, "goal": goal.strip()})
        return get_task(store, run_id, tid)  # type: ignore[return-value]

    t = _task()
    if op == "add_step":
        if t["status"] == "completed":
            raise LedgerError("cannot add steps to a completed task")
        if not title.strip():
            raise LedgerError("add_step requires a title")
        sid = step_id or f"step_{len(t['steps']) + 1:02d}"
        if any(s["id"] == sid for s in t["steps"]):
            raise LedgerError(f"step {sid!r} already exists")
        _append(store, run_id, "task.step_added",
                {"task_id": t["task_id"], "step_id": sid, "title": title.strip()})
    elif op == "start":
        s = _step(t)
        if s["status"] not in ("pending", "blocked"):
            raise LedgerError(f"step {s['id']} is {s['status']}; only pending/blocked can start")
        _append(store, run_id, "task.step_started", {"task_id": t["task_id"], "step_id": s["id"]})
    elif op == "complete":
        s = _step(t)
        if s["status"] == "completed":
            raise LedgerError(f"step {s['id']} is already completed")
        if s["status"] == "blocked":
            raise LedgerError(f"step {s['id']} is blocked — start it before completing")
        if not evidence_ref.strip():
            raise LedgerError("complete requires evidence_ref (evidence-backed completion only)")
        _append(store, run_id, "task.step_completed",
                {"task_id": t["task_id"], "step_id": s["id"], "evidence_ref": evidence_ref.strip()})
    elif op == "block":
        s = _step(t)
        if s["status"] == "completed":
            raise LedgerError(f"step {s['id']} is already completed")
        if not reason.strip():
            raise LedgerError("block requires a reason")
        _append(store, run_id, "task.step_blocked",
                {"task_id": t["task_id"], "step_id": s["id"], "reason": reason.strip()})
    elif op == "record_finding":
        if t["status"] == "completed":
            raise LedgerError("cannot record findings on a completed task")
        if not evidence_ref.strip():
            raise LedgerError("record_finding requires evidence_ref")
        _append(store, run_id, "task.finding_recorded",
                {"task_id": t["task_id"], "ref": evidence_ref.strip()})
    elif op == "pause":
        if t["status"] != "active":
            raise LedgerError(f"task is {t['status']}; only active can pause")
        _append(store, run_id, "task.paused", {"task_id": t["task_id"]})
    elif op == "resume":
        if t["status"] != "paused":
            raise LedgerError(f"task is {t['status']}; only paused can resume")
        _append(store, run_id, "task.resumed", {"task_id": t["task_id"]})
    elif op == "complete_task":
        open_steps = [s["id"] for s in t["steps"] if s["status"] == "in_progress"]
        if open_steps:
            raise LedgerError(f"cannot complete task with in-progress steps: {open_steps}")
        _append(store, run_id, "task.completed", {"task_id": t["task_id"]})
    else:
        raise LedgerError(
            f"unknown operation {operation!r} (want create|add_step|start|complete|block|"
            "record_finding|pause|resume|complete_task)")
    return get_task(store, run_id, t["task_id"])  # type: ignore[return-value]


def render_ledger_for_prompt(task: Optional[Dict[str, Any]]) -> str:
    """Compact ledger rendering for engagement summaries / fork inheritance."""
    if not task:
        return ""
    steps = task.get("steps") or []
    done = sum(1 for s in steps if s.get("status") == "completed")
    lines = [f"- Task [{task.get('task_id')} · {task.get('status')}]: {str(task.get('goal', ''))[:120]} "
             f"({done}/{len(steps)} steps done)"]
    for s in steps:
        mark = {"completed": "✓", "in_progress": "▶", "blocked": "✗"}.get(s.get("status", ""), "○")
        extra = ""
        if s.get("evidence_refs"):
            extra = f" [evidence: {', '.join(s['evidence_refs'][-2:])}]"
        elif s.get("reason"):
            extra = f" [reason: {str(s['reason'])[:60]}]"
        lines.append(f"  {mark} {s.get('id')} {str(s.get('title', ''))[:70]} ({s.get('status')}){extra}")
    if task.get("findings"):
        lines.append(f"  Findings refs: {', '.join(str(f)[:40] for f in task['findings'][-5:])}")
    return "\n".join(lines)

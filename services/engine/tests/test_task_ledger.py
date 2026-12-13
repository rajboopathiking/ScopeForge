"""Persistent task ledger: senior-dev plan tracking on RunStore.

Tasks persist in <run_dir>/tasks.json via atomic writes, survive new
ledger instances (resume), are writable/readable through the
todo_write/todo_read orchestrator tools, and surface in every turn's
engagement summary — so progress is never re-derived from history.
"""
import json

import pytest
from langchain_core.messages import HumanMessage

from scopeforge_engine.agents.graph import MultiAgentSecOpsOrchestrator
from scopeforge_engine.agents.state import AgentState
from scopeforge_engine.task_ledger import TaskLedger


def test_ledger_persistence_order_and_update(tmp_path):
    run_dir = tmp_path / "run_0001"
    ledger = TaskLedger(run_dir)
    ledger.upsert("t1", "Inspect repo", "completed")
    ledger.upsert("t2", "Fix bug", "in_progress")
    ledger.upsert("t3", "Add tests", "pending", note="unit only")

    reloaded = TaskLedger(run_dir)  # fresh instance == resume
    tasks = reloaded.list_tasks()
    assert [t["id"] for t in tasks] == ["t1", "t2", "t3"]
    assert [t["status"] for t in tasks] == ["completed", "in_progress", "pending"]
    assert tasks[1]["updated_at"]

    reloaded.upsert("t2", "Fix bug", "completed", note="verified by tests")
    tasks = TaskLedger(run_dir).list_tasks()
    assert [t["id"] for t in tasks] == ["t1", "t2", "t3"]  # order preserved
    assert tasks[1]["status"] == "completed"
    assert "verified by tests" in tasks[1]["note"]

    summary = TaskLedger(run_dir).summary_text()
    assert "- [completed] t2: Fix bug" in summary
    assert "- [pending] t3: Add tests" in summary


def test_ledger_rejects_invalid_status_and_empty_fields(tmp_path):
    ledger = TaskLedger(tmp_path)
    with pytest.raises(ValueError):
        ledger.upsert("t1", "Title", "doing")
    with pytest.raises(ValueError):
        ledger.upsert("", "Title", "pending")
    with pytest.raises(ValueError):
        ledger.upsert("t1", "", "pending")
    assert ledger.list_tasks() == []


def test_ledger_missing_or_corrupt_file_is_empty(tmp_path):
    run_dir = tmp_path / "run_0001"
    assert TaskLedger(run_dir).list_tasks() == []
    run_dir.mkdir(parents=True)
    (run_dir / "tasks.json").write_text("{not json", encoding="utf-8")
    assert TaskLedger(run_dir).list_tasks() == []


def test_todo_tools_write_read_and_summary_injection(tmp_path):
    orch = MultiAgentSecOpsOrchestrator(store_root=tmp_path / "home")
    rid = orch.run_store.create_run(mode="live")["run_id"]
    orch.session.run_id = rid

    tools = {getattr(t, "name", str(t)): t for t in orch._get_orchestrator_tools()}
    assert "todo_write" in tools and "todo_read" in tools

    out = json.loads(tools["todo_write"].invoke({
        "task_id": "fix-dev", "title": "Fix npm run dev", "status": "in_progress",
    }))
    assert out["task"]["status"] == "in_progress"
    assert "fix-dev" in out["summary"]

    # Persisted on disk under the run directory.
    stored = json.loads((orch.run_store.run_dir(rid) / "tasks.json").read_text(encoding="utf-8"))
    assert stored["version"] == 1
    assert stored["tasks"][0]["id"] == "fix-dev"

    tools["todo_write"].invoke({"task_id": "fix-dev", "title": "Fix npm run dev", "status": "completed"})
    read_out = json.loads(tools["todo_read"].invoke({}))
    assert read_out["tasks"][0]["status"] == "completed"

    state = AgentState(messages=[HumanMessage(content="continue")], run_id=rid)
    summary = orch._engagement_state_summary(state)
    assert "Task Ledger" in summary
    assert "[completed] fix-dev: Fix npm run dev" in summary


def test_todo_tools_without_active_run_error_cleanly(tmp_path):
    orch = MultiAgentSecOpsOrchestrator(store_root=tmp_path / "home")
    orch.session.run_id = None
    tools = {getattr(t, "name", str(t)): t for t in orch._get_orchestrator_tools()}
    out = json.loads(tools["todo_write"].invoke({
        "task_id": "t1", "title": "Anything", "status": "pending",
    }))
    assert "no active run" in out["error"]
    out = json.loads(tools["todo_read"].invoke({}))
    assert "no active run" in out["error"]

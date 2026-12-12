"""v1.3.0: detached background processes (survive session, reattach by
identity-validated pid) and pause/resume/cancel run lifecycle.
"""
import json
import os
import time
from pathlib import Path

import pytest

from scopeforge_engine.session import HarnessSession


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def test_detach_survives_cleanup_and_reattaches():
    from scopeforge_engine.sec_tools.code_tools import (
        bash_background_kill, bash_background_run, bash_background_status,
        cleanup_background_tasks)

    r = json.loads(bash_background_run.invoke(
        {"command": "sleep 30", "detach": True}))
    assert r["success"] and r["detach"] is True and r["state"] == "running"
    pid = r["pid"]
    assert _pid_alive(pid)

    killed = cleanup_background_tasks()
    assert r["task_id"] not in killed, "detached tasks must survive session cleanup"
    assert _pid_alive(pid), "detached process must still be alive after cleanup"

    st = json.loads(bash_background_status.invoke({"task_id": r["task_id"]}))
    assert st["state"] in ("detached", "running")

    k = json.loads(bash_background_kill.invoke({"task_id": r["task_id"]}))
    assert k["success"] is True
    deadline = time.time() + 5
    while time.time() < deadline and _pid_alive(pid):
        time.sleep(0.2)
    assert not _pid_alive(pid)


def test_reattach_sidecar_identity_and_kill_guard(tmp_path, monkeypatch):
    from scopeforge_engine.sec_tools import code_tools

    monkeypatch.setattr(code_tools, "_bg_log_dir", lambda: tmp_path)
    # Sidecar for a live process: use a real sleeper.
    import subprocess
    import sys
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"],
                            start_new_session=True)
    try:
        (tmp_path / "bg_reattach1.json").write_text(json.dumps({
            "task_id": "bg_reattach1", "pid": proc.pid, "pgid": proc.pid,
            "command": "sleep 30", "started_at": time.time(), "detach": True,
            "log_file": str(tmp_path / "bg_reattach1.log")}))
        (tmp_path / "bg_reattach1.log").write_text("hello-detached")
        view = json.loads(code_tools.bash_background_status.invoke({"task_id": "bg_reattach1"}))
        assert view["state"] == "running-detached"
        assert view["identity_verified"] is True
        assert "hello-detached" in view["output_tail"]

        # Stale identity (pid reuse guard): started long ago → refuse kill.
        (tmp_path / "bg_stale99.json").write_text(json.dumps({
            "task_id": "bg_stale99", "pid": proc.pid, "pgid": proc.pid,
            "command": "sleep 30", "started_at": time.time() - 86400 * 30,
            "detach": True, "log_file": str(tmp_path / "bg_stale99.log")}))
        refused = json.loads(code_tools.bash_background_kill.invoke({"task_id": "bg_stale99"}))
        assert refused["success"] is False and "identity mismatch" in refused["error"]
        assert _pid_alive(proc.pid)

        # Verified identity → kill works and sidecar is removed.
        killed = json.loads(code_tools.bash_background_kill.invoke({"task_id": "bg_reattach1"}))
        assert killed["success"] is True and killed["state"] == "killed"
        deadline = time.time() + 5
        while time.time() < deadline and proc.poll() is None:
            time.sleep(0.2)
        assert proc.poll() is not None
        assert not (tmp_path / "bg_reattach1.json").exists()
    finally:
        if proc.poll() is None:
            proc.kill()
            try:
                proc.wait(timeout=2)
            except Exception:
                pass


def test_pause_resume_cancel_lifecycle(tmp_path):
    s = HarnessSession(store_root=tmp_path)
    rid = s.ensure_run(mode="plan")
    assert s.store.get_run(rid)["status"] in ("draft", "active", "test")

    paused = s.pause_run(rid)
    assert paused["run"]["status"] == "paused"
    cp = paused["checkpoint"]
    assert cp["checkpoint_version"] == 1 and cp["status"] == "paused"

    resumed = s.resume_run(rid)
    assert resumed["status"] == "active" and resumed.get("cancelled") in (False, None)

    cancelled = s.cancel_run(rid)
    assert cancelled["status"] == "cancelled" and cancelled["cancelled"] is True

    # Re-resume after cancel reactivates (explicit operator action).
    resumed2 = s.resume_run(rid)
    assert resumed2["status"] == "active" and not resumed2.get("cancelled")


def test_workflow_run_pause_status_cancel(tmp_path):
    from scopeforge_engine.agents.graph import MultiAgentSecOpsOrchestrator
    from scopeforge_engine.llm_providers.manager import ProviderManager
    from scopeforge_engine.mcp_bridge import MCPBridge
    from scopeforge_engine.middleware.pipeline import create_default_pipeline
    from scopeforge_engine.rag.engine import LlamaSecRAG
    from scopeforge_engine.session import HarnessSession, execute_workflow_command
    from scopeforge_engine.skills.manager import SkillManager
    from scopeforge_engine.wiki.store import SecWiki
    from scopeforge_engine.a2a.bus import A2ABus

    pm = ProviderManager()
    pm.set_active_provider("mock-secops")
    session = HarnessSession(store_root=tmp_path)
    pipeline = create_default_pipeline(mode="plan", authorized_scopes=[], store_root=tmp_path)
    rid = session.ensure_run(mode="plan", pipeline=pipeline)

    out = execute_workflow_command(session, pipeline, f"/run pause {rid}",
                                   current_mode="plan", current_scope=[], session_findings=[])
    assert "Paused" in out["markdown"]
    out = execute_workflow_command(session, pipeline, f"/run status {rid}",
                                   current_mode="plan", current_scope=[], session_findings=[])
    assert "paused" in out["markdown"]
    out = execute_workflow_command(session, pipeline, f"/run cancel {rid}",
                                   current_mode="plan", current_scope=[], session_findings=[])
    assert "Cancelled" in out["markdown"]


@pytest.mark.asyncio
async def test_run_guard_blocks_paused_run(tmp_path):
    from scopeforge_engine.a2a.bus import A2ABus
    from scopeforge_engine.agents.graph import MultiAgentSecOpsOrchestrator
    from scopeforge_engine.llm_providers.manager import ProviderManager
    from scopeforge_engine.mcp_bridge import MCPBridge
    from scopeforge_engine.middleware.pipeline import create_default_pipeline
    from scopeforge_engine.rag.engine import LlamaSecRAG
    from scopeforge_engine.skills.manager import SkillManager
    from scopeforge_engine.wiki.store import SecWiki

    pm = ProviderManager()
    pm.set_active_provider("mock-secops")
    session = HarnessSession(store_root=tmp_path)
    pipeline = create_default_pipeline(mode="plan", authorized_scopes=[], store_root=tmp_path)
    orch = MultiAgentSecOpsOrchestrator(
        provider_manager=pm, pipeline=pipeline,
        rag=LlamaSecRAG(storage_dir=tmp_path / "rag_store"),
        wiki=SecWiki(wiki_dir=tmp_path / "wiki"),
        a2a_bus=A2ABus(log_path=tmp_path / "a2a_log.jsonl"),
        skill_manager=SkillManager(skills_dir=tmp_path / "skills"),
        mcp_bridge=MCPBridge(home=tmp_path),
        store_root=tmp_path, session=session,
    )
    rid = session.ensure_run(mode="plan", pipeline=pipeline)
    session.pause_run(rid)
    res = await orch.run("hello there", mode="plan", run_id=rid, persist_run=True)
    assert res.get("paused") is True
    assert "paused" in str(res["messages"][-1].content).lower()
    session.resume_run(rid)
    res2 = await orch.run("hello there", mode="plan", run_id=rid, persist_run=True)
    assert res2.get("paused") is not True

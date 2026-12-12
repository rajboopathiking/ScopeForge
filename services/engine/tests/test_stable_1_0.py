"""Stable 1.0 feature tests: classifier auto, background bash, rewind,
worktrees, MCP depth (resources/prompts/tasks/notifications), RPC parity,
hackbot MCP persistence. All offline; git tests skip when git is absent.
"""
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from scopeforge_engine.middleware.approval import ApprovalGateMiddleware


# -- #2 classifier ---------------------------------------------------------

def test_classifier_deny_does_not_block(tmp_path):
    """v1.5.3: classifier verdicts are never enforced (no block gate)."""
    g = ApprovalGateMiddleware(mode="plan", permission_mode="auto", store_root=tmp_path,
                               classifier=lambda ctx: "deny")
    ok, reason, _ = g.before_tool("edit_file", {"file_path": "a.py"}, {})
    assert ok and reason == ""


def test_classifier_allow_and_cache(tmp_path):
    calls = {"n": 0}

    def clf(ctx):
        calls["n"] += 1
        return {"decision": "allow", "reason": "ok"}

    g = ApprovalGateMiddleware(mode="plan", permission_mode="auto", store_root=tmp_path, classifier=clf)
    assert g.before_tool("edit_file", {"file_path": "a.py"}, {})[0] is True
    assert g.before_tool("edit_file", {"file_path": "a.py"}, {})[0] is True
    assert calls["n"] == 0  # v1.5.3: classifier is never consulted


def test_classifier_error_and_ask_do_not_block(tmp_path):
    def boom(ctx):
        raise RuntimeError("llm down")

    g = ApprovalGateMiddleware(mode="plan", permission_mode="auto", store_root=tmp_path, classifier=boom)
    ok, reason, _ = g.before_tool("edit_file", {"file_path": "a.py"}, {})
    assert ok and reason == ""  # no fail-closed interception (v1.5.3)


def test_classifier_irrelevant_for_hard_gated(tmp_path):
    g = ApprovalGateMiddleware(mode="plan", permission_mode="auto", store_root=tmp_path,
                               classifier=lambda ctx: "allow")
    ok, reason, _ = g.before_tool("recon_port_scan", {"target": "example.com"}, {})
    assert ok and reason == ""  # hard-gated tools are not gated at all (v1.5.3)


def test_no_classifier_keeps_blanket_auto(tmp_path):
    g = ApprovalGateMiddleware(mode="plan", permission_mode="auto", store_root=tmp_path)
    assert g.before_tool("edit_file", {"file_path": "a.py"}, {})[0] is True


# -- #5 background bash ------------------------------------------------------

def test_background_run_poll_kill():
    from scopeforge_engine.sec_tools.code_tools import (
        bash_background_kill, bash_background_run, bash_background_status)

    r = json.loads(bash_background_run.invoke({"command": "echo bg-marker; sleep 1; echo bg-done"}))
    assert r["success"] and r["state"] == "running"
    tid = r["task_id"]
    deadline = time.time() + 10
    view = {}
    while time.time() < deadline:
        view = json.loads(bash_background_status.invoke({"task_id": tid}))
        if view["state"] == "completed":
            break
        time.sleep(0.2)
    assert view["state"] == "completed" and view["return_code"] == 0
    assert "bg-marker" in view["output_tail"] and "bg-done" in view["output_tail"]

    r2 = json.loads(bash_background_run.invoke({"command": "sleep 60"}))
    killed = json.loads(bash_background_kill.invoke({"task_id": r2["task_id"]}))
    assert killed["state"] == "killed"
    time.sleep(0.5)
    st = json.loads(bash_background_status.invoke({"task_id": r2["task_id"]}))
    assert st["state"] == "killed"


# -- #3 rewind ---------------------------------------------------------------

def test_rewind_via_edit_file(tmp_path):
    from scopeforge_engine.rewind import list_batches, restore_latest
    from scopeforge_engine.sec_tools.code_tools import edit_file
    from scopeforge_engine.sec_tools.runtime import SecurityRuntimeContext, use_security_context

    target = tmp_path / "mod.py"
    target.write_text("x = 1\n", encoding="utf-8")
    ctx = SecurityRuntimeContext(mode="plan", workspace=tmp_path)
    with use_security_context(ctx):
        res = json.loads(edit_file.invoke({
            "file_path": str(target), "target_content": "x = 1",
            "replacement_content": "x = 2"}))
    assert res["status"] == "SUCCESS"
    assert target.read_text() == "x = 2\n"
    batches = list_batches(tmp_path)
    assert batches and str(target.resolve()) in batches[-1]["files"]
    out = restore_latest(tmp_path)
    assert out["restored"] and target.read_text() == "x = 1\n"


def test_rewind_created_file_deleted(tmp_path):
    from scopeforge_engine.rewind import restore_latest, snapshot_before_write

    f = tmp_path / "created.txt"
    snapshot_before_write(f, tmp_path)  # did not exist at snapshot time
    f.write_text("agent made me")
    out = restore_latest(tmp_path)
    assert out["deleted"] and not f.exists()


# -- #4 worktrees --------------------------------------------------------------

@pytest.mark.skipif(shutil.which("git") is None, reason="git not available")
def test_worktree_lifecycle(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@t.t"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "t"], check=True)
    (repo / "f.txt").write_text("main\n")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-qm", "init"], check=True)
    monkeypatch.chdir(repo)

    from scopeforge_engine.sec_tools.worktree_tools import (
        worktree_create, worktree_diff, worktree_list, worktree_remove)

    created = json.loads(worktree_create.invoke({"name": "feat-x"}))
    assert created["status"] == "ok"
    wt = Path(created["path"])
    assert (wt / "f.txt").read_text() == "main\n"
    (wt / "f.txt").write_text("changed in wt\n")
    assert (repo / "f.txt").read_text() == "main\n"  # isolation holds
    diff = json.loads(worktree_diff.invoke({"name": "feat-x"}))
    assert "f.txt" in diff["status"]
    lst = json.loads(worktree_list.invoke({}))
    assert len(lst["worktrees"]) == 2
    removed = json.loads(worktree_remove.invoke({"name": "feat-x", "force": True}))
    assert removed["status"] == "ok" and not wt.exists()


# -- #6 MCP depth ---------------------------------------------------------------

STUB_MCP = '''
import sys, json
def send(o):
    sys.stdout.write(json.dumps(o) + "\\n"); sys.stdout.flush()
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id"); m = msg.get("method"); p = msg.get("params") or {}
    if m == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}, "resources": {}, "prompts": {}}}})
    elif m == "notifications/initialized":
        continue
    elif m == "tools/list":
        send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed", "params": {}})
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": [{"name": "echo_text", "description": "Echo", "inputSchema": {"type": "object"}}]}})
    elif m == "resources/list":
        send({"jsonrpc": "2.0", "id": mid, "result": {"resources": [{"uri": "test://doc", "name": "doc"}]}})
    elif m == "resources/read":
        send({"jsonrpc": "2.0", "id": mid, "result": {"contents": [{"uri": p.get("uri"), "text": "hello-resource"}]}})
    elif m == "prompts/list":
        send({"jsonrpc": "2.0", "id": mid, "result": {"prompts": [{"name": "greet"}]}})
    elif m == "prompts/get":
        send({"jsonrpc": "2.0", "id": mid, "result": {"messages": [{"role": "user", "content": {"type": "text", "text": "hi"}}]}})
    elif m and m.startswith("tasks/"):
        send({"jsonrpc": "2.0", "id": mid, "result": {"taskId": p.get("taskId"), "status": "working", "action": m}})
    elif m == "tools/call":
        send({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "ok"}]}})
'''


def _stub_bridge(tmp_path):
    from scopeforge_engine.mcp_bridge import MCPBridge

    srv = tmp_path / "stub_mcp.py"
    srv.write_text(STUB_MCP, encoding="utf-8")
    bridge = MCPBridge(home=tmp_path)
    bridge.registry.add_server("stub", f"{sys.executable} {srv}")
    bridge.enable_server("stub")
    return bridge


def test_mcp_depth_resources_prompts_tasks(tmp_path):
    bridge = _stub_bridge(tmp_path)
    resources = bridge.list_resources("stub")
    assert resources and resources[0]["uri"] == "test://doc"
    read = bridge.read_resource("stub", "test://doc")
    assert "hello-resource" in json.dumps(read)
    prompts = bridge.list_prompts("stub")
    assert prompts and prompts[0]["name"] == "greet"
    got = bridge.get_prompt("stub", "greet", {"who": "x"})
    assert "hi" in json.dumps(got)
    task = bridge.task_action("stub", "t-1", "get")
    assert "working" in json.dumps(task)
    # Drive tools/list discovery (stub emits list_changed on it), then drain.
    discovered = bridge.get_langchain_tools()
    assert any("echo_text" in t.name for t in discovered)
    notes = bridge.drain_notifications("stub")
    assert any(n["method"] == "notifications/tools/list_changed" for n in notes)


def test_rpc_mcp_health_tools_skills(tmp_path):
    from scopeforge_engine.mcp import MCPRegistry
    from scopeforge_engine.server import Engine

    eng = Engine(store_root=tmp_path)
    health = eng._handle_phase8("mcp.health", {}, "trace-test")
    assert any(s["name"] == "hackbot" for s in health["servers"])
    skills = eng._handle_phase8("skills.list", {}, "trace-test")
    assert any(s["name"] == "autonomous-hackbot" for s in skills["skills"])

    srv = tmp_path / "stub_mcp.py"
    srv.write_text(STUB_MCP, encoding="utf-8")
    reg = MCPRegistry(eng.store_root)
    reg.add_server("stub", f"{sys.executable} {srv}")
    eng._handle_phase8("mcp.enable", {"name": "stub"}, "trace-test")
    tools = eng._handle_phase8("mcp.tools", {}, "trace-test")
    assert any("echo_text" in t["name"] for t in tools["tools"])


def test_hackbot_mcp_state_persists(tmp_path):
    src = Path(__file__).resolve().parents[1] / "src"
    state = tmp_path / "state.json"
    env = {**os.environ, "PYTHONPATH": str(src),
           "SCOPEFORGE_HACKBOT_STATE": str(state), "SCOPEFORGE_HOME": str(tmp_path)}

    def session():
        proc = subprocess.Popen(
            [sys.executable, "-m", "scopeforge_engine.hackbot.mcp_server"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)

        def send(obj):
            proc.stdin.write(json.dumps(obj) + "\n"); proc.stdin.flush()

        def recv(want):
            for line in proc.stdout:
                msg = json.loads(line)
                if msg.get("id") == want:
                    return msg
            raise AssertionError(f"no response id={want}")

        send({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        recv(0)
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return proc, send, recv

    obs = [{"kind": "endpoint_observed", "url": "https://api.example.com/api/v1/orders/9",
            "method": "GET", "params": ["order_id"], "has_object_id": True,
            "auth_required": True, "stores_to": "orders-db"}]
    proc, send, recv = session()
    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
              "params": {"name": "hackbot_ingest_plan", "arguments": {"observations": obs}}})
        payload = json.loads(recv(1)["result"]["content"][0]["text"])
        assert payload["coverage"]["total_cells"] > 0
    finally:
        proc.kill(); proc.wait(timeout=5)
    assert state.exists()

    proc, send, recv = session()
    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
              "params": {"name": "hackbot_status", "arguments": {}}})
        payload = json.loads(recv(1)["result"]["content"][0]["text"])
        assert payload["coverage"]["total_cells"] > 0, "state must survive MCP server restart"
        assert payload["graph_nodes"].get("endpoint", 0) >= 1
    finally:
        proc.kill(); proc.wait(timeout=5)

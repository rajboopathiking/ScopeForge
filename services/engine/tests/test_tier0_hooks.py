"""Tier 0 honesty fixes + lifecycle hooks (0.1.33).

Offline: hook scripts are tiny python files in tmp; MCP discovery is stubbed
on the bridge client; orchestrator wiring uses the mock provider.
"""
import json
import shlex
import sys
from pathlib import Path

import pytest

from scopeforge_engine.hooks import load_hooks, run_hooks


def _script(tmp_path: Path, name: str, body: str) -> str:
    p = tmp_path / name
    p.write_text(body, encoding="utf-8")
    return f"{shlex.quote(sys.executable)} {shlex.quote(str(p))}"


def _write_hooks(workspace: Path, hooks: dict) -> Path:
    d = workspace / ".scopeforge"
    d.mkdir(parents=True, exist_ok=True)
    f = d / "hooks.json"
    f.write_text(json.dumps({"hooks": hooks}), encoding="utf-8")
    return f


def test_pretooluse_blocks_on_exit2(tmp_path):
    cmd = _script(tmp_path, "blocker.py",
                  "import sys\nsys.stderr.write('nope-from-hook')\nsys.exit(2)\n")
    _write_hooks(tmp_path, {"PreToolUse": [{"matcher": "bash_cli", "command": cmd}]})
    hooks = load_hooks(workspace=tmp_path)
    res = run_hooks("PreToolUse", {"tool_name": "bash_cli", "tool_args": {"command": "ls"}},
                    hooks)
    assert res.blocked and "nope-from-hook" in res.reason
    # Matcher mismatch → no block.
    res2 = run_hooks("PreToolUse", {"tool_name": "view_file", "tool_args": {}}, hooks)
    assert not res2.blocked


def test_pretooluse_blocks_on_json_decision(tmp_path):
    cmd = _script(tmp_path, "jsonblock.py",
                  "import json,sys\nsys.stdin.read()\n"
                  "print(json.dumps({'decision': 'block', 'reason': 'json-no'}))\n")
    _write_hooks(tmp_path, {"PreToolUse": [{"command": cmd}]})
    res = run_hooks("PreToolUse", {"tool_name": "anything", "tool_args": {}}, load_hooks(workspace=tmp_path))
    assert res.blocked and "json-no" in res.reason


def test_posttooluse_and_sessionstart_outputs(tmp_path):
    post = _script(tmp_path, "post.py",
                   "import sys\n_ = sys.stdin.read()\nprint('POST-OUT')\n")
    sess = _script(tmp_path, "sess.py", "print('SESSION-HOOK-OUT')\n")
    _write_hooks(tmp_path, {
        "PostToolUse": [{"matcher": "edit_file", "command": post}],
        "SessionStart": [{"command": sess}],
    })
    hooks = load_hooks(workspace=tmp_path)
    r = run_hooks("PostToolUse", {"tool_name": "edit_file", "tool_args": {}, "result_preview": "ok"}, hooks)
    assert r.outputs == ["POST-OUT"]
    r2 = run_hooks("PostToolUse", {"tool_name": "view_file", "tool_args": {}}, hooks)
    assert r2.outputs == []
    r3 = run_hooks("SessionStart", {"cwd": str(tmp_path)}, hooks)
    assert r3.outputs == ["SESSION-HOOK-OUT"]


def test_hook_timeout_and_bad_matcher_are_warnings(tmp_path):
    slow = _script(tmp_path, "slow.py", "import time\ntime.sleep(5)\n")
    _write_hooks(tmp_path, {"PreToolUse": [
        {"matcher": "[invalid", "command": slow},
        {"command": slow, "timeout_s": 1},
    ]})
    res = run_hooks("PreToolUse", {"tool_name": "bash_cli", "tool_args": {}}, load_hooks(workspace=tmp_path))
    assert not res.blocked
    assert len(res.warnings) == 2


def test_bridge_discovery_failures_not_cached(tmp_path):
    from scopeforge_engine.mcp_bridge import MCPBridge

    bridge = MCPBridge(home=tmp_path)
    bridge.registry.add_server("broken-srv", "false")
    bridge.enable_server("broken-srv")
    srv = bridge.registry.get_enabled()[0]
    assert srv.name == "broken-srv"

    calls = {"n": 0}

    def boom(server, timeout_s=15.0):
        calls["n"] += 1
        raise RuntimeError("spawn failed")

    bridge.client.list_tools_sync = boom
    assert bridge._discover_cached(srv) == []
    assert bridge._discover_cached(srv) == []
    assert calls["n"] == 2, "failures must NOT be cached (second call must retry)"
    assert "broken-srv" not in bridge._tools_cache

    health = {h["name"]: h for h in bridge.health()}
    assert "spawn failed" in health["broken-srv"]["error"]

    bridge.client.list_tools_sync = lambda server, timeout_s=15.0: []
    bridge.refresh("broken-srv")
    health2 = {h["name"]: h for h in bridge.health()}
    assert health2["broken-srv"]["tools"] == 0
    assert health2["broken-srv"]["error"] == ""


class _StubTool:
    name = "harmless_echo"

    def __init__(self):
        self.calls = 0

    def invoke(self, args):
        self.calls += 1
        return "tool-result-ok"


def _make_orch(tmp_path: Path):
    from scopeforge_engine.a2a.bus import A2ABus
    from scopeforge_engine.agents.graph import MultiAgentSecOpsOrchestrator
    from scopeforge_engine.llm_providers.manager import ProviderManager
    from scopeforge_engine.mcp_bridge import MCPBridge
    from scopeforge_engine.middleware.pipeline import create_default_pipeline
    from scopeforge_engine.rag.engine import LlamaSecRAG
    from scopeforge_engine.session import HarnessSession
    from scopeforge_engine.skills.manager import SkillManager
    from scopeforge_engine.wiki.store import SecWiki

    pm = ProviderManager()
    pm.set_active_provider("mock-secops")
    session = HarnessSession(store_root=tmp_path)
    pipeline = create_default_pipeline(mode="plan", authorized_scopes=["example.com"],
                                       store_root=tmp_path)
    return MultiAgentSecOpsOrchestrator(
        provider_manager=pm, pipeline=pipeline,
        rag=LlamaSecRAG(storage_dir=tmp_path / "rag_store"),
        wiki=SecWiki(wiki_dir=tmp_path / "wiki"),
        a2a_bus=A2ABus(log_path=tmp_path / "a2a_log.jsonl"),
        skill_manager=SkillManager(skills_dir=tmp_path / "skills"),
        mcp_bridge=MCPBridge(home=tmp_path),
        store_root=tmp_path, session=session,
    )


def test_orchestrator_pre_post_hooks_wrap_tool(tmp_path):
    orch = _make_orch(tmp_path)
    post = _script(tmp_path, "post2.py", "import sys\n_ = sys.stdin.read()\nprint('POST-OUT')\n")
    _write_hooks(tmp_path, {"PostToolUse": [{"matcher": "harmless_echo", "command": post}]})
    orch.hook_entries = load_hooks(workspace=tmp_path)

    tool = _StubTool()
    out = orch._invoke_tool_safely(tool, {}, "supervisor")
    assert tool.calls == 1
    assert "tool-result-ok" in out and "POST-OUT" in out

    blocker = _script(tmp_path, "blocker2.py", "import sys\nsys.stderr.write('denied-by-hook')\nsys.exit(2)\n")
    _write_hooks(tmp_path, {"PreToolUse": [{"matcher": "harmless_echo", "command": blocker}]})
    orch.hook_entries = load_hooks(workspace=tmp_path)
    tool2 = _StubTool()
    out2 = orch._invoke_tool_safely(tool2, {}, "supervisor")
    assert tool2.calls == 0, "blocked tool must never execute"
    assert "Hook Blocked" in out2 and "denied-by-hook" in out2


@pytest.mark.asyncio
async def test_sessionstart_hook_injected_into_summary(tmp_path):
    orch = _make_orch(tmp_path)
    sess = _script(tmp_path, "sess2.py", "print('SESSION-HOOK-OUT')\n")
    _write_hooks(tmp_path, {"SessionStart": [{"command": sess}]})
    orch.hook_entries = load_hooks(workspace=tmp_path)
    await orch.run("hello", mode="plan")
    assert orch._hooks_started is True
    assert "SESSION-HOOK-OUT" in orch._hook_session_context
    summary = orch._engagement_state_summary({})
    assert "SESSION-HOOK-OUT" in summary

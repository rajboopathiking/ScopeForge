"""Harness efficiency regressions (v1.5.4): read-tool cache, structured
result-error classification, MCP schema warning suppression, sandbox
user-cache writability, finish-the-work prompt rule.

From live run_0008 transcripts: duplicate view/list tool calls every turn,
successful view_file results mislabeled ✗ (content contained "error:"),
pydantic field-shadow warnings on every MCP discovery, and bash sandbox
EPERM on ~/.npm-cache writes during npm installs.
"""
import json
import warnings
from pathlib import Path


class _CountingTool:
    def __init__(self, name, out):
        self.name = name
        self._out = out
        self.calls = 0

    def invoke(self, args):
        self.calls += 1
        return self._out


def test_read_tool_result_cached_across_turns_by_fingerprint(tmp_path):
    from scopeforge_engine.agents.graph import MultiAgentSecOpsOrchestrator

    orch = MultiAgentSecOpsOrchestrator()
    f = tmp_path / "a.py"
    f.write_text("hello")
    view = _CountingTool("view_file", '{"content": "hello"}')
    args = {"file_path": str(f)}
    r1 = orch._invoke_tool_safely(view, args, "tester")
    r2 = orch._invoke_tool_safely(view, args, "tester")
    assert view.calls == 1
    assert "hello" in r1 and "cached" in r2

    # Turn boundary (run() clears only the per-turn session cache): the
    # persistent read cache still serves unchanged files.
    orch._turn_tool_cache.clear()
    mut = _CountingTool("write_file", "ok")
    orch._invoke_tool_safely(mut, {"file_path": str(f)}, "tester")
    orch._invoke_tool_safely(view, args, "tester")
    assert view.calls == 1  # file unchanged (mtime/size same) -> cache hit

    # File actually changes -> fingerprint changes -> fresh execution.
    f.write_text("hello world — changed")
    orch._invoke_tool_safely(view, args, "tester")
    assert view.calls == 2

    # Nonexistent files are never cached (a later read must see creation).
    missing = {"file_path": str(tmp_path / "missing.py")}
    orch._invoke_tool_safely(view, missing, "tester")
    orch._invoke_tool_safely(view, missing, "tester")
    assert view.calls == 4


def test_session_state_tools_cached_per_turn_only(tmp_path):
    from scopeforge_engine.agents.graph import MultiAgentSecOpsOrchestrator

    orch = MultiAgentSecOpsOrchestrator()
    lister = _CountingTool("list_mcp_servers", '{"servers": []}')
    orch._invoke_tool_safely(lister, {}, "tester")
    orch._invoke_tool_safely(lister, {}, "tester")
    assert lister.calls == 1  # per-turn cache hit

    orch._turn_tool_cache.clear()  # new turn
    orch._invoke_tool_safely(lister, {}, "tester")
    assert lister.calls == 2  # re-checked each turn, not served stale


def test_result_is_error_structured():
    from scopeforge_engine.cli import _result_is_error
    from scopeforge_engine.tui.widgets.chat_log import _result_is_error as tui_is_error

    # Successful read whose CONTENT mentions error: must not be flagged.
    ok_payload = json.dumps({"file": "route.ts", "success": True,
                             "content": "return NextResponse.json({ error: 'x' })"})
    assert _result_is_error(ok_payload) is False
    assert tui_is_error(ok_payload) is False
    assert _result_is_error(json.dumps({"success": False, "error": "boom"})) is True
    assert _result_is_error(json.dumps({"status": "BLOCKED", "reasons": []})) is True
    assert _result_is_error(json.dumps(
        {"return_code": 0, "success": True, "stdout": "error: none"})) is False
    assert _result_is_error("Error executing bash_cli: boom") is True
    assert _result_is_error("plain successful output") is False


def test_mcp_schema_json_field_no_warning_spam():
    from scopeforge_engine.mcp_bridge import MCPBridge

    schema = {"properties": {"json": {"type": "string"}, "count": {"type": "integer"}},
              "required": ["json"]}
    with warnings.catch_warnings(record=True) as rec:
        warnings.simplefilter("always")
        model = MCPBridge._build_args_schema("mcp_rea_cutter_command", schema)
    assert model is not None
    assert not [w for w in rec if "shadows an attribute" in str(w.message)]


def test_seatbelt_profile_allows_user_caches(tmp_path):
    from scopeforge_engine.sandbox import _seatbelt_profile

    profile = _seatbelt_profile(tmp_path, [], allow_network=True)
    assert ".npm-cache" in profile
    assert ".npm" in profile
    assert ".cache" in profile


def test_session_cache_survives_bash_clears_only_on_mutation():
    """Tier-B turn cache must not flush on every bash call (run_0008: CVE and
    MCP listings re-ran after each shell command). Only session-mutating
    tools invalidate."""
    from scopeforge_engine.agents.graph import MultiAgentSecOpsOrchestrator

    orch = MultiAgentSecOpsOrchestrator()
    lister = _CountingTool("list_mcp_servers", '{"servers": []}')
    bash = _CountingTool("bash_cli", "ok")
    orch._invoke_tool_safely(lister, {}, "tester")
    orch._invoke_tool_safely(bash, {"command": "ls"}, "tester")
    orch._invoke_tool_safely(lister, {}, "tester")
    assert lister.calls == 1  # bash did not flush the turn cache

    ev = _CountingTool("evidence_recorder", "ok")
    orch._invoke_tool_safely(ev, {}, "tester")
    orch._invoke_tool_safely(lister, {}, "tester")
    assert lister.calls == 2  # session mutation invalidates


def test_capture_screenshot_preflight_missing_browser(tmp_path, monkeypatch):
    """Missing Chromium fails fast with an install hint instead of a launch
    attempt (agents otherwise retry browser after browser)."""
    import json as _json

    from scopeforge_engine.sec_tools.code_tools import capture_screenshot

    empty = tmp_path / "no-browsers"
    empty.mkdir()
    monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(empty))
    monkeypatch.setenv("HOME", str(tmp_path))

    out = _json.loads(capture_screenshot.invoke(
        {"url": "http://127.0.0.1:3100/", "output_file": str(tmp_path / "s.png")}))
    assert out["success"] is False
    assert "playwright install" in out["error"]


def test_sast_excludes_build_artifacts(tmp_path):
    """SAST directory scans skip .next/node_modules build artifacts
    (run_0008: 82 files / 151 findings were mostly generated code)."""
    from scopeforge_engine.sec_tools.tools import sast_code_audit

    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.ts").write_text("export const x = eval(userInput);\n")
    (tmp_path / ".next" / "types").mkdir(parents=True)
    (tmp_path / ".next" / "types" / "gen.ts").write_text("export const y = eval(userInput);\n")
    (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
    (tmp_path / "node_modules" / "pkg" / "lib.ts").write_text("export const z = eval(userInput);\n")

    out = json.loads(sast_code_audit.invoke(
        {"code_snippet_or_file": str(tmp_path), "include_scanners": False}))
    assert out["files_scanned"] == 1
    files = [str(f.get("file", "")) for f in out.get("findings", [])]
    assert all(".next" not in f and "node_modules" not in f for f in files)


def test_supervisor_prompt_has_finish_work_rule():
    src = Path(__file__).resolve().parents[1].joinpath(
        "src/scopeforge_engine/agents/graph.py").read_text(encoding="utf-8")
    assert "FINISH THE REQUESTED WORK" in src

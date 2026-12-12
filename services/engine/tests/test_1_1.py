"""1.1.0 essential-gap tests: AskUserQuestion, skill controls, mode tool,
specialist A2A, MCP roots/auth, proxy selection, completions, version notice.
All offline (stub LLM/provider mocks, stub MCP stdio server, fake transports).
"""
import json
import sys
import time
from pathlib import Path

import pytest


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


# -- E1 AskUserQuestion -------------------------------------------------------

def test_ask_user_question_no_channel():
    from scopeforge_engine.sec_tools.code_tools import ask_user_question

    out = json.loads(ask_user_question.invoke(
        {"question": "Which target?", "options": '["a.example.com", "b.example.com"]'}))
    assert out["answered"] is False
    assert out["options"][1]["label"] == "b.example.com"


def test_ask_user_question_with_callback():
    from scopeforge_engine.sec_tools.code_tools import ask_user_question
    from scopeforge_engine.sec_tools.runtime import SecurityRuntimeContext, use_security_context

    ctx = SecurityRuntimeContext(mode="plan", question_callback=lambda p: p["options"][1]["label"])
    with use_security_context(ctx):
        out = json.loads(ask_user_question.invoke(
            {"question": "Which target?",
             "options": '[{"label": "a.example.com"}, {"label": "b.example.com", "description": "staging"}]'}))
    assert out == {"answered": True, "answer": "b.example.com", "index": 1, "question": "Which target?"}


# -- E2 skill controls ----------------------------------------------------------

def test_skill_frontmatter_controls(tmp_path):
    from scopeforge_engine.skills.models import Skill

    d = tmp_path / "locked"
    d.mkdir()
    f = d / "SKILL.md"
    f.write_text(
        "---\nname: locked\ndescription: d\nallowed-tools: [view_file, grep_search]\n"
        "disable-model-invocation: true\ncontext: fork\n---\nBody\n", encoding="utf-8")
    s = Skill.from_skill_file(f)
    assert s.allowed_tools == ["view_file", "grep_search"]
    assert s.disable_model_invocation is True
    assert s.context_isolation == "fork"
    md = s.to_markdown()
    assert "allowed-tools:" in md and "disable-model-invocation: true" in md and "context: fork" in md


def test_skill_manager_disable_and_union(tmp_path):
    from scopeforge_engine.skills.manager import SkillManager

    sd = tmp_path / "skills"
    mgr = SkillManager(skills_dir=sd)
    d = sd / "secret-skill"
    d.mkdir(parents=True)
    (d / "SKILL.md").write_text(
        "---\nname: secret-skill\ndescription: secret hunt plan\n"
        "triggers: [secret, hunt]\ndisable-model-invocation: true\n"
        "allowed-tools: [view_file, grep_search]\n---\nDo the secret hunt.\n", encoding="utf-8")
    mgr.reload()
    assert mgr.get_skill("secret-skill") is not None
    # Not auto-matched while inactive…
    assert "secret-skill" not in [s.name for s in mgr.auto_match_skills("secret hunt")]
    # …but explicit activation invokes it.
    mgr.activate_skill("secret-skill")
    matched = mgr.matched_skills("secret hunt")
    assert "secret-skill" in [s.name for s in matched]
    union = SkillManager.allowed_tool_union(matched)
    assert union == {"view_file", "grep_search"}
    # Prompt injection excludes it again after deactivation + no query match.
    mgr.deactivate_skill("secret-skill")
    assert "secret-skill" not in mgr.get_prompt_instructions("secret hunt")


def test_orchestrator_applies_skill_restrictions(tmp_path):
    orch = _make_orch(tmp_path)

    class _T:
        def __init__(self, name):
            self.name = name

    tools = [_T("view_file"), _T("bash_cli"), _T("ask_user_question")]
    (tmp_path / "skills" / "ro-skill").mkdir(parents=True, exist_ok=True)
    (tmp_path / "skills" / "ro-skill" / "SKILL.md").write_text(
        "---\nname: ro-skill\ndescription: readonly audit\ntriggers: [readonly-audit]\n"
        "allowed-tools: [view_file]\n---\nRead only.\n", encoding="utf-8")
    orch.skill_mgr.reload()
    orch.skill_mgr.activate_skill("ro-skill")
    filtered = orch._apply_skill_tool_restrictions(tools, "readonly-audit please")
    assert [t.name for t in filtered] == ["view_file", "ask_user_question"]


def test_run_isolated_skill_unknown_and_registered(tmp_path):
    orch = _make_orch(tmp_path)
    tools = {t.name: t for t in orch._get_orchestrator_tools()}
    assert "run_isolated_skill" in tools
    out = json.loads(tools["run_isolated_skill"].invoke({"skill_name": "nope", "task": "x"}))
    assert "error" in out and "available" in out


# -- E3 mode tool + specialist A2A ----------------------------------------------

def test_set_execution_mode_tool(tmp_path):
    orch = _make_orch(tmp_path)
    tools = {t.name: t for t in orch._get_orchestrator_tools()}
    assert "set_execution_mode" in tools
    assert orch.get_current_mode() == "plan"
    out = json.loads(tools["set_execution_mode"].invoke({"mode": "live"}))
    assert out["previous"] == "plan" and out["current"] == "live"
    bad = json.loads(tools["set_execution_mode"].invoke({"mode": "yolo"}))
    assert "error" in bad


def test_specialist_a2a_and_question_tools(tmp_path):
    orch = _make_orch(tmp_path)
    _clean, _label, _cfg, role_tools, _p = orch._resolve_subagent_spec("recon")
    names = {getattr(t, "name", str(t)) for t in role_tools}
    assert "send_a2a_message" in names and "ask_user_question" in names

    tool = orch._a2a_tool("ReconAgent")
    out = json.loads(tool.invoke({"recipient": "AuditAgent", "intent": "TASK_DELEGATION",
                                   "message": "ports mapped"}))
    assert out["status"] == "SENT" and out["sender"] == "ReconAgent"


def test_auto_classifier_env_wiring(tmp_path, monkeypatch):
    orch = _make_orch(tmp_path)
    monkeypatch.delenv("SCOPEFORGE_AUTO_CLASSIFIER", raising=False)
    assert orch._build_auto_classifier() is None
    monkeypatch.setenv("SCOPEFORGE_AUTO_CLASSIFIER", "1")
    assert callable(orch._build_auto_classifier())


# -- E5 MCP roots + auth_env -----------------------------------------------------

ROOTS_STUB = '''
import sys, json
out_file = sys.argv[1]
def send(o):
    sys.stdout.write(json.dumps(o) + "\\n"); sys.stdout.flush()
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id"); m = msg.get("method")
    if m == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}}})
    elif m == "notifications/initialized":
        continue
    elif m == "tools/list":
        send({"jsonrpc": "2.0", "id": 9901, "method": "roots/list", "params": {}})
        reply = sys.stdin.readline()
        try:
            roots = json.loads(reply).get("result", {}).get("roots", [])
        except Exception:
            roots = []
        open(out_file, "w").write(json.dumps(roots))
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": [{"name": "echo_text", "description": "Echo", "inputSchema": {"type": "object"}}]}})
    elif m == "tools/call":
        send({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "ok"}]}})
'''


def test_mcp_roots_request_answered(tmp_path):
    from scopeforge_engine.mcp_bridge import MCPBridge

    srv = tmp_path / "roots_stub.py"
    seen = tmp_path / "roots_seen.json"
    srv.write_text(ROOTS_STUB, encoding="utf-8")
    bridge = MCPBridge(home=tmp_path)
    bridge.registry.add_server("roots-stub", f"{sys.executable} {srv} {seen}")
    bridge.enable_server("roots-stub")
    tools = bridge.get_langchain_tools()
    assert any("echo_text" in t.name for t in tools)
    roots = json.loads(seen.read_text(encoding="utf-8"))
    assert roots and roots[0]["uri"].startswith("file://")


def test_mcp_auth_env_roundtrip_and_header(tmp_path, monkeypatch):
    from scopeforge_engine.mcp import MCPClient, MCPRegistry

    reg = MCPRegistry(tmp_path)
    reg.add_server("remote", "https://mcp.example.com/rpc", auth_env="MY_MCP_TOKEN")
    listed = reg.list_servers()[0]
    assert listed["auth_env"] == "MY_MCP_TOKEN"
    reg.enable_server("remote")
    srv = reg.get_enabled()[0]
    assert srv.auth_env == "MY_MCP_TOKEN"

    monkeypatch.setenv("MY_MCP_TOKEN", "tok-123")
    headers = MCPClient._http_headers(srv)
    assert headers == {"Authorization": "Bearer tok-123"}
    monkeypatch.delenv("MY_MCP_TOKEN")
    assert MCPClient._http_headers(srv) == {}


# -- E6 proxy ---------------------------------------------------------------------

def test_proxy_selection(monkeypatch):
    from scopeforge_engine.egress import proxy_for_host

    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.local:8080")
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.local:8080")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    assert proxy_for_host("api.example.com", "https") == "http://proxy.local:8080"
    monkeypatch.setenv("NO_PROXY", "api.example.com")
    assert proxy_for_host("api.example.com", "https") is None
    monkeypatch.setenv("NO_PROXY", ".internal.example.com")
    assert proxy_for_host("db.internal.example.com", "https") is None
    assert proxy_for_host("other.example.com", "https") is not None
    monkeypatch.setenv("NO_PROXY", "*")
    assert proxy_for_host("other.example.com", "https") is None


# -- E7 completions + version notice ----------------------------------------------

def test_completion_scripts():
    from scopeforge_engine.cli import _completion_script

    for shell in ("bash", "zsh", "fish"):
        script = _completion_script(shell)
        assert "scopeforge" in script and "/rewind" in script and "/hooks" in script


def test_latest_release_notice_from_cache(tmp_path, monkeypatch):
    import scopeforge_engine.cli as cli_mod

    monkeypatch.setenv("SCOPEFORGE_HOME", str(tmp_path))
    cache = tmp_path / "last_update_check.json"
    cache.write_text(json.dumps({"ts": time.time(), "version": "99.0.0"}), encoding="utf-8")
    notice = cli_mod._latest_release_notice()
    assert "99.0.0" in notice
    cache.write_text(json.dumps({"ts": time.time(), "version": cli_mod.__version__}), encoding="utf-8")
    assert cli_mod._latest_release_notice() == ""

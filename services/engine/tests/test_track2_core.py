"""Verification suite for Track 2 High-ROI Core harness upgrades."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

from scopeforge_engine.agents.graph import MultiAgentSecOpsOrchestrator
from scopeforge_engine.cli import ScopeForgeCLI
from scopeforge_engine.llm_providers.models import LLMConfig, ProviderType
from scopeforge_engine.middleware.approval import ApprovalGateMiddleware
from scopeforge_engine.middleware.pipeline import create_default_pipeline
from scopeforge_engine.sec_tools.code_tools import edit_file, view_file, write_file
from scopeforge_engine.sec_tools.runtime import SecurityRuntimeContext, use_security_context
from scopeforge_engine.session import HarnessSession
from scopeforge_engine.store import read_jsonl


class _FakeLiveChatModel:
    """Minimal non-mock async chat model compatible with ReAct planner + compaction tests."""

    is_mock = False
    model_name = "claude-sonnet-4-live"

    def __init__(self, reply_text: str = "Planner completed multi-step review.", summary_text: str = "### Goals\n- Compacted summary"):
        self.reply_text = reply_text
        self.summary_text = summary_text
        self.invocations: list[Any] = []

    def bind_tools(self, tools):
        return self

    async def ainvoke(self, messages, config=None):
        self.invocations.append(messages)
        return AIMessage(
            content=self.summary_text,
            usage_metadata={"input_tokens": 12, "output_tokens": 8, "total_tokens": 20},
        )

    async def astream(self, messages, config=None):
        self.invocations.append(messages)
        yield AIMessage(
            content=self.reply_text,
            usage_metadata={"input_tokens": 25, "output_tokens": 12, "total_tokens": 37},
        )


def _make_orchestrator(tmp_path: Path, provider_mgr=None, permission_mode: str = "default"):
    from scopeforge_engine.a2a.bus import A2ABus
    from scopeforge_engine.llm_providers.manager import ProviderManager
    from scopeforge_engine.mcp_bridge import MCPBridge
    from scopeforge_engine.rag.engine import LlamaSecRAG
    from scopeforge_engine.skills.manager import SkillManager
    from scopeforge_engine.wiki.store import SecWiki

    pm = provider_mgr or ProviderManager()
    if provider_mgr is None:
        pm.set_active_provider("mock-secops")
    session = HarnessSession(store_root=tmp_path)
    pipeline = create_default_pipeline(mode="plan", authorized_scopes=["example.com"], store_root=tmp_path, permission_mode=permission_mode)
    orch = MultiAgentSecOpsOrchestrator(
        provider_manager=pm,
        pipeline=pipeline,
        rag=LlamaSecRAG(storage_dir=tmp_path / "rag_store"),
        wiki=SecWiki(wiki_dir=tmp_path / "wiki"),
        a2a_bus=A2ABus(log_path=tmp_path / "a2a_log.jsonl"),
        skill_manager=SkillManager(skills_dir=tmp_path / "skills"),
        mcp_bridge=MCPBridge(home=tmp_path),
        store_root=tmp_path,
        session=session,
    )
    return orch, session, pipeline


@pytest.mark.asyncio
async def test_live_continuous_planner_and_mock_routing_preserved(tmp_path: Path):
    """Live LLMs stay in continuous supervisor planner for mixed workflows; mock mode retains keyword routing."""
    orch, _, _ = _make_orchestrator(tmp_path)
    fake_live = _FakeLiveChatModel(reply_text="Unified planner executed recon and patch safely.")
    live_cfg = LLMConfig(name="live-sonnet", provider=ProviderType.ANTHROPIC, model="claude-sonnet-4")

    with (
        patch.object(orch.provider_mgr, "get_chat_model", return_value=fake_live),
        patch.object(orch.provider_mgr, "get_active_config", return_value=live_cfg),
    ):
        res_live = await orch.run(
            "Run a port scan on target example.com and then patch app.py",
            mode="plan",
            scope=["example.com"],
        )
    assert res_live["active_agent"] == "supervisor"
    assert "Unified planner" in str(res_live["messages"][-1].content)

    # Fast prefix bypass ($ ...) still routes to dev even when live
    with (
        patch.object(orch.provider_mgr, "get_chat_model", return_value=fake_live),
        patch.object(orch.provider_mgr, "get_active_config", return_value=live_cfg),
    ):
        res_fast = await orch.run("$ ls -la", mode="plan")
    assert res_fast["active_agent"] == "dev"

    # Mock provider still deterministically routes recon keywords to recon
    res_mock = await orch.run(
        "Run a port scan on target example.com",
        mode="plan",
        scope=["example.com"],
    )
    assert res_mock["active_agent"] == "recon"


def test_parallel_subagent_execution_and_context_isolation(tmp_path: Path):
    """spawn_subagents executes bounded tasks concurrently with SecurityRuntimeContext preserved."""
    orch, _, _ = _make_orchestrator(tmp_path)
    seen: list[tuple[str, str, str]] = []

    async def _fake_subagent(agent_name: str, task: str) -> str:
        from scopeforge_engine.sec_tools.runtime import get_security_context

        ctx = get_security_context()
        await asyncio.sleep(0.03)
        seen.append((agent_name, task, ctx.mode if ctx else "none"))
        return f"[{agent_name}] done: {task}"

    with (
        patch.object(orch, "_run_subagent_async", side_effect=_fake_subagent),
        use_security_context(SecurityRuntimeContext(mode="audit", workspace=tmp_path)),
    ):
        raw = asyncio.run(
            orch._spawn_subagents_async([
                {"agent_name": "recon", "task": "Inspect headers"},
                {"agent_name": "audit", "task": "Scan auth handler"},
            ])
        )

    payload = json.loads(raw)
    assert payload["count"] == 2
    assert {r["agent_name"] for r in payload["results"]} == {"recon", "audit"}
    assert {item[2] for item in seen} == {"audit"}


@pytest.mark.asyncio
async def test_hierarchical_instructions_and_structured_compaction_resume(tmp_path: Path, monkeypatch):
    """Hierarchical CLAUDE.md + SCOPEFORGE.md + rules/*.md merge and /compact persists to RunStore."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "CLAUDE.md").write_text("Root CLAUDE instructions.", encoding="utf-8")
    (tmp_path / "SCOPEFORGE.md").write_text("Repo ScopeForge guidelines.", encoding="utf-8")
    rules_dir = tmp_path / ".scopeforge" / "rules"
    rules_dir.mkdir(parents=True)
    (rules_dir / "01-roe.md").write_text("Never touch .gov domains.", encoding="utf-8")

    home = tmp_path / "sf_home"
    orch, session, _ = _make_orchestrator(home)
    merged = orch._get_project_instructions()
    assert "Root CLAUDE instructions." in merged
    assert "Repo ScopeForge guidelines." in merged
    assert "Never touch .gov domains." in merged

    # RunStore session + LLM compaction checkpoint
    run_id = session.ensure_run(mission="Test structured compaction", mode="plan")
    fake_live = _FakeLiveChatModel(summary_text="- Goal: Audit auth\n- Files: app.py")
    long_history = [SystemMessage(content="sys"), HumanMessage(content="Audit app.py")]
    for i in range(14):
        long_history.append(HumanMessage(content=f"Step {i}"))
        long_history.append(AIMessage(content=f"Done step {i}"))

    compacted = await orch._compact_messages_with_llm(
        fake_live, long_history, max_messages=10, is_mock=False, run_id=run_id
    )
    assert len(compacted) < len(long_history)
    assert any("Audit auth" in str(m.content) for m in compacted)

    # Verify CLI /compact persists `context.compact` and survives --resume
    cli = ScopeForgeCLI(mode="plan", store_root=home, run_id=run_id)
    cli.chat_history = [
        HumanMessage(content="Audit auth endpoint"),
        AIMessage(content="Checked login handler"),
        HumanMessage(content="Focus on SSRF checks"),
        AIMessage(content="Found outbound fetch in proxy.py"),
    ]
    assert cli.handle_slash_command("/compact keep proxy findings") is True
    assert len(cli.chat_history) == 4
    assert "keep proxy findings" in str(cli.chat_history[0].content)

    events = [ev["method"] for ev in read_jsonl(session.store.run_dir(run_id) / "events.jsonl")]
    assert events.count("context.compact") >= 2

    restored_msgs = HarnessSession(store_root=home).restore_langchain_messages(run_id)
    assert any("keep proxy findings" in str(m.content) for m in restored_msgs)


def test_read_before_edit_staleness_guard(tmp_path: Path):
    """External modification after view_file blocks edit_file; sequential edits refresh snapshot."""
    sample = tmp_path / "sample.py"
    sample.write_text("value = 1\n", encoding="utf-8")

    ctx = SecurityRuntimeContext(mode="live", workspace=tmp_path)
    with use_security_context(ctx):
        viewed = json.loads(view_file.func(file_path=str(sample)))
        assert "value = 1" in viewed["content"]

        # Simulate out-of-band external write
        sample.write_text("value = 999\n", encoding="utf-8")
        stale_res = json.loads(
            edit_file.func(file_path=str(sample), target_content="value = 1", replacement_content="value = 2")
        )
        assert stale_res.get("stale") is True
        assert "modified on disk" in stale_res.get("error", "")
        assert sample.read_text(encoding="utf-8") == "value = 999\n"

        # Refresh read, apply first edit, then chain second edit immediately without re-reading
        view_file.func(file_path=str(sample))
        ok1 = json.loads(
            edit_file.func(file_path=str(sample), target_content="value = 999", replacement_content="value = 2")
        )
        assert ok1["status"] == "SUCCESS"
        ok2 = json.loads(
            edit_file.func(file_path=str(sample), target_content="value = 2", replacement_content="value = 3")
        )
        assert ok2["status"] == "SUCCESS"
        assert sample.read_text(encoding="utf-8") == "value = 3\n"

        # Strict opt-in enforce_read_before_edit rejects unread files until viewed
        unread = tmp_path / "unread.py"
        unread.write_text("x = 1\n", encoding="utf-8")
        ctx.enforce_read_before_edit = True
        blocked = json.loads(edit_file.func(file_path=str(unread), target_content="x = 1", replacement_content="x = 2"))
        assert blocked.get("stale") is True
        view_file.func(file_path=str(unread))
        ok_strict = json.loads(edit_file.func(file_path=str(unread), target_content="x = 1", replacement_content="x = 2"))
        assert ok_strict["status"] == "SUCCESS"


def test_permission_modes_scoped_rules_diff_preview_and_fail_closed(tmp_path: Path):
    """Granular permission modes, unified diff preview, and persistent rules preserve fail-closed gates."""
    target = tmp_path / "app.py"
    target.write_text("def greet():\n    return 'hi'\n", encoding="utf-8")

    # 1. plan-only denies mutating edits even without callback invocation
    gate_plan = ApprovalGateMiddleware(mode="live", permission_mode="plan-only", store_root=tmp_path)
    ok, reason, _ = gate_plan.before_tool("edit_file", {"file_path": str(target)}, {"agent": "dev"})
    assert ok is False
    assert "plan-only" in reason
    ok_read, _, _ = gate_plan.before_tool("view_file", {"file_path": str(target)}, {"agent": "dev"})
    assert ok_read is True

    # 2. accept-edits admits workspace edit_file in plan mode, but hard-gated tools STILL fail closed
    gate_accept = ApprovalGateMiddleware(approval_callback=None, mode="plan", permission_mode="accept-edits", store_root=tmp_path)
    ok_edit, _, _ = gate_accept.before_tool(
        "edit_file",
        {"file_path": str(target), "target_content": "'hi'", "replacement_content": "'hello'"},
        {"agent": "dev"},
    )
    assert ok_edit is True
    for sensitive, s_args in [
        ("falsifiable_poc_runner", {"url": "http://example.com"}),
        ("mcp_github_issue", {"id": 1}),
        ("bash_cli", {"command": "rm -rf ./tmp"}),
    ]:
        ok_s, r_s, _ = gate_accept.before_tool(sensitive, s_args, {"agent": "exploit"})
        assert ok_s is False
        assert "fail closed" in r_s

    # 3. Diff preview + suggested_rule on callback + fail-closed against wildcard allow for hard gates
    captured_reqs = []

    def _capture_allow(req):
        captured_reqs.append(req)
        return True

    gate_def = ApprovalGateMiddleware(approval_callback=_capture_allow, mode="plan", permission_mode="default", store_root=tmp_path)
    with use_security_context(SecurityRuntimeContext(mode="plan", workspace=tmp_path)):
        ok_diff, _, _ = gate_def.before_tool(
            "edit_file",
            {"file_path": str(target), "target_content": "'hi'", "replacement_content": "'hello'"},
            {"agent": "dev"},
        )
    assert ok_diff is True
    assert "-    return 'hi'" in captured_reqs[0].diff_preview
    assert "+    return 'hello'" in captured_reqs[0].diff_preview
    assert captured_reqs[0].suggested_rule == "edit_file"

    # Scoped rules persist across instances and hard-gated tools never trust `allow` rules
    gate_def.add_rule("allow", "bash_cli(pytest *)")
    gate_def.add_rule("allow", "*")
    gate_def.add_rule("deny", "bash_cli(pytest -k secret*)")

    gate_reloaded = ApprovalGateMiddleware(approval_callback=None, mode="plan", permission_mode="default", store_root=tmp_path)
    assert gate_reloaded.before_tool("bash_cli", {"command": "pytest -q"}, {"agent": "dev"})[0] is True
    denied, d_reason, _ = gate_reloaded.before_tool("bash_cli", {"command": "pytest -k secret_token"}, {"agent": "dev"})
    assert denied is False
    assert "deny rule" in d_reason
    # Wildcard allow still cannot bypass hard-gated rm -rf
    blocked_rm, rm_reason, _ = gate_reloaded.before_tool("bash_cli", {"command": "rm -rf ./x"}, {"agent": "dev"})
    assert blocked_rm is False
    assert "fail closed" in rm_reason


def test_cli_permissions_command_and_rule_save_callback(tmp_path: Path):
    """CLI `/permissions` and `[s]` Save Rule persist to permissions.json cleanly."""
    cli = ScopeForgeCLI(mode="plan", store_root=tmp_path, permission_mode="default")
    gate = cli.pipeline.get_middleware("ApprovalGate")
    assert gate is not None

    assert cli.handle_slash_command("/permissions mode accept-edits") is True
    assert gate.permission_mode == "accept-edits"
    assert cli.handle_slash_command("/permissions allow bash_cli(pytest *)") is True
    assert "bash_cli(pytest *)" in gate.rules["allow"]

    # Interactive `[s]` saves suggested_rule and approves
    with patch("builtins.input", return_value="s"):
        ok, _, _ = gate.before_tool("bash_cli", {"command": "ls -la"}, {"agent": "dev"})
    assert ok is True
    assert "bash_cli(ls *)" in gate.rules["allow"]

    assert cli.handle_slash_command("/permissions clear") is True
    assert gate.rules == {"allow": [], "deny": []}


@pytest.mark.asyncio
async def test_tui_permissions_and_compact_persistence(tmp_path: Path):
    """TUI `/permissions` updates ApprovalGate and `/compact` records RunStore checkpoints."""
    from scopeforge_engine.tui.app import ScopeForgeTUIApp

    app = ScopeForgeTUIApp(store_root=tmp_path, permission_mode="default")
    async with app.run_test() as pilot:
        app.run_id = app.session.ensure_run(mission="TUI Track 2 verification", mode="plan")
        app.chat_history = [
            HumanMessage(content="Inspect config"),
            AIMessage(content="Read settings"),
            HumanMessage(content="Tighten permissions"),
            AIMessage(content="Checked middleware"),
        ]
        app.handle_user_input("/permissions mode plan-only")
        gate = app.pipeline.get_middleware("ApprovalGate")
        assert gate is not None and gate.permission_mode == "plan-only"

        app.handle_user_input("/permissions allow bash_cli(pytest *)")
        assert "bash_cli(pytest *)" in gate.rules["allow"]

        app.handle_user_input("/compact tui checkpoint")
        await pilot.pause()
        events = [ev["method"] for ev in read_jsonl(app.session.store.run_dir(app.run_id) / "events.jsonl")]
        assert "context.compact" in events

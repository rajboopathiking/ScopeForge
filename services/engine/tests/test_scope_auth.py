"""Phase 1 acceptance: HITL-bound scope authorization.

Approve→register+persist (resume-safe); reject→never registers; replayed or
unbound approvals rejected; forbidden/metadata/private never prompted;
no-channel fail-closed; per-session ask budget enforced.
"""
import json
from pathlib import Path

import pytest

from scopeforge_engine.sec_tools.runtime import SecurityRuntimeContext, use_security_context

PUBLIC_IP = "93.184.216.34"  # example.com A record (public, no DNS needed)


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
    pipeline = create_default_pipeline(mode="live", authorized_scopes=[], store_root=tmp_path)
    orch = MultiAgentSecOpsOrchestrator(
        provider_manager=pm, pipeline=pipeline,
        rag=LlamaSecRAG(storage_dir=tmp_path / "rag_store"),
        wiki=SecWiki(wiki_dir=tmp_path / "wiki"),
        a2a_bus=A2ABus(log_path=tmp_path / "a2a_log.jsonl"),
        skill_manager=SkillManager(skills_dir=tmp_path / "skills"),
        mcp_bridge=MCPBridge(home=tmp_path),
        store_root=tmp_path, session=session,
    )
    return orch


def _approve_cb_factory(calls):
    def cb(payload):
        calls.append(payload)
        b = payload["approval_binding"]
        return {"answer": "Approve — add to scope",
                "approval_request_id": b["request_id"], "target": b["target"]}
    return cb


def _deny_cb_factory(calls):
    def cb(payload):
        calls.append(payload)
        b = payload["approval_binding"]
        return {"answer": "Deny",
                "approval_request_id": b["request_id"], "target": b["target"]}
    return cb


def _ctx(tmp_path, cb):
    return SecurityRuntimeContext(mode="live", workspace=tmp_path, question_callback=cb)


def test_approve_registers_and_unblocks(tmp_path):
    orch = _make_orch(tmp_path)
    calls = []
    gate = orch.pipeline.get_scope_gate()
    assert gate.before_tool("bash_cli", {"command": f"curl -s http://{PUBLIC_IP}/"}, {})[0] is False
    with use_security_context(_ctx(tmp_path, _approve_cb_factory(calls))):
        out = json.loads(orch._request_scope_authorization(PUBLIC_IP))
    assert out["status"] == "AUTHORIZED" and out["target"] == PUBLIC_IP
    assert PUBLIC_IP in gate.authorized_scopes
    assert gate.before_tool("bash_cli", {"command": f"curl -s http://{PUBLIC_IP}/"}, {})[0] is True
    assert len(calls) == 1


def test_reject_never_registers(tmp_path):
    orch = _make_orch(tmp_path)
    calls = []
    with use_security_context(_ctx(tmp_path, _deny_cb_factory(calls))):
        out = json.loads(orch._request_scope_authorization(PUBLIC_IP))
    assert out["status"] == "DENIED"
    gate = orch.pipeline.get_scope_gate()
    assert PUBLIC_IP not in gate.authorized_scopes


def test_unbound_and_replayed_approvals_rejected(tmp_path):
    orch = _make_orch(tmp_path)
    # Plain string answer (no binding echo) → fail closed.
    with use_security_context(_ctx(tmp_path, lambda p: "Approve — add to scope")):
        out = json.loads(orch._request_scope_authorization(PUBLIC_IP))
    assert out["status"] == "DENIED" and "unbound" in out["error"]

    # Replayed binding from a previous request for a different target → mismatch.
    captured = {}

    def cb(payload):
        if "first" not in captured:
            captured["first"] = {
                "answer": "Approve — add to scope",
                "approval_request_id": payload["approval_binding"]["request_id"],
                "target": payload["approval_binding"]["target"],
            }
            return captured["first"]
        return captured["first"]  # replay stale binding

    with use_security_context(_ctx(tmp_path, cb)):
        first = json.loads(orch._request_scope_authorization(PUBLIC_IP))
        assert first["status"] == "AUTHORIZED"
        second = json.loads(orch._request_scope_authorization("8.8.8.8"))
    assert second["status"] == "DENIED" and "mismatch" in second["error"]


def test_no_channel_fails_closed(tmp_path):
    orch = _make_orch(tmp_path)
    orch.question_callback = None
    with use_security_context(SecurityRuntimeContext(mode="live", workspace=tmp_path)):
        out = json.loads(orch._request_scope_authorization(PUBLIC_IP))
    assert out["status"] == "DENIED" and "no interactive" in out["error"]


def test_forbidden_metadata_private_never_prompted(tmp_path):
    orch = _make_orch(tmp_path)
    calls = []
    with use_security_context(_ctx(tmp_path, _approve_cb_factory(calls))):
        for target in ("evil.gov", "169.254.169.254", "192.168.1.5", "sub.evil.mil"):
            out = json.loads(orch._request_scope_authorization(target))
            assert out["status"] == "DENIED", target
    assert calls == [], "forbidden/metadata/private targets must never reach the prompt"


def test_approval_persists_across_resume(tmp_path):
    orch = _make_orch(tmp_path)
    rid = orch.session.ensure_run(mode="live", pipeline=orch.pipeline)
    with use_security_context(_ctx(tmp_path, _approve_cb_factory([]))):
        out = json.loads(orch._request_scope_authorization(PUBLIC_IP))
    assert out["status"] == "AUTHORIZED"

    from scopeforge_engine.session import HarnessSession

    fresh = HarnessSession(store_root=tmp_path)
    eng = fresh.store.get_engagement(rid)
    assert any(PUBLIC_IP in a for a in eng.get("included_assets", [])), eng.get("included_assets")
    picked = fresh.select_resume_target(True)
    assert picked == rid


def test_scope_ask_rate_limit(tmp_path):
    orch = _make_orch(tmp_path)
    calls = []
    with use_security_context(_ctx(tmp_path, _deny_cb_factory(calls))):
        for i in range(4):
            out = json.loads(orch._request_scope_authorization(f"93.184.216.{40 + i}"))
            assert out["status"] == "DENIED"
    assert len(calls) == 3, "4th ask must be rate-limited without prompting"


def test_tool_registered_and_invocable(tmp_path):
    orch = _make_orch(tmp_path)
    tools = {t.name: t for t in orch._get_orchestrator_tools()}
    assert "add_authorized_scope" in tools
    with use_security_context(_ctx(tmp_path, _approve_cb_factory([]))):
        out = json.loads(tools["add_authorized_scope"].invoke({"target": PUBLIC_IP}))
    assert out["status"] == "AUTHORIZED"

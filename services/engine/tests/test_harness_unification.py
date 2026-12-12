"""End-to-end tests for unified ScopeForge harness: RunStore, EvidenceVault, ProofGate, --resume, and TUI/CLI parity."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import httpx
import pytest
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

from scopeforge_engine.agents.graph import MultiAgentSecOpsOrchestrator
from scopeforge_engine.cli import ScopeForgeCLI
from scopeforge_engine.db import query as db_query
from scopeforge_engine.db import rebuild as db_rebuild
from scopeforge_engine.egress import Egress as RealEgress
from scopeforge_engine.evidence import EvidenceVault
from scopeforge_engine.runs import RunStore
from scopeforge_engine.session import HarnessSession
from scopeforge_engine.store import read_jsonl
from scopeforge_engine.tui.app import ScopeForgeTUIApp


def test_scopeforge_home_isolation_across_subsystems(tmp_path: Path, monkeypatch):
    iso = tmp_path / "isolated_home"
    monkeypatch.setenv("SCOPEFORGE_HOME", str(iso))

    orch = MultiAgentSecOpsOrchestrator()
    assert orch.store_root == iso
    assert orch.run_store.home == iso
    assert orch.wiki.wiki_dir == iso / "wiki"
    assert orch.rag.storage_dir == iso / "rag_store"
    assert orch.a2a_bus.log_path == iso / "a2a_log.jsonl"
    assert orch.skill_mgr.skills_dir == iso / "skills"
    assert orch.mcp.home == iso
    assert orch.custom_loader.agents_dir == iso / "agents"

    cli = ScopeForgeCLI()
    assert cli.store_root == iso
    assert Path(cli.history_file).parent == iso


@pytest.mark.asyncio
async def test_orchestrator_persists_runstore_events_usage_and_evidence_vault(tmp_path: Path, monkeypatch):
    iso = tmp_path / "sf_home"
    monkeypatch.setenv("SCOPEFORGE_HOME", str(iso))

    orch = MultiAgentSecOpsOrchestrator(store_root=iso)

    class MockToolModel:
        def bind_tools(self, tools):
            return self

        async def astream(self, messages):
            if not any(isinstance(m, ToolMessage) for m in messages):
                yield AIMessage(
                    content="",
                    tool_calls=[
                        {
                            "id": "call_ev_1",
                            "name": "evidence_recorder",
                            "args": {
                                "title": "Auth Header Trace",
                                "artifact_type": "http_dump",
                                "content": "GET /api/orders\nAuthorization: Bearer sk-ant-secret12345678901234567890\n",
                            },
                        }
                    ],
                )
            else:
                yield AIMessage(
                    content="Recorded evidence artifact safely.",
                    usage_metadata={"input_tokens": 120, "output_tokens": 30, "total_tokens": 150},
                )

    orch.provider_mgr.get_chat_model = lambda: MockToolModel()
    orch.provider_mgr.get_active_config = lambda: type(
        "Cfg", (), {"provider": "mock", "model": "mock-unified", "name": "mock-unified"}
    )()

    res = await orch.run(
        "inspect auth header sk-or-v1-abc12345678901234567890abcde",
        mode="plan",
        scope=["app.example.com"],
    )

    rid = res["run_id"]
    assert rid == "run_0001"
    assert res["evidence_store"] == ["E-001"]

    store = RunStore(iso)
    run_state = store.get_run(rid)
    assert run_state["mode"] == "plan"
    assert run_state["status"] == "active"
    assert run_state["events"] >= 4

    vault = EvidenceVault(store, rid)
    ev_list = vault.list()
    assert len(ev_list) == 1
    assert ev_list[0]["evidence_id"] == "E-001"
    assert vault.verify("E-001") is True

    events = read_jsonl(store.run_dir(rid) / "events.jsonl")
    methods = [e["method"] for e in events]
    assert "chat.user" in methods
    assert "tool.call" in methods
    assert "tool.result" in methods
    assert "chat.assistant" in methods
    seqs = [e["seq"] for e in events]
    assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs)

    # Secrets are scrubbed before writing into events.jsonl
    events_raw = (store.run_dir(rid) / "events.jsonl").read_text(encoding="utf-8")
    assert "sk-or-v1-abc1234567890" not in events_raw
    assert "sk-ant-secret1234567890" not in events_raw

    usage = read_jsonl(store.run_dir(rid) / "model-usage.jsonl")
    assert len(usage) == 1
    assert usage[0]["input_tokens"] == 120
    assert usage[0]["output_tokens"] == 30


@pytest.mark.asyncio
async def test_cli_resume_and_cross_surface_server_run_interop(tmp_path: Path, monkeypatch):
    iso = tmp_path / "sf_resume"
    monkeypatch.setenv("SCOPEFORGE_HOME", str(iso))

    # 1. Start a session in ScopeForgeCLI and run two turns
    cli = ScopeForgeCLI(mode="plan", scope=["api.example.com"], store_root=iso)
    cli.provider_mgr.set_active_provider("mock-secops")

    await cli.execute_mission("Hello ScopeForge")
    rid = cli.run_id
    assert rid == "run_0001"

    cli.handle_slash_command("/mode artifacts")
    cli.handle_slash_command("/scope add portal.example.com")
    await cli.execute_mission("Explain CORS misconfiguration checks")

    # 2. Resume latest in a fresh CLI instance
    cli2 = ScopeForgeCLI(resume="latest", store_root=iso)
    assert cli2.run_id == rid
    assert cli2.sec_mode == "artifacts"
    assert "api.example.com" in cli2.current_scope
    assert "portal.example.com" in cli2.current_scope
    assert len(cli2.chat_history) == 4
    assert isinstance(cli2.chat_history[0], HumanMessage)
    assert isinstance(cli2.chat_history[1], AIMessage)

    # 3. Explicit --mode overrides saved run mode on --resume without wiping scope
    cli3 = ScopeForgeCLI(mode="live", resume=rid, store_root=iso, mode_explicit=True)
    assert cli3.run_id == rid
    assert cli3.sec_mode == "live"
    assert "portal.example.com" in cli3.current_scope

    # 4. Resume a RunStore run created externally (e.g. by server.py / apps/terminal)
    store = RunStore(iso)
    ext_run = store.create_run(
        mode="live",
        engagement={
            "program_name": "External Lab",
            "policy_source": "lab:tenancy-demo",
            "included_assets": ["http://127.0.0.1:9001"],
            "policy": {
                "include": [{"host": "127.0.0.1", "scheme": "http", "port": 9001, "allow_private": True}],
                "exclude": [],
                "budgets": {"requests_total": 25},
            },
        },
    )
    ext_rid = ext_run["run_id"]
    cli_ext = ScopeForgeCLI(resume=ext_rid, store_root=iso)
    assert cli_ext.run_id == ext_rid
    assert cli_ext.sec_mode == "live"
    # ScopeGate removed entirely; resumed scope is surfaced through the
    # pipeline's authorized_scopes and the CLI's current_scope tracking.
    assert not hasattr(cli_ext.pipeline, "get_scope_gate")
    assert "http://127.0.0.1:9001" in cli_ext.pipeline.authorized_scopes
    assert "http://127.0.0.1:9001" in cli_ext.current_scope

    # 5. Textual TUI resume restores mode, scope, findings, and chat history
    app = ScopeForgeTUIApp(resume=rid, store_root=iso)
    assert app.run_id == rid
    assert app.sec_mode == "live"
    assert len(app.chat_history) == 4
    async with app.run_test() as pilot:
        pilot.app.handle_user_input("/run status")
        await pilot.pause()
        assert pilot.app.run_id == rid


def test_end_to_end_plan_workflow_policy_poc_proofgate_report_and_export(tmp_path: Path, monkeypatch):
    import scopeforge_engine.sec_tools.tools as sec_tools_mod

    iso = tmp_path / "sf_workflow"
    monkeypatch.setenv("SCOPEFORGE_HOME", str(iso))
    monkeypatch.chdir(tmp_path)

    policy_file = tmp_path / "roe.json"
    policy_file.write_text(
        json.dumps(
            {
                "program_name": "Tenancy Verification",
                "policy_source": "operator:roe.json",
                "mode": "live",
                "include": [{"host": "app.example.com", "scheme": "https", "port": 443}],
                "methods_allow": ["GET", "POST"],
                "budgets": {"requests_total": 20, "max_concurrency": 2},
            }
        ),
        encoding="utf-8",
    )

    def _handler(request: httpx.Request) -> httpx.Response:
        actor = request.headers.get("x-actor")
        if request.url.path == "/api/orders/b-1" and actor == "actor-a":
            return httpx.Response(200, json={"owner": "actor-b", "secret": "leak"})
        return httpx.Response(200, json={"owner": "actor-a"})

    transport = httpx.MockTransport(_handler)

    def _patched_egress(**kwargs):
        kwargs["client"] = httpx.AsyncClient(transport=transport)
        kwargs["resolver"] = lambda _h: ["93.184.216.34"]
        return RealEgress(**kwargs)

    monkeypatch.setattr(sec_tools_mod, "Egress", _patched_egress)

    cli = ScopeForgeCLI(mode="plan", store_root=iso)
    assert cli.handle_slash_command(f"/policy import {policy_file}") is True
    assert cli.run_id == "run_0001"
    assert cli.sec_mode == "live"
    assert "app.example.com" in cli.current_scope

    # Create an unverified lead case that MUST be refused by ProofGate
    assert (
        cli.handle_slash_command(
            "/case new T02.1 https://app.example.com | Unverified lead | Must enforce ownership"
        )
        is True
    )
    assert cli.handle_slash_command("/case promote C-0001") is True
    assert cli.session_mgr.store.get_case("run_0001", "C-0001")["result"] == "queued"

    # Run falsifiable_poc_runner bound to SecurityRuntimeContext(run_store, run_id)
    from scopeforge_engine.sec_tools.runtime import SecurityRuntimeContext, use_security_context

    eng = cli.session_mgr.store.get_engagement("run_0001")
    from scopeforge_engine.policy import ApprovalLedger, BudgetTracker, policy_from_engagement

    ctx = SecurityRuntimeContext(
        mode="live",
        policy=policy_from_engagement(eng),
        budgets=BudgetTracker(),
        approvals=ApprovalLedger(),
        workspace=tmp_path,
        run_store=cli.session_mgr.store,
        run_id="run_0001",
        actor_sessions={
            "actor-a": {"https://app.example.com:443": {"X-Actor": "actor-a"}},
        },
    )
    with use_security_context(ctx):
        poc_out = json.loads(
            sec_tools_mod.falsifiable_poc_runner.invoke(
                {
                    "hypothesis": "Cross-tenant order export exposes actor-b data to actor-a",
                    "target": "https://app.example.com",
                    "payload_type": "idor_cross_actor",
                    "baseline_request": json.dumps(
                        {"method": "GET", "path": "/api/orders/a-1", "actor_ref": "actor-a"}
                    ),
                    "variant_request": json.dumps(
                        {"method": "GET", "path": "/api/orders/b-1", "actor_ref": "actor-a"}
                    ),
                    "expected_rule": "actor-a must receive 403/404 on actor-b order",
                }
            )
        )

    assert poc_out["case_id"] == "C-0002"
    assert poc_out["evidence_ids"] == ["E-001", "E-002"]
    assert poc_out["proof_gate"]["passed"] is True

    # Promote C-0002 through ProofGate, build finding report, closeout summary, export bundle, rebuild SQLite
    assert cli.handle_slash_command("/case promote C-0002") is True
    assert cli.session_mgr.store.get_case("run_0001", "C-0002")["result"] == "validated_finding"

    assert cli.handle_slash_command("/report case C-0002") is True
    report_path = cli.session_mgr.store.run_dir("run_0001") / "findings" / "F-0001" / "report.md"
    assert report_path.is_file()
    assert "Cross-tenant order export" in report_path.read_text(encoding="utf-8")

    assert cli.handle_slash_command("/report closeout") is True
    summary_path = cli.session_mgr.store.run_dir("run_0001") / "summary.md"
    assert summary_path.is_file()
    assert "1 validated finding(s)" in summary_path.read_text(encoding="utf-8")

    assert cli.handle_slash_command("/bundle") is True
    exports = list(cli.session_mgr.store.run_dir("run_0001").glob("export-*.tar.gz"))
    assert len(exports) == 1

    counts = db_rebuild(iso)
    assert counts["runs"] == 1
    assert counts["cases"] == 2
    assert counts["evidence"] == 2
    rows = db_query(iso / "index.sqlite3", "SELECT evidence_id FROM evidence ORDER BY evidence_id")
    assert [r["evidence_id"] for r in rows] == ["E-001", "E-002"]


def test_cli_main_resume_flag_routing(tmp_path: Path, monkeypatch):
    from scopeforge_engine.cli import main

    iso = tmp_path / "sf_main"
    monkeypatch.setenv("SCOPEFORGE_HOME", str(iso))
    sess = HarnessSession(store_root=iso)
    rid = sess.ensure_run(mode="artifacts", mission="audit har")
    sess.record_turn(
        rid,
        user_message="check har",
        assistant_message="checked har",
        active_agent="audit",
        mode="artifacts",
    )

    called = {}

    async def _fake_repl(self):
        called["run_id"] = self.run_id
        called["mode"] = self.sec_mode
        called["history_len"] = len(self.chat_history)

    monkeypatch.setattr(ScopeForgeCLI, "run_repl", _fake_repl)
    monkeypatch.setattr(sys, "argv", ["scopeforge", "--resume"])
    main()

    assert called["run_id"] == rid
    assert called["mode"] == "artifacts"
    assert called["history_len"] == 2


@pytest.mark.asyncio
async def test_report_node_and_orchestrator_workflow_tools_use_runstore(tmp_path: Path, monkeypatch):
    iso = tmp_path / "sf_tools"
    monkeypatch.setenv("SCOPEFORGE_HOME", str(iso))

    orch = MultiAgentSecOpsOrchestrator(store_root=iso)
    orch.provider_mgr.set_active_provider("mock-secops")
    rid = orch.session.ensure_run(mode="plan", pipeline=orch.pipeline, mission="verify workflow tools")

    vault = EvidenceVault(orch.run_store, rid)
    ev1 = vault.import_bytes(b"HTTP/1.1 200 OK\n", source_type="http", asset="https://app.example.com")
    ev2 = vault.import_bytes(b"HTTP/1.1 200 OK leak\n", source_type="http", asset="https://app.example.com")

    tools_by_name = {t.name: t for t in orch._get_orchestrator_tools()}
    from scopeforge_engine.sec_tools.runtime import SecurityRuntimeContext, use_security_context

    ctx = SecurityRuntimeContext(mode="plan", workspace=tmp_path, run_store=orch.run_store, run_id=rid)
    with use_security_context(ctx):
        c_res = json.loads(
            tools_by_name["run_create_case"].invoke(
                {
                    "check_id": "T02.1",
                    "asset": "https://app.example.com/orders",
                    "hypothesis": "IDOR leaks cross-tenant order",
                    "expected_rule": "Returns 403 for foreign tenant",
                    "baseline": "GET /orders/1 as owner -> 200",
                    "changed_variable": "order_id=2",
                    "observable_result": "200 instead of 403",
                    "stopping_point": "1 baseline + 1 variant",
                }
            )
        )
        cid = c_res["case"]["case_id"]
        assert cid == "C-0001"

        # Cannot promote without evidence refs
        denied = json.loads(
            tools_by_name["run_verify_case"].invoke({"case_id": cid, "promote_if_passed": True})
        )
        assert denied["allowed"] is False
        assert "no evidence references" in "; ".join(denied["gaps"])

        orch.run_store.update_case(
            rid,
            cid,
            evidence_refs=[ev1["evidence_id"], ev2["evidence_id"]],
            observed_behavior="Foreign order returned 200 OK",
            result="lead",
        )
        promoted = json.loads(
            tools_by_name["run_verify_case"].invoke({"case_id": cid, "promote_if_passed": True})
        )
        assert promoted["allowed"] is True
        assert promoted["verdict"] == "validated_finding"

        ev_listed = json.loads(tools_by_name["run_list_evidence"].invoke({}))
        assert ev_listed["count"] == 2
        cases_listed = json.loads(tools_by_name["run_list_cases"].invoke({}))
        assert cases_listed["count"] == 1

    rep = await orch.run("compile report", mode="plan", forced_agent="report", run_id=rid)
    rep_text = rep["messages"][-1].content
    assert "C-0001" in rep_text
    assert "1 validated finding(s)" in rep_text


def test_resume_empty_runstore_handles_cleanly(tmp_path: Path, monkeypatch):
    iso = tmp_path / "sf_empty"
    monkeypatch.setenv("SCOPEFORGE_HOME", str(iso))

    cli = ScopeForgeCLI(resume="latest", store_root=iso)
    assert cli.run_id is None
    assert cli.handle_slash_command("/resume") is True


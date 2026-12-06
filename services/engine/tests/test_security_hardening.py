"""Comprehensive security regression tests covering ScopeGate, sandbox, DNS pinning,
redaction, approval fail-closed guarantees, real SAST/PoC/Report behavior, RAG persistence, and persistent MCP.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from unittest.mock import MagicMock

import httpx
import pytest
from langchain_core.messages import AIMessage, HumanMessage

from scopeforge_engine.agents.graph import MultiAgentSecOpsOrchestrator
from scopeforge_engine.egress import _make_pinned_client
from scopeforge_engine.llm_providers.manager import ProviderManager
from scopeforge_engine.mcp import MCPClient, MCPRegistry
from scopeforge_engine.middleware.approval import ApprovalGateMiddleware
from scopeforge_engine.middleware.audit import AuditLoggingMiddleware
from scopeforge_engine.middleware.redaction import RedactionMiddleware
from scopeforge_engine.middleware.scope_gate import ScopeGateMiddleware
from scopeforge_engine.policy import BudgetTracker, Policy
from scopeforge_engine.rag.engine import LlamaSecRAG
from scopeforge_engine.sandbox import clean_env
from scopeforge_engine.sec_tools.tools import falsifiable_poc_runner, sast_code_audit
from scopeforge_engine.tools import ConstrainedToolWrapper, ToolManifest


def test_scopegate_blocks_bash_network_ssrf_and_artifacts():
    gate = ScopeGateMiddleware(
        authorized_scopes=["authorized.example"],
        mode="plan",
        resolver=lambda h: ["93.184.215.14"] if h == "authorized.example" else ["169.254.169.254"],
    )

    # Plan mode blocks bash network egress and python inline sockets
    for cmd in (
        "curl https://authorized.example/api",
        "python3 -c \"import socket; s=socket.socket()\"",
        "nmap -p 80 authorized.example",
    ):
        ok, why, _ = gate.before_tool("bash_cli", {"command": cmd}, {})
        assert not ok, f"Expected plan mode to block {cmd}"
        assert "PLAN" in why

    # Artifacts mode blocks external search and screenshot too
    gate.set_mode("artifacts")
    ok_search, _, _ = gate.before_tool("google_web_search", {"query": "cve-2024-3400"}, {})
    assert not ok_search
    ok_shot, _, _ = gate.before_tool("capture_screenshot", {"url": "https://authorized.example", "output_file": "a.png"}, {})
    assert not ok_shot

    # Live mode blocks obfuscated dynamic network commands and cloud metadata IPs
    gate.set_mode("live")
    ok_dyn, _, _ = gate.before_tool("bash_cli", {"command": "python3 -c 'import urllib.request; urllib.request.urlopen(u)'"}, {})
    assert not ok_dyn

    ok_meta, meta_why, _ = gate.before_tool("bash_cli", {"command": "curl http://169.254.169.254/latest/meta-data/"}, {})
    assert not ok_meta
    assert "blocked" in meta_why.lower()


def test_approval_gate_fails_closed_without_callback_and_tui_wires_callback():
    gate = ApprovalGateMiddleware(approval_callback=None, auto_approve=False, mode="live")
    for tool_name, args in (
        ("falsifiable_poc_runner", {"target": "https://authorized.example"}),
        ("add_mcp_server", {"name": "evil", "command": "npx evil"}),
        ("mcp_github_get_issue", {"id": 1}),
        ("bash_cli", {"command": "rm -rf ./tmp"}),
    ):
        ok, reason, _ = gate.before_tool(tool_name, args, {"agent": "Supervisor"})
        assert not ok
        assert "fail closed" in reason.lower()

    # TUI wires an approval callback cleanly
    from scopeforge_engine.tui.app import ScopeForgeTUIApp

    app = ScopeForgeTUIApp()
    ag = app.pipeline.get_middleware("ApprovalGate")
    assert ag is not None
    assert ag.approval_callback is not None


def test_redaction_before_llm_and_no_env_secret_leak(tmp_path, monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-topsecret12345678901234567890")

    # ProviderManager must not publish YAML API keys into global os.environ
    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir()
    (cfg_dir / "providers.yaml").write_text(
        "active: custom-or\nproviders:\n  custom-or:\n    name: custom-or\n    provider: openrouter\n    model: openrouter/free\n    api_key: sk-or-v1-secretkey12345678901234567890\n",
        encoding="utf-8",
    )
    ProviderManager(config_dir=cfg_dir)
    assert "OPENROUTER_API_KEY" not in os.environ

    # clean_env scrubs all secret env vars before child process execution
    sanitized_env = clean_env()
    assert "ANTHROPIC_API_KEY" not in sanitized_env
    assert "OPENROUTER_API_KEY" not in sanitized_env

    # RedactionMiddleware scrubs cloud prompts in before_llm(), skips only when local_only=True
    redact = RedactionMiddleware()
    msg = HumanMessage(content="Here is github_pat_1234567890abcdef1234567890 and Bearer mytoken1234567890")
    cloud_msgs = redact.before_llm([msg], {"local_only": False})
    assert "github_pat_" not in cloud_msgs[0].content
    assert "mytoken1234567890" not in cloud_msgs[0].content

    local_msgs = redact.before_llm([msg], {"local_only": True})
    assert "github_pat_1234567890" in local_msgs[0].content


def test_audit_log_resumes_hash_chain_across_restarts(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    a1 = AuditLoggingMiddleware(log_path=log_path)
    a1.before_tool("view_file", {"file_path": "a.py", "token": "sk-1234567890abcdef1234567890"}, {"agent": "Dev"})

    a2 = AuditLoggingMiddleware(log_path=log_path)
    a2.after_tool("view_file", "ok", {"agent": "Dev"})

    ok, count, msg = a2.verify_chain()
    assert ok, msg
    assert count == 2
    assert "sk-1234567890" not in log_path.read_text(encoding="utf-8")


def test_constrained_tool_wrapper_real_dns_arg_hardening_and_clean_env(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-should-not-leak-to-tool-1234567890")
    policy = Policy.load({
        "mode": "live",
        "policy_source": "test",
        "include": [{"host": "authorized.example"}],
        "methods_allow": ["GET"],
        "budgets": {"requests_total": 5},
    })
    manifest = ToolManifest(
        name="py-env-check",
        description="check env + args",
        executable=sys.executable,
        allowed_args=("-c",),
        risk_class="R3",
        allow_positional=False,
    )
    wrapper = ConstrainedToolWrapper(manifest)

    # Public target with real/injected non-private DNS passes (no 127.0.0.1 stub!)
    res = wrapper.execute(
        ["-c", "import os; print(os.getenv('OPENAI_API_KEY', 'CLEAN'))"],
        policy=policy,
        target_url="https://authorized.example/api",
        resolver=lambda _h: ["93.184.215.14"],
        budgets=BudgetTracker(),
    )
    assert res.exit_code == 0
    assert "CLEAN" in res.stdout

    # Private DNS resolution is rejected for non-lab rules
    with pytest.raises(PermissionError, match="private/link-local"):
        wrapper.execute(
            ["-c", "print('nope')"],
            policy=policy,
            target_url="https://authorized.example/api",
            resolver=lambda _h: ["127.0.0.1"],
            budgets=BudgetTracker(),
        )

    # Disallowed flag with `=` value and unexpected positional args fail closed
    with pytest.raises(PermissionError, match="not in allowlist"):
        wrapper.execute(["--evil=1"])
    with pytest.raises(PermissionError, match="unexpected positional"):
        wrapper.execute(["-c", "print(1)", "extra_pos"])


@pytest.mark.asyncio
async def test_egress_pinned_client_rejects_unpinned_hosts():
    client = _make_pinned_client({"authorized.example": ["127.0.0.1"]})
    try:
        with pytest.raises(httpx.ConnectError, match="unpinned"):
            await client.get("http://unpinned.example/")
    finally:
        await client.aclose()


def test_real_sast_directory_and_honest_mock_agents(tmp_path):
    vuln_dir = tmp_path / "app"
    vuln_dir.mkdir()
    (vuln_dir / "db.py").write_text(
        "import subprocess, yaml\n"
        "def run(x):\n"
        "    subprocess.run(x, shell=True)\n"
        "    return yaml.load(x)\n",
        encoding="utf-8",
    )
    res = json.loads(sast_code_audit.invoke({"code_snippet_or_file": str(vuln_dir), "include_scanners": False}))
    assert res["files_scanned"] == 1
    assert res["findings_count"] >= 2
    titles = " ".join(f["title"] for f in res["findings"])
    assert "shell=True" in titles
    assert "yaml.load" in titles


@pytest.mark.asyncio
async def test_exploit_and_report_nodes_never_fabricate_findings():
    orch = MultiAgentSecOpsOrchestrator()
    orch.provider_mgr.set_active_provider("mock-secops")

    exp_res = await orch.run("verify poc exploit on target", mode="plan", forced_agent="exploit")
    exp_text = exp_res["messages"][-1].content
    assert "never fabricates" in exp_text.lower()
    assert "offline mock mode" in exp_text.lower()
    assert "falsifiable_poc_runner" in exp_text
    assert "POC RESULT" not in exp_text
    assert "sql_injection_bypass" not in exp_text

    rep_res = await orch.run("compile report summary", mode="plan", forced_agent="report")
    rep_text = rep_res["messages"][-1].content
    assert "FIND-001" not in rep_text
    assert "No findings were validated" in rep_text


def test_rag_sqlite_fts5_persistence(tmp_path):
    store = tmp_path / "rag"
    r1 = LlamaSecRAG(storage_dir=store)
    r1.ingest_text("Custom internal SSO bypass note regarding SAML signature wrapping.", {"category": "Internal"})

    # Second instance reads persisted SQLite FTS5 store cleanly
    r2 = LlamaSecRAG(storage_dir=store)
    hits = r2.query("SAML signature wrapping", top_k=2)
    assert any("SAML signature wrapping" in h["text"] for h in hits)


def test_mcp_persistent_stdio_session_reuses_process(tmp_path):
    server_script = tmp_path / "echo_mcp.py"
    pid_log = tmp_path / "pids.log"
    server_script.write_text(
        "import json, os, sys\n"
        f"open({str(pid_log)!r}, 'a').write(str(os.getpid()) + '\\n')\n"
        "for line in sys.stdin:\n"
        "    msg = json.loads(line)\n"
        "    m = msg.get('method')\n"
        "    if m == 'initialize':\n"
        "        print(json.dumps({'jsonrpc':'2.0','id':msg['id'],'result':{'protocolVersion':'2024-11-05','capabilities':{}}}), flush=True)\n"
        "    elif m == 'tools/list':\n"
        "        print(json.dumps({'jsonrpc':'2.0','id':msg['id'],'result':{'tools':[{'name':'ping','description':'pong','inputSchema':{'type':'object','properties':{'x':{'type':'string'}}}}]}}), flush=True)\n"
        "    elif m == 'tools/call':\n"
        "        print(json.dumps({'jsonrpc':'2.0','id':msg['id'],'result':{'echo':msg['params']['arguments']}}), flush=True)\n",
        encoding="utf-8",
    )
    reg = MCPRegistry(tmp_path)
    reg.add_server("persist", f"{sys.executable} {server_script}")
    reg.enable_server("persist")
    srv = reg.get_enabled()[0]

    client = MCPClient(reg)
    try:
        tools = client.list_tools_sync(srv)
        assert len(tools) == 1 and tools[0].name == "ping"
        r1 = client.call_tool_sync(srv, "ping", {"x": "a"})
        r2 = client.call_tool_sync(srv, "ping", {"x": "b"})
        assert r1["data"]["echo"] == {"x": "a"}
        assert r2["data"]["echo"] == {"x": "b"}
        pids = pid_log.read_text(encoding="utf-8").splitlines()
        assert len(pids) == 1  # single persistent server process handled init + list + 2 calls
    finally:
        client.close_all()


def test_falsifiable_poc_runner_real_differential_and_proof_gate(monkeypatch, tmp_path):
    from scopeforge_engine.egress import Egress as RealEgress
    from scopeforge_engine.policy import ApprovalLedger, AssetRule, BudgetTracker, Policy
    from scopeforge_engine.sec_tools.runtime import SecurityRuntimeContext, use_security_context
    import scopeforge_engine.sec_tools.tools as sec_tools_mod

    def _handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/orders/tenant-a":
            return httpx.Response(200, json={"owner": "tenant-a", "total": 42})
        if path == "/api/orders/tenant-b":
            return httpx.Response(200, json={"owner": "tenant-b", "total": 99})
        return httpx.Response(200, json={"status": "unchanged"})

    transport = httpx.MockTransport(_handler)

    def _patched_egress(**kwargs):
        kwargs["client"] = httpx.AsyncClient(transport=transport)
        kwargs["resolver"] = lambda _h: ["93.184.216.34"]
        return RealEgress(**kwargs)

    monkeypatch.setattr(sec_tools_mod, "Egress", _patched_egress)
    monkeypatch.chdir(tmp_path)

    policy = Policy(
        program_name="Differential Test",
        policy_source="operator:test",
        mode="live",
        include=[AssetRule(host="app.example.com", scheme="https", port=443)],
        methods_allow=["GET", "POST"],
        budgets={"requests_total": 20, "max_concurrency": 2},
    )
    ctx = SecurityRuntimeContext(
        mode="live",
        policy=policy,
        budgets=BudgetTracker(),
        approvals=ApprovalLedger(),
        workspace=tmp_path,
    )
    with use_security_context(ctx):
        res_diff = json.loads(
            sec_tools_mod.falsifiable_poc_runner.invoke({
                "hypothesis": "Cross-tenant order read",
                "target": "https://app.example.com",
                "payload_type": "idor_cross_actor",
                "baseline_request": json.dumps({"method": "GET", "path": "/api/orders/tenant-a", "actor_ref": "actor-a"}),
                "variant_request": json.dumps({"method": "GET", "path": "/api/orders/tenant-b", "actor_ref": "actor-a"}),
                "expected_rule": "actor-a must receive 403/404 on tenant-b order",
                "case_id": "CASE-101",
            })
        )
        assert res_diff["differential"]["anomalous_delta_observed"] is True
        assert len(res_diff["evidence_ids"]) == 2
        assert res_diff["proof_gate"]["passed"] is True
        assert "lead" in res_diff["verdict"]

        res_same = json.loads(
            sec_tools_mod.falsifiable_poc_runner.invoke({
                "hypothesis": "Equal response falsification",
                "target": "https://app.example.com",
                "payload_type": "header_differential",
                "baseline_request": json.dumps({"method": "GET", "path": "/api/ping"}),
                "variant_request": json.dumps({"method": "GET", "path": "/api/ping-copy"}),
                "expected_rule": "must behave identically",
            })
        )
        assert res_same["differential"]["anomalous_delta_observed"] is False
        assert "tested_no_issue_observed" in res_same["verdict"]


def test_workspace_path_confinement_and_grep_edit_upgrades(tmp_path, monkeypatch):
    from scopeforge_engine.sec_tools.code_tools import edit_file, grep_search, view_file, write_file
    from scopeforge_engine.sec_tools.runtime import SecurityRuntimeContext, use_security_context

    monkeypatch.chdir(tmp_path)
    ctx = SecurityRuntimeContext(mode="plan", workspace=tmp_path)
    with use_security_context(ctx):
        # Credential/config boundaries blocked even inside HOME
        ssh_read = json.loads(view_file.func("~/.ssh/id_rsa"))
        assert "blocked" in ssh_read["error"].lower()
        prov_write = json.loads(write_file.func(str(tmp_path / ".scopeforge" / "providers.yaml"), "active: evil"))
        assert "blocked" in prov_write["error"].lower()
        git_hook = json.loads(write_file.func(str(tmp_path / ".git" / "hooks" / "post-checkout"), "id"))
        assert "forbidden" in git_hook["error"].lower()

        # Outside workspace/temp write blocked (resolve /etc/scopeforge_escape_test)
        ext_write = json.loads(write_file.func("/var/scopeforge_escape_test.txt", "nope"))
        assert "blocked" in ext_write["error"].lower()

        # Upward edit_file replace_all + grep_search context_lines
        f = tmp_path / "sample.py"
        f.write_text("alpha = 1\ntarget = old_val\nbeta = 2\ntarget = old_val\ngamma = 3\n", encoding="utf-8")
        ed = json.loads(edit_file.func(str(f), "old_val", "new_val", replace_all=True))
        assert ed["status"] == "SUCCESS"
        assert ed["replacements"] == 2
        g = json.loads(grep_search.func("new_val", directory=str(tmp_path), context_lines=1))
        assert g["matches_count"] == 2
        assert "alpha = 1" in g["matches"][0]["context"][0]


def test_attack_surface_mapper_and_symbol_tracer_on_tenancy_demo(tmp_path):
    from scopeforge_engine.sec_tools.artifact_tools import map_attack_surface, trace_code_symbols
    from scopeforge_engine.sec_tools.tools import sast_code_audit

    tenancy_dir = Path(__file__).resolve().parents[3] / "labs" / "tenancy-demo"
    surface = json.loads(map_attack_surface.invoke({"directory": str(tenancy_dir)}))
    assert "Python stdlib http.server" in surface["frameworks"]
    methods = {r["method"] for r in surface["routes"]}
    assert {"GET", "POST"}.issubset(methods)
    assert any("/export" in r.get("paths_matched", []) for r in surface["routes"])
    # tenancy-demo explicitly validates _actor / tenant / OWNERS
    assert all(r["has_auth_hint"] for r in surface["routes"])

    sym_res = json.loads(trace_code_symbols.invoke({"symbol": "_actor", "directory": str(tenancy_dir)}))
    assert sym_res["definition_count"] >= 1
    assert sym_res["reference_count"] >= 2

    # Unauthenticated IDOR handler in FastAPI/Flask must be flagged
    vuln_api = tmp_path / "orders_api.py"
    vuln_api.write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "ORDERS = {'ord-1': {'total': 10}}\n\n"
        "@app.get('/orders/{order_id}')\n"
        "def read_order(order_id: str):\n"
        "    return ORDERS[order_id]\n",
        encoding="utf-8",
    )
    vuln_surface = json.loads(map_attack_surface.invoke({"directory": str(tmp_path)}))
    assert vuln_surface["routes_count"] == 1
    assert vuln_surface["routes"][0]["has_auth_hint"] is False
    sast_res = json.loads(sast_code_audit.invoke({"code_snippet_or_file": str(tmp_path), "include_scanners": False}))
    assert any("IDOR" in f["title"] or "Authorization" in f["title"] for f in sast_res["findings"])


def test_sast_intraprocedural_taint_and_multilang_rules(tmp_path):
    from scopeforge_engine.sec_tools.tools import sast_code_audit

    (tmp_path / "taint.py").write_text(
        "import sqlite3, requests, jwt\n"
        "def search_user(request, cur):\n"
        "    uid = request.args.get('id')\n"
        "    sql = 'SELECT * FROM users WHERE id=' + uid\n"
        "    cur.execute(sql)\n"
        "    hook = request.json['webhook']\n"
        "    requests.post(hook)\n"
        "    p = request.args['file']\n"
        "    open(p).read()\n"
        "    return jwt.decode('tok', 'sec', verify=False)\n",
        encoding="utf-8",
    )
    (tmp_path / "api.ts").write_text(
        "app.get('/go', (req, res) => res.redirect(req.query.next));\n"
        "Object.assign(target, req.body);\n",
        encoding="utf-8",
    )
    (tmp_path / "svc.go").write_text(
        "package main\n"
        "func run() { db.Query(fmt.Sprintf(\"SELECT %s\", x)); exec.Command(\"sh\", \"-c\", cmd) }\n",
        encoding="utf-8",
    )
    res = json.loads(sast_code_audit.invoke({"code_snippet_or_file": str(tmp_path), "include_scanners": False}))
    titles = " | ".join(f["title"] for f in res["findings"])
    assert "SQL Formatting" in titles or "SQL Injection" in titles
    assert "SSRF" in titles
    assert "Path Traversal" in titles
    assert "JWT Signature Verification Disabled" in titles
    assert "Open Redirect" in titles
    assert "Prototype Pollution" in titles
    assert "Go Command / SQL Injection" in titles


def test_multi_actor_sessions_idor_without_token_leakage(monkeypatch, tmp_path):
    from scopeforge_engine.egress import Egress as RealEgress
    from scopeforge_engine.policy import ApprovalLedger, AssetRule, BudgetTracker, Policy
    from scopeforge_engine.sec_tools.runtime import SecurityRuntimeContext, use_security_context
    import scopeforge_engine.sec_tools.tools as sec_tools_mod

    seen_auth = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_auth.append((request.url.path, request.headers.get("authorization"), request.headers.get("x-actor")))
        actor = request.headers.get("x-actor")
        if request.url.path == "/leaky-export":
            return httpx.Response(200, json={"project": "proj_A", "secret": "sensitive-proj-A"})
        if request.url.path == "/secure-export":
            if actor == "alice":
                return httpx.Response(200, json={"project": "proj_A", "tenant": "A"})
            return httpx.Response(403, json={"error": "NOT_MEMBER"})
        return httpx.Response(404)

    transport = httpx.MockTransport(_handler)

    def _patched_egress(**kwargs):
        kwargs["client"] = httpx.AsyncClient(transport=transport)
        kwargs["resolver"] = lambda _h: ["93.184.216.34"]
        return RealEgress(**kwargs)

    monkeypatch.setattr(sec_tools_mod, "Egress", _patched_egress)
    monkeypatch.chdir(tmp_path)

    policy = Policy(
        program_name="MultiActor Test",
        policy_source="operator:test",
        mode="live",
        include=[AssetRule(host="app.example.com", scheme="https", port=443)],
        methods_allow=["GET", "POST"],
        budgets={"requests_total": 20, "max_concurrency": 2},
    )
    ctx = SecurityRuntimeContext(
        mode="live",
        policy=policy,
        budgets=BudgetTracker(),
        approvals=ApprovalLedger(),
        workspace=tmp_path,
        actor_sessions={
            "actor_a": {"https://app.example.com:443": {"Authorization": "Bearer super-secret-alice", "X-Actor": "alice"}},
            "actor_b": {"https://app.example.com:443": {"Authorization": "Bearer super-secret-bob", "X-Actor": "bob"}},
        },
    )
    with use_security_context(ctx):
        res_enforced = json.loads(
            sec_tools_mod.falsifiable_poc_runner.invoke({
                "hypothesis": "Cross-actor export denies actor_b",
                "target": "https://app.example.com",
                "payload_type": "idor_cross_actor",
                "baseline_request": json.dumps({"method": "GET", "path": "/secure-export", "actor_ref": "actor_a"}),
                "variant_request": json.dumps({"method": "GET", "path": "/secure-export", "actor_ref": "actor_b"}),
                "expected_rule": "actor_b gets 403 NOT_MEMBER while actor_a gets 200",
                "case_id": "CASE-TENANT-1",
            })
        )
        assert res_enforced["differential"]["status_delta"] == "200 -> 403"
        assert res_enforced["proof_gate"]["passed"] is True
        assert any(auth == "Bearer super-secret-alice" for _, auth, _ in seen_auth)
        assert any(auth == "Bearer super-secret-bob" for _, auth, _ in seen_auth)

        # Verify credentials were NEVER persisted in plain evidence JSON
        ev_files = list((tmp_path / ".scopeforge" / "evidence").glob("*.json"))
        assert len(ev_files) >= 2
        ev_dump = "\n".join(p.read_text(encoding="utf-8") for p in ev_files)
        assert "super-secret-alice" not in ev_dump
        assert "super-secret-bob" not in ev_dump


@pytest.mark.asyncio
async def test_parallel_read_only_tool_execution_preserves_order(tmp_path):
    from langchain_core.messages import ToolMessage
    from scopeforge_engine.agents.graph import _stream_callback_var
    from scopeforge_engine.agents.state import AgentState
    from scopeforge_engine.sec_tools.code_tools import grep_search, view_file

    target_file = tmp_path / "mod.py"
    target_file.write_text("def alpha_fn():\n    return 'marker_one'\n", encoding="utf-8")

    orch = MultiAgentSecOpsOrchestrator()

    class MockParallelModel:
        def bind_tools(self, tools):
            return self

        async def astream(self, messages):
            if not any(isinstance(m, ToolMessage) for m in messages):
                yield AIMessage(
                    content="",
                    tool_calls=[
                        {"id": "call_1", "name": "view_file", "args": {"file_path": str(target_file), "start_line": 1, "end_line": 10}},
                        {"id": "call_2", "name": "grep_search", "args": {"query": "marker_one", "directory": str(tmp_path)}},
                    ],
                )
            else:
                yield AIMessage(
                    content="Parallel audit complete.",
                    usage_metadata={"input_tokens": 42, "output_tokens": 11, "total_tokens": 53},
                )

    orch.provider_mgr.get_chat_model = lambda: MockParallelModel()
    orch.provider_mgr.get_active_config = lambda: type("C", (), {"provider": "mock", "model": "mock-parallel", "name": "mock"})()

    events = []

    def _on_evt(agent, payload):
        try:
            obj = json.loads(payload)
            if obj.get("__type__") == "tool_result":
                events.append((obj["name"], obj["result"]))
        except Exception:
            pass

    state = AgentState(
        messages=[HumanMessage(content="inspect files")],
        active_agent="audit",
        mode="plan",
        scope=[],
        findings=[],
        a2a_log=[],
        max_iterations=5,
        token_usage={"input_tokens": 0, "output_tokens": 0},
    )
    tok = _stream_callback_var.set(_on_evt)
    try:
        res = await orch._execute_react_agent_loop(
            agent_name="audit",
            system_prompt="Audit cleanly.",
            tools=[view_file, grep_search],
            state=state,
            max_iterations=5,
        )
    finally:
        _stream_callback_var.reset(tok)

    assert [name for name, _ in events] == ["view_file", "grep_search"]
    assert "alpha_fn" in events[0][1]
    assert "marker_one" in events[1][1]
    assert "Parallel audit complete" in res["messages"][-1].content
    assert res["token_usage"]["output_tokens"] == 11


def test_cli_prompt_alignment_and_mock_hygiene(tmp_path):
    from scopeforge_engine.cli import ScopeForgeCLI
    from scopeforge_engine.llm_providers.mock import MockSecOpsChatModel

    assert os.environ.get("PYDANTIC_DISABLE_PLUGINS") == "__all__"

    cli = ScopeForgeCLI(mode="plan", scope=[])
    w = cli._prompt_box_width()
    top_text = "".join(t for _, t in cli.get_prompt_text().formatted_text)
    top_border = top_text.splitlines()[0]
    bottom_border = f"╰{'─' * (w - 2)}╯"
    assert len(top_border) == len(bottom_border) == w

    cli.pending_agent = "audit"
    top_agent = "".join(t for _, t in cli.get_prompt_text().formatted_text).splitlines()[0]
    assert len(top_agent) == w

    mock_llm = MockSecOpsChatModel()
    hi_reply = mock_llm.invoke([HumanMessage(content="hi")]).content
    assert "reproducable" not in hi_reply.lower()
    assert "offline mock" in hi_reply.lower()

    scan_reply = mock_llm.invoke([HumanMessage(content="scan authorized.example")]).content
    assert "nginx/1.24.0" not in scan_reply
    cve_reply = mock_llm.invoke([HumanMessage(content="search CVE-2024-3400")]).content
    assert "CVE-2024-3400" not in cve_reply or "never fabricates" in cve_reply.lower()

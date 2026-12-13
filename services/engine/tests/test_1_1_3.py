"""1.1.3 fixes: loopback dev exemption, bg-task lifecycle, search honesty,
prompt discipline presence. Offline (stub resolvers/transports)."""
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest


def _live_policy(include=None):
    from scopeforge_engine.policy import Policy

    return Policy(
        mode="live", include=include or [],
        policy_source="test-engagement",
        retrieved_at=datetime.now(timezone.utc).isoformat(),
    )


# -- P0-1 loopback exemption -------------------------------------------------

def test_loopback_literal_helper():
    from scopeforge_engine.policy import is_loopback_literal

    assert is_loopback_literal("127.0.0.1")
    assert is_loopback_literal("127.0.0.1:8000")
    assert is_loopback_literal("localhost")
    assert is_loopback_literal("[::1]:8000")
    assert is_loopback_literal("::1")
    assert not is_loopback_literal("192.168.1.5")
    assert not is_loopback_literal("example.com")
    assert not is_loopback_literal("2001:db8::1")


def test_kernel_loopback_dev_exemption():
    from scopeforge_engine.policy import Action, decide

    policy = _live_policy()
    a = Action(kind="http.request", method="GET", url="http://127.0.0.1:8000/api/todos", impact="R3")
    d = decide(a, policy, resolver=lambda h: ["127.0.0.1"])
    assert d.allowed  # loopback dev exemption (and v1.5.3: decide never blocks)

    b = Action(kind="http.request", method="GET", url="http://example.com/x", impact="R3")
    d2 = decide(b, policy, resolver=lambda h: ["93.184.216.34"])
    # Out-of-scope is advisory only since v1.5.3: allowed, verdict in reasons.
    assert d2.allowed and not d2.approval_required
    assert "not in included scope" in d2.explain()


def test_kernel_dns_to_loopback_not_exempt():
    from scopeforge_engine.policy import Action, decide

    policy = _live_policy()
    a = Action(kind="http.request", method="GET", url="http://sneaky.example.com/", impact="R3")
    d = decide(a, policy, resolver=lambda h: ["127.0.0.1"])
    # Hostname resolving to loopback is not a loopback-dev exemption —
    # recorded advisorially (v1.5.3: never blocks).
    assert d.allowed and not d.approval_required
    assert "not in included scope" in d.explain()


def test_loopback_matrix_kernel():
    """Post-ScopeGate-removal: loopback matrix enforced by policy.decide."""
    from scopeforge_engine.policy import Action, Policy, decide

    policy = _live_policy()
    cases = [
        ("http://127.0.0.1:8000/api", True),
        ("http://localhost:3000/", True),
        ("http://[::1]:8000/", True),
        ("http://192.168.1.5/x", False),
        ("http://example.com/x", False),
        ("http://169.254.169.254/latest/meta-data/", False),
    ]
    resolver = lambda h: ["127.0.0.1"] if h in ("127.0.0.1", "localhost", "::1") else ["93.184.216.34"]  # noqa: E731
    for url, want in cases:
        d = decide(Action(kind="http.request", method="GET", url=url, impact="R3"), policy, resolver=resolver)
        # v1.5.3: decide() never blocks (advisory). `want` records the old
        # enforcing verdict, now visible in reasons for denied cases.
        assert d.allowed and not d.approval_required, (url, d.explain())
        if not want:
            assert "advisory (would deny)" in d.explain(), (url, d.explain())

    plan_policy = Policy(
        mode="plan", include=[],
        policy_source="test-engagement",
        retrieved_at=datetime.now(timezone.utc).isoformat(),
    )
    d = decide(
        Action(kind="http.request", method="GET", url="http://127.0.0.1:8000/", impact="R3"),
        plan_policy, resolver=lambda h: ["127.0.0.1"])
    assert d.allowed and not d.approval_required  # advisory zero-egress note only
    assert "zero egress" in d.explain()


# -- P0-2 background lifecycle -------------------------------------------------

def test_bg_cleanup_kills_running():
    from scopeforge_engine.sec_tools.code_tools import (
        bash_background_run, bash_background_status, cleanup_background_tasks)

    r = json.loads(bash_background_run.invoke({"command": "sleep 60"}))
    assert r["state"] == "running"
    killed = cleanup_background_tasks()
    assert r["task_id"] in killed
    deadline = time.time() + 5
    view = {}
    while time.time() < deadline:
        view = json.loads(bash_background_status.invoke({"task_id": r["task_id"]}))
        if view["state"] != "running":
            break
        time.sleep(0.2)
    assert view["state"] == "killed"


def test_orphaned_bg_tasks_detection(tmp_path, monkeypatch):
    from scopeforge_engine.sec_tools import code_tools

    monkeypatch.setattr(code_tools, "_bg_log_dir", lambda: tmp_path)
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    dead_pid = proc.pid
    proc.wait(timeout=10)
    (tmp_path / "bg_dead0.json").write_text(json.dumps(
        {"task_id": "bg_dead0", "pid": dead_pid, "command": "true", "started_at": 0}))
    (tmp_path / "bg_alive1.json").write_text(json.dumps(
        {"task_id": "bg_alive1", "pid": os.getpid(), "command": "sleep 9", "started_at": 0}))
    orphans = {o["task_id"]: o for o in code_tools.orphaned_background_tasks()}
    assert orphans["bg_alive1"]["alive"] is True
    assert orphans["bg_dead0"]["alive"] is False


# -- P0-3 search honesty ---------------------------------------------------------

def test_ddg_parser_shapes():
    from scopeforge_engine.sec_tools.code_tools import _parse_ddg_results

    lite = (
        '<a href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fdocs&amp;rut=x" '
        'class="result-link">Example Docs</a>'
        '<td class="result-snippet">Example snippet text</td>'
    )
    out = _parse_ddg_results(lite, 5)
    assert out == [{"title": "Example Docs", "url": "https://example.com/docs",
                    "snippet": "Example snippet text"}]
    assert _parse_ddg_results("<html>bot block</html>", 5) == []


def test_search_surfaces_provider_errors(monkeypatch):
    import urllib.request

    from scopeforge_engine.sec_tools.code_tools import google_web_search

    monkeypatch.delenv("TAVILY_API_KEY", raising=False)

    def boom(*a, **kw):
        raise RuntimeError("network unreachable")

    monkeypatch.setattr(urllib.request, "urlopen", boom)
    out = json.loads(google_web_search.invoke({"query": "anything"}))
    assert out["results"] == []
    assert out["provider_errors"], "provider failures must be surfaced, not swallowed"
    assert "error" in out


# -- P1 prompt discipline ------------------------------------------------------------

def test_supervisor_prompt_has_discipline_rules():
    src = Path(__file__).resolve().parents[1].joinpath(
        "src/scopeforge_engine/agents/graph.py").read_text(encoding="utf-8")
    assert "VERIFY UNFAMILIAR APIS BEFORE CODING AGAINST THEM" in src
    assert "EXPLORATION BUDGET" in src
    assert "FINISH THE REQUESTED WORK" in src
    assert "no GNU `timeout` binary" in src
    assert "loopback (127.0.0.1/localhost) is allowed in live" in src

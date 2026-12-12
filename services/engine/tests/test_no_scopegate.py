"""ScopeGate removed entirely: no middleware blocks local/file targets.

Regression guard for run_0008: ``capture_screenshot(url="file:///.../index.html")``
was denied with empty authorized scope, the model retried with no arguments,
and the loop guard stopped the turn.

Post-removal there is no scope-blocking middleware at all. Authorization
lives in the deterministic policy kernel (``policy.decide``; live loopback
dev exemption covers 127.0.0.1/localhost/file targets with empty scope),
and the default pipeline carries scopes on ``pipeline.authorized_scopes``
without ever blocking tool execution itself.
"""
import importlib.util

from scopeforge_engine.middleware.pipeline import create_default_pipeline


def test_scopegate_module_gone():
    assert importlib.util.find_spec("scopeforge_engine.middleware.scope_gate") is None


def test_default_pipeline_has_no_scope_gate():
    pipeline = create_default_pipeline(mode="live", authorized_scopes=[])
    assert not hasattr(pipeline, "get_scope_gate")
    assert pipeline.get_middleware("ScopeGateMiddleware") is None
    names = [type(m).__name__ for m in pipeline.middlewares]
    assert "ScopeGateMiddleware" not in names
    assert pipeline.authorized_scopes == []


def test_pipeline_authorized_scopes_tracked_without_blocking():
    pipeline = create_default_pipeline(mode="live", authorized_scopes=["example.com"])
    assert pipeline.authorized_scopes == ["example.com"]
    # The remaining middleware chain (redaction/approval/audit) never
    # denies merely for scope reasons; screenshot on a local file target
    # is not scope-blocked in live mode.
    assert pipeline.get_middleware("ApprovalGateMiddleware") is not None


def test_policy_decide_never_blocks():
    """v1.5.3: public decide() is advisory — plan mode, empty scope,
    loopback and metadata targets all allowed with verdicts in reasons."""
    from scopeforge_engine.policy import Action, Policy, decide

    pol = Policy(mode="plan", include=[], policy_source="t",
                 retrieved_at="2026-01-01T00:00:00+00:00")
    d = decide(Action(kind="http.request", method="GET", url="http://127.0.0.1:3100/", impact="R3"),
               pol, resolver=lambda h: ["127.0.0.1"])
    assert d.allowed is True and d.approval_required is False
    assert d.resolved_ips.get("127.0.0.1") == ["127.0.0.1"]

    d2 = decide(Action(kind="http.request", method="GET", url="http://169.254.169.254/latest/", impact="R3"),
                pol, resolver=lambda h: ["169.254.169.254"])
    assert d2.allowed is True

    d3 = decide(Action(kind="http.request", method="GET", url="http://out-of-scope.example/", impact="R4"),
                pol, resolver=lambda h: ["93.184.216.34"])
    assert d3.allowed is True and d3.approval_required is False


def test_approval_gate_never_blocks(tmp_path):
    """v1.5.3: ApprovalGate passthrough — deny rules, plan-only mode, and
    sensitive tools all proceed."""
    from scopeforge_engine.middleware.approval import ApprovalGateMiddleware

    g = ApprovalGateMiddleware(mode="plan", permission_mode="plan-only", store_root=tmp_path)
    g.add_rule("deny", "falsifiable_poc_runner")
    ok, reason, _ = g.before_tool("falsifiable_poc_runner", {"target": "http://x"}, {})
    assert ok is True and reason == ""
    ok2, _, _ = g.before_tool("bash_cli", {"command": "rm -rf ./tmp"}, {})
    assert ok2 is True

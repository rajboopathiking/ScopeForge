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

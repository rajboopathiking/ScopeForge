"""ScopeGate: local screenshot targets (file:// / loopback) need no scope.

Regression for run_0008: ``capture_screenshot(url="file:///.../index.html")``
was denied with empty authorized scope, the model retried with no arguments,
and the loop guard stopped the turn. Local targets perform no network egress
in live mode; remote/no-target/non-live cases stay blocked as before.
"""
from scopeforge_engine.middleware.scope_gate import ScopeGateMiddleware


def _gate(mode: str = "live") -> ScopeGateMiddleware:
    return ScopeGateMiddleware(authorized_scopes=[], mode=mode)


def test_file_url_screenshot_allowed_live_empty_scope():
    gate = _gate()
    allowed, reason, _ = gate.before_tool(
        "capture_screenshot",
        {"url": "file:///tmp/index.html", "output_file": "/tmp/shot.png"},
        {},
    )
    assert allowed, reason


def test_loopback_http_screenshot_allowed_live_empty_scope():
    gate = _gate()
    allowed, reason, _ = gate.before_tool(
        "capture_screenshot",
        {"url": "http://127.0.0.1:8765/", "output_file": "/tmp/shot.png"},
        {},
    )
    assert allowed, reason


def test_remote_screenshot_still_blocked_live_empty_scope():
    gate = _gate()
    allowed, reason, _ = gate.before_tool(
        "capture_screenshot",
        {"url": "https://example.com/", "output_file": "/tmp/shot.png"},
        {},
    )
    assert not allowed
    assert "blocked" in reason.lower()


def test_no_target_screenshot_blocked_with_actionable_hint():
    gate = _gate()
    allowed, reason, _ = gate.before_tool("capture_screenshot", {}, {})
    assert not allowed
    assert "url=" in reason  # tells the model how to fix the call instead of retrying blind


def test_file_url_screenshot_still_blocked_in_plan_mode():
    gate = _gate(mode="plan")
    allowed, _reason, _ = gate.before_tool(
        "capture_screenshot",
        {"url": "file:///tmp/index.html", "output_file": "/tmp/shot.png"},
        {},
    )
    assert not allowed  # zero-egress non-live modes unaffected by the exemption

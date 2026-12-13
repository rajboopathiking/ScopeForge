"""Plan-mode network fast-fail + Seatbelt toolchain caches (1.7.1).

In plan/artifacts modes the sandbox denies network, so installs used to
hang until the bash timeout (run_0008: 120s/180s npm timeouts) instead of
failing fast with guidance. Seatbelt must also allow common toolchain
package caches or cargo/pnpm/go/maven builds EPERM inside the sandbox.
"""
import json

from scopeforge_engine.sandbox import _seatbelt_profile
from scopeforge_engine.sec_tools.code_tools import (
    _plan_network_fast_fail,
    bash_background_run,
    bash_cli,
)
from scopeforge_engine.sec_tools.runtime import SecurityRuntimeContext, use_security_context


def test_fast_fail_helper_matches_installs_only_in_plan():
    assert _plan_network_fast_fail("npm install express", allow_network=False) is not None
    assert _plan_network_fast_fail("pip install requests", allow_network=False) is not None
    assert _plan_network_fast_fail("curl https://example.com/x.tgz -o x.tgz", allow_network=False) is not None
    assert _plan_network_fast_fail("git clone https://github.com/x/y", allow_network=False) is not None
    # Local commands are unaffected; live mode is unaffected.
    assert _plan_network_fast_fail("ls -la && node --check app.js", allow_network=False) is None
    assert _plan_network_fast_fail("npm install express", allow_network=True) is None
    # Mentions in argument/text position must NOT fast-fail (1.7.1 false positives).
    assert _plan_network_fast_fail("grep -rn curl src/ || true", allow_network=False) is None
    assert _plan_network_fast_fail("echo npm install is slow", allow_network=False) is None
    assert _plan_network_fast_fail("cat README.md | grep -c wget", allow_network=False) is None
    assert _plan_network_fast_fail('echo "curl https://example.com"', allow_network=False) is None
    # Command-position variants still detected (segments, env/sudo/timeout prefixes).
    assert _plan_network_fast_fail("cd app && npm install", allow_network=False) is not None
    assert _plan_network_fast_fail("CI=true pnpm install", allow_network=False) is not None
    assert _plan_network_fast_fail("timeout 30 curl -s https://example.com", allow_network=False) is not None
    assert _plan_network_fast_fail("uv pip install requests", allow_network=False) is not None
    assert _plan_network_fast_fail("uv run pytest -q", allow_network=False) is None


def test_bash_cli_plan_mode_grep_for_curl_actually_runs(tmp_path):
    (tmp_path / "notes.txt").write_text("we use curl daily\n", encoding="utf-8")
    ctx = SecurityRuntimeContext(mode="plan", workspace=tmp_path)
    with use_security_context(ctx):
        out = json.loads(bash_cli.invoke({"command": "grep -rn curl . || true"}))
    assert "plan mode" not in str(out.get("error", ""))
    assert out.get("success") is True
    assert "curl daily" in out.get("stdout", "")


def test_bash_cli_plan_mode_install_fails_fast_with_guidance(tmp_path):
    ctx = SecurityRuntimeContext(mode="plan", workspace=tmp_path)
    with use_security_context(ctx):
        out = json.loads(bash_cli.invoke({"command": "npm install sqlite3 bcryptjs"}))
    assert out["success"] is False
    assert "plan mode" in out["error"]
    assert "live" in out["error"]


def test_bash_background_plan_mode_install_fails_fast(tmp_path):
    ctx = SecurityRuntimeContext(mode="plan", workspace=tmp_path)
    with use_security_context(ctx):
        out = json.loads(bash_background_run.invoke({"command": "pip install requests"}))
    assert out["success"] is False
    assert "plan mode" in out["error"]


def test_seatbelt_profile_allows_toolchain_caches(tmp_path):
    profile = _seatbelt_profile(tmp_path, [], allow_network=True)
    for needle in (".cargo", ".rustup", "Library/pnpm/store", "go/pkg/mod", ".m2", ".gradle"):
        assert needle in profile, needle

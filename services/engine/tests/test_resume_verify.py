"""1.1.2 fixes: ancestor store discovery, global resume fallback, and
post-write verification (compile+import smoke appended to edit results).
"""
import json
from pathlib import Path

import pytest


def test_resolve_home_discovers_ancestor_project(tmp_path, monkeypatch):
    from scopeforge_engine.store import resolve_home

    monkeypatch.delenv("SCOPEFORGE_HOME", raising=False)
    project = tmp_path / "proj"
    (project / ".scopeforge" / "runs").mkdir(parents=True)
    sub = project / "a" / "b"
    sub.mkdir(parents=True)
    monkeypatch.chdir(sub)
    assert resolve_home() == project / ".scopeforge"


def test_resolve_home_fresh_dir_defaults_to_cwd(tmp_path, monkeypatch):
    from scopeforge_engine.store import resolve_home

    monkeypatch.delenv("SCOPEFORGE_HOME", raising=False)
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    monkeypatch.chdir(fresh)
    assert resolve_home() == fresh / ".scopeforge"


def test_resume_falls_back_to_global_store(tmp_path, monkeypatch):
    from scopeforge_engine.session import HarnessSession

    # Global store with a real run.
    fake_home = tmp_path / "home"
    global_root = fake_home / ".scopeforge"
    gsession = HarnessSession(store_root=global_root)
    rid = gsession.ensure_run(mode="plan")

    # Local empty store in another project dir.
    local_root = tmp_path / "proj" / ".scopeforge"
    local_root.mkdir(parents=True)
    session = HarnessSession(store_root=local_root)
    assert session.store.list_runs() == []

    monkeypatch.setenv("HOME", str(fake_home))
    picked = session.select_resume_target(True)
    assert picked == rid
    assert session.store_root == global_root


def test_resume_explicit_id_falls_back_to_global(tmp_path, monkeypatch):
    from scopeforge_engine.session import HarnessSession

    fake_home = tmp_path / "home"
    global_root = fake_home / ".scopeforge"
    gsession = HarnessSession(store_root=global_root)
    rid = gsession.ensure_run(mode="plan")

    local_root = tmp_path / "proj2" / ".scopeforge"
    local_root.mkdir(parents=True)
    session = HarnessSession(store_root=local_root)
    monkeypatch.setenv("HOME", str(fake_home))
    picked = session.select_resume_target(rid)
    assert picked == rid
    assert session.store_root == global_root


def test_write_verification_catches_import_hallucination(tmp_path):
    from scopeforge_engine.sec_tools.code_tools import write_file
    from scopeforge_engine.sec_tools.runtime import SecurityRuntimeContext, use_security_context

    ctx = SecurityRuntimeContext(mode="plan", workspace=tmp_path)
    bad = tmp_path / "bad_app.py"
    with use_security_context(ctx):
        res = json.loads(write_file.invoke({
            "file_path": str(bad),
            "content": "from definitely_not_a_real_pkg_xyz import thing\nx = thing\n",
        }))
    assert res["status"] == "SUCCESS"
    assert res["verification"]["checked"] is True
    assert res["verification"]["ok"] is False
    assert res["verification"]["stage"] == "import"


def test_write_verification_ok_and_compile_stage(tmp_path):
    from scopeforge_engine.sec_tools.code_tools import write_file
    from scopeforge_engine.sec_tools.runtime import SecurityRuntimeContext, use_security_context

    ctx = SecurityRuntimeContext(mode="plan", workspace=tmp_path)
    good = tmp_path / "good_app.py"
    broken = tmp_path / "broken_app.py"
    with use_security_context(ctx):
        ok_res = json.loads(write_file.invoke({
            "file_path": str(good), "content": "VALUE = 42\n"}))
        bad_res = json.loads(write_file.invoke({
            "file_path": str(broken), "content": "def broken(:\n    pass\n"}))
    assert ok_res["verification"] == {"checked": True, "ok": True}
    assert bad_res["verification"]["ok"] is False
    assert bad_res["verification"]["stage"] == "compile"

"""Git worktree isolation tools (Claude Code-style parallel-session safety).

Each named worktree lives at `<repo>/.scopeforge/worktrees/<name>` on its own
branch `sf/<name>`, created from HEAD. Subagents spawned with a worktree name
run with `SecurityRuntimeContext.workspace` pointed at it (bash cwd, allowed
write roots, rewind storage all follow), so parallel agents never collide on
the same files. All git calls are argv-form subprocesses (no shell).
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import List, Optional, Tuple

from langchain_core.tools import tool

from .runtime import get_security_context

_NAME_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _workspace() -> Path:
    ctx = get_security_context()
    return Path(ctx.workspace) if ctx is not None and ctx.workspace else Path.cwd()


def _git(args: List[str], cwd: Path, timeout: int = 60) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(
            ["git", *args], cwd=str(cwd), capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except Exception as exc:
        return 1, "", str(exc)


def repo_root(workspace: Optional[Path] = None) -> Path:
    ws = Path(workspace) if workspace is not None else _workspace()
    rc, out, _ = _git(["rev-parse", "--show-toplevel"], ws)
    return Path(out.strip()) if rc == 0 and out.strip() else ws


def worktree_path(name: str, workspace: Optional[Path] = None) -> Path:
    return repo_root(workspace) / ".scopeforge" / "worktrees" / name


def ensure_worktree(name: str, workspace: Optional[Path] = None) -> Path:
    """Create (or return existing) worktree `<name>`; raises ValueError on bad name/git errors."""
    if not _NAME_RE.match(name or ""):
        raise ValueError(f"invalid worktree name {name!r} (use [A-Za-z0-9_-]+)")
    root = repo_root(workspace)
    dest = worktree_path(name, root)
    if dest.exists():
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    rc, _out, err = _git(["worktree", "add", "-b", f"sf/{name}", str(dest), "HEAD"], root)
    if rc != 0:
        # Branch may already exist from a removed worktree — retry without -b.
        rc2, _o2, err2 = _git(["worktree", "add", str(dest), f"sf/{name}"], root)
        if rc2 != 0:
            raise RuntimeError(f"git worktree add failed: {(err2 or err).strip()[:400]}")
    return dest


def remove_worktree(name: str, workspace: Optional[Path] = None, force: bool = False) -> None:
    if not _NAME_RE.match(name or ""):
        raise ValueError(f"invalid worktree name {name!r}")
    root = repo_root(workspace)
    dest = worktree_path(name, root)
    args = ["worktree", "remove", str(dest)] + (["--force"] if force else [])
    rc, _out, err = _git(args, root)
    if rc != 0:
        raise RuntimeError(f"git worktree remove failed: {err.strip()[:400]}")


@tool
def worktree_create(name: str) -> str:
    """Create an isolated git worktree named <name> under .scopeforge/worktrees/ (branch sf/<name>).
    Use worktree paths as absolute paths in file/bash operations to keep parallel work collision-free.
    Args:
        name: Worktree name ([A-Za-z0-9_-]+), e.g. 'fix-auth'.
    """
    try:
        dest = ensure_worktree(name)
        return json.dumps({"status": "ok", "name": name, "path": str(dest),
                           "branch": f"sf/{name}"}, indent=2)
    except Exception as exc:
        return json.dumps({"error": str(exc)[:500], "name": name}, indent=2)


@tool
def worktree_list() -> str:
    """List git worktrees for this repository (path, HEAD, branch)."""
    root = repo_root()
    rc, out, err = _git(["worktree", "list", "--porcelain"], root)
    if rc != 0:
        return json.dumps({"error": err.strip()[:400]}, indent=2)
    entries, cur = [], {}
    for line in out.splitlines() + [""]:
        if line.startswith("worktree "):
            if cur:
                entries.append(cur)
            cur = {"path": line[9:].strip()}
        elif line.startswith("HEAD "):
            cur["head"] = line[5:].strip()[:12]
        elif line.startswith("branch "):
            cur["branch"] = line[7:].strip().replace("refs/heads/", "")
        elif line.startswith("bare"):
            cur["bare"] = True
    if cur:
        entries.append(cur)
    return json.dumps({"worktrees": entries}, indent=2)


@tool
def worktree_remove(name: str, force: bool = False) -> str:
    """Remove a named worktree created by worktree_create (branch is kept).
    Args:
        name: Worktree name to remove.
        force: Remove even with uncommitted changes/dirty files.
    """
    try:
        remove_worktree(name, force=force)
        return json.dumps({"status": "ok", "removed": name, "force": force}, indent=2)
    except Exception as exc:
        return json.dumps({"error": str(exc)[:500], "name": name}, indent=2)


@tool
def worktree_diff(name: str) -> str:
    """Show uncommitted changes inside a named worktree (status + diffstat vs HEAD).
    Args:
        name: Worktree name created by worktree_create.
    """
    try:
        dest = worktree_path(name)
        if not dest.exists():
            return json.dumps({"error": f"worktree '{name}' not found at {dest}"}, indent=2)
        _rc1, status_out, _e1 = _git(["status", "--porcelain"], dest)
        _rc2, stat_out, _e2 = _git(["diff", "--stat", "HEAD"], dest)
        return json.dumps({"name": name, "path": str(dest),
                           "status": status_out.strip(), "diffstat": stat_out.strip()}, indent=2)
    except Exception as exc:
        return json.dumps({"error": str(exc)[:500], "name": name}, indent=2)


ALL_WORKTREE_TOOLS: List = [
    worktree_create,
    worktree_list,
    worktree_remove,
    worktree_diff,
]

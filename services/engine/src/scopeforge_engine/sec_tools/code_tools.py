"""Claude Code / Open Code style developer and code investigation tools.

Provides view_file, edit_file, write_file, glob_files, grep_search, and git integrations.
"""
from __future__ import annotations

import atexit
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from langchain_core.tools import tool

from ..browser import BrowserCapture, BrowserUnavailable
from ..policy import ApprovalLedger, BudgetTracker, decide, system_resolver
from ..sandbox import clean_env, rlimit_preexec, wrap_command
from ..store import resolve_home
from .runtime import get_security_context

SENSITIVE_PATH_MARKERS = (
    "/.ssh/",
    "/.aws/",
    "/.gnupg/",
    "/.kube/",
    "/.netrc",
    "/.docker/config.json",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/master.passwd",
    "/.scopeforge/providers.yaml",
)

IGNORED_DIRS = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache", ".turbo", "dist", "build"}


def _is_within(child: Path, root: Path) -> bool:
    try:
        child.relative_to(root)
        return True
    except ValueError:
        return False


def _validate_workspace_path(file_path: str, *, write: bool = False) -> Tuple[bool, Path, str]:
    """Validate path against sensitive credential files and (for writes) workspace roots."""
    if not file_path or "\x00" in str(file_path):
        return False, Path("."), "Invalid or empty file path."
    try:
        expanded = Path(os.path.expanduser(str(file_path)))
        resolved = expanded.resolve()
    except OSError as exc:
        return False, Path("."), f"Unresolvable path '{file_path}': {exc}"

    norm = "/" + resolved.as_posix().lstrip("/").lower()
    raw_norm = "/" + expanded.as_posix().lstrip("/").lower()
    for candidate in (norm, raw_norm):
        for marker in SENSITIVE_PATH_MARKERS:
            if marker in candidate or candidate.endswith(marker.rstrip("/")):
                return False, resolved, f"Path '{file_path}' blocked by credential/config boundary ({marker.strip('/')})."

    if write:
        if "/.git/hooks/" in norm or norm.endswith("/.git/config"):
            return False, resolved, "Modifying .git/config or .git/hooks is forbidden."
        ctx = get_security_context()
        allowed_roots = [
            Path.cwd().resolve(),
            Path(tempfile.gettempdir()).resolve(),
            Path("/tmp").resolve() if Path("/tmp").exists() else Path("/tmp"),
            Path("/private/tmp").resolve() if Path("/private/tmp").exists() else Path("/private/tmp"),
            Path("/private/var/folders").resolve() if Path("/private/var/folders").exists() else Path("/private/var/folders"),
        ]
        if ctx is not None and ctx.workspace:
            allowed_roots.append(Path(ctx.workspace).resolve())
        if not any(_is_within(resolved, root) for root in allowed_roots):
            return (
                False,
                resolved,
                f"Write outside authorized workspace/temp roots blocked: {resolved}",
            )

    return True, resolved, ""


def _record_ctx_read(path: Path, content_bytes: Optional[bytes] = None) -> None:
    from .runtime import get_security_context

    ctx = get_security_context()
    if ctx is not None:
        ctx.record_file_read(path, content_bytes=content_bytes)


def _check_ctx_freshness(path: Path) -> Tuple[bool, str]:
    from .runtime import get_security_context

    ctx = get_security_context()
    if ctx is None:
        return True, ""
    return ctx.check_file_freshness(path)


def _rewind_snapshot(path: Path) -> None:
    """Snapshot file content before an agent mutation (best-effort, /rewind)."""
    try:
        from ..rewind import snapshot_before_write

        ctx = get_security_context()
        workspace = ctx.workspace if ctx is not None and ctx.workspace else Path.cwd()
        snapshot_before_write(path, workspace)
    except Exception:
        pass


def _verify_python_file(path: Path) -> Dict[str, Any]:
    """Compile + import-smoke a just-written .py file (subprocess, timeout-guarded).

    Appended to edit/write results so API hallucinations (e.g. calling a
    nonexistent framework method at import time) surface in the SAME turn
    instead of a false "finished and tested" claim. Never raises.
    """
    if path.suffix != ".py":
        return {"checked": False, "reason": "not a python file"}
    try:
        env = clean_env(preserve_workspace_env=True)
    except Exception:
        env = None
    try:
        r = subprocess.run(
            [sys.executable, "-m", "py_compile", str(path)],
            capture_output=True, text=True, timeout=20,
            cwd=str(path.parent), env=env)
        if r.returncode != 0:
            return {"checked": True, "ok": False, "stage": "compile",
                    "error": (r.stderr or r.stdout or "")[:600]}
    except Exception as exc:
        return {"checked": True, "ok": False, "stage": "compile", "error": str(exc)[:300]}
    smoke = (
        "import importlib.util, sys\n"
        "spec = importlib.util.spec_from_file_location('sf_verify_mod', sys.argv[1])\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
    )
    try:
        r = subprocess.run(
            [sys.executable, "-c", smoke, str(path)],
            capture_output=True, text=True, timeout=15,
            cwd=str(path.parent), env=env)
        if r.returncode != 0:
            return {"checked": True, "ok": False, "stage": "import",
                    "error": (r.stderr or "")[-800:]}
    except subprocess.TimeoutExpired:
        return {"checked": True, "ok": None, "stage": "import",
                "error": "import timed out after 15s (possible server/side-effect at import time)"}
    except Exception as exc:
        return {"checked": True, "ok": False, "stage": "import", "error": str(exc)[:300]}
    return {"checked": True, "ok": True}


@tool
def view_file(file_path: str, start_line: int = 1, end_line: int = 100) -> str:
    """View the contents of a local file with line numbers and paging metadata.
    Args:
        file_path: Path to the file to inspect.
        start_line: 1-indexed start line number (default 1).
        end_line: 1-indexed end line number (default 100, max 250 per call for safe context management).
    """
    ok_path, path, path_err = _validate_workspace_path(file_path, write=False)
    if not ok_path:
        return json.dumps({"error": path_err, "file": file_path})
    if not path.exists():
        return json.dumps({"error": f"File not found: {file_path}"})
    if not path.is_file():
        return json.dumps({"error": f"Path is not a regular file: {file_path}"})

    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()

        total_lines = len(lines)
        start = max(1, start_line)
        MAX_PAGE_LINES = 250
        requested_end = max(start, end_line)
        end = min(total_lines, min(start + MAX_PAGE_LINES - 1, requested_end))

        formatted_lines = []
        for i in range(start, end + 1):
            formatted_lines.append(f"{i:4d} | {lines[i - 1].rstrip()}")

        has_more = end < total_lines
        next_start = end + 1 if has_more else None
        _record_ctx_read(path)

        return json.dumps({
            "file": str(path),
            "total_lines": total_lines,
            "range": f"{start}-{end}",
            "has_more": has_more,
            "next_start_line": next_start,
            "paging_hint": f"Call view_file(file_path='{file_path}', start_line={next_start}, end_line={next_start + 100}) to view remaining content." if has_more else "End of file reached.",
            "content": "\n".join(formatted_lines),
        }, indent=2)
    except Exception as e:
        return json.dumps({"error": f"Failed reading file: {e}"})


@tool
def edit_file(
    file_path: str,
    target_content: str,
    replacement_content: str,
    replace_all: bool = False,
) -> str:
    """Perform a surgical search-and-replace modification on an existing file.
    Args:
        file_path: Path to the file to edit.
        target_content: Exact string or block of code to find and replace.
        replacement_content: Replacement text.
        replace_all: Replace every occurrence when True; otherwise requires a unique match.
    """
    ok_path, path, path_err = _validate_workspace_path(file_path, write=True)
    if not ok_path:
        return json.dumps({"error": path_err, "file": file_path})
    if not path.exists() or not path.is_file():
        return json.dumps({"error": f"File not found: {file_path}"})
    fresh_ok, fresh_err = _check_ctx_freshness(path)
    if not fresh_ok:
        return json.dumps({"error": fresh_err, "file": str(path), "stale": True})

    try:
        with open(path, "r", encoding="utf-8") as f:
            data = f.read()

        occurrences = data.count(target_content)
        if occurrences == 0:
            return json.dumps({
                "error": "Target content not found in file. Ensure exact matching whitespace and indentation.",
                "file": str(path),
            })
        if occurrences > 1 and not replace_all:
            return json.dumps({
                "error": f"Target content is ambiguous (found {occurrences} occurrences). Provide more surrounding context or set replace_all=True.",
                "file": str(path),
            })

        count_applied = occurrences if replace_all else 1
        new_data = data.replace(target_content, replacement_content) if replace_all else data.replace(target_content, replacement_content, 1)
        _rewind_snapshot(path)
        with open(path, "w", encoding="utf-8") as f:
            f.write(new_data)
        _record_ctx_read(path, content_bytes=new_data.encode("utf-8"))

        first_idx = new_data.find(replacement_content)
        start_ln = new_data[:first_idx].count("\n") + 1 if first_idx >= 0 else 1
        verification = _verify_python_file(path)
        message = f"Successfully replaced {count_applied} occurrence(s)."
        if verification.get("checked") and verification.get("ok") is False:
            message += (
                f" VERIFICATION FAILED at {verification.get('stage')} stage — "
                "do NOT claim completion; fix the file now. "
                f"Error: {verification.get('error', '')[:400]}"
            )
        return json.dumps({
            "status": "SUCCESS",
            "file": str(path),
            "replacements": count_applied,
            "first_line": start_ln,
            "verification": verification,
            "message": message,
        }, indent=2)
    except Exception as e:
        return json.dumps({"error": f"Failed editing file: {e}"})


@tool
def write_file(
    file_path: str,
    content: str,
    overwrite: bool = True,
    append: bool = False,
    chunk_index: int = 0,
    total_chunks: int = 1,
) -> str:
    """Create a new file, overwrite, or incrementally append content without mid-content truncation.
    Args:
        file_path: Path of the file to write.
        content: Code, text, or markdown content to write.
        overwrite: Whether to overwrite existing file (default True, ignored if append is True).
        append: If True, appends content to the end of the file.
        chunk_index: 0-indexed sequence number if writing multi-part content (default 0).
        total_chunks: Expected total number of chunks (default 1).
    """
    ok_path, path, path_err = _validate_workspace_path(file_path, write=True)
    if not ok_path:
        return json.dumps({"error": path_err, "file": file_path})
    if path.exists() and not overwrite and not append and chunk_index == 0:
        return json.dumps({"error": f"File already exists and overwrite is set to False: {file_path}"})
    if path.exists() and not append and chunk_index == 0:
        fresh_ok, fresh_err = _check_ctx_freshness(path)
        if not fresh_ok:
            return json.dumps({"error": fresh_err, "file": str(path), "stale": True})

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        file_mode = "a" if (append or chunk_index > 0) else "w"
        if file_mode == "w":
            _rewind_snapshot(path)
        with open(path, file_mode, encoding="utf-8") as f:
            f.write(content)
            f.flush()
        _record_ctx_read(path)

        total_bytes = path.stat().st_size
        is_complete = chunk_index + 1 >= total_chunks
        verification = _verify_python_file(path) if (is_complete and file_mode == "w") else {"checked": False, "reason": "partial chunked write"}
        return json.dumps({
            "status": "SUCCESS",
            "file": str(path),
            "mode": "append" if file_mode == "a" else "write",
            "bytes_written": len(content.encode("utf-8")),
            "total_file_bytes": total_bytes,
            "chunk_index": chunk_index,
            "total_chunks": total_chunks,
            "is_complete": is_complete,
            "verification": verification,
        }, indent=2)
    except Exception as e:
        return json.dumps({"error": f"Failed writing file: {e}"})


@tool
def append_file(file_path: str, content: str) -> str:
    """Append text content to the end of a file (creates file if not present).
    Designed for progressive generation and streaming storage of large files, reports, and logs without truncation.
    Args:
        file_path: Path to the target file.
        content: Chunk of text or markdown content to append.
    """
    ok_path, path, path_err = _validate_workspace_path(file_path, write=True)
    if not ok_path:
        return json.dumps({"error": path_err, "file": file_path})
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        _rewind_snapshot(path)
        with open(path, "a", encoding="utf-8") as f:
            f.write(content)
            f.flush()
        return json.dumps({
            "status": "SUCCESS",
            "file": str(path),
            "bytes_appended": len(content.encode("utf-8")),
            "total_file_bytes": path.stat().st_size,
        }, indent=2)
    except Exception as e:
        return json.dumps({"error": f"Failed appending to file: {e}"})


@tool
def store_large_file(
    file_path: str,
    content_chunk: str,
    chunk_index: int = 0,
    total_chunks: int = 1,
    mode: str = "write",
) -> str:
    """Store large file content using a chunked / streaming strategy to eliminate mid-content truncation.
    Args:
        file_path: Target path for the file.
        content_chunk: The text or markdown content chunk to write or append.
        chunk_index: 0-indexed sequence number of this chunk (default 0).
        total_chunks: Expected total number of chunks (default 1).
        mode: 'write' (overwrite on chunk 0, append thereafter) or 'append' (always append).
    """
    ok_path, path, path_err = _validate_workspace_path(file_path, write=True)
    if not ok_path:
        return json.dumps({"error": path_err, "file": file_path})
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        file_mode = "a" if (mode == "append" or chunk_index > 0) else "w"
        with open(path, file_mode, encoding="utf-8") as f:
            f.write(content_chunk)
            f.flush()
        total_bytes = path.stat().st_size
        return json.dumps({
            "status": "SUCCESS",
            "file": str(path),
            "bytes_chunk_written": len(content_chunk.encode("utf-8")),
            "total_file_bytes": total_bytes,
            "chunk_index": chunk_index,
            "total_chunks": total_chunks,
            "is_complete": chunk_index + 1 >= total_chunks,
            "strategy_note": "Multi-part large file storage preserved on disk without truncation.",
        }, indent=2)
    except Exception as e:
        return json.dumps({"error": f"Failed storing large file chunk: {e}"})


@tool
def glob_files(pattern: str = "*", directory: str = ".") -> str:
    """Search for files in a directory matching a glob pattern (e.g. '**/*.py', 'src/*.ts').
    Args:
        pattern: Glob pattern to match against filenames.
        directory: Directory to search in (default current directory).
    """
    base = Path(directory).resolve()
    if not base.exists() or not base.is_dir():
        return json.dumps({"error": f"Directory not found: {directory}"})

    matches: List[str] = []
    ignored = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache", ".turbo", "dist", "build"}

    try:
        for p in base.glob(pattern):
            if any(part in ignored for part in p.parts):
                continue
            if p.is_file():
                matches.append(str(p.relative_to(base)))
                if len(matches) >= 100:
                    break

        return json.dumps({
            "directory": str(base),
            "pattern": pattern,
            "count": len(matches),
            "files": sorted(matches),
        }, indent=2)
    except Exception as e:
        return json.dumps({"error": f"Glob failed: {e}"})


@tool
def grep_search(
    query: str,
    directory: str = ".",
    file_pattern: str = "*",
    case_sensitive: bool = False,
    context_lines: int = 0,
    max_results: int = 60,
) -> str:
    """Search for text or regex pattern across files in a directory with optional context lines.
    Args:
        query: Regex or string query to search for.
        directory: Root directory for the search (default current directory).
        file_pattern: Filename filter pattern (default '*').
        case_sensitive: Whether match should be case-sensitive.
        context_lines: Number of lines before/after each match to include (0-5).
        max_results: Maximum matches to return (1-200).
    """
    ok_dir, base, dir_err = _validate_workspace_path(directory, write=False)
    if not ok_dir:
        return json.dumps({"error": dir_err})
    if not base.exists() or not base.is_dir():
        return json.dumps({"error": f"Directory not found: {directory}"})

    flags = 0 if case_sensitive else re.IGNORECASE
    try:
        regex = re.compile(query, flags)
    except re.error as e:
        return json.dumps({"error": f"Invalid regex query '{query}': {e}"})

    ctx_n = max(0, min(5, int(context_lines)))
    cap = max(1, min(200, int(max_results)))
    matches: List[Dict[str, Any]] = []

    try:
        for p in base.glob(f"**/{file_pattern}"):
            if any(part in IGNORED_DIRS for part in p.parts):
                continue
            if not p.is_file():
                continue
            ok_p, _, _ = _validate_workspace_path(str(p), write=False)
            if not ok_p:
                continue
            try:
                raw_head = p.read_bytes()[:1024]
                if b"\x00" in raw_head:
                    continue
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines() if ctx_n > 0 else f
                    if ctx_n > 0:
                        for idx, line in enumerate(lines, start=1):
                            if regex.search(line):
                                start_c = max(0, idx - 1 - ctx_n)
                                end_c = min(len(lines), idx + ctx_n)
                                matches.append({
                                    "file": str(p.relative_to(base)),
                                    "line": idx,
                                    "match": line.strip()[:150],
                                    "context": [f"{i + 1}: {lines[i].rstrip()[:140]}" for i in range(start_c, end_c)],
                                })
                                if len(matches) >= cap:
                                    break
                    else:
                        for idx, line in enumerate(lines, start=1):
                            if regex.search(line):
                                matches.append({
                                    "file": str(p.relative_to(base)),
                                    "line": idx,
                                    "match": line.strip()[:150],
                                })
                                if len(matches) >= cap:
                                    break
            except Exception:
                continue
            if len(matches) >= cap:
                break

        return json.dumps({
            "query": query,
            "matches_count": len(matches),
            "matches": matches,
        }, indent=2)
    except Exception as e:
        return json.dumps({"error": f"Grep search failed: {e}"})


@tool
def git_diff_tool(staged: bool = False) -> str:
    """Get the git diff for uncommitted changes or staged changes.
    Args:
        staged: If True, inspects staged changes (--cached); otherwise unstaged changes.
    """
    cmd = ["git", "diff", "--cached"] if staged else ["git", "diff"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        output = proc.stdout.strip()
        return json.dumps({
            "command": " ".join(cmd),
            "staged": staged,
            "has_changes": bool(output),
            "diff": output[:4000] if output else "No changes detected.",
        }, indent=2)
    except Exception as e:
        return json.dumps({"error": f"git diff failed: {e}"})


@tool
def git_status_tool() -> str:
    """Get current git repository status and branch info."""
    try:
        proc = subprocess.run(["git", "status", "--short", "--branch"], capture_output=True, text=True, timeout=10)
        return json.dumps({
            "status": proc.stdout.strip() or "Clean working tree",
        }, indent=2)
    except Exception as e:
        return json.dumps({"error": f"git status failed: {e}"})


@tool
def git_commit_tool(message: str) -> str:
    """Commit staged changes to git with a commit message.
    Args:
        message: The commit message.
    """
    if not message.strip():
        return json.dumps({"error": "Commit message cannot be empty."})
    try:
        proc = subprocess.run(["git", "commit", "-m", message], capture_output=True, text=True, timeout=15)
        return json.dumps({
            "return_code": proc.returncode,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
            "success": proc.returncode == 0,
        }, indent=2)
    except Exception as e:
        return json.dumps({"error": f"git commit failed: {e}"})


@tool
def bash_cli(command: str, timeout: int = 120, output_file: Optional[str] = None) -> str:
    """Execute a bash / terminal command in the workspace directory.
    Args:
        command: The terminal command line string to execute.
        timeout: Execution timeout in seconds (default 120).
        output_file: Optional path to save full stdout/stderr directly to disk without truncation.
    """
    forbidden_patterns = ["rm -rf /", "mkfs", "dd if=", ":(){ :|:& };:", "chmod -R 777 /"]
    for fb in forbidden_patterns:
        if fb in command:
            return json.dumps({
                "error": f"Command rejected: matches dangerous destructive pattern '{fb}'",
                "command": command,
                "success": False,
            }, indent=2)

    try:
        ctx = get_security_context()
        allow_network = bool(ctx is None or ctx.mode == "live")
        workspace = ctx.workspace if ctx else Path.cwd()
        env = clean_env(
            {
                "STREAMLIT_SERVER_HEADLESS": "true",
                "STREAMLIT_BROWSER_GATHER_USAGE_STATS": "false",
                "CI": "true",
            },
            preserve_workspace_env=True,
        )
        shell_argv, profile_path = wrap_command(
            ["/bin/sh", "-c", command] if os.name == "posix" else [command],
            workspace=workspace,
            allow_network=allow_network,
        )
        try:
            proc = subprocess.Popen(
                shell_argv if os.name == "posix" else command,
                shell=(os.name != "posix"),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                cwd=str(workspace),
                start_new_session=True if hasattr(os, "setsid") else False,
                preexec_fn=rlimit_preexec(max_cpu_s=max(30, int(timeout))),
            )
            try:
                stdout_data, stderr_data = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                if hasattr(os, "killpg") and hasattr(os, "getpgid"):
                    try:
                        os.killpg(os.getpgid(proc.pid), 9)
                    except Exception:
                        proc.kill()
                else:
                    proc.kill()
                stdout_data, stderr_data = proc.communicate()
                return json.dumps({
                    "error": f"Command timed out after {timeout} seconds: {command}",
                    "command": command,
                    "success": False,
                }, indent=2)
        finally:
            if profile_path and Path(profile_path).exists():
                try:
                    os.unlink(profile_path)
                except OSError:
                    pass

        out_clean = stdout_data.strip() if stdout_data else ""
        err_clean = stderr_data.strip() if stderr_data else ""

        # Direct disk output capture strategy
        if output_file:
            ok_out, out_path, out_err = _validate_workspace_path(output_file, write=True)
            if not ok_out:
                return json.dumps({"error": out_err, "command": command, "success": False}, indent=2)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(stdout_data or "")
                if stderr_data:
                    f.write("\n--- STDERR ---\n")
                    f.write(stderr_data)
            return json.dumps({
                "command": command,
                "return_code": proc.returncode,
                "output_file": str(out_path),
                "bytes_written": out_path.stat().st_size,
                "preview": out_clean[:1000] if out_clean else "",
                "success": proc.returncode == 0,
            }, indent=2)

        # Large output auto-spill safeguard: if stdout > 10,000 characters, preserve to disk
        spill_note = None
        if len(out_clean) > 10000:
            spill_dir = resolve_home() / "runs" / "bash_outputs"
            spill_dir.mkdir(parents=True, exist_ok=True)
            import datetime
            spill_file = spill_dir / f"bash_{proc.pid}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
            try:
                spill_file.write_text(stdout_data or "", encoding="utf-8")
                spill_note = f"Full untruncated output ({len(out_clean)} chars) preserved on disk at: {spill_file}"
            except Exception:
                pass

        return json.dumps({
            "command": command,
            "return_code": proc.returncode,
            "stdout": out_clean,
            "stderr": err_clean,
            "storage_note": spill_note,
            "success": proc.returncode == 0,
        }, indent=2)
    except Exception as e:
        return json.dumps({
            "error": f"Execution failed: {e}",
            "command": command,
            "success": False,
        }, indent=2)


# ---------------------------------------------------------------------------
# Background bash + Monitor (Claude Code-style long-running commands)
# ---------------------------------------------------------------------------

_BG_LOCK = threading.Lock()
_BG_TASKS: Dict[str, Dict[str, Any]] = {}


def _bg_sidecar(task_id: str) -> Path:
    return _bg_log_dir() / f"{task_id}.json"


def _kill_bg_task(task: Dict[str, Any]) -> None:
    proc = task.get("_proc")
    if proc is None:
        return
    try:
        if hasattr(os, "killpg") and hasattr(os, "getpgid"):
            os.killpg(os.getpgid(proc.pid), 9)
        else:
            proc.kill()
    except Exception:
        pass
    if task.get("state") == "running":
        task["state"] = "killed"


def cleanup_background_tasks() -> List[str]:
    """Kill every still-running non-detached task (atexit/session-exit hook).

    Detached tasks (detach=True) intentionally survive: they are marked
    "detached" and rediscovered via their pid sidecars after restart.
    """
    killed: List[str] = []
    with _BG_LOCK:
        tasks = dict(_BG_TASKS)
    for tid, t in tasks.items():
        if t.get("state") == "running":
            if t.get("detach"):
                t["state"] = "detached"
                continue
            _kill_bg_task(t)
            killed.append(tid)
    return killed


def orphaned_background_tasks() -> List[Dict[str, Any]]:
    """Sidecars left by dead parent processes (pid still alive = orphan server)."""
    out: List[Dict[str, Any]] = []
    try:
        d = _bg_log_dir()
    except Exception:
        return out
    for f in sorted(d.glob("bg_*.json")):
        try:
            meta = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            continue
        pid = int(meta.get("pid") or 0)
        alive = False
        if pid:
            try:
                os.kill(pid, 0)
                alive = True
            except ProcessLookupError:
                alive = False
            except PermissionError:
                alive = True
            except OSError:
                alive = False
        out.append({"task_id": meta.get("task_id", f.stem), "pid": pid,
                    "command": meta.get("command", ""), "started_at": meta.get("started_at"),
                    "detach": bool(meta.get("detach")), "alive": alive})
    return out


def _pid_alive(pid: int) -> bool:
    if not pid:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _proc_started_at(pid: int) -> Optional[float]:
    """Epoch start time of a pid (Linux /proc, macOS ps), or None if unavailable."""
    # Linux: /proc/<pid>/stat field 22 (starttime, clock ticks since boot) + btime.
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        btime = None
        for line in Path("/proc/stat").read_text(encoding="utf-8").splitlines():
            if line.startswith("btime "):
                btime = int(line.split()[1])
                break
        if btime is not None:
            fields = stat[stat.rfind(")") + 2:].split()
            return btime + int(fields[19]) / os.sysconf("SC_CLK_TCK")
    except Exception:
        pass
    # macOS/BSD: ps lstart.
    try:
        out = subprocess.run(["ps", "-o", "lstart=", "-p", str(pid)],
                             capture_output=True, text=True, timeout=5)
        txt = " ".join((out.stdout or "").split())
        if txt:
            import datetime as _dt

            return _dt.datetime.strptime(txt, "%a %b %d %H:%M:%S %Y").timestamp()
    except Exception:
        pass
    return None


def _identity_matches(pid: int, started_at: Any) -> Optional[bool]:
    """True/False when verifiable, None when the platform can't tell."""
    if not pid or not started_at:
        return None
    actual = _proc_started_at(int(pid))
    if actual is None:
        return None
    return abs(actual - float(started_at)) <= 5


def _sidecar_view(task_id: str, tail_chars: int = 3000) -> Optional[Dict[str, Any]]:
    """Reattached view of a task from a previous process (sidecar-based)."""
    sc = _bg_sidecar(task_id)
    if not sc.exists():
        return None
    try:
        meta = json.loads(sc.read_text(encoding="utf-8"))
    except Exception:
        return None
    pid = int(meta.get("pid") or 0)
    alive = _pid_alive(pid)
    view: Dict[str, Any] = {
        "task_id": task_id, "command": meta.get("command", ""),
        "state": "running-detached" if alive else "exited-detached",
        "return_code": None, "started_at": meta.get("started_at"),
        "ended_at": None, "duration_s": None,
        "log_file": meta.get("log_file") or str(_bg_log_dir() / f"{task_id}.log"),
        "detach": bool(meta.get("detach")), "pid": pid,
        "identity_verified": _identity_matches(pid, meta.get("started_at")),
        "reattached": True,
    }
    if tail_chars > 0:
        try:
            data = Path(view["log_file"]).read_text(encoding="utf-8", errors="replace")
            view["output_tail"] = data[-tail_chars:]
            view["output_bytes"] = len(data)
        except OSError:
            view["output_tail"] = ""
            view["output_bytes"] = 0
    return view


atexit.register(cleanup_background_tasks)


def _bg_log_dir() -> Path:
    d = resolve_home() / "bg_tasks"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _bg_view(task: Dict[str, Any], tail_chars: int = 3000) -> Dict[str, Any]:
    view = {k: task.get(k) for k in ("task_id", "command", "state", "return_code",
                                     "started_at", "ended_at", "duration_s", "log_file",
                                     "detach", "pid")}
    if tail_chars > 0:
        try:
            data = Path(task["log_file"]).read_text(encoding="utf-8", errors="replace")
            view["output_tail"] = data[-tail_chars:]
            view["output_bytes"] = len(data)
        except OSError:
            view["output_tail"] = ""
            view["output_bytes"] = 0
    return view


@tool
def bash_background_run(command: str, timeout_s: int = 3600, detach: bool = False) -> str:
    """Start a long-running shell command in the background (non-blocking) and return its task_id.
    Use for scans, builds, servers, or any command that would block bash_cli.
    Poll progress with bash_background_status; stop it with bash_background_kill.
    Args:
        command: The terminal command line string to execute in the background.
        timeout_s: Hard time limit in seconds before the task is killed (default 3600).
        detach: If True, the process survives this ScopeForge session exiting and can be
                reattached later via bash_background_status/kill (pid+start-time identity).
                Default False: killed on session exit.
    """
    forbidden_patterns = ["rm -rf /", "mkfs", "dd if=", ":(){ :|:& };:", "chmod -R 777 /"]
    for fb in forbidden_patterns:
        if fb in command:
            return json.dumps({"error": f"Command rejected: matches dangerous destructive pattern '{fb}'",
                               "command": command, "success": False}, indent=2)
    try:
        ctx = get_security_context()
        allow_network = bool(ctx is None or ctx.mode == "live")
        workspace = ctx.workspace if ctx else Path.cwd()
        env = clean_env({"CI": "true"}, preserve_workspace_env=True)
        shell_argv, profile_path = wrap_command(
            ["/bin/sh", "-c", command] if os.name == "posix" else [command],
            workspace=workspace, allow_network=allow_network)
        task_id = f"bg_{uuid.uuid4().hex[:10]}"
        log_file = _bg_log_dir() / f"{task_id}.log"
        log_fh = open(log_file, "w", encoding="utf-8")
        proc = subprocess.Popen(
            shell_argv if os.name == "posix" else command,
            shell=(os.name != "posix"),
            stdout=log_fh, stderr=subprocess.STDOUT, text=True, env=env,
            cwd=str(workspace),
            start_new_session=True if hasattr(os, "setsid") else False,
            preexec_fn=rlimit_preexec(max_cpu_s=max(30, int(timeout_s))) if hasattr(os, "setsid") else None,
        )
        task: Dict[str, Any] = {
            "task_id": task_id, "command": command, "state": "running",
            "return_code": None, "started_at": time.time(), "ended_at": None,
            "duration_s": None, "log_file": str(log_file), "_proc": proc,
            "_profile_path": profile_path, "_fh": log_fh,
            "detach": bool(detach), "pid": proc.pid,
            "run_id": getattr(ctx, "run_id", None) if ctx else None,
        }
        with _BG_LOCK:
            _BG_TASKS[task_id] = task
        try:
            _pgid = os.getpgid(proc.pid) if hasattr(os, "getpgid") else proc.pid
        except Exception:
            _pgid = proc.pid
        try:
            _bg_sidecar(task_id).write_text(json.dumps({
                "task_id": task_id, "pid": proc.pid, "pgid": _pgid, "command": command,
                "started_at": task["started_at"], "detach": bool(detach),
                "run_id": task.get("run_id"), "log_file": str(log_file),
                "cwd": str(workspace)}), encoding="utf-8")
        except Exception:
            pass

        def _waiter(t=task, limit=max(1, int(timeout_s))):
            try:
                rc = t["_proc"].wait(timeout=limit)
                if t["state"] != "killed":
                    t["state"] = "completed" if rc == 0 else "failed"
                t["return_code"] = rc
            except subprocess.TimeoutExpired:
                t["state"] = "timeout"
                try:
                    if hasattr(os, "killpg") and hasattr(os, "getpgid"):
                        os.killpg(os.getpgid(t["_proc"].pid), 9)
                    else:
                        t["_proc"].kill()
                except Exception:
                    pass
                try:
                    t["return_code"] = t["_proc"].wait(timeout=5)
                except Exception:
                    t["return_code"] = None
            except Exception:
                t["state"] = "failed"
            finally:
                try:
                    _bg_sidecar(t["task_id"]).unlink(missing_ok=True)
                except Exception:
                    pass
                t["ended_at"] = time.time()
                t["duration_s"] = round(t["ended_at"] - t["started_at"], 2)
                for closer in (t.get("_fh"),):
                    try:
                        closer and closer.close()
                    except Exception:
                        pass
                pp = t.get("_profile_path")
                if pp and Path(pp).exists():
                    try:
                        os.unlink(pp)
                    except OSError:
                        pass

        threading.Thread(target=_waiter, daemon=True, name=f"sf-bg-{task_id}").start()
        return json.dumps({"task_id": task_id, "state": "running", "command": command,
                           "log_file": str(log_file), "timeout_s": int(timeout_s),
                           "detach": bool(detach), "pid": proc.pid,
                           "success": True,
                           "hint": ("Detached: survives session exit; reattach any time via "
                                    "bash_background_status(task_id)."
                                    if detach else
                                    "Poll with bash_background_status(task_id); stop with bash_background_kill(task_id).")}, indent=2)
    except Exception as e:
        return json.dumps({"error": f"Failed to start background command: {e}",
                           "command": command, "success": False}, indent=2)


@tool
def bash_background_status(task_id: str = "", tail_chars: int = 3000) -> str:
    """Monitor background bash tasks: status/exit code of one task (with output tail) or all tasks.
    Args:
        task_id: Specific task_id returned by bash_background_run (empty = list all tasks).
        tail_chars: How many trailing output characters to include for a single task (0 = none).
    """
    with _BG_LOCK:
        tasks = dict(_BG_TASKS)
    if task_id:
        t = tasks.get(task_id)
        if t is None:
            reattached = _sidecar_view(task_id, tail_chars=tail_chars)
            if reattached is not None:
                return json.dumps(reattached, indent=2)
            return json.dumps({"error": f"Unknown background task '{task_id}'",
                               "known_tasks": sorted(tasks)}, indent=2)
        return json.dumps(_bg_view(t, tail_chars=tail_chars), indent=2)
    views = [_bg_view(t, tail_chars=0) for t in tasks.values()]
    try:
        for sc in sorted(_bg_log_dir().glob("bg_*.json")):
            tid = sc.stem
            if tid not in tasks:
                v = _sidecar_view(tid, tail_chars=0)
                if v is not None:
                    views.append(v)
    except Exception:
        pass
    return json.dumps({"tasks": views}, indent=2)


@tool
def bash_background_kill(task_id: str) -> str:
    """Kill a running background bash task (whole process group).
    Args:
        task_id: Task id returned by bash_background_run.
    """
    with _BG_LOCK:
        t = _BG_TASKS.get(task_id)
    if t is None:
        # Reattach path: kill a detached survivor from a previous process,
        # guarded by pid start-time identity (pid-reuse safe).
        sc = _bg_sidecar(task_id)
        if not sc.exists():
            return json.dumps({"error": f"Unknown background task '{task_id}'"}, indent=2)
        try:
            meta = json.loads(sc.read_text(encoding="utf-8"))
        except Exception:
            return json.dumps({"error": f"corrupt sidecar for task '{task_id}'"}, indent=2)
        pid = int(meta.get("pid") or 0)
        if _identity_matches(pid, meta.get("started_at")) is False:
            return json.dumps({"error": f"pid {pid} identity mismatch (possible pid reuse); refusing to kill",
                               "task_id": task_id, "success": False}, indent=2)
        pgid = int(meta.get("pgid") or pid)
        try:
            killed_ok = False
            if hasattr(os, "killpg") and pgid:
                try:
                    os.killpg(pgid, 9)
                    killed_ok = True
                except ProcessLookupError:
                    killed_ok = False
            if not killed_ok and pid and _pid_alive(pid):
                os.kill(pid, 9)
        except ProcessLookupError:
            pass
        except Exception as exc:
            return json.dumps({"error": f"failed to kill detached task: {exc}",
                               "task_id": task_id, "success": False}, indent=2)
        try:
            sc.unlink(missing_ok=True)
        except Exception:
            pass
        return json.dumps({"task_id": task_id, "state": "killed", "pid": pid,
                           "detached": True, "success": True}, indent=2)
    if t["state"] not in ("running", "detached"):
        return json.dumps({"task_id": task_id, "state": t["state"], "success": True,
                           "note": "task already finished"}, indent=2)
    try:
        if hasattr(os, "killpg") and hasattr(os, "getpgid"):
            os.killpg(os.getpgid(t["_proc"].pid), 9)
        else:
            t["_proc"].kill()
        t["state"] = "killed"
        return json.dumps({"task_id": task_id, "state": "killed", "success": True}, indent=2)
    except Exception as e:
        return json.dumps({"error": f"Failed to kill task: {e}", "task_id": task_id, "success": False}, indent=2)


@tool
def ask_user_question(question: str, options: str = "") -> str:
    """Ask the human operator a clarifying question and wait for their answer.
    Use when a decision materially changes the work (scope target, actor choice, destructive path)
    and guessing would be unsafe or wasteful. Prefer it over stalling or inventing assumptions.
    Args:
        question: The question to ask the operator.
        options: JSON array string of choices, e.g. '["api.example.com", "staging.example.com"]'
                 or '[{"label": "Scan staging", "description": "safe lab target"}]'. Empty = free-text answer.
    Returns JSON: {"answered": true, "answer": ..., "index": ...} or answered=false when no user channel exists.
    """
    q = (question or "").strip()
    if not q:
        return json.dumps({"error": "question must not be empty", "answered": False})
    opts: List[Dict[str, Any]] = []
    raw = (options or "").strip()
    if raw:
        parsed = None
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = [o.strip() for o in raw.split(",") if o.strip()]
        if isinstance(parsed, list):
            for o in parsed:
                if isinstance(o, dict):
                    label = str(o.get("label") or o.get("value") or "").strip()
                    if label:
                        opts.append({"label": label, "description": str(o.get("description") or "")})
                elif str(o).strip():
                    opts.append({"label": str(o).strip(), "description": ""})
    ctx = get_security_context()
    cb = getattr(ctx, "question_callback", None) if ctx is not None else None
    if cb is None:
        return json.dumps({
            "answered": False, "answer": None, "question": q, "options": opts,
            "note": "No interactive user channel available in this run. Choose the safest "
                    "reasonable default, state the assumption explicitly, and continue.",
        }, indent=2)
    try:
        ans = cb({"question": q, "options": opts})
    except Exception as exc:
        return json.dumps({"answered": False, "answer": None, "question": q,
                           "error": f"question callback failed: {exc}"[:300]}, indent=2)
    label, index = "", None
    if isinstance(ans, dict):
        label = str(ans.get("answer") or ans.get("label") or ans.get("text") or "").strip()
        if isinstance(ans.get("index"), int):
            index = ans["index"]
    elif ans is not None:
        label = str(ans).strip()
    if label and index is None:
        for i, o in enumerate(opts):
            if o["label"] == label:
                index = i
                break
    return json.dumps({"answered": bool(label), "answer": label or None,
                       "index": index, "question": q}, indent=2)


def _parse_ddg_results(content: str, max_results: int) -> List[Dict[str, str]]:
    """Parse DuckDuckGo lite/html result pages (tolerant of both shapes)."""
    out: List[Dict[str, str]] = []
    links = re.findall(r"<a[^>]+href=\"([^\"]+)\"[^>]*>(.*?)</a>", content, re.DOTALL)
    snippets = re.findall(r"class=[\"']result-snippet[\"'][^>]*>(.*?)<", content, re.DOTALL)
    if not snippets:
        snippets = re.findall(r'class="result__snippet"[^>]*>(.*?)</a>', content, re.DOTALL)
    for href, title_html in links:
        if "uddg=" in href:
            m = re.search(r"uddg=([^&]+)", href)
            clean_url = urllib.parse.unquote(m.group(1)) if m else href
        elif href.startswith("http://") or href.startswith("https://"):
            if "duckduckgo.com" in href:  # nav/internal links, not results
                continue
            clean_url = href
        else:
            continue
        title = html.unescape(re.sub(r"<[^>]+>", "", title_html).strip())
        if not (clean_url and title):
            continue
        snip = ""
        if snippets:
            snip = html.unescape(re.sub(r"<[^>]+>", "", snippets[min(len(out), len(snippets) - 1)]).strip())
        out.append({"title": title, "url": clean_url, "snippet": snip})
        if len(out) >= max_results:
            break
    return out


@tool
def google_web_search(query: str, max_results: int = 5) -> str:
    """Search Google and the web for live technical documentation, code, CVEs, or general info.
    Args:
        query: Search query terms.
        max_results: Maximum number of search results to return (default 5).
    """
    if not query.strip():
        return json.dumps({"error": "Search query cannot be empty."})

    results: List[Dict[str, str]] = []
    provider_errors: List[str] = []

    # Robust SSL context for macOS and diverse environments
    import ssl
    try:
        import certifi
        ssl_ctx = ssl.create_default_context(cafile=certifi.where())
    except Exception:
        ssl_ctx = ssl._create_unverified_context()

    # 1. Tavily API if key is present
    tavily_key = os.getenv("TAVILY_API_KEY")
    if tavily_key:
        try:
            req_data = json.dumps({"query": query, "max_results": max_results}).encode("utf-8")
            t_req = urllib.request.Request(
                "https://api.tavily.com/search",
                data=req_data,
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {tavily_key}"},
            )
            with urllib.request.urlopen(t_req, context=ssl_ctx, timeout=8) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                for r in data.get("results", [])[:max_results]:
                    results.append({
                        "title": r.get("title", ""),
                        "url": r.get("url", ""),
                        "snippet": r.get("content", ""),
                    })
        except Exception as exc:
            provider_errors.append(f"tavily: {exc}")

    # 2. DuckDuckGo lite (zero-credential; html.duckduckgo.com now bot-blocks scrapers)
    if not results:
        try:
            lite_url = "https://lite.duckduckgo.com/lite/?" + urllib.parse.urlencode({"q": query})
            ddg_req = urllib.request.Request(
                lite_url,
                headers={
                    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
                    "Referer": "https://lite.duckduckgo.com/",
                },
            )
            with urllib.request.urlopen(ddg_req, context=ssl_ctx, timeout=8) as resp:
                content = resp.read().decode("utf-8", errors="ignore")
            results = _parse_ddg_results(content, max_results)
            if not results:
                provider_errors.append("duckduckgo-lite: no parseable results (possible bot block)")
        except Exception as exc:
            provider_errors.append(f"duckduckgo-lite: {exc}")

    # 3. Wikipedia API fallback
    if not results:
        try:
            wiki_url = f"https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch={urllib.parse.quote(query)}&format=json"
            wiki_req = urllib.request.Request(
                wiki_url,
                headers={"User-Agent": "ScopeForge/1.0 (https://github.com/rajboopathiking/ScopeForge; contact@scopeforge.dev)"},
            )
            with urllib.request.urlopen(wiki_req, context=ssl_ctx, timeout=5) as w_resp:
                w_data = json.loads(w_resp.read().decode("utf-8"))
                for item in w_data.get("query", {}).get("search", [])[:max_results]:
                    results.append({
                        "title": item.get("title", ""),
                        "url": f"https://en.wikipedia.org/wiki/{urllib.parse.quote(item.get('title', ''))}",
                        "snippet": html.unescape(re.sub(r"<[^>]+>", "", item.get("snippet", "")).strip()),
                    })
        except Exception as exc:
            provider_errors.append(f"wikipedia: {exc}")

    payload: Dict[str, Any] = {
        "query": query,
        "results_count": len(results),
        "results": results,
        "provider_errors": provider_errors,
    }
    if not results:
        payload["error"] = (
            "all search providers returned no usable results"
            + (f" ({'; '.join(provider_errors)})" if provider_errors else "")
            + "; do not treat empty results as 'nothing exists' — verify via package docs/site-packages instead"
        )
    return json.dumps(payload, indent=2)


@tool
def capture_screenshot(url: str, output_file: str, full_page: bool = True, timeout: int = 30000) -> str:
    """Capture a website screenshot to a local PNG file via headless browser.
    Args:
        url: Fully-qualified http(s) URL to capture.
        output_file: Local .png path to write (parent dirs created).
        full_page: Capture full scrollable page (default True).
        timeout: Navigation timeout in ms (default 30000).
    Returns JSON with real filesystem verification (size, file type).
    Never fabricate success: if the browser extra is missing or navigation
    fails, returns success=False with an actionable error.
    """
    ok_shot, out, shot_err = _validate_workspace_path(output_file, write=True)
    if not ok_shot:
        return json.dumps({"success": False, "error": shot_err, "url": url, "output_file": output_file}, indent=2)
    if out.suffix.lower() != ".png":
        return json.dumps({"success": False, "error": "output_file must end with .png", "output_file": str(out)}, indent=2)

    ctx = get_security_context()
    try:
        if ctx is not None and ctx.policy is not None:
            import asyncio

            def _decide_nav(action):
                return decide(
                    action,
                    ctx.policy,
                    resolver=system_resolver,
                    budgets=ctx.budgets,
                    approvals=ctx.approvals,
                )

            cap = BrowserCapture(headless=True)

            async def _run_cap():
                return await cap.capture(
                    url,
                    decide_fn=_decide_nav,
                    timeout_ms=timeout,
                    output_file=str(out),
                    full_page=full_page,
                )

            try:
                asyncio.get_running_loop()
                import concurrent.futures

                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    res = pool.submit(lambda: asyncio.run(_run_cap())).result(timeout=max(5.0, timeout / 1000.0 + 10.0))
            except RuntimeError:
                res = asyncio.run(_run_cap())

            if not res.get("navigated"):
                return json.dumps({
                    "success": False,
                    "error": f"Blocked by browser policy gate: {'; '.join(res.get('reasons', []))}",
                    "url": url,
                    "output_file": str(out),
                }, indent=2)
        else:
            from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]

            out.parent.mkdir(parents=True, exist_ok=True)
            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True)
                try:
                    page = browser.new_page(viewport={"width": 1920, "height": 1080})
                    page.goto(url, timeout=timeout)
                    page.screenshot(path=str(out), full_page=full_page)
                finally:
                    browser.close()
    except (ImportError, BrowserUnavailable):
        return json.dumps({
            "success": False,
            "error": "browser capture needs the opt-in extra: `uv sync --extra browser` (playwright not installed). No file was written.",
            "url": url,
            "output_file": str(out),
        }, indent=2)
    except Exception as e:
        return json.dumps({"success": False, "error": f"screenshot failed: {e}", "url": url, "output_file": str(out)}, indent=2)

    if not out.exists():
        return json.dumps({"success": False, "error": "screenshot command returned but file missing", "output_file": str(out)}, indent=2)
    size = out.stat().st_size
    magic_ok = False
    try:
        with open(out, "rb") as f:
            magic_ok = f.read(8) == b"\x89PNG\r\n\x1a\n"
    except Exception:
        magic_ok = False
    return json.dumps({
        "success": bool(size > 0 and magic_ok),
        "url": url,
        "output_file": str(out),
        "file_size": size,
        "png_magic_ok": magic_ok,
    }, indent=2)


ALL_CODE_TOOLS = [
    view_file,
    edit_file,
    write_file,
    append_file,
    store_large_file,
    glob_files,
    grep_search,
    git_diff_tool,
    git_status_tool,
    git_commit_tool,
    bash_cli,
    bash_background_run,
    bash_background_status,
    bash_background_kill,
    ask_user_question,
    google_web_search,
    capture_screenshot,
]


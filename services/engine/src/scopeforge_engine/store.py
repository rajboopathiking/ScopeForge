"""Atomic file primitives (Phase 4). Portable files are authoritative evidence;
every mutation is crash-safe: single-line appends or tmp-file + fsync + rename.
Stdlib only.
"""
from __future__ import annotations

import datetime
import json
import os
import time
from pathlib import Path
from typing import Any


def utcnow() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def resolve_home(explicit: str | Path | None = None) -> Path:
    """Resolve authoritative `.scopeforge` home directory across CLI, TUI, and engine.

    Order: explicit arg → $SCOPEFORGE_HOME → nearest ancestor `.scopeforge`
    directory (project-root discovery, so resume/memory/skills work from any
    subdirectory of a project) → cwd/.scopeforge. The home directory itself
    is NOT treated as a project root by the walk (global-store fallback for
    resume lives in `HarnessSession.select_resume_target`).
    """
    if explicit is not None:
        return Path(explicit)
    env_home = os.environ.get("SCOPEFORGE_HOME")
    if env_home:
        return Path(env_home)
    cwd = Path.cwd()
    home = Path.home()
    # Bounded walk (cwd + 3 ancestors): deep enough for project subdirs,
    # shallow enough to never latch onto stray stores in shared temp roots.
    for depth, parent in enumerate([cwd, *cwd.parents]):
        if depth > 3 or parent == home:
            break
        cand = parent / ".scopeforge"
        # Only a real-looking store counts (avoid stray empty dirs/dir debris
        # in shared temp ancestors hijacking resolution).
        if cand.is_dir() and ((cand / "runs").is_dir()
                              or (cand / "providers.yaml").exists()
                              or (cand / "mcp.json").exists()):
            return cand
    return cwd / ".scopeforge"


# -- run liveness sidecars (1.4.1) -------------------------------------------
# live.json per run: {pid, pgid, started_at (epoch, identity anchor),
# heartbeat_at (epoch), surface}. Persisted `status` alone cannot distinguish
# a live session from one whose process died days ago; liveness can.

def live_path(home: str | Path, run_id: str) -> Path:
    return Path(home) / "runs" / run_id / "live.json"


def _proc_started_at_epoch(pid: int) -> float | None:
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
    try:
        import subprocess

        out = subprocess.run(["ps", "-o", "lstart=", "-p", str(pid)],
                             capture_output=True, text=True, timeout=5)
        txt = " ".join((out.stdout or "").split())
        if txt:
            return datetime.datetime.strptime(txt, "%a %b %d %H:%M:%S %Y").timestamp()
    except Exception:
        pass
    return None


def pid_alive(pid: int) -> bool:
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


def write_live(home: str | Path, run_id: str, surface: str = "python") -> dict | None:
    """Write/refresh the liveness sidecar for a run (best-effort)."""
    try:
        run_dir = Path(home) / "runs" / run_id
        if not run_dir.is_dir():
            return None
        existing = read_live(home, run_id) or {}
        now = time.time()
        # Identity anchor is the PROCESS start time (stable across heartbeats),
        # not the write time — otherwise liveness checks drift as sessions age.
        proc_started = _proc_started_at_epoch(os.getpid())
        data = {
            "pid": os.getpid(),
            "pgid": os.getpgid(0) if hasattr(os, "getpgid") else os.getpid(),
            "started_at": existing.get("started_at") or proc_started or now,
            "heartbeat_at": now,
            "surface": surface,
        }
        atomic_write_text(live_path(home, run_id), json.dumps(data))
        return data
    except Exception:
        return None


def read_live(home: str | Path, run_id: str) -> dict | None:
    try:
        data = json.loads(live_path(home, run_id).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def run_liveness(home: str | Path, run_id: str, run_state: dict | None) -> str:
    """Effective liveness: running | stale | paused | cancelled | closed | draft | unknown."""
    status = str((run_state or {}).get("status", "") or "")
    if status in ("paused", "cancelled", "closed"):
        return status
    live = read_live(home, run_id)
    if live:
        pid = int(live.get("pid") or 0)
        if pid_alive(pid):
            actual = _proc_started_at_epoch(pid)
            started = live.get("started_at")
            if actual is not None and started and abs(actual - float(started)) > 5:
                return "stale"  # pid reused by an unrelated process
            return "running"
        return "stale"
    return "unknown" if status == "active" else (status or "unknown")


class StoreError(Exception):
    pass


class CorruptStore(StoreError):
    pass


class FileLock:
    """Mutual exclusion across engine processes (O_EXCL create; stale-lock safe)."""

    def __init__(self, path: str | Path, timeout_s: float = 10.0) -> None:
        self.path = Path(path)
        self.timeout_s = timeout_s
        self._fd: int | None = None

    def acquire(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + self.timeout_s
        while True:
            try:
                self._fd = os.open(str(self.path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(self._fd, str(os.getpid()).encode())
                return
            except FileExistsError:
                try:
                    age = time.time() - self.path.stat().st_mtime
                except OSError:
                    age = 0
                if age > 120:  # stale lock from a dead process
                    try:
                        self.path.unlink()
                    except OSError:
                        pass
                if time.monotonic() > deadline:
                    raise StoreError(f"lock timeout: {self.path}")
                time.sleep(0.02)

    def release(self) -> None:
        try:
            if self._fd is not None:
                os.close(self._fd)
                self._fd = None
            self.path.unlink(missing_ok=True)
        except OSError:
            pass

    def __enter__(self) -> FileLock:
        self.acquire()
        return self

    def __exit__(self, *args: Any) -> None:
        self.release()


def atomic_write_text(path: str | Path, text: str) -> None:
    """Write + fsync + atomic rename. Readers never see a torn file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def append_jsonl(path: str | Path, obj: dict) -> None:
    """Single-line append (one write() call: atomic vs kill -9 on POSIX)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(obj, separators=(",", ":")) + "\n")


def read_json(path: str | Path, default: Any = None) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except (ValueError, OSError) as exc:
        raise CorruptStore(f"unparseable {path}: {exc}") from exc


def read_jsonl(path: str | Path) -> list[dict]:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    out: list[dict] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except ValueError as exc:
            raise CorruptStore(f"{path}:{lineno}: {exc}") from exc
    return out


def fsync_tree(root: str | Path) -> None:
    """Checkpoint: fsync every regular file so completed work survives kill -9."""
    for dirpath, _, filenames in os.walk(root):
        for name in filenames:
            if name.startswith(".") or name.endswith(".tmp"):
                continue
            try:
                with open(os.path.join(dirpath, name), "rb") as fh:
                    os.fsync(fh.fileno())
            except OSError:
                pass

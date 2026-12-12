"""File rewind: content snapshots before every agent edit/write.

Claude Code-style checkpointing, file side. Every edit_file/write_file call
first snapshots the target's current bytes under
`<workspace>/.scopeforge/rewinds/` (content-addressed blobs + JSONL manifest,
one batch per tool call). `/rewind` restores a whole batch atomically:
files that existed get their bytes back; files the batch created are deleted.

Conversation rollback is intentionally out of scope here — RunStore
`--resume` + `/compact` cover conversation state; this module owns files.
"""
from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

MAX_SNAPSHOT_BYTES = 5 * 1024 * 1024


def rewind_root(workspace: Path) -> Path:
    return Path(workspace) / ".scopeforge" / "rewinds"


def _manifest(workspace: Path) -> Path:
    return rewind_root(workspace) / "manifest.jsonl"


def _within(child: Path, root: Path) -> bool:
    try:
        child.resolve().relative_to(root.resolve())
        return True
    except Exception:
        return False


_seq = [0]


def snapshot_before_write(path: Path, workspace: Path) -> Optional[str]:
    """Back up `path`'s current content (one batch per call). Returns batch_id.

    Never raises into the edit path — a failed snapshot returns None and the
    edit proceeds (rewind is a safety net, not a gate).
    """
    try:
        ws = Path(workspace)
        root = rewind_root(ws)
        (root / "blobs").mkdir(parents=True, exist_ok=True)
        _seq[0] += 1
        batch_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S") + f"_{_seq[0]:03d}"
        p = Path(path)
        entry: Dict[str, Any] = {
            "batch_id": batch_id,
            "ts": datetime.now(timezone.utc).isoformat(),
            "path": str(p.resolve()),
            "existed": p.exists() and p.is_file(),
            "sha256": None,
            "size": 0,
        }
        if entry["existed"]:
            data = p.read_bytes()
            if len(data) <= MAX_SNAPSHOT_BYTES:
                sha = hashlib.sha256(data).hexdigest()
                blob = root / "blobs" / sha
                if not blob.exists():
                    blob.write_bytes(data)
                entry["sha256"] = sha
                entry["size"] = len(data)
            else:
                entry["skipped"] = f"file > {MAX_SNAPSHOT_BYTES} bytes"
        with open(_manifest(ws), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
        return batch_id
    except Exception:
        return None


def _entries(workspace: Path) -> List[Dict[str, Any]]:
    m = _manifest(Path(workspace))
    if not m.exists():
        return []
    out = []
    for line in m.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def list_batches(workspace: Path) -> List[Dict[str, Any]]:
    """Batches in chronological order: [{batch_id, ts, files: [paths]}]."""
    batches: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []
    for e in _entries(workspace):
        bid = e.get("batch_id", "")
        if bid not in batches:
            batches[bid] = {"batch_id": bid, "ts": e.get("ts", ""), "files": []}
            order.append(bid)
        batches[bid]["files"].append(e.get("path", ""))
    return [batches[b] for b in order]


def restore_batch(workspace: Path, batch_id: str) -> Dict[str, Any]:
    """Restore every file in a batch. Only paths inside the workspace qualify."""
    ws = Path(workspace)
    root = rewind_root(ws)
    restored: List[str] = []
    deleted: List[str] = []
    skipped: List[str] = []
    for e in _entries(ws):
        if e.get("batch_id") != batch_id:
            continue
        target = Path(e.get("path", ""))
        if not _within(target, ws):
            skipped.append(f"{target} (outside workspace)")
            continue
        try:
            if e.get("existed") and e.get("sha256"):
                blob = root / "blobs" / e["sha256"]
                if blob.exists():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(blob.read_bytes())
                    restored.append(str(target))
                else:
                    skipped.append(f"{target} (blob missing)")
            elif e.get("existed"):
                skipped.append(f"{target} (no snapshot taken)")
            else:
                if target.exists():
                    target.unlink()
                deleted.append(str(target))
        except OSError as exc:
            skipped.append(f"{target} ({exc})")
    return {"batch_id": batch_id, "restored": restored, "deleted": deleted, "skipped": skipped}


def restore_latest(workspace: Path) -> Dict[str, Any]:
    batches = list_batches(workspace)
    if not batches:
        return {"batch_id": None, "restored": [], "deleted": [],
                "skipped": ["no rewind snapshots recorded yet"]}
    return restore_batch(workspace, batches[-1]["batch_id"])

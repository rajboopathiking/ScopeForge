"""Persistent task ledger: senior-dev plan tracking on RunStore.

One additive file per run (``tasks.json`` in the run directory, written
atomically via ``store.atomic_write_text``). The agent records its plan
here (``todo_write``) and updates status as it works; the ledger summary
is injected into every turn's engagement state, so progress survives
compaction, resume, and restarts instead of being re-derived (and
re-explored) from conversation history alone. Stdlib + store only.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

try:
    from .store import atomic_write_text, read_json, utcnow
except ImportError:  # direct script execution fallback (dual convention)
    from store import atomic_write_text, read_json, utcnow  # type: ignore[no-redef]

TASK_STATUSES = ("pending", "in_progress", "completed", "blocked")


class TaskLedger:
    """Ordered task list persisted as ``<run_dir>/tasks.json``."""

    def __init__(self, run_dir: str | Path) -> None:
        self.path = Path(run_dir) / "tasks.json"

    def _load(self) -> list[dict[str, Any]]:
        try:
            data = read_json(self.path, [])
        except Exception:
            return []
        raw = data.get("tasks") if isinstance(data, dict) else data
        if not isinstance(raw, list):
            return []
        out: list[dict[str, Any]] = []
        for item in raw:
            if not isinstance(item, dict) or not item.get("id") or not item.get("title"):
                continue
            status = item.get("status")
            out.append({
                "id": str(item["id"]),
                "title": str(item["title"])[:300],
                "status": status if status in TASK_STATUSES else "pending",
                "note": str(item.get("note") or "")[:500],
                "updated_at": str(item.get("updated_at") or ""),
            })
        return out

    def list_tasks(self) -> list[dict[str, Any]]:
        return self._load()

    def upsert(self, task_id: str, title: str, status: str = "pending", note: str = "") -> dict[str, Any]:
        """Create or update one task (order-preserved); returns the record."""
        task_id = (task_id or "").strip()
        title = (title or "").strip()
        if not task_id or not title:
            raise ValueError("task_id and title are required")
        if status not in TASK_STATUSES:
            raise ValueError(f"status must be one of {', '.join(TASK_STATUSES)}; got {status!r}")
        tasks = self._load()
        record = {
            "id": task_id[:80],
            "title": title[:300],
            "status": status,
            "note": (note or "")[:500],
            "updated_at": utcnow(),
        }
        for idx, existing in enumerate(tasks):
            if existing["id"] == record["id"]:
                tasks[idx] = record
                break
        else:
            tasks.append(record)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            self.path,
            json.dumps({"version": 1, "tasks": tasks}, indent=2, sort_keys=False) + "\n",
        )
        return record

    def summary_lines(self) -> list[str]:
        """One compact line per task for engagement-state injection."""
        lines = []
        for t in self._load():
            line = f"- [{t['status']}] {t['id']}: {t['title']}"
            if t.get("note"):
                line += f" — {t['note']}"
            lines.append(line[:240])
        return lines

    def summary_text(self) -> str:
        lines = self.summary_lines()
        return "\n".join(lines)

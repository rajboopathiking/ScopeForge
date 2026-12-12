"""Coverage ledger: asset x dimension matrix so nothing is silently skipped.

Every asset gets one cell per security dimension. The planner only reports
"done" when gaps() is empty; untouched cells are the recon debt list.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

DIMENSIONS = [
    "discovery",        # asset/endpoint enumeration complete?
    "fingerprint",      # tech/version identified?
    "authn",            # authentication boundary mapped?
    "authz",            # per-actor authorization tested?
    "input_validation", # injection-class inputs exercised?
    "ssrf_surface",     # URL-fetching inputs mapped?
    "file_handling",    # upload/download paths tested?
    "business_logic",   # state/workflow abuse considered?
    "config_exposure",  # debug/.env/verbose errors?
    "crypto_tls",       # transport/session crypto reviewed?
    "data_access",      # sensitive data reachable?
    "observability",    # error/timing side channels noted?
]

STATES = {"untouched", "queued", "observed", "testing",
          "lead", "ruled_out", "confirmed", "blocked"}
DONE_STATES = {"ruled_out", "confirmed"}


@dataclass
class Cell:
    asset: str
    dimension: str
    state: str = "untouched"
    note: str = ""
    evidence_ref: str = ""


@dataclass
class CoverageLedger:
    cells: Dict[str, Cell] = field(default_factory=dict)  # "asset|dimension" -> Cell

    def ensure_asset(self, asset: str) -> None:
        for d in DIMENSIONS:
            k = f"{asset}|{d}"
            self.cells.setdefault(k, Cell(asset=asset, dimension=d))

    def set_state(self, asset: str, dimension: str, state: str,
                  note: str = "", evidence_ref: str = "") -> bool:
        if state not in STATES or dimension not in DIMENSIONS:
            return False
        c = self.cells.get(f"{asset}|{dimension}")
        if c is None:
            self.ensure_asset(asset)
            c = self.cells[f"{asset}|{dimension}"]
        c.state = state
        if note:
            c.note = note
        if evidence_ref:
            c.evidence_ref = evidence_ref
        return True

    def get(self, asset: str, dimension: str) -> Optional[Cell]:
        return self.cells.get(f"{asset}|{dimension}")

    def gaps(self, states: Optional[set] = None) -> List[Dict[str, Any]]:
        want = states or {"untouched", "queued"}
        return [{"asset": c.asset, "dimension": c.dimension, "state": c.state}
                for c in self.cells.values() if c.state in want]

    def score(self) -> Dict[str, Any]:
        total = len(self.cells)
        done = sum(1 for c in self.cells.values() if c.state in DONE_STATES)
        by_state: Dict[str, int] = {}
        for c in self.cells.values():
            by_state[c.state] = by_state.get(c.state, 0) + 1
        return {"total_cells": total, "done": done,
                "pct_done": round(100.0 * done / total, 1) if total else 0.0,
                "by_state": by_state}

    def per_asset(self) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        for c in self.cells.values():
            a = out.setdefault(c.asset, {"done": 0, "total": 0, "open": []})
            a["total"] += 1
            if c.state in DONE_STATES:
                a["done"] += 1
            elif c.state in ("untouched", "queued"):
                a["open"].append(c.dimension)
        return out

    def to_dict(self) -> Dict[str, Any]:
        return {"cells": [{"asset": c.asset, "dimension": c.dimension, "state": c.state,
                           "note": c.note, "evidence_ref": c.evidence_ref}
                          for c in self.cells.values()]}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CoverageLedger":
        led = cls()
        for cd in data.get("cells", []):
            led.cells[f"{cd['asset']}|{cd['dimension']}"] = Cell(
                asset=cd["asset"], dimension=cd["dimension"],
                state=cd.get("state", "untouched"), note=cd.get("note", ""),
                evidence_ref=cd.get("evidence_ref", ""))
        return led

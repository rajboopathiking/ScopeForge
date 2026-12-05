"""Shared runtime security context linking LangChain tools to the deterministic kernel."""
from __future__ import annotations

import contextvars
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, Optional

from ..evidence import EvidenceVault
from ..policy import ApprovalLedger, BudgetTracker, CapabilityMint, Policy
from ..runs import RunStore


@dataclass
class SecurityRuntimeContext:
    """Authoritative execution context passed down from active CLI/TUI/Orchestrator."""

    mode: str = "plan"
    policy: Optional[Policy] = None
    budgets: BudgetTracker = field(default_factory=BudgetTracker)
    approvals: ApprovalLedger = field(default_factory=ApprovalLedger)
    mint: CapabilityMint = field(default_factory=CapabilityMint)
    run_store: Optional[RunStore] = None
    run_id: Optional[str] = None
    workspace: Path = field(default_factory=Path.cwd)
    # Multi-actor credentials scoped by actor_ref -> origin -> headers dict (never exposed to LLM)
    actor_sessions: Dict[str, Dict[str, Dict[str, str]]] = field(default_factory=dict)

    def get_vault(self) -> Optional[EvidenceVault]:
        if self.run_store is not None and self.run_id:
            try:
                return EvidenceVault(self.run_store, self.run_id)
            except Exception:
                return None
        return None


_CURRENT_SEC_CTX: contextvars.ContextVar[Optional[SecurityRuntimeContext]] = contextvars.ContextVar(
    "_CURRENT_SEC_CTX",
    default=None,
)


def get_security_context() -> Optional[SecurityRuntimeContext]:
    return _CURRENT_SEC_CTX.get()


@contextmanager
def use_security_context(ctx: SecurityRuntimeContext) -> Iterator[SecurityRuntimeContext]:
    token = _CURRENT_SEC_CTX.set(ctx)
    try:
        yield ctx
    finally:
        _CURRENT_SEC_CTX.reset(token)

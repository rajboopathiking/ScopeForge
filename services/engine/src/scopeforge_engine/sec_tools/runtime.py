"""Shared runtime security context linking LangChain tools to the deterministic kernel."""
from __future__ import annotations

import contextvars
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, Optional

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
    read_snapshots: Dict[str, Any] = field(default_factory=dict)
    enforce_read_before_edit: bool = False
    # AskUserQuestion transport: callable({"question": str, "options": [...]}) -> answer str/dict.
    # None = no interactive user channel (tool returns a graceful unanswered result).
    question_callback: Optional[Callable[[Dict[str, Any]], Any]] = None

    def record_file_read(self, path: Path, content_bytes: Optional[bytes] = None) -> None:
        """Snapshot mtime and SHA-256 digest after a successful file read or write."""
        import hashlib

        try:
            resolved = str(path.resolve())
            st = path.stat()
            if content_bytes is None:
                if st.st_size > 10_000_000:
                    self.read_snapshots[resolved] = (st.st_mtime_ns, f"size:{st.st_size}")
                    return
                content_bytes = path.read_bytes()
            digest = hashlib.sha256(content_bytes).hexdigest()
            self.read_snapshots[resolved] = (st.st_mtime_ns, digest)
        except OSError:
            pass

    def check_file_freshness(self, path: Path) -> Any:
        """Verify a previously viewed file has not changed externally before editing."""
        import hashlib

        try:
            resolved = str(path.resolve())
        except OSError:
            resolved = str(path)
        snap = self.read_snapshots.get(resolved)
        if snap is None:
            if self.enforce_read_before_edit and path.exists():
                return (
                    False,
                    f"Staleness guard: call view_file on '{resolved}' before editing.",
                )
            return True, ""

        prev_mtime_ns, prev_digest = snap
        if not path.exists():
            return False, f"File deleted or moved since last view_file ({resolved})."
        try:
            st = path.stat()
            if st.st_size > 10_000_000:
                if st.st_mtime_ns != prev_mtime_ns:
                    return (
                        False,
                        f"File modified on disk since last view_file ({resolved}). Call view_file again.",
                    )
                return True, ""
            cur_digest = hashlib.sha256(path.read_bytes()).hexdigest()
            if cur_digest != prev_digest:
                return (
                    False,
                    f"File modified on disk since last view_file ({resolved}). Call view_file again before editing.",
                )
            return True, ""
        except OSError as exc:
            return False, f"Unable to verify freshness for {resolved}: {exc}"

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

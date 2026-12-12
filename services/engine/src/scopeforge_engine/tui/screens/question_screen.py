"""AskUserQuestion modal: operator answers an agent's clarifying question."""
from __future__ import annotations

from typing import Any, Dict, List

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, Static


class QuestionModal(ModalScreen[Any]):
    """Modal asking the operator a question with optional preset options."""

    def __init__(self, payload: Dict[str, Any], **kwargs):
        super().__init__(**kwargs)
        self.payload = payload or {}
        self._options: List[Dict[str, Any]] = list(self.payload.get("options") or [])

    def compose(self) -> ComposeResult:
        question = str(self.payload.get("question", ""))
        with Vertical(id="modal-dialog"):
            yield Label("❓ Question for operator", id="modal-title")
            with Vertical(id="modal-content"):
                yield Static(f"[bold]{question}[/]")
                yield Input(placeholder="Type your own answer (or pick an option below)…",
                            id="question-custom")
            with Horizontal(id="modal-buttons"):
                for i, opt in enumerate(self._options):
                    label = str(opt.get("label", f"Option {i + 1}"))[:40]
                    yield Button(label, id=f"q-opt-{i}", classes="modal-btn")
                yield Button("SUBMIT ANSWER", variant="primary", id="q-submit", classes="modal-btn")

    def _custom_answer(self) -> str:
        try:
            return str(self.query_one("#question-custom", Input).value or "").strip()
        except Exception:
            return ""

    def on_button_pressed(self, event: Button.Pressed):
        bid = event.button.id or ""
        if bid.startswith("q-opt-"):
            try:
                idx = int(bid.removeprefix("q-opt-"))
                self.dismiss(str(self._options[idx].get("label", "")))
                return
            except Exception:
                pass
        self.dismiss(self._custom_answer())

    def on_key(self, event):
        if event.key == "escape":
            self.dismiss("")

"""Chat log widget rendering conversation, markdown, tool cards, and A2A events."""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional
from textual.app import ComposeResult
from textual.widget import Widget
from textual.widgets import RichLog


def _result_is_error(res_str: str) -> bool:
    """Classify a tool result from its structured payload when possible.

    Substring scanning false-positives on successful reads whose *content*
    mentions "error:" (e.g. source code returning {"error": ...}). JSON
    results are judged by status/success fields; substring cues are kept
    only for plain-text output. (Mirror of cli._result_is_error.)
    """
    try:
        data = json.loads(res_str)
    except Exception:
        data = None
    if isinstance(data, dict):
        if data.get("success") is False:
            return True
        if str(data.get("status", "")).upper() in ("ERROR", "BLOCKED", "FAILED"):
            return True
        rc = data.get("return_code")
        if isinstance(rc, int) and rc != 0 and data.get("success") is not True:
            return True
        return False
    low = res_str.lower()
    return any(cue in low for cue in (
        "error:", "error executing", "traceback (most recent call last):",
        "command failed", "tool execution error", "not registered",
        "failed with exit code", "exit code 1", "command not found",
    ))


class ChatStream(Widget):
    """Main terminal stream displaying chat history, tool calls, and agent interactions."""

    DEFAULT_CSS = """
    ChatStream {
        width: 1fr;
        height: 100%;
        background: #0d1117;
        layout: vertical;
    }
    #chat-log {
        width: 100%;
        height: 100%;
        background: #0d1117;
        padding: 1 2;
        overflow-y: scroll;
    }
    """

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.last_agent_response: str = ""
        self.transcript: List[Dict[str, str]] = []
        self._stream_buffer: str = ""
        self._stream_full_content: str = ""
        self._current_agent: str = "supervisor"
        self._stream_active: bool = False

    def compose(self) -> ComposeResult:
        yield RichLog(id="chat-log", wrap=True, highlight=True, markup=True)

    def on_mount(self):
        self.post_welcome_banner()

    @staticmethod
    def _escape(text: str) -> str:
        # RichLog with markup=True treats [tag] as style. LLM markdown and code
        # are full of brackets — escape them so general chat renders verbatim
        # like Open Code / Claude Code instead of dropping content.
        return text.replace("[", "\\[")

    def post_welcome_banner(self):
        log = self.query_one("#chat-log", RichLog)
        banner = (
            "[bold #58a6ff]╭─────────────────────────────────────────────────────────────────────────────╮[/]\n"
            "[bold #58a6ff]│  ⚡ SCOPEFORGE — Autonomous AI Agent Harness & Coding Assistant             │[/]\n"
            "[bold #58a6ff]│  Terminal Execution · Multi-Agent Swarm · MCP Bridge · Skills · A2A Protocol │[/]\n"
            "[bold #58a6ff]╰─────────────────────────────────────────────────────────────────────────────╯[/]\n\n"
            "[dim]• Ready: [bold green]Autonomous Goal-Based Execution[/] (Coding, DevOps, Debugging, Security)[/]\n"
            "[dim]• Commands: Type [bold cyan]/help[/] or press [bold cyan]Ctrl+H[/] (F1) for command reference.[/]\n"
            "[dim]• Shortkeys: [bold cyan]Ctrl+M[/] Model Picker | [bold cyan]Ctrl+B[/] Sidebar | [bold cyan]Ctrl+O[/] Mode | [bold cyan]Ctrl+Y[/] Copy[/]\n"
        )
        log.write(banner)

    def add_user_message(self, text: str):
        if getattr(self, "_stream_active", False):
            self.finish_agent_stream()
        try:
            log = self.query_one("#chat-log", RichLog)
            log.write(f"\n[bold #58a6ff]❯ You:[/] {self._escape(text)}\n")
        except Exception:
            pass
        self.transcript.append({"role": "User", "content": text})

    def start_agent_stream(self, agent: str):
        """Begin streaming tokens for an agent response."""
        if getattr(self, "_stream_active", False):
            self.finish_agent_stream()
        color = {
            "supervisor": "#58a6ff",
            "recon": "#79c0ff",
            "audit": "#d29922",
            "exploit": "#f85149",
            "report": "#bc8cff",
            "dev": "#3fb950",
        }.get(agent.lower(), "#58a6ff")
        try:
            log = self.query_one("#chat-log", RichLog)
            log.write(f"[bold {color}]🤖 [{agent.capitalize()}Agent][/]")
        except Exception:
            pass
        self._current_agent = agent
        self._stream_buffer = ""
        self._stream_full_content = ""
        self._stream_active = True

    def append_agent_chunk(self, chunk: Any, agent: Optional[str] = None):
        """Append a streamed token chunk and write completed lines in real-time."""
        if not getattr(self, "_stream_active", False):
            self.start_agent_stream(agent or getattr(self, "_current_agent", "supervisor"))
        if not chunk:
            return
        if not isinstance(chunk, str):
            if isinstance(chunk, list):
                parts = []
                for p in chunk:
                    if isinstance(p, str):
                        parts.append(p)
                    elif isinstance(p, dict):
                        parts.append(str(p.get("text") or p.get("content") or ""))
                chunk = "".join(parts)
            else:
                chunk = str(chunk)
        if not chunk:
            return
        self._stream_buffer += chunk
        self._stream_full_content += chunk
        try:
            log = self.query_one("#chat-log", RichLog)
            while "\n" in self._stream_buffer:
                line, self._stream_buffer = self._stream_buffer.split("\n", 1)
                log.write(self._escape(line))
            # Long line streaming flush (words flow continuously without waiting for newline)
            if len(self._stream_buffer) > 80:
                space_idx = self._stream_buffer.rfind(" ")
                if space_idx > 30:
                    line = self._stream_buffer[:space_idx]
                    self._stream_buffer = self._stream_buffer[space_idx + 1 :]
                    log.write(self._escape(line))
        except Exception:
            pass

    def finish_agent_stream(self):
        """Flush any remaining stream buffer and finalize agent message."""
        if not getattr(self, "_stream_active", False):
            return
        try:
            log = self.query_one("#chat-log", RichLog)
            if getattr(self, "_stream_buffer", ""):
                log.write(self._escape(self._stream_buffer))
                self._stream_buffer = ""
            log.write("")
        except Exception:
            pass
        self._stream_active = False
        full_text = self._stream_full_content.strip()
        if full_text:
            self.last_agent_response = full_text
            self.transcript.append({"role": f"{self._current_agent.capitalize()}Agent", "content": full_text})
        self._stream_full_content = ""

    def add_agent_message(self, agent: str, markdown_content: Any, record_as_last_response: bool = True):
        if getattr(self, "_stream_active", False):
            self.finish_agent_stream()
        if not isinstance(markdown_content, str):
            if isinstance(markdown_content, list):
                parts = []
                for p in markdown_content:
                    if isinstance(p, str):
                        parts.append(p)
                    elif isinstance(p, dict):
                        parts.append(str(p.get("text") or p.get("content") or ""))
                markdown_content = "".join(parts)
            else:
                markdown_content = str(markdown_content or "")
        color = {
            "supervisor": "#58a6ff",
            "recon": "#79c0ff",
            "audit": "#d29922",
            "exploit": "#f85149",
            "report": "#bc8cff",
            "dev": "#3fb950",
        }.get(agent.lower(), "#58a6ff")

        try:
            log = self.query_one("#chat-log", RichLog)
            log.write(f"[bold {color}]🤖 [{agent.capitalize()}Agent][/]")
            log.write(self._escape(markdown_content))
            log.write("")
        except Exception:
            pass

        # Don't overwrite last_agent_response if this is a clipboard notification or status
        is_clipboard_status = markdown_content.startswith("📋")
        if record_as_last_response and not is_clipboard_status:
            self.last_agent_response = markdown_content
        self.transcript.append({"role": f"{agent.capitalize()}Agent", "content": markdown_content})

    def add_tool_call(self, tool_name: str, args: Dict[str, Any], status: str = "RUNNING"):
        if getattr(self, "_stream_active", False):
            self.finish_agent_stream()

        t_lower = tool_name.lower()
        if "bash" in t_lower or "shell" in t_lower or "terminal" in t_lower:
            icon = "⚡"
            category = "Terminal"
        elif "file" in t_lower or "read" in t_lower or "write" in t_lower or "append" in t_lower:
            icon = "📄"
            category = "File"
        elif "git" in t_lower:
            icon = "🌿"
            category = "Git"
        elif "search" in t_lower or "web" in t_lower:
            icon = "🌐"
            category = "Search"
        elif "scan" in t_lower or "cve" in t_lower or "recon" in t_lower:
            icon = "🛡️"
            category = "Recon"
        elif "screenshot" in t_lower:
            icon = "📸"
            category = "Capture"
        elif "mcp" in t_lower:
            icon = "🔌"
            category = "MCP"
        else:
            icon = "⚙️"
            category = "Tool"

        status_color = "green" if status in ("SUCCESS", "COMPLETED") else ("red" if "BLOCK" in status or "FAIL" in status else "yellow")

        detail_lines = []
        if "command" in args:
            cmd = self._escape(str(args["command"]))
            detail_lines.append(f"[bold green]❯[/] [bold bright_yellow]{cmd}[/]")
            if "working_dir" in args or "cwd" in args:
                d = self._escape(str(args.get("working_dir") or args.get("cwd")))
                detail_lines.append(f"  [dim]cwd:[/] [dim]{d}[/]")
        elif "file_path" in args or "path" in args or "target_file" in args:
            p = self._escape(str(args.get("file_path") or args.get("path") or args.get("target_file")))
            detail_lines.append(f"[dim]path:[/] [bold #79c0ff]{p}[/]")
            if "start_line" in args:
                detail_lines.append(f"[dim]range:[/] [cyan]lines {args.get('start_line')}-{args.get('end_line', 'end')}[/]")
        elif "query" in args:
            q = self._escape(str(args["query"]))
            detail_lines.append(f"[dim]query:[/] [bold #e6edf3]{q}[/]")
        elif "target" in args:
            tgt = self._escape(str(args["target"]))
            detail_lines.append(f"[dim]target:[/] [bold yellow]{tgt}[/]")
        else:
            args_str = json.dumps(args, default=str)
            if len(args_str) > 120:
                args_str = args_str[:117] + "..."
            detail_lines.append(f"[dim]arguments:[/] {self._escape(args_str)}")

        try:
            log = self.query_one("#chat-log", RichLog)
            log.write(f"\n  [dim #30363d]╭─[/] [bold #58a6ff]{icon} {self._escape(tool_name)}[/] [dim]· {category}[/] [{status_color}][{status}][/{status_color}] [dim #30363d]──────────────────────────────[/]")
            for d in detail_lines:
                log.write(f"  [dim #30363d]│[/]  {d}")
            log.write(f"  [dim #30363d]╰─────────────────────────────────────────────────────────────[/]\n")
        except Exception:
            pass

    def add_tool_result(self, tool_name: str, result: str, status: str = "SUCCESS"):
        if getattr(self, "_stream_active", False):
            self.finish_agent_stream()
        res_str = str(result or "").strip()
        is_error = _result_is_error(res_str)
        status_icon = "✗" if is_error else "✓"
        status_color = "red" if is_error else "green"

        lines = res_str.splitlines() if res_str else []
        total_lines = len(lines)

        max_lines = 10
        if total_lines == 0:
            preview_lines = ["[dim italic]Completed with empty stdout[/dim italic]"]
            footer = ""
        elif total_lines <= max_lines:
            preview_lines = [self._escape(l[:140]) for l in lines]
            footer = f"[dim]({total_lines} lines)[/dim]"
        else:
            preview_lines = (
                [self._escape(l[:140]) for l in lines[:7]]
                + [f"[dim]... ({total_lines - 9} more lines hidden) ...[/dim]"]
                + [self._escape(l[:140]) for l in lines[-2:]]
            )
            footer = f"[dim]({total_lines} total lines · showing 9)[/dim]"

        try:
            log = self.query_one("#chat-log", RichLog)
            log.write(f"  [dim #30363d]┌─[/] [bold {status_color}]{status_icon} {self._escape(tool_name)} Result[/] {footer} [dim #30363d]──────────────────────────────[/]")
            for p_line in preview_lines:
                log.write(f"  [dim #30363d]│[/]  {p_line}")
            log.write(f"  [dim #30363d]└─────────────────────────────────────────────────────────────[/]\n")
        except Exception:
            pass

    def add_a2a_banner(self, sender: str, recipient: str, intent: str, preview: str = ""):
        try:
            log = self.query_one("#chat-log", RichLog)
            log.write(
                f"  [#8957e5]⇄ A2A Protocol:[/] [bold]{self._escape(sender)}[/] → [bold]{self._escape(recipient)}[/] "
                f"[#d2a8ff][{self._escape(intent)}][/] [dim]{self._escape(preview)}[/]"
            )
        except Exception:
            pass

    def add_finding_card(self, finding: Dict[str, Any]):
        sev = finding.get("severity", "MEDIUM")
        color = {"CRITICAL": "red", "HIGH": "bright_red", "MEDIUM": "yellow"}.get(sev, "blue")
        title = self._escape(str(finding.get('title', '')))
        try:
            log = self.query_one("#chat-log", RichLog)
            log.write(
                f"\n  [bold {color} on #21262d] 🚨 VULNERABILITY FOUND: {title} [/]\n"
                f"  Severity: [{color} bold]{self._escape(str(sev))}[/] | CVSS: [bold]{self._escape(str(finding.get('cvss', 'N/A')))}[/] | CWE: {self._escape(str(finding.get('cwe', 'N/A')))}\n"
            )
        except Exception:
            pass

    def get_last_agent_response(self) -> str:
        """Return the most recent agent response text."""
        return self.last_agent_response

    def get_full_transcript(self) -> str:
        """Format the full conversation history as Markdown."""
        if not self.transcript:
            return "No conversation history recorded."
        parts = ["# ScopeForge Session Transcript\n"]
        for entry in self.transcript:
            role = entry.get("role", "Message")
            content = entry.get("content", "")
            parts.append(f"### {role}\n\n{content}\n")
        return "\n".join(parts)

    def get_last_code_block(self) -> str:
        """Extract the last code block (```...```) from the most recent agent response."""
        text = self.last_agent_response or ""
        matches = re.findall(r"```(?:\w+)?\n(.*?)```", text, re.DOTALL)
        if matches:
            return matches[-1].strip()
        return text.strip()

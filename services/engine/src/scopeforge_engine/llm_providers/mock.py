"""Offline / Demo Mock Chat Model for cybersecurity agent harness."""
from __future__ import annotations

import json
from typing import Any, AsyncIterator, Iterator, List, Optional
from langchain_core.callbacks.manager import (
    AsyncCallbackManagerForLLMRun,
    CallbackManagerForLLMRun,
)
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import (
    AIMessage,
    AIMessageChunk,
    BaseMessage,
    HumanMessage,
    ToolMessage,
)
from langchain_core.outputs import ChatGeneration, ChatGenerationChunk, ChatResult


class MockSecOpsChatModel(BaseChatModel):
    """High-fidelity mock chat model simulating cybersecurity specialized reasoning."""

    model_name: str = "mock-secops"
    streaming: bool = True

    @property
    def _llm_type(self) -> str:
        return "mock-secops-chat"

    def _generate(
        self,
        messages: List[BaseMessage],
        stop: Optional[List[str]] = None,
        run_manager: Optional[CallbackManagerForLLMRun] = None,
        **kwargs: Any,
    ) -> ChatResult:
        content = self._craft_response(messages)
        message = AIMessage(content=content)
        generation = ChatGeneration(message=message)
        return ChatResult(generations=[generation])

    async def _agenerate(
        self,
        messages: List[BaseMessage],
        stop: Optional[List[str]] = None,
        run_manager: Optional[AsyncCallbackManagerForLLMRun] = None,
        **kwargs: Any,
    ) -> ChatResult:
        content = self._craft_response(messages)
        message = AIMessage(content=content)
        generation = ChatGeneration(message=message)
        return ChatResult(generations=[generation])

    async def _astream(
        self,
        messages: List[BaseMessage],
        stop: Optional[List[str]] = None,
        run_manager: Optional[AsyncCallbackManagerForLLMRun] = None,
        **kwargs: Any,
    ) -> AsyncIterator[ChatGenerationChunk]:
        content = self._craft_response(messages)
        chunks = content.split(" ")
        for i, word in enumerate(chunks):
            token = word + (" " if i < len(chunks) - 1 else "")
            chunk = ChatGenerationChunk(message=AIMessageChunk(content=token))
            if run_manager:
                await run_manager.on_llm_new_token(token)
            yield chunk

    def _craft_response(self, messages: List[BaseMessage]) -> str:
        # Last human message is the real query; system prompt is messages[0].
        last_human = ""
        for m in reversed(messages):
            if isinstance(m, HumanMessage):
                last_human = str(m.content)
                break
        if not last_human and messages:
            last_human = str(messages[-1].content)
        last_msg_lower = last_human.lower()
        is_fallback = str(self.model_name).startswith("[MOCK fallback")

        # Summarize real observed ToolMessages cleanly without fabricating findings
        trailing_tools = [m for m in messages[-4:] if isinstance(m, ToolMessage)]
        if trailing_tools:
            lines = ["### Observed Tool Output (`mock-secops`)\n"]
            for tm in trailing_tools:
                tname = getattr(tm, "name", "tool") or "tool"
                snippet = str(tm.content or "").strip()[:600]
                lines.append(f"- **{tname}**:\n```text\n{snippet}\n```")
            lines.append("\nConnect a live model (`/model`) for deep multi-step synthesis.")
            return "\n".join(lines)

        def _fallback_prefix() -> str:
            if not is_fallback:
                return ""
            # Surface the real config problem instead of silently degrading.
            # `model_name` carries e.g. "[MOCK fallback: missing OPENROUTER_API_KEY] ...".
            return (
                f"> ⚠️ **Offline mock active** — `{self.model_name}`\n"
                "> Connect a model for full reasoning: `/model`, "
                "`/config set key <KEY>`, `/config set model <id>`, `/doctor`.\n\n"
            )

        # --- Claude Code / Open Code style general coding answers (offline) ---
        # Keep these deterministic so general chat works with zero keys.
        if "list comprehension" in last_msg_lower:
            return _fallback_prefix() + (
                "### Python List Comprehension\n\n"
                "`[expr for item in iterable if cond]` builds a new list in one expression.\n\n"
                "```python\n"
                "# squares of evens 0..9\n"
                "squares = [x * x for x in range(10) if x % 2 == 0]\n"
                "# -> [0, 4, 16, 36, 64]\n"
                "```\n\n"
                "**When to use:** simple transform + filter. "
                "For nested loops or side effects, prefer an explicit `for` for readability."
            )
        if "decorator" in last_msg_lower:
            return _fallback_prefix() + (
                "### Python Decorators (2-line version)\n\n"
                "A decorator wraps a function to add behaviour without changing it.\n\n"
                "```python\n"
                "from functools import wraps\n"
                "def log_calls(fn):\n"
                "    @wraps(fn)\n"
                "    def inner(*a, **k):\n"
                "        print(f'call {fn.__name__}'); return fn(*a, **k)\n"
                "    return inner\n"
                "```\n\n"
                f"Query: {last_human[:200]}"
            )
        if "tcp" in last_msg_lower and "udp" in last_msg_lower:
            return _fallback_prefix() + (
                "### TCP vs UDP\n\n"
                "- **TCP:** connection-oriented, reliable, ordered (ACKs, retransmits, flow control). "
                "Use for HTTP/HTTPS, SSH, files.\n"
                "- **UDP:** connectionless, best-effort, low overhead. "
                "Use for DNS, VoIP, streaming, gaming.\n\n"
                "Rule of thumb: correctness → TCP; lowest latency → UDP."
            )
        if "lru" in last_msg_lower or "ordereddict" in last_msg_lower or "thread-safe" in last_msg_lower:
            return _fallback_prefix() + (
                "### Thread-safe LRU (OrderedDict)\n\n"
                "```python\n"
                "from collections import OrderedDict\n"
                "import threading\n"
                "class LRU:\n"
                "    def __init__(self, cap=128):\n"
                "        self.cap, self.d, self.lock = cap, OrderedDict(), threading.Lock()\n"
                "    def get(self, k):\n"
                "        with self.lock:\n"
                "            if k not in self.d: return None\n"
                "            self.d.move_to_end(k); return self.d[k]\n"
                "    def put(self, k, v):\n"
                "        with self.lock:\n"
                "            self.d[k] = v; self.d.move_to_end(k)\n"
                "            if len(self.d) > self.cap: self.d.popitem(last=False)\n"
                "```"
            )
        if "event-driven" in last_msg_lower or "polling" in last_msg_lower:
            return _fallback_prefix() + (
                "### Event-driven vs Polling\n\n"
                "- **Event-driven:** push on change (webhooks, queues, watchers). "
                "Low latency, efficient, but needs delivery/ordering/retry design.\n"
                "- **Polling:** pull on interval. Simple, resilient, but higher latency + wasted calls.\n\n"
                "Prefer events for freshness/scale; polling for simplicity or no webhook support. "
                "Hybrid: poll as fallback with backoff + ETag/`If-Modified-Since`."
            )
        if "b-tree" in last_msg_lower or "lsm" in last_msg_lower or "btree" in last_msg_lower:
            return _fallback_prefix() + (
                "### B-Tree vs LSM-Tree\n\n"
                "- **B-Tree:** in-place updates, good reads + range scans, suffers write amplification on random writes.\n"
                "- **LSM-Tree:** buffered memtable + SSTables, excellent write throughput, reads may check multiple levels (bloom filters help).\n\n"
                "OLTP point lookups → B-Tree (Postgres/MySQL). Write-heavy ingest → LSM (RocksDB/Cassandra)."
            )
        if "nginx" in last_msg_lower and "websocket" in last_msg_lower:
            return _fallback_prefix() + (
                "### Nginx WebSocket Upgrade\n\n"
                "```nginx\n"
                "map $http_upgrade $connection_upgrade { default upgrade; '' close; }\n"
                "server {\n"
                "  location /ws/ {\n"
                "    proxy_pass http://app:8000;\n"
                "    proxy_http_version 1.1;\n"
                "    proxy_set_header Upgrade $http_upgrade;\n"
                "    proxy_set_header Connection $connection_upgrade;\n"
                "    proxy_read_timeout 86400s; proxy_send_timeout 86400s;\n"
                "  }\n"
                "}\n"
                "```\n\n"
                "Use `proxy_http_version 1.1` + Upgrade headers; raise timeouts for long-lived sockets."
            )

        if "scan" in last_msg_lower or "recon" in last_msg_lower:
            operational = any(
                w in last_msg_lower
                for w in ["scan ", "scan target", "port scan", "recon ", "enumerate", "authorized"]
            )
            if operational or ("port" in last_msg_lower and "target" in last_msg_lower):
                return _fallback_prefix() + (
                    "### Reconnaissance (`mock-secops`)\n\n"
                    "No simulated scan performed (`mock-secops` never fabricates open ports or headers).\n"
                    "- Run deterministic recon directly via `/agent recon` after setting `/scope add <target>` and `/mode live`.\n"
                    "- Or switch to a live model with `/model`."
                )
        if "sast" in last_msg_lower or "sqli" in last_msg_lower or ("audit" in last_msg_lower and "code" in last_msg_lower):
            return _fallback_prefix() + (
                "### Static Code Audit (`mock-secops`)\n\n"
                "No simulated findings generated (`mock-secops` never fabricates SAST lines).\n"
                "- Run deterministic AST taint analysis via `/agent audit` (works offline in `plan` mode).\n"
                "- Or switch to a live model with `/model`."
            )
        if "cve" in last_msg_lower or "vuln" in last_msg_lower:
            return _fallback_prefix() + (
                "### Vulnerability & CVE Lookup (`mock-secops`)\n\n"
                "No synthetic CVE list generated (`mock-secops` never fabricates CVEs).\n"
                "- Query local lockfiles/cache via `cve_advisory_search` or `/agent audit`, or switch to a live model via `/model`."
            )

        clean_q = last_human.strip().lower().strip("!?.")
        if len(clean_q.split()) <= 3 and clean_q in ("hi", "hello", "hey", "hola", "yo", "sup", "good morning", "good evening"):
            return _fallback_prefix() + (
                "Ready in **offline mock mode (`mock-secops`)**.\n\n"
                "- Switch to a real model: `/model` (or `/config set key <KEY>`, `/doctor`)\n"
                "- Set scope & run tools offline: `/scope add <target>`, `/agent audit`, `/rag <query>`"
            )

        return _fallback_prefix() + (
            "### Assistant (offline mock)\n\n"
            f"Query: **{last_human[:400]}**\n\n"
            "Running without a live LLM (`mock-secops`). Recommended steps:\n\n"
            "1. **Understand:** restate the goal + constraints.\n"
            "2. **Plan:** smallest reproducible step first.\n"
            "3. **Change:** edit one file or run one deterministic tool, then verify.\n\n"
            "Connect a model for full reasoning (`/model`, `/config set key <KEY>`, `/doctor`). "
            "Security ops route to specialists via `/agent recon|audit|exploit|report`, "
            "knowledge via `/rag <query>`, scope via `/scope add <target>`."
        )

"""Redaction Middleware: Scrubs credentials and secrets before LLM egress, in tool results, and in logs."""
from __future__ import annotations

import copy
import re
from typing import Any, Dict, List, Tuple

from ..models.sanitize import sanitize_json, sanitize_text
from .base import BaseMiddleware

EXTRA_REDACTION_PATTERNS = [
    (re.compile(r"sk-[a-zA-Z0-9\-_]{20,80}"), "[REDACTED_OPENAI_KEY]"),
    (re.compile(r"sk-ant-[a-zA-Z0-9\-_]{20,100}"), "[REDACTED_ANTHROPIC_KEY]"),
    (re.compile(r"sk-or-v1-[a-zA-Z0-9\-_]{20,100}"), "[REDACTED_OPENROUTER_KEY]"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"gh[pousr]_[a-zA-Z0-9]{20,}"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"github_pat_[a-zA-Z0-9_]{20,}"), "[REDACTED_GITHUB_PAT]"),
    (re.compile(r"xox[baprs]-[a-zA-Z0-9\-]{10,}"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"eyJ[a-zA-Z0-9_\-]{10,}\.eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]+"), "[REDACTED_JWT_TOKEN]"),
    (
        re.compile(
            r"-----BEGIN (?:(?:RSA|EC|OPENSSH|DSA|PGP) )?PRIVATE KEY-----[\s\S]+?-----END (?:(?:RSA|EC|OPENSSH|DSA|PGP) )?PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(r"(password|passwd|pwd|secret|api[_-]?key|auth[_-]?token|access[_-]?token|token)\s*[:=]\s*['\"]([^'\"]{4,})['\"]", re.IGNORECASE),
        r"\1='[REDACTED_SECRET]'",
    ),
]


class RedactionMiddleware(BaseMiddleware):
    """Scans and masks credentials, API keys, and sensitive tokens across all boundaries."""

    def __init__(self):
        super().__init__(name="Redaction", priority=5)

    def _redact_text(self, text: str) -> str:
        if not isinstance(text, str):
            return text
        redacted = text
        for pattern, replacement in EXTRA_REDACTION_PATTERNS:
            redacted = pattern.sub(replacement, redacted)
        # Apply core sanitizer for Bearer/Basic auth, signed URLs, AWS secrets, etc.
        return sanitize_text(redacted)

    def _redact_dict(self, d: Dict[str, Any]) -> Dict[str, Any]:
        result: Dict[str, Any] = {}
        for k, v in d.items():
            if isinstance(v, str):
                result[k] = self._redact_text(v)
            elif isinstance(v, dict):
                result[k] = self._redact_dict(v)
            elif isinstance(v, list):
                result[k] = [
                    self._redact_dict(x) if isinstance(x, dict) else (self._redact_text(x) if isinstance(x, str) else x)
                    for x in v
                ]
            else:
                result[k] = v
        return sanitize_json(result)

    def _redact_content(self, content: Any) -> Any:
        if isinstance(content, str):
            return self._redact_text(content)
        if isinstance(content, list):
            out = []
            for item in content:
                if isinstance(item, str):
                    out.append(self._redact_text(item))
                elif isinstance(item, dict):
                    out.append(self._redact_dict(item))
                else:
                    out.append(item)
            return out
        if isinstance(content, dict):
            return self._redact_dict(content)
        return content

    def before_llm(self, messages: List[Any], metadata: Dict[str, Any]) -> List[Any]:
        """Scrub secrets out of prompts and tool observations before sending to external LLMs."""
        if metadata.get("local_only") is True:
            return messages
        sanitized_msgs: List[Any] = []
        for msg in messages:
            try:
                cloned = copy.copy(msg)
                if hasattr(cloned, "content"):
                    cloned.content = self._redact_content(getattr(cloned, "content"))
                if hasattr(cloned, "tool_calls") and isinstance(getattr(cloned, "tool_calls"), list):
                    cloned.tool_calls = [
                        {**tc, "args": self._redact_dict(tc["args"])} if isinstance(tc, dict) and isinstance(tc.get("args"), dict) else tc
                        for tc in cloned.tool_calls
                    ]
                sanitized_msgs.append(cloned)
            except Exception:
                sanitized_msgs.append(msg)
        return sanitized_msgs

    def after_llm(self, response: Any, metadata: Dict[str, Any]) -> Any:
        if hasattr(response, "content"):
            response.content = self._redact_content(response.content)
        return response

    def after_tool(self, tool_name: str, result: Any, metadata: Dict[str, Any]) -> Any:
        if isinstance(result, str):
            return self._redact_text(result)
        if isinstance(result, dict):
            return self._redact_dict(result)
        return result

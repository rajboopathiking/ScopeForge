"""Standalone MCP server for the Hackbot engine (stdio, JSON-RPC 2.0).

Speaks the subset of MCP that ScopeForge's own MCP client uses
(initialize -> notifications/initialized -> tools/list -> tools/call),
plus the standard shapes other MCP clients expect. No extra dependency:
stdlib only, so `scopeforge-hackbot-mcp` works out of the box.

State lives in-process for the server's lifetime; call hackbot_status to
inspect, hackbot_apply_result to feed test outcomes back.
"""
from __future__ import annotations

import json
import sys
from typing import Any, Dict

from .engine import HackbotEngine

TOOLS = [
    {
        "name": "hackbot_ingest_plan",
        "description": "Ingest observations (endpoint/technology/service/host/finding_signal dicts) into the attack graph and return the ranked, tool-picked action plan with coverage gaps and attack paths.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "observations": {"type": "array", "items": {"type": "object"},
                                 "description": "Observation dicts with kind + kind-specific fields."},
                "allow_active": {"type": "boolean",
                                 "description": "Allow live-mode tools in the plan (default false: passive/offline only)."},
            },
            "required": ["observations"],
        },
    },
    {
        "name": "hackbot_next_actions",
        "description": "Return the current ranked frontier actions (hypothesis, tool pick, scenario steps) without ingesting anything.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "description": "Max actions to return (default 10)."},
            },
        },
    },
    {
        "name": "hackbot_apply_result",
        "description": "Feed a falsifiable test outcome back: signal=positive|negative|inconclusive updates the hypothesis posterior (Bayesian) and coverage state.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "hypothesis_id": {"type": "string"},
                "signal": {"type": "string", "enum": ["positive", "negative", "inconclusive"]},
                "evidence_ref": {"type": "string", "description": "Evidence artifact id or path."},
            },
            "required": ["hypothesis_id", "signal"],
        },
    },
    {
        "name": "hackbot_status",
        "description": "Coverage score/gaps, hypothesis counts, graph node counts, attack paths, halted hosts, scheduler profile.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]

_engine = HackbotEngine()


def _call_tool(name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    if name == "hackbot_ingest_plan":
        if arguments.get("allow_active") is not None:
            _engine.profile["allow_active"] = bool(arguments["allow_active"])
        _engine.ingest(list(arguments.get("observations") or []))
        return {"plan": _engine.plan(limit=15), **_engine.status()}
    if name == "hackbot_next_actions":
        return {"actions": _engine.plan(limit=int(arguments.get("limit") or 10))}
    if name == "hackbot_apply_result":
        return _engine.apply_result(str(arguments.get("hypothesis_id", "")),
                                     str(arguments.get("signal", "inconclusive")),
                                     str(arguments.get("evidence_ref", "")))
    if name == "hackbot_status":
        return _engine.status()
    raise ValueError(f"unknown tool {name!r}")


def _reply(req_id: Any, result: Any) -> None:
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}) + "\n")
    sys.stdout.flush()


def _error(req_id: Any, code: int, message: str) -> None:
    sys.stdout.write(json.dumps(
        {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}) + "\n")
    sys.stdout.flush()


def serve(stdin=None, stdout=None) -> None:  # stdout unused; replies go to real stdout
    for line in stdin or sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        method = str(msg.get("method", ""))
        req_id = msg.get("id")
        params = msg.get("params") or {}
        try:
            if method == "initialize":
                _reply(req_id, {
                    "protocolVersion": str(params.get("protocolVersion") or "2024-11-05"),
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "scopeforge-hackbot", "version": "0.1.0"},
                })
            elif method == "notifications/initialized":
                continue
            elif method == "ping":
                _reply(req_id, {})
            elif method == "tools/list":
                _reply(req_id, {"tools": TOOLS})
            elif method == "tools/call":
                result = _call_tool(str(params.get("name", "")),
                                    dict(params.get("arguments") or {}))
                _reply(req_id, {"content": [{"type": "text",
                                              "text": json.dumps(result)}],
                                "isError": False})
            elif req_id is not None:
                _error(req_id, -32601, f"method not found: {method}")
        except Exception as exc:  # never die on one bad call
            if req_id is not None:
                _error(req_id, -32603, str(exc)[:400])


def main() -> None:
    serve()


if __name__ == "__main__":
    main()

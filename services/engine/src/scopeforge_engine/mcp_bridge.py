"""MCP Bridge: Connects Model Context Protocol (MCP) servers and typed schemas to LangChain agents."""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from langchain_core.tools import BaseTool, StructuredTool
from pydantic import Field, create_model

from .mcp import MCPClient, MCPRegistry, MCPServer, MCPTool
from .store import resolve_home


class MCPBridge:
    """Manages MCP integration, tool discovery, and conversion to LangChain tools."""

    def __init__(self, home: Optional[Path] = None):
        self.home = resolve_home(home)
        self.registry = MCPRegistry(self.home)
        self.client = MCPClient(self.registry)
        self._tools_cache: Dict[str, Tuple[float, List[MCPTool]]] = {}
        self._discovery_errors: Dict[str, str] = {}
        self._cache_ttl_s = 60.0
        self._ensure_sample_servers()

    def _ensure_sample_servers(self):
        """Add sample security MCP servers (disabled by default) if registry is empty.

        The bundled `hackbot` server (ScopeForge's own observation-driven
        planner, stdio `scopeforge-hackbot-mcp`) is ensured independently so
        existing installs also get it; enable with `/mcp enable hackbot`.
        """
        try:
            servers = self.registry.list_servers()
            if not servers:
                self.registry.add_server(
                    name="github-security-mcp",
                    command="npx -y @modelcontextprotocol/server-github",
                    version="0.1.0",
                )
                self.registry.add_server(
                    name="filesystem-mcp",
                    command="npx -y @modelcontextprotocol/server-filesystem /tmp",
                    version="0.1.0",
                )
            if not any(s.get("name") == "hackbot" for s in servers):
                self.registry.add_server(
                    name="hackbot",
                    command="scopeforge-hackbot-mcp",
                    version="0.1.0",
                )
        except Exception:
            pass

    def list_servers(self) -> List[Dict[str, Any]]:
        return self.registry.list_servers()

    def enable_server(self, name: str) -> Dict[str, Any]:
        return self.registry.enable_server(name)

    def disable_server(self, name: str) -> Dict[str, Any]:
        self.client.close_server(name)
        return self.registry.disable_server(name)

    def get_langchain_tools(self, *, query: str = "", limit: Optional[int] = 40) -> List[BaseTool]:
        """Expose discovered MCP tools as LangChain tools, capped for context safety.

        Binding hundreds of MCP tool schemas costs ~50k tokens *per request*
        (measured: 289 tools ≈ 204k chars). Default cap keeps the most
        query-relevant tools (keyword overlap on name+description) and always
        force-includes the bundled `hackbot` server's tools. Pass limit=None
        for uncapped inventory displays (CLI/TUI listings).
        """
        pairs = []
        for s in self.registry.get_enabled():
            for t in self._discover_cached(s):
                pairs.append((s, t))
        if limit is None or len(pairs) <= limit:
            return [self._make_tool(s, t) for s, t in pairs]
        qtoks = set(re.findall(r"[a-z0-9_]+", (query or "").lower()))

        def _score(pair) -> int:
            _s, t = pair
            blob = f"{t.name} {getattr(t, 'description', '')}".lower()
            return sum(1 for tok in qtoks if tok in blob)

        forced = [p for p in pairs if p[0].name == "hackbot"]
        rest = [p for p in pairs if p[0].name != "hackbot"]
        rest.sort(key=lambda p: (-_score(p), p[1].name))
        selected = (forced + rest)[:limit]
        return [self._make_tool(s, t) for s, t in selected]

    def _discover_cached(self, server: MCPServer) -> List[MCPTool]:
        now = time.monotonic()
        hit = self._tools_cache.get(server.name)
        if hit and (now - hit[0]) < self._cache_ttl_s:
            return hit[1]
        try:
            found = self.client.list_tools_sync(server, timeout_s=15.0)
        except Exception as exc:
            # Honest failure: record it and do NOT cache — the next call must
            # retry instead of serving a poisoned empty result for 60s.
            self._discovery_errors[server.name] = str(exc)[:300]
            return []
        self._discovery_errors.pop(server.name, None)
        self._tools_cache[server.name] = (now, found)
        return found

    def health(self) -> List[Dict[str, Any]]:
        """Per-server truthful status for doctor/status surfaces.

        `tools` is the discovered count for enabled servers (live discovery),
        `error` carries the last discovery failure. Disabled servers report
        tools=None (never probed) — they're registered, not "connected".
        """
        out: List[Dict[str, Any]] = []
        for s in self.registry.list_servers():
            entry: Dict[str, Any] = {
                "name": s["name"], "enabled": bool(s["enabled"]),
                "tools": None, "error": self._discovery_errors.get(s["name"], ""),
            }
            if s["enabled"]:
                for srv in self.registry.get_enabled():
                    if srv.name == s["name"]:
                        entry["tools"] = len(self._discover_cached(srv))
                        entry["error"] = self._discovery_errors.get(srv.name, "")
                        break
            out.append(entry)
        return out

    def refresh(self, server_name: Optional[str] = None) -> Dict[str, Any]:
        """Clear discovery cache (e.g. after `/mcp enable`) so future MCPs appear."""
        if server_name:
            self._tools_cache.pop(server_name, None)
            self._discovery_errors.pop(server_name, None)
            matched = [s for s in self.registry.get_enabled() if s.name == server_name]
            count = len(self._discover_cached(matched[0])) if matched else 0
            return {"server": server_name, "tools": count,
                    "error": self._discovery_errors.get(server_name, "")}
        self._tools_cache.clear()
        self._discovery_errors.clear()
        total = sum(len(self._discover_cached(s)) for s in self.registry.get_enabled())
        return {"tools": total}

    # -- Resources / Prompts / Tasks (MCP depth beyond tools) -------------
    def _enabled_server(self, name: str) -> MCPServer:
        for s in self.registry.get_enabled():
            if s.name == name:
                return s
        raise PermissionError(f"MCP server {name!r} is not enabled (enable it first)")

    def list_resources(self, name: str) -> List[Dict[str, Any]]:
        return self.client.list_resources_sync(self._enabled_server(name))

    def read_resource(self, name: str, uri: str) -> Dict[str, Any]:
        return self.client.read_resource_sync(self._enabled_server(name), uri)

    def list_prompts(self, name: str) -> List[Dict[str, Any]]:
        return self.client.list_prompts_sync(self._enabled_server(name))

    def get_prompt(self, name: str, prompt: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self.client.get_prompt_sync(self._enabled_server(name), prompt, arguments)

    def task_action(self, name: str, task_id: str, action: str = "get") -> Dict[str, Any]:
        return self.client.task_action_sync(self._enabled_server(name), task_id, action)

    def drain_notifications(self, name: Optional[str] = None) -> List[Dict[str, Any]]:
        """Pop server notifications; a tools/list_changed triggers discovery refresh."""
        servers = [self._enabled_server(name)] if name else self.registry.get_enabled()
        out: List[Dict[str, Any]] = []
        for srv in servers:
            for note in self.client.drain_notifications(srv):
                entry = {"server": srv.name, "method": note.get("method", ""),
                         "params": note.get("params", {})}
                out.append(entry)
                if entry["method"] == "notifications/tools/list_changed":
                    self.refresh(srv.name)
        return out

    @staticmethod
    def _tool_name(server: MCPServer, tool: MCPTool) -> str:
        base = f"mcp_{server.name.replace('-', '_')}_{tool.name.replace('-', '_')}"
        return base[:64]

    @staticmethod
    def _build_args_schema(tool_name: str, input_schema: Dict[str, Any]):
        props = input_schema.get("properties") if isinstance(input_schema, dict) else None
        if not isinstance(props, dict) or not props:
            return None
        required = set(input_schema.get("required") or [])
        fields: Dict[str, Any] = {}
        type_map = {
            "string": str,
            "integer": int,
            "number": float,
            "boolean": bool,
            "array": list,
            "object": dict,
        }
        for fname, spec in props.items():
            if not isinstance(spec, dict):
                continue
            py_t = type_map.get(str(spec.get("type", "string")), Any)
            desc = str(spec.get("description", ""))[:240]
            if fname in required:
                fields[fname] = (py_t, Field(..., description=desc))
            else:
                fields[fname] = (Optional[py_t], Field(default=None, description=desc))
        if not fields:
            return None
        safe_model_name = "".join(c if c.isalnum() else "_" for c in tool_name) + "_Schema"
        return create_model(safe_model_name, **fields)

    def _make_tool(self, server: MCPServer, tool: MCPTool) -> BaseTool:
        desc = (
            f"[MCP:{server.name}] {tool.description}\n"
            f"Server command: `{server.command}`."
        )
        t_name = self._tool_name(server, tool)
        args_schema = self._build_args_schema(t_name, tool.input_schema)

        def _exec(payload: Any = None, **kwargs: Any) -> str:
            if kwargs:
                args = {k: v for k, v in kwargs.items() if v is not None}
            else:
                try:
                    args = json.loads(payload) if isinstance(payload, str) else (payload or {})
                    if not isinstance(args, dict):
                        args = {"input": args}
                except Exception:
                    args = {"input": str(payload)}
            try:
                res = self.client.call_tool_sync(server, tool.name, args, timeout_s=60.0)
                return json.dumps(res)[:8000]
            except Exception as e:
                return json.dumps({"success": False, "server": server.name, "tool": tool.name, "error": str(e)[:500]})

        if args_schema is not None:
            return StructuredTool.from_function(
                func=_exec,
                name=t_name,
                description=desc,
                args_schema=args_schema,
            )
        return StructuredTool.from_function(
            func=_exec,
            name=t_name,
            description=desc + "\nInput: JSON object matching the tool schema.",
        )

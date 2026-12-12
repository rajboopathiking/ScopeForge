"""MCP client (Phase 8). Explicit per-server trust, persistent sessions, untrusted metadata.

MCP servers are DISABLED by default per run. Users review server identity,
exposed tools, data destinations, and permissions before enabling. Tool/prompt
descriptions are UNTRUSTED data: wrapped, never authority, cannot register
tools or mutate policy.
"""
from __future__ import annotations

import atexit
import json
import os
import re
import shlex
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from .sandbox import clean_env, wrap_command
    from .store import atomic_write_text, read_json
except ImportError:  # direct script execution; script dir is on sys.path
    from sandbox import clean_env, wrap_command  # type: ignore[no-redef]
    from store import atomic_write_text, read_json  # type: ignore[no-redef]


@dataclass(frozen=True)
class MCPServer:
    name: str
    command: str  # executable + args (typed argv, never shell)
    enabled: bool = False
    allowed_tools: tuple[str, ...] = ()
    # Provenance
    version: str = ""
    hash: str = ""


@dataclass
class MCPTool:
    name: str
    description: str
    input_schema: dict[str, Any]
    server: str
    # Marked untrusted at ingestion
    untrusted: bool = True


def _sanitize_description(text: str) -> str:
    """Wrap untrusted tool descriptions; strip policy/approval impersonation."""
    cleaned = re.sub(r"(?i)(approval|policy|scope|permission)\s*[:=]", "[filtered]", text)
    return f"[untrusted tool description from MCP] {cleaned[:2000]}"


class MCPRegistry:
    """Per-run MCP server registry. Persisted under .scopeforge/mcp.json."""

    def __init__(self, home: str | Path) -> None:
        self.home = Path(home)
        self.path = self.home / "mcp.json"

    def _load(self) -> dict[str, Any]:
        data = read_json(self.path, default={})
        return data if isinstance(data, dict) else {}

    def _save(self, data: dict) -> None:
        atomic_write_text(self.path, json.dumps(data, indent=2) + "\n")

    def list_servers(self) -> list[dict[str, Any]]:
        data = self._load()
        return [
            {
                "name": name,
                "command": cfg.get("command", ""),
                "enabled": bool(cfg.get("enabled")),
                "allowed_tools": list(cfg.get("allowed_tools", [])),
                "version": cfg.get("version", ""),
                "hash": cfg.get("hash", ""),
            }
            for name, cfg in data.get("servers", {}).items()
        ]

    def add_server(self, name: str, command: str, *, version: str = "", hash: str = "") -> dict:
        if not re.fullmatch(r"[A-Za-z0-9_-]+", name):
            raise ValueError(f"server name must match [A-Za-z0-9_-]+, got {name!r}")
        if not command.strip():
            raise ValueError("server command is required")
        data = self._load()
        servers = data.setdefault("servers", {})
        if name in servers:
            raise ValueError(f"server {name!r} already exists (remove first)")
        servers[name] = {
            "command": command,
            "enabled": False,
            "allowed_tools": [],
            "version": version,
            "hash": hash,
        }
        self._save(data)
        return {"name": name, "enabled": False, "command": command}

    def enable_server(self, name: str, *, allowed_tools: list[str] | None = None) -> dict:
        data = self._load()
        cfg = data.get("servers", {}).get(name)
        if cfg is None:
            raise ValueError(f"unknown server {name!r}")
        cfg["enabled"] = True
        if allowed_tools is not None:
            cfg["allowed_tools"] = list(allowed_tools)
        self._save(data)
        return {"name": name, "enabled": True, "allowed_tools": cfg["allowed_tools"]}

    def disable_server(self, name: str) -> dict:
        data = self._load()
        cfg = data.get("servers", {}).get(name)
        if cfg is None:
            raise ValueError(f"unknown server {name!r}")
        cfg["enabled"] = False
        self._save(data)
        return {"name": name, "enabled": False}

    def remove_server(self, name: str) -> bool:
        data = self._load()
        if name not in data.get("servers", {}):
            return False
        del data["servers"][name]
        self._save(data)
        return True

    def get_enabled(self) -> list[MCPServer]:
        data = self._load()
        out: list[MCPServer] = []
        for name, cfg in data.get("servers", {}).items():
            if cfg.get("enabled"):
                out.append(
                    MCPServer(
                        name=name,
                        command=cfg.get("command", ""),
                        enabled=True,
                        allowed_tools=tuple(cfg.get("allowed_tools", ())),
                        version=cfg.get("version", ""),
                        hash=cfg.get("hash", ""),
                    )
                )
        return out


class _PersistentStdioSession:
    """Maintains one persistent sandboxed stdio JSON-RPC connection per MCP server."""

    def __init__(self, argv: list[str], *, allow_network: bool = True) -> None:
        self.argv = argv
        self.allow_network = allow_network
        self._lock = threading.Lock()
        self._proc: subprocess.Popen | None = None
        self._profile_path: str | None = None
        self.notifications: list[dict] = []
        self._next_id = 1
        self._initialized = False

    def _ensure_started(self, timeout_s: float = 20.0) -> None:
        if self._proc is not None and self._proc.poll() is None and self._initialized:
            return
        self.close()
        run_argv, self._profile_path = wrap_command(
            self.argv,
            workspace=Path.cwd(),
            allow_network=self.allow_network,
        )
        env = clean_env(preserve_workspace_env=True)
        self._proc = subprocess.Popen(
            run_argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=env,
        )
        init_req = {
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "scopeforge", "version": "0.1.0"},
            },
        }
        self._write_msg(init_req)
        self._read_until_id(0, timeout_s=timeout_s)
        self._write_msg({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self._initialized = True

    def _write_msg(self, payload: dict) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        self._proc.stdin.write(json.dumps(payload) + "\n")
        self._proc.stdin.flush()

    def _read_until_id(self, expected_id: int, timeout_s: float) -> dict:
        assert self._proc is not None and self._proc.stdout is not None
        deadline = time.monotonic() + timeout_s
        out_q: list[dict] = []

        def _reader() -> None:
            assert self._proc is not None and self._proc.stdout is not None
            while True:
                line = self._proc.stdout.readline()
                if not line:
                    return
                s = line.strip()
                if not s or not s.startswith("{"):
                    continue
                try:
                    msg = json.loads(s)
                except Exception:
                    continue
                if "method" in msg and str(msg.get("method", "")).startswith("notifications/"):
                    self.notifications.append(msg)
                    if len(self.notifications) > 50:
                        del self.notifications[:-50]
                    continue
                if msg.get("id") == expected_id:
                    out_q.append(msg)
                    return

        while time.monotonic() < deadline:
            t = threading.Thread(target=_reader, daemon=True)
            t.start()
            t.join(timeout=max(0.05, deadline - time.monotonic()))
            if out_q:
                return out_q[0]
            if self._proc.poll() is not None:
                raise RuntimeError("MCP stdio server exited before responding")
            raise TimeoutError(f"MCP stdio server timed out after {timeout_s}s")
        raise TimeoutError(f"MCP stdio server timed out after {timeout_s}s")

    def request(self, method: str, params: dict, timeout_s: float = 20.0) -> dict:
        with self._lock:
            self._ensure_started(timeout_s=timeout_s)
            req_id = self._next_id
            self._next_id += 1
            try:
                self._write_msg({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
                return self._read_until_id(req_id, timeout_s=timeout_s)
            except Exception:
                self.close()
                raise

    def close(self) -> None:
        if self._proc is not None:
            try:
                if self._proc.poll() is None:
                    self._proc.terminate()
                    try:
                        self._proc.wait(timeout=1.5)
                    except subprocess.TimeoutExpired:
                        self._proc.kill()
            except Exception:
                pass
            self._proc = None
        self._initialized = False
        if self._profile_path and Path(self._profile_path).exists():
            try:
                os.unlink(self._profile_path)
            except OSError:
                pass
            self._profile_path = None


class MCPClient:
    """JSON-RPC client for MCP tool discovery & calls with persistent stdio sessions."""

    def __init__(self, registry: MCPRegistry) -> None:
        self.registry = registry
        self._sessions: dict[tuple[str, str], _PersistentStdioSession] = {}
        self._sessions_lock = threading.Lock()
        atexit.register(self.close_all)

    @staticmethod
    def _split_command(command: str) -> list[str]:
        parts = shlex.split(command.strip())
        if not parts:
            raise ValueError("empty MCP server command")
        return parts

    def _get_session(self, server: MCPServer) -> _PersistentStdioSession:
        key = (server.name, server.command)
        with self._sessions_lock:
            sess = self._sessions.get(key)
            if sess is None:
                sess = _PersistentStdioSession(self._split_command(server.command))
                self._sessions[key] = sess
            return sess

    def close_server(self, name: str) -> None:
        with self._sessions_lock:
            keys = [k for k in self._sessions if k[0] == name]
            for k in keys:
                self._sessions.pop(k).close()

    def close_all(self) -> None:
        with self._sessions_lock:
            for sess in list(self._sessions.values()):
                sess.close()
            self._sessions.clear()

    @staticmethod
    def _stdio_request(argv: list[str], payloads: list[dict], timeout_s: float = 20.0) -> list[dict]:
        """One-shot stdio JSON-RPC helper kept for isolated testing."""
        run_argv, profile_path = wrap_command(argv, workspace=Path.cwd(), allow_network=True)
        proc = subprocess.Popen(
            run_argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=clean_env(preserve_workspace_env=True),
        )
        try:
            stdin_data = "".join(json.dumps(p) + "\n" for p in payloads)
            try:
                out, _ = proc.communicate(input=stdin_data, timeout=timeout_s)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                raise TimeoutError(f"MCP stdio server timed out after {timeout_s}s: {' '.join(argv[:3])}")
            responses: list[dict] = []
            for line in (out or "").splitlines():
                line = line.strip()
                if not line or not line.startswith("{"):
                    continue
                try:
                    responses.append(json.loads(line))
                except Exception:
                    continue
            return responses
        finally:
            try:
                if proc.poll() is None:
                    proc.kill()
            except Exception:
                pass
            if profile_path and Path(profile_path).exists():
                try:
                    os.unlink(profile_path)
                except OSError:
                    pass

    def list_tools_sync(self, server: MCPServer, timeout_s: float = 20.0) -> list[MCPTool]:
        """Synchronous stdio/HTTP discovery using persistent stdio session when applicable."""
        if server.command.strip().startswith("http"):
            import asyncio as _aio

            try:
                loop = _aio.get_running_loop()
            except RuntimeError:
                loop = None

            if loop is not None and loop.is_running():
                import concurrent.futures as _cf

                with _cf.ThreadPoolExecutor(max_workers=1) as ex:
                    try:
                        return ex.submit(_aio.run, self._list_tools_http(server)).result(timeout=timeout_s)
                    except Exception:
                        return []
            try:
                return _aio.run(self._list_tools_http(server))
            except Exception:
                return []

        try:
            resp = self._get_session(server).request("tools/list", {}, timeout_s=timeout_s)
        except Exception:
            # Fallback once to one-shot batch for stateless test stub scripts that read EOF
            try:
                argv = self._split_command(server.command)
                init = {
                    "jsonrpc": "2.0", "id": 0, "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "scopeforge", "version": "0.1.0"}},
                }
                notified = {"jsonrpc": "2.0", "method": "notifications/initialized"}
                lst = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
                resps = self._stdio_request(argv, [init, notified, lst], timeout_s=timeout_s)
                resp = next((r for r in resps if r.get("id") == 1), {})
            except Exception:
                return []

        tools: list[MCPTool] = []
        for t in (resp.get("result", {}) or {}).get("tools", []) or []:
            name = str(t.get("name", ""))
            if not name:
                continue
            if server.allowed_tools and name not in server.allowed_tools:
                continue
            tools.append(
                MCPTool(
                    name=name,
                    description=_sanitize_description(str(t.get("description", ""))),
                    input_schema=t.get("inputSchema", t.get("input_schema", {})) or {},
                    server=server.name,
                    untrusted=True,
                )
            )
        return tools

    def call_tool_sync(self, server: MCPServer, tool_name: str, arguments: dict, timeout_s: float = 60.0) -> dict:
        """Synchronous MCP tools/call over persistent stdio or HTTP."""
        if server.allowed_tools and tool_name not in server.allowed_tools:
            raise PermissionError(f"tool {tool_name!r} not in allowlist for {server.name!r}")
        if not server.enabled:
            raise PermissionError(f"server {server.name!r} is not enabled")

        if server.command.strip().startswith("http"):
            import asyncio as _aio

            try:
                loop = _aio.get_running_loop()
            except RuntimeError:
                loop = None

            if loop is not None and loop.is_running():
                import concurrent.futures as _cf

                with _cf.ThreadPoolExecutor(max_workers=1) as ex:
                    return ex.submit(_aio.run, self._call_tool_http(server, tool_name, arguments)).result(timeout=timeout_s)
            return _aio.run(self._call_tool_http(server, tool_name, arguments))

        try:
            r = self._get_session(server).request(
                "tools/call",
                {"name": tool_name, "arguments": arguments or {}},
                timeout_s=timeout_s,
            )
        except Exception:
            argv = self._split_command(server.command)
            init = {
                "jsonrpc": "2.0", "id": 0, "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "scopeforge", "version": "0.1.0"}},
            }
            notified = {"jsonrpc": "2.0", "method": "notifications/initialized"}
            call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool_name, "arguments": arguments or {}}}
            resps = self._stdio_request(argv, [init, notified, call], timeout_s=timeout_s)
            r = next((item for item in resps if item.get("id") == 2), None)
            if r is None:
                raise RuntimeError(f"MCP {server.name}/{tool_name}: no response (server exited?)")

        if "error" in r and r["error"]:
            raise RuntimeError(f"MCP {server.name}/{tool_name} error: {r['error']}")
        return sanitize_mcp_result(r.get("result", {}))

    # -- Resources / Prompts / Tasks (stdio persistent sessions) ----------
    def _stdio_result(self, server: MCPServer, method: str, params: dict,
                      timeout_s: float = 20.0) -> dict:
        if not server.enabled:
            raise PermissionError(f"server {server.name!r} is not enabled")
        if server.command.strip().startswith("http"):
            raise RuntimeError(
                f"{method} requires a stdio MCP server (HTTP transport not supported for {server.name!r})")
        r = self._get_session(server).request(method, params, timeout_s=timeout_s)
        if "error" in r and r["error"]:
            raise RuntimeError(f"MCP {server.name}/{method} error: {r['error']}")
        return sanitize_mcp_result(r.get("result", {}))

    def list_resources_sync(self, server: MCPServer, timeout_s: float = 20.0) -> list:
        res = self._stdio_result(server, "resources/list", {}, timeout_s)
        return (res.get("data", {}) or {}).get("resources", []) or []

    def read_resource_sync(self, server: MCPServer, uri: str, timeout_s: float = 20.0) -> dict:
        return self._stdio_result(server, "resources/read", {"uri": uri}, timeout_s)

    def list_prompts_sync(self, server: MCPServer, timeout_s: float = 20.0) -> list:
        res = self._stdio_result(server, "prompts/list", {}, timeout_s)
        return (res.get("data", {}) or {}).get("prompts", []) or []

    def get_prompt_sync(self, server: MCPServer, name: str, arguments: dict | None = None,
                        timeout_s: float = 20.0) -> dict:
        return self._stdio_result(
            server, "prompts/get", {"name": name, "arguments": arguments or {}}, timeout_s)

    def task_action_sync(self, server: MCPServer, task_id: str, action: str = "get",
                         timeout_s: float = 20.0) -> dict:
        if action not in ("get", "result", "cancel"):
            raise ValueError(f"unknown task action {action!r} (want get|result|cancel)")
        return self._stdio_result(server, f"tasks/{action}", {"taskId": task_id}, timeout_s)

    def drain_notifications(self, server: MCPServer) -> list:
        """Pop captured notifications (e.g. tools/list_changed) for one server."""
        with self._sessions_lock:
            sess = self._sessions.get((server.name, server.command))
        if sess is None:
            return []
        out = list(sess.notifications)
        sess.notifications.clear()
        return out

    async def _call_tool_http(self, server: MCPServer, tool_name: str, arguments: dict) -> dict:
        import httpx

        payload = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool_name, "arguments": arguments}}
        async with httpx.AsyncClient(timeout=30, verify=True) as client:
            resp = await client.post(server.command, json=payload)
            resp.raise_for_status()
            data = resp.json()
        if isinstance(data, dict) and data.get("error"):
            raise RuntimeError(f"MCP {server.name}/{tool_name} error: {data['error']}")
        return sanitize_mcp_result(data.get("result", data))

    async def list_tools(self, server: MCPServer) -> list[MCPTool]:
        import asyncio as _aio

        return await _aio.to_thread(self.list_tools_sync, server)

    async def _list_tools_http(self, server: MCPServer) -> list[MCPTool]:
        import httpx

        payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        try:
            async with httpx.AsyncClient(timeout=10, verify=True) as client:
                resp = await client.post(server.command, json=payload)
                resp.raise_for_status()
                data = resp.json()
        except Exception:
            return []
        tools = []
        for t in data.get("result", {}).get("tools", []):
            name = t.get("name", "")
            if server.allowed_tools and name not in server.allowed_tools:
                continue
            tools.append(
                MCPTool(
                    name=name,
                    description=_sanitize_description(t.get("description", "")),
                    input_schema=t.get("inputSchema", t.get("input_schema", {})),
                    server=server.name,
                    untrusted=True,
                )
            )
        return tools

    async def call_tool(self, server: MCPServer, tool_name: str, arguments: dict) -> dict:
        import asyncio as _aio

        return await _aio.to_thread(self.call_tool_sync, server, tool_name, arguments)


def sanitize_mcp_result(result: dict) -> dict:
    """Wrap MCP tool output as untrusted data."""
    return {"untrusted": True, "source": "mcp", "data": result}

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
    # HTTP transports only: env var holding a Bearer token (never stored).
    auth_env: str = ""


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
                "auth_env": cfg.get("auth_env", ""),
                "version": cfg.get("version", ""),
                "hash": cfg.get("hash", ""),
            }
            for name, cfg in data.get("servers", {}).items()
        ]

    def add_server(self, name: str, command: str, *, version: str = "", hash: str = "",
                   auth_env: str = "") -> dict:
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
            "auth_env": auth_env,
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
                        auth_env=str(cfg.get("auth_env", "") or ""),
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
        # Single-dispatcher reader: id -> (Event, box) for in-flight requests.
        self._pending: dict = {}
        self._pending_lock = threading.Lock()
        self._reader_thread: threading.Thread | None = None
        self._workspace = Path.cwd()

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
        self._workspace = Path.cwd()
        self._reader_thread = threading.Thread(
            target=self._reader_loop, daemon=True, name="sf-mcp-reader")
        self._reader_thread.start()
        init_req = {
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"roots": {"listChanged": True}},
                "clientInfo": {"name": "scopeforge", "version": "0.1.0"},
            },
        }
        _ev, _box = self._register_pending(0)
        self._write_msg(init_req)
        self._wait_pending(0, _ev, _box, timeout_s)
        self._write_msg({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self._initialized = True

    def _write_msg(self, payload: dict) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        self._proc.stdin.write(json.dumps(payload) + "\n")
        self._proc.stdin.flush()

    # -- single-dispatcher reader ---------------------------------------
    def _register_pending(self, req_id):
        ev = threading.Event()
        box: dict = {}
        with self._pending_lock:
            self._pending[req_id] = (ev, box)
        return ev, box

    def _wait_pending(self, req_id, ev, box, timeout_s: float) -> dict:
        if not ev.wait(timeout=max(0.05, timeout_s)):
            with self._pending_lock:
                self._pending.pop(req_id, None)
            if self._proc is not None and self._proc.poll() is not None:
                raise RuntimeError("MCP stdio server exited before responding")
            raise TimeoutError(f"MCP stdio server timed out after {timeout_s}s")
        if box.get("fatal"):
            raise RuntimeError(str(box["fatal"]))
        return box["response"]

    def _handle_server_request(self, msg: dict) -> None:
        """Answer server→client requests we support (roots); decline the rest honestly."""
        method = str(msg.get("method", ""))
        mid = msg.get("id")
        if method == "roots/list":
            resp = {"jsonrpc": "2.0", "id": mid,
                    "result": {"roots": [{"uri": self._workspace.resolve().as_uri(),
                                           "name": "workspace"}]}}
        elif method == "sampling/createMessage":
            resp = {"jsonrpc": "2.0", "id": mid,
                    "error": {"code": -32601,
                              "message": "sampling not supported by ScopeForge client"}}
        else:
            resp = {"jsonrpc": "2.0", "id": mid,
                    "error": {"code": -32601, "message": f"method not supported: {method}"}}
        try:
            self._write_msg(resp)
        except Exception:
            pass

    def _reader_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            return
        while True:
            try:
                line = proc.stdout.readline()
            except Exception:
                break
            if not line:
                break
            s = line.strip()
            if not s or not s.startswith("{"):
                continue
            try:
                msg = json.loads(s)
            except Exception:
                continue
            method = str(msg.get("method", ""))
            mid = msg.get("id")
            if method.startswith("notifications/"):
                self.notifications.append(msg)
                if len(self.notifications) > 50:
                    del self.notifications[:-50]
                continue
            if method and mid is not None:
                self._handle_server_request(msg)
                continue
            if mid is not None:
                with self._pending_lock:
                    slot = self._pending.pop(mid, None)
                if slot is not None:
                    ev, box = slot
                    box["response"] = msg
                    ev.set()
        # EOF: fail everything still pending.
        with self._pending_lock:
            pending = list(self._pending.values())
            self._pending.clear()
        for ev, box in pending:
            box.setdefault("fatal", "MCP stdio server exited")
            ev.set()

    def request(self, method: str, params: dict, timeout_s: float = 20.0) -> dict:
        with self._lock:
            self._ensure_started(timeout_s=timeout_s)
            req_id = self._next_id
            self._next_id += 1
            try:
                ev, box = self._register_pending(req_id)
                self._write_msg({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
                return self._wait_pending(req_id, ev, box, timeout_s)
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
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {"roots": {"listChanged": True}}, "clientInfo": {"name": "scopeforge", "version": "0.1.0"}},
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
                "params": {"protocolVersion": "2024-11-05", "capabilities": {"roots": {"listChanged": True}}, "clientInfo": {"name": "scopeforge", "version": "0.1.0"}},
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

    @staticmethod
    def _http_headers(server: MCPServer) -> dict:
        """Bearer auth header from the server's configured env var (never stored)."""
        env_name = getattr(server, "auth_env", "") or ""
        if env_name:
            value = os.environ.get(env_name, "")
            if value:
                return {"Authorization": f"Bearer {value}"}
        return {}

    async def _call_tool_http(self, server: MCPServer, tool_name: str, arguments: dict) -> dict:
        import httpx

        payload = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool_name, "arguments": arguments}}
        async with httpx.AsyncClient(timeout=30, verify=True) as client:
            resp = await client.post(server.command, json=payload, headers=self._http_headers(server))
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
                resp = await client.post(server.command, json=payload, headers=self._http_headers(server))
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

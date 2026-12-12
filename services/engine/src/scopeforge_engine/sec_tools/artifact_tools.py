"""Artifact parsing, differential comparison, and ProofGate tools for offline security analysis."""
from __future__ import annotations

import ast
import json
import os
import re
import shutil
from pathlib import Path
from typing import Any, Dict, List
from langchain_core.tools import tool

from ..models.sanitize import sanitize_text
from ..parsers import (
    ParseError,
    diff_json,
    diff_text,
    parse_archive,
    parse_burp_xml,
    parse_graphql_sdl,
    parse_har,
    parse_openapi,
)
from ..proof_gate import evaluate as proof_gate_evaluate
from .code_tools import IGNORED_DIRS, _validate_workspace_path
from .runtime import get_security_context


@tool
def parse_security_artifact(file_path: str, artifact_format: str = "auto") -> str:
    """Safely parse HAR logs, Burp XML exports, OpenAPI specs, GraphQL SDL, or ZIP/TAR archives offline.
    Args:
        file_path: Path to the local artifact file
        artifact_format: One of 'auto', 'har', 'burp', 'openapi', 'graphql', 'archive'
    """
    ok_p, p, p_err = _validate_workspace_path(file_path, write=False)
    if not ok_p:
        return json.dumps({"error": p_err}, indent=2)
    if not p.is_file():
        return json.dumps({"error": f"Artifact file not found: {file_path}"}, indent=2)

    fmt = artifact_format.lower().strip()
    suffix = p.suffix.lower()
    if fmt == "auto":
        if suffix == ".har":
            fmt = "har"
        elif suffix == ".xml":
            fmt = "burp"
        elif suffix in (".graphql", ".gql"):
            fmt = "graphql"
        elif suffix in (".zip", ".tar", ".tgz") or p.name.endswith(".tar.gz"):
            fmt = "archive"
        elif suffix == ".json":
            fmt = "json_auto"
        else:
            fmt = "text"

    try:
        if fmt == "archive":
            members = parse_archive(p.read_bytes(), p.name)
            return json.dumps({"format": "archive", "entries_count": len(members), "members": members[:100]}, indent=2)

        text = p.read_text(encoding="utf-8", errors="replace")
        if fmt in ("har", "openapi", "json_auto"):
            obj = json.loads(text)
            if fmt == "har" or (fmt == "json_auto" and isinstance(obj, dict) and "log" in obj):
                items = parse_har(obj)
                return json.dumps({
                    "format": "har",
                    "exchanges_count": len(items),
                    "exchanges": json.loads(sanitize_text(json.dumps(items[:25]))),
                }, indent=2)
            if fmt == "openapi" or (fmt == "json_auto" and isinstance(obj, dict) and "paths" in obj):
                ops = parse_openapi(obj)
                return json.dumps({"format": "openapi", "operations_count": len(ops), "operations": ops[:80]}, indent=2)
            return json.dumps({"format": "json", "keys": list(obj.keys())[:50] if isinstance(obj, dict) else len(obj)}, indent=2)

        if fmt == "burp":
            items = parse_burp_xml(text)
            return json.dumps({
                "format": "burp",
                "items_count": len(items),
                "items": json.loads(sanitize_text(json.dumps(items[:25]))),
            }, indent=2)

        if fmt == "graphql":
            sdl = parse_graphql_sdl(text)
            return json.dumps({"format": "graphql", **sdl}, indent=2)

        return json.dumps({"format": "text", "preview": sanitize_text(text[:4000])}, indent=2)
    except (ParseError, ValueError, OSError) as exc:
        return json.dumps({"error": f"Failed parsing {p.name}: {exc}"}, indent=2)


@tool
def diff_security_evidence(baseline: str, variant: str) -> str:
    """Compute structural JSON or unified line diff between two evidence blobs or strings.
    Args:
        baseline: Baseline JSON/text string or evidence_id
        variant: Variant JSON/text string or evidence_id
    """
    ctx = get_security_context()
    vault = ctx.get_vault() if ctx else None
    b_text, v_text = baseline, variant
    if vault is not None:
        try:
            if baseline.startswith("E-"):
                b_text = vault.read_bytes(baseline, derived_ok=True).decode("utf-8", "replace")
            if variant.startswith("E-"):
                v_text = vault.read_bytes(variant, derived_ok=True).decode("utf-8", "replace")
        except Exception:
            pass

    try:
        diffs = diff_json(json.loads(b_text), json.loads(v_text))
        return json.dumps({"kind": "json", "diff_count": len(diffs), "diffs": diffs[:50]}, indent=2)
    except ValueError:
        lines = diff_text(b_text, v_text)
        return json.dumps({"kind": "text", "diff_lines": lines[:80]}, indent=2)


@tool
def verify_finding_proof(case_json: str) -> str:
    """Evaluate a candidate finding against ScopeForge's deterministic ProofGate checks.
    Args:
        case_json: JSON object describing asset, permission_ref, expected_rule, actor_ref, object_ref, baseline, changed_variable, evidence_refs, observed_behavior, stopping_point
    """
    try:
        case = json.loads(case_json)
    except ValueError as exc:
        return json.dumps({"passed": False, "error": f"Invalid JSON: {exc}"}, indent=2)

    ctx = get_security_context()
    vault = ctx.get_vault() if ctx else None
    ev_list = vault.list() if vault is not None else [
        {"evidence_id": ref} for ref in (case.get("evidence_refs") or [])
    ]
    verdict = proof_gate_evaluate(case, ev_list)
    return json.dumps(verdict, indent=2)


_AUTH_HINT_RE = re.compile(
    r"\b(auth|login_required|permission|authorize|current_user|session|jwt|bearer|token|rbac|tenant|owner|acl|Depends\()\b",
    re.IGNORECASE,
)
_JS_ROUTE_RE = re.compile(
    r"""(?:app|router|fastify)\.(get|post|put|delete|patch|all|use)\s*\(\s*['"`]([^'"`]+)['"`]""",
    re.IGNORECASE,
)
_GO_ROUTE_RE = re.compile(
    r"""(?:\.(?:HandleFunc|GET|POST|PUT|DELETE|PATCH))\s*\(\s*"([^"]+)"\s*,""",
)


@tool
def map_attack_surface(directory: str = ".") -> str:
    """Map codebase frameworks, HTTP endpoints, auth checks, dependency manifests, and scanner availability.
    Args:
        directory: Root directory to inspect (default current working directory).
    """
    ok_dir, base, dir_err = _validate_workspace_path(directory, write=False)
    if not ok_dir:
        return json.dumps({"error": dir_err}, indent=2)
    if not base.is_dir():
        return json.dumps({"error": f"Directory not found: {directory}"}, indent=2)

    frameworks: set[str] = set()
    routes: List[Dict[str, Any]] = []
    manifests: List[str] = []
    code_stats: Dict[str, int] = {}
    scanned_files = 0
    MANIFEST_NAMES = {
        "requirements.txt", "pyproject.toml", "package.json", "package-lock.json",
        "pnpm-lock.yaml", "yarn.lock", "go.mod", "Cargo.lock", "Gemfile.lock",
    }
    EXT_LANGS = {
        ".py": "python", ".ts": "typescript", ".tsx": "typescript",
        ".js": "javascript", ".jsx": "javascript", ".go": "go",
        ".rs": "rust", ".java": "java", ".rb": "ruby", ".php": "php",
    }

    for root, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
        for fn in sorted(files):
            p = Path(root) / fn
            rel = str(p.relative_to(base))
            if fn in MANIFEST_NAMES:
                manifests.append(rel)
            ext = p.suffix.lower()
            if ext not in EXT_LANGS:
                continue
            scanned_files += 1
            if scanned_files > 600:
                break
            lang = EXT_LANGS[ext]
            code_stats[lang] = code_stats.get(lang, 0) + 1
            try:
                if p.stat().st_size > 512 * 1024:
                    continue
                text = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            if ext == ".py":
                if "fastapi" in text.lower():
                    frameworks.add("FastAPI")
                if "flask" in text.lower():
                    frameworks.add("Flask")
                if "django" in text.lower():
                    frameworks.add("Django")
                if "BaseHTTPRequestHandler" in text:
                    frameworks.add("Python stdlib http.server")
                try:
                    tree = ast.parse(text)
                    lines = text.splitlines()
                    for node in ast.walk(tree):
                        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            fn_src = "\n".join(lines[max(0, node.lineno - 1) : min(len(lines), getattr(node, "end_lineno", node.lineno))])
                            has_auth = bool(_AUTH_HINT_RE.search(fn_src))
                            # Framework decorators
                            for dec in node.decorator_list:
                                dec_dump = ast.unparse(dec) if hasattr(ast, "unparse") else ast.dump(dec)
                                m_dec = re.search(r"\.(route|get|post|put|delete|patch)\(\s*['\"]([^'\"]+)['\"]", dec_dump)
                                if m_dec:
                                    routes.append({
                                        "framework": "decorator",
                                        "method": m_dec.group(1).upper(),
                                        "path": m_dec.group(2),
                                        "handler": node.name,
                                        "file": rel,
                                        "line": node.lineno,
                                        "has_auth_hint": has_auth,
                                    })
                            # BaseHTTPRequestHandler methods (do_GET, do_POST, ...)
                            if node.name.startswith("do_") and node.name[3:] in ("GET", "POST", "PUT", "DELETE", "PATCH"):
                                path_literals = re.findall(r"""['"](/[A-Za-z0-9_./{}:()\\\-]+)['"]""", fn_src)
                                routes.append({
                                    "framework": "http.server",
                                    "method": node.name[3:],
                                    "paths_matched": sorted(set(path_literals))[:10] or ["/"],
                                    "handler": node.name,
                                    "file": rel,
                                    "line": node.lineno,
                                    "has_auth_hint": has_auth,
                                })
                except SyntaxError:
                    pass
            elif ext in (".js", ".ts", ".jsx", ".tsx"):
                if "express" in text.lower():
                    frameworks.add("Express")
                if "next" in text.lower() and ("NextRequest" in text or "NextResponse" in text or "/api/" in rel):
                    frameworks.add("Next.js")
                for idx, line in enumerate(text.splitlines(), start=1):
                    m = _JS_ROUTE_RE.search(line)
                    if m:
                        block = "\n".join(text.splitlines()[idx - 1 : min(len(text.splitlines()), idx + 20)])
                        routes.append({
                            "framework": "js/ts",
                            "method": m.group(1).upper(),
                            "path": m.group(2),
                            "file": rel,
                            "line": idx,
                            "has_auth_hint": bool(_AUTH_HINT_RE.search(block)),
                        })
            elif ext == ".go":
                if "net/http" in text or "gin." in text:
                    frameworks.add("Go HTTP/Gin")
                for idx, line in enumerate(text.splitlines(), start=1):
                    m = _GO_ROUTE_RE.search(line)
                    if m:
                        routes.append({
                            "framework": "go",
                            "method": "ANY",
                            "path": m.group(1),
                            "file": rel,
                            "line": idx,
                            "has_auth_hint": bool(_AUTH_HINT_RE.search(line)),
                        })
        if scanned_files > 600:
            break

    scanners = {
        name: bool(shutil.which(name))
        for name in ("semgrep", "bandit", "gitleaks", "trivy", "nmap", "nuclei", "rg")
    }
    return json.dumps({
        "directory": str(base),
        "files_indexed": scanned_files,
        "languages": code_stats,
        "frameworks": sorted(frameworks),
        "manifests": sorted(set(manifests)),
        "routes_count": len(routes),
        "routes": routes[:120],
        "scanners_available": scanners,
    }, indent=2)


@tool
def trace_code_symbols(symbol: str, directory: str = ".", max_results: int = 40) -> str:
    """Resolve symbol definitions (functions/classes/handlers/consts) and references across workspace code.
    Args:
        symbol: Exact or partial symbol identifier to trace (e.g. 'get_order', 'verify_token', 'decide')
        directory: Root directory to search (default '.')
        max_results: Maximum reference hits to return (1-100)
    """
    sym = (symbol or "").strip()
    if not sym:
        return json.dumps({"error": "symbol is required"}, indent=2)
    ok_dir, base, dir_err = _validate_workspace_path(directory, write=False)
    if not ok_dir:
        return json.dumps({"error": dir_err}, indent=2)
    if not base.is_dir():
        return json.dumps({"error": f"Directory not found: {directory}"}, indent=2)

    cap = max(1, min(100, int(max_results)))
    word_re = re.compile(rf"\b{re.escape(sym)}\b")
    def_re = re.compile(
        rf"^\s*(?:async\s+def|def|class|export\s+(?:async\s+)?function|function|const|let|var|type|interface|func(?:\s*\([^)]*\))?)\s+{re.escape(sym)}\b"
    )
    definitions: List[Dict[str, Any]] = []
    references: List[Dict[str, Any]] = []
    CODE_SUFFIXES = {".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".rs", ".java", ".rb", ".php"}

    for root, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
        for fn in sorted(files):
            p = Path(root) / fn
            if p.suffix.lower() not in CODE_SUFFIXES:
                continue
            try:
                if p.stat().st_size > 512 * 1024:
                    continue
                text = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if sym not in text:
                continue
            rel = str(p.relative_to(base))
            lines = text.splitlines()
            if p.suffix == ".py":
                try:
                    tree = ast.parse(text)
                    for node in ast.walk(tree):
                        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == sym:
                            definitions.append({
                                "kind": node.__class__.__name__,
                                "symbol": node.name,
                                "file": rel,
                                "uri": p.resolve().as_uri(),
                                "line": node.lineno,
                                "col": node.col_offset + 1,
                                "end_line": getattr(node, "end_lineno", node.lineno),
                                "snippet": lines[node.lineno - 1].strip()[:140],
                            })
                except SyntaxError:
                    pass
            for idx, line in enumerate(lines, start=1):
                if p.suffix != ".py" and def_re.search(line):
                    definitions.append({
                        "kind": "declaration",
                        "symbol": sym,
                        "file": rel,
                        "uri": p.resolve().as_uri(),
                        "line": idx,
                        "col": line.find(sym) + 1,
                        "snippet": line.strip()[:140],
                    })
                _m = word_re.search(line)
                if _m and len(references) < cap:
                    references.append({
                        "kind": "reference",
                        "file": rel,
                        "uri": p.resolve().as_uri(),
                        "line": idx,
                        "col": _m.start() + 1,
                        "snippet": line.strip()[:140],
                    })

    return json.dumps({
        "symbol": sym,
        "definition_count": len(definitions),
        "definitions": definitions[:25],
        "reference_count": len(references),
        "references": references[:cap],
    }, indent=2)


def _parse_pyright_json(data: Any) -> List[Dict[str, Any]]:
    out = []
    if not isinstance(data, dict):
        return out
    for d in data.get("generalDiagnostics", []) or []:
        if not isinstance(d, dict):
            continue
        rng = (d.get("range") or {}).get("start") or {}
        out.append({
            "file": d.get("file", ""), "line": int(rng.get("line", 0)) + 1,
            "col": int(rng.get("character", 0)) + 1,
            "severity": str(d.get("severity", "error")),
            "message": str(d.get("message", ""))[:300],
            "rule": d.get("rule"), "source": "pyright",
        })
    return out


def _parse_ruff_json(data: Any) -> List[Dict[str, Any]]:
    out = []
    if not isinstance(data, list):
        return out
    for d in data:
        if not isinstance(d, dict):
            continue
        loc = d.get("location") or {}
        out.append({
            "file": d.get("filename", ""), "line": int(loc.get("row", 0) or 0),
            "col": int(loc.get("column", 0) or 0),
            "severity": "warning", "message": str(d.get("message", ""))[:300],
            "rule": d.get("code"), "source": "ruff",
        })
    return out


_TSC_LINE_RE = re.compile(r"^(.+?)\((\d+),(\d+)\):\s+(error|warning)\s+(TS\d+):\s*(.*)$")


def _parse_tsc_text(text: str) -> List[Dict[str, Any]]:
    out = []
    for line in (text or "").splitlines():
        m = _TSC_LINE_RE.match(line.strip())
        if not m:
            continue
        f, ln, col, sev, rule, msg = m.groups()
        out.append({"file": f, "line": int(ln), "col": int(col), "severity": sev,
                    "message": msg[:300], "rule": rule, "source": "tsc"})
    return out


@tool
def lsp_diagnostics(file_path: str) -> str:
    """One-shot LSP-style diagnostics for a single file via installed pyright/ruff/tsc.
    Diagnostics are leads only (never ProofGate-confirmed findings).
    Args:
        file_path: Path to one source file (.py via pyright→ruff, .ts/.js via tsc).
    Returns JSON: {available, tool, diagnostics:[{file,line,col,severity,message,rule,source}]}
    or available=false with per-tool errors when no analyzer binary is installed.
    """
    ok_p, p, p_err = _validate_workspace_path(file_path, write=False)
    if not ok_p:
        return json.dumps({"error": p_err, "available": False}, indent=2)
    if not p.is_file():
        return json.dumps({"error": f"File not found: {file_path}", "available": False}, indent=2)
    suffix = p.suffix.lower()
    if suffix == ".py":
        candidates = [
            ("pyright", ["--outputjson", str(p)]),
            ("ruff", ["check", "--output-format", "json", "--exit-zero", str(p)]),
        ]
    elif suffix in (".ts", ".tsx", ".js", ".jsx", ".mts", ".cts"):
        candidates = [("tsc", ["--noEmit", "--skipLibCheck", "--pretty", "false", str(p)])]
    else:
        return json.dumps({"error": f"unsupported file type '{suffix}' (want .py/.ts/.tsx/.js/.jsx)",
                           "available": False}, indent=2)
    try:
        from ..tools import BUILTIN_MANIFESTS, ConstrainedToolWrapper
    except ImportError:
        from tools import BUILTIN_MANIFESTS, ConstrainedToolWrapper  # type: ignore[no-redef]

    errors: List[str] = []
    checked: List[str] = []
    for tool_name, args in candidates:
        checked.append(tool_name)
        try:
            res = ConstrainedToolWrapper(BUILTIN_MANIFESTS[tool_name]).execute(args, cwd=str(p.parent))
        except FileNotFoundError:
            errors.append(f"{tool_name}: not installed")
            continue
        except (PermissionError, ValueError) as exc:
            errors.append(f"{tool_name}: {exc}")
            continue
        if tool_name == "pyright":
            diags = _parse_pyright_json(res.parsed)
        elif tool_name == "ruff":
            diags = _parse_ruff_json(res.parsed)
        else:
            diags = _parse_tsc_text(res.stdout or "")
        return json.dumps({
            "available": True, "tool": tool_name, "file": str(p),
            "diagnostics": diags[:100], "diagnostic_count": len(diags),
            "note": "leads only — not ProofGate-confirmed findings",
        }, indent=2)
    return json.dumps({
        "available": False, "file": str(p), "tools_checked": checked,
        "errors": errors, "diagnostics": [],
        "note": "install pyright/ruff (Python) or typescript (tsc) on PATH to enable diagnostics",
    }, indent=2)


ALL_ARTIFACT_TOOLS = [
    parse_security_artifact,
    diff_security_evidence,
    verify_finding_proof,
    map_attack_surface,
    trace_code_symbols,
    lsp_diagnostics,
]

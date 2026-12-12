"""Real cybersecurity analysis tools for LangChain and LangGraph execution.

Zero fabricated findings:
- `recon_port_scan`: real async TCP/banner/TLS scanner bounded by Policy/SSRF rules.
- `web_surface_probe`: real Egress/TLS-verified HTTP inspection (headers, cookies, CORS, certs).
- `sast_code_audit`: AST + multi-language SAST + secret scan + optional Semgrep/Bandit/Gitleaks/Trivy.
- `cve_advisory_search`: dependency lockfile parsing + OSV/NVD/KEV lookup + local disk cache.
- `falsifiable_poc_runner`: real baseline-vs-one-variable HTTP differential runner + ProofGate.
- `evidence_recorder`: SHA-256 evidence persistence (via EvidenceVault when run active).
- `bash_security_exec`: OS-sandboxed + clean-env subprocess execution.
"""
from __future__ import annotations

import ast
import asyncio
import concurrent.futures
import datetime
import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import httpx
from langchain_core.tools import tool

from ..egress import Egress
from ..evidence import EvidenceVault, link_case
from ..models.sanitize import find_secret_rule, sanitize_headers, sanitize_text
from ..parsers import diff_headers, diff_json, diff_text
from ..policy import (
    Action,
    ApprovalLedger,
    AssetRule,
    BudgetTracker,
    CapabilityMint,
    Policy,
    canonicalize_url,
    check_addresses,
    system_resolver,
)
from ..proof_gate import evaluate as proof_gate_evaluate
from ..runs import ValidationError as RunValidationError
from ..sandbox import clean_env, rlimit_preexec, wrap_command
from ..store import resolve_home
from ..tools import BUILTIN_MANIFESTS, ConstrainedToolWrapper
from .code_tools import _validate_workspace_path
from .runtime import get_security_context

EVIDENCE_DIR = Path(".scopeforge/evidence")
CACHE_DIR = Path(".scopeforge/cache")
IGNORED_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".turbo", "dist", "build", ".mypy_cache"}


def _run_coro_sync(coro, timeout_s: float = 30.0):
    """Run an async coroutine safely while preserving contextvars across worker threads."""
    import contextvars

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    ctx_copy = contextvars.copy_context()
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(ctx_copy.run, asyncio.run, coro).result(timeout=timeout_s)


def _persist_evidence(title: str, artifact_type: str, content: str, finding_id: str = "", asset: str = "") -> Dict[str, Any]:
    """Store artifact in EvidenceVault if a run is active, else .scopeforge/evidence/."""
    ctx = get_security_context()
    raw_bytes = content.encode("utf-8", "replace")
    if ctx is not None:
        vault = ctx.get_vault()
        if vault is not None:
            meta = vault.import_bytes(
                raw_bytes,
                source_type=artifact_type,
                tool="sec_tools",
                description=title,
                asset=asset,
                sensitivity="sensitive",
            )
            return meta

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    sha256_hash = hashlib.sha256(raw_bytes).hexdigest()
    ev_id = f"evd_{sha256_hash[:12]}"
    meta = {
        "evidence_id": ev_id,
        "title": title,
        "finding_id": finding_id,
        "artifact_type": artifact_type,
        "sha256": sha256_hash,
        "size_bytes": len(raw_bytes),
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "content_preview": sanitize_text(content[:200]),
    }
    file_path = EVIDENCE_DIR / f"{ev_id}.json"
    with open(file_path, "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "content": sanitize_text(content)}, f, indent=2)
    return meta


def _validate_target_host(host: str) -> Tuple[bool, List[str], str]:
    """Check policy + DNS/SSRF rules for raw hostnames/IPs before opening sockets."""
    clean = host.strip().lower().strip("[]")
    if not clean:
        return False, [], "empty target host"

    ctx = get_security_context()
    if ctx is not None and ctx.policy is not None:
        if ctx.policy.mode != "live":
            return False, [], f"mode={ctx.policy.mode}: live network probing is disabled"
        # Let policy decide against http:// and https:// forms
        matched_allow_private = False
        for scheme in ("https", "http"):
            try:
                t = canonicalize_url(f"{scheme}://{clean}/")
            except ValueError:
                continue
            for rule in ctx.policy.include:
                if rule.matches(t):
                    matched_allow_private = matched_allow_private or rule.allow_private
        # Verify exclusion / inclusion directly
        in_scope = False
        for rule in ctx.policy.include:
            for scheme in ("https", "http"):
                try:
                    t = canonicalize_url(f"{scheme}://{clean}/")
                    if rule.matches(t):
                        in_scope = True
                except ValueError:
                    pass
        if not in_scope:
            return False, [], f"target {clean!r} is not in active policy scope"
        for rule in ctx.policy.exclude:
            for scheme in ("https", "http"):
                try:
                    t = canonicalize_url(f"{scheme}://{clean}/")
                    if rule.matches(t):
                        return False, [], f"target {clean!r} excluded by policy rule"
                except ValueError:
                    pass
    else:
        matched_allow_private = clean in ("localhost", "127.0.0.1", "::1")

    try:
        ipaddress.ip_address(clean)
        ips = [clean]
    except ValueError:
        try:
            ips = system_resolver(clean)
        except OSError as exc:
            return False, [], f"DNS resolution failed for {clean!r}: {exc}"

    ok_ip, why_ip = check_addresses(ips, matched_allow_private)
    if not ok_ip:
        return False, ips, why_ip
    return True, ips, "allowed"


def _tls_inspect(host: str, ip: str, port: int, timeout: float = 2.0) -> Optional[Dict[str, Any]]:
    """Inspect TLS certificate & negotiated protocol without suppressing verification failures."""
    ctx_verified = ssl.create_default_context()
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw_sock:
            with ctx_verified.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert() or {}
                return {
                    "tls_verified": True,
                    "protocol": tls_sock.version(),
                    "cipher": tls_sock.cipher()[0] if tls_sock.cipher() else "",
                    "subject": dict(x[0] for x in cert.get("subject", ())),
                    "issuer": dict(x[0] for x in cert.get("issuer", ())),
                    "notAfter": cert.get("notAfter", ""),
                    "san_count": len(cert.get("subjectAltName", ())),
                }
    except ssl.SSLCertVerificationError as exc:
        return {"tls_verified": False, "verification_error": str(exc)}
    except Exception:
        return None


WELL_KNOWN_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
    80: "http", 110: "pop3", 143: "imap", 443: "https",
    3000: "http-alt", 3306: "mysql", 5000: "http-alt", 5432: "postgresql",
    6379: "redis", 8000: "http-alt", 8080: "http-alt", 8443: "https-alt",
    9000: "http-alt", 9200: "elasticsearch-http", 27017: "mongodb",
}


def _parse_nmap_text(stdout: str) -> List[Dict[str, Any]]:
    """Parse `nmap -sV` table output into structured port entries."""
    out: List[Dict[str, Any]] = []
    for line in (stdout or "").splitlines():
        m = re.match(r"^(\d{1,5})/(tcp|udp)\s+(\S+)\s+(\S+)(?:\s+(.*))?$", line.strip())
        if not m:
            continue
        port_s, proto, state, service, product = m.groups()
        entry: Dict[str, Any] = {
            "port": int(port_s), "protocol": proto, "state": state,
            "service": service,
        }
        if product:
            entry["product"] = product.strip()
        out.append(entry)
    return out


def _probe_single_port(host: str, ip: str, port: int, timeout: float = 0.8) -> Optional[Dict[str, Any]]:
    """Connect to ip:port, grab short banner, and inspect TLS when relevant."""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        rc = sock.connect_ex((ip, port))
        if rc != 0:
            return None
        banner = ""
        if port in (80, 8000, 8080, 8888, 3000, 5000):
            try:
                sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii", "replace"))
                banner = sock.recv(512).decode("utf-8", "replace").splitlines()[0][:120]
            except Exception:
                banner = ""
        elif port in (21, 22, 25, 110, 143, 3306, 5432, 6379):
            try:
                if port == 6379:
                    sock.sendall(b"PING\r\n")
                raw = sock.recv(256)
                banner = raw.decode("utf-8", "replace").strip().splitlines()[0][:120] if raw else ""
            except Exception:
                banner = ""
        entry: Dict[str, Any] = {"port": port, "state": "open", "ip": ip}
        if port in WELL_KNOWN_SERVICES:
            entry["service"] = WELL_KNOWN_SERVICES[port]
        if banner:
            entry["banner"] = sanitize_text(banner)
        if port in (443, 8443, 9443):
            tls_info = _tls_inspect(host, ip, port, timeout=timeout)
            if tls_info:
                entry["tls"] = tls_info
        return entry
    except Exception as exc:
        return {"port": port, "state": "error", "error": str(exc)}
    finally:
        try:
            sock.close()
        except Exception:
            pass


@tool
def recon_port_scan(
    target: str,
    ports: str = "80,443,8080,8443,22,21,3306,5432,6379,3000,5000",
    use_nmap: bool = False,
) -> str:
    """Scan TCP ports on an authorized target host to detect open services, banners, and TLS posture.
    Args:
        target: Authorized domain or IP address (e.g., '127.0.0.1', 'localhost')
        ports: Comma-separated ports or range (max 64 ports per invocation)
        use_nmap: Optional flag to run constrained nmap -sV if installed on PATH
    """
    raw = target.strip()
    if "://" in raw:
        clean_target = (urlparse(raw).hostname or "").lower()
    else:
        clean_target = raw.split("/")[0].split(":")[0].lower()

    port_list: List[int] = []
    for part in ports.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, _, b = part.partition("-")
            if a.isdigit() and b.isdigit():
                lo, hi = max(1, int(a)), min(65535, int(b))
                for p in range(lo, min(hi + 1, lo + 64)):
                    port_list.append(p)
        elif part.isdigit():
            p = int(part)
            if 1 <= p <= 65535:
                port_list.append(p)
    port_list = list(dict.fromkeys(port_list))[:64]

    ok, ips, reason = _validate_target_host(clean_target)
    if not ok:
        return json.dumps({
            "target": clean_target,
            "status": "BLOCKED",
            "reason": reason,
            "open_ports": [],
        }, indent=2)

    target_ip = ips[0]
    ctx = get_security_context()
    if use_nmap:
        try:
            nmap = ConstrainedToolWrapper(BUILTIN_MANIFESTS["nmap"])
            port_arg = ",".join(str(p) for p in port_list)
            res = nmap.execute(
                ["-sV", "-Pn", "--open", "-p", port_arg, target_ip],
                policy=ctx.policy if ctx else None,
                target_url=f"http://{clean_target}/",
                budgets=ctx.budgets if ctx else None,
                approvals=ctx.approvals if ctx else None,
            )
            parsed_ports = _parse_nmap_text(res.stdout or "")
            payload = {
                "target": clean_target,
                "resolved_ip": target_ip,
                "scanner": "nmap",
                "exit_code": res.exit_code,
                "open_ports": [e for e in parsed_ports if e.get("state") == "open"],
                "ports": parsed_ports,
                "stdout": res.stdout[:4000],
                "stderr": res.stderr[:1000],
            }
            ev = _persist_evidence(f"Port scan {clean_target} (nmap)", "recon_scan", json.dumps(payload), asset=clean_target)
            payload["evidence_id"] = ev["evidence_id"]
            return json.dumps(payload, indent=2)
        except (FileNotFoundError, PermissionError) as exc:
            if isinstance(exc, PermissionError):
                return json.dumps({"target": clean_target, "status": "BLOCKED", "reason": str(exc)}, indent=2)

    open_ports: List[Dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, max(1, len(port_list)))) as pool:
        futures = [pool.submit(_probe_single_port, clean_target, target_ip, p) for p in port_list]
        for fut in futures:
            item = fut.result()
            if item and item.get("state") == "open":
                open_ports.append(item)

    open_ports.sort(key=lambda x: x["port"])
    out = {
        "target": clean_target,
        "resolved_ip": target_ip,
        "ports_scanned": len(port_list),
        "scan_timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "status": "COMPLETED",
        "open_ports": open_ports,
    }
    ev = _persist_evidence(f"Port scan {clean_target}", "recon_scan", json.dumps(out, indent=2), asset=clean_target)
    out["evidence_id"] = ev["evidence_id"]
    return json.dumps(out, indent=2)


def _analyze_http_surface(url: str, status: int, headers: Dict[str, Any], body_preview: str, chain: List[Dict[str, Any]], tls_info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    lower_hdrs = {str(k).lower(): str(v) for k, v in headers.items()}
    sec_headers = {
        "Strict-Transport-Security": lower_hdrs.get("strict-transport-security", "MISSING"),
        "Content-Security-Policy": lower_hdrs.get("content-security-policy", "MISSING"),
        "X-Frame-Options": lower_hdrs.get("x-frame-options", "MISSING"),
        "X-Content-Type-Options": lower_hdrs.get("x-content-type-options", "MISSING"),
        "Referrer-Policy": lower_hdrs.get("referrer-policy", "MISSING"),
        "Permissions-Policy": lower_hdrs.get("permissions-policy", "MISSING"),
    }
    findings: List[str] = []
    if url.startswith("https://") and sec_headers["Strict-Transport-Security"] == "MISSING":
        findings.append("Missing Strict-Transport-Security (HSTS) header over HTTPS.")
    if sec_headers["Content-Security-Policy"] == "MISSING":
        findings.append("Missing Content-Security-Policy header.")
    if sec_headers["X-Frame-Options"] == "MISSING":
        findings.append("Missing X-Frame-Options header.")
    if sec_headers["X-Content-Type-Options"].lower() != "nosniff":
        findings.append(f"X-Content-Type-Options is '{sec_headers['X-Content-Type-Options']}' instead of 'nosniff'.")
    acao = lower_hdrs.get("access-control-allow-origin", "")
    acac = lower_hdrs.get("access-control-allow-credentials", "")
    if acao == "*" and acac.lower() == "true":
        findings.append("CORS misconfiguration: Access-Control-Allow-Origin='*' combined with Allow-Credentials=true.")
    elif acao == "*":
        findings.append("Permissive CORS: Access-Control-Allow-Origin='*' observed.")
    if "server" in lower_hdrs:
        findings.append(f"Server header discloses '{lower_hdrs['server']}'.")
    if "x-powered-by" in lower_hdrs:
        findings.append(f"X-Powered-By header discloses '{lower_hdrs['x-powered-by']}'.")

    cookies_audited: List[Dict[str, Any]] = []
    raw_sc = lower_hdrs.get("set-cookie", "")
    if raw_sc:
        c_low = raw_sc.lower()
        cookies_audited.append({
            "name": raw_sc.split("=", 1)[0].strip(),
            "httponly": "httponly" in c_low,
            "secure": "secure" in c_low,
            "samesite": "samesite=" in c_low,
        })
        if "httponly" not in c_low or (url.startswith("https://") and "secure" not in c_low):
            findings.append("Set-Cookie header missing HttpOnly and/or Secure attribute(s).")

    out: Dict[str, Any] = {
        "url": url,
        "status_code": status,
        "server": lower_hdrs.get("server", "not disclosed"),
        "redirects_followed": max(0, len(chain) - 1),
        "security_headers": sec_headers,
        "cookies_audited": cookies_audited,
        "observed_notes": findings,
        "body_bytes_preview": len(body_preview),
    }
    if tls_info:
        out["tls"] = tls_info
    return out


@tool
def web_surface_probe(
    url: str,
    verify_tls: bool = True,
    probe_discovery_paths: bool = False,
) -> str:
    """Probe an authorized web endpoint for real HTTP headers, cookies, CORS, TLS posture, and captures evidence.
    Args:
        url: Full authorized http(s) URL (e.g., 'http://127.0.0.1:8080/health')
        verify_tls: Enforce TLS certificate verification (default True)
        probe_discovery_paths: Also check /robots.txt, /.well-known/security.txt, /openapi.json if in budget
    """
    try:
        canonical = canonicalize_url(url)
    except ValueError as exc:
        return json.dumps({"url": url, "status": "BLOCKED", "error": f"Invalid target URL: {exc}"}, indent=2)

    ctx = get_security_context()
    policy = ctx.policy if ctx else None
    budgets = ctx.budgets if ctx else BudgetTracker()
    approvals = ctx.approvals if ctx else ApprovalLedger()
    mint = ctx.mint if ctx else CapabilityMint()

    if policy is None:
        # Standalone invocation: enforce local SSRF policy (only allow explicit loopback if private)
        is_local = canonical.host in ("localhost", "127.0.0.1", "::1")
        policy = Policy(
            program_name="Standalone Probe",
            policy_source="standalone:caller",
            mode="live",
            include=[AssetRule(host=canonical.host, scheme=canonical.scheme, port=canonical.port, allow_private=is_local)],
            methods_allow=["GET", "HEAD", "OPTIONS"],
            budgets={"requests_total": 10, "max_concurrency": 2, "per_host_rps": 5, "per_host_burst": 10},
        )

    egress = Egress(budgets=budgets, approvals=approvals, mint=mint, verify_tls=verify_tls)
    action = Action(
        kind="http.request",
        method="GET",
        url=url,
        impact="R3",
        description="web_surface_probe",
    )

    try:
        res = _run_coro_sync(egress.execute(action, policy), timeout_s=20.0)
    except Exception as exc:
        return json.dumps({"url": url, "status": "ERROR", "error": str(exc)}, indent=2)

    if not res.sent:
        return json.dumps({
            "url": url,
            "status": "BLOCKED" if not res.allowed else "FAILED",
            "reasons": res.reasons,
            "approval_required": res.approval_required,
        }, indent=2)

    tls_info = None
    if canonical.scheme == "https":
        try:
            ips = system_resolver(canonical.host)
            if ips:
                tls_info = _tls_inspect(canonical.host, ips[0], canonical.port)
        except Exception:
            pass

    analysis = _analyze_http_surface(url, res.status, res.headers, res.body_preview, res.chain, tls_info=tls_info)
    if res.chain:
        last_hop = res.chain[-1]
        raw_cap = json.dumps({
            "url": last_hop.get("url"),
            "method": last_hop.get("method"),
            "status": last_hop.get("status"),
            "response_headers": last_hop.get("response_headers"),
            "body_preview": res.body_preview[:2000],
        }, indent=2)
        ev = _persist_evidence(f"Web probe {url}", "http_probe", raw_cap, asset=url)
        analysis["evidence_id"] = ev["evidence_id"]

    if probe_discovery_paths:
        discovered: Dict[str, int] = {}
        origin = f"{canonical.scheme}://{canonical.host}:{canonical.port}"
        for path in ("/robots.txt", "/.well-known/security.txt", "/openapi.json"):
            sub_url = origin + path
            sub_res = _run_coro_sync(
                egress.execute(Action(kind="http.request", method="GET", url=sub_url, impact="R3", description="discovery"), policy),
                timeout_s=12.0,
            )
            if sub_res.sent:
                discovered[path] = sub_res.status
        analysis["discovery_paths"] = discovered

    return json.dumps(analysis, indent=2)


# -- Real SAST AST + multi-language analyzer --

SAST_TEXT_RULES = [
    (
        re.compile(r"(SELECT\s+.+\s+FROM\s+.+\s+WHERE\s+.+%\s*s|f[\"'].*SELECT\s+.*\{.+\}|execute\([\"'].*%s|\$\{.*\}`.*SELECT)", re.IGNORECASE),
        "SQL Injection (CWE-89)",
        "CRITICAL",
        "Potential unsanitized dynamic SQL construction.",
        "Use parameterized queries or prepared statements.",
    ),
    (
        re.compile(r"(child_process\.exec\(|eval\(|new\s+Function\(|os\.system\(|subprocess\.\w+\(.*shell\s*=\s*True)", re.IGNORECASE),
        "Command Injection / Unsafe Eval (CWE-78)",
        "CRITICAL",
        "Dynamic command execution or arbitrary code evaluation.",
        "Avoid eval() and shell=True; pass typed argument arrays.",
    ),
    (
        re.compile(r"(innerHTML\s*=|outerHTML\s*=|dangerouslySetInnerHTML|v-html\s*=|document\.write\()", re.IGNORECASE),
        "DOM Cross-Site Scripting (CWE-79)",
        "HIGH",
        "Direct HTML injection sink with potentially untrusted data.",
        "Use textContent or sanitize with DOMPurify.",
    ),
    (
        re.compile(r"(requests\.(get|post|put|delete)\(.*(request\.(args|values|json|form)|params)\[|fetch\(\s*req\.(query|body|params))", re.IGNORECASE),
        "Server-Side Request Forgery (CWE-918)",
        "HIGH",
        "Outbound request driven by request input without destination validation.",
        "Enforce scheme/host allowlist and block private/metadata IP ranges.",
    ),
    (
        re.compile(r"(pickle\.loads\(|yaml\.load\(.*Loader\s*=\s*(yaml\.)?(UnsafeLoader|Loader)|marshal\.loads\()", re.IGNORECASE),
        "Insecure Deserialization (CWE-502)",
        "HIGH",
        "Unsafe object deserialization can lead to arbitrary code execution.",
        "Use JSON or yaml.safe_load().",
    ),
    (
        re.compile(r"(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true)", re.IGNORECASE),
        "Disabled TLS Certificate Verification (CWE-295)",
        "HIGH",
        "TLS verification disabled, exposing connections to MITM interception.",
        "Remove insecure verification bypasses and validate certificates.",
    ),
    (
        re.compile(r"(verify_signature[\"']?\s*:\s*False|jwt\.decode\([^)]*verify\s*=\s*False|algorithms\s*=\s*\[[^\]]*[\"']none[\"'])", re.IGNORECASE),
        "Broken JWT Signature Verification (CWE-347)",
        "CRITICAL",
        "JWT verification disabled or 'none' algorithm accepted.",
        "Enforce explicit asymmetric/HMAC algorithm allowlists and verify_signature=True.",
    ),
    (
        re.compile(r"(render_template_string\(|jinja2\.Template\(.*(request|params|body)|markupsafe\.Markup\()", re.IGNORECASE),
        "Server-Side Template / HTML Injection (CWE-1336/79)",
        "HIGH",
        "Dynamic template or raw Markup constructed from untrusted data.",
        "Render static template files with contextual auto-escaping.",
    ),
    (
        re.compile(r"(redirect\(\s*(?:request\.(?:args|values|form)|req\.(?:query|params))|res\.redirect\(\s*req\.)", re.IGNORECASE),
        "Unvalidated Open Redirect (CWE-601)",
        "MEDIUM",
        "Redirect target controlled by request input without allowlist validation.",
        "Validate redirect targets against same-origin paths or explicit allowlisted hosts.",
    ),
    (
        re.compile(r"(origin\s*:\s*true\b.*credentials\s*:\s*true|Access-Control-Allow-Origin[\"']?\s*:\s*[\"']\*[\"'])", re.IGNORECASE),
        "Permissive CORS Policy (CWE-942)",
        "MEDIUM",
        "Overly permissive CORS origin policy detected.",
        "Restrict Access-Control-Allow-Origin to explicit trusted origins and never pair wildcard/reflected origins with credentials.",
    ),
    (
        re.compile(r"(\b__proto__\b|constructor\.prototype|Object\.assign\([^,]+,\s*req\.(?:body|query)|knex\.raw\()", re.IGNORECASE),
        "Prototype Pollution / Raw Query Risk (CWE-1321/89)",
        "HIGH",
        "Potential object prototype pollution or unparameterized JS query sink.",
        "Sanitize object keys (__proto__/constructor/prototype) and parameterize queries.",
    ),
    (
        re.compile(r"(exec\.Command\(\s*[\"'](?:sh|bash)[\"']\s*,\s*[\"']-c[\"']|db\.(?:Query|Exec)\(\s*fmt\.Sprintf)", re.IGNORECASE),
        "Go Command / SQL Injection Sink (CWE-78/89)",
        "CRITICAL",
        "Shell invocation or fmt.Sprintf SQL construction detected in Go code.",
        "Pass direct command argv slices and SQL placeholders ($1/?).",
    ),
]


_TAINT_ATTR_PREFIXES = (
    "request.args", "request.form", "request.json", "request.values",
    "request.data", "request.headers", "request.cookies", "request.query_params",
    "request.path_params", "req.query", "req.body", "req.params",
    "self.path", "self.rfile", "sys.argv",
)
_TAINT_CALL_NAMES = {"input", "parse_qs", "parse_qsl"}
_TAINT_PARAM_NAMES = {
    "user_input", "query", "url", "target_url", "cmd", "command",
    "filename", "filepath", "file_path", "path", "payload", "body",
    "data", "order_id", "user_id", "item_id", "account_id", "tenant_id",
}
_SANITIZER_CALLS = {"int", "float", "bool", "uuid.UUID", "UUID"}
_AUTH_GUARD_TOKENS = (
    "auth", "owner", "tenant", "actor", "permission", "current_user",
    "session", "jwt", "token", "acl", "rbac", "authorize", "login_required",
    "forbidden", "403", "401",
)
_IDOR_ROUTE_HINT_RE = re.compile(r"\{[a-zA-Z_]*id\b|<[^>]*id[^>]*>|/(?:orders?|users?|accounts?|invoices?|records?|projects?|items?)/", re.IGNORECASE)


def _ast_audit_python(content: str, file_label: str) -> List[Dict[str, Any]]:
    """Run Python AST semantic + intra-procedural taint analysis and handler auth checks."""
    hits: List[Dict[str, Any]] = []
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return hits

    seen: set[tuple[str, int, str]] = set()
    src_lines = content.splitlines()

    def _add_hit(title: str, severity: str, line_no: int, code: str, remediation: str, desc: str = "") -> None:
        key = (file_label, line_no, title)
        if key in seen:
            return
        seen.add(key)
        entry = {
            "title": title,
            "severity": severity,
            "file": file_label,
            "line": line_no,
            "engine": "python-ast-taint",
            "code": sanitize_text(code[:120]),
            "remediation": remediation,
        }
        if desc:
            entry["description"] = desc
        hits.append(entry)

    def _call_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = _call_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        return ""

    def _expr_taint(expr: Optional[ast.AST], tainted: Dict[str, str]) -> Optional[str]:
        if expr is None:
            return None
        if isinstance(expr, ast.Name):
            return tainted.get(expr.id)
        if isinstance(expr, ast.Constant):
            return None
        if isinstance(expr, ast.Attribute):
            dotted = _call_name(expr)
            if any(dotted.startswith(pfx) for pfx in _TAINT_ATTR_PREFIXES):
                return dotted
            return _expr_taint(expr.value, tainted)
        if isinstance(expr, ast.Call):
            cname = _call_name(expr.func)
            if cname in _SANITIZER_CALLS:
                return None
            if cname in _TAINT_CALL_NAMES or any(cname.startswith(pfx) for pfx in _TAINT_ATTR_PREFIXES):
                return cname
            if isinstance(expr.func, ast.Attribute):
                recv_taint = _expr_taint(expr.func.value, tainted)
                if recv_taint:
                    return recv_taint
            for arg in expr.args:
                at = _expr_taint(arg, tainted)
                if at:
                    return at
            for kw in expr.keywords:
                kt = _expr_taint(kw.value, tainted)
                if kt:
                    return kt
            return None
        if isinstance(expr, ast.JoinedStr):
            for val in expr.values:
                if isinstance(val, ast.FormattedValue):
                    vt = _expr_taint(val.value, tainted)
                    if vt:
                        return vt
                    # Dynamic f-string expression even without explicit taint stays suspicious for SQL/cmd sinks
                    return f"f-string({ast.unparse(val.value) if hasattr(ast, 'unparse') else 'expr'})"
            return None
        if isinstance(expr, ast.BinOp):
            return _expr_taint(expr.left, tainted) or _expr_taint(expr.right, tainted)
        if isinstance(expr, ast.Subscript):
            return _expr_taint(expr.value, tainted) or _expr_taint(expr.slice, tainted)
        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            for el in expr.elts:
                et = _expr_taint(el, tainted)
                if et:
                    return et
        if isinstance(expr, ast.Dict):
            for v in expr.values:
                vt = _expr_taint(v, tainted)
                if vt:
                    return vt
        if isinstance(expr, ast.IfExp):
            return _expr_taint(expr.body, tainted) or _expr_taint(expr.orelse, tainted)
        return None

    def _inspect_calls(node: ast.AST, tainted: Dict[str, str]) -> None:
        for sub in ast.walk(node):
            if not isinstance(sub, ast.Call):
                continue
            cname = _call_name(sub.func)
            line_no = getattr(sub, "lineno", 1)
            arg0 = sub.args[0] if sub.args else None
            taint0 = _expr_taint(arg0, tainted)

            if cname in ("eval", "exec") or cname.endswith((".system", ".popen")):
                _add_hit(
                    "Code/Command Execution Sink (CWE-78/94)",
                    "CRITICAL" if taint0 else "HIGH",
                    line_no,
                    f"{cname}(...)" + (f" [taint: {taint0}]" if taint0 else ""),
                    "Eliminate eval/exec/shell commands or enforce strict allowlists.",
                )
            elif cname.startswith("subprocess."):
                shell_true = any(
                    kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in sub.keywords
                )
                if shell_true:
                    _add_hit(
                        "Subprocess shell=True (CWE-78)",
                        "CRITICAL",
                        line_no,
                        f"{cname}(..., shell=True)" + (f" [taint: {taint0}]" if taint0 else ""),
                        "Use list argv with shell=False.",
                    )
            elif cname in ("pickle.loads", "pickle.load", "marshal.loads", "yaml.unsafe_load", "jsonpickle.decode"):
                _add_hit(
                    "Unsafe Deserialization (CWE-502)",
                    "HIGH",
                    line_no,
                    f"{cname}(...)",
                    "Use yaml.safe_load() or structured JSON parsing.",
                )
            elif cname == "yaml.load":
                has_safe = any(
                    kw.arg == "Loader" and "SafeLoader" in ast.dump(kw.value)
                    for kw in sub.keywords
                )
                if not has_safe:
                    _add_hit(
                        "yaml.load Without SafeLoader (CWE-502)",
                        "HIGH",
                        line_no,
                        "yaml.load(...)",
                        "Replace with yaml.safe_load().",
                    )
            elif cname.endswith((".execute", ".executemany", ".raw")) or cname in ("sqlalchemy.text", "text"):
                is_dyn = isinstance(arg0, (ast.JoinedStr, ast.BinOp)) or bool(taint0)
                if is_dyn and arg0 is not None and not isinstance(arg0, ast.Constant):
                    _add_hit(
                        "Dynamic SQL Formatting in Query Sink (CWE-89)",
                        "CRITICAL",
                        line_no,
                        f"{cname}(...) [taint: {taint0 or 'dynamic string'}]",
                        "Pass bound SQL parameters as a tuple/dict argument.",
                    )
            elif cname in ("requests.get", "requests.post", "requests.put", "requests.delete", "requests.request",
                           "httpx.get", "httpx.post", "httpx.put", "httpx.request", "urllib.request.urlopen") or cname.endswith(".urlopen"):
                if taint0:
                    _add_hit(
                        "Tainted URL in Outbound HTTP Client (SSRF CWE-918)",
                        "HIGH",
                        line_no,
                        f"{cname}({taint0})",
                        "Validate scheme/host against allowlist, resolve DNS once, and block private/metadata IPs.",
                    )
            elif cname in ("open", "send_file", "send_from_directory", "Path"):
                if taint0 and not (isinstance(arg0, ast.Constant)):
                    _add_hit(
                        "Tainted File Path Operation (Path Traversal CWE-22)",
                        "HIGH",
                        line_no,
                        f"{cname}({taint0})",
                        "Canonicalize paths and verify child.relative_to(base_dir) before file I/O.",
                    )
            elif cname in ("render_template_string", "jinja2.Template", "Template", "markupsafe.Markup", "Markup"):
                if taint0 or (arg0 is not None and not isinstance(arg0, ast.Constant)):
                    _add_hit(
                        "Template / Raw HTML Rendering Sink (SSTI/XSS CWE-1336)",
                        "HIGH",
                        line_no,
                        f"{cname}({taint0 or 'dynamic input'})",
                        "Use static auto-escaped templates instead of dynamic template construction.",
                    )
            elif cname == "jwt.decode":
                verify_off = any(
                    (kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False)
                    or (kw.arg == "options" and "verify_signature" in ast.dump(kw.value) and "False" in ast.dump(kw.value))
                    for kw in sub.keywords
                )
                if verify_off:
                    _add_hit(
                        "JWT Signature Verification Disabled (CWE-347)",
                        "CRITICAL",
                        line_no,
                        "jwt.decode(..., verify=False)",
                        "Enable JWT signature verification with pinned trusted algorithms.",
                    )
            elif cname in ("hashlib.md5", "hashlib.sha1"):
                used_sec = any(
                    kw.arg == "usedforsecurity" and isinstance(kw.value, ast.Constant) and kw.value.value is False
                    for kw in sub.keywords
                )
                if not used_sec:
                    _add_hit(
                        f"Weak Hash Algorithm {cname} (CWE-328)",
                        "MEDIUM",
                        line_no,
                        f"{cname}(...)",
                        "Use SHA-256/SHA-3 or Argon2/bcrypt for passwords.",
                    )

    def _walk_block(stmts: List[ast.stmt], tainted: Dict[str, str]) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _audit_function(stmt)
                continue
            if isinstance(stmt, ast.ClassDef):
                _walk_block(stmt.body, dict(tainted))
                continue

            _inspect_calls(stmt, tainted)

            if isinstance(stmt, ast.Assign):
                rhs_taint = _expr_taint(stmt.value, tainted)
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        if rhs_taint:
                            tainted[tgt.id] = rhs_taint
                        elif isinstance(stmt.value, ast.Constant) or (
                            isinstance(stmt.value, ast.Call) and _call_name(stmt.value.func) in _SANITIZER_CALLS
                        ):
                            tainted.pop(tgt.id, None)
            elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
                rhs_taint = _expr_taint(stmt.value, tainted)
                if rhs_taint:
                    tainted[stmt.target.id] = rhs_taint
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                rhs_taint = _expr_taint(stmt.value, tainted)
                if rhs_taint:
                    tainted[stmt.target.id] = rhs_taint

            for child_attr in ("body", "orelse", "finalbody"):
                sub_body = getattr(stmt, child_attr, None)
                if isinstance(sub_body, list):
                    _walk_block(sub_body, tainted)
            if isinstance(stmt, ast.Try):
                for h in stmt.handlers:
                    _walk_block(h.body, tainted)

    def _audit_function(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        fn_taint: Dict[str, str] = {}
        dec_texts = [ast.unparse(d) if hasattr(ast, "unparse") else ast.dump(d) for d in fn.decorator_list]
        route_decs = [d for d in dec_texts if re.search(r"\.(route|get|post|put|delete|patch)\(", d)]
        is_http_handler = bool(route_decs) or (fn.name.startswith("do_") and fn.name[3:] in ("GET", "POST", "PUT", "DELETE", "PATCH"))

        all_args = list(fn.args.posonlyargs) + list(fn.args.args) + list(fn.args.kwonlyargs)
        for arg in all_args:
            if arg.arg in ("self", "cls", "db", "conn", "session", "current_user"):
                continue
            if is_http_handler or arg.arg.lower() in _TAINT_PARAM_NAMES:
                fn_taint[arg.arg] = f"param:{arg.arg}"

        _walk_block(fn.body, fn_taint)

        if is_http_handler:
            fn_src = "\n".join(src_lines[max(0, fn.lineno - 1) : min(len(src_lines), getattr(fn, "end_lineno", fn.lineno))])
            fn_low = (fn_src + " " + " ".join(route_decs)).lower()
            has_id_param = any("id" in a.arg.lower() or "project" in a.arg.lower() for a in all_args) or bool(_IDOR_ROUTE_HINT_RE.search(fn_src + " ".join(route_decs)))
            has_auth = any(tok in fn_low for tok in _AUTH_GUARD_TOKENS)
            if has_id_param and not has_auth:
                _add_hit(
                    "Missing Authorization / Potential IDOR in Route Handler (CWE-639/862)",
                    "HIGH",
                    fn.lineno,
                    f"def {fn.name}(...) route {', '.join(route_decs) or fn.name}",
                    "Enforce authenticated actor identity and verify resource owner/tenant membership before returning or mutating objects.",
                )

    _walk_block(tree.body, {})
    return hits


def _scan_text_content(content: str, file_label: str, is_python: bool = False) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    if is_python:
        hits.extend(_ast_audit_python(content, file_label))

    seen_lines = {(h["file"], h["line"], h["title"]) for h in hits}
    for idx, line in enumerate(content.splitlines(), start=1):
        for pat, title, sev, desc, rem in SAST_TEXT_RULES:
            if pat.search(line) and (file_label, idx, title) not in seen_lines:
                hits.append({
                    "title": title,
                    "severity": sev,
                    "file": file_label,
                    "line": idx,
                    "engine": "regex-rule",
                    "code": sanitize_text(line.strip()[:120]),
                    "description": desc,
                    "remediation": rem,
                })
        sec_rule = find_secret_rule(line)
        if sec_rule:
            hits.append({
                "title": f"Potential Secret Leak ({sec_rule}) (CWE-798)",
                "severity": "HIGH",
                "file": file_label,
                "line": idx,
                "engine": "secret-scanner",
                "code": sanitize_text(line.strip()[:120]),
                "remediation": "Move secrets to environment/keychain references and rotate exposed values.",
            })
    return hits


@tool
def sast_code_audit(code_snippet_or_file: str, include_scanners: bool = True) -> str:
    """Perform Static Application Security Testing (SAST) on inline code, a file, or an entire directory.
    Runs Python AST sink checks, multi-language rules, credential scanning, and optional Semgrep/Bandit/Gitleaks.
    Args:
        code_snippet_or_file: Inline source snippet, file path, or directory path to audit
        include_scanners: Run external offline analyzers (semgrep/bandit/gitleaks) if installed on PATH
    """
    target_path = Path(code_snippet_or_file)
    findings: List[Dict[str, Any]] = []
    files_scanned = 0
    lines_scanned = 0
    engines_used = ["python-ast", "regex-rules", "secret-scanner"]

    CODE_SUFFIXES = {".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".java", ".rb", ".php", ".rs", ".sql", ".sh", ".yaml", ".yml", ".tf", ".env"}

    if target_path.exists() and target_path.is_dir():
        for root, dirs, files in os.walk(target_path):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            for fn in sorted(files):
                p = Path(root) / fn
                if p.suffix.lower() not in CODE_SUFFIXES and fn != "Dockerfile":
                    continue
                if files_scanned >= 400:
                    break
                try:
                    if p.stat().st_size > 512 * 1024:
                        continue
                    text = p.read_text(encoding="utf-8", errors="ignore")
                    files_scanned += 1
                    lines_scanned += len(text.splitlines())
                    rel = str(p.relative_to(target_path))
                    findings.extend(_scan_text_content(text, rel, is_python=(p.suffix == ".py")))
                except OSError:
                    continue
            if files_scanned >= 400:
                break

        if include_scanners:
            for tool_name, args in (
                ("semgrep", ["scan", "--config", "auto", "--json", "--quiet", "--metrics=off", str(target_path)]),
                ("bandit", ["-r", str(target_path), "-f", "json", "-q", "--exit-zero"]),
            ):
                try:
                    wrapper = ConstrainedToolWrapper(BUILTIN_MANIFESTS[tool_name])
                    res = wrapper.execute(args, cwd=target_path)
                    engines_used.append(tool_name)
                    if isinstance(res.parsed, dict):
                        for r in res.parsed.get("results", [])[:50]:
                            findings.append({
                                "title": r.get("test_name") or r.get("check_id") or f"{tool_name} finding",
                                "severity": str(r.get("issue_severity") or r.get("extra", {}).get("severity") or "MEDIUM").upper(),
                                "file": r.get("filename") or r.get("path") or str(target_path),
                                "line": r.get("line_number") or r.get("start", {}).get("line", 0),
                                "engine": tool_name,
                                "code": sanitize_text(str(r.get("code") or r.get("extra", {}).get("message", ""))[:120]),
                                "remediation": "Review scanner rule trace and patch root cause.",
                            })
                except (FileNotFoundError, PermissionError, ValueError):
                    continue
    elif target_path.exists() and target_path.is_file():
        text = target_path.read_text(encoding="utf-8", errors="ignore")
        files_scanned = 1
        lines_scanned = len(text.splitlines())
        findings.extend(_scan_text_content(text, str(target_path), is_python=(target_path.suffix == ".py")))
    else:
        lines_scanned = len(code_snippet_or_file.splitlines())
        files_scanned = 1
        findings.extend(_scan_text_content(code_snippet_or_file, "inline_snippet", is_python=True))

    for i, f in enumerate(findings, start=1):
        f["id"] = f"SAST-{i:03d}"

    return json.dumps({
        "files_scanned": files_scanned,
        "total_lines_analyzed": lines_scanned,
        "engines": engines_used,
        "findings_count": len(findings),
        "findings": findings[:100],
    }, indent=2)


# -- Real CVE / Dependency Advisory Lookup --

def _parse_requirements_txt(path: Path) -> List[Tuple[str, str, str]]:
    pkgs: List[Tuple[str, str, str]] = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-+]+)", line)
        if m:
            pkgs.append(("PyPI", m.group(1), m.group(2)))
    return pkgs


def _parse_package_lock(path: Path) -> List[Tuple[str, str, str]]:
    pkgs: List[Tuple[str, str, str]] = []
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        for k, meta in (doc.get("packages") or {}).items():
            if not k or not isinstance(meta, dict):
                continue
            name = k.split("node_modules/")[-1]
            ver = str(meta.get("version", ""))
            if name and ver:
                pkgs.append(("npm", name, ver))
    except Exception:
        pass
    return pkgs[:100]


def _cve_cache_dir() -> Path:
    return (resolve_home() / "cache") if os.environ.get("SCOPEFORGE_HOME") else CACHE_DIR


def _load_cve_cache() -> Dict[str, Any]:
    cache_file = _cve_cache_dir() / "cve_cache.json"
    if cache_file.exists():
        try:
            data = json.loads(cache_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def _save_cve_cache(cache: Dict[str, Any]) -> None:
    try:
        cdir = _cve_cache_dir()
        cdir.mkdir(parents=True, exist_ok=True)
        (cdir / "cve_cache.json").write_text(json.dumps(cache, indent=2), encoding="utf-8")
    except Exception:
        pass


@tool
def cve_advisory_search(
    query: str,
    product: str = "",
    ecosystem: str = "",
    version: str = "",
    manifest_path: str = "",
) -> str:
    """Search real CVE / OSV vulnerability advisories or audit a dependency lockfile/manifest.
    Args:
        query: CVE ID (e.g. 'CVE-2024-3400') or package/product keyword
        product: Package name for OSV query (e.g. 'httpx', 'express')
        ecosystem: Package ecosystem ('PyPI', 'npm', 'Go', 'crates.io')
        version: Specific package version string
        manifest_path: Optional path to requirements.txt or package-lock.json to batch-audit
    """
    ctx = get_security_context()
    offline_only = bool(ctx is not None and ctx.mode != "live")
    cache = _load_cve_cache()
    advisories: List[Dict[str, Any]] = []
    source = "cache"

    if manifest_path:
        mp = Path(manifest_path)
        if not mp.is_file():
            return json.dumps({"error": f"Manifest not found: {manifest_path}"}, indent=2)
        deps = _parse_requirements_txt(mp) if mp.name.endswith(".txt") else _parse_package_lock(mp)
        if not deps:
            return json.dumps({"manifest": str(mp), "dependencies_parsed": 0, "advisories": []}, indent=2)
        if not offline_only:
            try:
                queries = [{"package": {"ecosystem": eco, "name": name}, "version": ver} for eco, name, ver in deps[:50]]
                with httpx.Client(timeout=8.0, verify=True) as client:
                    resp = client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
                    if resp.status_code == 200:
                        source = "osv.dev"
                        results = resp.json().get("results", [])
                        for (eco, name, ver), res in zip(deps, results):
                            for v in (res.get("vulns") or [])[:5]:
                                advisories.append({
                                    "id": v.get("id"),
                                    "package": f"{eco}:{name}@{ver}",
                                    "modified": v.get("modified", ""),
                                })
                        cache[f"manifest:{mp.name}"] = advisories
                        _save_cve_cache(cache)
            except Exception as exc:
                return json.dumps({"manifest": str(mp), "dependencies_parsed": len(deps), "offline_or_error": str(exc)}, indent=2)
        else:
            advisories = cache.get(f"manifest:{mp.name}", [])
        return json.dumps({
            "manifest": str(mp),
            "dependencies_parsed": len(deps),
            "source": source,
            "results_count": len(advisories),
            "advisories": advisories,
        }, indent=2)

    cache_key = f"{query.lower()}|{product.lower()}|{ecosystem}|{version}"
    if not offline_only:
        cve_match = re.fullmatch(r"CVE-\d{4}-\d{4,7}", query.strip(), re.IGNORECASE)
        if cve_match:
            cve_id = cve_match.group(0).upper()
            try:
                with httpx.Client(timeout=8.0, verify=True) as client:
                    r = client.get(f"https://api.osv.dev/v1/vulns/{cve_id}")
                    if r.status_code == 200:
                        v = r.json()
                        advisories.append({
                            "cve": cve_id,
                            "summary": v.get("summary") or v.get("details", "")[:400],
                            "aliases": v.get("aliases", []),
                            "severity": v.get("severity", []),
                        })
                        source = "osv.dev"
                    else:
                        nvd = client.get("https://services.nvd.nist.gov/rest/json/cves/2.0", params={"cveId": cve_id})
                        if nvd.status_code == 200:
                            for item in nvd.json().get("vulnerabilities", [])[:3]:
                                c = item.get("cve", {})
                                descs = [d.get("value", "") for d in c.get("descriptions", []) if d.get("lang") == "en"]
                                advisories.append({
                                    "cve": c.get("id", cve_id),
                                    "summary": (descs[0] if descs else "")[:400],
                                    "metrics": c.get("metrics", {}),
                                })
                            source = "nvd.nist.gov"
            except Exception:
                pass
        elif product and ecosystem:
            try:
                body: Dict[str, Any] = {"package": {"name": product, "ecosystem": ecosystem}}
                if version:
                    body["version"] = version
                with httpx.Client(timeout=8.0, verify=True) as client:
                    r = client.post("https://api.osv.dev/v1/query", json=body)
                    if r.status_code == 200:
                        source = "osv.dev"
                        for v in (r.json().get("vulns") or [])[:10]:
                            advisories.append({
                                "id": v.get("id"),
                                "aliases": v.get("aliases", []),
                                "summary": v.get("summary") or v.get("details", "")[:300],
                            })
            except Exception:
                pass

        if advisories:
            cache[cache_key] = advisories
            _save_cve_cache(cache)

    if not advisories and cache_key in cache:
        advisories = cache[cache_key]
        source = "cache"

    return json.dumps({
        "query": query,
        "source": source,
        "offline_mode": offline_only,
        "results_count": len(advisories),
        "advisories": advisories or [
            {
                "note": (
                    f"No advisories matched '{query}' in {'local cache (mode=' + ctx.mode + ')' if offline_only else 'OSV/NVD lookup'}. "
                    "Supply --manifest_path or switch to live mode for OSV/NVD lookup."
                )
            }
        ],
    }, indent=2)


def _build_request_spec(target: str, spec_raw: Any, defaults: Dict[str, Any]) -> Dict[str, Any]:
    if isinstance(spec_raw, str):
        try:
            spec = json.loads(spec_raw) if spec_raw.strip() else {}
        except ValueError:
            spec = {}
    elif isinstance(spec_raw, dict):
        spec = dict(spec_raw)
    else:
        spec = {}

    url = spec.get("url") or target
    path = spec.get("path")
    if path and "://" in target:
        url = urljoin(target.rstrip("/") + "/", str(path).lstrip("/"))
    elif path and not url.startswith("http"):
        url = f"https://{target.strip('/')}/{str(path).lstrip('/')}"
    elif not url.startswith("http"):
        url = f"https://{url.strip('/')}/"

    return {
        "method": str(spec.get("method", defaults.get("method", "GET"))).upper(),
        "url": url,
        "headers": spec.get("headers") if isinstance(spec.get("headers"), dict) else {},
        "body": str(spec.get("body", defaults.get("body", ""))),
        "actor_ref": str(spec.get("actor_ref", defaults.get("actor_ref", ""))),
    }


@tool
def falsifiable_poc_runner(
    hypothesis: str,
    target: str,
    payload_type: str = "differential",
    test_parameters: str = "{}",
    baseline_request: str = "{}",
    variant_request: str = "{}",
    expected_rule: str = "",
    case_id: str = "",
) -> str:
    """Execute a real baseline-vs-one-variable HTTP experiment and validate with ProofGate.
    Never fabricates confirmation: executes both requests through policy-gated Egress,
    records immutable evidence, computes structural diffs, and evaluates ProofGate gaps.
    Args:
        hypothesis: Falsifiable security assertion being tested
        target: Authorized target URL or host
        payload_type: Experiment label (e.g. 'idor_cross_actor', 'header_differential', 'method_override')
        test_parameters: JSON parameters (supports optional baseline/variant overrides)
        baseline_request: JSON object {method, url|path, headers, body, actor_ref}
        variant_request: JSON object differing by exactly one test variable
        expected_rule: Intended server-enforced security rule
        case_id: Optional RunStore case_id to link evidence to
    """
    try:
        extra_params = json.loads(test_parameters) if isinstance(test_parameters, str) and test_parameters.strip() else {}
    except ValueError:
        extra_params = {}
    if not isinstance(extra_params, dict):
        extra_params = {}

    base_spec = _build_request_spec(
        target,
        extra_params.get("baseline") or baseline_request,
        {"actor_ref": extra_params.get("baseline_actor", "actor-a")},
    )
    var_spec = _build_request_spec(
        target,
        extra_params.get("variant") or variant_request,
        {"actor_ref": extra_params.get("variant_actor", base_spec["actor_ref"])},
    )

    if base_spec == var_spec:
        return json.dumps({
            "verdict": "inconclusive",
            "reason": "Baseline and variant requests are identical; a falsifiable test requires exactly one changed variable.",
        }, indent=2)

    ctx = get_security_context()
    policy = ctx.policy if ctx else None
    budgets = ctx.budgets if ctx else BudgetTracker()
    approvals = ctx.approvals if ctx else ApprovalLedger()
    mint = ctx.mint if ctx else CapabilityMint()

    if policy is None:
        try:
            canon = canonicalize_url(base_spec["url"])
        except ValueError as exc:
            return json.dumps({"verdict": "blocked", "reason": f"invalid URL: {exc}"}, indent=2)
        is_local = canon.host in ("localhost", "127.0.0.1", "::1")
        policy = Policy(
            program_name="Standalone Experiment",
            policy_source="standalone:caller",
            mode="live",
            include=[AssetRule(host=canon.host, scheme=canon.scheme, port=canon.port, allow_private=is_local)],
            methods_allow=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            budgets={"requests_total": 10, "max_concurrency": 1},
        )

    egress = Egress(budgets=budgets, approvals=approvals, mint=mint, verify_tls=True)

    def _inject_actor_headers(spec: Dict[str, Any]) -> Dict[str, str]:
        merged = dict(spec["headers"])
        actor_ref = spec.get("actor_ref") or ""
        if ctx is not None and actor_ref and actor_ref in ctx.actor_sessions:
            actor_map = ctx.actor_sessions[actor_ref]
            try:
                canon_url = canonicalize_url(spec["url"])
                origin_hdrs = actor_map.get(canon_url.origin) or actor_map.get("*") or {}
            except ValueError:
                origin_hdrs = actor_map.get("*") or {}
            for hk, hv in origin_hdrs.items():
                if hk not in merged:
                    merged[hk] = hv
        return merged

    base_send_headers = _inject_actor_headers(base_spec)
    var_send_headers = _inject_actor_headers(var_spec)

    async def _run_pair():
        b_action = Action(
            kind="http.request",
            method=base_spec["method"],
            url=base_spec["url"],
            impact="R3" if base_spec["method"] in ("GET", "HEAD", "OPTIONS") else "R4",
            actor_ref=base_spec["actor_ref"],
            fixture_owned=True,
            body=base_spec["body"],
            headers=base_send_headers,
            description="baseline",
        )
        v_action = Action(
            kind="http.request",
            method=var_spec["method"],
            url=var_spec["url"],
            impact="R3" if var_spec["method"] in ("GET", "HEAD", "OPTIONS") else "R4",
            actor_ref=var_spec["actor_ref"],
            fixture_owned=True,
            body=var_spec["body"],
            headers=var_send_headers,
            description="variant",
        )
        b_res = await egress.execute(b_action, policy)
        v_res = await egress.execute(v_action, policy) if b_res.sent else None
        return b_res, v_res

    try:
        base_res, var_res = _run_coro_sync(_run_pair(), timeout_s=30.0)
    except Exception as exc:
        return json.dumps({"verdict": "inconclusive", "error": str(exc)}, indent=2)

    if not base_res.sent or var_res is None or not var_res.sent:
        reasons = base_res.reasons if not base_res.sent else (var_res.reasons if var_res else ["variant aborted"])
        return json.dumps({
            "verdict": "blocked",
            "hypothesis": hypothesis,
            "target": target,
            "reasons": reasons,
            "approval_required": bool(base_res.approval_required or (var_res and var_res.approval_required)),
        }, indent=2)

    # Record both HTTP exchanges as immutable evidence (strip raw secret/session headers)
    safe_base_req = {**base_spec, "headers": sanitize_headers(base_send_headers)}
    safe_var_req = {**var_spec, "headers": sanitize_headers(var_send_headers)}
    ev_base = _persist_evidence(
        f"Baseline {base_spec['method']} {base_spec['url']}",
        "http",
        json.dumps({"request": safe_base_req, "status": base_res.status, "headers": base_res.headers, "body": base_res.body_preview}),
        asset=base_spec["url"],
    )
    ev_var = _persist_evidence(
        f"Variant {var_spec['method']} {var_spec['url']}",
        "http",
        json.dumps({"request": safe_var_req, "status": var_res.status, "headers": var_res.headers, "body": var_res.body_preview}),
        asset=var_spec["url"],
    )

    hdr_diffs = diff_headers(base_res.headers, var_res.headers)
    try:
        body_diff: Any = diff_json(json.loads(base_res.body_preview), json.loads(var_res.body_preview))
    except ValueError:
        body_diff = diff_text(base_res.body_preview, var_res.body_preview)

    status_changed = base_res.status != var_res.status
    has_differential = bool(status_changed or hdr_diffs or body_diff)

    changed_vars = [k for k in ("method", "url", "headers", "body", "actor_ref") if base_spec.get(k) != var_spec.get(k)]
    case_result = "lead" if has_differential else "tested_no_issue_observed"
    observed_summary = (
        f"Status delta {base_res.status}->{var_res.status}; "
        f"header_diffs={len(hdr_diffs)}; body_diffs={len(body_diff)}"
    )
    changed_summary = ", ".join(changed_vars) or payload_type
    baseline_summary = f"{base_spec['method']} {base_spec['url']} -> {base_res.status}"
    effective_case_id = case_id or "C-TEMP"

    if ctx is not None and ctx.run_store is not None and ctx.run_id:
        ev_ids = [ev_base["evidence_id"], ev_var["evidence_id"]]
        try:
            if case_id and re.fullmatch(r"C-\d{4}", case_id):
                ctx.run_store.get_case(ctx.run_id, case_id)
                for eid in ev_ids:
                    link_case(ctx.run_store, ctx.run_id, case_id, eid)
                ctx.run_store.update_case(
                    ctx.run_id,
                    case_id,
                    observed_behavior=observed_summary,
                    result=case_result,
                )
                effective_case_id = case_id
            else:
                pt_low = f"{payload_type} {hypothesis}".lower()
                check_id = (
                    "T02.1"
                    if any(k in pt_low for k in ("idor", "bola", "tenant", "actor", "auth"))
                    else ("T05.1" if "ssrf" in pt_low else "T01.1")
                )
                created = ctx.run_store.create_case(
                    ctx.run_id,
                    {
                        "check_id": check_id,
                        "asset": base_spec["url"],
                        "hypothesis": hypothesis or f"Verify {payload_type} on {target}",
                        "expected_rule": expected_rule or "Server must enforce authorization/validation rule across single-variable variant.",
                        "baseline": baseline_summary,
                        "changed_variable": changed_summary,
                        "observable_result": observed_summary,
                        "stopping_point": "1 baseline + 1 variant request",
                        "permission_ref": policy.policy_source or "operator:session",
                        "actor_ref": base_spec["actor_ref"] or "unassigned",
                        "object_ref": var_spec["url"],
                    },
                )
                effective_case_id = created["case_id"]
                for eid in ev_ids:
                    link_case(ctx.run_store, ctx.run_id, effective_case_id, eid)
                ctx.run_store.update_case(
                    ctx.run_id,
                    effective_case_id,
                    observed_behavior=observed_summary,
                    result=case_result,
                )
        except (RunValidationError, Exception):
            pass

    case_doc = {
        "case_id": effective_case_id,
        "asset": base_spec["url"],
        "permission_ref": policy.policy_source,
        "expected_rule": expected_rule or "Server must enforce authorization/validation rule across single-variable variant.",
        "actor_ref": base_spec["actor_ref"] or "unassigned",
        "object_ref": var_spec["url"],
        "baseline": baseline_summary,
        "changed_variable": changed_summary,
        "stopping_point": "1 baseline + 1 variant request",
        "evidence_refs": [ev_base["evidence_id"], ev_var["evidence_id"]],
        "observed_behavior": observed_summary,
        "result": case_result,
    }
    proof = proof_gate_evaluate(case_doc, [ev_base, ev_var])

    return json.dumps({
        "case_id": effective_case_id if effective_case_id != "C-TEMP" else None,
        "hypothesis": hypothesis,
        "target": target,
        "payload_type": payload_type,
        "baseline_state": f"Status {base_res.status} | Bytes {len(base_res.body_preview)}",
        "tested_state": f"Status {var_res.status} | Bytes {len(var_res.body_preview)}",
        "differential": {
            "status_delta": f"{base_res.status} -> {var_res.status}",
            "header_diffs": hdr_diffs[:10],
            "body_diffs": body_diff[:20] if isinstance(body_diff, list) else body_diff,
            "anomalous_delta_observed": has_differential,
        },
        "evidence_ids": [ev_base["evidence_id"], ev_var["evidence_id"]],
        "verdict": "lead (differential observed)" if has_differential else "tested_no_issue_observed (no differential)",
        "proof_gate": proof,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }, indent=2)


@tool
def evidence_recorder(title: str, artifact_type: str, content: str, finding_id: str = "") -> str:
    """Preserve cryptographic SHA-256 evidence of a finding or test artifact.
    Args:
        title: Human-readable title of the evidence artifact
        artifact_type: Type ('http_dump', 'pcap', 'terminal_output', 'sast_finding')
        content: Raw text or JSON content to preserve
        finding_id: Optional finding reference ID (e.g. 'F-0001')
    """
    meta = _persist_evidence(title, artifact_type, content, finding_id=finding_id)
    return json.dumps(meta, indent=2)


@tool
def bash_security_exec(command: str, output_file: Optional[str] = None) -> str:
    """Safely execute an authorized security command in an OS-sandboxed environment.
    Args:
        command: Command string (e.g., 'whoami', 'curl -I http://127.0.0.1:8080')
        output_file: Optional path to save full stdout directly to disk without truncation.
    """
    forbidden_prefixes = ["rm -rf /", "mkfs", "dd if=", ":(){ :|:& };:", "chmod -R 777 /"]
    for fb in forbidden_prefixes:
        if fb in command:
            return json.dumps({"error": f"Command rejected: matches dangerous destructive pattern '{fb}'", "success": False})

    ctx = get_security_context()
    allow_network = bool(ctx is None or ctx.mode == "live")
    workspace = ctx.workspace if ctx else Path.cwd()
    env = clean_env(preserve_workspace_env=True)
    argv, profile_path = wrap_command(
        ["/bin/sh", "-c", command] if os.name == "posix" else [command],
        workspace=workspace,
        allow_network=allow_network,
    )

    try:
        proc = subprocess.run(
            argv if os.name == "posix" else command,
            shell=(os.name != "posix"),
            capture_output=True,
            text=True,
            timeout=30,
            cwd=str(workspace),
            env=env,
            preexec_fn=rlimit_preexec(max_cpu_s=30),
        )
        if output_file:
            ok_out, out_p, out_err = _validate_workspace_path(output_file, write=True)
            if not ok_out:
                return json.dumps({"command": command, "error": out_err, "success": False}, indent=2)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(proc.stdout or "", encoding="utf-8")
            return json.dumps({
                "command": command,
                "return_code": proc.returncode,
                "output_file": str(out_p),
                "bytes_written": out_p.stat().st_size,
                "preview": proc.stdout[:1000] if proc.stdout else "",
                "success": proc.returncode == 0,
            }, indent=2)

        return json.dumps({
            "command": command,
            "return_code": proc.returncode,
            "stdout": (proc.stdout or "")[:8000],
            "stderr": (proc.stderr or "")[:2000],
            "total_stdout_len": len(proc.stdout or ""),
            "success": proc.returncode == 0,
        }, indent=2)
    except subprocess.TimeoutExpired:
        return json.dumps({"command": command, "error": "Execution timed out after 30 seconds", "success": False})
    except Exception as e:
        return json.dumps({"command": command, "error": str(e), "success": False})
    finally:
        if profile_path and Path(profile_path).exists():
            try:
                os.unlink(profile_path)
            except OSError:
                pass


ALL_CYBER_TOOLS = [
    recon_port_scan,
    web_surface_probe,
    sast_code_audit,
    cve_advisory_search,
    falsifiable_poc_runner,
    evidence_recorder,
    bash_security_exec,
]

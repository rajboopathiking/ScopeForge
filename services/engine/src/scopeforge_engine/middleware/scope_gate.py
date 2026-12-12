"""ScopeGate Middleware: Fail-closed target boundaries wired to the deterministic policy kernel."""
from __future__ import annotations

import ipaddress
import re
import shlex
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from ..policy import (
    Action,
    ApprovalLedger,
    AssetRule,
    BudgetTracker,
    Policy,
    canonicalize_url,
    check_addresses,
    decide,
    decide_asset,
    is_loopback_literal,
    system_resolver,
)
from .base import BaseMiddleware

# Tools that perform live external network contact against targets.
LIVE_NETWORK_TOOLS: Set[str] = {
    "recon_port_scan",
    "web_surface_probe",
    "falsifiable_poc_runner",
    "bash_security_exec",
    "capture_screenshot",
}

# Passive/external lookup tools disabled in zero-egress modes unless cached/local.
EXTERNAL_LOOKUP_TOOLS: Set[str] = {
    "google_web_search",
}

# Commands whose arguments imply network contact when passed through bash_cli / bash_security_exec.
NETWORK_BINARIES: Set[str] = {
    "curl", "wget", "http", "https", "httpx", "nc", "ncat", "netcat", "socat",
    "nmap", "naabu", "masscan", "nuclei", "sqlmap", "ffuf", "gobuster",
    "feroxbuster", "nikto", "dirb", "ping", "ping6", "traceroute", "tracepath",
    "dig", "nslookup", "host", "whois", "ssh", "scp", "sftp", "rsync", "telnet",
    "ftp", "tftp", "openssl", "subfinder", "amass", "katana", "dalfox",
}

DYNAMIC_NET_CODE_RE = re.compile(
    r"(/dev/(?:tcp|udp)/|\b(?:urllib|httpx|requests|aiohttp|socket|http\.client|"
    r"fetch\(|axios|XMLHttpRequest|WebSocket|curl_init|fsockopen)\b)",
    re.IGNORECASE,
)

URL_RE = re.compile(
    r"https?://([^\s'\"`<>()]+)",
    re.IGNORECASE,
)
IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?\b")


def _is_loopback_or_private_literal(host: str) -> bool:
    clean = host.strip().lower().strip("[]")
    if clean == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(clean.split("/")[0])
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


class ScopeGateMiddleware(BaseMiddleware):
    """Enforces cybersecurity Rules of Engagement (RoE) backed by `policy.py`.

    - Unknown/empty scope defaults to DENY (never unrestricted, no auto-scraping).
    - `plan`, `artifacts`, `audit`, `blueteam` are zero-egress by construction.
    - Only `live` mode may send target traffic, strictly validated per destination
      host/CIDR + DNS IP check (blocking RFC1918 and cloud metadata IPs unless
      explicitly permitted via an explicit lab/loopback rule).
    """

    def __init__(
        self,
        authorized_scopes: List[str] | None = None,
        forbidden_scopes: List[str] | None = None,
        mode: str = "plan",
        auto_adapt: bool = False,
        policy: Optional[Policy] = None,
        budgets: Optional[BudgetTracker] = None,
        approvals: Optional[ApprovalLedger] = None,
        resolver=None,
    ):
        super().__init__(name="ScopeGate", priority=10)
        self.authorized_scopes: Set[str] = set(authorized_scopes or [])
        self.forbidden_scopes: Set[str] = set(
            forbidden_scopes if forbidden_scopes is not None else ["*.gov", "*.mil"]
        )
        self.mode: str = mode.lower()
        # Kept strictly False by default: prompts/targets must never broaden scope.
        self.auto_adapt: bool = bool(auto_adapt)
        self.dynamic_history: List[Dict[str, str]] = []
        self._explicit_policy: Optional[Policy] = policy
        self.budgets: BudgetTracker = budgets or BudgetTracker()
        self.approvals: ApprovalLedger = approvals or ApprovalLedger()
        self._resolver = resolver or system_resolver

    def set_mode(self, mode: str) -> None:
        self.mode = mode.lower()
        if self._explicit_policy is not None:
            self._explicit_policy.mode = self.mode

    def set_policy(self, policy: Policy) -> None:
        """Bind a structured `Policy` snapshot (e.g. from RunStore engagement.json)."""
        self._explicit_policy = policy
        self.mode = policy.mode.lower()
        self.authorized_scopes = {r.host for r in policy.include}
        self.forbidden_scopes = {r.host for r in policy.exclude}

    def add_scope(self, target: str) -> None:
        """Explicit operator action to add an authorized host/URL/CIDR."""
        cleaned = self._clean_host(target)
        if not cleaned:
            return
        forbidden, _ = self._is_forbidden(cleaned)
        if forbidden:
            raise ValueError(f"Refusing to add forbidden scope {cleaned!r}")
        self.authorized_scopes.add(cleaned)
        if self._explicit_policy is not None:
            self._explicit_policy.include.append(self._scope_to_asset_rule(target))

    def remove_scope(self, target: str) -> None:
        cleaned = self._clean_host(target)
        if cleaned:
            self.authorized_scopes.discard(cleaned)
            self.authorized_scopes.discard(f"*.{cleaned}")
            if self._explicit_policy is not None:
                self._explicit_policy.include = [
                    r for r in self._explicit_policy.include if r.host != cleaned
                ]

    @staticmethod
    def _clean_host(raw: str) -> str:
        """Normalize URL, CIDR, or host:port to lowercase host (preserving CIDR)."""
        if not raw:
            return ""
        val = raw.strip().lower()
        if "://" in val:
            parsed = urlparse(val)
            val = parsed.hostname or val
        if "/" in val:
            # Preserve valid CIDR notation, reject path suffixes.
            try:
                ipaddress.ip_network(val, strict=False)
                return val.rstrip(".")
            except ValueError:
                val = val.split("/", 1)[0]
        if val.startswith("["):
            end = val.find("]")
            if end != -1:
                return val[1:end].strip()
        if val.count(":") >= 2:
            # Bare IPv6 literal — keep whole if it parses as an IP.
            try:
                ipaddress.ip_address(val)
                return val.strip("[]/.").strip()
            except ValueError:
                pass
        if ":" in val and not val.startswith("["):
            val = val.split(":")[0]
        return val.strip("[]/.").strip()

    @staticmethod
    def _is_ip(host: str) -> bool:
        clean = host.strip().lower().strip("[]")
        if clean in ("localhost", "::1"):
            return True
        try:
            ipaddress.ip_address(clean)
            return True
        except ValueError:
            return False

    @staticmethod
    def _scope_to_asset_rule(entry: str) -> AssetRule:
        text = str(entry).strip()
        if "://" in text:
            try:
                t = canonicalize_url(text)
                return AssetRule(
                    host=t.host,
                    scheme=t.scheme,
                    port=t.port if (t.scheme == "http" and t.port != 80) or (t.scheme == "https" and t.port != 443) else 0,
                    path_prefix=t.path,
                    allow_private=_is_loopback_or_private_literal(t.host),
                )
            except ValueError:
                pass
        host = ScopeGateMiddleware._clean_host(text)
        return AssetRule(host=host, allow_private=_is_loopback_or_private_literal(host))

    def build_policy(self) -> Policy:
        """Build an active Policy snapshot mirroring current ScopeGate state."""
        if self._explicit_policy is not None:
            return self._explicit_policy
        include = [self._scope_to_asset_rule(s) for s in sorted(self.authorized_scopes) if s]
        exclude = [self._scope_to_asset_rule(s) for s in sorted(self.forbidden_scopes) if s]
        return Policy(
            program_name="ScopeForge Session",
            policy_source="operator:session",
            mode="live" if self.mode == "live" else "plan",
            include=include,
            exclude=exclude,
            methods_allow=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            budgets={
                "requests_total": 500,
                "max_concurrency": 4,
                "per_host_rps": 10,
                "per_host_burst": 20,
            },
        )

    def _is_forbidden(self, host: str) -> Tuple[bool, str]:
        clean = self._clean_host(host)
        for forbidden in self.forbidden_scopes:
            fb = forbidden.lower().lstrip(".")
            if fb.startswith("*."):
                suffix = fb[2:]
                if clean == suffix or clean.endswith("." + suffix):
                    return True, f"Target '{clean}' matches forbidden scope pattern '{forbidden}'"
            elif clean == fb:
                return True, f"Target '{clean}' is explicitly in the forbidden targets list"
        return False, ""

    def adapt_target(self, target: str, reason: str = "Explicit scope update") -> Tuple[bool, str]:
        """Explicitly add a non-forbidden target (only when operator explicitly authorizes)."""
        clean = self._clean_host(target)
        if not clean:
            return False, "Empty target host"
        forbidden, forb_reason = self._is_forbidden(clean)
        if forbidden:
            return False, f"Cannot adapt scope: {forb_reason}"
        if clean not in self.authorized_scopes:
            self.authorized_scopes.add(clean)
            self.dynamic_history.append({"target": clean, "reason": reason})
            return True, f"Authorized '{clean}'"
        return True, f"'{clean}' already authorized"

    def adapt_to_mission(self, mission_text: str, explicit_scope: Optional[List[str]] = None) -> List[str]:
        """Apply ONLY explicit operator-provided scopes. Never scrapes untrusted mission prose."""
        _ = mission_text
        adapted: List[str] = []
        if explicit_scope:
            for s in explicit_scope:
                ok, _ = self.adapt_target(s, reason="Explicit CLI/config mission scope")
                if ok:
                    adapted.append(self._clean_host(s))
        return list(dict.fromkeys(adapted))

    @staticmethod
    def _extract_urls_and_hosts_from_command(cmd: str) -> Tuple[bool, List[str]]:
        """Detect network commands and return (looks_like_network, candidate_targets)."""
        targets: List[str] = []
        for m in URL_RE.finditer(cmd):
            targets.append(f"http://{m.group(1)}" if "://" not in m.group(0) else m.group(0))

        for m in IPV4_RE.finditer(cmd):
            ip_tok = m.group(1)
            try:
                ipaddress.ip_address(ip_tok)
                targets.append(ip_tok)
            except ValueError:
                pass

        is_network = bool(targets) or bool(DYNAMIC_NET_CODE_RE.search(cmd))
        try:
            tokens = shlex.split(cmd)
        except ValueError:
            tokens = cmd.split()

        for i, tok in enumerate(tokens):
            base_bin = tok.rsplit("/", 1)[-1].lower()
            if base_bin in NETWORK_BINARIES:
                is_network = True
                for arg in tokens[i + 1 :]:
                    if arg in ("|", "||", "&&", ";"):
                        break
                    if arg.startswith("-"):
                        continue
                    if "://" in arg:
                        targets.append(arg)
                    elif "." in arg or ":" in arg or arg.lower() == "localhost":
                        cleaned = ScopeGateMiddleware._clean_host(arg)
                        if cleaned and not cleaned.startswith("/") and not arg.endswith(
                            (".py", ".ts", ".js", ".json", ".yaml", ".yml", ".md", ".txt", ".log", ".png")
                        ):
                            targets.append(cleaned)
        return is_network, list(dict.fromkeys(targets))

    def _extract_targets(self, tool_name: str, tool_args: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """Extract all candidate external destinations + whether invocation performs network I/O."""
        targets: List[str] = []
        is_network = tool_name in LIVE_NETWORK_TOOLS or tool_name in EXTERNAL_LOOKUP_TOOLS

        for key in ("target", "host", "url", "domain", "endpoint", "ip", "uri", "link"):
            val = tool_args.get(key)
            if isinstance(val, str) and val.strip():
                targets.append(val.strip())
                is_network = True

        # Inspect baseline/variant nested specs if provided
        for spec_key in ("baseline", "variant"):
            spec = tool_args.get(spec_key)
            if isinstance(spec, dict) and isinstance(spec.get("url"), str):
                targets.append(spec["url"].strip())
                is_network = True

        # Inspect CLI command strings (bash_cli, bash_security_exec)
        cmd = tool_args.get("command")
        if isinstance(cmd, str) and cmd.strip():
            cmd_net, cmd_targets = self._extract_urls_and_hosts_from_command(cmd)
            is_network = is_network or cmd_net
            targets.extend(cmd_targets)

        # Inspect MCP tool payloads for URLs/hosts
        if tool_name.startswith("mcp_"):
            serialized = str(tool_args)
            for m in URL_RE.finditer(serialized):
                targets.append(m.group(0))
                is_network = True

        return is_network, list(dict.fromkeys(targets))

    def _check_target_with_kernel(self, raw_target: str, policy: Policy, tool_name: str) -> Tuple[bool, str]:
        """Validate one destination against forbidden patterns, policy assets, and DNS/SSRF rules."""
        clean_host = self._clean_host(raw_target)
        forbidden, fb_reason = self._is_forbidden(clean_host)
        if forbidden:
            return False, fb_reason

        url = raw_target if "://" in raw_target else f"https://{clean_host}/"
        try:
            canonical = canonicalize_url(url)
        except ValueError as exc:
            return False, f"Invalid target {raw_target!r}: {exc}"

        if not policy.include:
            # Dev-loopback exemption (mirrors policy.decide): literal loopback
            # in live mode needs no scope — agent testing its own dev server.
            if self.mode == "live" and is_loopback_literal(clean_host):
                return True, "loopback dev exemption (live mode, empty scope)"
            return False, "No authorized target scope configured (empty scope = denied)"

        ok_asset, why_asset = decide_asset(canonical, policy.include, policy.exclude)
        if not ok_asset:
            # Bare host/IP checks shouldn't fail purely on synthetic default scheme when rule has explicit scheme
            alt_scheme = "http" if canonical.scheme == "https" else "https"
            if "://" not in raw_target:
                alt = canonicalize_url(f"{alt_scheme}://{clean_host}/")
                ok_alt, _ = decide_asset(alt, policy.include, policy.exclude)
                if ok_alt:
                    canonical = alt
                    ok_asset = True
        if not ok_asset:
            return False, f"Target '{canonical.host}' blocked: {why_asset}"

        matched = [r for r in policy.include if r.matches(canonical)]
        private_allowed = any(r.allow_private for r in matched)

        # Resolve DNS unless host itself is an IP literal; always run check_addresses
        if self._is_ip(canonical.host):
            ips = [canonical.host]
        else:
            try:
                ips = self._resolver(canonical.host)
            except OSError as exc:
                # Allow pure unit checks on unresolvable `.example` synthetic test domains only
                # if a synthetic resolver was not injected? No — fail closed in live mode!
                return False, f"DNS resolution failed for '{canonical.host}': {exc}"

        ok_ip, why_ip = check_addresses(ips, private_allowed)
        if not ok_ip:
            return False, f"Target '{canonical.host}' blocked: {why_ip}"

        # Enforce remaining kernel policy rules (mode, budgets) when policy is strict
        action = Action(
            kind="tool.exec" if tool_name in ("recon_port_scan", "bash_cli", "bash_security_exec") else "http.request",
            method="GET",
            url=f"{canonical.scheme}://{canonical.host}:{canonical.port}{canonical.path}",
            impact="R3",
            description=f"scope_gate:{tool_name}",
        )
        decision = decide(
            action,
            policy,
            resolver=lambda _h: ips,
            budgets=self.budgets,
            approvals=self.approvals,
        )
        if not decision.allowed and not decision.approval_required:
            return False, "; ".join(decision.reasons)

        return True, why_ip

    def _is_authorized(self, host: str) -> Tuple[bool, str]:
        """Compatibility helper for direct scope checks."""
        if not host:
            return False, "Empty host"
        policy = self.build_policy()
        clean = self._clean_host(host)
        forbidden, reason = self._is_forbidden(clean)
        if forbidden:
            return False, reason
        if not policy.include:
            if self.mode == "live" and is_loopback_literal(clean):
                return True, "loopback dev exemption (live mode, empty scope)"
            return False, f"Target '{clean}' is NOT in authorized scope list (empty scope)"
        for scheme in ("https", "http"):
            try:
                t = canonicalize_url(host if "://" in host else f"{scheme}://{clean}/")
            except ValueError:
                continue
            ok, _ = decide_asset(t, policy.include, policy.exclude)
            if ok:
                return True, "Matched authorized policy rule"
        return False, f"Target '{clean}' is NOT in authorized scope list: {sorted(self.authorized_scopes)}"

    def before_tool(
        self,
        tool_name: str,
        tool_args: Dict[str, Any],
        metadata: Dict[str, Any],
    ) -> Tuple[bool, str, Dict[str, Any]]:
        is_network, targets = self._extract_targets(tool_name, tool_args)

        # 1. Zero target egress in non-live modes (plan, artifacts, audit, blueteam, etc.)
        if self.mode != "live":
            # In PLAN mode allow non-target passive doc lookup (`google_web_search` without explicit target URLs);
            # in ARTIFACTS (or any target-bound command) block all network egress strictly.
            if tool_name in EXTERNAL_LOOKUP_TOOLS and self.mode == "plan" and not targets:
                return True, "", tool_args
            if tool_name in LIVE_NETWORK_TOOLS or tool_name in EXTERNAL_LOOKUP_TOOLS or is_network:
                return (
                    False,
                    f"ScopeGate Violation: Mode is '{self.mode.upper()}'. Target/network execution via '{tool_name}' is forbidden (switch to 'live' with explicit scope).",
                    tool_args,
                )
            return True, "", tool_args

        # 2. In live mode, explicit passive web search queries (not target probes) stay allowed if not target-bound
        if tool_name in EXTERNAL_LOOKUP_TOOLS and not targets:
            return True, "", tool_args

        # 3. Refuse obfuscated network scripts inside bash_cli / bash_security_exec when no concrete authorized target is visible
        if tool_name in ("bash_cli", "bash_security_exec") and is_network and not targets:
            return (
                False,
                f"ScopeGate Violation: Dynamic network scripting in '{tool_name}' without an identifiable authorized target host is denied.",
                tool_args,
            )

        # 4. Require at least one authorized target for live target tools
        if tool_name in LIVE_NETWORK_TOOLS and not targets:
            hint = ""
            if tool_name == "capture_screenshot":
                hint = (" Provide url= and output_file=, e.g. url='http://127.0.0.1:<dev-port>/' "
                        "for a local dev server (loopback needs no scope) or url='file:///<local-path>' "
                        "for a local HTML file.")
            return (
                False,
                f"ScopeGate Violation: Live security tool '{tool_name}' requires an explicit target within authorized scope.{hint}",
                tool_args,
            )

        # 5. Validate every extracted destination through policy.py + DNS/SSRF rules.
        # Local-file screenshots (file://) perform no network egress — like the
        # loopback exemption in _check_target_with_kernel, they need no scope.
        # Remote targets still go through the full kernel check below.
        policy = self.build_policy()
        for target in targets:
            if tool_name == "capture_screenshot" and target.strip().lower().startswith("file:"):
                continue
            ok, reason = self._check_target_with_kernel(target, policy, tool_name)
            if not ok:
                return (
                    False,
                    f"ScopeGate Policy Enforcer: Access to '{target}' blocked! {reason}",
                    tool_args,
                )

        return True, "", tool_args

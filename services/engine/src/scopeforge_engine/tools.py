"""Tool-wrapper SDK (Phase 8). Constrained external-tool execution.

Wrappers enforce typed argv (never shell), allowlisted flags, binary SHA-256
verification, policy/DNS/budget/approval gating, clean env isolation, and OS
sandboxing when supported.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from .policy import (
        Action,
        ApprovalLedger,
        BudgetTracker,
        Policy,
        decide as policy_decide,
        system_resolver,
    )
    from .sandbox import clean_env, rlimit_preexec, wrap_command
except ImportError:  # direct script execution; script dir is on sys.path
    from policy import (  # type: ignore[no-redef]
        Action,
        ApprovalLedger,
        BudgetTracker,
        Policy,
        decide as policy_decide,
        system_resolver,
    )
    from sandbox import clean_env, rlimit_preexec, wrap_command  # type: ignore[no-redef]


@dataclass(frozen=True)
class ToolManifest:
    name: str
    description: str
    executable: str  # absolute path or name on PATH
    version_range: str = ""  # e.g. ">=1.0,<2.0"
    allowed_args: tuple[str, ...] = ()  # allowlisted flags (empty = unrestricted if allow_positional=True)
    risk_class: str = "R2"  # R0-R6
    output_parser: str = "json"  # json|sarif|jsonl|text|har
    timeout_s: float = 30.0
    max_output_bytes: int = 2 * 1024 * 1024
    executable_hash: str = ""  # sha256 of binary (optional pin)
    egress_needs: tuple[str, ...] = ()  # hosts the tool may contact
    allow_positional: bool = True

    def validate(self) -> list[str]:
        errs: list[str] = []
        if not re.fullmatch(r"[A-Za-z0-9_-]+", self.name):
            errs.append(f"bad tool name {self.name!r}")
        if not self.executable:
            errs.append("executable is required")
        if self.risk_class not in ("R0", "R1", "R2", "R3", "R4", "R5", "R6"):
            errs.append(f"bad risk_class {self.risk_class!r}")
        if any(c in self.executable for c in (";", "&", "|", "`", "$", "(", ")")):
            errs.append("executable contains shell metacharacters")
        return errs


@dataclass
class ToolResult:
    tool: str
    exit_code: int
    stdout: str
    stderr: str
    truncated: bool = False
    parsed: Any = None


class ConstrainedToolWrapper:
    """Executes a tool manifest with typed argv, no shell, bounded resources."""

    def __init__(self, manifest: ToolManifest) -> None:
        errs = manifest.validate()
        if errs:
            raise ValueError("; ".join(errs))
        self.manifest = manifest

    def _check_args(self, args: list[str]) -> None:
        allowed = set(self.manifest.allowed_args)
        expect_flag_value = False
        for a in args:
            if "\x00" in a:
                raise PermissionError(f"null byte forbidden in arg for {self.manifest.name!r}")
            if a.startswith("-"):
                flag = a.split("=", 1)[0]
                if allowed and flag not in allowed:
                    raise PermissionError(f"arg {a!r} not in allowlist for {self.manifest.name!r}")
                expect_flag_value = "=" not in a
                continue
            if expect_flag_value:
                expect_flag_value = False
                continue
            if allowed and not self.manifest.allow_positional:
                raise PermissionError(f"unexpected positional arg {a!r} for {self.manifest.name!r}")

    def _resolve_executable(self) -> str:
        exe = self.manifest.executable
        if os.path.isabs(exe):
            if not Path(exe).is_file():
                raise FileNotFoundError(f"tool executable not found: {exe}")
            return exe
        for d in os.environ.get("PATH", "").split(os.pathsep):
            candidate = Path(d) / exe
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
        raise FileNotFoundError(f"tool {exe!r} not found on PATH")

    def _verify_hash(self, path: str) -> None:
        if not self.manifest.executable_hash:
            return
        h = hashlib.sha256(Path(path).read_bytes()).hexdigest()
        if h != self.manifest.executable_hash:
            raise ValueError(
                f"tool hash mismatch for {self.manifest.name!r}: expected {self.manifest.executable_hash[:12]}"
            )

    def execute(
        self,
        args: list[str],
        *,
        policy: Policy | None = None,
        target_url: str = "",
        extra_env: dict[str, str] | None = None,
        resolver=system_resolver,
        budgets: BudgetTracker | None = None,
        approvals: ApprovalLedger | None = None,
        cwd: str | Path | None = None,
        sandbox: bool = True,
    ) -> ToolResult:
        """Execute with policy, budget, approval, clean-env, and OS sandbox guards."""
        self._check_args(args)
        exe = self._resolve_executable()
        self._verify_hash(exe)

        if policy is not None and (target_url or self.manifest.egress_needs):
            active_budgets = budgets if budgets is not None else BudgetTracker()
            urls = [target_url] if target_url else list(self.manifest.egress_needs)
            for u in urls:
                action = Action(
                    kind="tool.exec",
                    method="EXEC",
                    url=u,
                    impact=self.manifest.risk_class,
                    description=f"tool:{self.manifest.name}",
                )
                decision = policy_decide(
                    action,
                    policy,
                    resolver=resolver,
                    budgets=active_budgets,
                    approvals=approvals,
                )
                if not decision.allowed:
                    raise PermissionError(f"tool egress denied: {'; '.join(decision.reasons)}")
                if approvals is not None:
                    approvals.consume(ApprovalLedger.scope_for(action))

        argv = [exe, *args]
        allow_net = bool(
            (policy is not None and policy.mode == "live" and (target_url or self.manifest.egress_needs))
            or (policy is None and bool(target_url or self.manifest.egress_needs))
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            work_dir = Path(cwd).resolve() if cwd is not None else Path(tmpdir)
            env = clean_env(extra_env, tmpdir=tmpdir)
            profile_path: str | None = None
            run_argv = argv
            if sandbox:
                run_argv, profile_path = wrap_command(
                    argv,
                    workspace=work_dir,
                    writable_paths=[tmpdir],
                    allow_network=allow_net,
                )
            try:
                proc = subprocess.run(
                    run_argv,
                    capture_output=True,
                    text=True,
                    timeout=self.manifest.timeout_s,
                    cwd=str(work_dir),
                    env=env,
                    shell=False,
                    preexec_fn=rlimit_preexec(max_cpu_s=max(10, int(self.manifest.timeout_s))),
                )
            except subprocess.TimeoutExpired as exc:
                return ToolResult(
                    tool=self.manifest.name,
                    exit_code=124,
                    stdout=(exc.stdout or "")[: self.manifest.max_output_bytes]
                    if isinstance(exc.stdout, str)
                    else "",
                    stderr=f"timeout after {self.manifest.timeout_s}s",
                    truncated=True,
                )
            finally:
                if profile_path and Path(profile_path).exists():
                    try:
                        os.unlink(profile_path)
                    except OSError:
                        pass

            stdout = proc.stdout or ""
            stderr = proc.stderr or ""
            truncated = len(stdout) > self.manifest.max_output_bytes
            if truncated:
                stdout = stdout[: self.manifest.max_output_bytes]

            parsed = None
            if self.manifest.output_parser in ("json", "sarif") and stdout.strip():
                try:
                    parsed = json.loads(stdout)
                except json.JSONDecodeError:
                    parsed = None
            elif self.manifest.output_parser == "jsonl" and stdout.strip():
                items = []
                for line in stdout.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        items.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
                parsed = items if items else None

            return ToolResult(
                tool=self.manifest.name,
                exit_code=proc.returncode,
                stdout=stdout,
                stderr=stderr,
                truncated=truncated,
                parsed=parsed,
            )


# Constrained external security scanner manifests
NUCLEI_MANIFEST = ToolManifest(
    name="nuclei",
    description="Nuclei vulnerability scanner (constrained wrapper exemplar)",
    executable="nuclei",
    version_range=">=3.0",
    allowed_args=("-target", "-u", "-templates", "-t", "-severity", "-json", "-jsonl", "-o", "-silent", "-rate-limit"),
    risk_class="R2",
    output_parser="json",
    timeout_s=60.0,
    egress_needs=(),
    allow_positional=False,
)

SEMGREP_MANIFEST = ToolManifest(
    name="semgrep",
    description="Semgrep offline static analyzer (SARIF/JSON output, no network)",
    executable="semgrep",
    allowed_args=("scan", "--config", "--json", "--sarif", "--quiet", "--no-git-ignore", "--metrics"),
    risk_class="R0",
    output_parser="json",
    timeout_s=60.0,
    egress_needs=(),
    allow_positional=True,
)

BANDIT_MANIFEST = ToolManifest(
    name="bandit",
    description="Bandit Python static security analyzer",
    executable="bandit",
    allowed_args=("-r", "-f", "-ll", "-iii", "-q", "--exit-zero"),
    risk_class="R0",
    output_parser="json",
    timeout_s=45.0,
    egress_needs=(),
    allow_positional=True,
)

GITLEAKS_MANIFEST = ToolManifest(
    name="gitleaks",
    description="Gitleaks secret scanner (local directory/repo)",
    executable="gitleaks",
    allowed_args=("detect", "--source", "--report-format", "--report-path", "--no-git", "--exit-code", "--redact"),
    risk_class="R0",
    output_parser="json",
    timeout_s=45.0,
    egress_needs=(),
    allow_positional=False,
)

TRIVY_MANIFEST = ToolManifest(
    name="trivy",
    description="Trivy offline vulnerability & IaC misconfiguration scanner",
    executable="trivy",
    allowed_args=("fs", "config", "--format", "--severity", "--scanners", "--quiet", "--offline-scan"),
    risk_class="R0",
    output_parser="json",
    timeout_s=60.0,
    egress_needs=(),
    allow_positional=True,
)

NMAP_MANIFEST = ToolManifest(
    name="nmap",
    description="Nmap port/service discovery (live mode, constrained flags)",
    executable="nmap",
    allowed_args=("-p", "-sV", "-Pn", "-T3", "-oX", "--open", "--top-ports"),
    risk_class="R3",
    output_parser="text",
    timeout_s=60.0,
    egress_needs=(),
    allow_positional=True,
)

PYRIGHT_MANIFEST = ToolManifest(
    name="pyright",
    description="Pyright type checker one-shot diagnostics (JSON output, no network)",
    executable="pyright",
    allowed_args=("--outputjson", "--level", "-p", "--pythonversion"),
    risk_class="R0",
    output_parser="json",
    timeout_s=90.0,
    egress_needs=(),
    allow_positional=True,
)

RUFF_MANIFEST = ToolManifest(
    name="ruff",
    description="Ruff linter one-shot diagnostics (JSON output, no network)",
    executable="ruff",
    allowed_args=("check", "--output-format", "--quiet", "--exit-zero", "--select"),
    risk_class="R0",
    output_parser="json",
    timeout_s=45.0,
    egress_needs=(),
    allow_positional=True,
)

TSC_MANIFEST = ToolManifest(
    name="tsc",
    description="TypeScript compiler one-shot diagnostics (noEmit, no network)",
    executable="tsc",
    allowed_args=("--noEmit", "--skipLibCheck", "--pretty"),
    risk_class="R0",
    output_parser="text",
    timeout_s=90.0,
    egress_needs=(),
    allow_positional=True,
)

BUILTIN_MANIFESTS: dict[str, ToolManifest] = {
    m.name: m
    for m in (
        NUCLEI_MANIFEST,
        SEMGREP_MANIFEST,
        BANDIT_MANIFEST,
        GITLEAKS_MANIFEST,
        TRIVY_MANIFEST,
        NMAP_MANIFEST,
        PYRIGHT_MANIFEST,
        RUFF_MANIFEST,
        TSC_MANIFEST,
    )
}

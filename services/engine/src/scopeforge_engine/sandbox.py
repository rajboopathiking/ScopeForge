"""OS-level subprocess sandboxing and environment hygiene. Stdlib only.

Uses macOS Seatbelt (`sandbox-exec`) or Linux `bwrap`/`unshare` when unnested
and available, plus sanitized minimal environment allowlisting and POSIX
resource limits (`rlimit`) everywhere.
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

SAFE_ENV_KEYS = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "USER",
    "LOGNAME",
    "SHELL",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "OS",
    "USERPROFILE",
)

SECRET_ENV_SUBSTRINGS = (
    "KEY",
    "TOKEN",
    "SECRET",
    "PASS",
    "CREDENTIAL",
    "AUTH",
    "COOKIE",
    "SESSION",
    "AWS_",
    "AZURE_",
    "GCP_",
    "SSH_",
    "PGP_",
    "GPG_",
)

_SANDBOX_BACKEND_CACHE: str | None = None


def clean_env(
    extra_env: dict[str, str] | None = None,
    *,
    tmpdir: str | Path | None = None,
    preserve_workspace_env: bool = False,
) -> dict[str, str]:
    """Return a minimal sanitized environment stripped of secrets and API keys."""
    env: dict[str, str] = {}
    for key in SAFE_ENV_KEYS:
        if key in os.environ:
            env[key] = os.environ[key]

    if preserve_workspace_env:
        # Preserve benign runtime variables (VIRTUAL_ENV, NODE_*, UV_*) without secrets.
        for key, val in os.environ.items():
            upper = key.upper()
            if any(tok in upper for tok in SECRET_ENV_SUBSTRINGS):
                continue
            if key not in env and key in (
                "VIRTUAL_ENV",
                "PYTHONPATH",
                "NODE_ENV",
                "CI",
                "NO_COLOR",
                "FORCE_COLOR",
            ):
                env[key] = val

    if tmpdir is not None:
        t_str = str(tmpdir)
        env["HOME"] = t_str
        env["TMPDIR"] = t_str
        env["TMP"] = t_str
        env["TEMP"] = t_str
    elif "HOME" in os.environ:
        env["HOME"] = os.environ["HOME"]

    env["PYTHONUNBUFFERED"] = "1"
    if extra_env:
        env.update(extra_env)
    return env


def detect_sandbox_backend() -> str:
    """Detect whether an unnested OS sandbox wrapper can run in this process."""
    global _SANDBOX_BACKEND_CACHE
    if _SANDBOX_BACKEND_CACHE is not None:
        return _SANDBOX_BACKEND_CACHE

    sys_name = platform.system()
    if sys_name == "Darwin" and Path("/usr/bin/sandbox-exec").is_file():
        try:
            probe = subprocess.run(
                ["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if probe.returncode == 0:
                _SANDBOX_BACKEND_CACHE = "sandbox-exec"
                return _SANDBOX_BACKEND_CACHE
            _SANDBOX_BACKEND_CACHE = "nested-sandbox"
            return _SANDBOX_BACKEND_CACHE
        except Exception:
            pass

    if sys_name == "Linux":
        bwrap = shutil.which("bwrap")
        if bwrap:
            try:
                probe = subprocess.run(
                    [bwrap, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--unshare-net", "--", "/bin/true"],
                    capture_output=True,
                    timeout=3,
                )
                if probe.returncode == 0:
                    _SANDBOX_BACKEND_CACHE = "bwrap"
                    return _SANDBOX_BACKEND_CACHE
            except Exception:
                pass
        unshare = shutil.which("unshare")
        if unshare:
            try:
                probe = subprocess.run(
                    [unshare, "--net", "/bin/true"],
                    capture_output=True,
                    timeout=3,
                )
                if probe.returncode == 0:
                    _SANDBOX_BACKEND_CACHE = "unshare"
                    return _SANDBOX_BACKEND_CACHE
            except Exception:
                pass

    _SANDBOX_BACKEND_CACHE = "rlimit-only"
    return _SANDBOX_BACKEND_CACHE


def sandbox_status() -> dict[str, Any]:
    backend = detect_sandbox_backend()
    return {
        "backend": backend,
        "os_enforced": backend in ("sandbox-exec", "bwrap", "unshare"),
        "platform": platform.system(),
    }


def _seatbelt_profile(workspace: Path, writable_paths: list[Path], allow_network: bool) -> str:
    """Build a restrictive macOS Seatbelt profile for tool / shell subprocesses."""
    ws = str(workspace.resolve()).replace('"', '\\"')
    home = str(Path.home()).replace('"', '\\"')
    write_rules = "\n".join(
        f'  (subpath "{str(p.resolve()).replace(chr(34), chr(92) + chr(34))}")'
        for p in writable_paths
    )
    net_rule = "(allow network*)" if allow_network else "(deny network*)"
    return (
        "(version 1)\n"
        "(allow default)\n"
        "(deny file-read* file-write*\n"
        f'  (subpath "{home}/.ssh")\n'
        f'  (subpath "{home}/.aws")\n'
        f'  (subpath "{home}/.gnupg")\n'
        f'  (subpath "{home}/.config/gcloud")\n'
        ")\n"
        "(deny file-write*)\n"
        "(allow file-write*\n"
        f'  (subpath "{ws}")\n'
        '  (subpath "/tmp")\n'
        '  (subpath "/private/tmp")\n'
        '  (subpath "/private/var/folders")\n'
        f'  (subpath "{home}/.npm-cache")\n'
        f'  (subpath "{home}/.npm")\n'
        f'  (subpath "{home}/.cache")\n'
        # Toolchain package caches (cargo/pnpm/go/maven/gradle builds write
        # here even when the project itself lives in the workspace).
        f'  (subpath "{home}/.cargo")\n'
        f'  (subpath "{home}/.rustup")\n'
        f'  (subpath "{home}/Library/pnpm/store")\n'
        f'  (subpath "{home}/.local/share/pnpm")\n'
        f'  (subpath "{home}/go/pkg/mod")\n'
        f'  (subpath "{home}/go/bin")\n'
        f'  (subpath "{home}/.m2")\n'
        f'  (subpath "{home}/.gradle")\n'
        f'  (subpath "{home}/Library/Caches/go-build")\n'
        f'  (subpath "{home}/Library/Caches/ms-playwright")\n'
        f'  (subpath "{home}/Library/Caches/pip")\n'
        '  (literal "/dev/null")\n'
        f"{write_rules}\n"
        ")\n"
        f"{net_rule}\n"
    )


def wrap_command(
    argv: list[str],
    *,
    workspace: str | Path,
    writable_paths: list[str | Path] | None = None,
    allow_network: bool = False,
) -> tuple[list[str], str | None]:
    """Wrap argv with OS sandboxing when supported; return (wrapped_argv, temp_profile_path)."""
    backend = detect_sandbox_backend()
    ws = Path(workspace).resolve()
    extras = [Path(p).resolve() for p in (writable_paths or [])]

    if backend == "sandbox-exec":
        profile = _seatbelt_profile(ws, extras, allow_network=allow_network)
        fd, profile_path = tempfile.mkstemp(prefix="sf_sb_", suffix=".sb")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(profile)
        return ["/usr/bin/sandbox-exec", "-f", profile_path, *argv], profile_path

    if backend == "bwrap":
        cmd = [
            "bwrap",
            "--ro-bind", "/", "/",
            "--dev", "/dev",
            "--proc", "/proc",
            "--bind", str(ws), str(ws),
        ]
        tmp_root = Path(tempfile.gettempdir()).resolve()
        if tmp_root.exists():
            cmd.extend(["--bind", str(tmp_root), str(tmp_root)])
        elif Path("/tmp").exists():
            cmd.extend(["--bind", "/tmp", "/tmp"])
        home_dir = Path.home()
        for sensitive_sub in (".ssh", ".aws", ".gnupg", ".kube", ".config/gcloud"):
            sp = home_dir / sensitive_sub
            if sp.is_dir():
                cmd.extend(["--tmpfs", str(sp)])
        for p in extras:
            if p.exists():
                cmd.extend(["--bind", str(p), str(p)])
        if not allow_network:
            cmd.append("--unshare-net")
        cmd.append("--")
        cmd.extend(argv)
        return cmd, None

    if backend == "unshare" and not allow_network:
        return ["unshare", "--net", "--", *argv], None

    return argv, None


def rlimit_preexec(*, max_cpu_s: int = 60, max_fsize_bytes: int = 2 * 1024 * 1024 * 1024):
    """Return a preexec_fn bounding core dumps, file size, and CPU time on POSIX.

    The file-size bound is a runaway-disk guard, not a working limit: at the
    previous 64 MiB it truncated legitimate large files (e.g. Next.js SWC
    ``.node`` binaries ~70 MB during ``npm install`` -> EFBIG / bus error,
    run_0008) and, with soft == hard, children could not raise it. 2 GiB
    keeps a bound while letting package installs, models, and build
    artifacts complete.
    """
    def _apply() -> None:
        try:
            import resource

            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            resource.setrlimit(resource.RLIMIT_FSIZE, (max_fsize_bytes, max_fsize_bytes))
            resource.setrlimit(resource.RLIMIT_CPU, (max_cpu_s, max_cpu_s + 5))
        except Exception:
            pass

    return _apply if os.name == "posix" else None

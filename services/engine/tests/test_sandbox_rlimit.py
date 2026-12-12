"""Sandbox file-size rlimit must not truncate legitimate large files.

Regression (run_0008): RLIMIT_FSIZE was hard-capped at 64 MiB (soft == hard),
so ``npm install`` inside ScopeForge truncated Next.js's ~70 MB SWC binary
(EFBIG / bus error) while the same install works in a plain terminal.
"""
import os
import subprocess
import sys

import pytest

from scopeforge_engine.sandbox import rlimit_preexec


@pytest.mark.skipif(os.name != "posix", reason="rlimit is POSIX-only")
def test_child_process_can_write_file_above_former_64mib_limit(tmp_path):
    target = tmp_path / "big.bin"
    size = 70 * 1024 * 1024  # > old 64 MiB cap, < new 2 GiB bound
    code = (
        "import sys, os\n"
        "p = sys.argv[1]\n"
        f"with open(p, 'wb') as f: f.write(b'x' * {size})\n"
        "print(os.path.getsize(p))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code, str(target)],
        preexec_fn=rlimit_preexec(),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert target.stat().st_size == size

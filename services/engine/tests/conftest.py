"""Test path bootstrap: import the engine package from source without install.

This keeps the CI portability gate (`python -m pytest` on a bare interpreter)
working for stdlib-only modules. Anything needing httpx/anyio still skips via
`pytest.importorskip` in its own module.
"""
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


@pytest.fixture(autouse=True)
def _isolate_scopeforge_home(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch):
    """Prevent unit/integration tests from mutating the user's repo `.scopeforge/providers.yaml`."""
    if not os.getenv("SCOPEFORGE_HOME"):
        monkeypatch.setenv("SCOPEFORGE_HOME", str(tmp_path_factory.mktemp("scopeforge_home")))

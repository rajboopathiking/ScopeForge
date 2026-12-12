"""Configuration loader for ScopeForge initial scope settings (legacy scopegate.json compat)."""
import json
import os
from pathlib import Path
from typing import Dict, List, Optional

from ..store import resolve_home


class ScopeConfig:
    """Container for initial scope configuration."""

    def __init__(self, mode: str = "plan", scopes: Optional[List[str]] = None):
        self.mode = mode
        # Empty scope = unknown = fail closed until operator/engagement defines assets.
        self.scopes = list(scopes) if scopes is not None else []

    @classmethod
    def load(cls, config_path: Optional[Path] = None) -> "ScopeConfig":
        """Load initial scope config from file or return defaults.

        Args:
            config_path: Path to .scopeforge/scopegate.json. If None, searches
                        current directory and parents.

        Returns:
            ScopeConfig instance with loaded or default values.
        """
        if config_path is None:
            if os.environ.get("SCOPEFORGE_HOME"):
                home = resolve_home()
                for candidate_name in ["scopegate.json", "scopegate_config.json"]:
                    candidate = home / candidate_name
                    if candidate.exists():
                        config_path = candidate
                        break
            else:
                # Search for config in current directory and parents
                search_path = Path.cwd()
                for _ in range(5):  # Search up to 5 parent directories
                    for candidate_name in ["scopegate.json", "scopegate_config.json"]:
                        candidate = search_path / ".scopeforge" / candidate_name
                        if candidate.exists():
                            config_path = candidate
                            break
                    if config_path:
                        break
                    search_path = search_path.parent

        if config_path and config_path.exists():
            try:
                with open(config_path, "r") as f:
                    data = json.load(f)
                mode = data.get("mode") or data.get("execution_mode", "plan")
                scopes = data.get("authorized_scopes") or data.get("authorized_targets", [])
                return cls(mode=mode, scopes=scopes)
            except Exception:
                pass

        # Return defaults if no config found or load failed
        return cls()

    def to_dict(self) -> Dict:
        """Serialize config to dictionary."""
        return {"mode": self.mode, "authorized_scopes": self.scopes}

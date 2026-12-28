"""Workspace path discovery and defaults."""

from __future__ import annotations

import os
from pathlib import Path


def get_lab_root() -> Path:
    """Resolve the ReverseLab root directory.

    Precedence:
    1. RLAB_HOME environment variable
    2. Nearest parent of cwd containing tools/registry.toml
    3. Repository root relative to this package
    """
    env_home = os.environ.get("RLAB_HOME")
    if env_home:
        return Path(env_home).expanduser().resolve()

    cwd = Path.cwd().resolve()
    for candidate in (cwd, *cwd.parents):
        if (candidate / "tools" / "registry.toml").is_file():
            return candidate

    return Path(__file__).resolve().parent.parent


def get_projects_dir(root: Path | None = None) -> Path:
    return (root or get_lab_root()) / "projects"


def get_tools_dir(root: Path | None = None) -> Path:
    return (root or get_lab_root()) / "tools"


def get_tools_bin_dir(root: Path | None = None) -> Path:
    return get_tools_dir(root) / "bin"


def get_registry_path(root: Path | None = None) -> Path:
    return get_tools_dir(root) / "registry.toml"


def get_db_path(root: Path | None = None) -> Path:
    data_dir = (root or get_lab_root()) / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir / "reverselab.db"

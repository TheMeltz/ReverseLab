"""Persistent runtime settings for ReverseLab (saved in data/settings.json)."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from rlab.config import get_lab_root

DEFAULT_SETTINGS: dict[str, Any] = {
    "java_heap_mb": 1536,
    "jadx_threads": 2,
    "apktool_timeout_s": 300,
    "jadx_timeout_s": 600,
    "podman_memory_mb": 1536,
    "podman_pids_limit": 256,
    "default_isolation": "hybrid",
    "podman_allow_network": False,
    "metrics_interval_s": 2,
}


def get_settings_path(root: Path | None = None) -> Path:
    data_dir = (root or get_lab_root()) / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir / "settings.json"


def load_settings(root: Path | None = None) -> dict[str, Any]:
    path = get_settings_path(root)
    merged = dict(DEFAULT_SETTINGS)
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for key in DEFAULT_SETTINGS:
                    if key in raw:
                        merged[key] = raw[key]
        except (OSError, ValueError):
            pass
    return merged


def _int_setting(values: dict[str, Any], key: str, default: Any, low: int, high: int) -> int:
    try:
        raw = int(values.get(key, default))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Valor inválido para {key}: {values.get(key)!r}") from exc
    return max(low, min(high, raw))


def save_settings(values: dict[str, Any], root: Path | None = None) -> dict[str, Any]:
    current = load_settings(root)
    current["java_heap_mb"] = _int_setting(values, "java_heap_mb", current["java_heap_mb"], 256, 4096)
    current["jadx_threads"] = _int_setting(values, "jadx_threads", current["jadx_threads"], 1, 8)
    current["apktool_timeout_s"] = _int_setting(values, "apktool_timeout_s", current["apktool_timeout_s"], 30, 1800)
    current["jadx_timeout_s"] = _int_setting(values, "jadx_timeout_s", current["jadx_timeout_s"], 60, 1800)
    current["podman_memory_mb"] = _int_setting(values, "podman_memory_mb", current["podman_memory_mb"], 256, 4096)
    current["podman_pids_limit"] = _int_setting(values, "podman_pids_limit", current["podman_pids_limit"], 64, 2048)
    iso = str(values.get("default_isolation", current["default_isolation"]))
    current["default_isolation"] = iso if iso in ("hybrid", "podman", "local") else "hybrid"
    current["podman_allow_network"] = bool(values.get("podman_allow_network", False))
    current["metrics_interval_s"] = _int_setting(values, "metrics_interval_s", current["metrics_interval_s"], 1, 10)

    path = get_settings_path(root)
    fd, tmp_name = tempfile.mkstemp(prefix=".settings-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(current, indent=2) + "\n")
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return current

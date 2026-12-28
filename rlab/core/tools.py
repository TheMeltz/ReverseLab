"""Shared tool registry and host capability inspection."""

from __future__ import annotations

import os
import shutil
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rlab.config import get_lab_root, get_registry_path, get_tools_bin_dir


@dataclass(frozen=True)
class ToolSpec:
    id: str
    name: str
    binary: str
    layer: str
    targets: list[str]
    ram_class: str
    description: str
    install_hint: str = ""
    max_heap_mb: int | None = None
    resolved_path: str | None = field(default=None)

    @property
    def available(self) -> bool:
        return self.resolved_path is not None


def load_registry(root: Path | None = None) -> tuple[dict[str, Any], list[ToolSpec]]:
    """Load tool defaults and specs from tools/registry.toml."""
    lab_root = root or get_lab_root()
    registry_path = get_registry_path(lab_root)
    if not registry_path.is_file():
        return {}, []

    with registry_path.open("rb") as f:
        data = tomllib.load(f)

    defaults = dict(data.get("defaults", {}))
    tools_bin = get_tools_bin_dir(lab_root)

    specs: list[ToolSpec] = []
    for entry in data.get("tools", []):
        binary = entry["binary"]
        resolved = resolve_binary(binary, tools_bin)
        specs.append(
            ToolSpec(
                id=entry["id"],
                name=entry["name"],
                binary=binary,
                layer=entry.get("layer", "generic"),
                targets=list(entry.get("targets", [])),
                ram_class=entry.get("ram_class", "low"),
                description=entry.get("description", ""),
                install_hint=entry.get("install_hint", ""),
                max_heap_mb=entry.get("max_heap_mb"),
                resolved_path=resolved,
            )
        )
    return defaults, specs


def resolve_binary(binary: str, tools_bin: Path | None = None) -> str | None:
    """Look up a tool in shared tools/bin first, then system PATH."""
    if tools_bin:
        candidate = tools_bin / binary
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which(binary)


def get_system_resources(root: Path | None = None) -> dict[str, Any]:
    """Read lightweight host memory, CPU, disk, and container runtime stats."""
    lab_root = root or get_lab_root()
    mem_total_mb = 0
    mem_avail_mb = 0
    swap_total_mb = 0
    swap_free_mb = 0

    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        values: dict[str, int] = {}
        for line in meminfo.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                values[parts[0].rstrip(":")] = int(parts[1])
        mem_total_mb = values.get("MemTotal", 0) // 1024
        mem_avail_mb = values.get("MemAvailable", 0) // 1024
        swap_total_mb = values.get("SwapTotal", 0) // 1024
        swap_free_mb = values.get("SwapFree", 0) // 1024

    disk_target = lab_root if lab_root.exists() else Path.home()
    usage = shutil.disk_usage(disk_target)

    return {
        "cpu_count": os.cpu_count() or 1,
        "mem_total_mb": mem_total_mb,
        "mem_available_mb": mem_avail_mb,
        "swap_total_mb": swap_total_mb,
        "swap_free_mb": swap_free_mb,
        "disk_total_gb": round(usage.total / (1024**3), 1),
        "disk_free_gb": round(usage.free / (1024**3), 1),
        "podman": shutil.which("podman"),
        "docker": shutil.which("docker"),
        "low_ram_mode": mem_total_mb > 0 and mem_total_mb <= 6144,
    }

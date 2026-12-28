"""Lightweight real-time CPU (per-core & threads) and RAM/Swap telemetry from /proc."""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from typing import Any

# Previous snapshot for accurate delta CPU% without blocking
_lock = threading.Lock()
_prev_snapshot: dict[str, tuple[int, int]] | None = None
_prev_ts: float = 0.0


def _read_proc_stat() -> dict[str, tuple[int, int]]:
    out: dict[str, tuple[int, int]] = {}
    stat_file = Path("/proc/stat")
    if not stat_file.is_file():
        return out
    for line in stat_file.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.startswith("cpu"):
            continue
        parts = line.split()
        label = parts[0]
        vals = [int(x) for x in parts[1:] if x.isdigit()]
        if len(vals) < 4:
            continue
        total = sum(vals)
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        out[label] = (total, idle)
    return out


def _read_meminfo() -> dict[str, int]:
    vals: dict[str, int] = {}
    mem_file = Path("/proc/meminfo")
    if not mem_file.is_file():
        return vals
    for line in mem_file.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            vals[parts[0].rstrip(":")] = int(parts[1]) // 1024  # MiB
    return vals


def collect_metrics() -> dict[str, Any]:
    """Return total CPU%, per-core CPU%, load avg, active threads, and RAM/Swap breakdown."""
    global _prev_snapshot, _prev_ts

    with _lock:
        now = time.monotonic()
        cur = _read_proc_stat()
        if _prev_snapshot is None:
            # One brief 60ms sample on the very first call so UI never shows 0%.
            first = cur
            time.sleep(0.06)
            cur = _read_proc_stat()
            prev = first
        elif now - _prev_ts > 30:
            # Stale snapshot: use it as baseline without blocking the request.
            prev = _prev_snapshot
        else:
            prev = _prev_snapshot

        _prev_snapshot = cur
        _prev_ts = now

    def pct(label: str) -> float:
        p = prev.get(label)
        c = cur.get(label)
        if not p or not c:
            return 0.0
        dt = c[0] - p[0]
        di = c[1] - p[1]
        if dt <= 0:
            return 0.0
        return round(max(0.0, min(100.0, ((dt - di) / dt) * 100.0)), 1)

    total_cpu = pct("cpu")
    cores = []
    idx = 0
    while f"cpu{idx}" in cur:
        cores.append({"core": idx, "percent": pct(f"cpu{idx}")})
        idx += 1

    mem = _read_meminfo()
    ram_total = mem.get("MemTotal", 0)
    ram_avail = mem.get("MemAvailable", 0)
    ram_used = max(0, ram_total - ram_avail)
    ram_cached = mem.get("Cached", 0) + mem.get("Buffers", 0)
    swap_total = mem.get("SwapTotal", 0)
    swap_free = mem.get("SwapFree", 0)
    swap_used = max(0, swap_total - swap_free)

    try:
        load1, load5, load15 = os.getloadavg()
    except OSError:
        load1 = load5 = load15 = 0.0

    # Active threads count from /proc/loadavg (e.g. "0.52 0.60 0.55 2/912 12345")
    running_threads = 0
    total_threads = 0
    loadavg_file = Path("/proc/loadavg")
    if loadavg_file.is_file():
        parts = loadavg_file.read_text(encoding="utf-8", errors="replace").split()
        if len(parts) >= 4 and "/" in parts[3]:
            r_str, t_str = parts[3].split("/", 1)
            if r_str.isdigit() and t_str.isdigit():
                running_threads = int(r_str)
                total_threads = int(t_str)

    return {
        "cpu_percent": total_cpu,
        "cpu_cores_count": os.cpu_count() or len(cores) or 1,
        "cpu_cores": cores,
        "load_avg": [round(load1, 2), round(load5, 2), round(load15, 2)],
        "threads_running": running_threads,
        "threads_total": total_threads,
        "ram": {
            "total_mb": ram_total,
            "used_mb": ram_used,
            "available_mb": ram_avail,
            "cached_mb": ram_cached,
            "percent": round((ram_used / ram_total) * 100.0, 1) if ram_total else 0.0,
        },
        "swap": {
            "total_mb": swap_total,
            "used_mb": swap_used,
            "free_mb": swap_free,
            "percent": round((swap_used / swap_total) * 100.0, 1) if swap_total else 0.0,
        },
    }

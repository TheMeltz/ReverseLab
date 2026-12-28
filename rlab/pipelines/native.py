"""Static security posture and symbol analysis for native ELF binaries."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from rlab.core.db import record_run
from rlab.core.project import Project, utc_now_iso

INTERESTING_IMPORTS = (
    "system",
    "popen",
    "execve",
    "execl",
    "execlp",
    "execvp",
    "dlopen",
    "dlsym",
    "ptrace",
    "mprotect",
    "mmap",
    "fork",
    "vfork",
    "clone",
    "socket",
    "connect",
    "bind",
    "listen",
    "accept",
    "strcpy",
    "strcat",
    "sprintf",
    "vsprintf",
    "gets",
    "scanf",
    "memcpy",
)

NEEDED_RE = re.compile(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]")
RPATH_RE = re.compile(r"\((RPATH|RUNPATH)\)\s+Library (?:rpath|runpath):\s+\[([^\]]+)\]")


def _run(args: list[str], timeout: int = 20) -> str:
    if not shutil.which(args[0]):
        return ""
    try:
        proc = subprocess.run(args, text=True, capture_output=True, timeout=timeout, check=False)
        return (proc.stdout or "").strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def analyze_elf_security(sample: Path) -> dict[str, Any]:
    """Check ELF mitigations (NX, PIE, RELRO, Canary, RPATH) and key imports via readelf/nm."""
    header = _run(["readelf", "-h", str(sample)])
    prog_headers = _run(["readelf", "-lW", str(sample)])
    dynamic = _run(["readelf", "-dW", str(sample)])
    dyn_syms = _run(["nm", "-D", "--undefined-only", str(sample)]) or _run(["readelf", "--dyn-syms", "-W", str(sample)])
    sym_table = _run(["nm", str(sample)])

    machine = "unknown"
    elf_type = "unknown"
    entry_point = ""
    for line in header.splitlines():
        if "Machine:" in line:
            machine = line.split("Machine:", 1)[1].strip()
        elif "Type:" in line:
            elf_type = line.split("Type:", 1)[1].strip()
        elif "Entry point address:" in line:
            entry_point = line.split("Entry point address:", 1)[1].strip()

    # NX: GNU_STACK segment without E (executable) flag
    nx = True
    for line in prog_headers.splitlines():
        if "GNU_STACK" in line:
            parts = line.split()
            if any("E" in tok and tok.isalpha() and len(tok) <= 3 for tok in parts[-3:]):
                nx = False
            break

    # RELRO: GNU_RELRO segment + BIND_NOW in dynamic section
    has_gnu_relro = "GNU_RELRO" in prog_headers
    has_bind_now = "BIND_NOW" in dynamic
    if has_gnu_relro and has_bind_now:
        relro = "Full"
    elif has_gnu_relro:
        relro = "Partial"
    else:
        relro = "None"

    pie = elf_type.startswith("DYN")
    canary = "__stack_chk_fail" in dyn_syms or "__stack_chk_fail" in sym_table
    stripped = "no symbols" in sym_table.lower() or not sym_table.strip()

    needed = sorted(set(NEEDED_RE.findall(dynamic)))
    rpaths = [f"{kind}:{val}" for kind, val in RPATH_RE.findall(dynamic)]

    found_imports = sorted(
        {
            fn
            for fn in INTERESTING_IMPORTS
            if re.search(rf"\b{re.escape(fn)}(?:@|\b)", dyn_syms)
        }
    )

    return {
        "machine": machine,
        "elf_type": elf_type,
        "entry_point": entry_point,
        "mitigations": {
            "nx": nx,
            "pie": pie,
            "relro": relro,
            "canary": canary,
            "stripped": stripped,
            "rpath": rpaths,
        },
        "needed_libs": needed,
        "interesting_imports": found_imports,
    }


def run_native_analysis(
    project: Project,
    sample_override: Path | None = None,
    root: Path | None = None,
) -> dict[str, Any]:
    sample = sample_override or project.primary_sample
    if sample is None or not sample.is_file():
        raise FileNotFoundError(f"Amostra não encontrada no projeto '{project.slug}'.")

    with sample.open("rb") as f:
        head = f.read(4)
    if head != b"\x7fELF":
        raise ValueError(f"Análise nativa detalhada suporta ELF atualmente (recebido: {sample.name}).")

    now = utc_now_iso()
    info = analyze_elf_security(sample)
    result: dict[str, Any] = {
        "project": project.slug,
        "sample_name": sample.name,
        "timestamp": now,
        **info,
    }

    project.analysis_dir.mkdir(parents=True, exist_ok=True)
    out_path = project.analysis_dir / "native.json"
    out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    record_run(
        project_slug=project.slug,
        kind="native",
        status="ok",
        created_at=now,
        command=f"native {sample.name}",
        output_path=str(out_path),
        root=root,
    )
    return result

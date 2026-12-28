"""Lightweight, read-only static triage pipeline."""

from __future__ import annotations

import json
import math
import re
import shutil
import struct
import subprocess
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any

from rlab.config import get_lab_root, get_tools_dir
from rlab.core.db import record_run
from rlab.core.project import Project, compute_hashes, detect_target_type, utc_now_iso
from rlab.pipelines.mobile import is_valid_ipv4, run_mobile_analysis
from rlab.pipelines.native import analyze_elf_security
from rlab.pipelines.web import parse_asar_header, parse_wasm_sections

URL_RE = re.compile(rb"https?://(?:(?!PK\x03\x04)[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]){4,160}")
IP_RE = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}(?:(?=PK\x03\x04)|\b)")
PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{6,}")

INTERESTING_KEYWORDS = (
    b"password",
    b"secret",
    b"token",
    b"api_key",
    b"apikey",
    b"bearer ",
    b"eval(",
    b"exec(",
    b"system(",
    b"popen(",
    b"socket",
    b"/bin/sh",
    b"cmd.exe",
    b"powershell",
    b"dlopen",
    b"LoadLibrary",
    b"VirtualAlloc",
    b"ptrace",
)
INTERESTING_KEYWORDS_RE = tuple(re.compile(re.escape(kw), re.IGNORECASE) for kw in INTERESTING_KEYWORDS)


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 4)


def _run_tool(args: list[str], timeout: int = 15) -> str:
    if not shutil.which(args[0]):
        return ""
    try:
        proc = subprocess.run(args, text=True, capture_output=True, timeout=timeout, check=False)
        return (proc.stdout or "").strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _inspect_archive(sample: Path) -> dict[str, Any] | None:
    if not zipfile.is_zipfile(sample):
        return None
    try:
        with zipfile.ZipFile(sample, "r") as zf:
            names = zf.namelist()
            is_apk = "AndroidManifest.xml" in names
            is_jar = "META-INF/MANIFEST.MF" in names
            return {
                "kind": "apk" if is_apk else ("jar" if is_jar else "zip"),
                "entry_count": len(names),
                "has_dex": any(n.endswith(".dex") for n in names),
                "has_native_libs": any(n.startswith("lib/") and n.endswith(".so") for n in names),
                "entries_sample": names[:40],
            }
    except (zipfile.BadZipFile, OSError):
        return None


def _inspect_wasm(head: bytes) -> dict[str, Any] | None:
    if len(head) >= 8 and head.startswith(b"\x00asm"):
        version = struct.unpack("<I", head[4:8])[0]
        return {"format": "wasm", "version": version}
    return None


def _extract_indicators(sample: Path, max_bytes: int = 4 * 1024 * 1024) -> dict[str, Any]:
    with sample.open("rb") as f:
        data = f.read(max_bytes)

    strings = sum(1 for _ in PRINTABLE_RE.finditer(data))
    urls = sorted({m.decode("ascii", errors="ignore") for m in URL_RE.findall(data)})[:30]
    ips = sorted(
        {
            ip
            for m in IP_RE.findall(data)
            if is_valid_ipv4(ip := m.decode("ascii", errors="ignore"))
        }
    )[:30]

    keyword_hits = [
        kw.decode("ascii")
        for kw, pat in zip(INTERESTING_KEYWORDS, INTERESTING_KEYWORDS_RE)
        if pat.search(data)
    ]

    return {
        "scanned_bytes": len(data),
        "printable_string_count": strings,
        "urls": urls,
        "ipv4": ips,
        "keyword_hits": keyword_hits,
    }


def _run_yara(sample: Path, root: Path | None = None) -> list[dict[str, str]]:
    if not shutil.which("yara"):
        return []
    rules_dir = get_tools_dir(root or get_lab_root()) / "rules"
    if not rules_dir.is_dir():
        return []
    rule_files = sorted([*rules_dir.glob("*.yar"), *rules_dir.glob("*.yara")])
    hits: list[dict[str, str]] = []
    for rf in rule_files:
        try:
            proc = subprocess.run(
                ["yara", "-w", str(rf), str(sample)],
                text=True,
                capture_output=True,
                timeout=20,
                check=False,
            )
            for line in (proc.stdout or "").splitlines():
                parts = line.split(maxsplit=1)
                if parts:
                    hits.append({"rule": parts[0], "file": rf.name})
        except (OSError, subprocess.TimeoutExpired):
            continue
    return hits


def run_triage(
    project: Project,
    sample_override: Path | None = None,
    run_mobile: bool = True,
    root: Path | None = None,
) -> dict[str, Any]:
    """Run read-only static triage and write triage.json and triage.md."""
    sample = sample_override or project.primary_sample
    if sample is None or not sample.is_file():
        raise FileNotFoundError(
            f"Nenhuma amostra encontrada no projeto '{project.slug}'. Use --sample ou coloque um arquivo em {project.samples_dir}."
        )

    now = utc_now_iso()
    hashes = compute_hashes(sample)
    file_size = sample.stat().st_size

    with sample.open("rb") as f:
        head = f.read(16)
        f.seek(0)
        entropy_sample = f.read(2 * 1024 * 1024)

    entropy = shannon_entropy(entropy_sample)
    target_type = detect_target_type(sample)
    file_desc = _run_tool(["file", "-b", str(sample)])
    archive_info = _inspect_archive(sample)
    is_compressed_archive = archive_info is not None

    result: dict[str, Any] = {
        "project": project.slug,
        "sample_name": sample.name,
        "sample_path": str(sample),
        "timestamp": now,
        "size_bytes": file_size,
        "target_type": target_type,
        "file_type": file_desc or "unknown",
        "hashes": hashes,
        "entropy": entropy,
        "packed_hint": False if is_compressed_archive else entropy >= 7.2,
        "entropy_note": (
            "Container ZIP/APK compactado (entropia alta é esperada, não indica packing)."
            if is_compressed_archive
            else ""
        ),
        "indicators": _extract_indicators(sample),
    }

    if head.startswith(b"\x7fELF"):
        elf_header = _run_tool(["readelf", "-h", str(sample)])
        elf_sections = _run_tool(["readelf", "-SW", str(sample)])
        result["elf"] = {
            "header": elf_header,
            "sections_summary": "\n".join(elf_sections.splitlines()[:45]),
            "security": analyze_elf_security(sample),
        }

    wasm_info = _inspect_wasm(head)
    if wasm_info:
        with sample.open("rb") as f:
            parsed_wasm = parse_wasm_sections(f.read(16 * 1024 * 1024))
        result["wasm"] = parsed_wasm or wasm_info

    if sample.suffix.lower() == ".asar":
        asar_info = parse_asar_header(sample)
        if asar_info:
            result["asar"] = asar_info

    if archive_info:
        result["archive"] = archive_info

    yara_hits = _run_yara(sample, root=root)
    if yara_hits:
        result["yara_hits"] = yara_hits

    if run_mobile and archive_info and (archive_info["kind"] == "apk" or archive_info["has_dex"]):
        mobile_data = run_mobile_analysis(project, sample_override=sample, root=root)
        # Merge YARA hits discovered inside extracted DEX / native .so files
        merged_yara = list(result.get("yara_hits", []))
        seen_yara = {(h["rule"], h["file"], h.get("target", "")) for h in merged_yara}
        for hit in mobile_data.get("yara_hits", []):
            key = (hit["rule"], hit["file"], hit.get("target", ""))
            if key not in seen_yara:
                seen_yara.add(key)
                merged_yara.append(hit)
        if merged_yara:
            result["yara_hits"] = merged_yara

        result["mobile"] = {
            "dex_count": mobile_data["dex_count"],
            "dex_total_bytes": mobile_data["dex_total_bytes"],
            "manifest": mobile_data.get("manifest"),
            "is_likely_split_base": mobile_data["is_likely_split_base"],
            "signing_files": mobile_data["signing_files"],
            "top_packages": mobile_data["top_packages"],
            "native_lib_count": mobile_data["native_lib_count"],
            "abis": mobile_data["abis"],
            "permissions_count": len(mobile_data["permissions_found"]),
            "permissions_found": mobile_data["permissions_found"],
            "dangerous_permissions": mobile_data["dangerous_permissions"],
            "other_permissions": mobile_data["other_permissions"],
            "top_domains": mobile_data["top_domains"],
            "boilerplate_url_count": mobile_data["boilerplate_url_count"],
            "urls_count": len(mobile_data["urls"]),
            "urls": mobile_data["urls"],
            "ipv4": mobile_data["ipv4"],
            "ipv4_ranked": mobile_data["ipv4_ranked"],
            "keywords": mobile_data["keywords"],
            "native_libs": mobile_data["native_libs"],
            "dex_files": mobile_data["dex_files"],
            "tooling": mobile_data["tooling"],
        }

    project.analysis_dir.mkdir(parents=True, exist_ok=True)
    json_path = project.analysis_dir / "triage.json"
    md_path = project.analysis_dir / "triage.md"

    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    md_path.write_text(render_triage_markdown(result), encoding="utf-8")

    record_run(
        project_slug=project.slug,
        kind="triage",
        status="ok",
        created_at=now,
        command=f"triage {sample.name}",
        output_path=str(json_path),
        root=root,
    )
    return result


def render_triage_markdown(data: dict[str, Any]) -> str:
    ind = data["indicators"]
    packed_flag = "SIM (entropia >= 7.2)" if data["packed_hint"] else "Não"
    lines = [
        f"# Triagem Estática — `{data['sample_name']}`",
        "",
        f"- **Projeto:** `{data['project']}`",
        f"- **Data (UTC):** `{data['timestamp']}`",
        f"- **Tipo detectado:** `{data['target_type']}`",
        f"- **Descrição (`file`):** {data['file_type']}",
        f"- **Tamanho:** {data['size_bytes']} bytes",
        f"- **Entropia (Shannon):** `{data['entropy']}` — Possível packing/cifragem: **{packed_flag}**",
        "",
        "## Hashes",
        "",
        f"- **MD5:** `{data['hashes']['md5']}`",
        f"- **SHA1:** `{data['hashes']['sha1']}`",
        f"- **SHA256:** `{data['hashes']['sha256']}`",
        "",
        "## Indicadores",
        "",
        f"- **Strings imprimíveis (>=6 chars, até 4MB):** {ind['printable_string_count']}",
        f"- **Keywords:** {', '.join(f'`{k}`' for k in ind['keyword_hits']) if ind['keyword_hits'] else 'nenhuma'}",
    ]
    if ind["urls"]:
        lines.extend(["", "### URLs", "", *[f"- `{u}`" for u in ind["urls"]]])
    if ind["ipv4"]:
        lines.extend(["", "### IPv4", "", *[f"- `{ip}`" for ip in ind["ipv4"]]])
    if "archive" in data:
        arc = data["archive"]
        lines.extend(
            [
                "",
                "## Pacote / Arquivo",
                "",
                f"- **Formato:** `{arc['kind']}` ({arc['entry_count']} entradas)",
                f"- **Contém DEX:** {'sim' if arc['has_dex'] else 'não'}",
                f"- **Contém `.so` nativas:** {'sim' if arc['has_native_libs'] else 'não'}",
            ]
        )
    if "wasm" in data:
        lines.extend(
            [
                "",
                "## WebAssembly",
                "",
                f"- **Versão WASM:** `{data['wasm']['version']}`",
            ]
        )
    if "yara_hits" in data and data["yara_hits"]:
        lines.extend(["", "## Regras YARA", ""])
        for hit in data["yara_hits"]:
            lines.append(f"- `{hit['rule']}` ({hit['file']})")
    if "mobile" in data:
        mob = data["mobile"]
        lines.extend(
            [
                "",
                "## Análise Profunda Mobile (DEX / Manifest / `.so`)",
                "",
                f"- **DEX extraídos:** {mob['dex_count']}",
                f"- **Libs nativas (`.so`):** {mob['native_lib_count']} ({', '.join(mob['abis']) or 'nenhuma ABI'})",
                f"- **Permissões encontradas:** {mob['permissions_count']}",
                f"- **Keywords Android/DEX:** {', '.join(f'`{k}`' for k in mob['keywords']) or 'nenhuma'}",
            ]
        )
        if mob["permissions_found"]:
            lines.extend(["", "### Permissões", "", *[f"- `{p}`" for p in mob["permissions_found"][:25]]])
        if mob["native_libs"]:
            lines.extend(["", "### Bibliotecas Nativas", ""])
            for lib in mob["native_libs"][:25]:
                lines.append(f"- `{lib['name']}` ({lib['abi']}, {lib['machine']}, {lib['size_bytes']} bytes)")
    if "elf" in data and data["elf"]["header"]:
        lines.extend(["", "## Cabeçalho ELF", "", "```text", data["elf"]["header"], "```"])
    lines.append("")
    return "\n".join(lines)

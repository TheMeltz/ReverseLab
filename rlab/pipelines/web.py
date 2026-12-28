"""Lightweight static analyzer for WebAssembly (.wasm), Electron (.asar), and JAR/JS targets."""

from __future__ import annotations

import json
import struct
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
import re

from rlab.core.db import record_run
from rlab.core.project import Project, utc_now_iso

WASM_SECTIONS = {
    0: "custom",
    1: "type",
    2: "import",
    3: "function",
    4: "table",
    5: "memory",
    6: "global",
    7: "export",
    8: "start",
    9: "element",
    10: "code",
    11: "data",
    12: "datacount",
}

URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,180}")
SECRET_PATTERNS = {
    "aws_access_key": re.compile(rb"AKIA[0-9A-Z]{16}"),
    "jwt_token": re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    "private_key": re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "google_api_key": re.compile(rb"AIza[0-9A-Za-z_-]{35}"),
}


def _read_leb128_u32(data: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while offset < len(data):
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, offset
        shift += 7
        if shift > 35:
            break
    return result, offset


def parse_wasm_sections(data: bytes) -> dict[str, Any] | None:
    if len(data) < 8 or not data.startswith(b"\x00asm"):
        return None
    version = struct.unpack_from("<I", data, 4)[0]
    offset = 8
    sections: list[dict[str, Any]] = []
    while offset < len(data):
        sec_id = data[offset]
        offset += 1
        sec_size, offset = _read_leb128_u32(data, offset)
        sec_name = WASM_SECTIONS.get(sec_id, f"unknown_{sec_id}")
        entry: dict[str, Any] = {"id": sec_id, "name": sec_name, "size_bytes": sec_size}
        if sec_id == 0 and offset < len(data):
            name_len, name_off = _read_leb128_u32(data, offset)
            if name_off + name_len <= len(data):
                entry["custom_name"] = data[name_off : name_off + name_len].decode("utf-8", errors="replace")
        sections.append(entry)
        offset += sec_size
        if sec_size == 0 or offset > len(data):
            break
    return {"format": "wasm", "version": version, "section_count": len(sections), "sections": sections}


def _flatten_asar_tree(files: dict[str, Any], prefix: str = "", out: list[str] | None = None) -> list[str]:
    acc = out if out is not None else []
    for name, meta in files.items():
        full = f"{prefix}{name}"
        if isinstance(meta, dict) and "files" in meta:
            _flatten_asar_tree(meta["files"], f"{full}/", acc)
        else:
            acc.append(full)
    return acc


def parse_asar_header(sample: Path) -> dict[str, Any] | None:
    """Parse Electron ASAR Pickle header in pure Python without Node/@electron/asar."""
    try:
        with sample.open("rb") as f:
            header_prefix = f.read(16)
            if len(header_prefix) < 16:
                return None
            _size_size, header_size, _str_size, json_len = struct.unpack("<IIII", header_prefix)
            if json_len == 0 or json_len > 64 * 1024 * 1024 or header_size < json_len:
                return None
            raw_json = f.read(json_len)
        meta = json.loads(raw_json.decode("utf-8"))
        if not isinstance(meta, dict) or "files" not in meta:
            return None
        entries = _flatten_asar_tree(meta["files"])
        return {
            "format": "asar",
            "entry_count": len(entries),
            "has_package_json": "package.json" in entries,
            "native_addons": [e for e in entries if e.endswith(".node")],
            "entries_sample": entries[:50],
        }
    except (OSError, struct.error, ValueError, UnicodeDecodeError):
        return None


def inspect_js_or_blob(sample: Path) -> dict[str, Any]:
    with sample.open("rb") as f:
        data = f.read(8 * 1024 * 1024)
    domains: Counter[str] = Counter()
    urls: list[str] = []
    seen_urls: set[str] = set()
    for m in URL_RE.findall(data):
        u = m.decode("ascii", errors="ignore").rstrip(".,;:)'\"]>\\")
        if u not in seen_urls:
            seen_urls.add(u)
            urls.append(u)
            host = (urlparse(u).hostname or "").lower()
            if host:
                domains[host] += 1

    secrets = [name for name, pat in SECRET_PATTERNS.items() if pat.search(data)]
    return {
        "format": sample.suffix.lstrip(".") or "text",
        "top_domains": [{"domain": d, "count": c} for d, c in domains.most_common(20)],
        "urls": urls[:40],
        "secret_patterns": secrets,
    }


def run_web_analysis(
    project: Project,
    sample_override: Path | None = None,
    root: Path | None = None,
) -> dict[str, Any]:
    sample = sample_override or project.primary_sample
    if sample is None or not sample.is_file():
        raise FileNotFoundError(f"Amostra não encontrada no projeto '{project.slug}'.")

    suffix = sample.suffix.lower()
    result: dict[str, Any]
    with sample.open("rb") as f:
        head = f.read(16)

    if head.startswith(b"\x00asm") or suffix == ".wasm":
        with sample.open("rb") as f:
            parsed = parse_wasm_sections(f.read(16 * 1024 * 1024))
        result = parsed or {"format": "wasm", "section_count": 0, "sections": []}
    elif suffix == ".asar":
        parsed = parse_asar_header(sample)
        result = parsed or {"format": "asar", "entry_count": 0, "entries_sample": []}
    elif suffix in (".jar", ".war") and zipfile.is_zipfile(sample):
        with zipfile.ZipFile(sample, "r") as zf:
            names = zf.namelist()
            manifest_attrs: dict[str, str] = {}
            if "META-INF/MANIFEST.MF" in names:
                text = zf.read("META-INF/MANIFEST.MF").decode("utf-8", errors="replace")
                for line in text.splitlines():
                    if ":" in line:
                        k, v = line.split(":", 1)
                        manifest_attrs[k.strip()] = v.strip()
            result = {
                "format": suffix.lstrip("."),
                "entry_count": len(names),
                "class_count": sum(1 for n in names if n.endswith(".class")),
                "manifest": manifest_attrs,
            }
    else:
        result = inspect_js_or_blob(sample)

    now = utc_now_iso()
    payload = {"project": project.slug, "sample_name": sample.name, "timestamp": now, **result}
    project.analysis_dir.mkdir(parents=True, exist_ok=True)
    out_path = project.analysis_dir / "web.json"
    out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    record_run(
        project_slug=project.slug,
        kind="web",
        status="ok",
        created_at=now,
        command=f"web {sample.name}",
        output_path=str(out_path),
        root=root,
    )
    return payload

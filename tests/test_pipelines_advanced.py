"""Tests for native ELF security posture, WASM/ASAR/JS web analyzer, and AXML parser."""

from __future__ import annotations

import json
import struct
from pathlib import Path

from rlab.core.project import create_project
from rlab.pipelines.native import analyze_elf_security, run_native_analysis
from rlab.pipelines.web import parse_asar_header, parse_wasm_sections, run_web_analysis


def _make_lab(tmp_path: Path) -> Path:
    lab = tmp_path / "lab"
    (lab / "tools").mkdir(parents=True)
    (lab / "projects").mkdir()
    src = Path(__file__).resolve().parent.parent / "tools" / "registry.toml"
    (lab / "tools" / "registry.toml").write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    return lab


def test_parse_wasm_sections() -> None:
    # Minimal WASM v1 with custom section "name" + empty type section
    custom_payload = bytes([4]) + b"name" + b"abc"
    wasm = (
        b"\x00asm\x01\x00\x00\x00"
        + bytes([0, len(custom_payload)])
        + custom_payload
        + bytes([1, 1, 0])
    )
    info = parse_wasm_sections(wasm)
    assert info is not None
    assert info["version"] == 1
    assert info["section_count"] == 2
    assert info["sections"][0]["name"] == "custom"
    assert info["sections"][0]["custom_name"] == "name"
    assert info["sections"][1]["name"] == "type"


def test_parse_asar_header_and_web_pipeline(tmp_path: Path) -> None:
    lab = _make_lab(tmp_path)
    header_obj = {
        "files": {
            "package.json": {"size": 10, "offset": "0"},
            "src": {"files": {"main.js": {"size": 20, "offset": "10"}}},
            "addon.node": {"size": 30, "offset": "30"},
        }
    }
    raw_json = json.dumps(header_obj).encode("utf-8")
    asar_bytes = struct.pack("<IIII", 4, len(raw_json) + 8, len(raw_json) + 4, len(raw_json)) + raw_json
    asar_path = tmp_path / "app.asar"
    asar_path.write_bytes(asar_bytes)

    parsed = parse_asar_header(asar_path)
    assert parsed is not None
    assert parsed["entry_count"] == 3
    assert parsed["has_package_json"] is True
    assert parsed["native_addons"] == ["addon.node"]

    project = create_project("Electron Demo", sample_path=asar_path, isolation="local", root=lab)
    data = run_web_analysis(project, root=lab)
    assert data["format"] == "asar"
    assert (project.analysis_dir / "web.json").is_file()


def test_analyze_real_system_elf(tmp_path: Path) -> None:
    elf_path = Path("/usr/bin/file")
    if not elf_path.is_file():
        return
    info = analyze_elf_security(elf_path)
    assert info["machine"] != "unknown"
    assert "nx" in info["mitigations"]
    assert "pie" in info["mitigations"]
    assert "relro" in info["mitigations"]
    assert isinstance(info["needed_libs"], list)

    lab = _make_lab(tmp_path)
    project = create_project("Native ELF Demo", sample_path=elf_path, isolation="local", root=lab)
    res = run_native_analysis(project, root=lab)
    assert res["mitigations"]["nx"] is True
    assert (project.analysis_dir / "native.json").is_file()

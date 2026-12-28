"""Tests for the pure-Python DEX parser and AI-ready Blueprint exporter."""

from __future__ import annotations

import json
import struct
from pathlib import Path

from fastapi.testclient import TestClient

from rlab.core.blueprint import build_blueprint
from rlab.core.project import create_project
from rlab.pipelines.dex_parser import parse_dex_bytes
from rlab.web.app import create_app


def _build_minimal_dex() -> bytes:
    """Build a valid tiny Dalvik DEX v035 buffer with 1 class, 1 superclass, and 1 method."""
    strings = [
        "Lcom/example/app/MainActivity;",
        "Landroidx/appcompat/app/AppCompatActivity;",
        "onCreate",
    ]
    header_size = 112
    str_ids_off = header_size
    str_ids_size = len(strings)
    type_ids_off = str_ids_off + str_ids_size * 4
    type_ids_size = 2
    method_ids_off = type_ids_off + type_ids_size * 4
    method_ids_size = 1
    class_defs_off = method_ids_off + method_ids_size * 8
    class_defs_size = 1
    data_off = class_defs_off + class_defs_size * 32

    str_data = bytearray()
    str_offsets = []
    for s in strings:
        str_offsets.append(data_off + len(str_data))
        encoded = s.encode("utf-8")
        str_data.append(len(encoded))
        str_data.extend(encoded)
        str_data.append(0)

    header = bytearray(header_size)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into(
        "<IIIIIIIIIIII",
        header,
        56,
        str_ids_size,
        str_ids_off,
        type_ids_size,
        type_ids_off,
        0,
        0,
        0,
        0,
        method_ids_size,
        method_ids_off,
        class_defs_size,
        class_defs_off,
    )

    body = bytearray()
    for off in str_offsets:
        body.extend(struct.pack("<I", off))
    body.extend(struct.pack("<II", 0, 1))  # type_ids: string 0 and string 1
    body.extend(struct.pack("<HHI", 0, 0, 2))  # method_ids: class type 0, name string 2 ("onCreate")
    body.extend(struct.pack("<IIIIIIII", 0, 0x0001, 1, 0, 0xFFFFFFFF, 0, 0, 0))  # class_def
    return bytes(header + body + str_data)


def test_parse_dex_bytes_reads_class_hierarchy_and_methods() -> None:
    dex = _build_minimal_dex()
    parsed = parse_dex_bytes(dex, source_name="classes.dex")
    assert parsed is not None
    assert parsed["version"] == "035"
    assert parsed["class_count"] == 1
    assert parsed["method_count"] == 1
    assert parsed["roles"]["activity"] == 1
    cls = parsed["key_classes"][0]
    assert cls["name"] == "com.example.app.MainActivity"
    assert cls["superclass"] == "androidx.appcompat.app.AppCompatActivity"
    assert cls["role"] == "activity"
    assert "onCreate" in cls["methods"]


def test_blueprint_generation_and_web_downloads(tmp_path: Path) -> None:
    lab = tmp_path / "lab"
    (lab / "tools").mkdir(parents=True)
    (lab / "projects").mkdir()
    src_reg = Path(__file__).resolve().parent.parent / "tools" / "registry.toml"
    (lab / "tools" / "registry.toml").write_text(src_reg.read_text(encoding="utf-8"), encoding="utf-8")

    sample = tmp_path / "app.bin"
    sample.write_bytes(b"demo")
    project = create_project("BP Demo", sample_path=sample, isolation="local", root=lab)
    apk_dir = project.extracted_dir / "apk_contents"
    apk_dir.mkdir(parents=True)
    (apk_dir / "classes.dex").write_bytes(_build_minimal_dex())
    (project.analysis_dir / "mobile.json").write_text(
        json.dumps(
            {
                "dex_count": 1,
                "dex_total_bytes": 100,
                "urls": ["https://api.demo.invalid/v1/login", "https://api.demo.invalid/v1/profile"],
                "top_domains": [{"domain": "api.demo.invalid", "count": 2}],
                "dangerous_permissions": ["android.permission.CAMERA"],
                "ipv4": [],
                "keywords": ["Retrofit"],
                "native_libs": [],
                "abis": [],
                "is_likely_split_base": True,
            }
        ),
        encoding="utf-8",
    )

    bp, json_path, md_path = build_blueprint(project, root=lab)
    assert json_path.is_file()
    assert md_path.is_file()
    assert bp["architecture"]["dex_summary"]["total_classes"] == 1
    assert "api.demo.invalid" in md_path.read_text(encoding="utf-8")
    assert "MainActivity" in md_path.read_text(encoding="utf-8")

    client = TestClient(create_app(root=lab))
    res = client.get("/projects/bp-demo")
    assert res.status_code == 200
    assert "Blueprint AI" in res.text
    assert client.get("/projects/bp-demo/blueprint.md").status_code == 200
    assert client.get("/projects/bp-demo/blueprint.json").status_code == 200

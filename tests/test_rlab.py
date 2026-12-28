"""Unit and integration tests for ReverseLab MVP."""

from __future__ import annotations

import json
import stat
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from rlab.cli import app
from rlab.core.project import create_project, detect_target_type, list_projects, load_project
from rlab.core.report import generate_html_report
from rlab.core.runner import RunConfig, build_podman_command
from rlab.core.tools import get_system_resources, load_registry
from rlab.pipelines.triage import run_triage, shannon_entropy

runner = CliRunner()


def _make_lab(tmp_path: Path) -> Path:
    lab = tmp_path / "lab"
    (lab / "tools").mkdir(parents=True)
    (lab / "projects").mkdir()
    src_registry = Path(__file__).resolve().parent.parent / "tools" / "registry.toml"
    (lab / "tools" / "registry.toml").write_text(src_registry.read_text(encoding="utf-8"), encoding="utf-8")
    return lab


def test_registry_and_resources(tmp_path: Path) -> None:
    lab = _make_lab(tmp_path)
    defaults, tools = load_registry(lab)
    assert defaults["container_network"] == "none"
    assert defaults["max_java_heap_mb"] == 1536
    assert any(t.id == "file" for t in tools)
    assert any(t.id == "ghidra" for t in tools)

    res = get_system_resources(lab)
    assert res["cpu_count"] >= 1
    assert res["disk_total_gb"] > 0


def test_create_project_copies_readonly_sample(tmp_path: Path) -> None:
    lab = _make_lab(tmp_path)
    sample = tmp_path / "hello.wasm"
    sample.write_bytes(b"\x00asm\x01\x00\x00\x00" + b"http://example.com/api password=123")

    project = create_project("Meu Alvo!", sample_path=sample, isolation="hybrid", root=lab)
    assert project.slug == "meu-alvo"
    assert project.target_type == "web"
    assert project.primary_sample is not None
    assert project.primary_sample.is_file()
    mode = stat.S_IMODE(project.primary_sample.stat().st_mode)
    assert mode == 0o444

    loaded = load_project("meu-alvo", root=lab)
    assert loaded.sample_sha256 == project.sample_sha256
    assert len(list_projects(root=lab)) == 1

    with pytest.raises(FileExistsError):
        create_project("Meu Alvo!", root=lab)


def test_detect_target_types(tmp_path: Path) -> None:
    elf = tmp_path / "bin"
    elf.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 16)
    assert detect_target_type(elf) == "native"

    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK\x03\x04" + b"\x00" * 16)
    assert detect_target_type(apk) == "mobile"

    wasm = tmp_path / "mod.bin"
    wasm.write_bytes(b"\x00asm\x01\x00\x00\x00")
    assert detect_target_type(wasm) == "web"


def test_triage_and_report_on_apk(tmp_path: Path) -> None:
    lab = _make_lab(tmp_path)
    apk = tmp_path / "demo.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", "manifest https://c2.example.invalid/check")
        zf.writestr("classes.dex", "dex\n035\x00 password 10.0.0.5")
        zf.writestr("lib/arm64-v8a/libnative.so", "\x7fELF")

    project = create_project("Demo APK", sample_path=apk, isolation="local", root=lab)
    data = run_triage(project, root=lab)
    assert data["archive"]["kind"] == "apk"
    assert data["archive"]["has_dex"] is True
    assert data["archive"]["has_native_libs"] is True
    assert "https://c2.example.invalid/check" in data["indicators"]["urls"]
    assert "10.0.0.5" in data["indicators"]["ipv4"]
    assert "password" in data["indicators"]["keyword_hits"]

    triage_json = project.analysis_dir / "triage.json"
    assert triage_json.is_file()
    assert (project.analysis_dir / "triage.md").is_file()
    parsed = json.loads(triage_json.read_text(encoding="utf-8"))
    assert parsed["hashes"]["sha256"] == project.sample_sha256

    report_path = generate_html_report(project)
    assert report_path.is_file()
    html_text = report_path.read_text(encoding="utf-8")
    assert "Demo APK" in html_text
    assert "c2.example.invalid" in html_text


def test_entropy_and_podman_command(tmp_path: Path) -> None:
    assert shannon_entropy(b"\x00" * 100) == 0.0
    assert shannon_entropy(bytes(range(256))) == 8.0

    lab = _make_lab(tmp_path)
    project = create_project("Sandbox Test", root=lab)
    cmd = build_podman_command(project, ["/bin/bash"], RunConfig(mode="podman"), interactive=True, root=lab)
    assert "--network=none" in cmd
    assert "--memory=1536m" in cmd
    assert "--security-opt=no-new-privileges" in cmd
    assert any(arg.endswith(":/tools:ro,Z") for arg in cmd)
    assert any(arg.endswith(":/workspace/samples:ro,Z") for arg in cmd)


def test_cli_workflow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lab = _make_lab(tmp_path)
    monkeypatch.setenv("RLAB_HOME", str(lab))

    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"https://example.org/payload secret token 192.168.1.10")

    res_doctor = runner.invoke(app, ["doctor"])
    assert res_doctor.exit_code == 0
    assert "ReverseLab Doctor" in res_doctor.stdout

    res_init = runner.invoke(app, ["init", "cli-demo", "--sample", str(sample)])
    assert res_init.exit_code == 0

    res_list = runner.invoke(app, ["list"])
    assert res_list.exit_code == 0
    assert "cli-demo" in res_list.stdout

    res_triage = runner.invoke(app, ["triage", "cli-demo"])
    assert res_triage.exit_code == 0
    assert "Triagem Concluída" in res_triage.stdout

    res_report = runner.invoke(app, ["report", "cli-demo"])
    assert res_report.exit_code == 0

    res_shell = runner.invoke(app, ["shell", "cli-demo", "--mode", "podman", "--dry-run"])
    assert res_shell.exit_code == 0
    assert "podman run" in res_shell.stdout
    assert "--network=none" in res_shell.stdout

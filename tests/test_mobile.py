"""Tests for Phase 4 mobile APK deep pipeline, zip-slip protection, and enriched HTML report."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

from typer.testing import CliRunner

from rlab.cli import app
from rlab.core.project import create_project
from rlab.core.report import generate_html_report
from rlab.pipelines.mobile import run_mobile_analysis
from rlab.pipelines.triage import run_triage

runner = CliRunner()


def _make_lab(tmp_path: Path) -> Path:
    lab = tmp_path / "lab"
    (lab / "tools" / "rules").mkdir(parents=True)
    (lab / "projects").mkdir()
    root_repo = Path(__file__).resolve().parent.parent
    (lab / "tools" / "registry.toml").write_text(
        (root_repo / "tools" / "registry.toml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (lab / "tools" / "rules" / "base_indicators.yar").write_text(
        (root_repo / "tools" / "rules" / "base_indicators.yar").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    return lab


def test_deflated_apk_deep_analysis_and_zip_slip(tmp_path: Path) -> None:
    lab = _make_lab(tmp_path)
    apk = tmp_path / "real_like.apk"
    # Use ZIP_DEFLATED so raw-byte scan on the APK won't see the strings directly.
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", "android.permission.INTERNET android.permission.READ_SMS")
        zf.writestr(
            "classes.dex",
            "dex\n035\x00 DexClassLoader https://api.mobile.invalid/v1 https://api.mobile.invalid/v2 "
            "http://apache.org/xml/features/disallow-doctype-decl http://schemas.android.com/apk/res/android "
            "203.0.113.9 1.0.0.862 1.3.6.1 0.0.0.0 Runtime.getRuntime "
            "Lcom/demo/auth/LoginActivity; Lcom/demo/auth/TokenHelper; Lcom/google/gson/Gson;",
        )
        zf.writestr("lib/arm64-v8a/libcrypto_custom.so", "\x7fELF secret password http://198.51.100.7/x")
        zf.writestr("../evil.dex", "zip-slip-attempt")

    project = create_project("APK Teste Fogo", sample_path=apk, isolation="local", root=lab)
    mobile_data = run_mobile_analysis(project, run_decompilers=False, root=lab)

    assert mobile_data["has_android_manifest"] is True
    assert mobile_data["dex_count"] == 1  # ../evil.dex was rejected safely
    assert mobile_data["native_lib_count"] == 1
    assert mobile_data["abis"] == ["arm64-v8a"]
    assert "android.permission.READ_SMS" in mobile_data["dangerous_permissions"]
    assert "android.permission.INTERNET" in mobile_data["other_permissions"]
    assert "https://api.mobile.invalid/v1" in mobile_data["urls"]
    assert all("apache.org" not in u and "schemas.android.com" not in u for u in mobile_data["urls"])
    assert mobile_data["boilerplate_url_count"] == 2
    assert mobile_data["top_domains"][0] == {"domain": "api.mobile.invalid", "count": 2}
    assert "203.0.113.9" in mobile_data["ipv4"]
    assert "1.0.0.862" not in mobile_data["ipv4"]
    assert "1.3.6.1" not in mobile_data["ipv4"]
    assert "0.0.0.0" not in mobile_data["ipv4"]
    assert any(p["package"] == "com.demo.auth" and p["classes"] == 2 for p in mobile_data["top_packages"])
    assert "DexClassLoader" in mobile_data["keywords"]
    assert not (lab / "projects" / "apk-teste-fogo" / "extracted" / "evil.dex").exists()
    assert (project.analysis_dir / "mobile.json").is_file()

    # Triage automatically runs mobile pipeline and suppresses false-positive APK packing hint
    triage_data = run_triage(project, root=lab)
    assert triage_data["packed_hint"] is False
    assert "mobile" in triage_data
    assert triage_data["mobile"]["dex_count"] == 1

    report_path = generate_html_report(project)
    html_text = report_path.read_text(encoding="utf-8")
    assert "Análise Profunda Mobile" in html_text
    assert "READ_SMS" in html_text
    assert "api.mobile.invalid" in html_text
    assert "com.demo.auth" in html_text
    assert "libcrypto_custom.so" in html_text
    assert "arm64-v8a" in html_text
    assert "Estrutura do Pacote (APK)" in html_text

    # Confirm mobile.json parses cleanly
    parsed = json.loads((project.analysis_dir / "mobile.json").read_text(encoding="utf-8"))
    assert parsed["native_libs"][0]["abi"] == "arm64-v8a"


def test_cli_mobile_command(tmp_path: Path, monkeypatch) -> None:
    lab = _make_lab(tmp_path)
    monkeypatch.setenv("RLAB_HOME", str(lab))

    apk = tmp_path / "cli.apk"
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", "android.permission.CAMERA")
        zf.writestr("classes.dex", "dex\n035\x00 https://cli.example.invalid/ping")

    assert runner.invoke(app, ["init", "cli-apk", "--sample", str(apk)]).exit_code == 0
    res = runner.invoke(app, ["mobile", "cli-apk", "--no-decompilers"])
    assert res.exit_code == 0
    assert "Análise Mobile Concluída" in res.stdout

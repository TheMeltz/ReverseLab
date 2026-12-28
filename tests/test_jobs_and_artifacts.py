"""Tests for persistent background jobs, error surfacing, topbar CPU/RAM meters, and code viewer."""

from __future__ import annotations

import threading
import time
from pathlib import Path

from fastapi.testclient import TestClient

from rlab.core.jobs import get_project_jobs_summary, start_job
from rlab.core.project import create_project
from rlab.web.app import create_app


def _make_lab(tmp_path: Path) -> Path:
    lab = tmp_path / "lab"
    (lab / "tools").mkdir(parents=True)
    (lab / "projects").mkdir()
    src_registry = Path(__file__).resolve().parent.parent / "tools" / "registry.toml"
    (lab / "tools" / "registry.toml").write_text(src_registry.read_text(encoding="utf-8"), encoding="utf-8")
    return lab


def test_persistent_running_job_survives_navigation_and_deduplicates(tmp_path: Path) -> None:
    lab = _make_lab(tmp_path)
    sample = tmp_path / "target.bin"
    sample.write_bytes(b"https://api.example.org/v1/status token 8.8.8.8")
    project = create_project("Persist Test", sample_path=sample, isolation="local", root=lab)

    gate = threading.Event()
    entered = threading.Event()

    def slow_worker(log):
        log("Processando etapa 1…", "Etapa 1/2")
        entered.set()
        gate.wait(timeout=5.0)
        return "Finalizado OK"

    job1 = start_job(project, kind="triage", label="Triagem Estática", worker=slow_worker, root=lab, wait=False)
    assert entered.wait(timeout=2.0)

    # Submitting the same job kind while running must return the exact same persistent job!
    job2 = start_job(project, kind="triage", label="Triagem Estática", worker=slow_worker, root=lab, wait=False)
    assert job1["id"] == job2["id"]

    client = TestClient(create_app(root=lab))

    # Switching pages / reloading project page while job is running shows persistent running banner & button state
    page = client.get("/projects/persist-test")
    assert page.status_code == 200
    assert "Etapa 1/2" in page.text
    assert "Executando" in page.text

    # Global /api/metrics also reports the active job across other tabs (/tools, /system, /)
    metrics = client.get("/api/metrics").json()
    assert any(j["id"] == job1["id"] for j in metrics["running_jobs"])

    # Let the background job finish
    gate.set()
    for _ in range(30):
        summary = get_project_jobs_summary("persist-test", root=lab)
        if not summary["running"]:
            break
        time.sleep(0.05)

    summary = get_project_jobs_summary("persist-test", root=lab)
    assert summary["jobs"][0]["status"] == "ok"
    assert summary["jobs"][0]["result_summary"] == "Finalizado OK"


def test_server_job_error_persists_and_surfaces_to_client(tmp_path: Path) -> None:
    lab = _make_lab(tmp_path)
    sample = tmp_path / "plain.txt"
    sample.write_bytes(b"just plain text without decompiler")
    create_project("Err Test", sample_path=sample, isolation="local", target_type="generic", root=lab)

    client = TestClient(create_app(root=lab))

    # Trigger async decompile job via API on an unsupported generic file -> fails cleanly in background
    res = client.post("/api/projects/err-test/jobs/decompile")
    assert res.status_code == 202
    job_id = res.json()["job"]["id"]

    for _ in range(40):
        detail = client.get(f"/api/jobs/{job_id}").json()["job"]
        if detail["status"] != "running":
            break
        time.sleep(0.05)

    assert detail["status"] == "error"
    assert "Nenhum decompilador" in detail["error_message"]

    # Reloading /projects/err-test (even from another tab without ?err= query param!) renders the persisted error banner!
    page = client.get("/projects/err-test")
    assert page.status_code == 200
    assert "Nenhum decompilador" in page.text


def test_topbar_meters_prerendered_and_artifact_sandbox(tmp_path: Path) -> None:
    lab = _make_lab(tmp_path)
    sample = tmp_path / "demo.bin"
    sample.write_bytes(b"https://example.org/hello 8.8.4.4")
    create_project("Viewer Demo", sample_path=sample, isolation="local", root=lab)

    client = TestClient(create_app(root=lab))

    home = client.get("/")
    assert home.status_code == 200
    # Topbar CPU & RAM values must be pre-rendered immediately (not stuck on "--")
    assert 'id="tb-cpu-val">--%' not in home.text
    assert 'id="tb-ram-val">--<' not in home.text
    assert 'id="tb-cpu-bar"' in home.text
    assert 'id="tb-ram-bar"' in home.text

    css = client.get("/static/style.css").text
    assert ".meter-track {\n  display: block;" in css
    assert ".meter-fill {\n  display: block;" in css

    # Run triage so analysis/triage.md exists, then read via artifact viewer API
    client.post("/projects/viewer-demo/triage")
    ok_art = client.get("/api/projects/viewer-demo/artifact", params={"path": "analysis/triage.md"})
    assert ok_art.status_code == 200
    assert ok_art.json()["ok"] is True
    assert "Triagem Estática" in ok_art.json()["artifact"]["content"]

    # Path traversal and access to samples/ must be rejected
    bad1 = client.get("/api/projects/viewer-demo/artifact", params={"path": "../../etc/passwd"})
    assert bad1.status_code == 400
    bad2 = client.get("/api/projects/viewer-demo/artifact", params={"path": "samples/demo.bin"})
    assert bad2.status_code == 400

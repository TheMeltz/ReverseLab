"""Tests for the lightweight FastAPI web UI."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from rlab.web.app import create_app


def _make_lab(tmp_path: Path) -> Path:
    lab = tmp_path / "lab"
    (lab / "tools").mkdir(parents=True)
    (lab / "projects").mkdir()
    src_registry = Path(__file__).resolve().parent.parent / "tools" / "registry.toml"
    (lab / "tools" / "registry.toml").write_text(src_registry.read_text(encoding="utf-8"), encoding="utf-8")
    return lab


def test_web_full_project_lifecycle(tmp_path: Path) -> None:
    lab = _make_lab(tmp_path)
    client = TestClient(create_app(root=lab))

    res = client.get("/")
    assert res.status_code == 200
    assert "ReverseLab" in res.text
    assert "Novo Projeto Isolado" in res.text

    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"

    # Create isolated project via multipart upload
    res = client.post(
        "/projects",
        data={"name": "Web Demo", "isolation": "local", "target_type": "auto", "description": "teste"},
        files={"sample": ("demo.bin", b"https://example.invalid/x secret 10.1.2.3", "application/octet-stream")},
        follow_redirects=False,
    )
    assert res.status_code == 303
    assert res.headers["location"].startswith("/projects/web-demo")

    # Project page renders
    res = client.get("/projects/web-demo")
    assert res.status_code == 200
    assert "Web Demo" in res.text
    assert "demo.bin" in res.text

    # Trigger triage
    res = client.post("/projects/web-demo/triage", follow_redirects=True)
    assert res.status_code == 200
    assert "https://example.invalid/x" in res.text
    assert "10.1.2.3" in res.text
    assert "secret" in res.text

    # Save notes
    res = client.post(
        "/projects/web-demo/notes",
        data={"notes": "# Notas\nAchado crítico confirmado."},
        follow_redirects=True,
    )
    assert res.status_code == 200
    assert "Achado crítico confirmado." in res.text

    # Generate and fetch HTML report
    res = client.post("/projects/web-demo/report", follow_redirects=True)
    assert res.status_code == 200
    res = client.get("/projects/web-demo/report")
    assert res.status_code == 200
    assert "Achado crítico confirmado." in res.text

    # Download triage.md and verify pipeline parity routes
    assert client.get("/projects/web-demo/triage.md").status_code == 200
    res = client.post("/projects/web-demo/deep", follow_redirects=True)
    assert res.status_code == 200
    res = client.post("/projects/web-demo/blueprint", follow_redirects=True)
    assert res.status_code == 200
    assert client.get("/projects/web-demo/blueprint.md").status_code == 200
    assert client.get("/projects/web-demo/blueprint.json").status_code == 200

    # Delete project route
    res = client.post("/projects/web-demo/delete", follow_redirects=True)
    assert res.status_code == 200
    assert not (lab / "projects" / "web-demo").exists()

    # Tools catalog + filters
    res = client.get("/tools?layer=triage&status=ok")
    assert res.status_code == 200
    assert "strings" in res.text

    # Live Colab-style CPU/RAM metrics API and /system page
    res = client.get("/api/metrics")
    assert res.status_code == 200
    metrics = res.json()
    assert "cpu_percent" in metrics
    assert len(metrics["cpu_cores"]) >= 1
    assert metrics["ram"]["total_mb"] > 0

    res = client.get("/system")
    assert res.status_code == 200
    assert "Recursos do Sistema" in res.text

    # Settings sliders page and persistence
    res = client.get("/settings")
    assert res.status_code == 200
    assert "Configurações" in res.text

    res = client.post(
        "/settings",
        data={
            "java_heap_mb": 2048,
            "jadx_threads": 4,
            "apktool_timeout_s": 420,
            "jadx_timeout_s": 720,
            "podman_memory_mb": 1792,
            "podman_pids_limit": 512,
            "default_isolation": "podman",
            "metrics_interval_s": 3,
        },
        follow_redirects=True,
    )
    assert res.status_code == 200
    assert "2048 MiB" in res.text
    assert "4 thr" in res.text

"""FastAPI application for ReverseLab — persistent job engine & decompiler workbench."""

from __future__ import annotations

import hmac
import json
import logging
import os
import shutil
import subprocess
import tempfile
import time
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus, urlparse

import anyio
from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from rlab.config import get_lab_root, get_tools_bin_dir
from rlab.core.blueprint import build_blueprint
from rlab.core.db import delete_project_records, list_runs
from rlab.core.decompiler import (
    decompile_single_class,
    list_decompiled_artifacts,
    read_decompiled_artifact,
    run_project_decompile,
)
from rlab.core.jobs import (
    cleanup_orphaned_jobs,
    get_global_running_jobs,
    get_job_with_log,
    get_project_jobs_summary,
    start_job,
)
from rlab.core.metrics import collect_metrics
from rlab.core.project import Project, create_project, list_projects, load_project
from rlab.core.report import generate_html_report
from rlab.core.runner import RunConfig, format_shell_command, resolve_effective_mode
from rlab.core.settings import load_settings, save_settings
from rlab.core.tools import get_system_resources, load_registry, resolve_binary
from rlab.pipelines.mobile import run_mobile_analysis
from rlab.pipelines.native import run_native_analysis
from rlab.pipelines.triage import run_triage
from rlab.pipelines.web import run_web_analysis

WEB_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = WEB_DIR / "templates"
STATIC_DIR = WEB_DIR / "static"
ASSET_VERSION = "20261228-3"
MAX_UPLOAD_BYTES = int(os.environ.get("RLAB_MAX_UPLOAD_MB", "512")) * 1024 * 1024

LOG_BUFFER: deque[str] = deque(maxlen=200)
_LOG_LOGGER = logging.getLogger("reverselab")


class _MemoryLogHandler(logging.Handler):
    """Keeps recent application events available in the Web UI for diagnostics."""

    def emit(self, record: logging.LogRecord) -> None:
        try:
            LOG_BUFFER.append(self.format(record))
        except Exception:  # noqa: BLE001
            pass


if not any(isinstance(h, _MemoryLogHandler) for h in _LOG_LOGGER.handlers):
    _LOG_LOGGER.setLevel(logging.INFO)
    _LOG_LOGGER.propagate = False
    _handler = _MemoryLogHandler()
    _handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s", "%H:%M:%S"))
    _LOG_LOGGER.addHandler(_handler)
    _stream = logging.StreamHandler()
    _stream.setFormatter(logging.Formatter("[%(levelname)s] %(name)s: %(message)s"))
    _LOG_LOGGER.addHandler(_stream)
logger = logging.getLogger("reverselab.web")


def _read_json_safe(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _group_endpoints_by_host(urls: list[str]) -> list[dict[str, Any]]:
    grouped: dict[str, list[str]] = defaultdict(list)
    seen: dict[str, set[str]] = defaultdict(set)
    for u in urls:
        try:
            p = urlparse(u)
            host = (p.hostname or "").lower()
            if not host:
                continue
            route = p.path or "/"
            if p.query:
                route = f"{route}?{p.query[:70]}"
            if route not in seen[host]:
                seen[host].add(route)
                grouped[host].append(route)
        except ValueError:
            continue
    return [
        {"host": h, "routes": routes[:15], "full_count": len(routes)}
        for h, routes in sorted(grouped.items(), key=lambda kv: -len(kv[1]))
    ]


def create_app(root: Path | None = None) -> FastAPI:
    app = FastAPI(title="ReverseLab", docs_url=None, redoc_url=None)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

    def _current_root() -> Path:
        return root or get_lab_root()

    cleanup_orphaned_jobs(_current_root())

    @app.middleware("http")
    async def _security_guard(request: Request, call_next):
        # Optional shared-secret protection when RLAB_WEB_TOKEN is set.
        token = os.environ.get("RLAB_WEB_TOKEN")
        if token:
            provided = request.headers.get("x-rlab-token") or request.cookies.get("rlab_token") or ""
            if not hmac.compare_digest(provided, token):
                return JSONResponse({"ok": False, "error": "Não autorizado."}, status_code=401)
        # Defense-in-depth against cross-site form POSTs when an Origin header is present.
        origin = request.headers.get("origin")
        if origin and request.method in ("POST", "PUT", "PATCH", "DELETE"):
            try:
                origin_host = (urlparse(origin).hostname or "").lower()
            except ValueError:
                origin_host = ""
            if origin_host != (request.url.hostname or "").lower():
                return JSONResponse({"ok": False, "error": "Origem não permitida."}, status_code=403)
        started = time.monotonic()
        try:
            response = await call_next(request)
        except Exception:
            logger.exception("Erro não tratado em %s %s", request.method, request.url.path)
            raise
        elapsed = time.monotonic() - started
        if response.status_code >= 400 or request.method == "POST" or elapsed > 2.0:
            logger.info(
                "%s %s -> %d (%.2fs)",
                request.method,
                request.url.path,
                response.status_code,
                elapsed,
            )
        return response

    def _shared(r: Path, active_nav: str, active_slug: str = "") -> dict[str, Any]:
        return {
            "app_version": ASSET_VERSION,
            "active_nav": active_nav,
            "active_slug": active_slug,
            "settings": load_settings(r),
            "nav_resources": get_system_resources(r),
            "initial_metrics": collect_metrics(),
            "global_running_jobs": get_global_running_jobs(r),
        }

    def _build_job_worker(project: Project, kind: str, r: Path):
        if kind == "triage":
            def _w(log):
                log(f"Iniciando triagem estática em {project.sample_name or project.slug}…", "Calculando hashes & YARA")
                res = run_triage(project, run_mobile=(project.target_type == "mobile"), root=r)
                return f"Triagem concluída ({res['file_type'][:60]})"
            return "Triagem Estática", _w

        if kind == "deep":
            if project.target_type == "mobile":
                def _w(log):
                    log("Extraindo DEX, Manifest binário (AXML), certificados e libs .so…", "Analisando APK/DEX")
                    res = run_mobile_analysis(project, run_decompilers=False, root=r)
                    return f"Análise mobile concluída ({res['dex_count']} DEX, {len(res['permissions_found'])} permissões)"
                return "Análise Profunda Mobile", _w
            if project.target_type == "native":
                def _w(log):
                    log("Verificando mitigações ELF (NX, PIE, RELRO, Canary) e símbolos…", "Analisando ELF")
                    res = run_native_analysis(project, root=r)
                    return f"Análise ELF concluída ({res['machine']})"
                return "Análise Profunda ELF", _w

            def _w(log):
                log("Inspecionando estrutura Web / WASM / ASAR / JAR…", "Analisando pacote Web")
                res = run_web_analysis(project, root=r)
                return f"Análise Web concluída (formato: {res.get('format')})"
            return "Análise Profunda Web", _w

        if kind == "blueprint":
            def _w(log):
                log("Mapeando hierarquia real de classes/métodos DEX e contratos de rede…", "Construindo Blueprint AI")
                bp, _, _ = build_blueprint(project, include_dex_parse=True, root=r)
                dex_sum = bp.get("architecture", {}).get("dex_summary")
                if dex_sum:
                    return f"Blueprint gerado ({dex_sum['total_classes']:,} classes, {dex_sum['total_methods']:,} métodos)"
                return "Blueprint arquitetural gerado."
            return "Blueprint AI", _w

        if kind == "decompile":
            def _w(log):
                res = run_project_decompile(project, root=r, log=log)
                msg = "Decompilação concluída: " + ", ".join(res["steps"])
                if res.get("warnings"):
                    msg += f" ({len(res['warnings'])} aviso(s))"
                return msg
            return "Decompilação", _w

        if kind == "report":
            def _w(log):
                log("Consolidando artefatos em report.html offline…", "Gerando HTML")
                out = generate_html_report(project)
                return f"Relatório gerado ({out.name})"
            return "Relatório HTML", _w

        raise ValueError(f"Tipo de job desconhecido: {kind}")

    def _load_project_context(project: Project, r: Path) -> dict[str, Any]:
        triage_data = _read_json_safe(project.analysis_dir / "triage.json")
        mobile_data = _read_json_safe(project.analysis_dir / "mobile.json") or (
            triage_data.get("mobile") if triage_data else None
        )
        dex_arch = _read_json_safe(project.analysis_dir / "dex_architecture.json")
        native_data = _read_json_safe(project.analysis_dir / "native.json") or (
            (triage_data.get("elf") or {}).get("security") if triage_data else None
        )
        web_data = _read_json_safe(project.analysis_dir / "web.json")

        # Group YARA hits cleanly by rule name + targets
        yara_grouped: list[dict[str, Any]] = []
        raw_yara = list((triage_data or {}).get("yara_hits", []))
        if mobile_data and mobile_data.get("yara_hits"):
            seen = {(h["rule"], h.get("target", "")) for h in raw_yara}
            for h in mobile_data["yara_hits"]:
                if (h["rule"], h.get("target", "")) not in seen:
                    raw_yara.append(h)
        if raw_yara:
            counts = Counter(h["rule"] for h in raw_yara)
            targets_by_rule: dict[str, list[str]] = {}
            for h in raw_yara:
                t = h.get("target")
                if t:
                    targets_by_rule.setdefault(h["rule"], [])
                    if t not in targets_by_rule[h["rule"]]:
                        targets_by_rule[h["rule"]].append(t)
            for rule, count in counts.most_common():
                yara_grouped.append(
                    {"rule": rule, "count": count, "targets": targets_by_rule.get(rule, [])[:6]}
                )

        endpoints_grouped = _group_endpoints_by_host(mobile_data.get("urls", [])) if mobile_data else []

        notes = project.notes_path.read_text(encoding="utf-8") if project.notes_path.is_file() else ""
        runs = list_runs(project.slug, root=r)
        jobs_summary = get_project_jobs_summary(project.slug, root=r)
        artifacts = list_decompiled_artifacts(project)

        bp_md_path = project.analysis_dir / "BLUEPRINT.md"
        bp_json_path = project.analysis_dir / "blueprint.json"
        blueprint_md = bp_md_path.read_text(encoding="utf-8") if bp_md_path.is_file() else ""

        tools_bin = get_tools_bin_dir(r)
        decompile_tools = {
            "jadx": resolve_binary("jadx", tools_bin) is not None,
            "apktool": resolve_binary("apktool", tools_bin) is not None,
            "wasm2wat": resolve_binary("wasm2wat", tools_bin) is not None,
            "rizin": resolve_binary("rizin", tools_bin) is not None,
        }

        cfg = load_settings(r)
        effective_mode = resolve_effective_mode(project)
        shell_cmd_preview = format_shell_command(
            project,
            RunConfig(
                mode=effective_mode,
                memory=f"{cfg['podman_memory_mb']}m",
                pids_limit=cfg["podman_pids_limit"],
                allow_network=cfg["podman_allow_network"],
            ),
            root=r,
        )

        initial_artifact = None
        if artifacts["files"]:
            try:
                initial_artifact = read_decompiled_artifact(project, artifacts["files"][0]["path"])
            except (OSError, ValueError, FileNotFoundError):
                initial_artifact = None

        return {
            "project": project,
            "triage": triage_data,
            "mobile": mobile_data,
            "dex_arch": dex_arch,
            "native": native_data,
            "web_data": web_data,
            "yara_grouped": yara_grouped,
            "endpoints_grouped": endpoints_grouped,
            "notes": notes,
            "runs": runs,
            "jobs_summary": jobs_summary,
            "artifacts": artifacts,
            "initial_artifact": initial_artifact,
            "has_triage": triage_data is not None,
            "has_deep": any(x is not None for x in (mobile_data, native_data, web_data)),
            "has_decompile": len(artifacts["files"]) > 0 and (artifacts["has_apktool"] or artifacts["has_jadx"] or any(f["category"] in ("wasm-wat", "rizin") for f in artifacts["files"])),
            "has_report": (project.path / "report.html").is_file(),
            "blueprint_md": blueprint_md,
            "has_blueprint": bp_json_path.is_file() and bp_md_path.is_file(),
            "shell_cmd_preview": shell_cmd_preview,
            "decompile_tools": decompile_tools,
        }

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request, msg: str | None = None, err: str | None = None) -> HTMLResponse:
        r = _current_root()
        projects = list_projects(r)
        running_by_slug = {j["project_slug"] for j in get_global_running_jobs(r)}
        project_rows = [
            {
                "project": p,
                "is_running": p.slug in running_by_slug,
                "has_triage": (p.analysis_dir / "triage.json").is_file(),
                "has_blueprint": (p.analysis_dir / "BLUEPRINT.md").is_file(),
                "has_report": (p.path / "report.html").is_file(),
            }
            for p in projects
        ]
        return templates.TemplateResponse(
            request=request,
            name="index.html",
            context={
                **_shared(r, "projects"),
                "project_rows": project_rows,
                "msg": msg,
                "err": err,
            },
        )

    @app.post("/projects")
    async def create_project_route(
        request: Request,
        name: str = Form(...),
        isolation: str = Form(""),
        target_type: str = Form("auto"),
        description: str = Form(""),
        sample: UploadFile | None = File(None),
    ) -> Response:
        started = time.monotonic()
        is_xhr = request.headers.get("x-requested-with") == "XMLHttpRequest"
        r = _current_root()
        cfg = load_settings(r)
        eff_isolation = isolation or cfg["default_isolation"]
        logger.info(
            "Criação de projeto iniciada: name=%r target=%s isolation=%s sample=%s",
            name,
            target_type,
            eff_isolation,
            sample.filename if sample else None,
        )
        tmp_dir: Path | None = None
        sample_path: Path | None = None
        try:
            if sample is not None and sample.filename:
                safe_name = Path(sample.filename.replace("\\", "/")).name
                if not safe_name or safe_name in (".", ".."):
                    raise ValueError("Nome de arquivo inválido.")
                tmp_dir = Path(tempfile.mkdtemp(prefix="rlab_upload_"))
                sample_path = tmp_dir / safe_name
                written = 0
                with sample_path.open("wb") as out:
                    while chunk := await sample.read(1024 * 1024):
                        written += len(chunk)
                        if written > MAX_UPLOAD_BYTES:
                            raise ValueError(f"Amostra excede o limite de {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB.")
                        out.write(chunk)
                logger.info("Amostra recebida: %s (%d bytes em %.1fs)", safe_name, written, time.monotonic() - started)

            project = await anyio.to_thread.run_sync(
                lambda: create_project(
                    name=name,
                    sample_path=sample_path,
                    isolation=eff_isolation,
                    target_type=target_type,
                    description=description,
                    root=r,
                )
            )
            url = f"/projects/{project.slug}?msg={quote_plus('Projeto criado.')}"
            logger.info("Projeto criado: %s em %.1fs", project.slug, time.monotonic() - started)
            if is_xhr:
                return JSONResponse({"ok": True, "url": url}, status_code=201)
            return RedirectResponse(url=url, status_code=303)
        except Exception as exc:  # noqa: BLE001
            msg = str(exc) or exc.__class__.__name__
            logger.exception("Falha ao criar projeto %r: %s", name, msg)
            if is_xhr:
                return JSONResponse({"ok": False, "error": msg}, status_code=400)
            return RedirectResponse(url=f"/?err={quote_plus(msg[:400])}", status_code=303)
        finally:
            if tmp_dir and tmp_dir.exists():
                shutil.rmtree(tmp_dir, ignore_errors=True)

    @app.get("/projects/{slug}", response_class=HTMLResponse)
    def project_detail(
        request: Request,
        slug: str,
        msg: str | None = None,
        err: str | None = None,
    ) -> HTMLResponse:
        r = _current_root()
        try:
            project = load_project(slug, root=r)
        except (FileNotFoundError, ValueError) as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        return templates.TemplateResponse(
            request=request,
            name="project.html",
            context={
                **_shared(r, "projects", project.slug),
                **_load_project_context(project, r),
                "msg": msg,
                "err": err,
            },
        )

    # --- Asynchronous Persistent Background Job API (used by live Web UI) ---

    @app.post("/api/projects/{slug}/jobs/{kind}")
    def api_start_job(slug: str, kind: str) -> JSONResponse:
        r = _current_root()
        try:
            project = load_project(slug, root=r)
            label, worker = _build_job_worker(project, kind, r)
            job = start_job(project, kind=kind, label=label, worker=worker, root=r, wait=False)
            return JSONResponse({"ok": True, "job": job}, status_code=202)
        except FileNotFoundError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=404)
        except Exception as exc:  # noqa: BLE001
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    @app.get("/api/projects/{slug}/jobs")
    def api_list_project_jobs(slug: str) -> JSONResponse:
        r = _current_root()
        try:
            project = load_project(slug, root=r)
        except FileNotFoundError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=404)
        return JSONResponse({"ok": True, **get_project_jobs_summary(project.slug, root=r)})

    @app.get("/api/jobs/{job_id}")
    def api_job_detail(job_id: int) -> JSONResponse:
        r = _current_root()
        job = get_job_with_log(job_id, root=r, max_lines=160)
        if not job:
            return JSONResponse({"ok": False, "error": "Job não encontrado."}, status_code=404)
        return JSONResponse({"ok": True, "job": job})

    @app.post("/api/projects/{slug}/decompile-class")
    async def api_decompile_class(
        slug: str,
        class_name: str = Form(...),
        dex_name: str = Form(""),
    ) -> JSONResponse:
        r = _current_root()
        try:
            project = load_project(slug, root=r)
        except FileNotFoundError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=404)

        def _worker(log):
            res = decompile_single_class(
                project,
                class_name=class_name,
                dex_name=dex_name or None,
                root=r,
                log=log,
            )
            return f"Classe {res['class_name']} decompilada ({res['artifact_path']})"

        job = await anyio.to_thread.run_sync(
            lambda: start_job(
                project,
                kind=f"class:{class_name.strip().split('.')[-1]}",
                label=f"jadx {class_name.strip()}",
                worker=_worker,
                root=r,
                wait=True,
            )
        )
        if job["status"] == "error":
            return JSONResponse(
                {"ok": False, "error": job.get("error_message") or "Falha na decompilação.", "job": job},
                status_code=400,
            )

        artifacts = list_decompiled_artifacts(project)
        clean_cls = class_name.strip().strip(";")
        if clean_cls.startswith("L"):
            clean_cls = clean_cls[1:].replace("/", ".")
        expected_rel = f"extracted/jadx/sources/{clean_cls.replace('.', '/')}.java"
        file_payload = None
        try:
            file_payload = read_decompiled_artifact(project, expected_rel)
        except Exception:  # noqa: BLE001
            pass
        return JSONResponse({"ok": True, "job": job, "artifact": file_payload, "artifacts": artifacts})

    @app.get("/api/projects/{slug}/artifact")
    def api_read_artifact(slug: str, path: str = Query(...)) -> JSONResponse:
        r = _current_root()
        try:
            project = load_project(slug, root=r)
            data = read_decompiled_artifact(project, path)
            return JSONResponse({"ok": True, "artifact": data})
        except FileNotFoundError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=404)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    # --- Synchronous Form Fallbacks (also routed through persistent Job table!) ---

    async def _run_sync_form_job(slug: str, kind: str, anchor: str = "") -> RedirectResponse:
        r = _current_root()
        try:
            project = load_project(slug, root=r)
        except FileNotFoundError as exc:
            return RedirectResponse(url=f"/?err={quote_plus(str(exc))}", status_code=303)
        label, worker = _build_job_worker(project, kind, r)
        job = await anyio.to_thread.run_sync(
            lambda: start_job(project, kind=kind, label=label, worker=worker, root=r, wait=True)
        )
        frag = f"#{anchor}" if anchor else ""
        if job["status"] == "error":
            return RedirectResponse(
                url=f"/projects/{project.slug}?err={quote_plus(job.get('error_message') or 'Erro na execução.')}{frag}",
                status_code=303,
            )
        return RedirectResponse(
            url=f"/projects/{project.slug}?msg={quote_plus(job.get('result_summary') or f'{label} concluído.')}{frag}",
            status_code=303,
        )

    @app.post("/projects/{slug}/triage")
    async def trigger_triage(slug: str) -> RedirectResponse:
        return await _run_sync_form_job(slug, "triage")

    @app.post("/projects/{slug}/deep")
    async def trigger_deep_analysis(slug: str) -> RedirectResponse:
        return await _run_sync_form_job(slug, "deep")

    @app.post("/projects/{slug}/decompile")
    async def trigger_decompile(slug: str) -> RedirectResponse:
        return await _run_sync_form_job(slug, "decompile", anchor="code")

    @app.post("/projects/{slug}/blueprint")
    async def trigger_blueprint(slug: str) -> RedirectResponse:
        return await _run_sync_form_job(slug, "blueprint", anchor="blueprint")

    @app.post("/projects/{slug}/report")
    async def build_report(slug: str) -> RedirectResponse:
        return await _run_sync_form_job(slug, "report")

    @app.get("/projects/{slug}/blueprint.md")
    def download_blueprint_md(slug: str) -> FileResponse:
        r = _current_root()
        project = load_project(slug, root=r)
        bp_path = project.analysis_dir / "BLUEPRINT.md"
        if not bp_path.is_file():
            build_blueprint(project, root=r)
        return FileResponse(bp_path, media_type="text/markdown", filename=f"{project.slug}-BLUEPRINT.md")

    @app.get("/projects/{slug}/blueprint.json")
    def download_blueprint_json(slug: str) -> FileResponse:
        r = _current_root()
        project = load_project(slug, root=r)
        bp_path = project.analysis_dir / "blueprint.json"
        if not bp_path.is_file():
            build_blueprint(project, root=r)
        return FileResponse(bp_path, media_type="application/json", filename=f"{project.slug}-blueprint.json")

    @app.get("/projects/{slug}/triage.md")
    def download_triage_md(slug: str) -> FileResponse:
        r = _current_root()
        project = load_project(slug, root=r)
        tpath = project.analysis_dir / "triage.md"
        if not tpath.is_file():
            raise HTTPException(status_code=404, detail="triage.md ainda não gerado.")
        return FileResponse(tpath, media_type="text/markdown", filename=f"{project.slug}-triage.md")

    @app.post("/projects/{slug}/notes")
    def save_notes(slug: str, notes: str = Form(...)) -> RedirectResponse:
        r = _current_root()
        project = load_project(slug, root=r)
        project.notes_path.write_text(notes, encoding="utf-8")
        return RedirectResponse(url=f"/projects/{project.slug}?msg={quote_plus('Notas salvas.')}#notes", status_code=303)

    @app.get("/projects/{slug}/report")
    def view_report(slug: str) -> FileResponse:
        r = _current_root()
        project = load_project(slug, root=r)
        report_path = project.path / "report.html"
        if not report_path.is_file():
            generate_html_report(project)
        return FileResponse(report_path, media_type="text/html")

    @app.post("/projects/{slug}/delete")
    def delete_project(slug: str) -> RedirectResponse:
        r = _current_root()
        try:
            project = load_project(slug, root=r)
        except FileNotFoundError:
            return RedirectResponse(url=f"/?err={quote_plus('Projeto não encontrado.')}", status_code=303)
        try:
            shutil.rmtree(project.path)
        except OSError as exc:
            return RedirectResponse(url=f"/?err={quote_plus(f'Falha ao remover projeto: {exc}')}", status_code=303)
        delete_project_records(project.slug, root=r)
        return RedirectResponse(url=f"/?msg={quote_plus(f'Projeto {slug} removido.')}", status_code=303)

    @app.get("/tools", response_class=HTMLResponse)
    def tools_page(
        request: Request,
        layer: str | None = None,
        status: str | None = None,
    ) -> HTMLResponse:
        r = _current_root()
        defaults, all_tools = load_registry(r)
        layers = sorted({t.layer for t in all_tools})
        filtered = all_tools
        if layer:
            filtered = [t for t in filtered if t.layer == layer]
        if status == "ok":
            filtered = [t for t in filtered if t.available]
        elif status == "missing":
            filtered = [t for t in filtered if not t.available]

        return templates.TemplateResponse(
            request=request,
            name="tools.html",
            context={
                **_shared(r, "tools"),
                "tools": filtered,
                "total": len(all_tools),
                "ok_count": sum(1 for t in all_tools if t.available),
                "layers": layers,
                "selected_layer": layer or "",
                "selected_status": status or "",
                "defaults": defaults,
            },
        )

    @app.get("/system", response_class=HTMLResponse)
    def system_page(request: Request) -> HTMLResponse:
        r = _current_root()
        shared = _shared(r, "system")
        return templates.TemplateResponse(
            request=request,
            name="system.html",
            context={**shared, "metrics": shared["initial_metrics"]},
        )

    @app.get("/settings", response_class=HTMLResponse)
    def settings_page(request: Request, msg: str | None = None) -> HTMLResponse:
        r = _current_root()
        return templates.TemplateResponse(
            request=request,
            name="settings.html",
            context={
                **_shared(r, "settings"),
                "msg": msg,
            },
        )

    @app.post("/settings")
    def update_settings(
        java_heap_mb: int = Form(1536),
        jadx_threads: int = Form(2),
        apktool_timeout_s: int = Form(300),
        jadx_timeout_s: int = Form(600),
        podman_memory_mb: int = Form(1536),
        podman_pids_limit: int = Form(256),
        default_isolation: str = Form("hybrid"),
        podman_allow_network: str | None = Form(None),
        metrics_interval_s: int = Form(2),
    ) -> RedirectResponse:
        r = _current_root()
        try:
            save_settings(
                {
                    "java_heap_mb": java_heap_mb,
                    "jadx_threads": jadx_threads,
                    "apktool_timeout_s": apktool_timeout_s,
                    "jadx_timeout_s": jadx_timeout_s,
                    "podman_memory_mb": podman_memory_mb,
                    "podman_pids_limit": podman_pids_limit,
                    "default_isolation": default_isolation,
                    "podman_allow_network": podman_allow_network == "on",
                    "metrics_interval_s": metrics_interval_s,
                },
                root=r,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return RedirectResponse(url=f"/settings?msg={quote_plus('Configurações salvas.')}", status_code=303)

    @app.get("/api/metrics")
    def api_metrics() -> dict[str, Any]:
        r = _current_root()
        data = collect_metrics()
        data["running_jobs"] = get_global_running_jobs(r)
        return data

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        r = _current_root()
        return {"status": "ok", "root": str(r), "resources": get_system_resources(r)}

    @app.get("/api/service-logs")
    def api_service_logs() -> JSONResponse:
        lines = list(LOG_BUFFER)
        source = "memória"
        try:
            proc = subprocess.run(
                ["journalctl", "-u", "reverselab", "-n", "80", "--no-pager", "-o", "cat"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                journal_lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
                if len(journal_lines) >= len(lines):
                    lines = journal_lines
                    source = "journalctl -u reverselab"
        except (OSError, subprocess.SubprocessError):
            pass
        return JSONResponse({"ok": True, "source": source, "lines": lines[-120:]})

    return app

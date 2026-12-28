"""Thread-safe persistent background job runner backed by SQLite + log files."""

from __future__ import annotations

import os
import sqlite3
import threading
import traceback
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rlab.config import get_lab_root
from rlab.core.db import (
    create_job_row,
    get_job_row,
    list_project_jobs,
    list_running_jobs,
    mark_orphaned_jobs,
    update_job_row,
)
from rlab.core.project import Project, utc_now_iso

JobCallable = Callable[[Callable[[str, str | None], None]], str]

_lock = threading.Lock()
# Maps (str(lab_root), project_slug, kind) -> job_id currently running in this process
_active_by_key: dict[tuple[str, str, str], int] = {}
_active_ids: set[int] = set()


def _ts() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M:%S")


def cleanup_orphaned_jobs(root: Path | None = None) -> int:
    lab_root = root or get_lab_root()
    with _lock:
        keep = set(_active_ids)
    return mark_orphaned_jobs(utc_now_iso(), active_ids=keep, root=lab_root)


def start_job(
    project: Project,
    kind: str,
    label: str,
    worker: JobCallable,
    root: Path | None = None,
    wait: bool = False,
) -> dict[str, Any]:
    """Start a persistent background job (or return the already-running one for the same key)."""
    lab_root = (root or get_lab_root()).resolve()
    key = (str(lab_root), project.slug, kind)

    with _lock:
        existing_id = _active_by_key.get(key)
        if existing_id is not None:
            existing = get_job_row(existing_id, root=lab_root)
            if existing and existing["status"] == "running":
                return existing

        logs_dir = project.analysis_dir / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        started_at = utc_now_iso()
        try:
            job_id = create_job_row(
                project_slug=project.slug,
                kind=kind,
                label=label,
                started_at=started_at,
                stage="Iniciando…",
                log_path="",
                root=lab_root,
            )
        except sqlite3.IntegrityError:
            # Another process already owns a running job for this (project, kind).
            existing = next(
                (
                    j
                    for j in list_running_jobs(root=lab_root)
                    if j["project_slug"] == project.slug and j["kind"] == kind
                ),
                None,
            )
            if existing:
                return get_job_with_log(existing["id"], root=lab_root) or existing
            raise
        log_file = logs_dir / f"job-{job_id}-{kind}.log"
        log_file.write_text(f"[{_ts()}] Job #{job_id} iniciado: {label}\n", encoding="utf-8")
        update_job_row(job_id, log_path=str(log_file), root=lab_root)
        _active_by_key[key] = job_id
        _active_ids.add(job_id)

    def _log(message: str, stage: str | None = None) -> None:
        if message:
            try:
                with log_file.open("a", encoding="utf-8") as f:
                    for line in message.splitlines():
                        f.write(f"[{_ts()}] {line}\n")
            except OSError:
                pass
        if stage:
            update_job_row(job_id, stage=stage, root=lab_root)

    def _runner() -> None:
        try:
            summary = worker(_log) or "Concluído com sucesso."
            _log(f"Concluído: {summary}", "Concluído")
            update_job_row(
                job_id,
                status="ok",
                stage="Concluído",
                result_summary=summary,
                finished_at=utc_now_iso(),
                root=lab_root,
            )
        except Exception as exc:  # noqa: BLE001
            err_text = str(exc).strip() or exc.__class__.__name__
            tb = traceback.format_exc()
            _log(f"ERRO: {err_text}\n{tb}", "Falhou")
            update_job_row(
                job_id,
                status="error",
                stage="Falhou",
                error_message=err_text,
                finished_at=utc_now_iso(),
                root=lab_root,
            )
        finally:
            with _lock:
                if _active_by_key.get(key) == job_id:
                    _active_by_key.pop(key, None)
                _active_ids.discard(job_id)

    if wait:
        _runner()
    else:
        t = threading.Thread(target=_runner, name=f"rlab-job-{job_id}-{kind}", daemon=True)
        t.start()

    return get_job_with_log(job_id, root=lab_root) or {"id": job_id, "status": "running"}


def _read_log_tail(log_path: str, max_lines: int = 80) -> str:
    if not log_path:
        return ""
    p = Path(log_path)
    if not p.is_file():
        return ""
    if max_lines <= 0:
        return ""
    try:
        with p.open("rb") as f:
            f.seek(0, os.SEEK_END)
            pos = f.tell()
            if pos == 0:
                return ""
            chunks: list[bytes] = []
            newlines = 0
            while pos > 0:
                read_size = min(65536, pos)
                pos -= read_size
                f.seek(pos)
                chunk = f.read(read_size)
                chunks.append(chunk)
                newlines += chunk.count(b"\n")
                if newlines > max_lines:
                    break
            raw = b"".join(reversed(chunks))
            if pos > 0:
                first_nl = raw.find(b"\n")
                if first_nl != -1:
                    raw = raw[first_nl + 1 :]
            lines = raw.decode("utf-8", errors="replace").splitlines()
            return "\n".join(lines[-max_lines:])
    except OSError:
        return ""


def get_job_with_log(job_id: int, root: Path | None = None, max_lines: int = 80) -> dict[str, Any] | None:
    row = get_job_row(job_id, root=root)
    if not row:
        return None
    row["log_tail"] = _read_log_tail(row.get("log_path", ""), max_lines=max_lines)
    return row


def get_project_jobs_summary(project_slug: str, root: Path | None = None) -> dict[str, Any]:
    jobs = list_project_jobs(project_slug, limit=20, root=root)
    for j in jobs:
        if j["status"] in ("running", "error", "interrupted"):
            j["log_tail"] = _read_log_tail(j.get("log_path", ""), max_lines=50)
        else:
            j["log_tail"] = _read_log_tail(j.get("log_path", ""), max_lines=20)
    running = [j for j in jobs if j["status"] == "running"]
    latest_error = next((j for j in jobs if j["status"] in ("error", "interrupted")), None)
    # Only highlight latest_error as an active banner if no newer job of the same kind succeeded!
    if latest_error:
        newer_ok = any(
            j["id"] > latest_error["id"] and j["kind"] == latest_error["kind"] and j["status"] == "ok"
            for j in jobs
        )
        if newer_ok:
            latest_error = None
    return {
        "jobs": jobs,
        "running": running,
        "running_kinds": [j["kind"] for j in running],
        "latest_error": latest_error,
    }


def get_global_running_jobs(root: Path | None = None) -> list[dict[str, Any]]:
    return list_running_jobs(root=root)

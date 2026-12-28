"""Lightweight SQLite index for projects, runs, and persistent background jobs."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any

from rlab.config import get_db_path


SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    slug TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    target_type TEXT NOT NULL,
    isolation TEXT NOT NULL,
    sample_name TEXT,
    sha256 TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_slug TEXT NOT NULL,
    kind TEXT NOT NULL,
    command TEXT,
    status TEXT NOT NULL,
    output_path TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(project_slug) REFERENCES projects(slug) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_slug TEXT NOT NULL,
    kind TEXT NOT NULL,
    label TEXT NOT NULL,
    status TEXT NOT NULL,
    stage TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    log_path TEXT NOT NULL DEFAULT '',
    result_summary TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL,
    finished_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_jobs_project ON jobs(project_slug, id DESC);
CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);
CREATE UNIQUE INDEX IF NOT EXISTS idx_jobs_running_unique
    ON jobs(project_slug, kind) WHERE status = 'running';
"""

_init_lock = threading.Lock()
_initialized_dbs: set[str] = set()


def _connect(root: Path | None = None) -> sqlite3.Connection:
    db_path = get_db_path(root)
    conn = sqlite3.connect(db_path, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    key = str(db_path)
    if key not in _initialized_dbs or not db_path.is_file():
        with _init_lock:
            if key not in _initialized_dbs or not db_path.is_file():
                with conn:
                    conn.execute("PRAGMA journal_mode = WAL")
                    conn.executescript(SCHEMA)
                _initialized_dbs.add(key)
    return conn


@contextmanager
def _db(root: Path | None = None) -> Iterator[sqlite3.Connection]:
    """Transaction-scoped connection that is always closed (sqlite3 `with` only commits)."""
    with closing(_connect(root)) as conn, conn:
        yield conn


def upsert_project(record: dict[str, Any], root: Path | None = None) -> None:
    with _db(root) as conn:
        conn.execute(
            """
            INSERT INTO projects (slug, name, target_type, isolation, sample_name, sha256, created_at, updated_at)
            VALUES (:slug, :name, :target_type, :isolation, :sample_name, :sha256, :created_at, :updated_at)
            ON CONFLICT(slug) DO UPDATE SET
                name = excluded.name,
                target_type = excluded.target_type,
                isolation = excluded.isolation,
                sample_name = excluded.sample_name,
                sha256 = excluded.sha256,
                updated_at = excluded.updated_at
            """,
            record,
        )


def delete_project_records(project_slug: str, root: Path | None = None) -> None:
    with _db(root) as conn:
        conn.execute("DELETE FROM jobs WHERE project_slug = ?", (project_slug,))
        conn.execute("DELETE FROM projects WHERE slug = ?", (project_slug,))


def record_run(
    project_slug: str,
    kind: str,
    status: str,
    created_at: str,
    command: str | None = None,
    output_path: str | None = None,
    root: Path | None = None,
) -> None:
    with _db(root) as conn:
        conn.execute(
            """
            INSERT INTO runs (project_slug, kind, command, status, output_path, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (project_slug, kind, command, status, output_path, created_at),
        )


def list_runs(project_slug: str, root: Path | None = None) -> list[dict[str, Any]]:
    with _db(root) as conn:
        rows = conn.execute(
            "SELECT * FROM runs WHERE project_slug = ? ORDER BY id DESC LIMIT 50",
            (project_slug,),
        ).fetchall()
    return [dict(row) for row in rows]


def create_job_row(
    project_slug: str,
    kind: str,
    label: str,
    started_at: str,
    stage: str = "Iniciando…",
    log_path: str = "",
    root: Path | None = None,
) -> int:
    with _db(root) as conn:
        cur = conn.execute(
            """
            INSERT INTO jobs (project_slug, kind, label, status, stage, log_path, started_at)
            VALUES (?, ?, ?, 'running', ?, ?, ?)
            """,
            (project_slug, kind, label, stage, log_path, started_at),
        )
        return int(cur.lastrowid or 0)


def update_job_row(
    job_id: int,
    *,
    status: str | None = None,
    stage: str | None = None,
    error_message: str | None = None,
    log_path: str | None = None,
    result_summary: str | None = None,
    finished_at: str | None = None,
    root: Path | None = None,
) -> None:
    fields: list[str] = []
    params: list[Any] = []
    if status is not None:
        fields.append("status = ?")
        params.append(status)
    if stage is not None:
        fields.append("stage = ?")
        params.append(stage)
    if error_message is not None:
        fields.append("error_message = ?")
        params.append(error_message)
    if log_path is not None:
        fields.append("log_path = ?")
        params.append(log_path)
    if result_summary is not None:
        fields.append("result_summary = ?")
        params.append(result_summary)
    if finished_at is not None:
        fields.append("finished_at = ?")
        params.append(finished_at)
    if not fields:
        return
    params.append(job_id)
    with _db(root) as conn:
        conn.execute(f"UPDATE jobs SET {', '.join(fields)} WHERE id = ?", params)


def mark_orphaned_jobs(finished_at: str, active_ids: set[int] | None = None, root: Path | None = None) -> int:
    keep = active_ids or set()
    with _db(root) as conn:
        rows = conn.execute("SELECT id FROM jobs WHERE status = 'running'").fetchall()
        orphan_ids = [int(r["id"]) for r in rows if int(r["id"]) not in keep]
        for jid in orphan_ids:
            conn.execute(
                """
                UPDATE jobs
                SET status = 'interrupted',
                    stage = 'Interrompido',
                    error_message = 'Processo interrompido porque o servidor foi reiniciado.',
                    finished_at = ?
                WHERE id = ?
                """,
                (finished_at, jid),
            )
        return len(orphan_ids)


def get_job_row(job_id: int, root: Path | None = None) -> dict[str, Any] | None:
    with _db(root) as conn:
        row = conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
    return dict(row) if row else None


def list_project_jobs(project_slug: str, limit: int = 25, root: Path | None = None) -> list[dict[str, Any]]:
    with _db(root) as conn:
        rows = conn.execute(
            "SELECT * FROM jobs WHERE project_slug = ? ORDER BY id DESC LIMIT ?",
            (project_slug, limit),
        ).fetchall()
    return [dict(row) for row in rows]


def list_running_jobs(root: Path | None = None) -> list[dict[str, Any]]:
    with _db(root) as conn:
        rows = conn.execute(
            "SELECT * FROM jobs WHERE status = 'running' ORDER BY id ASC"
        ).fetchall()
    return [dict(row) for row in rows]

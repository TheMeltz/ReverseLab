"""Isolated project management."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import tomllib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rlab.config import get_lab_root, get_projects_dir
from rlab.core.db import upsert_project

PROJECT_SUBDIRS = ("samples", "extracted", "analysis", "dynamic")
VALID_ISOLATION_MODES = ("local", "podman", "hybrid")
VALID_TARGET_TYPES = ("auto", "native", "mobile", "web", "firmware", "generic")


@dataclass
class Project:
    slug: str
    name: str
    path: Path
    target_type: str
    isolation: str
    created_at: str
    sample_name: str | None = None
    sample_sha256: str | None = None
    sample_size: int | None = None
    description: str = ""

    @property
    def samples_dir(self) -> Path:
        return self.path / "samples"

    @property
    def extracted_dir(self) -> Path:
        return self.path / "extracted"

    @property
    def analysis_dir(self) -> Path:
        return self.path / "analysis"

    @property
    def dynamic_dir(self) -> Path:
        return self.path / "dynamic"

    @property
    def notes_path(self) -> Path:
        return self.path / "notes.md"

    @property
    def manifest_path(self) -> Path:
        return self.path / "project.toml"

    @property
    def primary_sample(self) -> Path | None:
        if not self.sample_name:
            return None
        candidate = self.samples_dir / self.sample_name
        return candidate if candidate.is_file() else None


def slugify(name: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", name.strip().lower()).strip("-._")
    if not slug:
        raise ValueError(f"Nome de projeto inválido: {name!r}")
    return slug


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def compute_hashes(file_path: Path) -> dict[str, str]:
    md5 = hashlib.md5(usedforsecurity=False)
    sha1 = hashlib.sha1(usedforsecurity=False)
    sha256 = hashlib.sha256()
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
    }


def detect_target_type(file_path: Path) -> str:
    """Fast heuristic target type detection by magic bytes and suffix."""
    suffix = file_path.suffix.lower()
    if suffix in (".apk", ".dex", ".aab"):
        return "mobile"
    if suffix in (".wasm", ".asar", ".js", ".mjs", ".cjs", ".jar", ".class", ".dll", ".exe"):
        if suffix in (".dll", ".exe"):
            return "native"
        return "web"

    try:
        with file_path.open("rb") as f:
            head = f.read(16)
    except OSError:
        return "generic"

    if head.startswith(b"\x7fELF") or head.startswith(b"MZ"):
        return "native"
    if head[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
    ):
        return "native"
    if head.startswith(b"\x00asm"):
        return "web"
    if head.startswith(b"dex\n"):
        return "mobile"
    if head.startswith(b"PK\x03\x04"):
        if suffix in (".zip", ".jar", ".war"):
            return "web"
        return "generic"
    return "generic"


def _toml_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def write_manifest(project: Project) -> None:
    lines = [
        f'slug = "{_toml_escape(project.slug)}"',
        f'name = "{_toml_escape(project.name)}"',
        f'target_type = "{_toml_escape(project.target_type)}"',
        f'isolation = "{_toml_escape(project.isolation)}"',
        f'created_at = "{_toml_escape(project.created_at)}"',
        f'description = "{_toml_escape(project.description)}"',
    ]
    if project.sample_name is not None:
        lines.append(f'sample_name = "{_toml_escape(project.sample_name)}"')
    if project.sample_sha256 is not None:
        lines.append(f'sample_sha256 = "{_toml_escape(project.sample_sha256)}"')
    if project.sample_size is not None:
        lines.append(f"sample_size = {project.sample_size}")
    project.manifest_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def create_project(
    name: str,
    sample_path: Path | None = None,
    isolation: str = "hybrid",
    target_type: str = "auto",
    description: str = "",
    root: Path | None = None,
) -> Project:
    if isolation not in VALID_ISOLATION_MODES:
        raise ValueError(f"Modo de isolamento inválido: {isolation}. Use {VALID_ISOLATION_MODES}")
    if target_type not in VALID_TARGET_TYPES:
        raise ValueError(f"Tipo de alvo inválido: {target_type}. Use {VALID_TARGET_TYPES}")

    lab_root = root or get_lab_root()
    slug = slugify(name)
    projects_dir = get_projects_dir(lab_root)
    projects_dir.mkdir(parents=True, exist_ok=True)
    project_path = projects_dir / slug
    if project_path.exists():
        raise FileExistsError(f"O projeto '{slug}' já existe em {project_path}")

    project_path.mkdir(parents=True)
    for subdir in PROJECT_SUBDIRS:
        (project_path / subdir).mkdir()

    now = utc_now_iso()
    sample_name: str | None = None
    sample_sha256: str | None = None
    sample_size: int | None = None
    resolved_target = target_type

    if sample_path is not None:
        src = sample_path.expanduser().resolve()
        if not src.is_file():
            shutil.rmtree(project_path)
            raise FileNotFoundError(f"Amostra não encontrada: {src}")
        sample_name = src.name
        dest = project_path / "samples" / sample_name
        shutil.copy2(src, dest)
        # Protect original sample inside the isolated project as read-only.
        os.chmod(dest, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        hashes = compute_hashes(dest)
        sample_sha256 = hashes["sha256"]
        sample_size = dest.stat().st_size
        if resolved_target == "auto":
            resolved_target = detect_target_type(dest)
    elif resolved_target == "auto":
        resolved_target = "generic"

    project = Project(
        slug=slug,
        name=name,
        path=project_path,
        target_type=resolved_target,
        isolation=isolation,
        created_at=now,
        sample_name=sample_name,
        sample_sha256=sample_sha256,
        sample_size=sample_size,
        description=description,
    )
    write_manifest(project)

    notes_lines = [
        f"# {name}",
        "",
        f"- **Slug:** `{slug}`",
        f"- **Tipo de alvo:** `{resolved_target}`",
        f"- **Isolamento:** `{isolation}`",
        f"- **Criado em:** `{now}`",
    ]
    if sample_name and sample_sha256:
        notes_lines.append(f"- **Amostra:** `{sample_name}` (`sha256: {sample_sha256}`)")
    notes_lines.extend(["", "## Hipóteses", "", "- ", "", "## Achados", "", "- ", ""])
    project.notes_path.write_text("\n".join(notes_lines), encoding="utf-8")

    upsert_project(
        {
            "slug": project.slug,
            "name": project.name,
            "target_type": project.target_type,
            "isolation": project.isolation,
            "sample_name": project.sample_name,
            "sha256": project.sample_sha256,
            "created_at": project.created_at,
            "updated_at": now,
        },
        root=lab_root,
    )
    return project


def load_project(identifier: str, root: Path | None = None) -> Project:
    lab_root = root or get_lab_root()
    slug = slugify(identifier)
    project_path = get_projects_dir(lab_root) / slug
    manifest_path = project_path / "project.toml"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Projeto '{slug}' não encontrado em {project_path}")

    with manifest_path.open("rb") as f:
        data: dict[str, Any] = tomllib.load(f)

    return Project(
        slug=data.get("slug", slug),
        name=data.get("name", slug),
        path=project_path,
        target_type=data.get("target_type", "generic"),
        isolation=data.get("isolation", "hybrid"),
        created_at=data.get("created_at", ""),
        sample_name=data.get("sample_name"),
        sample_sha256=data.get("sample_sha256"),
        sample_size=data.get("sample_size"),
        description=data.get("description", ""),
    )


def list_projects(root: Path | None = None) -> list[Project]:
    projects_dir = get_projects_dir(root)
    if not projects_dir.is_dir():
        return []
    projects: list[Project] = []
    for entry in sorted(projects_dir.iterdir()):
        if entry.is_dir() and (entry / "project.toml").is_file():
            projects.append(load_project(entry.name, root=root))
    return projects

"""Execution runner abstracting local vs rootless Podman isolation."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from rlab.config import get_lab_root, get_tools_bin_dir, get_tools_dir
from rlab.core.project import Project


DEFAULT_IMAGE = "localhost/reverselab-core:latest"

# Only forward a minimal, well-known subset of the host environment to local
# analysis tools (which run on untrusted samples). Never leak arbitrary secrets.
SAFE_ENV_KEYS = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "JAVA_HOME",
    "ANDROID_HOME",
    "ANDROID_SDK_ROOT",
    "_JAVA_OPTIONS",
)


@dataclass(frozen=True)
class RunConfig:
    mode: str = "local"  # "local" | "podman"
    image: str = DEFAULT_IMAGE
    network: str = "none"
    memory: str = "1536m"
    pids_limit: int = 256
    allow_network: bool = False


def build_local_env(project: Project, root: Path | None = None) -> dict[str, str]:
    lab_root = root or get_lab_root()
    env = {k: os.environ[k] for k in SAFE_ENV_KEYS if k in os.environ}
    env.update({k: v for k, v in os.environ.items() if k.startswith("RLAB_")})
    tools_bin = str(get_tools_bin_dir(lab_root))
    env["PATH"] = f"{tools_bin}:{env.get('PATH', '')}"
    env["RLAB_PROJECT"] = project.slug
    env["RLAB_PROJECT_DIR"] = str(project.path)
    env["RLAB_TOOLS_DIR"] = str(get_tools_dir(lab_root))
    env["RLAB_SAMPLES_DIR"] = str(project.samples_dir)
    if project.primary_sample:
        env["RLAB_SAMPLE"] = str(project.primary_sample)
    # Conservative JVM heap default for low-RAM machines.
    env.setdefault("_JAVA_OPTIONS", "-Xmx1536m")
    return env


def build_podman_command(
    project: Project,
    command: list[str],
    config: RunConfig,
    interactive: bool = False,
    root: Path | None = None,
) -> list[str]:
    lab_root = root or get_lab_root()
    tools_dir = get_tools_dir(lab_root)
    net_mode = "slirp4netns" if config.allow_network else config.network

    cmd = [
        "podman",
        "run",
        "--rm",
        "--userns=keep-id",
        f"--network={net_mode}",
        f"--memory={config.memory}",
        f"--pids-limit={config.pids_limit}",
        "--security-opt=no-new-privileges",
        "-e",
        f"RLAB_PROJECT={project.slug}",
        "-e",
        "RLAB_PROJECT_DIR=/workspace",
        "-e",
        "RLAB_TOOLS_DIR=/tools",
        "-e",
        "_JAVA_OPTIONS=-Xmx1536m",
        "-v",
        f"{project.path}:/workspace:Z",
        "-v",
        f"{project.samples_dir}:/workspace/samples:ro,Z",
        "-v",
        f"{tools_dir}:/tools:ro,Z",
        "-w",
        "/workspace",
    ]
    if interactive:
        cmd.extend(["-it"])
    cmd.append(config.image)
    cmd.extend(command)
    return cmd


def resolve_effective_mode(project: Project, requested_mode: str | None = None) -> str:
    mode = requested_mode or project.isolation
    if mode == "hybrid":
        return "podman" if shutil.which("podman") else "local"
    return mode


def run_in_project(
    project: Project,
    command: list[str],
    config: RunConfig | None = None,
    capture_output: bool = False,
    timeout: int = 120,
    root: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    cfg = config or RunConfig(mode=resolve_effective_mode(project))
    if cfg.mode == "podman":
        if not shutil.which("podman"):
            raise RuntimeError("Podman não encontrado no sistema.")
        full_cmd = build_podman_command(project, command, cfg, interactive=False, root=root)
        return subprocess.run(
            full_cmd,
            text=True,
            capture_output=capture_output,
            timeout=timeout,
            check=False,
        )

    env = build_local_env(project, root=root)
    return subprocess.run(
        command,
        cwd=project.path,
        env=env,
        text=True,
        capture_output=capture_output,
        timeout=timeout,
        check=False,
    )


def format_shell_command(project: Project, config: RunConfig, root: Path | None = None) -> str:
    if config.mode == "podman":
        cmd = build_podman_command(project, ["/bin/bash"], config, interactive=True, root=root)
        return shlex.join(cmd)
    return f"cd {shlex.quote(str(project.path))} && /bin/bash"

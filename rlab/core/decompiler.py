"""Low-RAM-safe decompilation engine, single-class jadx service, and artifact browser."""

from __future__ import annotations

import heapq
import json
import mmap
import os
import struct
import subprocess
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from rlab.config import get_lab_root, get_tools_bin_dir
from rlab.core.db import record_run
from rlab.core.project import Project, utc_now_iso
from rlab.core.settings import load_settings
from rlab.core.tools import get_system_resources, resolve_binary
from rlab.pipelines.dex_parser import _read_dex_string, summarize_dex_directory

LogCallback = Callable[[str, str | None], None]


def _noop_log(_msg: str, _stage: str | None = None) -> None:
    pass


def _build_tool_env(lab_root: Path, heap_mb: int) -> dict[str, str]:
    tools_bin = get_tools_bin_dir(lab_root)
    env = os.environ.copy()
    env["PATH"] = f"{tools_bin}:{env.get('PATH', '')}"
    env["JAVA_OPTS"] = f"-Xmx{heap_mb}m"
    env["JADX_OPTS"] = f"-Xmx{heap_mb}m"
    env.pop("_JAVA_OPTIONS", None)
    return env


def _clean_log_lines(output: str) -> list[str]:
    return [
        ln.strip()
        for ln in output.splitlines()
        if ln.strip() and not ln.strip().startswith("Picked up _JAVA_OPTIONS")
    ]


def _ensure_extracted_dex(project: Project, sample: Path) -> list[Path]:
    apk_dir = project.extracted_dir / "apk_contents"
    existing = sorted(apk_dir.glob("*.dex")) if apk_dir.is_dir() else []
    if existing:
        return existing
    if not zipfile.is_zipfile(sample):
        return []
    apk_dir.mkdir(parents=True, exist_ok=True)
    extracted: list[Path] = []
    with zipfile.ZipFile(sample, "r") as zf:
        for name in zf.namelist():
            if name.endswith(".dex") and "/" not in name and ".." not in name:
                dest = apk_dir / name
                dest.write_bytes(zf.read(name))
                extracted.append(dest)
    return sorted(extracted)


def _dex_defines_class(data: bytes, target_descriptor: str) -> bool:
    """Fast check (~1-2ms) whether a DEX buffer has a class_def for target_descriptor."""
    if len(data) < 112 or data[:4] != b"dex\n":
        return False
    try:
        (
            string_ids_size,
            string_ids_off,
            type_ids_size,
            type_ids_off,
            _p_sz,
            _p_off,
            _f_sz,
            _f_off,
            _m_sz,
            _m_off,
            class_defs_size,
            class_defs_off,
        ) = struct.unpack_from("<IIIIIIIIIIII", data, 56)
    except struct.error:
        return False

    for c_idx in range(class_defs_size):
        c_ptr = class_defs_off + c_idx * 32
        if c_ptr + 4 > len(data):
            break
        class_type_idx = struct.unpack_from("<I", data, c_ptr)[0]
        if class_type_idx >= type_ids_size:
            continue
        t_ptr = type_ids_off + class_type_idx * 4
        if t_ptr + 4 > len(data):
            continue
        str_idx = struct.unpack_from("<I", data, t_ptr)[0]
        if str_idx >= string_ids_size:
            continue
        s_ptr = string_ids_off + str_idx * 4
        if s_ptr + 4 > len(data):
            continue
        data_off = struct.unpack_from("<I", data, s_ptr)[0]
        if _read_dex_string(data, data_off) == target_descriptor:
            return True
    return False


def _find_dex_for_class(dex_files: list[Path], class_name: str) -> Path | None:
    descriptor = f"L{class_name.strip().replace('.', '/')};"
    descriptor_bytes = descriptor.encode("utf-8")
    for dex in dex_files:
        try:
            with dex.open("rb") as f:
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as raw:
                    # Quick pre-filter with C-speed find(), then verify actual `class_def`!
                    if raw.find(descriptor_bytes) != -1 and _dex_defines_class(raw, descriptor):
                        return dex
        except (OSError, ValueError):
            continue
    return None


def decompile_single_class(
    project: Project,
    class_name: str,
    dex_name: str | None = None,
    root: Path | None = None,
    log: LogCallback = _noop_log,
) -> dict[str, Any]:
    """Decompile a single Java/Kotlin class from its exact DEX file in ~3-6s."""
    lab_root = root or get_lab_root()
    cfg = load_settings(lab_root)
    tools_bin = get_tools_bin_dir(lab_root)
    jadx_bin = resolve_binary("jadx", tools_bin)
    if not jadx_bin:
        raise RuntimeError("jadx não encontrado em tools/bin/ ou PATH. Rode ./tools/scripts/install_mobile_tools.sh")

    clean_cls = class_name.strip()
    if clean_cls.startswith("L") and clean_cls.endswith(";"):
        clean_cls = clean_cls[1:-1].replace("/", ".")
    if not clean_cls or any(ch in clean_cls for ch in ("..", "/", "\\", " ", ";")):
        raise ValueError(f"Nome de classe inválido: {class_name!r}")

    sample = project.primary_sample
    if sample is None or not sample.is_file():
        raise FileNotFoundError("Projeto sem amostra principal.")

    dex_files = _ensure_extracted_dex(project, sample)
    target_dex: Path | None = None
    if dex_name:
        candidate = project.extracted_dir / "apk_contents" / Path(dex_name).name
        if candidate.is_file():
            target_dex = candidate
    if target_dex is None and dex_files:
        log(f"Localizando {clean_cls} entre {len(dex_files)} arquivos DEX…", "Localizando DEX")
        target_dex = _find_dex_for_class(dex_files, clean_cls)

    input_target = target_dex or sample
    rel_java = Path("jadx") / "sources" / Path(*clean_cls.split(".")[:-1]) / f"{clean_cls.split('.')[-1]}.java"
    out_java = project.extracted_dir / rel_java
    out_java.parent.mkdir(parents=True, exist_ok=True)

    env = _build_tool_env(lab_root, min(cfg["java_heap_mb"], 1536))
    cmd = [
        jadx_bin,
        "--single-class",
        clean_cls,
        "--single-class-output",
        str(out_java),
        str(input_target),
    ]
    log(f"Executando: {' '.join(cmd)}", f"Decompilando {clean_cls.split('.')[-1]}")
    proc = subprocess.run(cmd, env=env, text=True, capture_output=True, timeout=120, check=False)
    combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    if combined:
        log(combined, None)

    if not out_java.is_file() or out_java.stat().st_size == 0:
        clean_lines = _clean_log_lines(combined)
        err_line = next((ln for ln in reversed(clean_lines) if "ERROR" in ln or "Exception" in ln), None)
        detail = err_line or (clean_lines[-1] if clean_lines else f"exit code {proc.returncode}")
        raise RuntimeError(f"Falha ao decompilar classe '{clean_cls}' ({input_target.name}): {detail}")

    rel_artifact = f"extracted/{rel_java.as_posix()}"
    record_run(
        project.slug,
        "decompile:class",
        "ok",
        utc_now_iso(),
        f"jadx --single-class {clean_cls}",
        str(out_java),
        root=lab_root,
    )
    return {
        "class_name": clean_cls,
        "dex": input_target.name,
        "artifact_path": rel_artifact,
        "bytes": out_java.stat().st_size,
    }


def run_project_decompile(
    project: Project,
    root: Path | None = None,
    log: LogCallback = _noop_log,
) -> dict[str, Any]:
    """Run target-appropriate decompilers with strict error detection and low-RAM protection."""
    lab_root = root or get_lab_root()
    cfg = load_settings(lab_root)
    res = get_system_resources(lab_root)
    tools_bin = get_tools_bin_dir(lab_root)

    sample = project.primary_sample
    if sample is None or not sample.is_file():
        raise FileNotFoundError("Projeto sem amostra principal.")

    env = _build_tool_env(lab_root, cfg["java_heap_mb"])
    apktool_bin = resolve_binary("apktool", tools_bin)
    jadx_bin = resolve_binary("jadx", tools_bin)
    wasm2wat_bin = resolve_binary("wasm2wat", tools_bin)
    rizin_bin = resolve_binary("rizin", tools_bin)

    steps_done: list[str] = []
    warnings: list[str] = []

    if project.target_type == "mobile":
        if not apktool_bin and not jadx_bin:
            raise RuntimeError("Nem apktool nem jadx estão instalados. Rode ./tools/scripts/install_mobile_tools.sh")

        if apktool_bin:
            out_dir = project.extracted_dir / "apktool"
            log(f"Decodificando AndroidManifest e recursos com apktool (-s) -> {out_dir}", "apktool (Manifest & recursos)")
            try:
                proc = subprocess.run(
                    [apktool_bin, "d", "-s", "-f", "-o", str(out_dir), str(sample)],
                    env=env,
                    text=True,
                    capture_output=True,
                    timeout=cfg["apktool_timeout_s"],
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                record_run(project.slug, "decompile:apktool", "timeout", utc_now_iso(), "apktool d -s", str(out_dir), root=lab_root)
                raise RuntimeError(
                    f"apktool excedeu o timeout de {cfg['apktool_timeout_s']}s. Aumente o slider em Configurações."
                ) from exc

            out_log = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            if out_log:
                log(out_log[-3000:], None)
            record_run(project.slug, "decompile:apktool", f"exit:{proc.returncode}", utc_now_iso(), "apktool d -s", str(out_dir), root=lab_root)
            if proc.returncode != 0 or not (out_dir / "AndroidManifest.xml").is_file():
                last_line = out_log.splitlines()[-1] if out_log else f"exit {proc.returncode}"
                raise RuntimeError(f"apktool falhou (exit {proc.returncode}): {last_line}")
            steps_done.append("apktool (Manifest + recursos XML)")

        if jadx_bin:
            dex_files = _ensure_extracted_dex(project, sample)
            dex_count = len(dex_files)
            is_huge_multidex = dex_count > 8 and (res.get("low_ram_mode") or cfg["java_heap_mb"] < 2560)

            if is_huge_multidex:
                # Avoid guaranteed JVM OutOfMemoryError on 3.6 GiB RAM with 40+ DEX files:
                # decompile top architectural classes individually from their exact DEXes!
                log(
                    f"APK gigante detectado ({dex_count} DEX em host de baixa RAM). "
                    "Ativando modo seletivo anti-OOM nas classes arquiteturais principais…",
                    f"jadx seletivo ({dex_count} DEX)",
                )
                dex_arch_path = project.analysis_dir / "dex_architecture.json"
                if dex_arch_path.is_file():
                    dex_arch = json.loads(dex_arch_path.read_text(encoding="utf-8"))
                else:
                    log("Mapeando tabelas DEX para selecionar classes-chave…", "Indexando classes DEX")
                    dex_arch = summarize_dex_directory(dex_files)
                    project.analysis_dir.mkdir(parents=True, exist_ok=True)
                    dex_arch_path.write_text(json.dumps(dex_arch, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

                targets = dex_arch.get("key_classes", [])[:15]
                ok_classes = 0
                for idx, cls_info in enumerate(targets, start=1):
                    cname = cls_info["name"]
                    dname = cls_info.get("dex")
                    log(f"[{idx}/{len(targets)}] Decompilando {cname} ({dname})…", f"jadx classe {idx}/{len(targets)}")
                    try:
                        decompile_single_class(project, cname, dex_name=dname, root=lab_root)
                        ok_classes += 1
                    except Exception as exc:  # noqa: BLE001
                        warnings.append(f"{cname}: {exc}")

                if ok_classes == 0 and targets:
                    raise RuntimeError("jadx seletivo não conseguiu decompilar nenhuma classe-chave. Veja o log do job.")
                steps_done.append(f"jadx seletivo ({ok_classes} classes-chave; decompile qualquer outra sob demanda na aba Código/DEX)")
            else:
                out_dir = project.extracted_dir / "jadx"
                log(
                    f"Executando jadx completo (--threads-count {cfg['jadx_threads']}, -Xmx{cfg['java_heap_mb']}m) -> {out_dir}",
                    "jadx (código Java/Kotlin)",
                )
                try:
                    proc = subprocess.run(
                        [jadx_bin, "--no-res", "--threads-count", str(cfg["jadx_threads"]), "-d", str(out_dir), str(sample)],
                        env=env,
                        text=True,
                        capture_output=True,
                        timeout=cfg["jadx_timeout_s"],
                        check=False,
                    )
                except subprocess.TimeoutExpired as exc:
                    record_run(project.slug, "decompile:jadx", "timeout", utc_now_iso(), "jadx", str(out_dir), root=lab_root)
                    raise RuntimeError(
                        f"jadx excedeu o timeout de {cfg['jadx_timeout_s']}s. Aumente o slider em Configurações."
                    ) from exc

                out_log = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
                if out_log:
                    log(out_log[-4000:], None)
                java_count = sum(1 for _ in out_dir.rglob("*.java")) if out_dir.is_dir() else 0
                record_run(project.slug, "decompile:jadx", f"exit:{proc.returncode}", utc_now_iso(), "jadx", str(out_dir), root=lab_root)

                if "OutOfMemoryError" in out_log:
                    raise RuntimeError(
                        f"jadx abortou por falta de memória JVM (-Xmx{cfg['java_heap_mb']}m). "
                        "Use a decompilação por classe na aba DEX/Código ou ajuste o heap em Configurações."
                    )
                if java_count == 0:
                    last_line = out_log.splitlines()[-1] if out_log else f"exit {proc.returncode}"
                    raise RuntimeError(f"jadx falhou sem gerar arquivos .java (exit {proc.returncode}): {last_line}")
                if proc.returncode != 0:
                    warnings.append(f"jadx concluiu com {java_count} arquivos .java, mas reportou métodos com erro parcial.")
                steps_done.append(f"jadx ({java_count} arquivos .java)")

    elif sample.suffix.lower() == ".wasm":
        if not wasm2wat_bin:
            raise RuntimeError("wasm2wat não encontrado. Instale com: sudo dnf install wabt")
        out_file = project.analysis_dir / f"{sample.stem}.wat"
        log(f"Convertendo WebAssembly para WAT -> {out_file}", "wasm2wat")
        proc = subprocess.run([wasm2wat_bin, str(sample), "-o", str(out_file)], env=env, text=True, capture_output=True, timeout=90, check=False)
        out_log = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        if out_log:
            log(out_log, None)
        record_run(project.slug, "decompile:wasm2wat", f"exit:{proc.returncode}", utc_now_iso(), "wasm2wat", str(out_file), root=lab_root)
        if proc.returncode != 0 or not out_file.is_file():
            raise RuntimeError(f"wasm2wat falhou (exit {proc.returncode}): {out_log or 'sem saída'}")
        steps_done.append(f"wasm2wat ({out_file.name})")

    elif project.target_type == "native":
        if not rizin_bin:
            raise RuntimeError("rizin não encontrado. Instale com: sudo dnf install rizin")
        out_file = project.analysis_dir / f"{sample.stem}.rizin.txt"
        log(f"Extraindo funções, imports, exports e disassembly main com rizin -> {out_file}", "rizin")
        proc = subprocess.run(
            [rizin_bin, "-q", "-c", "aa; iI; dbl; afl; ii; iE; pdf @ main", str(sample)],
            env=env,
            text=True,
            capture_output=True,
            timeout=180,
            check=False,
        )
        content = (proc.stdout or "").strip()
        if proc.stderr:
            log(proc.stderr[-2000:], None)
        if not content and proc.returncode != 0:
            raise RuntimeError(f"rizin falhou (exit {proc.returncode}): {(proc.stderr or '').strip()}")
        out_file.write_text(content + "\n", encoding="utf-8")
        record_run(project.slug, "decompile:rizin", f"exit:{proc.returncode}", utc_now_iso(), "rizin aa/afl/pdf", str(out_file), root=lab_root)
        steps_done.append(f"rizin ({out_file.name})")
    else:
        raise RuntimeError(f"Nenhum decompilador automático configurado para o alvo '{project.target_type}'.")

    return {"steps": steps_done, "warnings": warnings}


def list_decompiled_artifacts(project: Project, max_files: int = 200) -> dict[str, Any]:
    """List browsable decoded/decompiled source & config files inside a project."""
    items: list[dict[str, Any]] = []

    def add_file(path: Path, category: str) -> None:
        if len(items) >= max_files or not path.is_file():
            return
        rel = path.relative_to(project.path).as_posix()
        items.append(
            {
                "path": rel,
                "name": path.name,
                "category": category,
                "size_bytes": path.stat().st_size,
            }
        )

    # Priority decoded apktool files
    apktool_dir = project.extracted_dir / "apktool"
    if apktool_dir.is_dir():
        for p in (
            apktool_dir / "AndroidManifest.xml",
            apktool_dir / "apktool.yml",
            apktool_dir / "res" / "xml" / "network_security_config.xml",
            apktool_dir / "res" / "values" / "strings.xml",
            apktool_dir / "res" / "values" / "public.xml",
        ):
            add_file(p, "apktool")
        res_xml_dir = apktool_dir / "res" / "xml"
        if res_xml_dir.is_dir():
            for xml_file in sorted(res_xml_dir.glob("*.xml"))[:25]:
                if not any(i["path"].endswith(f"res/xml/{xml_file.name}") for i in items):
                    add_file(xml_file, "apktool-xml")

    # Decompiled jadx Java files
    jadx_dir = project.extracted_dir / "jadx"
    total_java = 0
    if jadx_dir.is_dir():
        # Keep the same sorted first `max_files` as before, without materializing
        # and sorting the entire tree of decompiled Java files (single pass).
        total_java = 0

        def _iter_java():
            nonlocal total_java
            for path in jadx_dir.rglob("*.java"):
                total_java += 1
                yield path

        for jpath in heapq.nsmallest(max_files, _iter_java()):
            add_file(jpath, "jadx-java")

    # Rizin / WAT / Markdown outputs in analysis/
    if project.analysis_dir.is_dir():
        for pat, cat in (("*.wat", "wasm-wat"), ("*.rizin.txt", "rizin"), ("triage.md", "report-md")):
            for f in sorted(project.analysis_dir.glob(pat)):
                add_file(f, cat)

    return {
        "files": items,
        "total_java_files": total_java,
        "has_apktool": apktool_dir.is_dir(),
        "has_jadx": total_java > 0,
    }


def read_decompiled_artifact(project: Project, rel_path: str, max_bytes: int = 256 * 1024) -> dict[str, Any]:
    """Safely read a text/code artifact inside project/extracted or project/analysis."""
    norm = Path(rel_path)
    if norm.is_absolute() or ".." in norm.parts or not norm.parts:
        raise ValueError("Caminho de artefato inválido.")
    if norm.parts[0] not in ("extracted", "analysis"):
        raise ValueError("Acesso permitido apenas a extracted/ e analysis/.")

    full = (project.path / norm).resolve()
    allowed_roots = (project.extracted_dir.resolve(), project.analysis_dir.resolve())
    if not any(r in full.parents for r in allowed_roots) or not full.is_file():
        raise FileNotFoundError(f"Artefato não encontrado: {rel_path}")

    size = full.stat().st_size
    with full.open("rb") as f:
        raw = f.read(max_bytes)
    truncated = size > max_bytes
    content = raw.decode("utf-8", errors="replace")
    return {
        "path": norm.as_posix(),
        "name": full.name,
        "size_bytes": size,
        "truncated": truncated,
        "content": content,
    }

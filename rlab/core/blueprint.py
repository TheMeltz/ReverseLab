"""Clean-room AI-ready architectural blueprint generator.

Synthesizes project metadata, manifest structure, real DEX class hierarchies,
API/domain maps, native ELF posture, and extracted decompiler artifacts into:
  - analysis/blueprint.json  (structured machine-readable spec)
  - analysis/BLUEPRINT.md    (concise LLM-context dossier)
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from rlab.core.db import record_run
from rlab.core.project import Project, utc_now_iso
from rlab.pipelines.dex_parser import summarize_dex_directory


def _load_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _group_endpoints_by_host(urls: list[str]) -> dict[str, list[str]]:
    grouped: dict[str, set[str]] = defaultdict(set)
    for raw in urls:
        try:
            parsed = urlparse(raw)
        except ValueError:
            continue
        host = (parsed.hostname or "").lower()
        if not host:
            continue
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query[:60]}"
        grouped[host].add(path)
    return {host: sorted(paths)[:12] for host, paths in sorted(grouped.items())}


def _find_extracted_dex(project: Project) -> list[Path]:
    apk_dir = project.extracted_dir / "apk_contents"
    if not apk_dir.is_dir():
        return []
    return sorted(apk_dir.glob("*.dex"))


def _build_decompiler_index(project: Project) -> dict[str, Any]:
    jadx_dir = project.extracted_dir / "jadx"
    apktool_dir = project.extracted_dir / "apktool"
    wat_files = sorted(project.analysis_dir.glob("*.wat")) if project.analysis_dir.is_dir() else []

    jadx_java_count = 0
    if jadx_dir.is_dir():
        for i, _ in enumerate(jadx_dir.rglob("*.java"), start=1):
            jadx_java_count = i
            if i >= 50000:
                break

    return {
        "jadx": {"present": jadx_dir.is_dir(), "path": str(jadx_dir) if jadx_dir.is_dir() else "", "java_files": jadx_java_count},
        "apktool": {"present": apktool_dir.is_dir(), "path": str(apktool_dir) if apktool_dir.is_dir() else ""},
        "wasm2wat": {"present": bool(wat_files), "files": [str(f) for f in wat_files]},
    }


def build_blueprint(
    project: Project,
    include_dex_parse: bool = True,
    root: Path | None = None,
) -> tuple[dict[str, Any], Path, Path]:
    """Generate blueprint.json and BLUEPRINT.md inside project.analysis_dir."""
    triage = _load_json(project.analysis_dir / "triage.json") or {}
    mobile = _load_json(project.analysis_dir / "mobile.json") or triage.get("mobile")
    native = _load_json(project.analysis_dir / "native.json")
    web = _load_json(project.analysis_dir / "web.json")

    dex_arch: dict[str, Any] | None = None
    dex_arch_path = project.analysis_dir / "dex_architecture.json"
    if include_dex_parse:
        dex_files = _find_extracted_dex(project)
        if dex_files:
            dex_arch = summarize_dex_directory(dex_files)
            project.analysis_dir.mkdir(parents=True, exist_ok=True)
            dex_arch_path.write_text(json.dumps(dex_arch, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    elif dex_arch_path.is_file():
        dex_arch = _load_json(dex_arch_path)

    manifest = (mobile or {}).get("manifest") or {}
    now = utc_now_iso()

    # Build clean architectural blueprint
    blueprint: dict[str, Any] = {
        "schema_version": "1.0",
        "generated_at": now,
        "system_identity": {
            "project_slug": project.slug,
            "project_name": project.name,
            "target_type": project.target_type,
            "sample_name": project.sample_name,
            "sample_sha256": project.sample_sha256,
            "sample_size_bytes": project.sample_size or triage.get("size_bytes", 0),
            "file_type": triage.get("file_type", "unknown"),
        },
        "entry_points": {},
        "architecture": {},
        "network_contract": {},
        "security_posture": {},
        "decompiler_artifacts": _build_decompiler_index(project),
    }

    # Android / Mobile architecture
    if mobile:
        if manifest.get("package"):
            blueprint["system_identity"].update(
                {
                    "package": manifest["package"],
                    "version_name": manifest.get("version_name"),
                    "version_code": manifest.get("version_code"),
                    "min_sdk": manifest.get("min_sdk"),
                    "target_sdk": manifest.get("target_sdk"),
                }
            )
            blueprint["entry_points"] = {
                "exported_components": manifest.get("components", {}),
                "deep_links": manifest.get("deep_links", []),
            }
            blueprint["security_posture"]["manifest_flags"] = manifest.get("security_flags", {})

        blueprint["security_posture"]["dangerous_permissions"] = mobile.get("dangerous_permissions", [])
        blueprint["security_posture"]["yara_hits"] = triage.get("yara_hits", [])

        blueprint["network_contract"] = {
            "top_domains": mobile.get("top_domains", [])[:25],
            "endpoints_by_host": _group_endpoints_by_host(mobile.get("urls", [])),
            "ipv4_indicators": mobile.get("ipv4", [])[:20],
        }

        blueprint["architecture"] = {
            "dex_count": mobile.get("dex_count", 0),
            "dex_total_bytes": mobile.get("dex_total_bytes", 0),
            "is_likely_split_base": mobile.get("is_likely_split_base", False),
            "native_libs": mobile.get("native_libs", []),
            "abis": mobile.get("abis", []),
            "runtime_keywords": mobile.get("keywords", []),
        }
        if dex_arch:
            blueprint["architecture"]["dex_summary"] = {
                "dex_parsed_count": dex_arch["dex_parsed_count"],
                "total_classes": dex_arch["total_classes"],
                "total_methods": dex_arch["total_methods"],
                "total_strings": dex_arch["total_strings"],
                "roles": dex_arch["roles"],
                "top_packages": dex_arch["top_packages"][:30],
                "key_classes": dex_arch["key_classes"][:50],
            }

    # Native ELF architecture
    elf_info = native or (triage.get("elf") or {}).get("security")
    if elf_info:
        blueprint["entry_points"]["elf_entry"] = elf_info.get("entry_point", "")
        blueprint["architecture"]["elf"] = {
            "machine": elf_info.get("machine"),
            "type": elf_info.get("elf_type"),
            "needed_libs": elf_info.get("needed_libs", []),
            "interesting_imports": elf_info.get("interesting_imports", []),
        }
        blueprint["security_posture"]["elf_mitigations"] = elf_info.get("mitigations", {})

    # Web / WASM / ASAR architecture
    web_info = web or triage.get("wasm") or triage.get("asar")
    if web_info:
        blueprint["architecture"]["web"] = web_info

    project.analysis_dir.mkdir(parents=True, exist_ok=True)
    json_path = project.analysis_dir / "blueprint.json"
    md_path = project.analysis_dir / "BLUEPRINT.md"

    json_path.write_text(json.dumps(blueprint, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    md_path.write_text(render_blueprint_markdown(blueprint), encoding="utf-8")

    record_run(
        project_slug=project.slug,
        kind="blueprint",
        status="ok",
        created_at=now,
        command="blueprint",
        output_path=str(md_path),
        root=root,
    )
    return blueprint, json_path, md_path


def render_blueprint_markdown(bp: dict[str, Any]) -> str:
    sid = bp["system_identity"]
    arch = bp.get("architecture", {})
    net = bp.get("network_contract", {})
    sec = bp.get("security_posture", {})
    ep = bp.get("entry_points", {})
    dec = bp.get("decompiler_artifacts", {})

    lines = [
        f"# System Blueprint — {sid['project_name']}",
        "",
        "Dossiê arquitetural estruturado gerado pelo **ReverseLab** para compreensão e reprodução clean-room por agentes de IA.",
        "",
        "## 1. Identidade do Sistema",
        "",
        f"- **Projeto:** `{sid['project_slug']}`",
        f"- **Amostra:** `{sid.get('sample_name') or '-'}` ({sid.get('sample_size_bytes', 0):,} bytes)",
        f"- **Tipo:** `{sid.get('target_type')}` — {sid.get('file_type')}",
        f"- **SHA256:** `{sid.get('sample_sha256') or '-'}`",
    ]
    if sid.get("package"):
        lines.extend(
            [
                f"- **Package Android:** `{sid['package']}`",
                f"- **Versão:** `{sid.get('version_name') or '-'}` (code: `{sid.get('version_code') or '-'}`)",
                f"- **SDK:** `minSdk={sid.get('min_sdk')}` · `targetSdk={sid.get('target_sdk')}`",
            ]
        )

    # Architecture / DEX class hierarchy
    dex_sum = arch.get("dex_summary")
    if dex_sum:
        lines.extend(
            [
                "",
                "## 2. Arquitetura de Código (DEX real)",
                "",
                f"- **DEX analisados:** {dex_sum['dex_parsed_count']}",
                f"- **Classes totais:** {dex_sum['total_classes']:,}",
                f"- **Referências de método:** {dex_sum['total_methods']:,}",
                f"- **Strings indexadas:** {dex_sum['total_strings']:,}",
            ]
        )
        if dex_sum.get("roles"):
            roles_str = ", ".join(f"`{k}`: {v:,}" for k, v in dex_sum["roles"].items())
            lines.append(f"- **Papéis arquiteturais detectados:** {roles_str}")

        lines.extend(["", "### Principais Módulos / Pacotes", ""])
        for pkg in dex_sum.get("top_packages", [])[:20]:
            lines.append(f"- `{pkg['package']}` — {pkg['classes']:,} classes")

        if dex_sum.get("key_classes"):
            lines.extend(["", "### Classes-Chave (amostra priorizada por papel)", ""])
            for cls in dex_sum["key_classes"][:30]:
                methods = ", ".join(cls.get("methods", [])[:5])
                m_part = f" | métodos: `{methods}`" if methods else ""
                sup = f" extends `{cls['superclass']}`" if cls.get("superclass") else ""
                lines.append(f"- **[{cls['role']}]** `{cls['name']}`{sup} ({cls['method_refs']} refs){m_part}")

    # Entry points
    if ep.get("exported_components"):
        lines.extend(["", "## 3. Pontos de Entrada (Manifest Exportado)", ""])
        for kind, info in ep["exported_components"].items():
            lines.append(f"- **{kind}:** {info.get('exported_count', 0)} exportados de {info.get('total', 0)} totais")
            for name in info.get("exported", [])[:8]:
                lines.append(f"  - `{name}`")
        if ep.get("deep_links"):
            lines.extend(["", "### Deep Links", ""])
            for dl in ep["deep_links"][:20]:
                lines.append(f"- `{dl}`")

    # Network & API contracts
    if net.get("top_domains") or net.get("endpoints_by_host"):
        lines.extend(["", "## 4. Mapa de Rede e Contratos de API", ""])
        if net.get("top_domains"):
            lines.append("### Top Domínios")
            lines.append("")
            for d in net["top_domains"][:15]:
                lines.append(f"- `{d['domain']}` ({d['count']} refs)")
        if net.get("endpoints_by_host"):
            lines.extend(["", "### Rotas / Endpoints Agrupados por Host", ""])
            for host, paths in list(net["endpoints_by_host"].items())[:15]:
                lines.append(f"- **`{host}`**: " + ", ".join(f"`{p}`" for p in paths[:6]))

    # Security posture
    lines.extend(["", "## 5. Postura de Segurança e Capacidades", ""])
    if sec.get("manifest_flags"):
        flags = ", ".join(f"`{k}={v}`" for k, v in sec["manifest_flags"].items())
        lines.append(f"- **Flags do Manifest:** {flags}")
    if sec.get("dangerous_permissions"):
        perms = ", ".join(f"`{p.replace('android.permission.', '')}`" for p in sec["dangerous_permissions"])
        lines.append(f"- **Permissões sensíveis ({len(sec['dangerous_permissions'])}):** {perms}")
    if sec.get("elf_mitigations"):
        m = sec["elf_mitigations"]
        lines.append(
            f"- **ELF Mitigations:** `NX={m.get('nx')}` · `PIE={m.get('pie')}` · `RELRO={m.get('relro')}` · `Canary={m.get('canary')}` · `Stripped={m.get('stripped')}`"
        )
    if arch.get("elf"):
        elf = arch["elf"]
        lines.append(f"- **ELF Libs NEEDED:** {', '.join(f'`{lib}`' for lib in elf.get('needed_libs', [])) or 'nenhuma'}")
        lines.append(
            f"- **ELF Imports relevantes:** {', '.join(f'`{i}`' for i in elf.get('interesting_imports', [])) or 'nenhum'}"
        )

    # Decompiler artifacts
    lines.extend(["", "## 6. Artefatos de Decompilação Disponíveis", ""])
    lines.append(
        f"- **jadx (Java/Kotlin):** {'presente (' + str(dec['jadx']['java_files']) + ' arquivos .java em `' + dec['jadx']['path'] + '`)' if dec['jadx']['present'] else 'não gerado (rode `rlab decompile ' + sid['project_slug'] + '` após instalar jadx)'}"
    )
    lines.append(
        f"- **apktool (Manifest/Smali/Res):** {'presente (`' + dec['apktool']['path'] + '`)' if dec['apktool']['present'] else 'não gerado'}"
    )
    if dec["wasm2wat"]["present"]:
        lines.append(f"- **wasm2wat:** {', '.join(f'`{f}`' for f in dec['wasm2wat']['files'])}")

    lines.append("")
    return "\n".join(lines)

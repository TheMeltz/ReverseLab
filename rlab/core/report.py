"""Consolidated HTML report generator (zero external dependencies)."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from rlab.core.project import Project, utc_now_iso


def _render_list(items: list[str], empty: str = "Nenhum encontrado") -> str:
    if not items:
        return f'<p class="muted">{html.escape(empty)}</p>'
    return "<ul>" + "".join(f"<li><code>{html.escape(item)}</code></li>" for item in items) + "</ul>"


def _render_mobile_section(mobile: dict[str, Any]) -> str:
    libs_rows = ""
    for lib in mobile.get("native_libs", []):
        libs_rows += (
            "<tr>"
            f"<td><code>{html.escape(lib['name'])}</code></td>"
            f"<td>{html.escape(lib['abi'])}</td>"
            f"<td>{html.escape(lib['machine'])}</td>"
            f"<td>{lib['size_bytes']:,}</td>"
            f"<td><code>{lib.get('entropy', '-')}</code></td>"
            f"<td><code>{html.escape(lib['sha256'][:16])}…</code></td>"
            "</tr>"
        )
    if libs_rows:
        libs_html = (
            "<table><thead><tr><th>Lib</th><th>ABI</th><th>Arquitetura</th><th>Bytes</th>"
            f"<th>Entropia</th><th>SHA256</th></tr></thead><tbody>{libs_rows}</tbody></table>"
        )
    elif mobile.get("is_likely_split_base"):
        libs_html = (
            '<div class="callout">Nenhuma biblioteca nativa <code>.so</code> neste arquivo — '
            "este parece ser um <strong>Base Split APK</strong> (apps modernos da Play Store separam "
            "as libs nativas em pacotes como <code>split_config.arm64_v8a.apk</code>).</div>"
        )
    else:
        libs_html = '<p class="muted">Nenhuma biblioteca nativa <code>.so</code> encontrada.</p>'

    top_domains = mobile.get("top_domains", [])
    max_dom = max((d["count"] for d in top_domains), default=1)
    domain_rows = "".join(
        f"<tr><td><code>{html.escape(d['domain'])}</code></td>"
        f'<td class="num"><div class="bar"><div class="fill" style="width:{round((d["count"] / max_dom) * 100, 1)}%"></div></div><span>{d["count"]}</span></td></tr>'
        for d in top_domains
    )
    domains_html = (
        f"<table><thead><tr><th>Domínio (ruído XML filtrado)</th><th>Ocorrências</th></tr></thead><tbody>{domain_rows}</tbody></table>"
        if domain_rows
        else '<p class="muted">Nenhum domínio de aplicação encontrado.</p>'
    )

    top_pkgs = mobile.get("top_packages", [])
    max_pkg = max((p["classes"] for p in top_pkgs), default=1)
    pkg_rows = "".join(
        f"<tr><td><code>{html.escape(p['package'])}</code></td>"
        f'<td class="num"><div class="bar"><div class="fill" style="width:{round((p["classes"] / max_pkg) * 100, 1)}%"></div></div><span>{p["classes"]:,}</span></td></tr>'
        for p in top_pkgs
    )
    pkgs_html = (
        f"<table><thead><tr><th>Pacote / SDK (via DEX)</th><th>Referências</th></tr></thead><tbody>{pkg_rows}</tbody></table>"
        if pkg_rows
        else '<p class="muted">Nenhum pacote mapeado.</p>'
    )

    dangerous = mobile.get("dangerous_permissions", [])
    other_perms = mobile.get("other_permissions", mobile.get("permissions_found", []))
    dangerous_html = (
        "".join(f'<span class="badge warn">{html.escape(p.replace("android.permission.", ""))}</span> ' for p in dangerous)
        if dangerous
        else '<span class="muted">nenhuma</span>'
    )
    other_perms_html = (
        "".join(f'<span class="badge">{html.escape(p.replace("android.permission.", ""))}</span> ' for p in other_perms)
        if other_perms
        else '<span class="muted">nenhuma</span>'
    )

    tooling = mobile.get("tooling", {})
    tooling_badges = " ".join(
        f'<span class="badge {"ok" if (info.get("ok") or info.get("ran")) else ""}">{html.escape(name)}: '
        f"{'executado' if (info.get('ok') or info.get('ran')) else ('disponível' if info.get('available') else 'não instalado')}</span>"
        for name, info in tooling.items()
    )

    kws = " ".join(f'<span class="badge info">{html.escape(k)}</span>' for k in mobile.get("keywords", [])) or '<span class="muted">nenhuma</span>'
    dex_mb = round(mobile.get("dex_total_bytes", 0) / (1024 * 1024), 1)
    signing_str = ", ".join(f"<code>{html.escape(s)}</code>" for s in mobile.get("signing_files", [])) or "não encontrados"
    boilerplate_note = (
        f' <span class="muted">({mobile["boilerplate_url_count"]} URLs boilerplate XML/schema ocultadas)</span>'
        if mobile.get("boilerplate_url_count")
        else ""
    )

    manifest = mobile.get("manifest")
    manifest_html = ""
    if manifest and manifest.get("package"):
        sf = manifest.get("security_flags", {})
        flag_badges = []
        flag_badges.append(
            f'<span class="badge {"warn" if sf.get("debuggable") else "ok"}">debuggable: {sf.get("debuggable")}</span>'
        )
        if sf.get("allow_backup") is not None:
            flag_badges.append(
                f'<span class="badge {"warn" if sf.get("allow_backup") else "ok"}">allowBackup: {sf.get("allow_backup")}</span>'
            )
        if sf.get("uses_cleartext_traffic") is not None:
            flag_badges.append(
                f'<span class="badge {"warn" if sf.get("uses_cleartext_traffic") else "ok"}">cleartextTraffic: {sf.get("uses_cleartext_traffic")}</span>'
            )
        if sf.get("network_security_config"):
            flag_badges.append('<span class="badge ok">networkSecurityConfig: True</span>')
        if sf.get("test_only"):
            flag_badges.append('<span class="badge warn">testOnly: True</span>')

        comp = manifest.get("components", {})
        comp_rows = "".join(
            f"<tr><td><code>{k}</code></td><td>{comp[k].get('total', 0)}</td><td>{comp[k].get('exported_count', 0)}</td></tr>"
            for k in ("activity", "service", "receiver", "provider")
            if isinstance(comp.get(k), dict)
        )
        exported_all = []
        for k in ("activity", "service", "receiver", "provider"):
            entry = comp.get(k)
            if isinstance(entry, dict):
                for name in entry.get("exported", [])[:15]:
                    exported_all.append(f"[{k}] {name}")

        manifest_html = f"""
        <section>
          <h2>AndroidManifest.xml (parser binário AXML)</h2>
          <dl class="grid">
            <dt>Package</dt><dd><code>{html.escape(manifest['package'])}</code></dd>
            <dt>Versão</dt><dd>{html.escape(str(manifest.get('version_name') or '-'))} (code: {html.escape(str(manifest.get('version_code') or '-'))})</dd>
            <dt>SDK</dt><dd>minSdk: <code>{manifest.get('min_sdk')}</code> · targetSdk: <code>{manifest.get('target_sdk')}</code> · compileSdk: <code>{manifest.get('compile_sdk')}</code></dd>
            <dt>Flags de Segurança</dt><dd class="wrap">{' '.join(flag_badges)}</dd>
            <dt>Permissões declaradas</dt><dd>{len(manifest.get('declared_permissions', []))}</dd>
          </dl>
          <h3>Componentes (Exportados = superfície de ataque)</h3>
          <table><thead><tr><th>Tipo</th><th>Total</th><th>Exportados</th></tr></thead><tbody>{comp_rows}</tbody></table>
          <h3>Deep Links (`intent-filter`)</h3>
          {_render_list(manifest.get('deep_links', [])[:25], 'Nenhum deep link detectado.')}
          <h3>Amostra de Componentes Exportados</h3>
          {_render_list(exported_all[:30], 'Nenhum componente exportado detectado.')}
        </section>
        """

    return f"""
    {manifest_html}
    <section>
      <h2>Análise Profunda Mobile (APK / DEX / `.so`)</h2>
      <dl class="grid">
        <dt>DEX extraídos</dt><dd>{mobile.get('dex_count', 0)} ({dex_mb} MiB descomprimidos)</dd>
        <dt>Libs nativas (.so)</dt><dd>{mobile.get('native_lib_count', 0)} ({html.escape(', '.join(mobile.get('abis', [])) or 'nenhuma ABI')})</dd>
        <dt>Assinatura (`META-INF`)</dt><dd>{signing_str}</dd>
        <dt>Ferramentas</dt><dd>{tooling_badges}</dd>
        <dt>Keywords DEX/SO</dt><dd class="wrap">{kws}</dd>
      </dl>

      <h3>Permissões Sensíveis ({len(dangerous)})</h3>
      <div class="wrap">{dangerous_html}</div>

      <h3>Outras Permissões ({len(other_perms)})</h3>
      <div class="wrap">{other_perms_html}</div>

      <h3>Top Domínios da Aplicação{boilerplate_note}</h3>
      {domains_html}

      <h3>Top Pacotes / SDKs (mapeados direto dos DEX)</h3>
      {pkgs_html}

      <h3>URLs Relevantes (top {len(mobile.get('urls', []))})</h3>
      {_render_list(mobile.get('urls', []))}

      <h3>IPv4 Válidos (ruído de versões/OIDs filtrado)</h3>
      {_render_list(mobile.get('ipv4', []), 'Nenhum IPv4 válido encontrado.')}

      <h3>Bibliotecas nativas extraídas</h3>
      {libs_html}
    </section>
    """


def generate_html_report(project: Project) -> Path:
    triage_path = project.analysis_dir / "triage.json"
    mobile_path = project.analysis_dir / "mobile.json"
    triage_data: dict[str, Any] | None = None
    mobile_data: dict[str, Any] | None = None

    def _load_json(path: Path) -> dict[str, Any] | None:
        if not path.is_file():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    triage_data = _load_json(triage_path)
    mobile_data = _load_json(mobile_path)
    if mobile_data is None and triage_data and isinstance(triage_data.get("mobile"), dict):
        mobile_data = triage_data["mobile"]

    notes_text = project.notes_path.read_text(encoding="utf-8") if project.notes_path.is_file() else ""
    now = utc_now_iso()

    triage_html = (
        f'<p class="muted">Nenhuma triagem executada ainda. Rode <code>rlab triage {html.escape(project.slug)}</code>.</p>'
    )
    extra_sections = ""

    if triage_data:
        ind = triage_data.get("indicators") or {}
        hashes = triage_data.get("hashes") or {}
        kws = ", ".join(f"<code>{html.escape(k)}</code>" for k in ind.get("keyword_hits", [])) or "nenhuma"
        if triage_data.get("entropy_note"):
            packed_badge = f'<span class="badge">{html.escape(triage_data["entropy_note"])}</span>'
        elif triage_data.get("packed_hint"):
            packed_badge = '<span class="badge warn">SIM (entropia &ge; 7.2)</span>'
        else:
            packed_badge = '<span class="badge ok">normal</span>'

        size_mb = round(triage_data.get("size_bytes", 0) / (1024 * 1024), 2)
        raw_indicators_html = ""
        if not mobile_data:
            raw_indicators_html = f"""
            <h3>URLs (bytes brutos)</h3>
            {_render_list(ind.get('urls', []))}
            <h3>IPv4 (bytes brutos)</h3>
            {_render_list(ind.get('ipv4', []))}
            """

        triage_html = f"""
        <dl class="grid">
          <dt>Amostra</dt><dd><code>{html.escape(str(triage_data.get('sample_name', '-')))}</code></dd>
          <dt>Tipo (`file`)</dt><dd>{html.escape(str(triage_data.get('file_type', 'unknown')))}</dd>
          <dt>Tamanho</dt><dd>{triage_data.get('size_bytes', 0):,} bytes ({size_mb} MiB)</dd>
          <dt>Entropia</dt><dd><code>{triage_data.get('entropy', 0)}</code> · {packed_badge}</dd>
          <dt>SHA256</dt><dd><code>{html.escape(str(hashes.get('sha256', '-')))}</code></dd>
          <dt>SHA1</dt><dd><code>{html.escape(str(hashes.get('sha1', '-')))}</code></dd>
          <dt>MD5</dt><dd><code>{html.escape(str(hashes.get('md5', '-')))}</code></dd>
          <dt>Keywords (bruto)</dt><dd>{kws}</dd>
        </dl>
        {raw_indicators_html}
        """

        if triage_data.get("archive"):
            arc = triage_data["archive"]
            extra_sections += f"""
            <section>
              <h2>Estrutura do Pacote ({html.escape(arc['kind'].upper())})</h2>
              <dl class="grid">
                <dt>Entradas totais</dt><dd>{arc['entry_count']:,}</dd>
                <dt>Contém DEX</dt><dd>{'sim' if arc['has_dex'] else 'não'}</dd>
                <dt>Contém .so</dt><dd>{'sim' if arc['has_native_libs'] else 'não'}</dd>
              </dl>
            </section>
            """

        if triage_data.get("yara_hits"):
            from collections import Counter

            ycounts = Counter(h["rule"] for h in triage_data["yara_hits"])
            yara_items = [
                f"{rule} ({count} ocorrência{'s' if count > 1 else ''})"
                for rule, count in ycounts.most_common()
            ]
            extra_sections += f"""
            <section>
              <h2>Correspondências YARA</h2>
              {_render_list(yara_items)}
            </section>
            """

        if triage_data.get("wasm"):
            wasm = triage_data["wasm"]
            sec_rows = "".join(
                f"<tr><td><code>{html.escape(s['name'])}</code></td><td>{s['size_bytes']}</td><td>{html.escape(s.get('custom_name', '-'))}</td></tr>"
                for s in wasm.get("sections", [])
            )
            sec_html = (
                f"<table><thead><tr><th>Seção</th><th>Bytes</th><th>Nome customizado</th></tr></thead><tbody>{sec_rows}</tbody></table>"
                if sec_rows
                else ""
            )
            extra_sections += f"""
            <section>
              <h2>WebAssembly</h2>
              <p>Versão WASM: <code>{wasm.get('version')}</code> · Seções: <code>{wasm.get('section_count', 0)}</code></p>
              {sec_html}
            </section>
            """

        if triage_data.get("asar"):
            asar = triage_data["asar"]
            extra_sections += f"""
            <section>
              <h2>Pacote Electron (ASAR)</h2>
              <dl class="grid">
                <dt>Entradas</dt><dd>{asar.get('entry_count', 0)}</dd>
                <dt>package.json</dt><dd>{'sim' if asar.get('has_package_json') else 'não'}</dd>
                <dt>Addons nativos (.node)</dt><dd>{len(asar.get('native_addons', []))}</dd>
              </dl>
              {_render_list(asar.get('entries_sample', [])[:30])}
            </section>
            """

        if triage_data.get("elf"):
            elf_sec = triage_data["elf"].get("security")
            sec_html = ""
            if elf_sec:
                m = elf_sec["mitigations"]
                sec_html = f"""
                <div class="wrap" style="margin-bottom:0.75rem;">
                  <span class="badge {'ok' if m['nx'] else 'warn'}">NX: {m['nx']}</span>
                  <span class="badge {'ok' if m['pie'] else 'warn'}">PIE: {m['pie']}</span>
                  <span class="badge {'ok' if m['relro'] == 'Full' else 'warn'}">RELRO: {m['relro']}</span>
                  <span class="badge {'ok' if m['canary'] else 'warn'}">Canary: {m['canary']}</span>
                  <span class="badge">{'Stripped' if m['stripped'] else 'Com símbolos'}</span>
                </div>
                <dl class="grid">
                  <dt>Arquitetura</dt><dd>{html.escape(elf_sec['machine'])} ({html.escape(elf_sec['elf_type'])})</dd>
                  <dt>Libs NEEDED</dt><dd>{html.escape(', '.join(elf_sec['needed_libs']) or 'nenhuma')}</dd>
                  <dt>Imports relevantes</dt><dd>{html.escape(', '.join(elf_sec['interesting_imports']) or 'nenhum')}</dd>
                </dl>
                """
            header_html = (
                f"<pre>{html.escape(triage_data['elf']['header'])}</pre>"
                if triage_data["elf"].get("header")
                else ""
            )
            extra_sections += f"""
            <section>
              <h2>Binário Nativo ELF</h2>
              {sec_html}
              {header_html}
            </section>
            """

    if mobile_data:
        extra_sections += _render_mobile_section(mobile_data)

    report = f"""<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <title>ReverseLab — {html.escape(project.name)}</title>
  <style>
    :root {{ color-scheme: light; --bg: #f6f8fa; --surface: #ffffff; --border: #d8dee6; --ink: #111827; --muted: #5b6676; --accent: #0284c7; }}
    * {{ box-sizing: border-box; }}
    body {{ font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; max-width: 1020px; margin: 0 auto; padding: 2.25rem 1.25rem 4rem; color: var(--ink); background: var(--bg); line-height: 1.5; font-size: 14px; }}
    header {{ background: #0c1118; color: #e6edf3; border-radius: 10px; padding: 1.4rem 1.6rem; margin-bottom: 1.25rem; }}
    header h1 {{ margin: 0 0 0.35rem; font-size: 1.5rem; letter-spacing: -0.02em; }}
    header p {{ margin: 0; font-size: 0.85rem; color: #94a3b8; }}
    header code {{ background: rgba(255,255,255,0.08); border: 1px solid rgba(255,255,255,0.14); color: #e2e8f0; }}
    section {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 1.25rem 1.4rem; margin-bottom: 1rem; }}
    h2 {{ margin: 0 0 0.85rem; font-size: 1.05rem; letter-spacing: -0.01em; }}
    h3 {{ font-size: 0.86rem; color: #334155; margin: 1.15rem 0 0.45rem; font-weight: 600; }}
    .grid {{ display: grid; grid-template-columns: 185px 1fr; gap: 0.45rem 1rem; font-size: 0.9rem; margin: 0; }}
    dt {{ font-weight: 600; color: var(--muted); }}
    dd {{ margin: 0; word-break: break-word; }}
    .wrap {{ display: flex; flex-wrap: wrap; gap: 0.35rem; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #f1f5f9; border: 1px solid #e2e8f0; padding: 0.1rem 0.35rem; border-radius: 4px; font-size: 0.85em; word-break: break-word; }}
    pre {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #0c1118; color: #cbd5e1; padding: 1rem; border-radius: 8px; overflow-x: auto; font-size: 0.8rem; line-height: 1.55; margin: 0.5rem 0 0; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.86rem; margin-top: 0.35rem; }}
    th, td {{ text-align: left; padding: 0.5rem 0.55rem; border-bottom: 1px solid #e5e7eb; vertical-align: middle; }}
    th {{ color: var(--muted); font-weight: 600; font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.04em; background: #f8fafc; }}
    tr:last-child td {{ border-bottom: none; }}
    td.num {{ display: flex; align-items: center; gap: 0.6rem; font-variant-numeric: tabular-nums; min-width: 150px; }}
    .bar {{ flex: 1; height: 6px; background: #e2e8f0; border-radius: 999px; overflow: hidden; }}
    .fill {{ height: 100%; background: var(--accent); border-radius: 999px; }}
    .badge {{ display: inline-block; padding: 0.14rem 0.5rem; border-radius: 999px; font-size: 0.75rem; font-weight: 600; background: #f1f5f9; border: 1px solid #e2e8f0; color: #334155; }}
    .badge.ok {{ background: #dcfce7; border-color: #bbf7d0; color: #166534; }}
    .badge.warn {{ background: #fef3c7; border-color: #fde68a; color: #92400e; }}
    .badge.info {{ background: #e0f2fe; border-color: #bae6fd; color: #075985; }}
    .callout {{ background: #f0f9ff; border: 1px solid #bae6fd; color: #0c4a6e; border-radius: 8px; padding: 0.75rem 0.95rem; font-size: 0.88rem; }}
    .muted {{ color: var(--muted); font-size: 0.86rem; font-weight: 400; }}
    @media print {{ body {{ padding: 0; background: #fff; }} section {{ break-inside: avoid; }} }}
  </style>
</head>
<body>
  <header>
    <h1>{html.escape(project.name)}</h1>
    <p>Slug: <code>{html.escape(project.slug)}</code> · Alvo: <code>{html.escape(project.target_type)}</code> · Isolamento: <code>{html.escape(project.isolation)}</code> · Gerado em: <code>{now}</code></p>
  </header>
  <section>
    <h2>Triagem Estática</h2>
    {triage_html}
  </section>
  {extra_sections}
  <section>
    <h2>Notas do Analista</h2>
    <pre>{html.escape(notes_text)}</pre>
  </section>
</body>
</html>
"""
    out_path = project.path / "report.html"
    out_path.write_text(report, encoding="utf-8")
    return out_path

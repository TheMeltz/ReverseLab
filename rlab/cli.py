"""Typer CLI for ReverseLab."""

from __future__ import annotations

import os
from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from rlab import __version__
from rlab.config import get_lab_root
from rlab.core.blueprint import build_blueprint
from rlab.core.db import list_runs, record_run
from rlab.core.project import (
    create_project,
    list_projects,
    load_project,
    utc_now_iso,
)
from rlab.core.report import generate_html_report
from rlab.core.runner import (
    RunConfig,
    build_local_env,
    build_podman_command,
    format_shell_command,
    resolve_effective_mode,
    run_in_project,
)
from rlab.core.tools import get_system_resources, load_registry
from rlab.pipelines.mobile import run_mobile_analysis
from rlab.pipelines.native import run_native_analysis
from rlab.pipelines.triage import run_triage
from rlab.pipelines.web import run_web_analysis

app = typer.Typer(
    name="rlab",
    help="ReverseLab — laboratório de engenharia reversa com projetos isolados e ferramentas compartilhadas.",
    no_args_is_help=True,
)
console = Console()


@app.command()
def version() -> None:
    """Exibe a versão do ReverseLab."""
    console.print(f"ReverseLab v{__version__}")


@app.command()
def doctor(
    layer: str | None = typer.Option(None, help="Filtrar por camada (triage, static, extract, dynamic, decompile, runtime)"),
    missing_only: bool = typer.Option(False, "--missing", help="Mostrar apenas ferramentas ausentes"),
) -> None:
    """Diagnostica recursos do host (RAM/disco/Podman) e disponibilidade do catálogo de ferramentas."""
    lab_root = get_lab_root()
    res = get_system_resources(lab_root)
    defaults, tools = load_registry(lab_root)

    ram_note = " [yellow](modo baixa RAM ativo)[/yellow]" if res["low_ram_mode"] else ""
    summary = (
        f"[bold]Root:[/bold] {lab_root}\n"
        f"[bold]CPU:[/bold] {res['cpu_count']} cores  |  "
        f"[bold]RAM:[/bold] {res['mem_available_mb']} / {res['mem_total_mb']} MiB livre{ram_note}\n"
        f"[bold]Swap:[/bold] {res['swap_free_mb']} / {res['swap_total_mb']} MiB livre  |  "
        f"[bold]Disco:[/bold] {res['disk_free_gb']} / {res['disk_total_gb']} GiB livre\n"
        f"[bold]Podman:[/bold] {'OK' if res['podman'] else 'ausente'}  |  "
        f"[bold]Docker:[/bold] {'OK' if res['docker'] else 'ausente'}  |  "
        f"[bold]Heap JVM padrão:[/bold] {defaults.get('max_java_heap_mb', 1536)} MiB"
    )
    console.print(Panel(summary, title="ReverseLab Doctor", border_style="cyan"))

    table = Table(title="Catálogo Compartilhado de Ferramentas", show_lines=False)
    table.add_column("ID", style="bold")
    table.add_column("Camada")
    table.add_column("RAM")
    table.add_column("Status")
    table.add_column("Caminho / Dica")

    available_count = 0
    total_count = 0
    for tool in tools:
        if layer and tool.layer != layer:
            continue
        total_count += 1
        if tool.available:
            available_count += 1
        if missing_only and tool.available:
            continue
        status = "[green]OK[/green]" if tool.available else "[yellow]ausente[/yellow]"
        detail = tool.resolved_path if tool.available else (tool.install_hint or "-")
        table.add_row(tool.id, tool.layer, tool.ram_class, status, detail)

    console.print(table)
    console.print(f"[bold]{available_count}/{total_count}[/bold] ferramentas disponíveis no host ou em `tools/bin/`.")


@app.command()
def init(
    name: str = typer.Argument(..., help="Nome do projeto isolado"),
    sample: Path | None = typer.Option(None, "--sample", "-s", help="Amostra inicial (copiada como read-only)"),
    isolation: str = typer.Option("hybrid", "--isolation", "-i", help="Modo: local | podman | hybrid"),
    target: str = typer.Option("auto", "--target", "-t", help="Alvo: auto | native | mobile | web | firmware | generic"),
    description: str = typer.Option("", "--desc", "-d", help="Descrição curta do projeto"),
) -> None:
    """Cria um novo projeto isolado com estrutura padronizada."""
    try:
        project = create_project(
            name=name,
            sample_path=sample,
            isolation=isolation,
            target_type=target,
            description=description,
        )
    except (ValueError, FileExistsError, FileNotFoundError) as exc:
        console.print(f"[red]Erro:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(
        Panel(
            f"[bold]Projeto:[/bold] {project.name} (`{project.slug}`)\n"
            f"[bold]Diretório:[/bold] {project.path}\n"
            f"[bold]Alvo:[/bold] {project.target_type}  |  [bold]Isolamento:[/bold] {project.isolation}\n"
            f"[bold]Amostra:[/bold] {project.sample_name or 'nenhuma'}"
            + (f"\n[bold]SHA256:[/bold] {project.sample_sha256}" if project.sample_sha256 else ""),
            title="Projeto Criado",
            border_style="green",
        )
    )


@app.command("list")
def list_cmd() -> None:
    """Lista todos os projetos isolados do laboratório."""
    projects = list_projects()
    if not projects:
        console.print("Nenhum projeto encontrado. Use `rlab init <nome> --sample <arquivo>`.")
        return

    table = Table(title="Projetos ReverseLab")
    table.add_column("Slug", style="bold")
    table.add_column("Alvo")
    table.add_column("Isolamento")
    table.add_column("Amostra")
    table.add_column("Criado em")

    for p in projects:
        table.add_row(p.slug, p.target_type, p.isolation, p.sample_name or "-", p.created_at)
    console.print(table)


@app.command()
def info(slug: str = typer.Argument(..., help="Nome ou slug do projeto")) -> None:
    """Exibe detalhes, amostra e histórico recente de execuções de um projeto."""
    try:
        project = load_project(slug)
    except FileNotFoundError as exc:
        console.print(f"[red]Erro:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    runs = list_runs(project.slug)
    body = (
        f"[bold]Nome:[/bold] {project.name}\n"
        f"[bold]Slug:[/bold] {project.slug}\n"
        f"[bold]Diretório:[/bold] {project.path}\n"
        f"[bold]Alvo:[/bold] {project.target_type}  |  [bold]Isolamento:[/bold] {project.isolation}\n"
        f"[bold]Amostra:[/bold] {project.sample_name or 'nenhuma'} ({project.sample_size or 0} bytes)\n"
        f"[bold]SHA256:[/bold] {project.sample_sha256 or '-'}\n"
        f"[bold]Triagem JSON:[/bold] {'sim' if (project.analysis_dir / 'triage.json').is_file() else 'não'}"
    )
    console.print(Panel(body, title=f"Projeto: {project.slug}", border_style="cyan"))

    if runs:
        table = Table(title="Execuções Recentes")
        table.add_column("Data")
        table.add_column("Tipo")
        table.add_column("Status")
        table.add_column("Comando")
        for r in runs[:10]:
            table.add_row(r["created_at"], r["kind"], r["status"], r["command"] or "-")
        console.print(table)


@app.command()
def triage(
    slug: str = typer.Argument(..., help="Nome ou slug do projeto"),
    sample: Path | None = typer.Option(None, "--sample", "-s", help="Amostra alternativa para analisar"),
) -> None:
    """Executa triagem estática automática e salva analysis/triage.json e triage.md."""
    try:
        project = load_project(slug)
        result = run_triage(project, sample_override=sample)
    except FileNotFoundError as exc:
        console.print(f"[red]Erro:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    ind = result["indicators"]
    packed_str = "[red]SIM (>= 7.2)[/red]" if result["packed_hint"] else "[green]não[/green]"
    extra_lines = ""
    if result.get("yara_hits"):
        from collections import Counter

        counts = Counter(h["rule"] for h in result["yara_hits"])
        rules = ", ".join(f"{r} ({c})" if c > 1 else r for r, c in counts.most_common())
        extra_lines += f"\n[bold]YARA:[/bold] {rules}"
    if result.get("mobile"):
        mob = result["mobile"]
        manifest = mob.get("manifest")
        if manifest and manifest.get("package"):
            extra_lines += (
                f"\n[bold]Manifest (AXML):[/bold] {manifest['package']} v{manifest.get('version_name') or '?'} "
                f"(minSdk={manifest.get('min_sdk')} targetSdk={manifest.get('target_sdk')})"
            )
        extra_lines += (
            f"\n[bold]Mobile (DEX / .so):[/bold] {mob['dex_count']} DEX · {mob['native_lib_count']} .so · "
            f"{mob['permissions_count']} permissões · {mob['urls_count']} URLs descomprimidas"
        )
    console.print(
        Panel(
            f"[bold]Amostra:[/bold] {result['sample_name']} ({result['size_bytes']} bytes)\n"
            f"[bold]Tipo:[/bold] {result['target_type']} — {result['file_type']}\n"
            f"[bold]Entropia:[/bold] {result['entropy']}  |  [bold]Packing provável:[/bold] {packed_str}\n"
            f"[bold]SHA256:[/bold] {result['hashes']['sha256']}\n"
            f"[bold]Strings (>=6 chars):[/bold] {ind['printable_string_count']}  |  "
            f"[bold]URLs:[/bold] {len(ind['urls'])}  |  [bold]IPs:[/bold] {len(ind['ipv4'])}\n"
            f"[bold]Keywords:[/bold] {', '.join(ind['keyword_hits']) or 'nenhuma'}"
            f"{extra_lines}\n"
            f"[bold]Saídas:[/bold] {project.analysis_dir / 'triage.json'} e triage.md",
            title=f"Triagem Concluída — {project.slug}",
            border_style="green",
        )
    )


@app.command()
def mobile(
    slug: str = typer.Argument(..., help="Nome ou slug do projeto APK/DEX"),
    sample: Path | None = typer.Option(None, "--sample", "-s", help="Arquivo APK alternativo"),
    no_decompilers: bool = typer.Option(False, "--no-decompilers", help="Pular apktool/jadx mesmo se instalados"),
) -> None:
    """Executa análise profunda mobile (extração segura de DEX/.so, permissões, indicadores e apktool/jadx)."""
    try:
        project = load_project(slug)
        data = run_mobile_analysis(project, sample_override=sample, run_decompilers=not no_decompilers)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[red]Erro:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(
        Panel(
            f"[bold]Amostra:[/bold] {data['sample_name']}\n"
            f"[bold]DEX extraídos:[/bold] {data['dex_count']}  |  "
            f"[bold]Libs nativas (.so):[/bold] {data['native_lib_count']} ({', '.join(data['abis']) or 'nenhuma'})\n"
            f"[bold]Permissões:[/bold] {len(data['permissions_found'])}  |  "
            f"[bold]URLs:[/bold] {len(data['urls'])}  |  [bold]IPv4:[/bold] {len(data['ipv4'])}\n"
            f"[bold]Keywords:[/bold] {', '.join(data['keywords']) or 'nenhuma'}\n"
            f"[bold]Saída:[/bold] {project.analysis_dir / 'mobile.json'}",
            title=f"Análise Mobile Concluída — {project.slug}",
            border_style="green",
        )
    )


@app.command("native")
def native_cmd(
    slug: str = typer.Argument(..., help="Nome ou slug do projeto ELF"),
    sample: Path | None = typer.Option(None, "--sample", "-s", help="Binário ELF alternativo"),
) -> None:
    """Analisa postura de segurança ELF (NX, PIE, RELRO, Canary, RPATH, imports e libs NEEDED)."""
    try:
        project = load_project(slug)
        data = run_native_analysis(project, sample_override=sample)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[red]Erro:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    m = data["mitigations"]
    console.print(
        Panel(
            f"[bold]Amostra:[/bold] {data['sample_name']} ({data['machine']} · {data['elf_type']})\n"
            f"[bold]NX:[/bold] {m['nx']}  |  [bold]PIE:[/bold] {m['pie']}  |  "
            f"[bold]RELRO:[/bold] {m['relro']}  |  [bold]Canary:[/bold] {m['canary']}  |  "
            f"[bold]Stripped:[/bold] {m['stripped']}\n"
            f"[bold]Libs NEEDED:[/bold] {', '.join(data['needed_libs']) or 'nenhuma'}\n"
            f"[bold]Imports relevantes:[/bold] {', '.join(data['interesting_imports']) or 'nenhum'}\n"
            f"[bold]Saída:[/bold] {project.analysis_dir / 'native.json'}",
            title=f"Análise Nativa ELF — {project.slug}",
            border_style="green",
        )
    )


@app.command("web-scan")
def web_scan_cmd(
    slug: str = typer.Argument(..., help="Nome ou slug do projeto WASM/ASAR/JAR/JS"),
    sample: Path | None = typer.Option(None, "--sample", "-s", help="Arquivo alternativo"),
) -> None:
    """Analisa alvos WebAssembly (.wasm), Electron (.asar), JAR/WAR ou JavaScript."""
    try:
        project = load_project(slug)
        data = run_web_analysis(project, sample_override=sample)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[red]Erro:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(
        Panel(
            f"[bold]Amostra:[/bold] {data['sample_name']} (formato: {data.get('format')})\n"
            f"[bold]Saída:[/bold] {project.analysis_dir / 'web.json'}",
            title=f"Análise Web/Managed — {project.slug}",
            border_style="green",
        )
    )


@app.command()
def blueprint(
    slug: str = typer.Argument(..., help="Nome ou slug do projeto"),
    no_dex: bool = typer.Option(False, "--no-dex", help="Reutilizar dex_architecture.json existente sem reprocessar DEX"),
) -> None:
    """Gera dossiê arquitetural AI-ready (analysis/blueprint.json e analysis/BLUEPRINT.md)."""
    try:
        project = load_project(slug)
        bp, json_path, md_path = build_blueprint(project, include_dex_parse=not no_dex)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[red]Erro:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    dex_sum = bp.get("architecture", {}).get("dex_summary")
    dex_line = (
        f"\n[bold]DEX mapeado:[/bold] {dex_sum['total_classes']:,} classes · {dex_sum['total_methods']:,} métodos"
        if dex_sum
        else ""
    )
    console.print(
        Panel(
            f"[bold]Projeto:[/bold] {project.name} (`{project.slug}`)"
            f"{dex_line}\n"
            f"[bold]JSON:[/bold] {json_path}\n"
            f"[bold]Markdown:[/bold] {md_path}",
            title="Blueprint AI Gerado",
            border_style="green",
        )
    )


@app.command()
def decompile(
    slug: str = typer.Argument(..., help="Nome ou slug do projeto"),
    class_name: str | None = typer.Option(None, "--class", "-c", help="Decompilar apenas uma classe específica (Android DEX)"),
) -> None:
    """Executa decompiladores disponíveis sob demanda (jadx/apktool, wasm2wat ou rizin)."""
    from rlab.core.decompiler import decompile_single_class, run_project_decompile

    try:
        project = load_project(slug)
        if class_name:
            res = decompile_single_class(
                project,
                class_name=class_name,
                log=lambda m, _s: console.print(f"[dim]{m}[/dim]") if m else None,
            )
            console.print(
                f"[green]Classe decompilada:[/green] {res['class_name']} ({res['dex']}) -> {project.path / res['artifact_path']}"
            )
            return

        res = run_project_decompile(
            project,
            log=lambda m, s: console.print(f"[cyan]==> {s}[/cyan]" if s else f"[dim]{m[:400]}[/dim]"),
        )
        console.print(f"[green]Decompilação concluída:[/green] {', '.join(res['steps'])}")
        for w in res.get("warnings", []):
            console.print(f"[yellow]Aviso:[/yellow] {w}")
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        console.print(f"[red]Erro:[/red] {exc}")
        raise typer.Exit(code=1) from exc


@app.command()
def report(slug: str = typer.Argument(..., help="Nome ou slug do projeto")) -> None:
    """Gera relatório HTML consolidado (report.html) dentro do projeto."""
    try:
        project = load_project(slug)
    except FileNotFoundError as exc:
        console.print(f"[red]Erro:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    out = generate_html_report(project)
    console.print(f"[green]Relatório gerado:[/green] {out}")


@app.command()
def shell(
    slug: str = typer.Argument(..., help="Nome ou slug do projeto"),
    mode: str | None = typer.Option(None, "--mode", "-m", help="Forçar modo: local | podman"),
    allow_network: bool = typer.Option(False, "--allow-network", help="Habilitar rede no modo podman"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Apenas imprimir o comando de abertura do shell"),
) -> None:
    """Abre um shell isolado dentro do projeto com tools/ disponível."""
    try:
        project = load_project(slug)
    except FileNotFoundError as exc:
        console.print(f"[red]Erro:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    effective = resolve_effective_mode(project, mode)
    cfg = RunConfig(mode=effective, allow_network=allow_network)
    if dry_run:
        console.print(format_shell_command(project, cfg))
        return

    if effective == "podman":
        cmd = build_podman_command(project, ["/bin/bash"], cfg, interactive=True)
        os.execvp(cmd[0], cmd)
    else:
        env = build_local_env(project)
        os.chdir(project.path)
        os.execve("/bin/bash", ["/bin/bash"], env)


@app.command(context_settings={"allow_extra_args": True, "ignore_unknown_options": True})
def run(
    ctx: typer.Context,
    slug: str = typer.Argument(..., help="Nome ou slug do projeto"),
    mode: str | None = typer.Option(None, "--mode", "-m", help="Forçar modo: local | podman"),
    allow_network: bool = typer.Option(False, "--allow-network", help="Habilitar rede no modo podman"),
) -> None:
    """Executa um comando arbitrário no contexto do projeto (ex.: rlab run meu-app -- readelf -h samples/app)."""
    if not ctx.args:
        console.print("[red]Erro:[/red] Informe o comando após `--`.")
        raise typer.Exit(code=1)

    try:
        project = load_project(slug)
    except FileNotFoundError as exc:
        console.print(f"[red]Erro:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    effective = resolve_effective_mode(project, mode)
    cfg = RunConfig(mode=effective, allow_network=allow_network)
    proc = run_in_project(project, ctx.args, config=cfg)
    record_run(
        project_slug=project.slug,
        kind=f"run:{effective}",
        status=f"exit:{proc.returncode}",
        created_at=utc_now_iso(),
        command=" ".join(ctx.args),
    )
    raise typer.Exit(code=proc.returncode)


@app.command("build-image")
def build_image(
    tag: str = typer.Option("localhost/reverselab-core:latest", "--tag", "-t", help="Tag da imagem Podman"),
    containerfile: str = typer.Option(
        "containers/Containerfile.core", "--file", "-f", help="Caminho relativo do Containerfile"
    ),
) -> None:
    """Constrói (ou reconstrói) a imagem Podman rootless do laboratório."""
    import shutil
    import subprocess

    if not shutil.which("podman"):
        console.print("[red]Erro:[/red] Podman não encontrado no sistema.")
        raise typer.Exit(code=1)

    lab_root = get_lab_root()
    cf_path = lab_root / containerfile
    if not cf_path.is_file():
        console.print(f"[red]Erro:[/red] Containerfile não encontrado: {cf_path}")
        raise typer.Exit(code=1)

    console.print(f"[cyan]Construindo[/cyan] {tag} a partir de {cf_path}...")
    proc = subprocess.run(["podman", "build", "-t", tag, "-f", str(cf_path), str(lab_root)], check=False)
    if proc.returncode != 0:
        raise typer.Exit(code=proc.returncode)
    console.print(f"[green]Imagem pronta:[/green] {tag}")


@app.command()
def web(
    host: str = typer.Option("127.0.0.1", "--host", help="Interface de bind (padrão local: 127.0.0.1)"),
    port: int = typer.Option(8080, "--port", "-p", help="Porta HTTP"),
) -> None:
    """Inicia a interface web leve (FastAPI + Jinja2) sob demanda."""
    try:
        import uvicorn
        from rlab.web.app import create_app
    except ImportError as exc:
        console.print(
            "[red]Dependências web ausentes.[/red] Instale com: [bold]uv sync --extra web[/bold]"
        )
        raise typer.Exit(code=1) from exc

    console.print(
        Panel(
            f"[bold]URL:[/bold] http://{host}:{port}\n"
            f"[bold]Root:[/bold] {get_lab_root()}\n"
            "Pressione Ctrl+C para encerrar e liberar memória.",
            title="ReverseLab Web UI",
            border_style="cyan",
        )
    )
    uvicorn.run(create_app(), host=host, port=port, log_level="warning")


def main() -> None:
    app()


if __name__ == "__main__":
    main()

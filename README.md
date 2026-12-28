# ReverseLab

Laboratório de engenharia reversa com **projetos isolados** e **ferramentas compartilhadas sob demanda**, projetado para funcionar bem mesmo em máquinas com pouca RAM (~3.6 GiB).

## Instalação (desenvolvimento)

```bash
uv sync --extra dev
uv run rlab doctor
```

## Uso rápido

```bash
# Verificar recursos da máquina e ferramentas disponíveis
uv run rlab doctor

# Instalar ferramentas mínimas ausentes no Fedora (use --dry-run para simular)
./tools/scripts/install_minimal_tools.sh --dry-run
./tools/scripts/install_minimal_tools.sh

# Criar um projeto isolado (copia a amostra como read-only 0444)
uv run rlab init meu-alvo --sample /caminho/do/arquivo

# Executar triagem estática automática (hashes, entropia, strings, ELF/APK/WASM)
uv run rlab triage meu-alvo

# Gerar relatório HTML consolidado
uv run rlab report meu-alvo

# Ver detalhes e histórico
uv run rlab list
uv run rlab info meu-alvo

# Inspecionar comando de shell isolado (local ou Podman rootless com --network=none)
uv run rlab shell meu-alvo --mode podman --dry-run

# Executar ferramenta dentro do contexto do projeto
uv run rlab run meu-alvo --mode local -- strings -n 8 samples/arquivo

# Subir interface web leve sob demanda (Ctrl+C para encerrar)
uv sync --extra web
uv run rlab web --port 8080
```

## Estrutura

- `rlab/` — CLI (`typer` + `rich`), gestão de projetos, runner (`local` / `podman`), SQLite e triagem.
- `tools/` — Catálogo compartilhado (`registry.toml`), `bin/`, `scripts/` e `rules/` (YARA), montado em modo **read-only**.
- `containers/` — `Containerfile.core` para isolamento rootless via Podman sob demanda.
- `projects/` — Projetos isolados (ignorados pelo Git principal).

## Isolamento sob demanda (Podman)

```bash
uv run rlab build-image
uv run rlab shell meu-alvo --mode podman
```

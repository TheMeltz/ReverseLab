#!/usr/bin/env bash
# Instala apenas as ferramentas "mínimas" (leves em RAM) que estão faltando no ReverseLab.
# Uso:
#   ./tools/scripts/install_minimal_tools.sh             # instala o conjunto mínimo via dnf
#   ./tools/scripts/install_minimal_tools.sh --dry-run   # apenas mostra o que seria instalado
#   ./tools/scripts/install_minimal_tools.sh --with-optional  # inclui qemu-user, frida-tools e asar

set -euo pipefail

DRY_RUN=0
WITH_OPTIONAL=0

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --with-optional) WITH_OPTIONAL=1 ;;
    -h|--help)
      sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Opção desconhecida: $arg" >&2
      exit 1
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

run_cmd() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] %q' "$1"
    shift
    for a in "$@"; do printf ' %q' "$a"; done
    printf '\n'
  else
    "$@"
  fi
}

# Mapeamento: "comando:pacote_dnf"
MINIMAL_DNF_MAP=(
  "file:file"
  "strings:binutils"
  "objdump:binutils"
  "readelf:binutils"
  "nm:binutils"
  "7z:p7zip"
  "unzip:unzip"
  "gdb:gdb"
  "yara:yara"
  "rizin:rizin"
  "upx:upx"
  "binwalk:binwalk"
  "strace:strace"
  "ltrace:ltrace"
  "wasm2wat:wabt"
)

OPTIONAL_DNF_MAP=(
  "qemu-arm:qemu-user"
)

if ! command -v dnf >/dev/null 2>&1; then
  echo "Erro: este script foi feito para Fedora/DNF. Instale manualmente as ferramentas listadas em rlab doctor." >&2
  exit 1
fi

TO_INSTALL=()
add_pkg_once() {
  local pkg="$1"
  local existing
  for existing in "${TO_INSTALL[@]:-}"; do
    [[ "$existing" == "$pkg" ]] && return 0
  done
  TO_INSTALL+=("$pkg")
}

echo "==> Verificando ferramentas mínimas ausentes..."
for entry in "${MINIMAL_DNF_MAP[@]}"; do
  cmd="${entry%%:*}"
  pkg="${entry##*:}"
  if command -v "$cmd" >/dev/null 2>&1; then
    echo "  [OK] $cmd"
  else
    echo "  [faltando] $cmd (pacote: $pkg)"
    add_pkg_once "$pkg"
  fi
done

if [[ "$WITH_OPTIONAL" -eq 1 ]]; then
  echo "==> Verificando ferramentas opcionais (dnf)..."
  for entry in "${OPTIONAL_DNF_MAP[@]}"; do
    cmd="${entry%%:*}"
    pkg="${entry##*:}"
    if command -v "$cmd" >/dev/null 2>&1; then
      echo "  [OK] $cmd"
    else
      echo "  [faltando] $cmd (pacote: $pkg)"
      add_pkg_once "$pkg"
    fi
  done
fi

if [[ "${#TO_INSTALL[@]}" -gt 0 ]]; then
  echo "==> Instalando via dnf: ${TO_INSTALL[*]}"
  run_cmd sudo dnf install -y --skip-unavailable "${TO_INSTALL[@]}"
else
  echo "==> Todos os pacotes dnf mínimos já estão instalados."
fi

if [[ "$WITH_OPTIONAL" -eq 1 ]]; then
  echo "==> Verificando ferramentas opcionais (uv / npm)..."
  if ! command -v frida >/dev/null 2>&1; then
    if command -v uv >/dev/null 2>&1; then
      run_cmd uv tool install frida-tools
    else
      echo "  [aviso] uv não encontrado; pulei frida-tools"
    fi
  else
    echo "  [OK] frida"
  fi

  if ! command -v asar >/dev/null 2>&1; then
    if command -v npm >/dev/null 2>&1; then
      run_cmd npm install -g @electron/asar
    else
      echo "  [aviso] npm não encontrado; pulei @electron/asar"
    fi
  else
    echo "  [OK] asar"
  fi
fi

echo
echo "==> Ferramentas pesadas (Ghidra, jadx, apktool, ilspycmd) não são instaladas por este script."
echo "    Veja as dicas de instalação sob demanda com: uv run rlab doctor --missing"

if [[ -f "$LAB_ROOT/pyproject.toml" ]] && command -v uv >/dev/null 2>&1 && [[ "$DRY_RUN" -eq 0 ]]; then
  echo
  echo "==> Diagnóstico atualizado:"
  (cd "$LAB_ROOT" && uv run rlab doctor)
fi

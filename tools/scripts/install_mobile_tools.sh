#!/usr/bin/env bash
# Instala jadx e apktool dentro de tools/ (com symlinks em tools/bin/) sem alterar pacotes do sistema.
# Uso:
#   ./tools/scripts/install_mobile_tools.sh           # baixa e configura jadx + apktool
#   ./tools/scripts/install_mobile_tools.sh --dry-run # apenas mostra os passos

set -euo pipefail

DRY_RUN=0
if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
TOOLS_DIR="$LAB_ROOT/tools"
TOOLS_BIN="$TOOLS_DIR/bin"

APKTOOL_VERSION="${APKTOOL_VERSION:-2.11.1}"
JADX_VERSION="${JADX_VERSION:-1.5.1}"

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

if ! command -v java >/dev/null 2>&1; then
  echo "Erro: java não encontrado. Instale OpenJDK antes de usar jadx/apktool." >&2
  exit 1
fi

run_cmd mkdir -p "$TOOLS_BIN" "$TOOLS_DIR/apktool" "$TOOLS_DIR/jadx"

if [[ -x "$TOOLS_BIN/apktool" ]]; then
  echo "[OK] apktool já instalado em $TOOLS_BIN/apktool"
else
  echo "==> Instalando apktool v${APKTOOL_VERSION} em tools/apktool/..."
  JAR_PATH="$TOOLS_DIR/apktool/apktool.jar"
  run_cmd curl -fsSL "https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar" -o "$JAR_PATH"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    cat > "$TOOLS_BIN/apktool" <<EOF
#!/usr/bin/env sh
exec java -Xmx1024m -jar "$JAR_PATH" "\$@"
EOF
    chmod +x "$TOOLS_BIN/apktool"
  else
    echo "[dry-run] criar wrapper $TOOLS_BIN/apktool (-Xmx1024m)"
  fi
fi

if [[ -x "$TOOLS_BIN/jadx" ]]; then
  echo "[OK] jadx já instalado em $TOOLS_BIN/jadx"
else
  echo "==> Instalando jadx v${JADX_VERSION} em tools/jadx/..."
  if [[ "$DRY_RUN" -eq 0 ]]; then
    TMP_ZIP="$(mktemp --suffix=.zip)"
    curl -fsSL "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" -o "$TMP_ZIP"
    unzip -qo "$TMP_ZIP" -d "$TOOLS_DIR/jadx"
    rm -f "$TMP_ZIP"
    ln -sf "$TOOLS_DIR/jadx/bin/jadx" "$TOOLS_BIN/jadx"
  else
    echo "[dry-run] baixar jadx-${JADX_VERSION}.zip, extrair em tools/jadx e criar symlink em tools/bin/jadx"
  fi
fi

echo "==> Concluído! Verifique com: uv run rlab doctor --layer decompile"

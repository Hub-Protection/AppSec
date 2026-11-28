#!/bin/bash
set -euo pipefail

# === SecOps - somente DAST ===
# Uso: ./dast.sh [--dast <target_url>] [--wordlist <arquivo.txt|.md>] [--openapi <url|arquivo>] [--no-prompt]
#      (a URL tambem pode vir como 1o argumento posicional)
#
# Roda so as ferramentas dinamicas (Feroxbuster, ZAP baseline, ZAP API/OpenAPI,
# Nuclei, Nikto, sqlmap)
# contra uma aplicacao no ar, sem precisar do codigo-fonte.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/preflight.sh"
preflight_check || exit 1

USAGE="Uso: $0 [--dast <target_url>] [--wordlist <arquivo.txt|.md>] [--openapi <url|arquivo>] [--no-prompt]"
DAST_TARGET=""
WORDLIST=""
OPENAPI="${OPENAPI:-}"
PROMPT=true

while [[ $# -gt 0 ]]; do
  case $1 in
    --dast|--target) DAST_TARGET="$2"; shift 2;;
    --wordlist) WORDLIST="$2"; shift 2;;
    --openapi) OPENAPI="$2"; shift 2;;
    --no-prompt) PROMPT=false; shift;;
    -h|--help) echo "$USAGE"; exit 0;;
    http://*|https://*) DAST_TARGET="$1"; shift;;
    *) echo "[!] Argumento ignorado: $1"; shift;;
  esac
done

mkdir -p "$SCRIPT_DIR/../reports"
REPORTS_DIR="$(cd "$SCRIPT_DIR/../reports" && pwd)"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
REPORT_DIR="${REPORTS_DIR}/${TIMESTAMP}_dast"
mkdir -p "$REPORT_DIR/logs"

source "$SCRIPT_DIR/lib-scan.sh"

if ! dast_prompt required || [[ -z "$DAST_TARGET" ]]; then
  [[ -z "$DAST_TARGET" ]] && { echo "[ERRO] Informe a URL alvo." >&2; echo "$USAGE" >&2; }
  rm -rf "$REPORT_DIR"
  exit 1
fi
dast_prepare_wordlist || { rm -rf "$REPORT_DIR"; exit 1; }

# Nome do alvo = host da URL (vira o "produto" no DefectDojo e o titulo do relatorio)
TARGET_HOST=$(printf '%s' "$DAST_TARGET" | sed -E 's#^https?://##; s#[/?\#].*$##; s#^[^@]*@##')
jq -n --arg target "$TARGET_HOST" --arg url "$DAST_TARGET" --arg wl "$WORDLIST" \
  '{target:$target, target_url:$url, wordlist:$wl, scan_type:"dast"}' > "$REPORT_DIR/meta.json" 2>/dev/null || true

echo "============================================"
echo " SecOps DAST - $TIMESTAMP"
echo " Alvo:     $DAST_TARGET"
echo " Wordlist: ${WORDLIST:-(nenhuma - Feroxbuster será pulado)}"
echo "============================================"

dast_run

import_defectdojo_if_up "$TARGET_HOST"
write_tool_status

echo -e "\n[+] Gerando relatório HTML..."
bash "$SCRIPT_DIR/report-html.sh" "$REPORT_DIR"

echo -e "\n============================================"
echo " DAST completo!"
echo " Relatórios: $REPORT_DIR"
echo " HTML:       $REPORT_DIR/report.html"
echo "============================================"
print_failed_tools
echo ""
echo " Abra o relatório:"
echo "   xdg-open $REPORT_DIR/report.html"
echo "============================================"

exit 0

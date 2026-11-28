#!/bin/bash
set -uo pipefail

# === SecOps - somente Laravel (validacao de BO / gate de promocao) ===
# Uso: ./laravel-check.sh [--url <url>]... [--repo <path>] [--fail-on critical|high|medium|low]
#
#   --url      probe HTTP de exposicao (repetivel: hom, prod). So GET: .env,
#              .git, logs, Telescope, Horizon, Ignition, debug mode, docs...
#   --repo     checagens de codigo/config + Composer Audit + Enlightn + Ward
#              (+ Larastan com LARASTAN=1, StackShield com STACKSHIELD=1)
#   --fail-on  severidade minima de exposicao confirmada que bloqueia (padrao high)
# Pelo menos --url ou --repo. Gera reports/<timestamp>_laravel/report.html#laravel
#
# Codigo de saida (para CI / evidencia de BO):
#   0  nada bloqueante
#   2  BLOQUEAR: exposicao confirmada >= --fail-on em alguma URL, ou (com --repo)
#      achado Laravel P1 ativo na triagem (score >= 80, fora da baseline)
#   3  INCONCLUSIVO: nenhuma URL respondeu (VPN/rede/DNS)
#   1  erro de uso/ambiente

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
USAGE="Uso: $0 [--url <url>]... [--repo <path>] [--fail-on high]   (make laravel-check URL=\"<hom> <prod>\" [REPO=<path>] [FAIL_ON=high])"
URLS=(); REPO=""; FAIL_ON="high"
while [[ $# -gt 0 ]]; do
  case $1 in
    --url) for u in $2; do URLS+=("$u"); done; shift 2;;
    --repo) REPO="$2"; shift 2;;
    --fail-on) FAIL_ON="${2,,}"; shift 2;;
    -h|--help) echo "$USAGE"; exit 0;;
    http://*|https://*) URLS+=("$1"); shift;;
    *) echo "[!] Argumento ignorado: $1"; shift;;
  esac
done
[[ ${#URLS[@]} -gt 0 || -n "$REPO" ]] || { echo "$USAGE" >&2; exit 1; }
for u in "${URLS[@]+"${URLS[@]}"}"; do
  [[ "$u" =~ ^https?:// ]] || { echo "[ERRO] URL precisa começar com http:// ou https:// (recebido: $u)" >&2; exit 1; }
done
[[ -z "$REPO" || -d "$REPO" ]] || { echo "[ERRO] REPO não encontrado: $REPO" >&2; exit 1; }

if [[ -n "$REPO" ]]; then
  source "$SCRIPT_DIR/preflight.sh"
  preflight_check || exit 1
  REPO="$(cd "$REPO" && pwd)"
fi
for cmd in curl jq; do command -v "$cmd" >/dev/null || { echo "[ERRO] $cmd não instalado" >&2; exit 1; }; done

mkdir -p "$SCRIPT_DIR/../reports"
REPORTS_DIR="$(cd "$SCRIPT_DIR/../reports" && pwd)"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
REPORT_DIR="${REPORTS_DIR}/${TIMESTAMP}_laravel"
mkdir -p "$REPORT_DIR/logs"

# Com REPO, o alvo e o nome da pasta: e por ele que o triage.sh acha a
# baseline (config/baselines/<alvo>.json). Sem REPO, os hosts das URLs.
if [[ -n "$REPO" ]]; then
  TARGET_NAME="$(basename "$REPO")"
else
  TARGET_NAME=$(printf '%s\n' "${URLS[@]}" | sed -E 's#^https?://##; s#[/?\#].*$##; s#^[^@]*@##' | paste -sd' ' -)
fi
jq -n --arg t "$TARGET_NAME" --arg u "${URLS[*]+"${URLS[*]}"}" --arg r "$REPO" \
  '{target:$t, target_url:$u, target_path:$r, scan_type:"laravel"}' > "$REPORT_DIR/meta.json"

echo "============================================"
echo " SecOps Laravel Check - $TIMESTAMP"
for u in "${URLS[@]+"${URLS[@]}"}"; do echo " URL:  $u"; done
[[ -n "$REPO" ]] && echo " Repo: $REPO"
echo " ATENÇÃO: só aponte para alvos que você tem autorização para testar."
echo "============================================"

URL_ARGS=(); for u in "${URLS[@]+"${URLS[@]}"}"; do URL_ARGS+=(--url "$u"); done
PROBE_RC=0
if [[ -n "$REPO" ]]; then
  bash "$SCRIPT_DIR/laravel-scan.sh" "$REPO" "$REPORT_DIR" "${URL_ARGS[@]+"${URL_ARGS[@]}"}" || true
else
  bash "$SCRIPT_DIR/laravel-scan.sh" --probe-only "$REPORT_DIR" "${URL_ARGS[@]}" --fail-on "$FAIL_ON" || PROBE_RC=$?
fi
cp "$REPORT_DIR/laravel-tool-status.json" "$REPORT_DIR/tool-status.json" 2>/dev/null || echo '{}' > "$REPORT_DIR/tool-status.json"

echo -e "\n[+] Gerando relatório HTML (com triagem/score)..."
bash "$SCRIPT_DIR/report-html.sh" "$REPORT_DIR" >/dev/null

# ---------- Gate ----------
case "$FAIL_ON" in critical) lvl=1;; high) lvl=2;; medium) lvl=3;; low) lvl=4;; *) lvl=2;; esac
EXPOSED=$(jq --argjson lvl "$lvl" '
  def rank: . as $s | ["CRITICAL","HIGH","MEDIUM","LOW","INFO"] | ((index($s) // 4) + 1);
  [.[] | select(.exposed and ((.severity | rank) <= $lvl))] | length' "$REPORT_DIR/laravel-probe.json" 2>/dev/null || echo 0)
LV_P1=0
if [[ -n "$REPO" && -s "$REPORT_DIR/triage.json" ]]; then
  source "$SCRIPT_DIR/lib-report.sh"
  LV_P1=$(jq --slurpfile AI /dev/null "$TRIAGE_ROW_JQ"' [.groups[] | select(lv and (.suppressed | not) and .priority == "P1")] | length' "$REPORT_DIR/triage.json" 2>/dev/null || echo 0)
fi
NO_RESPONSE=false
[[ "$(jq -r '.["laravel-probe"] // ""' "$REPORT_DIR/tool-status.json")" == "error" ]] && NO_RESPONSE=true

echo -e "\n============================================"
echo " Laravel check completo!"
echo " HTML: $REPORT_DIR/report.html#laravel"
echo "============================================"
RC=0
if [[ "${EXPOSED:-0}" -gt 0 ]]; then
  echo " $EXPOSED exposição(ões) confirmada(s) com severidade >= ${FAIL_ON^^} - NÃO promover / BO continua aberto."
  RC=2
fi
if [[ "${LV_P1:-0}" -gt 0 ]]; then
  echo " $LV_P1 achado(s) Laravel P1 (score >= 80) no código - NÃO promover."
  RC=2
fi
if [[ $RC -eq 0 ]] && $NO_RESPONSE; then
  echo " INCONCLUSIVO: nenhuma URL respondeu (verifique VPN/rede/DNS)."
  RC=3
fi
[[ $RC -eq 0 && ${#URLS[@]} -gt 0 ]] && echo " Nenhuma exposição >= ${FAIL_ON^^} confirmada."
: "$PROBE_RC"
exit $RC

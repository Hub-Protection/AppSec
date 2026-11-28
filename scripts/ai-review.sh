#!/bin/bash
# === Revisão de achados por IA (Claude Code) -> report-ai.html ===
# Uso: bash scripts/ai-review.sh <report_dir> [<report_dir>...] [--repo <path>] [--max N] [--force]
#
# Para cada scan: pega os achados de SAST / IaC / Laravel (código), manda em lotes
# para o Claude Code em modo só-leitura, DENTRO do repositório escaneado, com as
# instruções da skill .claude/skills/appsec-reviewer, e gera:
#   ai-triage.json            vereditos (VERDADEIRO / FALSO_POSITIVO / REVISAR)
#   ai-baseline-candidates.txt falsos positivos com confiança ALTA (candidatos à baseline)
#   report-ai.html            relatório da revisão
#
# Usa a assinatura do Claude (login do `claude`), sem chave de API. Cada lote
# consome cota: por isso só vão achados de código, deduplicados, até --max.
# Ficam de fora: secrets (resposta conhecida: rotacionar), SCA (atualizar
# dependência) e DAST (sem código para ler).

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
SKILL="$PROJECT_DIR/.claude/skills/appsec-reviewer/SKILL.md"
BATCH=12
MAX="${AI_MAX:-40}"
TIMEOUT="${AI_TIMEOUT:-1200}"
FORCE=false
REPO_OVERRIDE=""
DIRS=()

while [[ $# -gt 0 ]]; do
  case $1 in
    --repo) REPO_OVERRIDE="$2"; shift 2;;
    --max) MAX="$2"; shift 2;;
    --force) FORCE=true; shift;;
    -h|--help) sed -n '2,16p' "$0"; exit 0;;
    *) DIRS+=("$1"); shift;;
  esac
done

if [[ ${#DIRS[@]} -eq 0 ]]; then
  last=$(ls -td "$PROJECT_DIR"/reports/*/ 2>/dev/null | grep -v '_dast/$' | head -1)
  [[ -n "$last" ]] || { echo "[ERRO] Nenhum scan em reports/. Use: make ai-review DIR=reports/<timestamp>" >&2; exit 1; }
  DIRS=("${last%/}")
fi

# ---------- Claude Code: localizar e decidir com qual usuário rodar ----------
# O login do Claude fica no perfil do usuário. Rodando via sudo (scan como root),
# executamos o claude como o usuário que chamou o sudo.
CLAUDE=()
if [[ $EUID -eq 0 && -n "${SUDO_USER:-}" ]]; then
  UHOME=$(getent passwd "$SUDO_USER" | cut -d: -f6)
  for c in "$UHOME/.local/bin/claude" "$(sudo -u "$SUDO_USER" -H bash -lc 'command -v claude' 2>/dev/null)"; do
    [[ -n "$c" && -x "$c" ]] && { CLAUDE=(sudo -u "$SUDO_USER" -H "$c"); break; }
  done
else
  for c in "$(command -v claude 2>/dev/null)" "$HOME/.local/bin/claude"; do
    [[ -n "$c" && -x "$c" ]] && { CLAUDE=("$c"); break; }
  done
fi
if [[ ${#CLAUDE[@]} -eq 0 ]]; then
  echo "[SKIP] Revisão por IA: Claude Code não encontrado."
  echo "       Instale como SEU usuário (não root): curl -fsSL https://claude.ai/install.sh | bash"
  echo "       e faça login rodando 'claude' uma vez. Com sudo, ele é usado a partir do SUDO_USER."
  exit 0
fi
[[ -f "$SKILL" ]] || { echo "[ERRO] Skill não encontrada: $SKILL" >&2; exit 1; }
# Corpo da skill sem o frontmatter YAML
SKILL_BODY=$(awk 'BEGIN{fm=0} NR==1 && /^---$/ {fm=1; next} fm && /^---$/ {fm=0; next} !fm' "$SKILL")

review_one() {
  local R="${1%/}" OUTDIR target repo lv_root
  [[ -d "$R" ]] || { echo "[!] $R não é diretório - ignorado"; return; }
  case "$R" in *_dast) echo "[SKIP] $R: scan só de DAST, sem código para revisar"; return;; esac

  target=$(jq -r '.target // empty' "$R/meta.json" 2>/dev/null)
  repo="${REPO_OVERRIDE:-$(jq -r '.target_path // empty' "$R/meta.json" 2>/dev/null)}"
  if [[ -z "$repo" || ! -d "$repo" ]]; then
    echo "[SKIP] $R: código-fonte não encontrado (${repo:-sem target_path}). Use REPO=<path>."
    return
  fi

  OUTDIR="$R"
  if [[ ! -w "$R" ]]; then
    OUTDIR="$HOME/secops-ai/$(basename "$R")"
    echo "[!] Sem permissão de escrita em $R - saída em $OUTDIR"
  fi
  if [[ -s "$OUTDIR/report-ai.html" ]] && ! $FORCE; then
    echo "[SKIP] $R: já revisado ($OUTDIR/report-ai.html). Use FORCE=1 para refazer."
    return
  fi
  mkdir -p "$OUTDIR/ai"

  echo "============================================"
  echo " Revisão por IA - $(basename "$R") (${target:-?})"
  echo " Código: $repo"
  echo "============================================"

  # ---------- achados elegíveis ----------
  # Com a triagem (triage.json): grupos de código/config/IaC por MAIOR SCORE,
  # fora da baseline. A cota da IA vai para o que mais pesa no risco (não para
  # ruído de doc/teste/build), ocorrências da mesma regra no mesmo arquivo vão
  # num item só, e o veredito volta para o report.html pelo fingerprint.
  # Secrets/SCA/DAST/exposição HTTP ficam de fora (não precisam de leitura de código).
  [[ -s "$R/triage.json" ]] || bash "$SCRIPT_DIR/report-html.sh" "$R" >/dev/null 2>&1 || true
  if [[ -s "$R/triage.json" ]]; then
    echo "  Seleção: triagem (score), máx. $MAX"
    jq -r --argjson max "$MAX" '
      [.groups[] | select((.suppressed | not) and (.kind | IN("code", "config", "iac")))]
      | sort_by(-.score) | .[0:$max] | to_entries[] | .key as $i | .value as $g
      | [ ("F" + (($i + 1) | tostring | if length < 2 then "0" + . else . end)),
          ($g.tools | join(",")),
          ($g.title + (if $g.rule != $g.title then " [" + ($g.rule | .[0:80]) + "]" else "" end)
             + (if $g.count > 1 then " (\($g.count) ocorrências)" else "" end)),
          ($g.file + (if ($g.lines | length) > 0 then ":" + ($g.lines | join(",")) else "" end)),
          ((($g.detail // "") | capture("CWE[-: ]*(?<c>[0-9]+)") | .c) // ""),
          ("\($g.severity) · score \($g.score) (\($g.priority))"),
          $g.fingerprint ] | map(tostring | gsub("[\t\n\r]"; " ")) | @tsv' "$R/triage.json" > "$OUTDIR/ai/findings.tsv" 2>/dev/null
  else
    echo "  Seleção: severidade (triage.json indisponível)"
    bash "$SCRIPT_DIR/owasp-top10.sh" --collect-tsv "$R" 2>/dev/null \
      | awk -F'\t' -v OFS='\t' '
          $5 ~ /^(Semgrep|Bandit|Gosec|Brakeman|FindSecBugs|Checkov|KICS|Laravel \(código\))$/ {
            loc = $7; sub(/^\/src\//, "", loc)
            s = toupper($4); rk = (s=="CRITICAL")?0:(s=="HIGH"||s=="ERROR")?1:(s=="MEDIUM"||s=="WARNING")?2:(s=="LOW")?3:4
            key = $5 SUBSEP $6 SUBSEP loc
            if (key in seen) next; seen[key] = 1
            print rk, $5, $6, loc, $1, $4
          }' \
      | sort -t$'\t' -k1,1n -k2,2 -k3,3 | head -n "$MAX" \
      | awk -F'\t' -v OFS='\t' '{ printf "F%02d\t%s\t%s\t%s\t%s\t%s\t\n", NR, $2, $3, $4, $5, $6 }' > "$OUTDIR/ai/findings.tsv"
  fi
  # findings.tsv: id  ferramenta  achado  local  cwe  severidade/score  fingerprint

  local total; total=$(grep -c . "$OUTDIR/ai/findings.tsv" || true)
  if [[ "$total" -eq 0 ]]; then
    echo "  Nenhum achado de SAST/IaC/Laravel para revisar."
    echo '[]' > "$OUTDIR/ai-triage.json"
    bash "$SCRIPT_DIR/report-ai-html.sh" "$R" "$OUTDIR"
    return
  fi
  echo "  $total achado(s) para revisão (máx. $MAX; ajuste com AI_MAX=N), lotes de $BATCH"

  # ---------- contexto da aplicação ----------
  local ctx="$PROJECT_DIR/config/ai-context/default.md"
  [[ -n "$target" && -f "$PROJECT_DIR/config/ai-context/$target.md" ]] && ctx="$PROJECT_DIR/config/ai-context/$target.md"
  echo "  Contexto: ${ctx#$PROJECT_DIR/}"

  # ---------- lotes ----------
  rm -f "$OUTDIR"/ai/batch-*.json
  local b=0 ok=0 fail=0 start
  for ((start = 1; start <= total; start += BATCH)); do
    b=$((b + 1))
    local bf="$OUTDIR/ai/batch-$b"
    sed -n "${start},$((start + BATCH - 1))p" "$OUTDIR/ai/findings.tsv" \
      | awk -F'\t' '{ printf "%s | %s | %s | %s | %s\n", $1, $4, $2, $3, ($5 != "" ? "CWE-" $5 : "sem CWE") }' > "$bf.in"
    echo "  Lote $b: $(wc -l < "$bf.in") achado(s)..."
    {
      printf '%s\n\n' "$SKILL_BODY"
      sed '/^<!--/,/-->$/d' "$ctx"
      printf '\n## Achados (id | local | ferramenta | regra/achado | CWE)\n'
      cat "$bf.in"
    } > "$bf.prompt"

    # Só leitura: Read/Grep/Glob, executando dentro do repositório escaneado
    if (cd "$repo" && timeout "$TIMEOUT" "${CLAUDE[@]}" -p --allowedTools "Read,Grep,Glob" < "$bf.prompt" > "$bf.out" 2> "$bf.err"); then
      # extrai o bloco ```json (ou a resposta inteira, se já for JSON)
      if sed -n '/^```json/,/^```$/p' "$bf.out" | sed '1d;$d' | jq -e 'type=="array"' >/dev/null 2>&1; then
        sed -n '/^```json/,/^```$/p' "$bf.out" | sed '1d;$d' > "$bf.json"
      elif jq -e 'type=="array"' "$bf.out" >/dev/null 2>&1; then
        cp "$bf.out" "$bf.json"
      fi
    fi
    if [[ -s "$bf.json" ]]; then
      ok=$((ok + 1))
    else
      fail=$((fail + 1))
      echo "    [ERRO] lote $b sem JSON válido - veja $bf.out / $bf.err"
      tail -3 "$bf.err" 2>/dev/null | sed 's/^/      /'
    fi
  done

  # ---------- junta vereditos + dados do achado ----------
  jq -R -s 'split("\n") | map(select(length > 0) | split("\t")
            | {key: .[0], value: {id: .[0], ferramenta: .[1], achado: .[2], local: .[3], cwe: .[4], sev_ferramenta: .[5], fingerprint: (.[6] // "")}})
            | from_entries' "$OUTDIR/ai/findings.tsv" > "$OUTDIR/ai/findings.json"
  shopt -s nullglob
  local batches=("$OUTDIR"/ai/batch-*.json)
  if [[ ${#batches[@]} -gt 0 ]]; then
    jq -s --slurpfile f "$OUTDIR/ai/findings.json" '
      add | map(select(type=="object" and .id)) | map(. as $v | ($f[0][$v.id] // {}) + $v)
      | . as $done
      | $done + [ $f[0] | to_entries[] | select(.key as $k | ($done | map(.id) | index($k)) | not)
                 | .value + {veredito: "SEM_RESPOSTA", justificativa: "A IA não retornou veredito para este achado."} ]
      | sort_by(.id)' "${batches[@]}" > "$OUTDIR/ai-triage.json"
  else
    jq '[.[] | . + {veredito: "SEM_RESPOSTA", justificativa: "Revisão por IA falhou para este lote."}]' "$OUTDIR/ai/findings.json" > "$OUTDIR/ai-triage.json"
  fi
  shopt -u nullglob

  jq -r '.[] | select(.veredito=="FALSO_POSITIVO" and .confianca=="ALTA") | "\(.ferramenta)|\(.achado)|\(.local)"' \
    "$OUTDIR/ai-triage.json" > "$OUTDIR/ai-baseline-candidates.txt"
  # Mesmos candidatos no formato da baseline (docs/TRIAGEM.md): revisar e copiar
  # para config/baselines/<alvo>.json ou <repo>/.secops-baseline.json. NUNCA
  # aplicar automaticamente: falso positivo errado esconde vulnerabilidade real.
  jq --arg date "$(date +%F)" '{suppress: [.[] | select(.veredito=="FALSO_POSITIVO" and .confianca=="ALTA" and (.fingerprint // "") != "")
      | {fingerprint, reason: ("FP (revisão IA, conferir): " + ((.justificativa // "") | .[0:300])), by: "ai-review — CONFIRMAR", date: $date}]}' \
    "$OUTDIR/ai-triage.json" > "$OUTDIR/ai-baseline-candidates.json" 2>/dev/null || true
  local ncand; ncand=$(jq '.suppress | length' "$OUTDIR/ai-baseline-candidates.json" 2>/dev/null || echo 0)
  [[ "${ncand:-0}" -gt 0 ]] && echo "  $ncand candidato(s) à baseline: $OUTDIR/ai-baseline-candidates.json (revise antes de copiar)"

  jq -n --arg ctx "${ctx#$PROJECT_DIR/}" --arg repo "$repo" --argjson ok "$ok" --argjson fail "$fail" --argjson max "$MAX" \
    '{context: $ctx, repo: $repo, batches_ok: $ok, batches_failed: $fail, max: $max, generated_at: (now | todate)}' > "$OUTDIR/ai/meta.json"

  echo "  Vereditos: $(jq -r 'group_by(.veredito) | map("\(.[0].veredito)=\(length)") | join("  ")' "$OUTDIR/ai-triage.json")"
  bash "$SCRIPT_DIR/report-ai-html.sh" "$R" "$OUTDIR"
  # Regenera o report.html para ganhar o botão "Revisão por IA"
  [[ "$OUTDIR" == "$R" ]] && bash "$SCRIPT_DIR/report-html.sh" "$R" >/dev/null 2>&1
  echo "  HTML: $OUTDIR/report-ai.html"
}

for d in "${DIRS[@]}"; do review_one "$d"; done

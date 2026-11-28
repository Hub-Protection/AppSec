#!/bin/bash
# SECops - Gerador de Relatório HTML
# Uso: bash scripts/report-html.sh reports/<timestamp>

set -uo pipefail

REPORT_DIR="${1:?Uso: $0 <diretório_de_reports>}"
OUTPUT="$REPORT_DIR/report.html"

if [ ! -d "$REPORT_DIR" ]; then
    echo "Erro: diretório '$REPORT_DIR' não encontrado"
    exit 1
fi

SCAN_DATE=$(basename "$REPORT_DIR" | sed 's/\([0-9]\{4\}\)\([0-9]\{2\}\)\([0-9]\{2\}\)_\([0-9]\{2\}\)\([0-9]\{2\}\)\([0-9]\{2\}\).*/\1-\2-\3 \4:\5:\6/')
SCAN_USER=$(whoami)
SCAN_HOST=$(hostname)

META_FILE="$REPORT_DIR/meta.json"
TARGET_NAME="N/D"
if [ -f "$META_FILE" ]; then
    T=$(jq -r '.target // empty' "$META_FILE" 2>/dev/null)
    [ -n "$T" ] && TARGET_NAME="$T"
fi
TARGET_NAME=$(printf '%s' "$TARGET_NAME" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')

# Contadores globais
CRITICAL=0; HIGH=0; MEDIUM=0; LOW=0; INFO=0

# Helper: escapa HTML de valores vindos do repositorio escaneado (nomes de
# arquivo, mensagens de findings, trechos de codigo) antes de inserir no
# relatorio - sem isso, um arquivo/finding malicioso poderia injetar script
# no HTML que abrimos depois no navegador.
html_escape() {
    printf '%s' "$1" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g'
}

# Helper: extrai inteiro do jq (retorna 0 se null/erro)
jq_int() {
    local result
    result=$(jq -r "$1" "$2" 2>/dev/null)
    case "$result" in
        ''|null|false) echo 0 ;;
        *[!0-9]*) echo 0 ;;
        *) echo "$result" ;;
    esac
}

# ===================== CONTADORES =====================

count_audit() {
    local f="$REPORT_DIR/audit-config.json"
    [ -f "$f" ] || return
    CRITICAL=$((CRITICAL + $(jq_int '[.findings[]? | select(.severity=="CRITICAL")] | length' "$f")))
    HIGH=$((HIGH       + $(jq_int '[.findings[]? | select(.severity=="HIGH")]     | length' "$f")))
    MEDIUM=$((MEDIUM   + $(jq_int '[.findings[]? | select(.severity=="MEDIUM")]   | length' "$f")))
    LOW=$((LOW         + $(jq_int '[.findings[]? | select(.severity=="LOW")]      | length' "$f")))
}

count_semgrep() {
    local f="$REPORT_DIR/semgrep.json"
    [ -f "$f" ] || return
    HIGH=$((HIGH     + $(jq_int '[.results[]? | select(.extra.severity=="ERROR")]   | length' "$f")))
    MEDIUM=$((MEDIUM + $(jq_int '[.results[]? | select(.extra.severity=="WARNING")] | length' "$f")))
    LOW=$((LOW       + $(jq_int '[.results[]? | select(.extra.severity=="INFO")]    | length' "$f")))
}

count_bandit() {
    local f="$REPORT_DIR/bandit.json"
    [ -f "$f" ] || return
    CRITICAL=$((CRITICAL + $(jq_int '[.results[]? | select(.issue_severity=="CRITICAL")] | length' "$f")))
    HIGH=$((HIGH         + $(jq_int '[.results[]? | select(.issue_severity=="HIGH")]     | length' "$f")))
    MEDIUM=$((MEDIUM     + $(jq_int '[.results[]? | select(.issue_severity=="MEDIUM")]   | length' "$f")))
    LOW=$((LOW           + $(jq_int '[.results[]? | select(.issue_severity=="LOW")]      | length' "$f")))
}

count_trivy() {
    local f="$REPORT_DIR/trivy-fs.json"
    [ -f "$f" ] || return
    CRITICAL=$((CRITICAL + $(jq_int '[.Results[]?.Vulnerabilities[]? | select(.Severity=="CRITICAL")] | length' "$f")))
    HIGH=$((HIGH         + $(jq_int '[.Results[]?.Vulnerabilities[]? | select(.Severity=="HIGH")]     | length' "$f")))
    MEDIUM=$((MEDIUM     + $(jq_int '[.Results[]?.Vulnerabilities[]? | select(.Severity=="MEDIUM")]   | length' "$f")))
    LOW=$((LOW           + $(jq_int '[.Results[]?.Vulnerabilities[]? | select(.Severity=="LOW")]      | length' "$f")))
}

count_grype() {
    local f="$REPORT_DIR/grype.json"
    [ -f "$f" ] || return
    CRITICAL=$((CRITICAL + $(jq_int '[.matches[]? | select(.vulnerability.severity=="Critical")] | length' "$f")))
    HIGH=$((HIGH         + $(jq_int '[.matches[]? | select(.vulnerability.severity=="High")]     | length' "$f")))
    MEDIUM=$((MEDIUM     + $(jq_int '[.matches[]? | select(.vulnerability.severity=="Medium")]   | length' "$f")))
    LOW=$((LOW           + $(jq_int '[.matches[]? | select(.vulnerability.severity=="Low")]      | length' "$f")))
}

count_kics() {
    local f="$REPORT_DIR/kics.json"
    [ -f "$f" ] || return
    CRITICAL=$((CRITICAL + $(jq_int '.severity_counters.CRITICAL // 0' "$f")))
    HIGH=$((HIGH         + $(jq_int '.severity_counters.HIGH // 0'     "$f")))
    MEDIUM=$((MEDIUM     + $(jq_int '.severity_counters.MEDIUM // 0'   "$f")))
    LOW=$((LOW           + $(jq_int '.severity_counters.LOW // 0'      "$f")))
    INFO=$((INFO         + $(jq_int '.severity_counters.INFO // 0'     "$f")))
}

count_gitleaks() {
    local f="$REPORT_DIR/gitleaks.json"
    [ -f "$f" ] || return
    HIGH=$((HIGH + $(jq_int 'if type == "array" then length else 0 end' "$f")))
}

count_checkov() {
    local f="$REPORT_DIR/checkov.json"
    [ -f "$f" ] || return
    # Checkov gera objeto (1 framework) ou array (varios) - aceitar os dois
    MEDIUM=$((MEDIUM + $(jq_int '[(if type == "array" then .[] else . end) | .results.failed_checks[]?] | length' "$f")))
}

count_osv() {
    local f="$REPORT_DIR/osv-scanner.json"
    [ -f "$f" ] || return
    HIGH=$((HIGH + $(jq_int '[.results[]?.packages[]?.vulnerabilities[]?] | length' "$f")))
}

# Nuclei grava JSON Lines (1 objeto por linha) - precisa de --slurp
jq_int_lines() {
    local result
    result=$(jq -s -r "$1" "$2" 2>/dev/null)
    case "$result" in
        ''|null|false|*[!0-9]*) echo 0 ;;
        *) echo "$result" ;;
    esac
}

count_nuclei() {
    local f="$REPORT_DIR/nuclei.json"
    [ -s "$f" ] || return
    CRITICAL=$((CRITICAL + $(jq_int_lines '[.[] | select(.info.severity=="critical")] | length' "$f")))
    HIGH=$((HIGH         + $(jq_int_lines '[.[] | select(.info.severity=="high")]     | length' "$f")))
    MEDIUM=$((MEDIUM     + $(jq_int_lines '[.[] | select(.info.severity=="medium")]   | length' "$f")))
    LOW=$((LOW           + $(jq_int_lines '[.[] | select(.info.severity=="low")]      | length' "$f")))
    INFO=$((INFO         + $(jq_int_lines '[.[] | select(.info.severity=="info")]     | length' "$f")))
}

# $1 = zap.json (baseline) ou zap-api.json (API scan) - mesmo formato
count_zap() {
    local f="$REPORT_DIR/${1:-zap.json}"
    [ -s "$f" ] || return
    HIGH=$((HIGH     + $(jq_int '[.site[]?.alerts[]? | select((.riskcode|tostring)=="3")] | length' "$f")))
    MEDIUM=$((MEDIUM + $(jq_int '[.site[]?.alerts[]? | select((.riskcode|tostring)=="2")] | length' "$f")))
    LOW=$((LOW       + $(jq_int '[.site[]?.alerts[]? | select((.riskcode|tostring)=="1")] | length' "$f")))
    INFO=$((INFO     + $(jq_int '[.site[]?.alerts[]? | select((.riskcode|tostring)=="0")] | length' "$f")))
}

# retire.js: v5 grava {data:[...]}, versoes antigas gravavam o array direto
RETIRE_JQ='(if type=="array" then . else (.data // []) end)[]? | .file as $f | .results[]? | . as $c | .vulnerabilities[]?'
count_retire() {
    local f="$REPORT_DIR/retire.json"
    [ -s "$f" ] || return
    CRITICAL=$((CRITICAL + $(jq_int "[$RETIRE_JQ | select(.severity==\"critical\")] | length" "$f")))
    HIGH=$((HIGH         + $(jq_int "[$RETIRE_JQ | select(.severity==\"high\")]     | length" "$f")))
    MEDIUM=$((MEDIUM     + $(jq_int "[$RETIRE_JQ | select(.severity==\"medium\")]   | length" "$f")))
    LOW=$((LOW           + $(jq_int "[$RETIRE_JQ | select(.severity==\"low\")]      | length" "$f")))
}

# SpotBugs/FindSecBugs: so a categoria SECURITY entra na contagem
SPOTBUGS_TSV=""
if [ -s "$REPORT_DIR/spotbugs.xml" ]; then
    SPOTBUGS_TSV=$(bash "$(dirname "$0")/spotbugs-parse.sh" "$REPORT_DIR/spotbugs.xml" | awk -F'\t' '$2=="SECURITY"')
fi
count_spotbugs() {
    [ -n "$SPOTBUGS_TSV" ] || return
    HIGH=$((HIGH     + $(printf '%s\n' "$SPOTBUGS_TSV" | grep -c '^HIGH')))
    MEDIUM=$((MEDIUM + $(printf '%s\n' "$SPOTBUGS_TSV" | grep -c '^MEDIUM')))
    LOW=$((LOW       + $(printf '%s\n' "$SPOTBUGS_TSV" | grep -c '^LOW')))
}

# 2MS e Kingfisher NAO entram nos totais: os mesmos secrets ja sao contados
# pelo Gitleaks, e somar 3 ferramentas de secrets inflaria o numero. Eles
# aparecem nas secoes proprias e (deduplicados) na aba OWASP Top 10.
count_audit; count_semgrep; count_bandit; count_trivy
count_grype; count_kics; count_gitleaks; count_checkov; count_osv
count_nuclei; count_zap zap.json; count_zap zap-api.json; count_retire; count_spotbugs

# Laravel (laravel-scan.sh): checagens proprias, probe HTTP, Composer Audit,
# Ward e StackShield, ja normalizados em laravel-findings.json. Enlightn sozinho
# fica fora (le a mesma base do Composer Audit); Larastan e INFO (qualidade).
count_laravel() {
    local f="$REPORT_DIR/laravel-findings.json" s
    [ -s "$f" ] || return
    for s in CRITICAL HIGH MEDIUM LOW; do
        local n; n=$(jq -r --arg s "$s" '[.[] | select(.severity==$s and .tools != ["enlightn"])] | length' "$f" 2>/dev/null | grep -E '^[0-9]+$' || echo 0)
        case $s in CRITICAL) CRITICAL=$((CRITICAL + n));; HIGH) HIGH=$((HIGH + n));; MEDIUM) MEDIUM=$((MEDIUM + n));; LOW) LOW=$((LOW + n));; esac
    done
}
count_laravel

TOTAL=$((CRITICAL + HIGH + MEDIUM + LOW + INFO))
RAW_TOTAL=$TOTAL

# ===================== TRIAGEM: SCORE, SUPERFÍCIE E AGRUPAMENTO =====================
# O nivel de risco, o grafico e a secao Priorizacao vem da triagem
# (scripts/triage.sh), nao da soma bruta acima: ocorrencias da mesma regra no
# mesmo arquivo viram 1 grupo, as vulnerabilidades de um pacote (de qualquer
# fonte) viram 1 grupo, doc gerada/teste/build pesam menos e a baseline tira
# falsos positivos ja triados. A soma bruta continua valendo como fallback se
# a triagem falhar, e o Detalhamento Tecnico mostra tudo sem filtro.
source "$(cd "$(dirname "$0")" && pwd)/lib-report.sh"
triage_prepare "$REPORT_DIR"
P1=0; P2=0; P3=0; P4=0; RAW_ITEMS=0; SUPPRESSED=0; ACTIVE_GROUPS=0
if [ -n "$TRIAGE" ]; then
    P1=$(jq_int '[.summary.priorities[] | select(.id=="P1") | .count] | add' "$TRIAGE")
    P2=$(jq_int '[.summary.priorities[] | select(.id=="P2") | .count] | add' "$TRIAGE")
    P3=$(jq_int '[.summary.priorities[] | select(.id=="P3") | .count] | add' "$TRIAGE")
    P4=$(jq_int '[.summary.priorities[] | select(.id=="P4") | .count] | add' "$TRIAGE")
    RAW_ITEMS=$(jq_int '.summary.raw_items' "$TRIAGE")
    SUPPRESSED=$(jq_int '.summary.suppressed' "$TRIAGE")
    ACTIVE_GROUPS=$(jq_int '.summary.active' "$TRIAGE")
    TOTAL=$((P1 + P2 + P3 + P4))
fi

# ===================== FERRAMENTAS QUE NÃO EXECUTARAM =====================
# "0 achados" e "a ferramenta nunca rodou" não podem parecer a mesma coisa.
# scan.sh grava tool-status.json marcando "error" quando um docker run falhou
# de verdade (ex: Docker inacessível rodando como root/sudo); se houver
# qualquer entrada assim, avisamos isso de forma bem visível no topo do
# relatório em vez de deixar o leitor achar que o alvo está limpo.
TOOL_WARNING_HTML=""
STATUS_FILE="$REPORT_DIR/tool-status.json"
if [ -f "$STATUS_FILE" ]; then
    FAILED_LIST=$(jq -r 'to_entries[] | select(.value=="error") | .key' "$STATUS_FILE" 2>/dev/null)
    if [ -n "$FAILED_LIST" ]; then
        FAILED_COUNT=$(printf '%s\n' "$FAILED_LIST" | grep -c .)
        FAILED_ITEMS=$(printf '%s\n' "$FAILED_LIST" | sed 's/^/<code>/; s/$/<\/code>/' | paste -sd, -)
        TOOL_WARNING_HTML="<div class=\"tool-warning\"><strong>Atenção:</strong> $FAILED_COUNT ferramenta(s) não executaram corretamente (Docker inacessível, erro da ferramenta ou nenhum resultado gerado) e NÃO estão refletidas nos números abaixo: $FAILED_ITEMS. Este relatório está incompleto — o motivo de cada uma está em <code>$(basename "$REPORT_DIR")/logs/&lt;ferramenta&gt;.log</code>.</div>"
    fi

    # Ferramentas puladas por limitação do ambiente (ex.: CPU sem x86-64-v2).
    # As da etapa Laravel ficam na aba Laravel; as "não se aplica" (sem Python,
    # sem Go...) nem entram em tool-status.
    SKIPPED_ITEMS=$(jq -r 'to_entries[] | select((.value|tostring)|startswith("skipped:"))
        | select(.key | IN("laravel-static","laravel-probe","composer-audit","enlightn","ward","larastan","stackshield") | not)
        | "<code>\(.key)</code> — \(.value | sub("^skipped:"; "") | gsub("&";"&amp;") | gsub("<";"&lt;") | gsub(">";"&gt;"))"' "$STATUS_FILE" 2>/dev/null | paste -sd';' - | sed 's/;/; /g')
    if [ -n "$SKIPPED_ITEMS" ]; then
        TOOL_WARNING_HTML="$TOOL_WARNING_HTML<div class=\"tool-skipped\"><strong>Não executadas neste ambiente:</strong> $SKIPPED_ITEMS.</div>"
    fi
fi

# ===================== NÍVEL DE RISCO (leitura executiva) =====================
TRIAGE_NOTE=""
if [ -n "$TRIAGE" ]; then
    # Por prioridade (score), nao pela severidade bruta da ferramenta
    if [ "$P1" -gt 0 ]; then
        RISK_LEVEL="CRÍTICO"; RISK_CLASS="critical"
        RISK_TEXT="$P1 achado(s) com score ≥ 80 (P1): risco imediato — segredo de produção versionado, exposição confirmada em ambiente ou vulnerabilidade grave em código/dependência que roda em produção. Corrigir antes da próxima implantação."
    elif [ "$P2" -gt 0 ]; then
        RISK_LEVEL="ALTO"; RISK_CLASS="high"
        RISK_TEXT="Nenhum P1, mas $P2 achado(s) P2 (score 60–79) com potencial real de comprometer dados ou sistemas. Priorizar no próximo ciclo."
    elif [ "$P3" -gt 0 ]; then
        RISK_LEVEL="MÉDIO"; RISK_CLASS="medium"
        RISK_TEXT="Apenas achados P3 (score 35–59): melhorias de segurança para o backlog, sem risco imediato."
    elif [ "$TOTAL" -gt 0 ]; then
        RISK_LEVEL="BAIXO"; RISK_CLASS="low"
        RISK_TEXT="Apenas achados P4 (score &lt; 35): baixo impacto ou provável ruído (doc gerada, testes, build). Revisar em lote."
    else
        RISK_LEVEL="SEM ACHADOS"; RISK_CLASS="low"
        RISK_TEXT="Nenhum achado ativo após a triagem pelas ferramentas executadas nesta análise."
    fi
    TRIAGE_NOTE="$RAW_ITEMS ocorrências brutas das ferramentas → $ACTIVE_GROUPS achados após agrupar e deduplicar"
    [ "$SUPPRESSED" -gt 0 ] && TRIAGE_NOTE="$TRIAGE_NOTE · $SUPPRESSED na baseline (falso positivo / risco aceito)"
elif [ "$CRITICAL" -gt 0 ]; then
    RISK_LEVEL="CRÍTICO"; RISK_CLASS="critical"
    RISK_TEXT="Foram identificadas vulnerabilidades críticas que representam risco imediato ao negócio — possível exposição de dados, comprometimento de sistemas ou violação de conformidade. Recomenda-se correção antes de qualquer nova implantação em produção."
elif [ "$HIGH" -gt 0 ]; then
    RISK_LEVEL="ALTO"; RISK_CLASS="high"
    RISK_TEXT="Foram identificadas vulnerabilidades de alta severidade com potencial de comprometer dados ou sistemas. Recomenda-se priorização no próximo ciclo de correções."
elif [ "$MEDIUM" -gt 0 ]; then
    RISK_LEVEL="MÉDIO"; RISK_CLASS="medium"
    RISK_TEXT="Foram identificados pontos de melhoria de segurança de severidade média. Não representam risco imediato, mas devem entrar no roadmap de correções."
elif [ "$TOTAL" -gt 0 ]; then
    RISK_LEVEL="BAIXO"; RISK_CLASS="low"
    RISK_TEXT="Foram identificados apenas itens de baixo risco ou informativos. Nenhuma ação urgente é necessária."
else
    RISK_LEVEL="SEM ACHADOS"; RISK_CLASS="low"
    RISK_TEXT="Nenhuma vulnerabilidade foi identificada pelas ferramentas executadas nesta análise."
fi

# ===================== PRINCIPAIS RISCOS (top CRITICAL/HIGH, leitura executiva) =====================
TOPRISKS_RAW=$(mktemp)
[ -f "$REPORT_DIR/audit-config.json" ] && jq -r '.findings[]? | select(.severity=="CRITICAL" or .severity=="HIGH") | [.severity,"Configuração",.detail] | @tsv' "$REPORT_DIR/audit-config.json" 2>/dev/null >> "$TOPRISKS_RAW"
[ -f "$REPORT_DIR/kics.json" ] && jq -r '.queries[]? | select(.severity=="CRITICAL" or .severity=="HIGH") | . as $q | ($q.files[0]? // {}) | [$q.severity,"Infraestrutura (IaC)",$q.query_name] | @tsv' "$REPORT_DIR/kics.json" 2>/dev/null >> "$TOPRISKS_RAW"
[ -f "$REPORT_DIR/trivy-fs.json" ] && jq -r '.Results[]?.Vulnerabilities[]? | select(.Severity=="CRITICAL" or .Severity=="HIGH") | [.Severity,"Dependências",(.PkgName + " — " + .VulnerabilityID)] | @tsv' "$REPORT_DIR/trivy-fs.json" 2>/dev/null >> "$TOPRISKS_RAW"
[ -f "$REPORT_DIR/grype.json" ] && jq -r '.matches[]? | select((.vulnerability.severity|ascii_upcase)=="CRITICAL" or (.vulnerability.severity|ascii_upcase)=="HIGH") | [(.vulnerability.severity|ascii_upcase),"Dependências",(.artifact.name + " — " + .vulnerability.id)] | @tsv' "$REPORT_DIR/grype.json" 2>/dev/null >> "$TOPRISKS_RAW"
[ -f "$REPORT_DIR/semgrep.json" ] && jq -r '.results[]? | select(.extra.severity=="ERROR") | ["HIGH","Código-fonte",(.check_id | split(".")[-1])] | @tsv' "$REPORT_DIR/semgrep.json" 2>/dev/null >> "$TOPRISKS_RAW"
[ -f "$REPORT_DIR/bandit.json" ] && jq -r '.results[]? | select(.issue_severity=="CRITICAL" or .issue_severity=="HIGH") | [.issue_severity,"Código-fonte (Python)",.issue_text] | @tsv' "$REPORT_DIR/bandit.json" 2>/dev/null >> "$TOPRISKS_RAW"

[ -s "$REPORT_DIR/nuclei.json" ] && jq -r 'select(.info.severity=="critical" or .info.severity=="high") | [(.info.severity|ascii_upcase),"Aplicação em execução (DAST)",(.info.name + " — " + (."matched-at" // .host // ""))] | @tsv' "$REPORT_DIR/nuclei.json" 2>/dev/null >> "$TOPRISKS_RAW"
[ -s "$REPORT_DIR/zap.json" ] && jq -r '.site[]?.alerts[]? | select((.riskcode|tostring)=="3") | ["HIGH","Aplicação em execução (DAST)",(.name // .alert)] | @tsv' "$REPORT_DIR/zap.json" 2>/dev/null >> "$TOPRISKS_RAW"
[ -s "$REPORT_DIR/zap-api.json" ] && jq -r '.site[]?.alerts[]? | select((.riskcode|tostring)=="3") | ["HIGH","API (DAST - OpenAPI)",(.name // .alert)] | @tsv' "$REPORT_DIR/zap-api.json" 2>/dev/null >> "$TOPRISKS_RAW"
[ -s "$REPORT_DIR/retire.json" ] && jq -r "$RETIRE_JQ"' | select(.severity=="critical" or .severity=="high") | [(.severity|ascii_upcase),"Bibliotecas JavaScript",($c.component + "@" + ($c.version // "") + " — " + ((.identifiers.CVE // [])[0] // .identifiers.summary // "vulnerável"))] | @tsv' "$REPORT_DIR/retire.json" 2>/dev/null >> "$TOPRISKS_RAW"
[ -n "$SPOTBUGS_TSV" ] && printf '%s\n' "$SPOTBUGS_TSV" | awk -F'\t' -v OFS='\t' '$1=="HIGH" { print "HIGH", "Código-fonte (Java)", $5 }' >> "$TOPRISKS_RAW"
[ -s "$REPORT_DIR/laravel-findings.json" ] && jq -r '.[] | select((.severity=="CRITICAL" or .severity=="HIGH") and .category != "Dependência") | [.severity, "Laravel", .title + " — " + .location] | @tsv' "$REPORT_DIR/laravel-findings.json" 2>/dev/null >> "$TOPRISKS_RAW"

TOPRISKS_SORTED=$(mktemp)
awk -F'\t' '$1=="CRITICAL"' "$TOPRISKS_RAW" > "$TOPRISKS_SORTED" 2>/dev/null
awk -F'\t' '$1=="HIGH"' "$TOPRISKS_RAW" >> "$TOPRISKS_SORTED" 2>/dev/null
TOPRISKS_TOP=$(head -8 "$TOPRISKS_SORTED")
TOPRISKS_MORE=$(( $(wc -l < "$TOPRISKS_SORTED") - $(printf '%s\n' "$TOPRISKS_TOP" | grep -c .) ))
rm -f "$TOPRISKS_RAW" "$TOPRISKS_SORTED"

# ===================== ABA OWASP TOP 10 (gerada a parte) =====================
# ===================== ABA LARAVEL (gerada a parte) =====================
LARAVEL_HTML=$(mktemp)
LARAVEL_TOTAL=$(bash "$(dirname "$0")/laravel-tab.sh" "$REPORT_DIR" "$LARAVEL_HTML" 2>/dev/null)
case "$LARAVEL_TOTAL" in ''|*[!0-9]*) LARAVEL_TOTAL=0 ;; esac

OWASP_HTML=$(mktemp)
OWASP_TOTAL=$(bash "$(dirname "$0")/owasp-top10.sh" "$REPORT_DIR" "$OWASP_HTML" 2>/dev/null)
case "$OWASP_TOTAL" in ''|*[!0-9]*) OWASP_TOTAL=0 ;; esac

# ===================== HTML HEADER =====================
cat > "$OUTPUT" << 'HEADER'
<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Relatorio de Seguranca</title>
<style>
:root {
  --page: #0a0a0b;
  --surface: #161617;
  --surface-raised: #1e1e20;
  --ink: #ffffff;
  --ink-secondary: #c3c2b7;
  --ink-muted: #898781;
  --border: rgba(255,255,255,0.10);
  --gridline: #2c2c2a;
  --navy: #16293f;
  --navy-dark: #0a1420;
  --status-critical: #e05a5a;
  --status-high: #ec835a;
  --status-medium: #fab219;
  --status-low: #2ecc71;
  --status-info: #3987e5;
}
* { margin: 0; padding: 0; box-sizing: border-box; }
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif; background: var(--page); color: var(--ink); line-height: 1.6; }
.container { max-width: 1200px; margin: 0 auto; padding: 0 20px 30px; }
.banner { background: linear-gradient(135deg, var(--navy), var(--navy-dark)); color: #fff; padding: 28px 24px; margin: 0 -20px 24px; border-bottom: 1px solid var(--border); }
.banner-inner { max-width: 1160px; margin: 0 auto; display: flex; justify-content: space-between; align-items: flex-end; gap: 20px; flex-wrap: wrap; }
.banner h1 { font-size: 1.5em; font-weight: 600; }
.banner .tag { display: inline-block; font-size: 0.7em; letter-spacing: 0.08em; background: rgba(255,255,255,0.12); padding: 3px 10px; border-radius: 4px; margin-bottom: 8px; }
.banner .meta { color: rgba(255,255,255,0.72); font-size: 0.9em; margin-top: 6px; }
.banner .meta span { margin-right: 18px; }
.btn-pdf { display: inline-block; padding: 9px 18px; background: rgba(255,255,255,0.10); color: #fff; border: 1px solid rgba(255,255,255,0.30); border-radius: 6px; cursor: pointer; font-size: 0.85em; }
.btn-pdf:hover { background: rgba(255,255,255,0.20); }
.tool-warning { background: rgba(250,178,25,0.16); border: 1px solid var(--status-medium); color: var(--ink); border-radius: 8px; padding: 14px 18px; margin-bottom: 20px; font-size: 0.92em; }
.tool-warning code { background: rgba(0,0,0,0.25); }
.tool-skipped { background: rgba(57,135,229,0.12); border: 1px solid var(--status-info); color: var(--ink-secondary); border-radius: 8px; padding: 12px 18px; margin-bottom: 20px; font-size: 0.88em; }

.exec-card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 24px; margin-bottom: 20px; display: flex; gap: 24px; align-items: center; flex-wrap: wrap; }
.risk-pill { flex-shrink: 0; text-align: center; padding: 14px 24px; border-radius: 8px; min-width: 160px; }
.risk-pill .risk-label { display: block; font-size: 0.72em; text-transform: uppercase; letter-spacing: 0.06em; opacity: 0.85; margin-bottom: 4px; }
.risk-pill .risk-value { display: block; font-size: 1.5em; font-weight: 700; }
.risk-critical { background: rgba(224,90,90,0.18); color: var(--status-critical); }
.risk-high { background: rgba(236,131,90,0.18); color: var(--status-high); }
.risk-medium { background: rgba(250,178,25,0.18); color: var(--status-medium); }
.risk-low { background: rgba(46,204,113,0.16); color: var(--status-low); }
.exec-text { color: var(--ink-secondary); font-size: 0.95em; flex: 1; min-width: 260px; }

.chart-section { display: flex; align-items: center; gap: 40px; margin-bottom: 20px; padding: 25px; background: var(--surface); border: 1px solid var(--border); border-radius: 10px; flex-wrap: wrap; }
.pie-container { position: relative; width: 200px; height: 200px; flex-shrink: 0; }
.pie-container canvas { width: 200px; height: 200px; }
.pie-total { position: absolute; top: 50%; left: 50%; transform: translate(-50%, -50%); text-align: center; }
.pie-total .number { font-size: 2.2em; font-weight: bold; color: var(--ink); }
.pie-total .label { font-size: 0.8em; color: var(--ink-muted); }
.legend { display: flex; flex-direction: column; gap: 10px; }
.legend-item { display: flex; align-items: center; gap: 10px; font-size: 0.95em; color: var(--ink); }
.legend-color { width: 14px; height: 14px; border-radius: 3px; flex-shrink: 0; }
.legend-count { font-weight: bold; min-width: 25px; }

.section-divider { margin: 32px 0 4px; font-size: 1.15em; color: var(--ink); }
.section-divider-sub { color: var(--ink-muted); font-size: 0.88em; margin-bottom: 16px; }

.section { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; margin-bottom: 18px; overflow: hidden; }
.section-header { padding: 14px 20px; background: var(--surface-raised); border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; }
.section-header h2 { font-size: 1.05em; color: var(--ink); font-weight: 600; }
.badge { padding: 3px 10px; border-radius: 12px; font-size: 0.8em; font-weight: 700; }
.badge-critical { background: rgba(224,90,90,0.18); color: var(--status-critical); }
.badge-high { background: rgba(236,131,90,0.18); color: var(--status-high); }
.badge-medium { background: rgba(250,178,25,0.20); color: var(--status-medium); }
.badge-low { background: rgba(46,204,113,0.16); color: var(--status-low); }
.badge-info { background: rgba(57,135,229,0.20); color: var(--status-info); }
.section-body { padding: 0; max-height: 600px; overflow-y: auto; }
table { width: 100%; border-collapse: collapse; }
th { background: var(--surface-raised); padding: 10px 15px; text-align: left; font-size: 0.8em; color: var(--ink-muted); text-transform: uppercase; letter-spacing: 0.03em; position: sticky; top: 0; z-index: 1; }
td { padding: 10px 15px; border-top: 1px solid var(--gridline); font-size: 0.9em; vertical-align: top; word-break: break-word; color: var(--ink); }
tr:hover td { background: var(--surface-raised); }
.sev { padding: 2px 8px; border-radius: 4px; font-size: 0.78em; font-weight: 700; white-space: nowrap; }
.sev-CRITICAL,.sev-Critical,.sev-critical { background: rgba(224,90,90,0.18); color: var(--status-critical); }
.sev-HIGH,.sev-High,.sev-high,.sev-ERROR,.sev-error { background: rgba(236,131,90,0.18); color: var(--status-high); }
.sev-MEDIUM,.sev-Medium,.sev-medium,.sev-WARNING,.sev-warning { background: rgba(250,178,25,0.20); color: var(--status-medium); }
.sev-LOW,.sev-Low,.sev-low { background: rgba(46,204,113,0.16); color: var(--status-low); }
.sev-INFO,.sev-Info,.sev-info,.sev-TRACE { background: rgba(57,135,229,0.20); color: var(--status-info); }
code { background: var(--surface-raised); padding: 2px 6px; border-radius: 4px; font-size: 0.85em; color: var(--ink-secondary); }
.empty { padding: 30px; text-align: center; color: var(--status-low); }
.tabs { display: flex; flex-wrap: wrap; gap: 4px; border-bottom: 1px solid var(--border); margin: 4px 0 24px; }
.tab-btn { background: none; border: none; border-bottom: 2px solid transparent; color: var(--ink-muted); padding: 10px 18px; font-size: 0.95em; font-weight: 600; cursor: pointer; font-family: inherit; }
.tab-btn:hover { color: var(--ink); }
.tab-btn.active { color: var(--ink); border-bottom-color: var(--status-info); }
.tab-btn .tab-count { display: inline-block; margin-left: 6px; padding: 1px 8px; border-radius: 10px; background: var(--surface-raised); font-size: 0.82em; }
.tab-panel { display: none; }
.tab-panel.active { display: block; }
.owasp-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(210px, 1fr)); gap: 12px; margin-bottom: 28px; }
.owasp-card { display: block; text-decoration: none; color: var(--ink); background: var(--surface); border: 1px solid var(--border); border-left: 4px solid var(--status-low); border-radius: 8px; padding: 14px 16px; }
.owasp-card.has { border-left-color: var(--status-high); }
.owasp-card:hover { background: var(--surface-raised); }
.owasp-code { font-size: 0.78em; color: var(--ink-muted); font-weight: 700; letter-spacing: 0.04em; }
.owasp-name { font-size: 0.92em; font-weight: 600; margin: 4px 0 8px; min-height: 2.4em; }
.owasp-count { font-size: 1.8em; font-weight: 700; }
.owasp-sevs { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 6px; }
.owasp-sevs .sev { font-size: 0.75em; }
.owasp-clean { color: var(--status-low); font-size: 0.82em; }
.owasp-desc { color: var(--ink-secondary); font-size: 0.88em; padding: 0 20px 10px; margin: 0; }
.lv-note { padding: 14px 20px; color: var(--ink-secondary); font-size: 0.92em; }
.lv-reason { color: var(--ink-muted); font-size: 0.82em; margin-left: 6px; }
.lv-pre { margin: 0; padding: 16px 20px; white-space: pre-wrap; word-break: break-word; font-size: 0.8em; color: var(--ink-secondary); max-height: 480px; overflow: auto; }
.lv-checklist { margin: 0; padding: 16px 20px 16px 40px; color: var(--ink-secondary); font-size: 0.9em; line-height: 1.9; }
.footer { text-align: center; color: var(--ink-muted); margin-top: 30px; padding-top: 20px; border-top: 1px solid var(--border); font-size: 0.85em; }
@media print {
  :root {
    --page: #ffffff;
    --surface: #ffffff;
    --surface-raised: #f5f5f4;
    --ink: #0b0b0b;
    --ink-secondary: #52514e;
    --ink-muted: #6b6a66;
    --border: rgba(11,11,11,0.12);
    --gridline: #e1e0d9;
  }
  .btn-pdf { display: none; }
  .tabs { display: none; }
  .tab-panel { display: block !important; }
  #tab-owasp, #tab-laravel { page-break-before: always; }
  .banner { background: var(--navy) !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  .section-body { max-height: none; overflow: visible; }
}
HEADER
# Estilos da triagem (score/prioridade/veredito IA) - compartilhados com a aba Laravel
printf '%s\n' "$TRIAGE_CSS" >> "$OUTPUT"
cat >> "$OUTPUT" << 'HEADER'
</style>
</head>
<body>
<div class="container">
HEADER

# Grafico: prioridades da triagem (P1-P4) ou, sem triagem, severidade bruta
if [ -n "$TRIAGE" ]; then
    V1=$P1; V2=$P2; V3=$P3; V4=$P4; V5=$SUPPRESSED
    L1="P1 — corrigir agora"; L2="P2 — próximo ciclo"; L3="P3 — backlog"; L4="P4 — baixa / ruído"; L5="na baseline (fora do total)"
    PIE_LABEL="achados triados"
else
    V1=$CRITICAL; V2=$HIGH; V3=$MEDIUM; V4=$LOW; V5=$INFO
    L1="Crítico"; L2="Alto"; L3="Médio"; L4="Baixo"; L5="Info"
    PIE_LABEL="achados"
fi
PIE_SUM=$((V1 + V2 + V3 + V4))
[ -n "$TRIAGE" ] || PIE_SUM=$((PIE_SUM + V5))

# Banner + resumo executivo (usa variáveis expandidas aqui)
cat >> "$OUTPUT" << EOF
<div class="banner">
<div class="banner-inner">
<div>
<span class="tag">CONFIDENCIAL</span>
<h1>Relatório de Segurança da Informação</h1>
<div class="meta">
<span><strong>Alvo:</strong> $TARGET_NAME</span>
<span><strong>Data do scan:</strong> $SCAN_DATE</span>
<span><strong>Executado por:</strong> $SCAN_USER@$SCAN_HOST</span>
</div>
</div>
<div>$( [ -f "$REPORT_DIR/report-ai.html" ] && echo '<a class="btn-pdf" style="text-decoration:none;margin-right:8px" href="report-ai.html">Revisão por IA →</a>' )<button class="btn-pdf" onclick="window.print()">Exportar PDF</button></div>
</div>
</div>

$TOOL_WARNING_HTML

<nav class="tabs" role="tablist">
<button class="tab-btn active" role="tab" data-tab="tab-geral">Visão geral<span class="tab-count">$TOTAL</span></button>
<button class="tab-btn" role="tab" data-tab="tab-owasp">OWASP Top 10<span class="tab-count">$OWASP_TOTAL</span></button>
<button class="tab-btn" role="tab" data-tab="tab-laravel">Laravel — Falhas e Exposições<span class="tab-count">$LARAVEL_TOTAL</span></button>
</nav>

<div class="tab-panel active" id="tab-geral" role="tabpanel">
<div class="exec-card">
<div class="risk-pill risk-$RISK_CLASS">
<span class="risk-label">Nível de Risco Geral</span>
<span class="risk-value">$RISK_LEVEL</span>
</div>
<p class="exec-text">$RISK_TEXT$( [ -n "$TRIAGE_NOTE" ] && echo "<br><span class=\"muted\">$TRIAGE_NOTE. Detalhes na seção Priorização.</span>" )</p>
</div>

<div class="chart-section">
<div class="pie-container">
<canvas id="pieChart" width="200" height="200"></canvas>
<div class="pie-total"><div class="number">$PIE_SUM</div><div class="label">$PIE_LABEL</div></div>
</div>
<div class="legend">
<div class="legend-item"><div class="legend-color" style="background:#e05a5a;"></div><span class="legend-count">$V1</span> $L1</div>
<div class="legend-item"><div class="legend-color" style="background:#ec835a;"></div><span class="legend-count">$V2</span> $L2</div>
<div class="legend-item"><div class="legend-color" style="background:#fab219;"></div><span class="legend-count">$V3</span> $L3</div>
<div class="legend-item"><div class="legend-color" style="background:#2ecc71;"></div><span class="legend-count">$V4</span> $L4</div>
<div class="legend-item"><div class="legend-color" style="background:#3987e5;"></div><span class="legend-count">$V5</span> $L5</div>
</div>
</div>
<script>
(function () {
  var data = [
    { value: $V1, color: '#e05a5a' },
    { value: $V2, color: '#ec835a' },
    { value: $V3, color: '#fab219' },
    { value: $V4, color: '#2ecc71' },
    { value: $( [ -n "$TRIAGE" ] && echo 0 || echo "$V5" ), color: '#3987e5' }
  ];
  var canvas = document.getElementById('pieChart');
  if (!canvas || !canvas.getContext) return;
  var ctx = canvas.getContext('2d');
  var cx = canvas.width / 2, cy = canvas.height / 2;
  var r = Math.min(cx, cy) - 4, rInner = r * 0.62;
  var total = data.reduce(function (s, d) { return s + d.value; }, 0);
  if (total <= 0) {
    ctx.beginPath();
    ctx.arc(cx, cy, r, 0, Math.PI * 2);
    ctx.fillStyle = '#2c2c2a';
    ctx.fill();
  } else {
    var start = -Math.PI / 2;
    data.forEach(function (d) {
      if (d.value <= 0) return;
      var angle = (d.value / total) * Math.PI * 2;
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.arc(cx, cy, r, start, start + angle);
      ctx.closePath();
      ctx.fillStyle = d.color;
      ctx.fill();
      start += angle;
    });
  }
  ctx.globalCompositeOperation = 'destination-out';
  ctx.beginPath();
  ctx.arc(cx, cy, rInner, 0, Math.PI * 2);
  ctx.fill();
  ctx.globalCompositeOperation = 'source-over';
})();
</script>
EOF

# ===================== SEÇÃO: PRIORIZAÇÃO (score de risco) =====================
if [ -n "$TRIAGE" ]; then
    cat >> "$OUTPUT" << 'EOF'
<h2 class="section-divider">Priorização</h2>
<p class="section-divider-sub">Score 0–100 = severidade × peso da superfície (onde o achado está) × confiança da regra, + bônus quando mais de uma ferramenta confirma. Ocorrências da mesma regra no mesmo arquivo viram uma linha; todas as vulnerabilidades de um mesmo pacote viram uma linha só (CVE, GHSA e PKSA da mesma falha, e a ação é uma: atualizar o pacote); a mesma linha de código apontada por ferramentas diferentes vira um achado corroborado. O código cinza embaixo de cada achado é o <em>fingerprint</em> para registrar falso positivo na baseline (ver <code>docs/TRIAGEM.md</code>). Quando a revisão por IA rodou, o veredito aparece em cada achado revisado.</p>
EOF
    render_triage "$OUTPUT" '(.suppressed | not) and .priority == "P1"' "P1 — Corrigir agora" "badge-critical" "open"
    render_triage "$OUTPUT" '(.suppressed | not) and .priority == "P2"' "P2 — Próximo ciclo" "badge-high" "open"
    render_triage "$OUTPUT" '(.suppressed | not) and .priority == "P3"' "P3 — Backlog" "badge-medium"
    render_triage "$OUTPUT" '(.suppressed | not) and .priority == "P4"' "P4 — Baixa prioridade / provável ruído" "badge-info"
    render_triage "$OUTPUT" '.suppressed' "Na baseline (falso positivo / risco aceito)" "badge-low"

    echo '<div class="section"><div class="section-header"><h2>Onde estão os achados (superfície)</h2><span class="badge badge-info">frontend × backend × ruído</span></div><div class="section-body"><table><tr><th>Superfície</th><th>Peso no score</th><th>Achados</th><th>Ocorrências</th><th>P1+P2</th></tr>' >> "$OUTPUT"
    jq -r "$JQ_ESC"'.summary.by_surface[] | select(.groups > 0)
      | "<tr><td>\(.label | esc)</td><td>×\(.factor)</td><td>\(.groups)</td><td>\(.occurrences)</td><td>\(if .p1p2 > 0 then "<strong>\(.p1p2)</strong>" else "0" end)</td></tr>"' "$TRIAGE" >> "$OUTPUT"
    echo '</table></div></div>' >> "$OUTPUT"
    echo '<p class="section-divider-sub">Superfície é inferida pelo caminho e pelo tipo do achado (análise estática). "Backend" = código que roda no servidor — não significa rota protegida por login; exposição real só é confirmada pelo probe HTTP (<code>make laravel-check URL=...</code>) e pelo DAST. "Frontend" = código/dependência que vai para o navegador do usuário: segredo ali é público.</p>' >> "$OUTPUT"

# ===================== SEÇÃO: PRINCIPAIS RISCOS (fallback sem triagem) =====================
elif [ -n "$TOPRISKS_TOP" ]; then
    cat >> "$OUTPUT" << EOF
<div class="section">
<div class="section-header"><h2>Principais Riscos</h2><span class="badge badge-critical">visão executiva</span></div>
<div class="section-body"><table>
<tr><th>Severidade</th><th>Categoria</th><th>Descrição</th></tr>
EOF
    while IFS=$'\t' read -r sev cat desc; do
        [ -z "$sev" ] && continue
        sev=$(html_escape "$sev"); cat=$(html_escape "$cat"); desc=$(html_escape "$desc")
        echo "<tr><td><span class=\"sev sev-$sev\">$sev</span></td><td>$cat</td><td>$desc</td></tr>" >> "$OUTPUT"
    done <<< "$TOPRISKS_TOP"
    echo "</table></div></div>" >> "$OUTPUT"
    if [ "${TOPRISKS_MORE:-0}" -gt 0 ]; then
        echo "<p class=\"section-divider-sub\">+ $TOPRISKS_MORE outros achados críticos/altos no detalhamento técnico abaixo.</p>" >> "$OUTPUT"
    fi
fi

cat >> "$OUTPUT" << 'EOF'
<h2 class="section-divider">Detalhamento Técnico</h2>
<p class="section-divider-sub">Resultados completos por ferramenta, para uso das equipes de engenharia e segurança.</p>
EOF

# ===================== SEÇÃO: AUDIT CONFIG =====================
AUDIT_FILE="$REPORT_DIR/audit-config.json"
if [ -f "$AUDIT_FILE" ] && [ "$(jq_int '.findings | length' "$AUDIT_FILE")" -gt 0 ]; then
    N=$(jq_int '.findings | length' "$AUDIT_FILE")
    cat >> "$OUTPUT" << EOF
<div class="section">
<div class="section-header"><h2>Configuracao e Secrets Expostos (audit-config)</h2><span class="badge badge-high">$N findings</span></div>
<div class="section-body"><table>
<tr><th>Severidade</th><th>Categoria</th><th>Arquivo</th><th>Detalhe</th></tr>
EOF
    jq -r 'def esc: (. // "") | tostring | gsub("&";"&amp;") | gsub("<";"&lt;") | gsub(">";"&gt;") | gsub("\"";"&quot;") | gsub("'\''";"&#39;");
      .findings[] | "<tr><td><span class=\"sev sev-\(.severity|esc)\">\(.severity|esc)</span></td><td>\(.category|esc)</td><td><code>\(.file|esc)</code></td><td>\(.detail|esc)</td></tr>"' "$AUDIT_FILE" >> "$OUTPUT"
    echo "</table></div></div>" >> "$OUTPUT"
fi

# ===================== SEÇÃO: SECRETS - GITLEAKS =====================
GL_FILE="$REPORT_DIR/gitleaks.json"
GL_COUNT=0
if [ -f "$GL_FILE" ]; then
    GL_COUNT=$(jq_int 'if type=="array" then length else 0 end' "$GL_FILE")
fi
if [ "$GL_COUNT" -gt 0 ]; then
    cat >> "$OUTPUT" << EOF
<div class="section">
<div class="section-header"><h2>Secrets - Gitleaks</h2><span class="badge badge-high">$GL_COUNT secrets</span></div>
<div class="section-body"><table>
<tr><th>Tipo</th><th>Arquivo</th><th>Linha</th><th>Trecho (mascarado)</th></tr>
EOF
    jq -r 'def esc: (. // "") | tostring | gsub("&";"&amp;") | gsub("<";"&lt;") | gsub(">";"&gt;") | gsub("\"";"&quot;") | gsub("'\''";"&#39;");
      .[] | "<tr><td>\((.RuleID // .Description // "unknown")|esc)</td><td><code>\((.File // .file // "—")|esc)</code></td><td>\(.StartLine // .line // "—")</td><td><code>\(((.Match // "") | gsub("[\\r\\n\\t]+"; " ") | .[0:6] + "…")|esc)</code></td></tr>"' "$GL_FILE" >> "$OUTPUT"
    echo "</table></div></div>" >> "$OUTPUT"
elif [ -f "$GL_FILE" ]; then
    echo '<div class="section"><div class="section-header"><h2>Secrets - Gitleaks</h2><span class="badge badge-low">0 secrets</span></div><div class="section-body"><div class="empty">Nenhum secret detectado no historico git</div></div></div>' >> "$OUTPUT"
fi

# ===================== SEÇÃO: SECRETS - TRUFFLEHOG =====================
TRUFFLE_FILE="$REPORT_DIR/trufflehog.json"
if [ -f "$TRUFFLE_FILE" ] && [ -s "$TRUFFLE_FILE" ]; then
    TH_COUNT=$(wc -l < "$TRUFFLE_FILE")
    cat >> "$OUTPUT" << EOF
<div class="section">
<div class="section-header"><h2>Secrets - TruffleHog</h2><span class="badge badge-high">$TH_COUNT findings</span></div>
<div class="section-body"><table>
<tr><th>Detector</th><th>Arquivo</th><th>Linha</th><th>Secret (truncado)</th><th>Verificado</th></tr>
EOF
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        detector=$(printf '%s' "$line" | jq -r '.DetectorName // "unknown"' 2>/dev/null || echo "unknown")
        file=$(printf '%s' "$line" | jq -r '.SourceMetadata.Data.Filesystem.file // "—"' 2>/dev/null || echo "—")
        lineno=$(printf '%s' "$line" | jq -r '.SourceMetadata.Data.Filesystem.line // "—"' 2>/dev/null || echo "—")
        # So os 4 primeiros caracteres, em uma linha: segredos multi-linha (chave
        # privada) com `cut` por linha vazavam a chave quase inteira no HTML.
        raw=$(printf '%s' "$line" | jq -r '(.Raw // "") | gsub("\\s+"; "") | .[0:4] + "…"' 2>/dev/null)
        verified=$(printf '%s' "$line" | jq -r 'if .Verified then "Sim" else "Nao" end' 2>/dev/null || echo "—")
        detector=$(html_escape "$detector"); file=$(html_escape "$file"); raw=$(html_escape "$raw")
        echo "<tr><td><strong>$detector</strong></td><td><code>$file</code></td><td>$lineno</td><td><code>${raw}…</code></td><td>$verified</td></tr>" >> "$OUTPUT"
    done < "$TRUFFLE_FILE"
    echo "</table></div></div>" >> "$OUTPUT"
fi

# ===================== SEÇÃO: SAST - SEMGREP =====================
SG_FILE="$REPORT_DIR/semgrep.json"
if [ -f "$SG_FILE" ] && [ "$(jq_int '.results | length' "$SG_FILE")" -gt 0 ]; then
    N=$(jq_int '.results | length' "$SG_FILE")
    cat >> "$OUTPUT" << EOF
<div class="section">
<div class="section-header"><h2>SAST - Semgrep</h2><span class="badge badge-high">$N findings</span></div>
<div class="section-body"><table>
<tr><th>Severidade</th><th>Arquivo</th><th>Linha</th><th>Regra</th><th>Mensagem</th></tr>
EOF
    jq -r 'def esc: (. // "") | tostring | gsub("&";"&amp;") | gsub("<";"&lt;") | gsub(">";"&gt;") | gsub("\"";"&quot;") | gsub("'\''";"&#39;");
      .results[] | "<tr><td><span class=\"sev sev-\(.extra.severity|esc)\">\(.extra.severity|esc)</span></td><td><code>\(.path|esc)</code></td><td>\(.start.line)</td><td>\((.check_id | split(".")[-1])|esc)</td><td>\((.extra.message | .[0:100])|esc)</td></tr>"' "$SG_FILE" >> "$OUTPUT"
    echo "</table></div></div>" >> "$OUTPUT"
fi

# ===================== SEÇÃO: SAST - BANDIT =====================
BANDIT_FILE="$REPORT_DIR/bandit.json"
if [ -f "$BANDIT_FILE" ] && [ "$(jq_int '.results | length' "$BANDIT_FILE")" -gt 0 ]; then
    N=$(jq_int '.results | length' "$BANDIT_FILE")
    cat >> "$OUTPUT" << EOF
<div class="section">
<div class="section-header"><h2>SAST - Bandit (Python)</h2><span class="badge badge-high">$N findings</span></div>
<div class="section-body"><table>
<tr><th>Severidade</th><th>Arquivo</th><th>Linha</th><th>Vulnerabilidade</th><th>CWE</th></tr>
EOF
    jq -r 'def esc: (. // "") | tostring | gsub("&";"&amp;") | gsub("<";"&lt;") | gsub(">";"&gt;") | gsub("\"";"&quot;") | gsub("'\''";"&#39;");
      .results[] | "<tr><td><span class=\"sev sev-\(.issue_severity|esc)\">\(.issue_severity|esc)</span></td><td><code>\(.filename|esc)</code></td><td>\(.line_number)</td><td>\(.issue_text|esc)</td><td>\(if .issue_cwe.id then "CWE-\(.issue_cwe.id)" else "—" end)</td></tr>"' "$BANDIT_FILE" >> "$OUTPUT"
    echo "</table></div></div>" >> "$OUTPUT"
fi

# ===================== SEÇÃO: SCA - TRIVY =====================
TRIVY_FILE="$REPORT_DIR/trivy-fs.json"
if [ -f "$TRIVY_FILE" ] && [ "$(jq_int '[.Results[]?.Vulnerabilities[]?] | length' "$TRIVY_FILE")" -gt 0 ]; then
    N=$(jq_int '[.Results[]?.Vulnerabilities[]?] | length' "$TRIVY_FILE")
    cat >> "$OUTPUT" << EOF
<div class="section">
<div class="section-header"><h2>SCA - Trivy (dependencias)</h2><span class="badge badge-critical">$N CVEs</span></div>
<div class="section-body"><table>
<tr><th>Severidade</th><th>Pacote</th><th>Versao instalada</th><th>Fix</th><th>CVE</th><th>Titulo</th></tr>
EOF
    jq -r 'def esc: (. // "") | tostring | gsub("&";"&amp;") | gsub("<";"&lt;") | gsub(">";"&gt;") | gsub("\"";"&quot;") | gsub("'\''";"&#39;");
      .Results[]?.Vulnerabilities[]? | "<tr><td><span class=\"sev sev-\(.Severity|esc)\">\(.Severity|esc)</span></td><td><code>\(.PkgName|esc)</code></td><td>\(.InstalledVersion|esc)</td><td>\((.FixedVersion // "—")|esc)</td><td>\(.VulnerabilityID|esc)</td><td>\(((.Title // .Description // "") | .[0:80])|esc)</td></tr>"' "$TRIVY_FILE" >> "$OUTPUT"
    echo "</table></div></div>" >> "$OUTPUT"
fi

# ===================== SEÇÃO: SCA - GRYPE =====================
GRYPE_FILE="$REPORT_DIR/grype.json"
if [ -f "$GRYPE_FILE" ] && [ "$(jq_int '.matches | length' "$GRYPE_FILE")" -gt 0 ]; then
    N=$(jq_int '.matches | length' "$GRYPE_FILE")
    cat >> "$OUTPUT" << EOF
<div class="section">
<div class="section-header"><h2>SCA - Grype (vulnerabilidades)</h2><span class="badge badge-critical">$N CVEs</span></div>
<div class="section-body"><table>
<tr><th>Severidade</th><th>Pacote</th><th>Versao</th><th>Fix</th><th>CVE/ID</th></tr>
EOF
    jq -r 'def esc: (. // "") | tostring | gsub("&";"&amp;") | gsub("<";"&lt;") | gsub(">";"&gt;") | gsub("\"";"&quot;") | gsub("'\''";"&#39;");
      .matches[] | "<tr><td><span class=\"sev sev-\(.vulnerability.severity|esc)\">\(.vulnerability.severity|esc)</span></td><td><code>\(.artifact.name|esc)</code></td><td>\(.artifact.version|esc)</td><td>\(((.vulnerability.fix.versions[0]) // "—")|esc)</td><td>\(.vulnerability.id|esc)</td></tr>"' "$GRYPE_FILE" >> "$OUTPUT"
    echo "</table></div></div>" >> "$OUTPUT"
fi

# ===================== SEÇÃO: SCA - OSV-SCANNER =====================
OSV_FILE="$REPORT_DIR/osv-scanner.json"
if [ -f "$OSV_FILE" ] && [ "$(jq_int '[.results[]?.packages[]?.vulnerabilities[]?] | length' "$OSV_FILE")" -gt 0 ]; then
    N=$(jq_int '[.results[]?.packages[]?.vulnerabilities[]?] | length' "$OSV_FILE")
    cat >> "$OUTPUT" << EOF
<div class="section">
<div class="section-header"><h2>SCA - OSV-Scanner (Google OSV database)</h2><span class="badge badge-high">$N vulnerabilidades</span></div>
<div class="section-body"><table>
<tr><th>Pacote</th><th>Ecossistema</th><th>OSV ID</th><th>CVE / Alias</th></tr>
EOF
    jq -r 'def esc: (. // "") | tostring | gsub("&";"&amp;") | gsub("<";"&lt;") | gsub(">";"&gt;") | gsub("\"";"&quot;") | gsub("'\''";"&#39;");
      .results[]?.packages[]? | . as $pkg | .vulnerabilities[]? | "<tr><td><code>\($pkg.package.name|esc)</code></td><td>\($pkg.package.ecosystem|esc)</td><td>\(.id|esc)</td><td>\(((.aliases // []) | join(", ") | .[0:80])|esc)</td></tr>"' "$OSV_FILE" >> "$OUTPUT"
    echo "</table></div></div>" >> "$OUTPUT"
fi

# ===================== SEÇÃO: IaC - CHECKOV =====================
CK_FILE="$REPORT_DIR/checkov.json"
if [ -f "$CK_FILE" ]; then
    CK_COUNT=$(jq_int '[(if type=="array" then .[] else . end) | .results.failed_checks[]?] | length' "$CK_FILE")
    CK_RES=$(jq_int '[(if type=="array" then .[] else . end) | .summary.resource_count // 0] | add // 0' "$CK_FILE")
    if [ "$CK_COUNT" -eq 0 ]; then
        if [ "$CK_RES" -gt 0 ]; then CK_MSG="Checkov analisou $CK_RES recurso(s) IaC e não encontrou falhas"; else CK_MSG="Nenhum arquivo IaC (Terraform, K8s, CloudFormation, Dockerfile, Helm, pipelines) encontrado no repositório"; fi
        echo "<div class=\"section\"><div class=\"section-header\"><h2>IaC - Checkov</h2><span class=\"badge badge-low\">0 findings</span></div><div class=\"section-body\"><div class=\"empty\">$CK_MSG</div></div></div>" >> "$OUTPUT"
    else
        cat >> "$OUTPUT" << EOF
<div class="section">
<div class="section-header"><h2>IaC - Checkov</h2><span class="badge badge-medium">$CK_COUNT findings</span></div>
<div class="section-body"><table>
<tr><th>Check</th><th>Recurso</th><th>Arquivo:Linha</th><th>Guideline</th></tr>
EOF
        jq -r 'def esc: (. // "") | tostring | gsub("&";"&amp;") | gsub("<";"&lt;") | gsub(">";"&gt;") | gsub("\"";"&quot;") | gsub("'\''";"&#39;");
          if type=="array" then .[].results.failed_checks[]? else .results.failed_checks[]? end | "<tr><td>\(.check_id|esc)</td><td><code>\(.resource|esc)</code></td><td>\(.file_path|esc):\(.file_line_range[0])</td><td>\((.guideline // "—")|esc)</td></tr>"' "$CK_FILE" 2>/dev/null >> "$OUTPUT" || true
        echo "</table></div></div>" >> "$OUTPUT"
    fi
fi

# ===================== SEÇÃO: IaC - KICS =====================
KICS_FILE="$REPORT_DIR/kics.json"
if [ -f "$KICS_FILE" ] && [ "$(jq_int '[.queries[].files[]?] | length' "$KICS_FILE")" -gt 0 ]; then
    N=$(jq_int '[.queries[].files[]?] | length' "$KICS_FILE")
    cat >> "$OUTPUT" << EOF
<div class="section">
<div class="section-header"><h2>IaC - KICS</h2><span class="badge badge-medium">$N findings</span></div>
<div class="section-body"><table>
<tr><th>Severidade</th><th>Regra</th><th>Arquivo</th><th>Linha</th><th>Problema</th></tr>
EOF
    jq -r 'def esc: (. // "") | tostring | gsub("&";"&amp;") | gsub("<";"&lt;") | gsub(">";"&gt;") | gsub("\"";"&quot;") | gsub("'\''";"&#39;");
      .queries[] | . as $q | .files[]? | "<tr><td><span class=\"sev sev-\($q.severity|esc)\">\($q.severity|esc)</span></td><td>\($q.query_name|esc)</td><td><code>\(.file_name|esc)</code></td><td>\(.line)</td><td>\((.actual_value // "—")|esc)</td></tr>"' "$KICS_FILE" >> "$OUTPUT"
    echo "</table></div></div>" >> "$OUTPUT"
fi

# ===================== SEÇÃO: CONTAINER - HADOLINT =====================
HL_FILE="$REPORT_DIR/hadolint-Dockerfile.txt"
if [ -f "$HL_FILE" ] && [ -s "$HL_FILE" ]; then
    HL_COUNT=$(grep -c . "$HL_FILE" 2>/dev/null || echo 0)
    cat >> "$OUTPUT" << EOF
<div class="section">
<div class="section-header"><h2>Container - Hadolint (Dockerfile)</h2><span class="badge badge-medium">$HL_COUNT findings</span></div>
<div class="section-body"><table>
<tr><th>Regra / Mensagem</th></tr>
EOF
    while IFS= read -r line; do
        clean=$(printf '%s' "$line" | sed 's/\x1b\[[0-9;]*m//g')
        clean=$(html_escape "$clean")
        [ -n "$clean" ] && echo "<tr><td><code>$clean</code></td></tr>" >> "$OUTPUT"
    done < "$HL_FILE"
    echo "</table></div></div>" >> "$OUTPUT"
fi

# ===================== HADOLINT outros Dockerfiles =====================
for hl_extra in "$REPORT_DIR"/hadolint-*.txt; do
    [ "$hl_extra" = "$HL_FILE" ] && continue
    [ -f "$hl_extra" ] && [ -s "$hl_extra" ] || continue
    fname=$(basename "$hl_extra" .txt | sed 's/hadolint-//')
    HL_EXTRA_COUNT=$(grep -c . "$hl_extra" 2>/dev/null || echo 0)
    cat >> "$OUTPUT" << EOF
<div class="section">
<div class="section-header"><h2>Container - Hadolint ($fname)</h2><span class="badge badge-medium">$HL_EXTRA_COUNT findings</span></div>
<div class="section-body"><table><tr><th>Regra / Mensagem</th></tr>
EOF
    while IFS= read -r line; do
        clean=$(printf '%s' "$line" | sed 's/\x1b\[[0-9;]*m//g')
        clean=$(html_escape "$clean")
        [ -n "$clean" ] && echo "<tr><td><code>$clean</code></td></tr>" >> "$OUTPUT"
    done < "$hl_extra"
    echo "</table></div></div>" >> "$OUTPUT"
done

# ===================== SEÇÕES: FERRAMENTAS RECOMENDADAS PELA OWASP =====================
JQ_ESC='def esc: (. // "") | tostring | gsub("&";"&amp;") | gsub("<";"&lt;") | gsub(">";"&gt;") | gsub("\"";"&quot;") | gsub("'\''";"&#39;");'

# Secrets em SARIF (2MS, Kingfisher). Valor do secret nao e exibido - so regra e local.
render_sarif_secrets() {
    local file="$1" title="$2" n
    [ -s "$file" ] || return 0
    n=$(jq_int '[.runs[]?.results[]?] | length' "$file")
    if [ "$n" -eq 0 ]; then
        echo "<div class=\"section\"><div class=\"section-header\"><h2>$title</h2><span class=\"badge badge-low\">0 secrets</span></div><div class=\"section-body\"><div class=\"empty\">Nenhum secret detectado</div></div></div>" >> "$OUTPUT"
        return 0
    fi
    cat >> "$OUTPUT" << EOT
<div class="section">
<div class="section-header"><h2>$title</h2><span class="badge badge-high">$n secrets</span></div>
<div class="section-body"><table>
<tr><th>Regra</th><th>Arquivo</th><th>Linha</th><th>Nível</th></tr>
EOT
    jq -r "$JQ_ESC"'
      .runs[]?.results[]? |
      "<tr><td>\((.ruleId // "secret")|esc)</td><td><code>\((.locations[0].physicalLocation.artifactLocation.uri // "—")|esc)</code></td><td>\(.locations[0].physicalLocation.region.startLine // "—")</td><td>\((.level // "error")|esc)</td></tr>"' "$file" 2>/dev/null >> "$OUTPUT" || true
    echo "</table></div></div>" >> "$OUTPUT"
}
render_sarif_secrets "$REPORT_DIR/2ms.sarif" "Secrets - 2MS (Checkmarx)"
render_sarif_secrets "$REPORT_DIR/kingfisher.sarif" "Secrets - Kingfisher (com validação)"

# SAST Java - SpotBugs + FindSecBugs (categoria SECURITY)
if [ -s "$REPORT_DIR/spotbugs.xml" ]; then
    N=0; [ -n "$SPOTBUGS_TSV" ] && N=$(printf '%s\n' "$SPOTBUGS_TSV" | grep -c .)
    OTHER=$(bash "$(dirname "$0")/spotbugs-parse.sh" "$REPORT_DIR/spotbugs.xml" | awk -F'\t' '$2!="SECURITY"' | grep -c . || true)
    if [ "$N" -eq 0 ]; then
        echo "<div class=\"section\"><div class=\"section-header\"><h2>SAST - FindSecBugs (Java)</h2><span class=\"badge badge-low\">0 findings</span></div><div class=\"section-body\"><div class=\"empty\">Nenhum achado de segurança no bytecode ($OTHER achados de qualidade em spotbugs.xml)</div></div></div>" >> "$OUTPUT"
    else
        cat >> "$OUTPUT" << EOF
<div class="section">
<div class="section-header"><h2>SAST - FindSecBugs (Java)</h2><span class="badge badge-high">$N findings</span></div>
<div class="section-body"><table>
<tr><th>Severidade</th><th>Tipo</th><th>CWE</th><th>Mensagem</th><th>Arquivo:Linha</th></tr>
EOF
        printf '%s\n' "$SPOTBUGS_TSV" | awk -F'\t' '
          function esc(s) { gsub(/&/, "\\&amp;", s); gsub(/</, "\\&lt;", s); gsub(/>/, "\\&gt;", s); gsub(/"/, "\\&quot;", s); return s }
          NF { printf "<tr><td><span class=\"sev sev-%s\">%s</span></td><td><code>%s</code></td><td>%s</td><td>%s</td><td><code>%s</code></td></tr>\n", $1, $1, esc($3), ($4 != "" ? "CWE-" $4 : "—"), esc(substr($5, 1, 160)), esc($6) }' >> "$OUTPUT"
        echo "</table></div></div>" >> "$OUTPUT"
        [ "$OTHER" -gt 0 ] && echo "<p class=\"section-divider-sub\">+ $OTHER achados de qualidade (não-segurança) do SpotBugs em spotbugs.xml.</p>" >> "$OUTPUT"
    fi
fi

# SCA JavaScript - retire.js
RT_FILE="$REPORT_DIR/retire.json"
if [ -s "$RT_FILE" ]; then
    N=$(jq_int "[$RETIRE_JQ] | length" "$RT_FILE")
    if [ "$N" -eq 0 ]; then
        echo '<div class="section"><div class="section-header"><h2>SCA - retire.js (bibliotecas JavaScript)</h2><span class="badge badge-low">0 vulnerabilidades</span></div><div class="section-body"><div class="empty">Nenhuma biblioteca JavaScript vulnerável conhecida</div></div></div>' >> "$OUTPUT"
    else
        cat >> "$OUTPUT" << EOF
<div class="section">
<div class="section-header"><h2>SCA - retire.js (bibliotecas JavaScript)</h2><span class="badge badge-high">$N vulnerabilidades</span></div>
<div class="section-body"><table>
<tr><th>Severidade</th><th>Componente</th><th>CVE / Resumo</th><th>Arquivo</th></tr>
EOF
        jq -r "$JQ_ESC"'[ '"$RETIRE_JQ"' | {f: $f, c: $c.component, v: ($c.version // ""), s: (.severity // "medium"),
              id: (((.identifiers.CVE // []) + [.identifiers.summary // empty]) | map(tostring) | join(" — "))} ]
          | sort_by({"critical":0,"high":1,"medium":2,"low":3}[.s] // 4) | .[] |
          "<tr><td><span class=\"sev sev-\(.s|esc)\">\(.s|esc)</span></td><td><code>\(.c|esc)@\(.v|esc)</code></td><td>\(.id[0:160]|esc)</td><td><code>\(.f|esc)</code></td></tr>"' "$RT_FILE" 2>/dev/null >> "$OUTPUT" || true
        echo "</table></div></div>" >> "$OUTPUT"
    fi
fi

# ===================== SEÇÃO: DAST =====================
JQ_ESC='def esc: (. // "") | tostring | gsub("&";"&amp;") | gsub("<";"&lt;") | gsub(">";"&gt;") | gsub("\"";"&quot;") | gsub("'\''";"&#39;");'

# Nuclei
NU_FILE="$REPORT_DIR/nuclei.json"
if [ -f "$NU_FILE" ]; then
    N=0
    [ -s "$NU_FILE" ] && N=$(jq_int_lines 'length' "$NU_FILE")
    if [ "$N" -eq 0 ]; then
        echo '<div class="section"><div class="section-header"><h2>DAST - Nuclei</h2><span class="badge badge-low">0 findings</span></div><div class="section-body"><div class="empty">Nenhum template do Nuclei disparou contra o alvo e os endpoints descobertos</div></div></div>' >> "$OUTPUT"
    fi
    if [ "$N" -gt 0 ]; then
        cat >> "$OUTPUT" << EOF
<div class="section">
<div class="section-header"><h2>DAST - Nuclei</h2><span class="badge badge-high">$N findings</span></div>
<div class="section-body"><table>
<tr><th>Severidade</th><th>Template</th><th>Nome</th><th>URL</th></tr>
EOF
        jq -s -r "$JQ_ESC"'
          sort_by({"critical":0,"high":1,"medium":2,"low":3,"info":4}[.info.severity] // 5) | .[] |
          "<tr><td><span class=\"sev sev-\(.info.severity|esc)\">\(.info.severity|esc)</span></td><td><code>\(."template-id"|esc)</code></td><td>\(.info.name|esc)</td><td><code>\((."matched-at" // .host)|esc)</code></td></tr>"' "$NU_FILE" 2>/dev/null >> "$OUTPUT" || true
        echo "</table></div></div>" >> "$OUTPUT"
    fi
fi

# OWASP ZAP - baseline (zap.json) e API scan (zap-api.json) tem o mesmo formato
render_zap() {
    local file="$1" title="$2" empty_msg="$3" n
    [ -s "$file" ] || return 0
    n=$(jq_int '[.site[]?.alerts[]?] | length' "$file")
    if [ "$n" -eq 0 ]; then
        echo "<div class=\"section\"><div class=\"section-header\"><h2>$title</h2><span class=\"badge badge-low\">0 alertas</span></div><div class=\"section-body\"><div class=\"empty\">$empty_msg</div></div></div>" >> "$OUTPUT"
        return 0
    fi
    cat >> "$OUTPUT" << EOT
<div class="section">
<div class="section-header"><h2>$title</h2><span class="badge badge-medium">$n alertas</span></div>
<div class="section-body"><table>
<tr><th>Risco</th><th>Alerta</th><th>CWE</th><th>Ocorrências</th><th>Exemplo de URL</th></tr>
EOT
    jq -r "$JQ_ESC"'
      [.site[]?.alerts[]?] | sort_by(-((.riskcode|tostring)|tonumber? // 0)) | .[] |
      ({"3":"HIGH","2":"MEDIUM","1":"LOW","0":"INFO"}[(.riskcode|tostring)] // "INFO") as $s |
      "<tr><td><span class=\"sev sev-\($s)\">\($s)</span></td><td>\(.name // .alert|esc)</td><td>\(if ((.cweid // "-1")|tostring) != "-1" then "CWE-\(.cweid)" else "—" end)</td><td>\(.count // (.instances|length))</td><td><code>\((.instances[0].uri // "—")|esc)</code></td></tr>"' "$file" 2>/dev/null >> "$OUTPUT" || true
    echo "</table></div></div>" >> "$OUTPUT"
}
render_zap "$REPORT_DIR/zap.json" "DAST - OWASP ZAP (baseline)" "ZAP baseline não gerou alertas"
render_zap "$REPORT_DIR/zap-api.json" "DAST - OWASP ZAP API scan (OpenAPI)" "ZAP API scan não gerou alertas para os endpoints da especificação"

# Feroxbuster (content discovery com wordlist) - inventario, nao vulnerabilidade
FX_FILE="$REPORT_DIR/feroxbuster.json"
if [ -s "$FX_FILE" ]; then
    N=$(jq_int_lines '[.[] | select(.type=="response")] | length' "$FX_FILE")
    cat >> "$OUTPUT" << EOF
<div class="section">
<div class="section-header"><h2>DAST - Endpoints descobertos (Feroxbuster + wordlist)</h2><span class="badge badge-info">$N endpoints</span></div>
<div class="section-body">
EOF
    if [ "$N" -gt 0 ]; then
        echo "<table><tr><th>Status</th><th>Método</th><th>URL</th><th>Tamanho</th></tr>" >> "$OUTPUT"
        jq -s -r "$JQ_ESC"'
          [.[] | select(.type=="response")] | sort_by(.status) | .[0:300][] |
          "<tr><td>\(.status)</td><td>\(.method|esc)</td><td><code>\(.url|esc)</code></td><td>\(.content_length // "—")</td></tr>"' "$FX_FILE" 2>/dev/null >> "$OUTPUT" || true
        echo "</table>" >> "$OUTPUT"
        [ "$N" -gt 300 ] && echo "<p class=\"section-divider-sub\">Mostrando 300 de $N — lista completa em feroxbuster.json.</p>" >> "$OUTPUT"
    else
        echo '<div class="empty">Nenhum endpoint encontrado com a wordlist informada</div>' >> "$OUTPUT"
    fi
    echo "</div></div>" >> "$OUTPUT"
fi

# ===================== FIM DA ABA "VISÃO GERAL" / ABA OWASP TOP 10 =====================
echo '</div>' >> "$OUTPUT"
{
    echo '<div class="tab-panel" id="tab-owasp" role="tabpanel">'
    echo '<h2 class="section-divider">OWASP Top 10:2021</h2>'
    cat "$OWASP_HTML"
    echo '</div>'
} >> "$OUTPUT"
rm -f "$OWASP_HTML"
{
    echo '<div class="tab-panel" id="tab-laravel" role="tabpanel">'
    cat "$LARAVEL_HTML"
    echo '</div>'
} >> "$OUTPUT"
rm -f "$LARAVEL_HTML"

cat >> "$OUTPUT" << 'EOF'
<script>
(function () {
  var btns = document.querySelectorAll('.tab-btn');
  function show(id) {
    btns.forEach(function (b) { b.classList.toggle('active', b.getAttribute('data-tab') === id); });
    document.querySelectorAll('.tab-panel').forEach(function (p) { p.classList.toggle('active', p.id === id); });
  }
  btns.forEach(function (b) {
    b.addEventListener('click', function () {
      var id = b.getAttribute('data-tab');
      show(id);
      try { history.replaceState(null, '', '#' + id); } catch (e) {}
    });
  });
  // Links dos cards (#owasp-A03) e da URL (#tab-owasp) abrem a aba certa
  function fromHash() {
    var h = location.hash.slice(1);
    if (!h) return;
    if (h.indexOf('owasp-') === 0) { show('tab-owasp'); var el = document.getElementById(h); if (el) el.scrollIntoView(); }
    else if (h === 'laravel') show('tab-laravel');
    else if (document.getElementById(h) && h.indexOf('tab-') === 0) show(h);
  }
  window.addEventListener('hashchange', fromHash);
  // PDF: abre as secoes recolhidas (P3/P4/baseline) antes de imprimir
  window.addEventListener('beforeprint', function () {
    document.querySelectorAll('details').forEach(function (d) { d.open = true; });
  });
  fromHash();
})();
</script>
EOF

# ===================== RODAPÉ =====================
cat >> "$OUTPUT" << EOF
<div class="footer">
Gerado automaticamente pelo SecOps Orchestrator em $SCAN_DATE — alvo: $TARGET_NAME.<br>
Este relatório é confidencial e deve ser tratado conforme a política de segurança da informação da empresa.<br>
Todos os direitos reservados a Carlos Eduardo (<a href="https://github.com/Cadush" style="color:inherit;">https://github.com/Cadush</a>).
</div>
</div>
</body>
</html>
EOF

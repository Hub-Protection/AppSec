#!/bin/bash
# === Gera report-ai.html a partir de ai-triage.json ===
# Uso: bash scripts/report-ai-html.sh <report_dir> [<dir_saida>]
# Todo texto vindo da IA/código é escapado (jq esc) antes de entrar no HTML.

set -uo pipefail
R="${1:?Uso: $0 <report_dir> [dir_saida]}"; R="${R%/}"
OUTDIR="${2:-$R}"
TRIAGE="$OUTDIR/ai-triage.json"
OUT="$OUTDIR/report-ai.html"
[ -s "$TRIAGE" ] || { echo "[ERRO] $TRIAGE não encontrado" >&2; exit 1; }

esc() { printf '%s' "$1" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g'; }
TARGET=$(esc "$(jq -r '.target // "N/D"' "$R/meta.json" 2>/dev/null || echo N/D)")
SCAN_DATE=$(basename "$R" | sed 's/^\([0-9]\{4\}\)\([0-9]\{2\}\)\([0-9]\{2\}\)_\([0-9]\{2\}\)\([0-9]\{2\}\)\([0-9]\{2\}\).*/\1-\2-\3 \4:\5:\6/')
GEN=$(date '+%Y-%m-%d %H:%M')
CTX=$(esc "$(jq -r '.context // "—"' "$OUTDIR/ai/meta.json" 2>/dev/null || echo —)")
FAILED=$(jq -r '.batches_failed // 0' "$OUTDIR/ai/meta.json" 2>/dev/null || echo 0)
MAXN=$(jq -r '.max // 40' "$OUTDIR/ai/meta.json" 2>/dev/null || echo 40)
cnt() { jq --arg v "$1" '[.[] | select(.veredito==$v)] | length' "$TRIAGE"; }
N_TOT=$(jq 'length' "$TRIAGE"); N_V=$(cnt VERDADEIRO); N_FP=$(cnt FALSO_POSITIVO); N_R=$(cnt REVISAR); N_S=$(cnt SEM_RESPOSTA)
N_BASE=$(grep -c . "$OUTDIR/ai-baseline-candidates.txt" 2>/dev/null || echo 0)
REPORT_LINK=""; [ -f "$R/report.html" ] && [ "$OUTDIR" = "$R" ] && REPORT_LINK='<a class="btn" href="report.html">← Relatório completo</a>'

JQ_ESC='def esc: (. // "") | tostring | gsub("&";"&amp;") | gsub("<";"&lt;") | gsub(">";"&gt;") | gsub("\"";"&quot;") | gsub("'\''";"&#39;");
        def rank: {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}[(. // "INFO") | ascii_upcase] // 5;
        def sevtag: ((.severidade_real // ((.sev_ferramenta // "INFO") | split(" ")[0]) // "INFO") | ascii_upcase | if .=="ERROR" then "HIGH" elif .=="WARNING" then "MEDIUM" else . end);'

rows() {  # $1 = veredito
  jq -r --arg v "$1" "$JQ_ESC"'
    [.[] | select(.veredito==$v)] | sort_by(sevtag | rank) | .[] |
    "<tr><td><span class=\"sev sev-\(sevtag)\">\(sevtag)</span><div class=\"muted\">\(.id|esc) · conf. \((.confianca // "—")|esc)</div></td>" +
    "<td>\(.achado|esc)<div class=\"muted\">\(.ferramenta|esc)\(if (.cwe // "") != "" then " · CWE-" + (.cwe|esc) else "" end)</div></td>" +
    "<td><code>\(.local|esc)</code></td>" +
    "<td>\(.justificativa|esc)" +
      (if (.origem_do_dado // "") != "" then "<div class=\"muted\">Origem: <code>\(.origem_do_dado|esc)</code></div>" else "" end) +
      (if .defesa_encontrada then "<div class=\"muted\">Defesa: <code>\(.defesa_encontrada|esc)</code></div>" else "" end) +
      (if (.agrupar_com // []) | length > 0 then "<div class=\"muted\">Mesmo problema que: \((.agrupar_com | join(", "))|esc)</div>" else "" end) +
    "</td><td>\((.alcancavel_por // "—")|esc)</td>" +
    "<td>\(if .correcao then "<pre>\(.correcao|esc)</pre>" else "—" end)</td></tr>"' "$TRIAGE"
}

section() {  # $1 veredito  $2 titulo  $3 badge  $4 n  $5 open|""  $6 descricao
  [ "$4" -gt 0 ] || return 0
  echo "<details class=\"section\" $5><summary class=\"section-header\"><h2>$2</h2><span class=\"badge $3\">$4</span></summary>"
  echo "<p class=\"desc\">$6</p>"
  echo "<div class=\"section-body\"><table><tr><th>Severidade real</th><th>Achado</th><th>Local</th><th>Análise</th><th>Alcançável por</th><th>Correção sugerida</th></tr>"
  rows "$1"
  echo "</table></div></details>"
}

{
cat << 'EOF'
<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Revisão por IA</title>
<style>
:root { --page:#0a0a0b; --surface:#161617; --surface-raised:#1e1e20; --ink:#fff; --ink-secondary:#c3c2b7; --ink-muted:#898781;
  --border:rgba(255,255,255,0.10); --gridline:#2c2c2a; --navy:#16293f; --navy-dark:#0a1420;
  --critical:#e05a5a; --high:#ec835a; --medium:#fab219; --low:#2ecc71; --info:#3987e5; }
* { margin:0; padding:0; box-sizing:border-box; }
body { font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',system-ui,sans-serif; background:var(--page); color:var(--ink); line-height:1.6; }
.container { max-width:1240px; margin:0 auto; padding:0 20px 30px; }
.banner { background:linear-gradient(135deg,var(--navy),var(--navy-dark)); padding:28px 24px; margin:0 -20px 24px; border-bottom:1px solid var(--border); }
.banner-inner { max-width:1200px; margin:0 auto; display:flex; justify-content:space-between; align-items:flex-end; gap:16px; flex-wrap:wrap; }
.banner h1 { font-size:1.5em; font-weight:600; }
.tag { display:inline-block; font-size:0.7em; letter-spacing:0.08em; background:rgba(255,255,255,0.12); padding:3px 10px; border-radius:4px; margin-bottom:8px; }
.meta { color:rgba(255,255,255,0.72); font-size:0.9em; margin-top:6px; }
.meta span { margin-right:18px; }
.btn { display:inline-block; padding:9px 18px; background:rgba(255,255,255,0.10); color:#fff; border:1px solid rgba(255,255,255,0.30); border-radius:6px; font-size:0.85em; text-decoration:none; cursor:pointer; }
.note { background:var(--surface); border:1px solid var(--border); border-left:4px solid var(--info); border-radius:8px; padding:14px 18px; margin-bottom:20px; color:var(--ink-secondary); font-size:0.9em; }
.warn { border-left-color:var(--medium); }
.kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; margin-bottom:24px; }
.kpi { background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:16px; }
.kpi .v { display:block; font-size:1.9em; font-weight:700; font-variant-numeric:tabular-nums; }
.kpi .l { display:block; color:var(--ink-muted); font-size:0.78em; text-transform:uppercase; letter-spacing:0.04em; }
.kpi.v-true .v { color:var(--critical); } .kpi.v-rev .v { color:var(--medium); } .kpi.v-fp .v { color:var(--low); }
.section { background:var(--surface); border:1px solid var(--border); border-radius:10px; margin-bottom:18px; overflow:hidden; }
.section-header { padding:14px 20px; background:var(--surface-raised); border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; cursor:pointer; list-style:none; }
.section-header::-webkit-details-marker { display:none; }
.section-header h2 { font-size:1.05em; font-weight:600; }
details > summary h2::before { content:"▸ "; color:var(--ink-muted); } details[open] > summary h2::before { content:"▾ "; }
.desc { color:var(--ink-muted); font-size:0.86em; padding:10px 20px 0; }
.badge { padding:3px 10px; border-radius:12px; font-size:0.8em; font-weight:700; }
.b-crit { background:rgba(224,90,90,0.18); color:var(--critical); } .b-med { background:rgba(250,178,25,0.2); color:var(--medium); }
.b-low { background:rgba(46,204,113,0.16); color:var(--low); } .b-info { background:rgba(57,135,229,0.2); color:var(--info); }
.section-body { overflow-x:auto; }
table { width:100%; border-collapse:collapse; }
th { background:var(--surface-raised); padding:10px 14px; text-align:left; font-size:0.78em; color:var(--ink-muted); text-transform:uppercase; letter-spacing:0.03em; }
td { padding:10px 14px; border-top:1px solid var(--gridline); font-size:0.88em; vertical-align:top; word-break:break-word; }
.sev { padding:2px 8px; border-radius:4px; font-size:0.78em; font-weight:700; white-space:nowrap; }
.sev-CRITICAL { background:rgba(224,90,90,0.18); color:var(--critical); } .sev-HIGH { background:rgba(236,131,90,0.18); color:var(--high); }
.sev-MEDIUM { background:rgba(250,178,25,0.2); color:var(--medium); } .sev-LOW { background:rgba(46,204,113,0.16); color:var(--low); }
.sev-INFO { background:rgba(57,135,229,0.2); color:var(--info); }
.muted { color:var(--ink-muted); font-size:0.85em; margin-top:3px; }
code { background:var(--surface-raised); padding:1px 6px; border-radius:4px; font-size:0.85em; color:var(--ink-secondary); }
pre { background:var(--page); border:1px solid var(--border); border-radius:6px; padding:8px 10px; font-size:0.8em; white-space:pre-wrap; color:var(--ink-secondary); max-width:420px; }
.footer { text-align:center; color:var(--ink-muted); margin-top:30px; padding-top:20px; border-top:1px solid var(--border); font-size:0.85em; }
@media print {
  :root { --page:#fff; --surface:#fff; --surface-raised:#f5f5f4; --ink:#0b0b0b; --ink-secondary:#52514e; --ink-muted:#6b6a66; --border:rgba(11,11,11,0.12); --gridline:#e1e0d9; }
  .btn { display:none; } .banner { -webkit-print-color-adjust:exact; print-color-adjust:exact; }
}
</style>
</head>
<body>
<div class="container">
EOF

cat << EOF
<div class="banner"><div class="banner-inner">
<div><span class="tag">CONFIDENCIAL · REVISÃO POR IA</span>
<h1>Triagem de Achados — Revisor AppSec (Claude)</h1>
<div class="meta"><span><strong>Alvo:</strong> $TARGET</span><span><strong>Scan:</strong> $SCAN_DATE</span><span><strong>Revisão:</strong> $GEN</span></div></div>
<div>$REPORT_LINK <button class="btn" onclick="window.print()">Exportar PDF</button></div>
</div></div>

<div class="note">A IA leu o código de cada achado de SAST, IaC e Laravel, rastreou a origem do dado e classificou em
<strong>verdadeiro</strong>, <strong>falso positivo</strong> ou <strong>revisar</strong>, sempre citando arquivo:linha. É apoio à
triagem, não substitui revisão humana: confirme os verdadeiros antes de abrir ticket e os falsos positivos antes de
colocá-los na baseline. Secrets, SCA e DAST não passam por aqui (secrets = rotacionar; SCA = atualizar; DAST = comportamento já observado).
Contexto usado: <code>$CTX</code> · até $MAXN achados por scan (<code>AI_MAX</code>).</div>
EOF

[ "${FAILED:-0}" -gt 0 ] && echo "<div class=\"note warn\"><strong>Atenção:</strong> $FAILED lote(s) da revisão falharam (sem resposta válida da IA). Esses achados aparecem como \"sem resposta\" — veja <code>ai/batch-*.out</code> e <code>ai/batch-*.err</code>.</div>"

cat << EOF
<div class="kpis">
<div class="kpi"><span class="v">$N_TOT</span><span class="l">achados revisados</span></div>
<div class="kpi v-true"><span class="v">$N_V</span><span class="l">verdadeiros</span></div>
<div class="kpi v-rev"><span class="v">$N_R</span><span class="l">revisar (humano)</span></div>
<div class="kpi v-fp"><span class="v">$N_FP</span><span class="l">falsos positivos</span></div>
<div class="kpi"><span class="v">$N_BASE</span><span class="l">candidatos à baseline (FP conf. alta)</span></div>
</div>
EOF

section VERDADEIRO     "Vulnerabilidades confirmadas" b-crit "$N_V"  open "Caminho de entrada não confiável até o sink sem defesa efetiva. Prioridade de correção pela severidade real."
section REVISAR        "Precisam de revisão humana"   b-med  "$N_R"  open "A IA não conseguiu concluir só com o código deste repositório — a coluna Análise diz o que falta verificar."
section FALSO_POSITIVO "Falsos positivos"             b-low  "$N_FP" ""   "Valor constante/gerado pelo sistema, defesa efetiva comprovada ou código inalcançável. Os de confiança ALTA estão em ai-baseline-candidates.json, já no formato da baseline (revise antes de copiar para config/baselines/)."
section SEM_RESPOSTA   "Sem resposta da IA"           b-info "$N_S"  ""   "Lote falhou ou a IA não devolveu veredito para estes achados."
[ "$N_TOT" -eq 0 ] && echo '<div class="note">Nenhum achado de SAST, IaC ou Laravel neste scan — nada para revisar.</div>'

cat << EOF
<div class="footer">Gerado pelo SecOps Orchestrator — revisão por IA (Claude Code, skill appsec-reviewer) em $GEN — alvo: $TARGET.<br>
Relatório confidencial; trate conforme a política de segurança da informação da empresa.</div>
</div>
</body>
</html>
EOF
} > "$OUT"

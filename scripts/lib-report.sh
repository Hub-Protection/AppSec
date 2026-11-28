#!/bin/bash
# === Funcoes compartilhadas entre report-html.sh e laravel-tab.sh ===
# Uso: source "$SCRIPT_DIR/lib-report.sh"; triage_prepare <report_dir>
#
#   triage_prepare     gera sca-correlated.json e semgrep-dedup.json (entradas do
#                      triage.sh), roda o triage.sh e prepara o mapa de vereditos
#                      da revisao por IA (ai-triage.json) por fingerprint.
#   render_triage      imprime uma tabela de grupos triados (score/prioridade).
#
# Variaveis preenchidas: TRIAGE (caminho do triage.json, vazio se falhou),
# AI_MAP (arquivo {fingerprint: veredito}).

LIB_REPORT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

JQ_ESC='def esc: (. // "") | tostring | gsub("&";"&amp;") | gsub("<";"&lt;") | gsub(">";"&gt;") | gsub("\"";"&quot;") | gsub("'\''";"&#39;");'

# ---------------------------------------------------------------------------
# CORRELACAO SCA: TRIVY + GRYPE + OSV-SCANNER
# As tres ferramentas reportam a MESMA CVE para o mesmo pacote (bases
# sobrepostas). Agrupa por (pacote, CVE canonico) e lista quem confirmou.
# ---------------------------------------------------------------------------
build_sca_correlation() {
    local R="$1" out="$1/sca-correlated.json" work parts=()
    work=$(mktemp -d)

    [ -s "$R/trivy-fs.json" ] && jq '[.Results[]?.Vulnerabilities[]? | {
          tool:"trivy", pkg:.PkgName, primary_id:.VulnerabilityID,
          aliases:[.VulnerabilityID], severity:.Severity, fix:(.FixedVersion // null) }]' \
        "$R/trivy-fs.json" > "$work/trivy.json" 2>/dev/null && parts+=("$work/trivy.json")

    [ -s "$R/grype.json" ] && jq '[.matches[]? | {
          tool:"grype", pkg:.artifact.name, primary_id:.vulnerability.id,
          aliases:([.vulnerability.id] + [.relatedVulnerabilities[]?.id]),
          severity:(.vulnerability.severity | ascii_upcase), fix:(.vulnerability.fix.versions[0] // null) }]' \
        "$R/grype.json" > "$work/grype.json" 2>/dev/null && parts+=("$work/grype.json")

    [ -s "$R/osv-scanner.json" ] && jq 'def bucket(score):
          (score|tonumber?) as $n
          | if $n==null then "-" elif $n>=9 then "CRITICAL" elif $n>=7 then "HIGH" elif $n>=4 then "MEDIUM" else "LOW" end;
        [.results[]?.packages[]? | . as $p | ($p.groups // []) as $groups
          | $p.vulnerabilities[]? | . as $v
          | ([$groups[] | select(.ids? // [] | index($v.id)) | .max_severity] | first) as $sev
          | { tool:"osv-scanner", pkg:$p.package.name, primary_id:$v.id,
              aliases:($v.aliases // []), severity: bucket($sev), fix: null } ]' \
        "$R/osv-scanner.json" > "$work/osv.json" 2>/dev/null && parts+=("$work/osv.json")

    if [ "${#parts[@]}" -eq 0 ]; then
        echo '[]' > "$out"
    else
        jq -s '
          add
          | map(. + {canonical: ((.aliases // [] | map(select(test("^CVE-")))) [0] // .primary_id)})
          | group_by([(.pkg // "" | ascii_downcase), .canonical])
          | map({ pkg: .[0].pkg, id: .[0].canonical, tools: (map(.tool) | unique),
                  severity: (["CRITICAL","HIGH","MEDIUM","LOW","UNKNOWN","-"] as $o | (map(.severity // "-") | sort_by($o | index(.)))[0]),
                  fix: (map(.fix) | map(select(. != null)) | .[0] // "-") })
          | sort_by(.severity as $s | ["CRITICAL","HIGH","MEDIUM","LOW","UNKNOWN","-"] | index($s))
        ' "${parts[@]}" > "$out" 2>/dev/null || echo '[]' > "$out"
    fi
    rm -rf "$work"
}

# ---------------------------------------------------------------------------
# DEDUPLICACAO SEMGREP: regras diferentes disparam na MESMA linha para o mesmo
# bug. Agrupa por arquivo:linha e traz confidence/CWE/OWASP.
# ---------------------------------------------------------------------------
build_semgrep_dedup() {
    local R="$1" out="$1/semgrep-dedup.json"
    if [ -s "$R/semgrep.json" ]; then
        jq '
          [.results[]? | {
            path, line: .start.line, severity: .extra.severity,
            check_id: (.check_id | split(".")[-1]),
            message: .extra.message,
            confidence: (.extra.metadata.confidence // "-"),
            cwe: ((.extra.metadata.cwe // []) | if type=="array" then (.[0] // "-") else . end),
            owasp: ((.extra.metadata.owasp // []) | if type=="array" then (.[0] // "-") else . end)
          }]
          | group_by([.path, .line])
          | map({ path: .[0].path, line: .[0].line,
                  severity: (["ERROR","WARNING","INFO"] as $o | (map(.severity) | sort_by($o | index(.)))[0]),
                  rules: (map(.check_id) | unique), confidences: (map(.confidence) | unique),
                  cwe: .[0].cwe, owasp: .[0].owasp, message: .[0].message })
          | sort_by(.severity as $s | ["ERROR","WARNING","INFO"] | index($s))
        ' "$R/semgrep.json" > "$out" 2>/dev/null || echo '[]' > "$out"
    else
        echo '[]' > "$out"
    fi
}

# ---------------------------------------------------------------------------
# TRIAGEM (score, superficie, agrupamento, baseline) - scripts/triage.sh
# ---------------------------------------------------------------------------
TRIAGE=""
AI_MAP=""
triage_prepare() {
    local R="$1"
    build_sca_correlation "$R"
    build_semgrep_dedup "$R"
    TRIAGE="$R/triage.json"
    if ! bash "$LIB_REPORT_DIR/triage.sh" "$R"; then
        echo "  [AVISO] triagem falhou — relatório sairá sem score/prioridade" >&2
        rm -f "$TRIAGE"; TRIAGE=""
    fi
    # Vereditos da revisao por IA, por fingerprint do grupo triado
    AI_MAP="$R/.ai-map.json"
    if [ -s "$R/ai-triage.json" ]; then
        jq '[.[] | select((.fingerprint // "") != "")
             | {key: .fingerprint, value: {v: .veredito, c: (.confianca // ""), j: (.justificativa // "")}}] | from_entries' \
            "$R/ai-triage.json" > "$AI_MAP" 2>/dev/null || echo '{}' > "$AI_MAP"
    else
        echo '{}' > "$AI_MAP"
    fi
}

# Usa a triagem ja calculada (triage_prepare rodou antes, no report-html.sh)
triage_load() {
    local R="$1"
    TRIAGE=""; [ -s "$R/triage.json" ] && TRIAGE="$R/triage.json"
    AI_MAP="$R/.ai-map.json"; [ -s "$AI_MAP" ] || { AI_MAP=$(mktemp); echo '{}' > "$AI_MAP"; }
}

TRIAGE_HEAD='<tr><th>Score</th><th>Prior.</th><th>Superfície</th><th>Achado</th><th>Local</th><th>Detectado por</th><th>Correção</th></tr>'
TRIAGE_ROW_JQ="$JQ_ESC"'
def aitag:
  ($AI[0][.fingerprint] // null) as $a
  | if $a == null then ""
    else "<div class=\"ai ai-\($a.v | esc)\" title=\"\($a.j | .[0:400] | esc)\">IA: \($a.v | gsub("_"; " ") | esc)\(if $a.c != "" then " (" + ($a.c | esc) + ")" else "" end)</div>" end;
def prow:
  "<tr><td><span class=\"score score-\(.priority)\">\(.score)</span></td>"
  + "<td><span class=\"prio prio-\(.priority)\">\(.priority)</span></td>"
  + "<td class=\"surf\">\(.surface_label | esc)</td>"
  + "<td>\(.title | esc)"
  + (if (.detail // "") != "" then "<div class=\"muted\">\(.detail | .[0:320] | esc)</div>" else "" end)
  + (if .suppressed then "<div class=\"muted\">Baseline: \((.suppressed_reason // "sem motivo") | esc)</div>" else "" end)
  + aitag
  + "<div class=\"fp\" title=\"fingerprint para a baseline\">\(.fingerprint | esc)</div></td>"
  + "<td><code>\((if .kind == "dep" then ((.pkg // "?") + " · " + (.cve // "")) else .file end) | esc)</code>"
  + (if .count > 1 then "<div class=\"muted\">\(.count) ocorrências"
       + (if (.lines | length) > 0 then " — linhas " + (.lines | join(", ")) + (if .count > (.lines | length) then ", …" else "" end) else "" end) + "</div>"
     elif (.lines | length) > 0 and .kind != "dep" then "<div class=\"muted\">linha \(.lines[0])</div>" else "" end)
  + "</td><td>\(.tools | join(", ") | esc)</td><td>\((.remediation // "") | .[0:220] | esc)</td></tr>";
def lv: (.tools | any(IN("laravel-static","laravel-probe","composer-audit","enlightn","ward","stackshield","larastan"))) or (.rule | test("laravel-"));'

# render_triage <saida.html> <filtro jq sobre um grupo> <titulo> <badge> [open]
# P1/P2 abertos, P3/P4/baseline recolhidos (<details>).
render_triage() {
    local out="$1" filter="$2" title="$3" badge="$4" open="${5:-}" rows n
    [ -n "$TRIAGE" ] && [ -s "$TRIAGE" ] || return 0
    rows=$(jq -r --slurpfile AI "$AI_MAP" "$TRIAGE_ROW_JQ"' .groups[] | select('"$filter"') | prow' "$TRIAGE" 2>/dev/null)
    n=$(printf '%s' "$rows" | grep -c '<tr>' || true)
    [ "$n" -gt 0 ] || return 0
    {
        echo "<details class=\"section tri\" $open><summary class=\"section-header\"><h2>$title</h2><span class=\"badge $badge\">$n</span></summary>"
        echo "<div class=\"section-body\"><table>$TRIAGE_HEAD"
        printf '%s\n' "$rows"
        echo "</table></div></details>"
    } >> "$out"
}

# CSS das tabelas de triagem (score, prioridade, fingerprint, veredito da IA)
TRIAGE_CSS='
details.tri > summary { cursor: pointer; list-style: none; }
details.tri > summary::-webkit-details-marker { display: none; }
details.tri > summary h2::before { content: "▸ "; color: var(--ink-muted); }
details.tri[open] > summary h2::before { content: "▾ "; }
.score { display: inline-block; min-width: 34px; text-align: center; font-weight: 700; padding: 2px 6px; border-radius: 4px; }
.score-P1 { background: rgba(224,90,90,0.18); color: var(--status-critical); }
.score-P2 { background: rgba(236,131,90,0.18); color: var(--status-high); }
.score-P3 { background: rgba(250,178,25,0.20); color: var(--status-medium); }
.score-P4 { background: rgba(57,135,229,0.14); color: var(--ink-muted); }
.prio { font-weight: 700; font-size: 0.85em; }
.prio-P1 { color: var(--status-critical); } .prio-P2 { color: var(--status-high); }
.prio-P3 { color: var(--status-medium); } .prio-P4 { color: var(--ink-muted); }
.surf { color: var(--ink-secondary); font-size: 0.85em; white-space: nowrap; }
.muted { color: var(--ink-muted); font-size: 0.85em; margin-top: 3px; }
.fp { color: var(--ink-muted); font-size: 0.72em; font-family: ui-monospace, Consolas, monospace; margin-top: 4px; opacity: 0.7; word-break: break-all; }
.ai { display: inline-block; font-size: 0.75em; font-weight: 700; padding: 1px 8px; border-radius: 10px; margin-top: 5px; cursor: help; }
.ai-VERDADEIRO { background: rgba(224,90,90,0.18); color: var(--status-critical); }
.ai-FALSO_POSITIVO { background: rgba(46,204,113,0.16); color: var(--status-low); }
.ai-REVISAR, .ai-SEM_RESPOSTA { background: rgba(250,178,25,0.20); color: var(--status-medium); }
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 20px; }
.kpi { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 14px 16px; }
.kpi .v { display: block; font-size: 1.8em; font-weight: 700; }
.kpi .l { display: block; font-size: 0.82em; color: var(--ink-muted); }
.note { background: var(--surface); border: 1px solid var(--border); border-left: 4px solid var(--status-info); border-radius: 8px; padding: 14px 18px; margin-bottom: 18px; color: var(--ink-secondary); font-size: 0.92em; }
.note ul { margin: 6px 0 6px 20px; }
.res-exposed { color: var(--status-critical); font-weight: 700; }
.res-ok { color: var(--status-low); }
.res-na { color: var(--status-medium); }
@media print { details.tri > summary h2::before { content: ""; } }
'

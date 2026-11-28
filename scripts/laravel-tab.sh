#!/bin/bash
# === Aba "Laravel — Falhas e Exposições" do relatorio ===
# Uso: bash scripts/laravel-tab.sh <report_dir> <saida.html>
#      (imprime no stdout o numero da aba: grupos Laravel P1+P2+P3 ativos)
#
# Fontes: triage.json (grupos com score - gerado pelo report-html.sh antes),
# laravel-meta.json, laravel-probe.json (evidencia do probe), laravel-findings.json,
# ward*.txt, composer-audit*.json, tool-status.json.

set -uo pipefail
R="${1:?Uso: $0 <report_dir> <saida.html>}"
OUT="${2:?Uso: $0 <report_dir> <saida.html>}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/lib-report.sh"
triage_load "$R"

num() { case "$1" in ''|*[!0-9]*) echo 0 ;; *) echo "$1" ;; esac; }
html_escape() { printf '%s' "$1" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g'; }
jqn() { num "$(jq -r "$1" "$2" 2>/dev/null)"; }

META="$R/laravel-meta.json"
PROBE="$R/laravel-probe.json"
FINDINGS="$R/laravel-findings.json"
STATUS="$R/tool-status.json"

LV_DETECTED=false; LV_PROBE_ONLY=false
if [ -s "$META" ]; then
    jq -e '.detected' "$META" >/dev/null 2>&1 && LV_DETECTED=true
    jq -e '.probe_only' "$META" >/dev/null 2>&1 && LV_PROBE_ONLY=true
fi

LV_P1=0; LV_P2=0; LV_P3=0; LV_P4=0; LV_SUP=0
if [ -n "$TRIAGE" ]; then
    LV_COUNTS=$(jq -r --slurpfile AI "$AI_MAP" "$TRIAGE_ROW_JQ"' [.groups[] | select(lv)] as $g
        | [("P1","P2","P3","P4") as $p | $g | map(select((.suppressed | not) and .priority == $p)) | length]
          + [$g | map(select(.suppressed)) | length] | @tsv' "$TRIAGE" 2>/dev/null)
    [ -n "$LV_COUNTS" ] && read -r LV_P1 LV_P2 LV_P3 LV_P4 LV_SUP <<< "$LV_COUNTS"
fi
LV_EXPOSED=0; LV_PROBES=0; LV_URLS=0
if [ -s "$PROBE" ]; then
    LV_EXPOSED=$(jqn '[.[] | select(.exposed)] | length' "$PROBE")
    LV_PROBES=$(jqn 'length' "$PROBE")
    LV_URLS=$(jqn '[.[].url] | unique | length' "$PROBE")
fi

{
cat << 'EOF'
<h2 class="section-divider" style="margin-top:0">Laravel — Falhas e Exposições</h2>
<p class="section-divider-sub">Rotas, templates, painéis e arquivos que ficam públicos quando a aplicação sobe, configuração insegura e dependências PHP vulneráveis. Ferramentas: checagens próprias de exposição/configuração, probe HTTP (hom/prod), Composer Audit, Enlightn Security Checker, Ward, regras Semgrep <code>laravel-*</code>; Larastan e StackShield opcionais. Os achados têm o mesmo score/prioridade da Visão geral.</p>
EOF

if [ ! -s "$META" ]; then
    echo '<div class="note">As checagens Laravel não foram executadas nesta varredura. Rode <code>make scan REPO=&lt;path&gt;</code> ou <code>make laravel-check REPO=&lt;path&gt; [URL="&lt;hom&gt; &lt;prod&gt;"]</code>.</div>'
elif ! $LV_DETECTED && ! $LV_PROBE_ONLY && [ "$LV_PROBES" -eq 0 ]; then
    echo '<div class="note">O alvo não é um projeto Laravel (nenhum <code>artisan</code> com <code>laravel/framework</code> encontrado) — nenhuma checagem de código aplicável.</div>'
else
    if $LV_DETECTED; then
        roots=$(html_escape "$(jq -r '.roots | join(", ")' "$META")"); fw=$(html_escape "$(jq -r '.framework // ""' "$META")")
        echo "<div class=\"note\">Projeto(s) Laravel em <code>$roots</code>$( [ -n "$fw" ] && echo " (laravel/framework <code>$fw</code>)" ).</div>"
    fi

    cat << EOF
<div class="kpis">
<div class="kpi"><span class="v" style="color:var(--status-critical)">$LV_P1</span><span class="l">P1 — corrigir agora</span></div>
<div class="kpi"><span class="v" style="color:var(--status-high)">$LV_P2</span><span class="l">P2 — próximo ciclo</span></div>
<div class="kpi"><span class="v" style="color:var(--status-medium)">$LV_P3</span><span class="l">P3 — backlog</span></div>
<div class="kpi"><span class="v" style="color:var(--ink-muted)">$LV_P4</span><span class="l">P4 — baixa / ruído</span></div>
<div class="kpi"><span class="v">$LV_EXPOSED<span style="font-size:0.5em;color:var(--ink-muted)"> / $LV_PROBES</span></span><span class="l">Exposições confirmadas em ambiente</span></div>
</div>
EOF

    # --- Validacao de exposicao em ambiente (probe HTTP) ---
    if [ "$LV_PROBES" -gt 0 ]; then
        cat << EOF
<div class="section">
<div class="section-header"><h2>Validação de exposição em ambiente</h2><span class="badge $( [ "$LV_EXPOSED" -gt 0 ] && echo badge-critical || echo badge-low )">$LV_EXPOSED exposição(ões) · $LV_URLS URL(s)</span></div>
<div class="note" style="border:none;border-radius:0;margin:0;border-bottom:1px solid var(--border)"><ul>
EOF
        jq -r "$JQ_ESC"'group_by(.url)[] | "<li><code>\(.[0].url|esc)</code> — <strong>\(map(select(.exposed))|length)</strong> exposição(ões) confirmada(s) em \(length) verificações\(if all(.http_code=="000") then " <strong>(sem resposta — inconclusivo, verifique rede/VPN)</strong>" else "" end)</li>"' "$PROBE"
        cat << 'EOF'
</ul><p class="muted">Uma exposição só é confirmada com assinatura no corpo da resposta e resposta diferente de um caminho aleatório (controle de soft-404) — não basta HTTP 200, front SPA devolve 200 para qualquer caminho. Esta tabela é a evidência para fechar ou reabrir BO de exposição.</p></div>
<div class="section-body"><table>
<tr><th>Resultado</th><th>Severidade</th><th>URL testada</th><th>HTTP</th><th>Verificação</th></tr>
EOF
        jq -r "$JQ_ESC"'
          def rank: . as $s | ["CRITICAL","HIGH","MEDIUM","LOW","INFO"] | (index($s) // 5);
          sort_by([(if .exposed then 0 else 1 end), (.severity|rank), .url, .path]) | .[]
          | "<tr><td>\(if .exposed then "<span class=\"res-exposed\">EXPOSTO</span>" elif .http_code=="000" then "<span class=\"res-na\">sem resposta</span>" else "<span class=\"res-ok\">não exposto</span>" end)</td><td>\(if .exposed then "<span class=\"sev sev-\(.severity|esc)\">\(.severity|esc)</span>" else "—" end)</td><td><code>\((.url + .path)|esc)</code></td><td>\(.http_code|esc)</td><td>\(.title|esc)\(if .exposed then "<div class=\"muted\">\(.remediation|esc)</div>" else "" end)</td></tr>"' "$PROBE"
        echo "</table></div></div>"
    else
        cat << 'EOF'
<div class="note"><strong>Exposição em ambiente não validada nesta execução.</strong> As checagens abaixo olham o código; para confirmar o que está de fato acessível em hom/prod (template padrão do Laravel, <code>.env</code>, Telescope, Ignition, docs da API), rode:
<br><code>make laravel-check URL="https://hom.exemplo.com https://exemplo.com"</code> &nbsp;ou&nbsp; <code>make scan REPO=... LARAVEL_URL="https://hom.exemplo.com"</code></div>
EOF
    fi
fi
} > "$OUT"

# --- Achados Laravel, triados (mesmos grupos/score da visao geral) ---
if [ -n "$TRIAGE" ] && [ $((LV_P1 + LV_P2 + LV_P3 + LV_P4 + LV_SUP)) -gt 0 ]; then
    render_triage "$OUT" '(.suppressed | not) and lv and (.priority == "P1" or .priority == "P2")' "Falhas e exposições — P1/P2" "badge-critical" "open"
    render_triage "$OUT" '(.suppressed | not) and lv and .priority == "P3"' "Falhas e exposições — P3 (backlog)" "badge-medium" "open"
    render_triage "$OUT" '(.suppressed | not) and lv and .priority == "P4"' "Baixa prioridade / provável ruído (doc gerada, testes, build)" "badge-info"
    render_triage "$OUT" '.suppressed and lv' "Na baseline" "badge-low"
    echo '<p class="section-divider-sub">Inclui checagens de exposição, probe HTTP, Composer Audit, Enlightn, Ward, StackShield e regras Semgrep <code>laravel-*</code>. Ocorrências da mesma regra no mesmo arquivo viram uma linha; vulnerabilidades do mesmo pacote também. JSON: <code>laravel-findings.json</code> (bruto) e <code>triage.json</code> (triado).</p>' >> "$OUT"
elif [ -s "$META" ] && { $LV_DETECTED || $LV_PROBE_ONLY; }; then
    echo '<div class="section"><div class="section-header"><h2>Falhas e exposições encontradas</h2><span class="badge badge-low">0 achados</span></div><div class="section-body"><div class="empty">Nenhuma falha ou exposição Laravel identificada pelas ferramentas que executaram (confira o status abaixo).</div></div></div>' >> "$OUT"
fi

{
# --- Composer: pacotes abandonados ---
for f in "$R"/composer-audit*.json; do
    [ -s "$f" ] || continue
    ABANDONED=$(jq -r '.abandoned // {} | to_entries | map(.key + (if .value then " → " + (.value|tostring) else "" end)) | join(", ")' "$f" 2>/dev/null)
    [ -n "$ABANDONED" ] && echo "<p class=\"section-divider-sub\">Pacotes abandonados (sem correções de segurança futuras): $(html_escape "$ABANDONED")</p>"
done

# --- Ward em texto (quando nao houve JSON para entrar no score) ---
for f in "$R"/ward*.txt; do
    [ -s "$f" ] || continue
    j="${f%.txt}.json"
    if [ -s "$j" ] && [ "$(jqn '[.[] | select(.tools==["ward"])] | length' "$FINDINGS")" -gt 0 ]; then continue; fi
    echo "<details class=\"section tri\"><summary class=\"section-header\"><h2>Ward — saída em texto ($(html_escape "$(basename "$f")"))</h2><span class=\"badge badge-info\">fora do score</span></summary><div class=\"section-body\"><pre class=\"lv-pre\">"
    head -300 "$f" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g'
    echo '</pre></div></details>'
done

# --- Larastan: resumo por tipo (erros de tipo nao sao vulnerabilidade) ---
if [ -s "$FINDINGS" ]; then
    LS_N=$(jqn '[.[] | select(.tools==["larastan"])] | length' "$FINDINGS")
    if [ "$LS_N" -gt 0 ]; then
        echo "<div class=\"section\"><div class=\"section-header\"><h2>Larastan — resumo por tipo de erro</h2><span class=\"badge badge-info\">$LS_N ocorrências</span></div><div class=\"section-body\"><table><tr><th>Identificador</th><th>Ocorrências</th><th>Exemplo</th><th>Mensagem</th></tr>"
        jq -r "$JQ_ESC"'[ .[] | select(.tools==["larastan"]) ] | group_by(.identifier)
          | map({id:.[0].identifier, n:length, ex:.[0].location, msg:.[0].title}) | sort_by(-.n) | .[0:40][]
          | "<tr><td><code>\(.id|esc)</code></td><td>\(.n)</td><td><code>\(.ex|esc)</code></td><td>\(.msg|esc)</td></tr>"' "$FINDINGS"
        echo "</table></div></div>"
        echo "<p class=\"section-divider-sub\">Larastan é qualidade de código (tipos e lógica), não checagem de segurança: só roda com <code>LARASTAN=1</code> e entra como INFO, fora do score. Lista completa: <code>larastan.json</code>.</p>"
    fi
fi

# --- Status das ferramentas Laravel ---
echo '<div class="section"><div class="section-header"><h2>Ferramentas Laravel</h2></div><div class="section-body"><table><tr><th>Ferramenta</th><th>Status</th><th>Log</th></tr>'
while IFS='|' read -r key label; do
    st=""; [ -s "$STATUS" ] && st=$(jq -r --arg k "$key" '.[$k] // ""' "$STATUS" 2>/dev/null)
    case "$st" in
        ok)        pill='<span class="sev sev-LOW">ok</span>' ;;
        error)     pill='<span class="sev sev-CRITICAL">erro</span>' ;;
        skipped:*) pill="<span class=\"sev sev-INFO\">pulado</span> <span class=\"lv-reason\">$(html_escape "${st#skipped:}")</span>" ;;
        skipped)   pill='<span class="sev sev-INFO">pulado</span>' ;;
        *)         pill='<span class="sev sev-INFO">não registrado</span>' ;;
    esac
    log="—"; [ -s "$R/logs/$key.log" ] && log="<a href=\"logs/$key.log\">logs/$key.log</a>"
    echo "<tr><td>$label</td><td>$pill</td><td>$log</td></tr>"
done << 'EOF'
laravel-static|Checagens de exposição/configuração (SecOps)
laravel-probe|Probe HTTP de exposição — hom/prod (SecOps)
composer-audit|Composer Audit — SCA PHP
enlightn|Enlightn Security Checker — SCA PHP
ward|Ward — scanner Laravel
larastan|Larastan — qualidade de código (opcional, LARASTAN=1)
stackshield|StackShield — config/runtime (opcional, STACKSHIELD=1)
semgrep|Semgrep — regras laravel-* (passo SAST)
EOF
echo '</table></div></div>'

# --- Checklist de revisao de codigo (PR) ---
cat << 'EOF'
<div class="section"><div class="section-header"><h2>Checklist de revisão de código — Laravel</h2><span class="badge badge-info">bloquear o PR se algum item falhar</span></div>
<div class="section-body"><ol class="lv-checklist">
<li>Nenhuma rota de scaffold/teste: <code>view('welcome')</code>, <code>/test</code>, <code>/debug</code>, closures com <code>dd()</code>, <code>dump()</code> ou <code>phpinfo()</code> em <code>routes/</code>.</li>
<li>Toda rota nova está no grupo de middleware certo (<code>auth</code>, <code>can:</code>, <code>throttle</code>). Conferir com <code>php artisan route:list --except-vendor</code> antes/depois.</li>
<li>Painéis e docs (Telescope, Horizon, Pulse, Log Viewer, Scribe/Swagger) só atrás de gate ou autenticação; gate nunca <code>return true</code>.</li>
<li>Nada novo em <code>public/</code> além de assets de build: sem <code>.php</code> extra, <code>.env</code>, dumps, backups, páginas demo de template ou documentos de cliente.</li>
<li>Pacotes de debug (debugbar, telescope, ignition, clockwork) só em <code>require-dev</code>; deploy com <code>composer install --no-dev</code>.</li>
<li><code>APP_DEBUG=false</code> e <code>APP_ENV</code> correto em hom/prod; nenhum <code>.env</code> versionado; <code>APP_KEY</code> nunca no código.</li>
<li>SQL raw só com bindings (<code>whereRaw('col = ?', [$v])</code>), nunca com interpolação ou concatenação.</li>
<li><code>{!! !!}</code> só com conteúdo sanitizado; sem <code>$guarded = []</code> nem <code>$request-&gt;all()</code> em create/update/fill (usar <code>$request-&gt;validated()</code>).</li>
<li><code>env()</code> só dentro de <code>config/</code>; CSRF nunca com <code>except ['*']</code>.</li>
<li>Depois do deploy em hom: <code>make laravel-check URL=&lt;hom&gt;</code> sem exposição antes de promover para produção.</li>
</ol></div></div>
EOF
} >> "$OUT"

# Numero da aba: grupos ativos P1-P3 (sem triagem: achados nao-INFO)
if [ -n "$TRIAGE" ]; then
    echo $((LV_P1 + LV_P2 + LV_P3))
elif [ -s "$FINDINGS" ]; then
    jqn '[.[] | select(.severity != "INFO")] | length' "$FINDINGS"
else
    echo 0
fi

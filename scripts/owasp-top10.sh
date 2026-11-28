#!/bin/bash
# === Aba "OWASP Top 10" do relatorio ===
# Uso: bash scripts/owasp-top10.sh <report_dir> <saida.html>
#      (imprime no stdout o total de achados classificados)
#
# Junta os achados de todas as ferramentas num formato unico e agrupa nas
# categorias OWASP Top 10:2021. Ordem de decisao da categoria:
#   1. tag OWASP 2021 explicita da regra (Semgrep traz em metadata.owasp)
#   2. CWE do achado -> categoria (subconjunto do mapeamento oficial OWASP)
#   3. natureza da ferramenta (SCA -> A06, IaC/container -> A05, secrets -> A07)
#   4. senao: "Não classificado"
# Duplicatas (mesmo achado visto por varias ferramentas) viram 1 linha com
# todas as ferramentas listadas.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

collect() {
  local R="$1" f
  # Campos: cwe  owasp_hint  categoria_padrao  severidade  ferramenta  achado  local

  f="$R/semgrep.json"; [ -s "$f" ] && jq -r '.results[]? | [
      ((.extra.metadata.cwe | if type=="array" then .[0] else . end) // "" | tostring),
      ((.extra.metadata.owasp | if type=="array" then (map(tostring | select(test(":2021"))) | .[0]) else . end) // "" | tostring),
      "", (.extra.severity // ""), "Semgrep", (.check_id | split(".")[-1]),
      (.path + ":" + (.start.line|tostring)) ] | @tsv' "$f" 2>/dev/null

  f="$R/bandit.json"; [ -s "$f" ] && jq -r '.results[]? | [ ((.issue_cwe.id // "")|tostring), "", "",
      .issue_severity, "Bandit", .issue_text, (.filename + ":" + (.line_number|tostring)) ] | @tsv' "$f" 2>/dev/null

  f="$R/gosec.json"; [ -s "$f" ] && jq -r '.Issues[]? | [ ((.cwe.id // "")|tostring), "", "",
      .severity, "Gosec", .details, (.file + ":" + (.line|tostring)) ] | @tsv' "$f" 2>/dev/null

  f="$R/brakeman.json"; [ -s "$f" ] && jq -r '.warnings[]? | [ ((.cwe_id // []) | if type=="array" then (.[0] // "") else . end | tostring), "", "",
      (.confidence // "Medium"), "Brakeman", (.warning_type + ": " + .message), (.file + ":" + ((.line // "")|tostring)) ] | @tsv' "$f" 2>/dev/null

  f="$R/spotbugs.xml"; [ -s "$f" ] && bash "$SCRIPT_DIR/spotbugs-parse.sh" "$f" | awk -F'\t' -v OFS='\t' '$2=="SECURITY" { print $4, "", "", $1, "FindSecBugs", $3 ": " $5, $6 }'

  # Secrets -> CWE-798 (credenciais hardcoded, A07)
  f="$R/gitleaks.json"; [ -s "$f" ] && jq -r 'if type=="array" then .[] else empty end | [ "798", "", "A07", "HIGH", "Gitleaks",
      (.RuleID // .Description // "secret"), ((.File // "") + ":" + ((.StartLine // "")|tostring)) ] | @tsv' "$f" 2>/dev/null
  f="$R/trufflehog.json"; [ -s "$f" ] && jq -r 'select(type=="object" and .DetectorName) | [ "798", "", "A07",
      (if .Verified then "CRITICAL" else "HIGH" end), "TruffleHog", .DetectorName,
      ((.SourceMetadata.Data.Filesystem.file // "") + ":" + ((.SourceMetadata.Data.Filesystem.line // "")|tostring)) ] | @tsv' "$f" 2>/dev/null
  for f in "$R/2ms.sarif" "$R/kingfisher.sarif"; do
    [ -s "$f" ] || continue
    jq -r --arg tool "$(basename "$f" .sarif | sed 's/^2ms$/2MS/; s/^kingfisher$/Kingfisher/')" '.runs[]?.results[]? | [ "798", "", "A07",
        (.level // "error"), $tool, (.ruleId // .message.text // "secret"),
        ((.locations[0].physicalLocation.artifactLocation.uri // "") + ":" + ((.locations[0].physicalLocation.region.startLine // "")|tostring)) ] | @tsv' "$f" 2>/dev/null
  done

  # SCA -> A06 (componentes vulneraveis)
  for f in "$R/trivy-fs.json" "$R/trivy-image.json"; do
    [ -s "$f" ] && jq -r '.Results[]? | .Target as $t | .Vulnerabilities[]? | [ "1035", "", "A06", .Severity, "Trivy",
        (.PkgName + "@" + (.InstalledVersion // "") + " — " + .VulnerabilityID), $t ] | @tsv' "$f" 2>/dev/null
  done
  f="$R/grype.json"; [ -s "$f" ] && jq -r '.matches[]? | [ "1035", "", "A06", .vulnerability.severity, "Grype",
      (.artifact.name + "@" + (.artifact.version // "") + " — " + .vulnerability.id), (.artifact.locations[0].path // "") ] | @tsv' "$f" 2>/dev/null
  f="$R/osv-scanner.json"; [ -s "$f" ] && jq -r '.results[]? | .source.path as $s | .packages[]? | . as $p | .vulnerabilities[]? | [ "1035", "", "A06",
      (.database_specific.severity // "HIGH"), "OSV-Scanner",
      ($p.package.name + "@" + ($p.package.version // "") + " — " + .id), ($s // "") ] | @tsv' "$f" 2>/dev/null
  f="$R/retire.json"; [ -s "$f" ] && jq -r '(if type=="array" then . else (.data // []) end)[]? | .file as $f | .results[]? | . as $c | .vulnerabilities[]? | [
      "1035", "", "A06", (.severity // "medium"), "retire.js",
      ($c.component + "@" + ($c.version // "") + " — " + (((.identifiers.CVE // []) + [.identifiers.summary // empty]) | map(tostring) | join(" ") | .[0:140])),
      ($f // "") ] | @tsv' "$f" 2>/dev/null
  f="$R/composer-audit.json"; [ -s "$f" ] && jq -r '.advisories | if type=="object" then to_entries[] | .key as $p | .value[] | [
      "1035", "", "A06", (.severity // "high"), "Composer Audit", ($p + " — " + (.cve // .advisoryId // "") + " " + (.title // "")), "composer.lock" ] | @tsv
      else empty end' "$f" 2>/dev/null

  # Laravel: checagens proprias e probe HTTP (cada regra traz o CWE)
  # (laravel-findings.json, de laravel-scan.sh; dependencias ja entram pelo
  # Composer Audit acima e Larastan e INFO de qualidade)
  f="$R/laravel-findings.json"; [ -s "$f" ] && jq -r '.[] | select(.severity != "INFO" and .category != "Dependência")
      | [ ((.cwe // "") | tostring), "", "A05", .severity,
          (if .tools == ["laravel-probe"] then "Laravel (HTTP)" else "Laravel (código)" end),
          .title, (.location // "") ] | @tsv' "$f" 2>/dev/null

  # Configuracao / IaC / container -> A05
  f="$R/audit-config.json"; [ -s "$f" ] && jq -r '.findings[]? | [ "", "", "A05", .severity, "audit-config", .detail, (.file // "") ] | @tsv' "$f" 2>/dev/null
  f="$R/checkov.json"; [ -s "$f" ] && jq -r '(if type=="array" then .[] else . end) | .results.failed_checks[]? | [ "", "", "A05",
      (.severity // "MEDIUM"), "Checkov", (.check_id + " " + (.check_name // "")),
      (.file_path + ":" + ((.file_line_range[0] // "")|tostring)) ] | @tsv' "$f" 2>/dev/null
  f="$R/kics.json"; [ -s "$f" ] && jq -r '.queries[]? | . as $q | .files[]? | [ (($q.cwe // "")|tostring), "", "A05",
      $q.severity, "KICS", $q.query_name, (.file_name + ":" + ((.line // "")|tostring)) ] | @tsv' "$f" 2>/dev/null
  f="$R/dockle.json"; [ -s "$f" ] && jq -r '.details[]? | select(.level=="FATAL" or .level=="WARN") | [ "", "", "A05",
      (if .level=="FATAL" then "HIGH" else "MEDIUM" end), "Dockle", .title, .code ] | @tsv' "$f" 2>/dev/null

  # DAST
  for f in "$R/zap.json" "$R/zap-api.json"; do
    [ -s "$f" ] && jq -r --arg tool "$( [ "$(basename "$f")" = "zap-api.json" ] && echo "ZAP API" || echo "ZAP")" '.site[]?.alerts[]? | [
        ((.cweid // "")|tostring), "", "A05",
        ({"3":"HIGH","2":"MEDIUM","1":"LOW","0":"INFO"}[(.riskcode|tostring)] // "INFO"), $tool, (.name // .alert),
        (.instances[0].uri // "") ] | @tsv' "$f" 2>/dev/null
  done
  f="$R/nuclei.json"; [ -s "$f" ] && jq -r 'select(type=="object" and .info) | [
      ((.info.classification."cwe-id" // []) | if type=="array" then (.[0] // "") else . end | tostring), "", "A05",
      .info.severity, "Nuclei", .info.name, (."matched-at" // .host // "") ] | @tsv' "$f" 2>/dev/null
  f="$R/nikto.json"; [ -s "$f" ] && jq -r '(if type=="array" then .[] else . end) | .vulnerabilities[]? | [ "", "", "A05",
      "LOW", "Nikto", .msg, (.url // "") ] | @tsv' "$f" 2>/dev/null

  return 0
}

render() {
  awk -F'\t' '
  BEGIN {
    # Subconjunto do mapeamento CWE -> OWASP Top 10:2021 (owasp.org/Top10)
    m["A01"]="22 23 35 59 200 201 219 264 275 276 284 285 352 359 377 402 425 441 497 538 540 548 552 566 601 639 651 668 706 862 863 913 922 1275"
    m["A02"]="261 296 310 319 321 322 323 324 325 326 327 328 329 330 331 335 336 337 338 340 347 523 720 757 759 760 780 818 916"
    m["A03"]="20 74 75 77 78 79 80 83 87 88 89 90 91 93 94 95 96 97 98 99 100 113 116 138 184 470 471 564 610 643 644 652 917"
    m["A04"]="73 183 209 213 235 256 257 266 269 280 311 312 313 316 419 430 434 444 451 472 501 522 525 539 579 598 602 642 646 650 653 656 657 799 807 840 841 927 1021 1173"
    m["A05"]="2 11 13 15 16 260 315 520 526 537 541 547 611 614 756 776 942 1004 1032 1174"
    m["A06"]="937 1035 1104"
    m["A07"]="255 259 287 288 290 294 295 297 300 302 304 306 307 346 384 521 613 620 640 798 940 1216"
    m["A08"]="345 353 426 494 502 565 784 829 830 915"
    m["A09"]="117 223 532 778"
    m["A10"]="918"
    for (c in m) { n = split(m[c], arr, " "); for (i = 1; i <= n; i++) cwe2cat[arr[i]] = c }

    name["A01"]="Broken Access Control";                 desc["A01"]="Controle de acesso quebrado: acesso a dados/funções sem permissão, path traversal, IDOR, CSRF, exposição de informação."
    name["A02"]="Cryptographic Failures";                desc["A02"]="Falhas criptográficas: dados sensíveis sem criptografia, algoritmos fracos, TLS ausente, chaves previsíveis."
    name["A03"]="Injection";                             desc["A03"]="Injeção: SQL, comando de SO, LDAP, XSS, template/expression injection, eval."
    name["A04"]="Insecure Design";                       desc["A04"]="Design inseguro: falhas de lógica, upload irrestrito, mensagens de erro verbosas, ausência de controles por design."
    name["A05"]="Security Misconfiguration";             desc["A05"]="Configuração insegura: IaC/containers mal configurados, headers ausentes, XXE, defaults inseguros, arquivos expostos."
    name["A06"]="Vulnerable and Outdated Components";    desc["A06"]="Componentes vulneráveis/desatualizados: dependências e bibliotecas com CVEs conhecidos."
    name["A07"]="Identification and Authentication Failures"; desc["A07"]="Falhas de identificação/autenticação: credenciais hardcoded, sessão fraca, validação de certificado ausente."
    name["A08"]="Software and Data Integrity Failures";  desc["A08"]="Integridade de software e dados: desserialização insegura, dependências/código sem verificação de integridade."
    name["A09"]="Security Logging and Monitoring Failures"; desc["A09"]="Logging e monitoramento: log injection, dados sensíveis em log, eventos de segurança não registrados."
    name["A10"]="Server-Side Request Forgery (SSRF)";    desc["A10"]="SSRF: o servidor faz requisições para URLs controladas pelo atacante."
    name["NC"]="Não classificado";                       desc["NC"]="Achados sem CWE nem tag OWASP mapeável (revisar manualmente)."

    rk["CRITICAL"]=0; rk["HIGH"]=1; rk["MEDIUM"]=2; rk["LOW"]=3; rk["INFO"]=4
    sevname[0]="CRITICAL"; sevname[1]="HIGH"; sevname[2]="MEDIUM"; sevname[3]="LOW"; sevname[4]="INFO"
    LIMIT = 200
    # ENVIRON (e não -v) para o awk não interpretar as barras invertidas
    RE_DOC = ENVIRON["OW_RE_DOC"]; RE_EX = ENVIRON["OW_RE_EX"]; RE_BUILD = ENVIRON["OW_RE_BUILD"]
  }
  function locdisp(i,   p) {
    if (rocc[i] <= 1) return rloc[i]
    p = rloc[i]; sub(/:[0-9]+$/, "", p)
    return p " — " rocc[i] " ocorrências"
  }
  function esc(s) { gsub(/&/, "\\&amp;", s); gsub(/</, "\\&lt;", s); gsub(/>/, "\\&gt;", s); gsub(/"/, "\\&quot;", s); return s }
  function normsev(s) {
    s = toupper(s)
    if (s == "ERROR") return "HIGH"
    if (s == "WARNING" || s == "WARN" || s == "MODERATE") return "MEDIUM"
    if (s == "NOTE" || s == "WEAK") return "LOW"
    if (s in rk) return s
    return "INFO"
  }
  # Caminho relativo ao projeto (cada ferramenta monta /src, /repo, ../../src
  # ou o caminho absoluto do clone), sem o ":linha" do final
  function relfile(loc,   p) {
    p = loc
    if (p ~ /^[a-zA-Z]+:\/\//) return ""
    sub(/:[0-9]+$/, "", p)
    sub(/^.*\/repos\/[^\/]+\/[^\/]+\//, "", p)
    sub(/^(\.\.\/)+src\//, "", p); sub(/^\/(src|repo)\//, "", p); sub(/^\.?\//, "", p)
    return p
  }
  # Mesmo critério de superfície da Priorização (config/triage-rules.json):
  # documentação gerada, exemplos e testes ficam fora da contagem
  function noise(p) {
    if (p == "") return 0
    return (RE_DOC != "" && p ~ RE_DOC) || (RE_EX != "" && p ~ RE_EX) || (RE_BUILD != "" && p ~ RE_BUILD)
  }
  NF >= 5 {
    cwe = ""; if (match($1, /[0-9]+/)) cwe = substr($1, RSTART, RLENGTH)
    cat = ""
    if (match($2, /A(0[1-9]|10):2021/)) cat = substr($2, RSTART, 3)
    if (cat == "" && cwe != "" && (cwe in cwe2cat)) cat = cwe2cat[cwe]
    if (cat == "" && $3 != "") cat = $3
    if (cat == "") cat = "NC"
    sev = normsev($4); tool = $5; title = $6; loc = $7
    file = relfile(loc)

    if (cat != "A06" && noise(file)) {
      # Fora da contagem: uma linha por regra + arquivo, com nº de ocorrências
      nk = title SUBSEP file
      if (!(nk in nseen)) { nseen[nk] = ++NN; ntitle[NN] = title; nfile[NN] = file; ntools[NN] = tool }
      j = nseen[nk]
      if (index(", " ntools[j] ", ", ", " tool ", ") == 0) ntools[j] = ntools[j] ", " tool
      if (!((j, loc) in nloc)) { nloc[j, loc] = 1; nocc[j]++ }
      next
    }

    # Mesma regra no mesmo arquivo vira uma linha (como na Priorização);
    # dependência agrupa por pacote+ID, independente do manifesto
    key = cat SUBSEP title SUBSEP ((cat == "A06") ? "" : (file != "" ? file : loc))
    if (key in seen) {
      id = seen[key]
      if (index(", " tools[id] ", ", ", " tool ", ") == 0) tools[id] = tools[id] ", " tool
      if (rk[sev] < rk[rsev[id]]) rsev[id] = sev
      if (cat != "A06" && !((id, loc) in rlocs)) { rlocs[id, loc] = 1; rocc[id]++ }
      next
    }
    id = ++N; seen[key] = id
    rcat[id] = cat; rsev[id] = sev; tools[id] = tool; rtitle[id] = title; rloc[id] = loc
    rlocs[id, loc] = 1; rocc[id] = 1
    rcwe[id] = (cwe != "" && cwe != "1") ? "CWE-" cwe : ""
  }
  END {
    for (i = 1; i <= N; i++) { total[rcat[i]]++; bysev[rcat[i], rsev[i]]++ }
    ncat = split("A01 A02 A03 A04 A05 A06 A07 A08 A09 A10 NC", cats, " ")

    print "<p class=\"section-divider-sub\">Achados de todas as ferramentas agrupados nas categorias <strong>OWASP Top 10:2021</strong> — pela tag OWASP da regra, pelo CWE ou pela natureza da ferramenta (SCA → A06, IaC/container → A05, secrets → A07). Achados repetidos entre ferramentas aparecem uma vez, com todas as ferramentas listadas, e ocorrências da mesma regra no mesmo arquivo viram uma linha.</p>"
    if (NN) printf "<div class=\"note\">%d achado(s) em documentação gerada, exemplos e testes ficaram <strong>fora da contagem</strong> (mesmo critério de superfície da Priorização: não vão para produção ou são texto de exemplo). Lista no fim desta aba.</div>\n", NN
    print "<div class=\"owasp-grid\">"
    for (c = 1; c <= ncat; c++) {
      k = cats[c]; if (k == "NC" && !total[k]) continue
      cls = total[k] ? "owasp-card has" : "owasp-card ok"
      printf "<a class=\"%s\" href=\"#owasp-%s\"><div class=\"owasp-code\">%s</div><div class=\"owasp-name\">%s</div><div class=\"owasp-count\">%d</div><div class=\"owasp-sevs\">", cls, k, (k == "NC" ? "—" : k ":2021"), name[k], total[k]
      for (s = 0; s <= 4; s++) if (bysev[k, sevname[s]]) printf "<span class=\"sev sev-%s\">%d</span>", sevname[s], bysev[k, sevname[s]]
      if (!total[k]) printf "<span class=\"owasp-clean\">sem achados</span>"
      print "</div></a>"
    }
    print "</div>"

    for (c = 1; c <= ncat; c++) {
      k = cats[c]; if (!total[k]) continue
      badge = bysev[k, "CRITICAL"] ? "badge-critical" : bysev[k, "HIGH"] ? "badge-high" : bysev[k, "MEDIUM"] ? "badge-medium" : "badge-low"
      printf "<div class=\"section\" id=\"owasp-%s\"><div class=\"section-header\"><h2>%s%s</h2><span class=\"badge %s\">%d achados</span></div>\n", k, (k == "NC" ? "" : k ":2021 — "), name[k], badge, total[k]
      printf "<p class=\"owasp-desc\">%s</p>\n", desc[k]
      print "<div class=\"section-body\"><table><tr><th>Severidade</th><th>Achado</th><th>CWE</th><th>Local</th><th>Ferramenta(s)</th></tr>"
      shown = 0
      for (s = 0; s <= 4 && shown < LIMIT; s++)
        for (i = 1; i <= N && shown < LIMIT; i++) {
          if (rcat[i] != k || rsev[i] != sevname[s]) continue
          printf "<tr><td><span class=\"sev sev-%s\">%s</span></td><td>%s</td><td>%s</td><td><code>%s</code></td><td>%s</td></tr>\n", rsev[i], rsev[i], esc(substr(rtitle[i], 1, 160)), (rcwe[i] != "" ? rcwe[i] : "—"), esc(substr(locdisp(i), 1, 140)), esc(tools[i])
          shown++
        }
      print "</table></div>"
      if (total[k] > shown) printf "<p class=\"section-divider-sub\">Mostrando %d de %d (ordenados por severidade) — lista completa na aba Visão geral / JSONs.</p>\n", shown, total[k]
      print "</div>"
    }
    if (N == 0) print "<div class=\"section\"><div class=\"section-body\"><div class=\"empty\">Nenhum achado para classificar.</div></div></div>"

    if (NN) {
      printf "<details class=\"section tri\" id=\"owasp-fora\"><summary class=\"section-header\"><h2>Fora da contagem — documentação, exemplos e testes</h2><span class=\"badge badge-info\">%d</span></summary>\n", NN
      print "<p class=\"owasp-desc\">Doc gerada (Scribe/Swagger), exemplos e skills de IA, testes, seeders e factories. Continuam na Priorização como P4. Segredo real nesses arquivos continua aparecendo pelos scanners de segredo na Visão geral.</p>"
      print "<div class=\"section-body\"><table><tr><th>Achado</th><th>Arquivo</th><th>Ocorrências</th><th>Ferramenta(s)</th></tr>"
      for (j = 1; j <= NN && j <= LIMIT; j++)
        printf "<tr><td>%s</td><td><code>%s</code></td><td>%d</td><td>%s</td></tr>\n", esc(substr(ntitle[j], 1, 160)), esc(substr(nfile[j], 1, 140)), nocc[j], esc(ntools[j])
      print "</table></div></details>"
    }
    printf "%d\n", N > "/dev/stderr"
  }
  '
}

# Padroes de superficie da triagem (doc gerada, exemplos, testes)
RULES="${TRIAGE_RULES:-$SCRIPT_DIR/../config/triage-rules.json}"
if [ -s "$RULES" ]; then
  : "${OW_RE_DOC:=$(jq -r '.paths.doc_gerada // ""' "$RULES" 2>/dev/null)}"
  : "${OW_RE_EX:=$(jq -r '.paths.exemplo // ""' "$RULES" 2>/dev/null)}"
  : "${OW_RE_BUILD:=$(jq -r '.paths.build_dev // ""' "$RULES" 2>/dev/null)}"
  export OW_RE_DOC OW_RE_EX OW_RE_BUILD
fi

# --collect-tsv <report_dir>: so a coleta normalizada (usada pelo ai-review.sh)
# campos: cwe  owasp_hint  categoria_padrao  severidade  ferramenta  achado  local
if [ "${1:-}" = "--collect-tsv" ]; then
  collect "${2:?Uso: $0 --collect-tsv <report_dir>}"
  exit 0
fi

# --render-tsv <tsv>: modo de teste (pula a coleta com jq)
if [ "${1:-}" = "--render-tsv" ]; then
  render < "$2"
  exit 0
fi

REPORT_DIR="${1:?Uso: $0 <report_dir> <saida.html>}"
OUT="${2:?Uso: $0 <report_dir> <saida.html>}"
COUNT_FILE=$(mktemp)
collect "$REPORT_DIR" | render > "$OUT" 2> "$COUNT_FILE"
tail -1 "$COUNT_FILE" | tr -dc '0-9'
echo
rm -f "$COUNT_FILE"

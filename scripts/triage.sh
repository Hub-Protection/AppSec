#!/bin/bash
# === SecOps - Triagem e priorizacao de achados ===
# Uso: bash scripts/triage.sh <report_dir>
#
# Junta a saida de TODAS as ferramentas num formato unico e, para cada achado:
#   - classifica a SUPERFICIE (exposto, segredo versionado, publico, frontend,
#     backend, infra, build/teste, documentacao gerada) pelo caminho/tipo;
#   - calcula um SCORE 0-100 = severidade x fator da superficie x confianca
#     da regra (+ bonus quando mais de uma ferramenta confirma);
#   - AGRUPA ocorrencias da mesma regra no mesmo arquivo (1 linha com N
#     ocorrencias em vez de N linhas) e a mesma CVE vinda de varias fontes;
#   - aplica a BASELINE (falsos positivos / riscos aceitos ja triados).
#
# Gera <report_dir>/triage.json, consumido por report-html.sh.
# Regras/pesos: config/triage-rules.json. Baseline: config/baselines/<alvo>.json
# e/ou <repo escaneado>/.secops-baseline.json. Ver docs/TRIAGEM.md.
#
# Limite importante: e analise estatica por caminho/tipo. "Backend" significa
# "codigo que roda no servidor", nao "rota protegida por autenticacao" - isso
# so o probe HTTP (laravel-check) confirma.

set -uo pipefail

REPORT_DIR="${1:?Uso: $0 <report_dir>}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
RULES="${TRIAGE_RULES:-$SCRIPT_DIR/../config/triage-rules.json}"
OUT="$REPORT_DIR/triage.json"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

[ -f "$RULES" ] || { echo "[triage] regras não encontradas: $RULES" >&2; exit 1; }

TARGET=$(jq -r '.target // "alvo"' "$REPORT_DIR/meta.json" 2>/dev/null || echo alvo)
TP=$(jq -r '.target_path // ""' "$REPORT_DIR/meta.json" 2>/dev/null || echo "")

# ---------------------------------------------------------------------------
# Contexto do alvo. Um alvo pode ter VARIOS projetos (ex.: pasta com
# spirit-backend/ Laravel + spirit-frontend/ Nuxt): cada achado e classificado
# pelo projeto onde esta, com o caminho relativo a raiz DESSE projeto.
# Dependencias so de build/teste nao vao para producao -> peso menor.
# ---------------------------------------------------------------------------
echo '[]' > "$WORK/proj.json"; echo '[]' > "$WORK/cdev.json"; echo '{"all":[],"runtime":[]}' > "$WORK/npm.json"
FW_RE='"(react|vue|@angular/core|next|nuxt|svelte|vite|@sveltejs/kit|astro)"'
if [ -n "$TP" ] && [ -d "$TP" ]; then
  # Projetos: diretorio -> tipo (laravel > frontend > php > node)
  find "$TP" -maxdepth 4 \( -name artisan -o -name package.json -o -name composer.json \) \
       -not -path '*/node_modules/*' -not -path '*/vendor/*' -not -path '*/.git/*' 2>/dev/null \
    | while IFS= read -r f; do
        d=$(dirname "$f"); r="${d#"$TP"}"; r="${r#/}"
        case "$(basename "$f")" in
          artisan) t=laravel ;;
          composer.json) t=php ;;
          package.json) if grep -qE "$FW_RE" "$f" 2>/dev/null; then t=frontend; else t=node; fi ;;
        esac
        printf '%s\t%s\n' "$r" "$t"
      done \
    | jq -R -s 'split("\n") | map(select(length > 0) | split("\t") | {root: .[0], type: .[1]})
                | group_by(.root)
                | map({root: .[0].root, type: (map(.type) | sort_by(. as $t | ["laravel","frontend","php","node"] | index($t)) | .[0])})
                | sort_by(-(.root | length))' > "$WORK/proj.json" 2>/dev/null || echo '[]' > "$WORK/proj.json"

  find "$TP" -name composer.lock -not -path '*/vendor/*' -not -path '*/node_modules/*' 2>/dev/null \
    | while IFS= read -r f; do jq -c '[.["packages-dev"][]?.name | ascii_downcase]' "$f" 2>/dev/null; done \
    | jq -s 'add // [] | unique' > "$WORK/cdev.json" 2>/dev/null || echo '[]' > "$WORK/cdev.json"

  # npm/pnpm: a flag "dev" NAO separa build de runtime em projeto com bundler
  # (no Laravel tudo fica em devDependencies, inclusive o axios que vai pro
  # navegador). Por isso: parte das dependencias diretas que nao sao
  # ferramenta de build (npm_build_tools) e percorre o grafo do lockfile.
  # Alcancavel = vai no bundle/runtime. Resto (so via vite/postcss/...) = build.
  BUILD_RE=$(jq -r '.npm_build_tools' "$RULES")
  BFS='(.edges | group_by(.[0]) | map({key: .[0][0], value: map(.[1])}) | from_entries) as $A
       | (.direct | unique | map(select(test($re) | not))) as $start
       | ({seen: $start, frontier: $start}
          | until(.frontier | length == 0;
              ([.frontier[] | $A[.][]?] | unique | map(select(test($re) | not))) as $nx
              | ($nx - .seen) as $new | {seen: (.seen + $new), frontier: $new})
          | .seen) as $runtime
       | {all: (.all + .direct | unique), runtime: $runtime}'
  {
    # package-lock.json (npm v7+)
    find "$TP" -name package-lock.json -not -path '*/node_modules/*' 2>/dev/null \
      | while IFS= read -r f; do
          jq -c --arg re "$BUILD_RE" '
            (.packages // {}) as $P
            | { all: [$P | keys[] | select(. != "") | sub("^.*node_modules/"; "")],
                direct: (($P[""].dependencies // {}) + ($P[""].devDependencies // {}) | keys),
                edges: [$P | to_entries[] | select(.key != "") | (.key | sub("^.*node_modules/"; "")) as $p
                        | ((.value.dependencies // {}) + (.value.optionalDependencies // {}) + (.value.peerDependencies // {})) | keys[] | [$p, .]] }
            | '"$BFS" "$f" 2>/dev/null
        done
    # pnpm-lock.yaml (v6/v9): parser minimo por indentacao, sem dependencia de yq.
    # D=dependencia direta (importers), N=pacote conhecido, E=aresta pai->filho.
    cat > "$WORK/pnpm.awk" << 'AWK'
function nm(s) { gsub(/^[ \t]+|[ \t]+$/, "", s); sub(/:$/, "", s); gsub(/^\047|\047$/, "", s); gsub(/^"|"$/, "", s); sub(/^\//, "", s); return s }
function pname(k,  i) { i = index(substr(k, 2), "@"); return i ? substr(k, 1, i) : k }
/^[^ #]/ { sec = $0; sub(/:.*/, "", sec); grp = ""; next }
{ match($0, /^ */); ind = RLENGTH; line = substr($0, ind + 1); key = line; sub(/:( .*)?$/, "", key) }
sec == "importers" && ind == 4 { grp = nm(line); next }
sec == "importers" && ind == 6 && grp ~ /^(dependencies|devDependencies|optionalDependencies)$/ { print "D\t" nm(key); next }
sec ~ /^(dependencies|devDependencies|optionalDependencies)$/ && ind == 2 { print "D\t" nm(key); next }
(sec == "snapshots" || sec == "packages") && ind == 2 { cur = pname(nm(key)); print "N\t" cur; next }
(sec == "snapshots" || sec == "packages") && ind == 4 { grp = nm(line); next }
(sec == "snapshots" || sec == "packages") && ind == 6 && grp ~ /^(dependencies|optionalDependencies)$/ { print "E\t" cur "\t" nm(key) }
AWK
    find "$TP" -name pnpm-lock.yaml -not -path '*/node_modules/*' 2>/dev/null \
      | while IFS= read -r f; do
          tr -d '\r' < "$f" | awk -f "$WORK/pnpm.awk" \
            | jq -R -s -c --arg re "$BUILD_RE" '
                split("\n") | map(select(length > 0) | split("\t"))
                | { all: map(select(.[0] == "N") | .[1]), direct: map(select(.[0] == "D") | .[1]),
                    edges: map(select(.[0] == "E") | [.[1], .[2]]) }
                | '"$BFS" 2>/dev/null
        done
  } | jq -s '{all: (map(.all) | add // [] | map(ascii_downcase) | unique), runtime: (map(.runtime) | add // [] | map(ascii_downcase) | unique)}' \
      > "$WORK/npm.json" 2>/dev/null || echo '{"all":[],"runtime":[]}' > "$WORK/npm.json"
fi
REPO_TYPE=$(jq -r '[.[].type] | unique | join("+") | if . == "" then "desconhecido" else . end' "$WORK/proj.json" 2>/dev/null || echo desconhecido)
# Raizes Laravel (relativas ao alvo): Ward/StackShield rodam DENTRO da raiz e
# reportam caminhos sem o prefixo do subprojeto.
jq -c '[.roots[]? | select(. != "." and . != "")]' "$REPORT_DIR/laravel-meta.json" > "$WORK/lroots.json" 2>/dev/null || echo '[]' > "$WORK/lroots.json"

# ---------------------------------------------------------------------------
# Normalizacao por ferramenta -> {tool, tools, rule, title, severity, file,
# line, kind(code|secret|dep|config|iac|exposure|dast), detail, remediation,
# pkg, cve, conf?}
# ---------------------------------------------------------------------------
n=0
norm() { # norm <arquivo_entrada> <programa jq> [modo: json|jsonl]
  local in="$1" prog="$2" mode="${3:-json}"
  [ -s "$in" ] || return 0
  n=$((n+1))
  if [ "$mode" = "jsonl" ]; then
    jq -R 'fromjson? // empty' "$in" 2>/dev/null | jq -s "$prog" > "$WORK/norm-$n.json" 2>/dev/null || echo '[]' > "$WORK/norm-$n.json"
  else
    jq "$prog" "$in" > "$WORK/norm-$n.json" 2>/dev/null || echo '[]' > "$WORK/norm-$n.json"
  fi
}

norm "$REPORT_DIR/laravel-findings.json" '
  [ .[] | select(.severity != "INFO") | . as $f
    | (if $f.category == "Dependência" then "dep"
       elif ($f.category | test("Exposição HTTP")) then "exposure"
       elif ($f.category | test("Código")) then "code" else "config" end) as $kind
    | ((($f.title // "") | capture("^\\[(?<cve>[^\\]]+)\\] (?<pkg>[^@ ]+)@")) // {}) as $w
    | (($f.location // "") as $loc
       | if ($loc | test("^https?://")) then {file: $loc, line: null}
         elif ($loc | test(" — ")) then {file: ($loc | split(" — ")[0]), line: null}
         elif ($loc | test("^check: ")) then {file: ("(runtime) " + $loc[7:]), line: null}
         else (($loc | capture("^(?<file>.*?):(?<line>[0-9]+)$")) // {file: $loc, line: null}) end) as $p
    | { tool: $f.tools[0], tools: $f.tools, rule: $f.title, title: $f.title, severity: $f.severity,
        file: $p.file, line: $p.line, kind: $kind, detail: ($f.detail // ""), remediation: ($f.remediation // ""),
        pkg: ($f.pkg // $w.pkg), cve: ($f.cve // $w.cve) } ]'

norm "$REPORT_DIR/semgrep-dedup.json" '
  [ .[] | { tool: "semgrep", tools: ["semgrep"], rule: (.rules | join(",")), title: ((.message // "") | .[0:160]),
            severity: (if .severity == "ERROR" then "HIGH" elif .severity == "WARNING" then "MEDIUM" else "LOW" end),
            file: .path, line: .line, kind: "code", detail: ("CWE: " + (.cwe | tostring)), remediation: "",
            conf: ((.confidences | map(if . == "HIGH" then 1 elif . == "MEDIUM" then 0.8 elif . == "LOW" then 0.6 else 0.8 end) | max) // 0.8) } ]'

norm "$REPORT_DIR/gitleaks.json" '
  if type == "array" then
    [ .[] | { tool: "gitleaks", tools: ["gitleaks"], rule: (.RuleID // "secret"), title: ("Segredo: " + (.RuleID // "?")),
              severity: "HIGH", file: (.File // .file), line: (.StartLine // null), kind: "secret",
              key: ((.Match // "") | tostring | (capture("^\\s*(export\\s+)?(?<k>[A-Za-z_][A-Za-z0-9_.-]*)\\s*[=:]") // {k: null}) | .k),
              detail: ("Trecho (mascarado): " + ((.Match // .Secret // "") | tostring | if test("=") then (split("=")[0] + "=" + (split("=")[1:] | join("=") | .[0:3]) + "…") else (.[0:6] + "…") end)),
              remediation: "Remover do repositório e do histórico; ROTACIONAR a credencial." } ]
  else [] end'

norm "$REPORT_DIR/trufflehog.json" '
  [ .[] | { tool: "trufflehog", tools: ["trufflehog"], rule: (.DetectorName // "secret"),
            title: ("Segredo: " + (.DetectorName // "?") + (if .Verified then " (VERIFICADO — credencial válida)" else "" end)),
            severity: (if .Verified then "CRITICAL" else "HIGH" end),
            file: (.SourceMetadata.Data.Filesystem.file // .SourceMetadata.Data.Git.file // ""),
            line: (.SourceMetadata.Data.Filesystem.line // .SourceMetadata.Data.Git.line // null),
            kind: "secret", conf: (if .Verified then 1 else 0.8 end), detail: "",
            remediation: "Rotacionar a credencial e remover do repositório." } ]' jsonl

norm "$REPORT_DIR/audit-config.json" '
  [ .findings[]? | select(.severity != "INFO") | (.file | tostring) as $fl
    | ((($fl | capture("^(?<f>.*?):(?<l>[0-9]+)$")) // {f: $fl, l: null})) as $p
    | { tool: "audit-config", tools: ["audit-config"], rule: .category, title: .detail, severity: .severity,
        file: $p.f, line: $p.l, detail: "",
        kind: (if (.category | test("^secrets/")) then "secret" elif (.category | test("^vuln/")) then "code" else "config" end),
        remediation: "" } ]'

norm "$REPORT_DIR/sca-correlated.json" '
  [ .[] | { tool: .tools[0], tools: .tools, rule: .id, title: (.pkg + " — " + .id),
            severity: (if (.severity == "UNKNOWN" or .severity == "-") then "MEDIUM" else .severity end),
            file: "(dependência)", line: null, kind: "dep", pkg: .pkg, cve: .id, detail: "",
            remediation: (if .fix != "-" then "Atualizar para " + .fix else "Sem versão corrigida informada pelas ferramentas" end) } ]'

norm "$REPORT_DIR/kics.json" '
  [ .queries[]? | . as $q | .files[]? | select($q.severity != "INFO" and $q.severity != "TRACE")
    | { tool: "kics", tools: ["kics"], rule: $q.query_name, title: $q.query_name, severity: $q.severity,
        file: .file_name, line: .line, kind: "iac", detail: (.actual_value // ""), remediation: "" } ]'

norm "$REPORT_DIR/checkov.json" '
  [ (if type == "array" then .[] else . end) | .results.failed_checks[]?
    | { tool: "checkov", tools: ["checkov"], rule: .check_id, title: (.check_name // .check_id),
        severity: ((.severity // "MEDIUM") | ascii_upcase), file: (.file_path // ""), line: (.file_line_range[0] // null),
        kind: "iac", detail: "", remediation: (.guideline // "") } ]'

norm "$REPORT_DIR/bandit.json" '
  [ .results[]? | { tool: "bandit", tools: ["bandit"], rule: .test_id, title: .issue_text, severity: .issue_severity,
                    file: .filename, line: .line_number, kind: "code", detail: "", remediation: "",
                    conf: (if .issue_confidence == "HIGH" then 1 elif .issue_confidence == "MEDIUM" then 0.8 else 0.6 end) } ]'

norm "$REPORT_DIR/gosec.json" '
  [ .Issues[]? | { tool: "gosec", tools: ["gosec"], rule: .rule_id, title: .details, severity: .severity,
                   file: .file, line: .line, kind: "code", detail: "", remediation: "" } ]'

norm "$REPORT_DIR/brakeman.json" '
  [ .warnings[]? | { tool: "brakeman", tools: ["brakeman"], rule: .warning_type, title: .message,
                     severity: (if .confidence == "High" then "HIGH" elif .confidence == "Medium" then "MEDIUM" else "LOW" end),
                     file: .file, line: .line, kind: "code", detail: "", remediation: "" } ]'

ZAP_JQ='
  [ .site[]?.alerts[]? | { tool: "zap", tools: ["zap"], rule: .name, title: .name,
      severity: ({"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}[(.riskcode // "1") | tostring] // "LOW"),
      file: (.instances[0].uri // "(dast)"), line: null, kind: "dast", detail: "", remediation: ((.solution // "") | gsub("<[^>]*>"; "")) } ]'
norm "$REPORT_DIR/zap.json" "$ZAP_JQ"
norm "$REPORT_DIR/zap-api.json" "$ZAP_JQ"

# retire.js: JS vendorizado/minificado (jquery.min.js em public/...) - vai
# para o grupo do pacote, junto com Trivy/Grype/OSV se eles tambem virem.
norm "$REPORT_DIR/retire.json" '
  [ (if type == "array" then . else (.data // []) end)[]? | .file as $f | .results[]? | . as $c | .vulnerabilities[]?
    | { tool: "retire", tools: ["retire"], rule: (((.identifiers.CVE // [])[0]) // .identifiers.summary // "retire"),
        title: ($c.component + "@" + ($c.version // "?") + " — " + (((.identifiers.CVE // [])[0]) // .identifiers.summary // "vulnerável")),
        severity: ((.severity // "medium") | ascii_upcase), file: "(dependência)", line: null, kind: "dep",
        pkg: $c.component, cve: (((.identifiers.CVE // [])[0]) // null),
        detail: ("Arquivo: " + ($f // "?")),
        remediation: (if (.below // "") != "" then "Atualizar " + $c.component + " para " + .below + " ou superior" else "" end) } ]'

# FindSecBugs (SpotBugs): so a categoria SECURITY
if [ -s "$REPORT_DIR/spotbugs.xml" ]; then
  n=$((n+1))
  bash "$SCRIPT_DIR/spotbugs-parse.sh" "$REPORT_DIR/spotbugs.xml" 2>/dev/null | awk -F'\t' '$2=="SECURITY"' \
    | jq -R -s '[ split("\n")[] | select(length > 0) | split("\t") as $c
        | ($c[5] | capture("^(?<f>.*):(?<l>[0-9]+)$") // {f: $c[5], l: null}) as $p
        | { tool: "findsecbugs", tools: ["findsecbugs"], rule: $c[2], title: $c[4], severity: $c[0],
            file: $p.f, line: $p.l, kind: "code", detail: (if $c[3] != "" then "CWE: " + $c[3] else "" end), remediation: "" } ]' \
    > "$WORK/norm-$n.json" 2>/dev/null || echo '[]' > "$WORK/norm-$n.json"
fi

norm "$REPORT_DIR/nuclei.json" '
  [ .[] | { tool: "nuclei", tools: ["nuclei"], rule: (.["template-id"] // "nuclei"), title: (.info.name // .["template-id"]),
            severity: ((.info.severity // "info") | ascii_upcase), file: (.["matched-at"] // .host // "(dast)"), line: null,
            kind: "dast", detail: "", remediation: "" } ]' jsonl

if [ "$n" -gt 0 ]; then jq -s 'add // []' "$WORK"/norm-*.json > "$WORK/items.json"; else echo '[]' > "$WORK/items.json"; fi

# Baselines: do SecOps (por alvo) e do proprio repositorio escaneado
BASES=()
[ -f "$SCRIPT_DIR/../config/baselines/$TARGET.json" ] && BASES+=("$SCRIPT_DIR/../config/baselines/$TARGET.json")
[ -n "$TP" ] && [ -f "$TP/.secops-baseline.json" ] && BASES+=("$TP/.secops-baseline.json")
if [ ${#BASES[@]} -gt 0 ]; then
  jq -s '[.[] | .suppress[]?]' "${BASES[@]}" > "$WORK/baseline.json" 2>/dev/null || echo '[]' > "$WORK/baseline.json"
else
  echo '[]' > "$WORK/baseline.json"
fi

# ---------------------------------------------------------------------------
# Superficie, score, agrupamento, baseline
# ---------------------------------------------------------------------------
jq -n \
  --slurpfile R "$RULES" --slurpfile I "$WORK/items.json" --slurpfile B "$WORK/baseline.json" \
  --slurpfile CDEV "$WORK/cdev.json" --slurpfile NPM "$WORK/npm.json" \
  --slurpfile PROJ "$WORK/proj.json" --slurpfile LROOTS "$WORK/lroots.json" \
  --arg tp "$TP" --arg repo "$REPO_TYPE" --arg target "$TARGET" '
  $R[0] as $R | $R.paths as $P | $R.confidence as $C | $B[0] as $BL
  | ($CDEV[0] | map({key: ., value: true}) | from_entries) as $cdev
  | ($NPM[0].all | map({key: ., value: true}) | from_entries) as $nall
  | ($NPM[0].runtime | map({key: ., value: true}) | from_entries) as $nrun
  | $PROJ[0] as $projs | $LROOTS[0] as $lroots
  # Dependencia npm de runtime: no navegador/SSR se o alvo tem frontend ou
  # Laravel com bundler; senao e um servico Node (backend).
  | (if ($projs | any(.type | IN("frontend", "laravel"))) then "bundle_cliente" else "backend" end) as $npm_surf

  | def rank: . as $s | ["CRITICAL","HIGH","MEDIUM","LOW","INFO"] | (index($s) // 4);
    def rel: (. // "") | tostring
      | (if $tp != "" then ltrimstr($tp + "/") else . end)
      | ltrimstr("/src/") | ltrimstr("../../src/") | ltrimstr("./");
    # Ward/StackShield/Larastan reportam relativo a raiz Laravel: prefixa.
    def fix_root:
      if ($lroots | length) == 1 and (.tool | IN("ward", "stackshield", "larastan"))
         and (.file | test("^\\(") | not) and .kind != "dep"
         and ((.file | startswith($lroots[0] + "/")) | not)
      then .file = $lroots[0] + "/" + .file else . end;
    # Projeto que contem o arquivo (raiz mais longa) e caminho relativo a ele.
    def locate:
      .file as $f
      | ([$projs[] | select(.root as $r | $r == "" or $f == $r or ($f | startswith($r + "/")))] | first) as $pj
      | .ptype = ($pj.type // "desconhecido")
      | .prel = (if ($pj.root // "") == "" then $f else ($f | ltrimstr($pj.root + "/")) end);
    def is_composer: (.pkg // "") | test("^[^@/][^/]*/[^/]+$");
    def surface:
      if .kind == "exposure" or .kind == "dast" then "exposto"
      elif .kind == "dep" then
        ((.pkg // "") | ascii_downcase) as $p
        | if is_composer then (if $cdev[$p] then "build_dev" else "backend" end)
          elif $nrun[$p] then $npm_surf
          elif $nall[$p] then "build_dev"
          elif ($p | test($R.npm_build_tools)) then "build_dev"
          else $npm_surf end
      elif .browser_secret then "bundle_cliente"
      elif (.prel | test($P.doc_gerada)) or .exemplo then "doc_gerada"
      elif (.prel | test($P.build_dev)) then "build_dev"
      elif (.prel | test($P.segredo)) then "segredo_versionado"
      elif .ptype == "frontend" and (.prel | test($P.frontend_src)) then "bundle_cliente"
      elif (.prel | test($P.publico)) then "publico"
      elif (.prel | test($P.infra)) or .kind == "iac" then "infra"
      else "backend" end;
    def conf: . as $i
      | ([$C.rule[] | . as $r
          | select($r.tool == $i.tool and ($i.rule | test($r.rule; "i"))
                   and (($r.path // "") == "" or ($i.prel | test($r.path; "i"))))
          | $r.value] | first)
        // $C.tool[$i.tool] // $C.default;
    def high_signal: .kind == "secret" and (.public_key | not) and ((.rule + " " + (.title // "")) | test($R.high_signal_secrets; "i"));
    # Em exemplo/doc escrita a mao, so detector especifico (AWS, chave privada...) mantem piso.
    def floored: high_signal and ((.exemplo | not) or .confv >= 1);
    def score_item:
      ($R.severity_base[.severity] // 25) as $b
      | ($R.surfaces[.surface].factor // 0.85) as $f0
      | (if floored and (.surface | IN("doc_gerada", "infra", "backend")) then ([$f0, 0.9] | max) else $f0 end) as $f
      | ($b * $f * .confv) as $raw
      | if .kind == "exposure" then ([$raw, (if (.severity | rank) <= 1 then 90 else $b end)] | max)
        elif .browser_secret then ([$raw, 85] | max)
        elif floored and (.prel | test($P.env_prod)) then ([$raw, 85] | max)
        elif floored and .surface == "segredo_versionado" then ([$raw, 80] | max)
        else $raw end;
    # Dependencia: 1 grupo por PACOTE. As ferramentas usam IDs diferentes para
    # a mesma falha (CVE, GHSA, PKSA, URL) e a acao e uma so: atualizar o pacote.
    def gkey:
      if .kind == "dep" and (.pkg // "") != "" then "dep|" + (.pkg | ascii_downcase)
      elif .public_key then .tools[0] + "|" + .rule + "|" + .file + "|publica:" + .key
      else .tools[0] + "|" + .rule + "|" + .file end;
    def prio($s): [$R.priorities[] | select($s >= .min)] | first | .id;
    def mkgroup:
      . as $g | (sort_by(-.raw)) as $s | $s[0] as $t
      | ($g | map(.tools[]) | unique) as $tools
      | ([$g[] | select(.tools != ["enlightn"])] | if length > 0 then . else $g end | map(.severity) | sort_by(rank) | .[0]) as $sev
      | ($t.raw + ([10, 5 * (($tools | length) - 1)] | min)) as $sc
      | (([$sc, 100] | min) + 0.5 | floor) as $score
      | if $t.kind == "dep" then
          ([$g[].cve | select(. != null) | tostring | select(test("^https?://") | not)] | unique) as $ids
          | ([$s[] | select(. as $x | $x.tool != "ward" and (($x.title | startswith(($x.pkg // "") + " — ")) | not))] | first // $t) as $disp
          | ([$s[].remediation | select(. != null and . != "" and (test("Sem versão|fora do range|composer update") | not))] | first
             // ([$g[].remediation | select(. != null and . != "")] | first) // "") as $rem0
          # Cada advisory traz a propria versao corrigida; mostrar todas evita
          # sugerir uma versao que ainda deixa outra falha aberta.
          | ([$g[].remediation // "" | scan("\\b[0-9]+\\.[0-9]+(?:\\.[0-9]+)?\\b")] | unique
             | sort_by(split(".") | map(tonumber? // 0))) as $vers
          | (if ($vers | length) > 1 then "Versões corrigidas sugeridas: " + ($vers | .[0:8] | join(", "))
                + ". Atualizar para a maior delas dentro da linha (major) que o projeto usa; conferir no Detalhamento SCA se alguma falha só tem correção em outra linha."
             else $rem0 end) as $rem
          | { fingerprint: $t.gk, score: $score, priority: prio($score),
              surface: $t.surface, surface_label: ($R.surfaces[$t.surface].label // $t.surface),
              severity: $sev, kind: "dep",
              title: (if ($ids | length) > 1 then "\($t.pkg): \($ids | length) vulnerabilidades — mais grave: \($disp.title)" else $disp.title end),
              rule: ($ids | join(" + ")), file: $t.file, lines: [], count: 1, tools: $tools,
              detail: ((if ($disp.detail // "") != "" then $disp.detail + " · " else "" end)
                       + (if ($ids | length) > 1 then "IDs: " + ($ids | .[0:12] | join(", ")) + (if ($ids | length) > 12 then ", …" else "" end) else "" end)),
              remediation: $rem, pkg: $t.pkg, advisories: $ids,
              cve: (if ($ids | length) == 1 then $ids[0] elif ($ids | length) > 1 then "\($ids | length) vulnerabilidades" else ($t.cve // "") end) }
        else
          ([$g[] | select(.tool != "ward" or .kind != "dep")] | first // $t) as $disp
          | { fingerprint: $t.gk, score: $score, priority: prio($score),
              surface: $t.surface, surface_label: ($R.surfaces[$t.surface].label // $t.surface),
              severity: $sev, kind: $t.kind, title: $disp.title, rule: ($g | map(.rule) | unique | join(" + ")), file: $t.file,
              lines: ([$g[].line | select(. != null) | tostring] | unique | .[0:15]),
              count: ([$g[] | .file + ":" + ((.line // "") | tostring)] | unique | length), tools: $tools,
              detail: (([$g[] | .note | select(. != null)] | first) as $n
                       | if $n then $n + (if ($disp.detail // "") != "" then " · " + $disp.detail else "" end) else ($disp.detail // "") end),
              remediation: ([$g[].remediation | select(. != null and . != "")] | first // ""),
              pkg: $t.pkg, cve: $t.cve }
        end;
    def baseline:
      . as $g
      | ([$BL[] | select(
            ((.fingerprint // "") != "" and .fingerprint == $g.fingerprint)
            or ((.fingerprint // "") == "" and ((.rule // "") != "" or (.path // "") != "")
                and ((.tool // "") as $t | $t == "" or ($g.tools | index($t)))
                and ((.rule // "") as $r | $r == "" or ($g.rule | test($r; "i")) or ($g.title | test($r; "i")))
                and ((.path // "") as $p | $p == "" or ($g.file | test($p)))))
         ] | first) as $m
      | . + { suppressed: ($m != null), suppressed_reason: ($m.reason // null) };

    [ $I[0][]
      | .file = (.file | rel)
      | .tools = (.tools // [.tool])
      | .rule = ((.rule // .title // "?") | tostring)
      | .title = ((.title // .rule) | tostring)
      | .severity = ((.severity // "MEDIUM") | ascii_upcase
                     | if . == "WARN" or . == "WARNING" or . == "UNKNOWN" then "MEDIUM" elif . == "ERROR" or . == "FATAL" then "HIGH" else . end)
      | fix_root | locate
      | .exemplo = (.prel | test($P.exemplo))
      | ((.key // "") | tostring) as $k
      | .public_key = (.kind == "secret" and $k != "" and ($k | test($R.secret_names.public_by_design; "i")))
      | .browser_secret = (.kind == "secret" and $k != "" and (.public_key | not) and ($k | test($R.secret_names.browser_exposed; "i")))
      | .note = (if .public_key then "Chave pública por design (\($k)): vai para o navegador de qualquer forma. Rotacionar só se o par SECRET também vazou."
                 elif .browser_secret then "\($k): variável com prefixo de bundle — o valor vai para o JavaScript entregue ao navegador."
                 else null end)
      | .surface = surface
      | .confv = (if .public_key then 0.25 else (.conf // conf) end)
      | .raw = score_item ] as $items0
  # Mesma linha apontada por ferramentas diferentes = um achado so (corroborado).
  # Fora de doc gerada/build: la o agrupamento por regra e o que reduz ruido.
  | def corro: .line != null and (.kind | IN("code", "secret", "config")) and (.surface | IN("doc_gerada", "build_dev") | not);
    ($items0 | map(select(corro))
     | group_by(.file + ":" + (.line | tostring))
     | map({key: (.[0].file + ":" + (.[0].line | tostring)), value: (map(.tool) | unique | length)}) | from_entries) as $LT
  | [ $items0[] | .gk = (if corro and (($LT[.file + ":" + (.line | tostring)] // 1) > 1)
                         then "loc|" + .file + ":" + (.line | tostring) else gkey end) ] as $items
  | ($items | group_by(.gk) | map(mkgroup) | map(baseline) | sort_by(-.score, .title)) as $groups
  | ($groups | map(select(.suppressed | not))) as $active
  | { summary: {
        target: $target, repo_type: $repo, projects: $projs, raw_items: ($items | length), groups: ($groups | length),
        active: ($active | length), suppressed: ($groups | map(select(.suppressed)) | length),
        top_score: ($active | map(.score) | max // 0),
        priorities: ([$R.priorities[] | .id as $id | {id: $id, label: .label, count: ($active | map(select(.priority == $id)) | length)}]),
        by_surface: ([$R.surfaces | to_entries[] | .key as $k
                      | {surface: $k, label: .value.label, factor: .value.factor,
                         groups: ($active | map(select(.surface == $k)) | length),
                         occurrences: ($active | map(select(.surface == $k) | .count) | add // 0),
                         p1p2: ($active | map(select(.surface == $k and (.priority == "P1" or .priority == "P2"))) | length)}]) },
      groups: $groups }
' > "$OUT" 2>"$WORK/err" || { echo "[triage] falhou: $(cat "$WORK/err")" >&2; exit 1; }

jq -r '.summary | "  [triage] \(.raw_items) ocorrências → \(.active) grupos ativos (\(.suppressed) na baseline). " + ([.priorities[] | "\(.id)=\(.count)"] | join(" "))' "$OUT"

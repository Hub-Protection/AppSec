#!/bin/bash
# === SecOps Laravel Scan ===
# Bateria especifica para projetos Laravel: falhas de codigo/configuracao e,
# principalmente, EXPOSICOES (rotas/arquivos/paineis que nao deveriam estar
# acessiveis - ex.: template padrao "welcome" servido em hom/prod).
#
# Uso:
#   laravel-scan.sh <source_dir> <report_dir> [--url <url>]... [--static-only]
#   laravel-scan.sh --probe-only <report_dir> --url <url>... [--fail-on high]
#
#   --url <url>     ambiente a validar com probe HTTP (repetivel: hom, prod...)
#   --static-only   nao roda as ferramentas em container (so checagens locais)
#   --probe-only    so o probe HTTP (validacao de BO de exposicao); sai com
#                   codigo 2 se houver exposicao >= --fail-on (padrao: high)
#                   e 3 se nenhuma URL respondeu (inconclusivo)
#
# Chamado por scan.sh/dast.sh (via lib-scan.sh) e por laravel-check.sh.
#
# Variaveis opcionais:
#   LARAVEL_PHP_IMAGE   imagem com php+composer (padrao composer:2). Use a
#                       imagem da propria app se faltar extensao (ext-mongodb...)
#   LARAVEL_ENV_FILE    .env usado para bootar a app no Larastan/StackShield
#                       (padrao: .env.example do projeto)
#   LARASTAN=1          liga o Larastan (desligado por padrao: e qualidade de
#                       codigo, ja coberto no dev/SonarQube - nao e checagem de seguranca)
#   LARASTAN_LEVEL      nivel do PHPStan quando ligado (padrao 5)
#   STACKSHIELD=1       liga o StackShield (pacote composer stackshield/scanner,
#                       modo --offline numa COPIA do projeto). Desligado por padrao.
#   WARD_VERSION        versao do Ward (padrao latest); WARD_UPDATE=1 reinstala
#
# Saidas em <report_dir>:
#   composer-audit.json, enlightn.json, ward.json/ward.txt, larastan.json, stackshield.json
#   laravel-probe.json      todas as requisicoes do probe (evidencia de validacao)
#   laravel-findings.json   achados normalizados (consumido por triage.sh e pela aba Laravel)
#   laravel-defectdojo.json formato "Generic Findings Import" (sem dependencias:
#                           essas entram pelo parser nativo do Composer Audit)
#   laravel-meta.json, laravel-tool-status.json ("ok" | "error" | "skipped:<motivo>")

set -uo pipefail

SOURCE=""
PROBE_ONLY=false
STATIC_ONLY=false
FAIL_ON="high"
URLS=()

if [[ "${1:-}" == "--probe-only" ]]; then
  PROBE_ONLY=true
  REPORT_DIR="${2:?Uso: $0 --probe-only <report_dir> --url <url>...}"
  shift 2
else
  SOURCE="${1:?Uso: $0 <source_dir> <report_dir> [--url <url>]... [--static-only]}"
  REPORT_DIR="${2:?Uso: $0 <source_dir> <report_dir> [--url <url>]... [--static-only]}"
  shift 2
fi
while [[ $# -gt 0 ]]; do
  case $1 in
    --url) [[ -n "${2:-}" ]] && URLS+=("${2%/}"); shift 2;;
    --static-only) STATIC_ONLY=true; shift;;
    --fail-on) FAIL_ON="${2,,}"; shift 2;;
    *) shift;;
  esac
done

mkdir -p "$REPORT_DIR/logs"
REPORT_DIR="$(cd "$REPORT_DIR" && pwd)"
[[ -n "$SOURCE" ]] && SOURCE="$(cd "$SOURCE" && pwd)"

PHP_IMAGE="${LARAVEL_PHP_IMAGE:-docker.io/library/composer:2}"
GO_IMAGE="docker.io/library/golang:1"
LARASTAN_LEVEL="${LARASTAN_LEVEL:-5}"
# Larastan e qualidade de codigo (tipos/logica), nao seguranca: ja roda no
# ambiente de dev e vai para o SonarQube. Aqui so roda se pedido (LARASTAN=1).
RUN_LARASTAN="${LARASTAN:-0}"
RUN_STACKSHIELD="${STACKSHIELD:-0}"

FINDINGS_TMP=$(mktemp)
PROBE_TMP=$(mktemp)
BODY_TMP=$(mktemp)
trap 'rm -f "$FINDINGS_TMP" "$PROBE_TMP" "$BODY_TMP"' EXIT

# ---------------------------------------------------------------------------
# Status por ferramenta - mesma semantica do lib-scan.sh:
#   ok | error | skipped:<motivo>   (o motivo aparece na aba Laravel)
# ---------------------------------------------------------------------------
declare -A TOOL_STATUS=()
LARAVEL_TOOLS=(laravel-static laravel-probe composer-audit enlightn ward larastan stackshield)

mark_error() {
  TOOL_STATUS["$1"]="error"
  echo "  [ERRO] $1 não executou de verdade: $2 (log: $REPORT_DIR/logs/$1.log)"
}
mark_skipped() {
  [[ "${TOOL_STATUS[$1]:-}" == "error" ]] && return
  TOOL_STATUS["$1"]="skipped:$2"
  echo "  [SKIP] $1: $2"
}
mark_ok() {
  [[ "${TOOL_STATUS[$1]:-}" == "error" ]] && return
  TOOL_STATUS["$1"]="ok"
}

# add_finding <tool> <SEV> <categoria> <titulo> <local> <detalhe> <correcao> [cwe]
add_finding() {
  jq -n -c --arg tool "$1" --arg severity "$2" --arg category "$3" --arg title "$4" \
    --arg location "$5" --arg detail "$6" --arg remediation "$7" --arg cwe "${8:-}" \
    '{tools:[$tool], severity:$severity, category:$category, title:$title,
      location:$location, detail:$detail, remediation:$remediation,
      cwe:(if $cwe == "" then null else $cwe end)}' >> "$FINDINGS_TMP"
}

rel() { local p="$1"; p="${p#"$SOURCE"/}"; printf '%s' "$p"; }

# ===========================================================================
# DETECCAO - todas as raizes Laravel (artisan + laravel/framework) ate 4
# niveis abaixo do alvo: cobre REPO apontando para uma pasta com varios
# projetos (ex.: spirit-backend/ + spirit-admin/).
# ===========================================================================
ROOTS=()
if [[ -n "$SOURCE" ]]; then
  while IFS= read -r a; do
    d=$(dirname "$a")
    grep -q '"laravel/framework"' "$d/composer.json" 2>/dev/null && ROOTS+=("$d")
  done < <(find "$SOURCE" -maxdepth 4 -name artisan -type f -not -path '*/vendor/*' -not -path '*/node_modules/*' 2>/dev/null | awk '{ print length, $0 }' | sort -n | cut -d' ' -f2-)
fi

write_meta() {
  local roots_json urls_json fw=""
  roots_json=$(for r in "${ROOTS[@]+"${ROOTS[@]}"}"; do
      if [[ "$r" == "$SOURCE" ]]; then echo "."; else rel "$r"; echo; fi
    done | jq -R -s 'split("\n") | map(select(length>0))')
  urls_json=$(printf '%s\n' "${URLS[@]+"${URLS[@]}"}" | jq -R -s 'split("\n") | map(select(length>0))')
  [[ ${#ROOTS[@]} -gt 0 ]] && fw=$(jq -r '.require["laravel/framework"] // ""' "${ROOTS[0]}/composer.json" 2>/dev/null)
  # root/framework: primeira raiz (compatibilidade com ai-review.sh e laravel-tab.sh)
  jq -n --argjson roots "$roots_json" --argjson urls "$urls_json" --argjson probe_only "$PROBE_ONLY" --arg fw "$fw" \
    '{detected: (($roots|length) > 0), roots:$roots, root:($roots[0] // null), framework:$fw,
      urls:$urls, probe_only:$probe_only}' > "$REPORT_DIR/laravel-meta.json"
}

write_status() {
  local args=() t
  for t in "${LARAVEL_TOOLS[@]}"; do
    [[ -n "${TOOL_STATUS[$t]:-}" ]] && args+=(--arg "$t" "${TOOL_STATUS[$t]}")
  done
  jq -n '$ARGS.named' "${args[@]+"${args[@]}"}" > "$REPORT_DIR/laravel-tool-status.json"
}

NO_ROOTS=false
if ! $PROBE_ONLY && [[ ${#ROOTS[@]} -eq 0 ]]; then
  echo "  Não é um projeto Laravel (nenhum artisan com laravel/framework) - checagens de código puladas."
  if [[ ${#URLS[@]} -eq 0 ]]; then
    for t in "${LARAVEL_TOOLS[@]}"; do mark_skipped "$t" "não é projeto Laravel" >/dev/null; done
    write_meta
    echo '[]' > "$REPORT_DIR/laravel-findings.json"
    echo '[]' > "$REPORT_DIR/laravel-probe.json"
    write_status
    exit 0
  fi
  # Codigo nao e Laravel, mas a URL pode ser (ex.: front Nuxt + API Laravel em outro repo)
  NO_ROOTS=true
fi

# ===========================================================================
# 1. CHECAGENS ESTATICAS DE EXPOSICAO/CONFIGURACAO (sem docker)
# Foco no que as ferramentas genericas nao pegam: o que fica PUBLICO quando a
# app sobe. Padroes de codigo (SQL raw, {!! !!}, $guarded=[], env() fora de
# config/, dd() em rotas...) ficam nas regras laravel-* do Semgrep
# (config/semgrep-laravel.yml), para nao contar duas vezes o mesmo achado.
# ===========================================================================
static_checks() {
  local R="$1" P f line

  # --- Rota servindo o template padrao (welcome) - o BO original ---
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    f="${line%%:*}"; P="${line#*:}"; P="${P%%:*}"
    add_finding laravel-static HIGH "Exposição de rota/template" \
      "Rota pública servindo o template padrão do Laravel (welcome)" \
      "$(rel "$f"):$P" \
      "A view 'welcome' é a página de boas-vindas do scaffold. Exposta, confirma o framework/stack para atacantes e indica rota esquecida do setup inicial." \
      "Remover a rota (ou responder 404 / redirecionar para o front) e apagar resources/views/welcome.blade.php. Validar no ambiente com: make laravel-check URL=<url>" 489
  done < <(grep -rnE "view\(\s*['\"]welcome['\"]|Route::view\([^,]+,\s*['\"]welcome['\"]" "$R/routes" 2>/dev/null)

  f="$R/resources/views/welcome.blade.php"
  if [[ -f "$f" ]] && grep -qE "laravel\.com/docs|Laracasts|<title>Laravel</title>" "$f"; then
    add_finding laravel-static LOW "Exposição de rota/template" \
      "Template padrão do Laravel ainda presente no código" "$(rel "$f")" \
      "Mesmo sem rota hoje, qualquer Route::view/return view('welcome') futura volta a expor a página." \
      "Apagar o arquivo se não for usado." 489
  fi

  # --- Rotas de teste/debug registradas ---
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    f="${line%%:*}"; P="${line#*:}"; P="${P%%:*}"
    add_finding laravel-static MEDIUM "Exposição de rota/template" "Rota de teste/debug registrada" "$(rel "$f"):$P" \
      "Rotas como /test, /debug, /tmp, /phpinfo costumam ficar sem autenticação e expor estado interno." \
      "Remover a rota ou restringir a APP_ENV=local." 489
  done < <(grep -rnE "Route::(get|post|any|match|put|delete)\s*\(\s*['\"]/?(test|teste|debug|tmp|temp|phpinfo|info)(/|['\"])" "$R/routes" 2>/dev/null | head -30)

  # --- Arquivos indevidos em public/ (servidos diretamente pelo webserver) ---
  if [[ -d "$R/public" ]]; then
    while IFS= read -r f; do
      [[ -z "$f" ]] && continue
      if grep -qE "phpinfo\s*\(" "$f" 2>/dev/null; then
        add_finding laravel-static CRITICAL "Exposição de arquivo" "phpinfo() acessível em public/" "$(rel "$f")" \
          "Expõe versões, variáveis de ambiente e secrets do servidor." "Remover o arquivo." 200
      else
        add_finding laravel-static HIGH "Exposição de arquivo" "Script PHP executável em public/ além do index.php" "$(rel "$f")" \
          "Todo .php em public/ é executado sem passar pelo roteamento/middlewares do Laravel (sem auth, sem CSRF)." \
          "Mover a lógica para uma rota/controller protegido e remover o arquivo de public/." 552
      fi
    done < <(find "$R/public" -name "*.php" -not -path "$R/public/index.php" -not -path "*/vendor/*" 2>/dev/null)

    while IFS= read -r f; do
      [[ -z "$f" ]] && continue
      add_finding laravel-static HIGH "Exposição de arquivo" "Arquivo sensível dentro de public/" "$(rel "$f")" \
        "Qualquer arquivo em public/ é baixável por URL direta." "Remover de public/ (e do histórico git se tiver secrets)." 538
    done < <(find "$R/public" \( -name ".env*" -o -name "*.sql" -o -name "*.sql.gz" -o -name "*.dump" -o -name "*.log" -o -name "*.bak" -o -name "*.old" -o -name "*.swp" \
      -o -name "*.zip" -o -name "*.tar" -o -name "*.tar.gz" -o -name "*.tgz" -o -name "*.7z" -o -name "*.rar" -o -name "*.sqlite" \
      -o -name "composer.json" -o -name "composer.lock" -o -name ".git" -o -name "*.pem" -o -name "*.key" \) 2>/dev/null)

    local html_list html_n
    html_list=$(find "$R/public" -name "*.html" -not -name "index.html" -not -path "*/build/*" 2>/dev/null | head -200)
    html_n=$(printf '%s' "$html_list" | grep -c . || true)
    if [[ "$html_n" -gt 0 ]]; then
      add_finding laravel-static MEDIUM "Exposição de rota/template" \
        "$html_n página(s) HTML estática(s) em public/ (template/demo/docs servidos sem autenticação)" \
        "$(rel "$(dirname "$(printf '%s\n' "$html_list" | head -1)")")/" \
        "Exemplos: $(printf '%s\n' "$html_list" | head -5 | while IFS= read -r x; do printf '%s; ' "$(rel "$x")"; done)" \
        "Remover páginas de demonstração do template (AdminLTE, Metronic etc.) e docs estáticas; servir docs só atrás de autenticação." 552
    fi

    while IFS= read -r f; do
      [[ -z "$f" ]] && continue
      add_finding laravel-static MEDIUM "Exposição de arquivo" "Documento/planilha servido publicamente sem autenticação" "$(rel "$f")" \
        "Arquivos em public/ não passam por autorização. Confirmar se o conteúdo é realmente público." \
        "Se não for público: mover para storage/ e servir por rota autenticada (Storage::download / URL temporária)." 552
    done < <(find "$R/public" \( -name "*.pdf" -o -name "*.xlsx" -o -name "*.xls" -o -name "*.csv" -o -name "*.doc" -o -name "*.docx" \) -not -path "*/vendor/*" 2>/dev/null | head -50)

    if [[ -d "$R/public/storage" && ! -L "$R/public/storage" ]]; then
      add_finding laravel-static MEDIUM "Exposição de arquivo" "public/storage é diretório real (não symlink)" "$(rel "$R/public/storage")" \
        "Uploads gravados direto em public/ ficam acessíveis sem controle." "Usar php artisan storage:link e guardar privados em storage/app/private." 552
    fi
  fi

  # --- Pacotes de debug/inspecao em "require" (vao para producao) ---
  if [[ -f "$R/composer.json" ]]; then
    local pkg sev why
    while IFS=$'\t' read -r pkg sev why; do
      if jq -e --arg p "$pkg" '.require[$p] != null' "$R/composer.json" >/dev/null 2>&1; then
        add_finding laravel-static "$sev" "Configuração" "Pacote de debug/inspeção em require (produção): $pkg" "$(rel "$R/composer.json")" \
          "$why" "Mover para require-dev e garantir composer install --no-dev no deploy; se precisar em produção, proteger com gate/autenticação." 489
      fi
    done <<'PKGS'
laravel/telescope	HIGH	Painel /telescope expõe requests, queries, payloads e exceptions se o gate não for restrito.
barryvdh/laravel-debugbar	HIGH	Debugbar injeta queries, sessão e variáveis na página quando APP_DEBUG=true.
spatie/laravel-ignition	HIGH	Página de erro detalhada; versões antigas tinham RCE (CVE-2021-3129) via /_ignition/execute-solution.
facade/ignition	CRITICAL	Pacote legado vulnerável a RCE (CVE-2021-3129) quando APP_DEBUG=true.
itsgoingd/clockwork	HIGH	Expõe requests, queries e logs via /__clockwork.
beyondcode/laravel-dump-server	MEDIUM	Servidor de dumps de desenvolvimento; não deve existir em produção.
laravel/pail	LOW	Ferramenta de tail de logs para desenvolvimento.
opcodesio/log-viewer	MEDIUM	Painel /log-viewer expõe logs (stack traces, dados pessoais) se não protegido.
rap2hpoutre/laravel-log-viewer	MEDIUM	Rota de visualização de logs sem autenticação por padrão.
darkaonline/l5-swagger	MEDIUM	Publica documentação Swagger em /api/documentation.
knuckleswtf/scribe	LOW	Gera documentação da API; confirmar que as rotas de docs exigem autenticação.
PKGS
  fi

  # --- Paineis com gate liberado (Telescope/Horizon/Pulse) ---
  for f in "$R"/app/Providers/TelescopeServiceProvider.php "$R"/app/Providers/HorizonServiceProvider.php "$R"/app/Providers/AppServiceProvider.php; do
    [[ -f "$f" ]] || continue
    if grep -A8 -E "Gate::define\(\s*['\"](viewTelescope|viewHorizon|viewPulse)" "$f" | grep -qE 'return\s+true\s*;'; then
      add_finding laravel-static HIGH "Exposição de rota/template" "Gate do painel (Telescope/Horizon/Pulse) retorna true para qualquer usuário" \
        "$(rel "$f"):$(grep -nE "viewTelescope|viewHorizon|viewPulse" "$f" | head -1 | cut -d: -f1)" \
        "Com o gate liberado, o painel fica acessível a qualquer usuário autenticado (ou a qualquer um, conforme o middleware)." \
        "Restringir o gate a e-mails/roles de administradores." 284
    fi
  done

  # --- Documentacao da API (Scribe) publicada sem middleware ---
  for f in "$R"/config/scribe*.php; do
    [[ -f "$f" ]] || continue
    if grep -qE "'add_routes'\s*=>\s*true" "$f" && grep -qE "'middleware'\s*=>\s*\[\s*\]" "$f"; then
      add_finding laravel-static HIGH "Exposição de rota/template" "Documentação da API (Scribe) registrada sem middleware de autenticação" "$(rel "$f")" \
        "add_routes=true com middleware vazio publica /docs, /docs.postman e /docs.openapi para qualquer um." \
        "Definir 'middleware' => ['auth...'] ou servir as docs por rotas próprias protegidas." 200
    fi
    if grep -qE "'type'\s*=>\s*'static'" "$f"; then
      add_finding laravel-static MEDIUM "Exposição de rota/template" "Scribe em modo static gera docs em public/docs (sem autenticação)" "$(rel "$f")" \
        "O HTML/Postman/OpenAPI gerado fica em public/ e é servido diretamente." "Usar type 'laravel' com rotas protegidas." 200
    fi
  done

  # --- APP_DEBUG / APP_KEY em arquivos .env ---
  local tracked env_name app_env
  while IFS= read -r f; do
    [[ -z "$f" ]] && continue
    env_name=$(basename "$f")
    [[ "$env_name" == ".env.example" || "$env_name" == ".env.testing" ]] && continue
    tracked="unknown"
    if [[ -e "$R/.git" || -e "$SOURCE/.git" ]]; then
      if git -C "$(dirname "$f")" ls-files --error-unmatch "$env_name" >/dev/null 2>&1; then tracked="yes"; else tracked="no"; fi
    fi
    app_env=$(grep -E "^\s*APP_ENV\s*=" "$f" | tail -1 | cut -d= -f2- | tr -d "\"' \r" | tr 'A-Z' 'a-z')
    if grep -qiE "^\s*APP_DEBUG\s*=\s*\"?true" "$f" && [[ ! "$app_env" =~ ^(local|dev|development|testing|test)$ ]]; then
      add_finding laravel-static CRITICAL "Configuração" "APP_DEBUG=true com APP_ENV=${app_env:-indefinido}" "$(rel "$f")" \
        "Em ambiente não-local, debug ativo exibe stack trace, queries e variáveis de ambiente em qualquer erro." \
        "APP_DEBUG=false em hom/stg/prod." 489
    fi
    if [[ "$tracked" != "no" ]] && grep -qE "^\s*APP_KEY\s*=\s*\"?base64:[A-Za-z0-9+/]{20,}" "$f"; then
      add_finding laravel-static "$([[ "$tracked" == yes ]] && echo HIGH || echo MEDIUM)" "Configuração" \
        "APP_KEY presente em arquivo .env $([[ "$tracked" == yes ]] && echo 'versionado no git' || echo '(não foi possível confirmar se está versionado)')" "$(rel "$f")" \
        "Com a APP_KEY é possível forjar/decifrar cookies e payloads criptografados (vetor de RCE via desserialização em versões antigas)." \
        "Rotacionar a APP_KEY do ambiente afetado e remover o arquivo do repositório/histórico." 321
    fi
  done < <(find "$R" -maxdepth 1 -name ".env*" -type f 2>/dev/null)

  # --- Defaults inseguros em config/ ---
  f="$R/config/app.php"
  if [[ -f "$f" ]]; then
    if grep -qE "'debug'\s*=>.*env\(\s*'APP_DEBUG'\s*,\s*true\s*\)" "$f"; then
      add_finding laravel-static HIGH "Configuração" "config/app.php: debug com default true" "$(rel "$f")" \
        "Se APP_DEBUG não estiver definido no ambiente, a app sobe em modo debug." "Default false: env('APP_DEBUG', false)." 1188
    fi
    if grep -qE "['\"]debug['\"]\s*=>\s*true" "$f"; then
      add_finding laravel-static HIGH "Configuração" "config/app.php: debug forçado (ignora APP_DEBUG)" "$(rel "$f"):$(grep -nE "['\"]debug['\"]\s*=>\s*true" "$f" | head -1 | cut -d: -f1)" \
        "A app roda em modo debug em qualquer ambiente." "'debug' => (bool) env('APP_DEBUG', false)." 489
    fi
    if grep -qE "['\"]key['\"]\s*=>\s*['\"]base64:" "$f"; then
      add_finding laravel-static CRITICAL "Configuração" "config/app.php: APP_KEY hardcoded" "$(rel "$f"):$(grep -nE "['\"]key['\"]\s*=>\s*['\"]base64:" "$f" | head -1 | cut -d: -f1)" \
        "A chave de criptografia fica no código-fonte e é igual em todos os ambientes." "Ler de env('APP_KEY') e rotacionar a chave exposta." 321
    fi
  fi

  f="$R/config/cors.php"
  if [[ -f "$f" ]]; then
    local origins
    origins=$(awk "/'allowed_origins'/,/\]/" "$f" | grep -v "^\s*//")
    if printf '%s' "$origins" | grep -qE "['\"]\*['\"]"; then
      if grep -qE "'supports_credentials'\s*=>\s*true" "$f"; then
        add_finding laravel-static HIGH "Configuração" "CORS: allowed_origins '*' com supports_credentials=true" "$(rel "$f")" \
          "Qualquer site pode fazer requisições autenticadas em nome do usuário logado." "Listar explicitamente as origens confiáveis." 942
      else
        add_finding laravel-static MEDIUM "Configuração" "CORS: allowed_origins '*'" "$(rel "$f")" \
          "Qualquer origem pode ler respostas da API." "Listar explicitamente as origens confiáveis." 942
      fi
    fi
  fi

  f="$R/config/session.php"
  if [[ -f "$f" ]]; then
    grep -qE "'http_only'\s*=>\s*(false|env\([^,]+,\s*false\))" "$f" && add_finding laravel-static MEDIUM "Configuração" \
      "Cookie de sessão sem HttpOnly" "$(rel "$f")" "Cookie de sessão legível por JavaScript (roubo via XSS)." "'http_only' => true." 1004
    grep -qE "'secure'\s*=>\s*(false|env\([^,)]+,\s*false\)|env\(\s*'SESSION_SECURE_COOKIE'\s*\))" "$f" && add_finding laravel-static LOW "Configuração" \
      "Cookie de sessão sem flag Secure por padrão" "$(rel "$f")" "Depende de SESSION_SECURE_COOKIE=true em cada ambiente HTTPS." \
      "Garantir SESSION_SECURE_COOKIE=true em hom/prod (ou default true)." 614
  fi

  # --- Webserver com docroot fora de public/ (expõe .env, storage, vendor) ---
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    add_finding laravel-static CRITICAL "Exposição de rota/template" "Webserver com document root fora de public/" "$(rel "${line%%:*}"):$(echo "$line" | cut -d: -f2)" \
      "Com o docroot na raiz do projeto, .env, storage/logs e vendor ficam baixáveis." "Apontar root/DocumentRoot para <projeto>/public." 538
  done < <(grep -rnE "^\s*(root|DocumentRoot)\s+\S+" "$R" --include="*.conf" --include="nginx*" --include="*.vhost" --include="Caddyfile" 2>/dev/null \
            | grep -v "/vendor/" | grep -vE "(root|DocumentRoot)\s+\S*/public/?\s*;?\s*\"?$" | grep -vE "^\S+:\s*#")

  # --- Servidor de desenvolvimento em imagem/processo de deploy ---
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    add_finding laravel-static MEDIUM "Configuração" "php artisan serve usado em container/processo de deploy" "$(rel "${line%%:*}"):$(echo "$line" | cut -d: -f2)" \
      "O servidor embutido do PHP é single-thread e não é feito para produção." "Usar php-fpm + nginx/Octane." 1188
  done < <(grep -rnE "artisan\s+serve" "$R" --include="Dockerfile*" --include="dockerfile*" --include="*.conf" --include="docker-compose*.yml" --include="Procfile" 2>/dev/null | grep -v "/vendor/")
}

# ===========================================================================
# 2. PROBE HTTP - valida exposicao REAL no ambiente (hom/prod). So GET.
# Exige assinatura no corpo da resposta, nao so status 200, e compara com um
# caminho aleatorio (controle de soft-404): front SPA / rota catch-all devolve
# 200 para qualquer caminho e geraria falso positivo.
# ===========================================================================
PROBE_UA="SecOps-Laravel-Probe/1.0"
CTRL_CODE=""; CTRL_SIZE=""

# fetch <url> [accept] -> corpo em $BODY_TMP, imprime o status HTTP
fetch() {
  local code
  code=$(curl -sk -m 15 -A "$PROBE_UA" -H "Accept: ${2:-text/html,*/*}" -r 0-262143 -o "$BODY_TMP" -w '%{http_code}' "$1" 2>>"$REPORT_DIR/logs/laravel-probe.log") || code="${code:-000}"
  [[ "$code" == "206" ]] && code=200
  printf '%s' "${code:-000}"
}

record_probe() { # record_probe <base> <path> <code> <exposed> <sev> <titulo> <correcao> [cwe]
  jq -n -c --arg url "$1" --arg path "$2" --arg code "$3" --argjson exposed "$4" \
    --arg severity "$5" --arg title "$6" --arg remediation "$7" --arg cwe "${8:-}" \
    '{url:$url, path:$path, http_code:$code, exposed:$exposed, severity:$severity, title:$title, remediation:$remediation, cwe:$cwe}' >> "$PROBE_TMP"
  if [[ "$4" == "true" ]]; then
    add_finding laravel-probe "$5" "Exposição HTTP (validada)" "$6" "$1$2" "HTTP $3 com assinatura confirmada no corpo da resposta." "$7" "${8:-}"
  fi
}

probe() {
  # probe <base_url> <path> <codes_regex> <SEV> <regex_corpo> <titulo> <correcao> [accept] [cwe]
  local base="$1" path="$2" codes="$3" sev="$4" rx="$5" title="$6" fix="$7" accept="${8:-text/html,*/*}" cwe="${9:-}"
  local code size exposed=false
  code=$(fetch "$base$path" "$accept"); size=$(wc -c < "$BODY_TMP")
  if [[ "$code" =~ ^($codes)$ ]] && grep -aqiE -- "$rx" "$BODY_TMP" 2>/dev/null; then
    exposed=true
    # soft-404: mesma resposta do caminho aleatorio -> nao e exposicao real
    # ("/" fica de fora: um fallback que serve o welcome para tudo E exposicao)
    if [[ "$path" != "/" && "$code" == "200" && "$CTRL_CODE" == "200" && "$size" -eq "$CTRL_SIZE" ]]; then exposed=false; fi
  fi
  record_probe "$base" "$path" "$code" "$exposed" "$sev" "$title" "$fix" "$cwe"
}

probe_url() {
  local U="$1" rnd="secops-probe-$RANDOM$RANDOM"
  local ENVRX='^\s*(APP_KEY|APP_ENV|DB_PASSWORD|DB_HOST|DB_USERNAME)\s*='
  echo "  [*] Probe HTTP: $U"

  # Controle de soft-404
  CTRL_CODE=$(fetch "$U/$rnd-ctrl"); CTRL_SIZE=$(wc -c < "$BODY_TMP")

  probe "$U" "/" "200" HIGH "<title>Laravel</title>|laravel\.com/docs|Laracasts" \
    "Template padrão do Laravel (welcome) acessível" "Remover a rota '/' que retorna view('welcome') e o arquivo welcome.blade.php." "" 489
  probe "$U" "/" "200" HIGH "phpdebugbar|PhpDebugBar" \
    "Laravel Debugbar injetado nas páginas" "Remover debugbar de produção (require-dev) e APP_DEBUG=false." "" 489
  probe "$U" "/$rnd" "404|500" CRITICAL "\"exception\"\s*:\s*\"|\"trace\"\s*:\s*\[|vendor/laravel/framework|symfony/http-kernel" \
    "APP_DEBUG ativo: erro expõe exception/stack trace (JSON)" "APP_DEBUG=false no ambiente." "application/json" 489
  probe "$U" "/$rnd" "404|500" CRITICAL "Whoops|ignition-|vendor/laravel/framework|symfony/http-kernel" \
    "APP_DEBUG ativo: página de erro detalhada (Ignition/Whoops)" "APP_DEBUG=false no ambiente." "" 489

  local p
  for p in /.env /.env.production /.env.prod /.env.hom /.env.homolog /.env.staging /.env.stg /.env.backup /.env.bak /.env.old /.env.save /.env.local; do
    probe "$U" "$p" "200" CRITICAL "$ENVRX" "Arquivo $p acessível (credenciais/APP_KEY)" \
      "Bloquear dotfiles no webserver, conferir docroot em public/ e ROTACIONAR todas as credenciais expostas." "" 538
  done
  probe "$U" "/.env.example" "200" MEDIUM "$ENVRX" "Arquivo /.env.example acessível" "Docroot deve ser public/; bloquear dotfiles." "" 538
  probe "$U" "/storage/logs/laravel.log" "200" CRITICAL "\.(ERROR|WARNING|INFO|DEBUG|CRITICAL):|\[stacktrace\]" \
    "Log da aplicação (laravel.log) acessível" "Docroot em public/; nunca expor storage/logs." "" 532
  probe "$U" "/.git/config" "200" CRITICAL "\[core\]|repositoryformatversion" "Repositório .git acessível" "Bloquear /.git no webserver e não fazer deploy do .git." "" 538
  probe "$U" "/.git/HEAD" "200" CRITICAL "^ref: refs/" "Repositório .git acessível (HEAD)" "Bloquear /.git no webserver." "" 538
  probe "$U" "/artisan" "200" HIGH "LARAVEL_START|Illuminate" "Raiz do projeto exposta (artisan baixável)" "Apontar o docroot para public/." "" 538
  probe "$U" "/composer.json" "200" MEDIUM "\"require\"\s*:" "composer.json acessível (inventário de dependências)" "Apontar o docroot para public/." "" 200
  probe "$U" "/composer.lock" "200" MEDIUM "\"content-hash\"|\"packages\"" "composer.lock acessível (versões exatas das dependências)" "Apontar o docroot para public/." "" 200
  probe "$U" "/vendor/composer/installed.json" "200" MEDIUM "\"packages\"|\"install-path\"" "vendor/composer/installed.json acessível" "Apontar o docroot para public/." "" 200
  probe "$U" "/storage/" "200" HIGH "Index of /storage" "Listagem de diretório em /storage" "Desativar autoindex/Options Indexes." "" 548
  probe "$U" "/vendor/" "200" HIGH "Index of /vendor" "Listagem de diretório em /vendor" "Desativar autoindex e apontar docroot para public/." "" 548

  probe "$U" "/telescope" "200" CRITICAL "window\.Telescope|<title>[^<]*Telescope" "Laravel Telescope acessível" "Restringir o gate viewTelescope ou desabilitar Telescope no ambiente." "" 284
  probe "$U" "/horizon" "200" HIGH "window\.Horizon|<title>[^<]*Horizon" "Laravel Horizon acessível" "Restringir o gate viewHorizon." "" 284
  probe "$U" "/pulse" "200" MEDIUM "<title>[^<]*Pulse|livewire.*pulse" "Laravel Pulse acessível" "Restringir o gate viewPulse." "" 284
  probe "$U" "/_ignition/health-check" "200" CRITICAL "can_execute_commands" "Ignition health-check exposto (vetor do RCE CVE-2021-3129)" "APP_DEBUG=false e atualizar/remover ignition de produção." "application/json" 94
  probe "$U" "/_ignition/execute-solution" "405" HIGH "." "Rota /_ignition/execute-solution registrada" "APP_DEBUG=false e remover ignition de produção." "" 94
  probe "$U" "/_debugbar/assets/javascript" "200" HIGH "PhpDebugBar" "Rotas do Debugbar acessíveis" "Remover debugbar de produção." "" 489
  probe "$U" "/_debugbar/open" "200" HIGH "^\s*[\[{]" "Histórico do Debugbar acessível (/_debugbar/open)" "Remover debugbar de produção." "application/json" 489
  probe "$U" "/__clockwork/app" "200" HIGH "clockwork" "Clockwork acessível" "Remover clockwork de produção." "" 489
  probe "$U" "/__clockwork/latest" "200" HIGH "\"id\"|\"responseStatus\"" "Clockwork expõe a última requisição" "Remover clockwork de produção." "application/json" 489
  probe "$U" "/log-viewer" "200" HIGH "log-viewer|LogViewer" "Log Viewer acessível" "Proteger com autenticação/gate." "" 532
  probe "$U" "/logs" "200" HIGH "Laravel log viewer|log-viewer" "Visualizador de logs acessível em /logs" "Proteger com autenticação." "" 532

  probe "$U" "/docs" "200" MEDIUM "scribe|tryitout|swagger-ui|openapi" "Documentação da API acessível sem autenticação (/docs)" "Proteger docs com autenticação." "" 200
  probe "$U" "/docs.openapi" "200" MEDIUM "^openapi:|\"openapi\"" "Especificação OpenAPI acessível" "Proteger docs com autenticação." "" 200
  probe "$U" "/docs.postman" "200" MEDIUM "_postman_id|\"item\"\s*:" "Coleção Postman acessível" "Proteger docs com autenticação." "" 200
  probe "$U" "/docs/openapi.yaml" "200" MEDIUM "^openapi:" "OpenAPI estático (Scribe static) acessível" "Remover docs estáticas de public/." "" 200
  probe "$U" "/docs/collection.json" "200" MEDIUM "_postman_id" "Coleção Postman estática acessível" "Remover docs estáticas de public/." "" 200
  probe "$U" "/api/doc" "200" MEDIUM "scribe|tryitout|swagger-ui|openapi" "Documentação da API acessível sem autenticação (/api/doc)" "Proteger docs com autenticação." "" 200
  probe "$U" "/api/docs" "200" MEDIUM "scribe|tryitout|swagger-ui|openapi" "Documentação da API acessível sem autenticação (/api/docs)" "Proteger docs com autenticação." "" 200
  probe "$U" "/api/documentation" "200" MEDIUM "swagger-ui" "Swagger UI (l5-swagger) acessível" "Proteger docs com autenticação." "" 200

  for p in /phpinfo.php /info.php /test.php /php.php /i.php; do
    probe "$U" "$p" "200" CRITICAL "phpinfo\(\)|<title>PHP [0-9.]+ - phpinfo|PHP Version" "phpinfo() acessível em $p" "Remover o arquivo." "" 200
  done
  probe "$U" "/adminer.php" "200" HIGH "adminer" "Adminer (gerenciador de banco) acessível" "Remover do servidor." "" 284
  probe "$U" "/server-status" "200" MEDIUM "Apache Server Status" "Apache server-status acessível" "Restringir mod_status a localhost." "" 200
  for p in /backup.sql /dump.sql /database.sql /db.sql; do
    probe "$U" "$p" "200" CRITICAL "CREATE TABLE|INSERT INTO" "Dump de banco acessível em $p" "Remover o arquivo e tratar como vazamento." "" 530
  done
  for p in /backup.zip /www.zip /site.zip; do
    probe "$U" "$p" "200" HIGH "^PK" "Backup compactado acessível em $p" "Remover o arquivo do webroot." "" 530
  done

  # CVE-2017-9841: phpunit eval-stdin esquecido em vendor/ publico. GET vazio
  # responde 200 com corpo vazio (o script le stdin e nao imprime nada).
  local ep=/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php code size exposed=false
  code=$(fetch "$U$ep"); size=$(wc -c < "$BODY_TMP")
  if [[ "$code" == "200" && "$size" -eq 0 && ! ( "$CTRL_CODE" == "200" && "$CTRL_SIZE" -eq 0 ) ]]; then exposed=true; fi
  record_probe "$U" "$ep" "$code" "$exposed" CRITICAL "phpunit eval-stdin.php acessível (CVE-2017-9841, RCE)" \
    "Apontar o docroot para public/ e instalar com composer install --no-dev." 94
}

# ===========================================================================
# 3. FERRAMENTAS EM CONTAINER
# Caches em volume (removidos pelo make clear): secops-composer-home
# (COMPOSER_HOME=/tmp na imagem composer:2) e secops-go (/go).
# ===========================================================================
docker_run() { # docker_run <tool> <saida> docker-args...
  local tool="$1" out="$2"; shift 2
  local log="$REPORT_DIR/logs/$tool.log" rc=0
  docker run --rm "$@" > "$out" 2>>"$log" || rc=$?
  if [[ $rc -eq 125 ]] || grep -qiE "cannot connect to the docker daemon|permission denied while trying to connect|error during connect" "$log" 2>/dev/null; then
    mark_error "$tool" "Docker inacessível"
    return 1
  fi
  return 0
}

# require_json <tool> <arquivo> <filtro jq que precisa ser true>
require_json() {
  local tool="$1" file="$2" filter="$3"
  [[ "${TOOL_STATUS[$tool]:-}" == "error" ]] && return 1
  if [[ -s "$file" ]] && jq -e "$filter" "$file" >/dev/null 2>&1; then
    mark_ok "$tool"
  else
    mark_error "$tool" "saída ausente ou inválida"
    return 1
  fi
}

container_tools() {
  local R="$1" SUF="$2"

  # --- Composer Audit (advisories Packagist/GitHub sobre o composer.lock) ---
  echo "  [Laravel] Composer Audit..."
  if [[ -f "$R/composer.lock" ]]; then
    docker_run composer-audit "$REPORT_DIR/composer-audit$SUF.json" -v "$R:/app:ro" -w /app -e COMPOSER_NO_INTERACTION=1 "$PHP_IMAGE" \
      composer audit --locked --format=json --abandoned=report \
      && require_json composer-audit "$REPORT_DIR/composer-audit$SUF.json" 'has("advisories")' \
      && echo "    $(jq '[.advisories | if type=="object" then .[] else empty end | .[]?] | length' "$REPORT_DIR/composer-audit$SUF.json") advisory(ies)"
  else
    mark_skipped composer-audit "sem composer.lock em $(rel "$R")"
  fi

  # --- Enlightn Security Checker (base FriendsOfPHP). Binario em cache no volume. ---
  echo "  [Laravel] Enlightn Security Checker..."
  if [[ -f "$R/composer.lock" ]]; then
    docker_run enlightn "$REPORT_DIR/enlightn$SUF.json" -v "$R:/app:ro" -v secops-composer-home:/tmp -e COMPOSER_NO_INTERACTION=1 "$PHP_IMAGE" sh -c \
      '[ -x /tmp/vendor/bin/security-checker ] || composer global require -q enlightn/security-checker:^2 >&2; /tmp/vendor/bin/security-checker security:check /app/composer.lock --format=json' \
      && require_json enlightn "$REPORT_DIR/enlightn$SUF.json" 'type=="object" or type=="array"'
  else
    mark_skipped enlightn "sem composer.lock em $(rel "$R")"
  fi

  # --- Ward (scanner Laravel em Go). Tenta JSON (entra no score) e guarda o
  # texto (aba Laravel) - o schema do JSON do Ward nao e documentado.
  echo "  [Laravel] Ward..."
  local wout; wout="$REPORT_DIR/.out-ward$SUF"; mkdir -p "$wout" && chmod 777 "$wout"
  docker_run ward /dev/null -v "$R:/src:ro" -v "$wout:/out" -v secops-go:/go \
    -e WARD_VERSION="${WARD_VERSION:-latest}" -e WARD_UPDATE="${WARD_UPDATE:-0}" "$GO_IMAGE" \
    sh -c 'if [ ! -x /go/bin/ward ] || [ "$WARD_UPDATE" = 1 ]; then go install github.com/eljakani/ward@"$WARD_VERSION" 1>&2; fi
           /go/bin/ward init 1>&2 </dev/null || true
           mkdir -p /tmp/ward && cd /tmp/ward && touch /tmp/.mark
           /go/bin/ward scan /src > /out/ward.txt 2>&1 </dev/null || true
           /go/bin/ward scan /src --output json 1>&2 </dev/null || true
           f=$(find /tmp/ward /root/.ward -name "ward-report*.json" -newer /tmp/.mark 2>/dev/null | head -1)
           [ -n "$f" ] && cp "$f" /out/ward.json; true'
  if [[ "${TOOL_STATUS[ward]:-}" != "error" ]]; then
    sed 's/\x1b\[[0-9;]*[A-Za-z]//g' "$wout/ward.txt" > "$REPORT_DIR/ward$SUF.txt" 2>/dev/null || true
    if [[ -s "$wout/ward.json" ]] && jq -e 'type=="object" or type=="array"' "$wout/ward.json" >/dev/null 2>&1; then
      cp "$wout/ward.json" "$REPORT_DIR/ward$SUF.json"; mark_ok ward
    elif [[ -s "$REPORT_DIR/ward$SUF.txt" ]]; then
      mark_ok ward; echo "    Ward sem JSON - só a saída em texto (ward$SUF.txt) vai para a aba Laravel, fora do score."
    else
      mark_error ward "nenhuma saída (ver logs/ward.log)"
    fi
  fi
  rm -rf "$wout"

  # --- Larastan + StackShield: precisam da app instalada (vendor/) ---
  # Copia o projeto para um volume temporario: nunca rodamos composer
  # install/require dentro do repositorio escaneado.
  if [[ "$RUN_LARASTAN" != 1 ]]; then mark_skipped larastan "opcional - qualidade de código, já coberto no dev/SonarQube (LARASTAN=1 para ativar)"; fi
  if [[ "$RUN_STACKSHIELD" != 1 ]]; then mark_skipped stackshield "opcional - STACKSHIELD=1 para ativar (composer require stackshield/scanner numa cópia, modo --offline)"; fi
  [[ "$RUN_LARASTAN" == 1 || "$RUN_STACKSHIELD" == 1 ]] || return 0

  echo "  [Laravel] Preparando workspace (composer install) para Larastan/StackShield..."
  local VOL="secops-laravel-$$-$RANDOM" envmount=()
  [[ -n "${LARAVEL_ENV_FILE:-}" && -f "$LARAVEL_ENV_FILE" ]] && envmount=(-v "$(cd "$(dirname "$LARAVEL_ENV_FILE")" && pwd)/$(basename "$LARAVEL_ENV_FILE"):/secops.env:ro")
  docker volume create "$VOL" >/dev/null 2>>"$REPORT_DIR/logs/laravel-prepare.log"
  local prep_rc=0
  docker run --rm -v "$R:/src:ro" -v "$VOL:/work" "${envmount[@]+"${envmount[@]}"}" -v secops-composer-home:/tmp \
    -e COMPOSER_NO_INTERACTION=1 -e WITH_LARASTAN="$RUN_LARASTAN" -e WITH_STACKSHIELD="$RUN_STACKSHIELD" "$PHP_IMAGE" sh -c '
      set -e
      cp -a /src/. /work/ && rm -rf /work/vendor /work/node_modules /work/.git
      cd /work
      if [ -f /secops.env ]; then cp /secops.env .env; elif [ -f .env.example ]; then cp .env.example .env; else touch .env; fi
      if ! grep -qE "^APP_KEY=base64:" .env; then
        sed -i "/^APP_KEY=/d" .env; echo "APP_KEY=base64:$(head -c 32 /dev/urandom | base64)" >> .env
      fi
      composer install --no-progress --no-scripts --ignore-platform-reqs --prefer-dist
      if [ "$WITH_LARASTAN" = 1 ]; then
        composer require --dev --no-progress --no-scripts --ignore-platform-reqs -W larastan/larastan || touch .secops-larastan-failed
      fi
      if [ "$WITH_STACKSHIELD" = 1 ]; then
        composer require --dev --no-progress --no-scripts --ignore-platform-reqs -W stackshield/scanner || touch .secops-stackshield-failed
      fi
      php artisan package:discover || true
    ' > "$REPORT_DIR/logs/laravel-prepare.log" 2>&1 || prep_rc=$?

  if [[ $prep_rc -ne 0 ]]; then
    [[ "$RUN_LARASTAN" == 1 ]] && mark_error larastan "composer install falhou (ver logs/laravel-prepare.log)"
    [[ "$RUN_STACKSHIELD" == 1 ]] && mark_error stackshield "composer install falhou (ver logs/laravel-prepare.log)"
  else
    if [[ "$RUN_LARASTAN" == 1 ]]; then
      echo "  [Laravel] Larastan (nível $LARASTAN_LEVEL)..."
      docker_run larastan "$REPORT_DIR/larastan$SUF.json" -v "$VOL:/work" -e LEVEL="$LARASTAN_LEVEL" "$PHP_IMAGE" sh -c '
          cd /work
          [ -f .secops-larastan-failed ] && { echo "composer require larastan/larastan falhou" >&2; exit 1; }
          ext=vendor/larastan/larastan/extension.neon
          paths=""; for p in app routes; do [ -d "$p" ] && paths="$paths
    - $p"; done
          printf "includes:\n  - %s\nparameters:\n  level: %s\n  tmpDir: /tmp/phpstan\n  reportUnmatchedIgnoredErrors: false\n  paths:%s\n" "$ext" "$LEVEL" "$paths" > phpstan.secops.neon
          php -d memory_limit=2G vendor/bin/phpstan analyse -c phpstan.secops.neon --no-progress --error-format=json' \
        && require_json larastan "$REPORT_DIR/larastan$SUF.json" 'has("totals")'
    fi
    if [[ "$RUN_STACKSHIELD" == 1 ]]; then
      echo "  [Laravel] StackShield (config/runtime da app bootada, --offline)..."
      docker_run stackshield "$REPORT_DIR/stackshield$SUF.json" -v "$VOL:/work" "$PHP_IMAGE" sh -c '
          cd /work
          [ -f .secops-stackshield-failed ] && { echo "composer require stackshield/scanner falhou (requer Laravel 10+ / PHP 8.2+)" >&2; exit 1; }
          php artisan stackshield:scan --format=json --output=/tmp/stackshield.json --offline 1>&2 || true
          cat /tmp/stackshield.json' \
        && require_json stackshield "$REPORT_DIR/stackshield$SUF.json" 'has("results")'
    fi
  fi
  docker volume rm -f "$VOL" >/dev/null 2>&1 || true
}

# ===========================================================================
# EXECUCAO
# ===========================================================================
if $NO_ROOTS; then
  for t in laravel-static composer-audit enlightn ward larastan stackshield; do mark_skipped "$t" "não é projeto Laravel" >/dev/null; done
elif ! $PROBE_ONLY; then
  echo "  Projeto(s) Laravel:$(for r in "${ROOTS[@]}"; do if [[ "$r" == "$SOURCE" ]]; then printf '. '; else printf '%s ' "$(rel "$r")"; fi; done)"
  echo "  [Laravel] Checagens estáticas de exposição/configuração..."
  for r in "${ROOTS[@]}"; do static_checks "$r"; done
  mark_ok laravel-static
  echo "    $(grep -c . "$FINDINGS_TMP" || true) achado(s)"

  if $STATIC_ONLY; then
    for t in composer-audit enlightn ward larastan stackshield; do mark_skipped "$t" "--static-only"; done
  elif ! command -v docker >/dev/null 2>&1; then
    for t in composer-audit enlightn ward larastan stackshield; do mark_error "$t" "docker não encontrado"; done
  else
    i=0
    for r in "${ROOTS[@]}"; do
      i=$((i+1)); suf=""; [[ $i -gt 1 ]] && suf="-$i"
      [[ ${#ROOTS[@]} -gt 1 ]] && echo "  --- $(rel "$r") ---"
      container_tools "$r" "$suf"
    done
  fi
else
  for t in laravel-static composer-audit enlightn ward larastan stackshield; do TOOL_STATUS["$t"]="skipped:sem código-fonte (só probe HTTP)"; done
fi

if [[ ${#URLS[@]} -gt 0 ]]; then
  for u in "${URLS[@]}"; do probe_url "$u"; done
  if [[ -s "$PROBE_TMP" ]] && ! jq -s -e 'any(.http_code != "000")' "$PROBE_TMP" >/dev/null 2>&1; then
    mark_error laravel-probe "nenhuma URL respondeu (verifique VPN/rede/DNS)"
  else
    mark_ok laravel-probe
  fi
else
  mark_skipped laravel-probe "sem URL alvo (DAST= / LARAVEL_URL= / make laravel-check URL=...)"
fi
jq -s '.' "$PROBE_TMP" > "$REPORT_DIR/laravel-probe.json"

# ===========================================================================
# NORMALIZACAO - todas as ferramentas no mesmo formato
# {tools, severity, category, title, location, detail, remediation, cwe?, pkg?, cve?}
# ===========================================================================
NORM_DIR=$(mktemp -d)
jq -s '.' "$FINDINGS_TMP" > "$NORM_DIR/00-local.json"

for f in "$REPORT_DIR"/composer-audit*.json; do
  [[ -s "$f" ]] || continue
  jq '[ ((.advisories // {}) | if type=="object" then to_entries[] | .value[] else empty end
         | {tools:["composer-audit"], severity:((.severity // "high") | ascii_upcase),
            category:"Dependência", title:(.title // .advisoryId), location:("composer.lock — " + .packageName),
            detail:("Versões afetadas: " + (.affectedVersions // "?")), remediation:"Atualizar o pacote para versão fora do range afetado (composer update <pacote>).",
            pkg:.packageName, cve:(.cve // .advisoryId), link:(.link // null), cwe:"1035"}),
        ((.abandoned // {}) | if type=="object" then to_entries[]
         | {tools:["composer-audit"], severity:"LOW", category:"Dependência", title:("Pacote abandonado: " + .key),
            location:("composer.lock — " + .key), detail:"Sem manutenção: não receberá correções de segurança.",
            remediation:(if .value then "Migrar para " + (.value|tostring) else "Substituir por alternativa mantida." end), pkg:.key, cve:null, cwe:"1104"}
         else empty end) ]' "$f" > "$NORM_DIR/$(basename "$f")" 2>/dev/null || true
done

for f in "$REPORT_DIR"/enlightn*.json; do
  [[ -s "$f" ]] || continue
  jq '[ if type=="object" then to_entries[] | .key as $p | .value as $v | ($v.advisories // [] | if type=="object" then .[] else .[] end)
        | {tools:["enlightn"], severity:"MEDIUM", category:"Dependência", title:(.title // "Advisory"),
           location:("composer.lock — " + $p + " " + ($v.version // "")),
           detail:"Enlightn não informa severidade — confirmar no link do advisory.",
           remediation:("Atualizar o pacote (composer update " + $p + ")."), pkg:$p, cve:(.cve // .link), link:(.link // null), cwe:"1035"}
        else empty end ]' "$f" > "$NORM_DIR/$(basename "$f")" 2>/dev/null || true
done

# Ward: o schema do JSON nao e documentado publicamente - leitura defensiva
# com os nomes de campo mais provaveis. Ver ward.json bruto se vier vazio.
for f in "$REPORT_DIR"/ward*.json; do
  [[ -s "$f" ]] || continue
  # cwe: o do Ward se vier; senao, pelo titulo da regra (sem CWE tudo caia
  # em A05 na aba OWASP - credencial chumbada e A07, SQL raw e A03 etc.)
  jq 'def sev: (tostring | ascii_upcase) as $s | if ($s|test("CRIT")) then "CRITICAL" elif ($s|test("HIGH")) then "HIGH"
                 elif ($s|test("MED")) then "MEDIUM" elif ($s|test("LOW")) then "LOW" else "INFO" end;
      def cwe_by_title: ascii_downcase as $t |
        if   ($t|test("password|secret|token|api key|credential|private key")) and ($t|test("hardcoded|hard-coded|in source|literal")) then "798"
        elif ($t|test("ssl|tls|certificate")) and ($t|test("verif|disabled")) then "295"
        elif ($t|test("unserialize|deserializ")) then "502"
        elif ($t|test("db::raw|raw query|whereraw|selectraw|sql")) then "89"
        elif ($t|test("shell|exec\\(|system\\(|command execution")) then "78"
        elif ($t|test("eval\\(")) then "95"
        elif ($t|test("weak random|rand\\(|mt_rand")) then "338"
        elif ($t|test("md5|sha1|base64 used as encryption|weak hash|weak cipher")) then "327"
        elif ($t|test("mass assignment|guarded|fillable")) then "915"
        elif ($t|test("csrf")) then "352"
        elif ($t|test("cors")) then "942"
        elif ($t|test("without middleware|without auth|authorization|password confirmation")) then "862"
        elif ($t|test("xss|unescaped|\\{!!")) then "79"
        elif ($t|test("path traversal|file inclusion")) then "22"
        elif ($t|test("open redirect")) then "601"
        elif ($t|test("ssrf")) then "918"
        elif ($t|test("dd\\(|dump\\(|var_dump|print_r|debug")) then "489"
        else null end;
      [ (if type=="array" then . else (.findings // .Findings // .results // .issues // []) end)[]?
        | (.title // .Title // .rule_title // .rule.title // .message // .id // "Achado Ward") as $title
        | {tools:["ward"], severity:((.severity // .Severity // .rule.severity // "info") | sev),
           category:(if ((.category // .scanner // "") | tostring | test("dep|osv|vuln";"i")) then "Dependência" else "Código / configuração (Ward)" end),
           title:$title,
           cwe:((.cwe // .CWE // .rule.cwe // null) | (if type=="array" then .[0] else . end) | if . == null then ($title | tostring | cwe_by_title) else (tostring | gsub("[^0-9]";"") | if .=="" then null else . end) end),
           location:([(.file // .File // .path // .location.file // .file_path // null), ((.line // .Line // .location.line // null) | if .==null then null else tostring end)] | map(select(.!=null)) | join(":")),
           detail:(.description // .Description // .message // ""), remediation:(.remediation // .Remediation // .rule.remediation // ""),
           pkg:(.package // .pkg // null), cve:(.cve // .vuln_id // null)} ]' "$f" > "$NORM_DIR/$(basename "$f")" 2>/dev/null || true
done

# StackShield: so o que nao passou
for f in "$REPORT_DIR"/stackshield*.json; do
  [[ -s "$f" ]] || continue
  jq 'def sev: (tostring | ascii_upcase) as $s | if ($s|test("CRIT")) then "CRITICAL" elif ($s|test("HIGH")) then "HIGH"
                 elif ($s|test("MED")) then "MEDIUM" elif ($s|test("LOW")) then "LOW" else "INFO" end;
      [ .results[]? | select((.status // "") | tostring | ascii_downcase | test("^(pass|passed|ok|skip|skipped|not_applicable|n/a)$") | not)
        | {tools:["stackshield"], severity:((.severity // "info") | sev), category:"Configuração (runtime)",
           title:(.title // .name // .slug), location:("check: " + (.slug // "?")),
           detail:((.detail.summary // .message // "") + " [status: " + (.status|tostring) + "]"),
           remediation:(.detail.remediation // .remediation // "")} ]' "$f" > "$NORM_DIR/$(basename "$f")" 2>/dev/null || true
done

# Larastan (so com LARASTAN=1): erros de tipo/logica NAO sao vulnerabilidade -
# entram como INFO, fora da contagem de risco e do score.
for f in "$REPORT_DIR"/larastan*.json; do
  [[ -s "$f" ]] || continue
  jq '[ .files // {} | to_entries[] | .key as $file | .value.messages[]?
        | {tools:["larastan"], severity:"INFO",
           category:"Código (Larastan)", title:(.message | .[0:180]), location:(($file | sub("^/work/";"")) + ":" + (.line|tostring)),
           detail:("identifier: " + (.identifier // "-")), remediation:(.tip // ""), identifier:(.identifier // "-")} ]' "$f" > "$NORM_DIR/$(basename "$f")" 2>/dev/null || true
done

# Junta tudo; dependencias reportadas por mais de uma ferramenta viram uma
# linha so (mesmo pacote + mesmo CVE), com a lista de quem confirmou.
jq -s '
  def rank: . as $s | ["CRITICAL","HIGH","MEDIUM","LOW","INFO"] | (index($s) // 5);
  add // []
  | (map(select(.category=="Dependência" and .pkg != null))
     | group_by([(.pkg|ascii_downcase), (.cve // .title)])
     | map(. as $g | ($g | sort_by(.severity | rank) | .[0]) + {tools: ($g | map(.tools[]) | unique),
            severity: ($g | map(select(.tools != ["enlightn"])) | if length>0 then (sort_by(.severity|rank)[0].severity) else $g[0].severity end)})) as $deps
  | (map(select((.category=="Dependência" and .pkg != null) | not))) + $deps
  | sort_by(.severity | rank)
' "$NORM_DIR"/*.json > "$REPORT_DIR/laravel-findings.json" 2>/dev/null || echo '[]' > "$REPORT_DIR/laravel-findings.json"
rm -rf "$NORM_DIR"

# DefectDojo - Generic Findings Import. Dependencias ficam de fora: o
# composer-audit.json ja entra pelo parser nativo "Composer Audit Scan".
jq '{findings: [ .[] | select(.severity != "INFO" and .category != "Dependência") | {
      title: ("[Laravel] " + .title),
      severity: (.severity | ascii_downcase | (.[0:1] | ascii_upcase) + .[1:]),
      description: (.detail + "\n\nLocal: " + .location + "\nFerramenta(s): " + (.tools | join(", ")) + "\nCategoria: " + .category),
      mitigation: .remediation,
      references: (.link // ""),
      cwe: ((.cwe // "") | tonumber? // 0),
      file_path: (.location | split(":")[0]),
      line: ((.location | split(":")[1] // "") | tonumber? // null),
      static_finding: (.tools != ["laravel-probe"]),
      dynamic_finding: (.tools == ["laravel-probe"])
    } ]}' "$REPORT_DIR/laravel-findings.json" > "$REPORT_DIR/laravel-defectdojo.json" 2>/dev/null || true

write_meta
write_status

N_ALL=$(jq '[.[] | select(.severity != "INFO")] | length' "$REPORT_DIR/laravel-findings.json")
echo "  [Laravel] $N_ALL achado(s) (sem contar INFO). Detalhes: laravel-findings.json"

# Resumo de validacao no terminal (o que interessa para fechar/reabrir um BO)
if [[ ${#URLS[@]} -gt 0 ]]; then
  echo "  ---- Validação de exposição ----"
  jq -r '.[] | select(.exposed) | "  EXPOSTO  [\(.severity)] \(.url)\(.path) (HTTP \(.http_code)) — \(.title)"' "$REPORT_DIR/laravel-probe.json"
  N_EXP=$(jq '[.[] | select(.exposed)] | length' "$REPORT_DIR/laravel-probe.json")
  N_REQ=$(jq 'length' "$REPORT_DIR/laravel-probe.json")
  [[ "$N_EXP" -eq 0 ]] && echo "  Nenhuma exposição confirmada em $N_REQ requisições."
fi

if $PROBE_ONLY; then
  case "$FAIL_ON" in critical) lvl=1;; high) lvl=2;; medium) lvl=3;; low) lvl=4;; *) lvl=2;; esac
  if jq -e --argjson lvl "$lvl" '
        def rank: . as $s | ["CRITICAL","HIGH","MEDIUM","LOW","INFO"] | ((index($s) // 4) + 1);
        any(.[]; .exposed and ((.severity | rank) <= $lvl))' "$REPORT_DIR/laravel-probe.json" >/dev/null 2>&1; then
    exit 2
  fi
  [[ "${TOOL_STATUS[laravel-probe]:-}" == "error" ]] && exit 3
fi
exit 0

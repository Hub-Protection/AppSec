#!/bin/bash
# === Funcoes compartilhadas entre scan.sh (pipeline completo) e dast.sh (so DAST) ===
# Uso: source "$SCRIPT_DIR/lib-scan.sh"   (depois de definir SCRIPT_DIR e REPORT_DIR)
#
# Variaveis que os scripts chamadores usam/preenchem:
#   REPORT_DIR      diretorio do relatorio (obrigatorio antes de chamar qualquer funcao)
#   DAST_TARGET     URL alvo do DAST
#   WORDLIST        caminho informado pelo usuario (.txt/.md)
#   WORDLIST_FILE   wordlist normalizada (preenchida por dast_prepare_wordlist)
#   PROMPT          true/false - se pode fazer perguntas interativas

# Rastreio de execucao por ferramenta: um `docker run` que falha porque o
# daemon esta inacessivel (ex: rodando como root/sudo com Docker rootless)
# nao pode virar silenciosamente um relatorio "0 achados". `docker run`
# retorna exit code 125 quando o problema e do proprio Docker (nao do
# scanner), entao usamos isso - junto com o texto do erro - para distinguir
# "ferramenta rodou e nao achou nada" de "ferramenta nunca rodou".
declare -A TOOL_STATUS=()
FAILED_TOOLS=()

run_step() {
  local tool="$1"; shift
  local logfile="$REPORT_DIR/logs/${tool}.log"
  local rc=0
  "$@" 2>"$logfile" || rc=$?
  if [[ $rc -eq 125 ]] || grep -qiE "cannot connect to the docker daemon|permission denied while trying to connect|error during connect" "$logfile" 2>/dev/null; then
    TOOL_STATUS["$tool"]="error"
    FAILED_TOOLS+=("$tool")
    echo "  [ERRO] $tool não executou - erro do Docker (log: $logfile)"
  else
    TOOL_STATUS["$tool"]="ok"
  fi
}

# Marca a ferramenta como erro se ela "rodou" mas nao gerou o arquivo de saida
# esperado (flag invalida, download falhou, crash...) - senao isso viraria um
# "0 achados" silencioso no relatorio.
# Uso: check_output <tool> <arquivo> [validar_json=1]
check_output() {
  local tool="$1" file="$2" want_json="${3:-1}"
  local ok=true
  [[ -s "$file" ]] || ok=false
  if $ok && [[ "$want_json" == "1" ]] && ! jq -e . "$file" >/dev/null 2>&1; then ok=false; fi
  if ! $ok && [[ "${TOOL_STATUS[$tool]:-}" == "ok" ]]; then
    TOOL_STATUS["$tool"]="error"
    FAILED_TOOLS+=("$tool")
    echo "  [ERRO] $tool não gerou resultado - veja $REPORT_DIR/logs/${tool}.log"
    tail -3 "$REPORT_DIR/logs/${tool}.log" 2>/dev/null | sed 's/^/    /'
    if grep -q "does not support x86-64-v" "$REPORT_DIR/logs/${tool}.log" 2>/dev/null; then
      echo "    → A imagem exige CPU x86-64-v2. Em VM, troque o tipo de CPU para 'host' ou 'x86-64-v2-AES'."
    fi
  fi
  $ok
}

# Diretorio temporario com permissao aberta para containers que rodam como
# usuario nao-root escreverem a saida. Uso: d=$(tool_outdir nome)
tool_outdir() {
  local d="$REPORT_DIR/.out-$1"
  mkdir -p "$d" && chmod 777 "$d"
  printf '%s' "$d"
}

# Grava o status de execucao de cada ferramenta para o report-html.sh poder
# avisar quando o pipeline nao rodou de verdade, em vez de mostrar "0 achados".
write_tool_status() {
  local first=true tool
  {
    printf '{'
    for tool in "${!TOOL_STATUS[@]}"; do
      $first || printf ','
      first=false
      printf '"%s":"%s"' "$tool" "${TOOL_STATUS[$tool]}"
    done
    printf '}'
  } > "$REPORT_DIR/tool-status.json"
}

print_failed_tools() {
  [[ ${#FAILED_TOOLS[@]} -gt 0 ]] || return 0
  echo ""
  echo "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
  echo " ATENÇÃO: ${#FAILED_TOOLS[@]} ferramenta(s) NÃO executaram:"
  printf '   - %s\n' "${FAILED_TOOLS[@]}"
  echo " O relatório está INCOMPLETO. Veja os logs em $REPORT_DIR/logs/"
  echo " e rode 'bash scripts/preflight.sh' para diagnosticar."
  echo "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
}

# Pergunta URL e wordlist quando ha terminal. Em CI/pipe nao ha TTY e segue
# so com o que veio por parametro (ou use --no-prompt / NO_PROMPT=1).
# $1 = "required" faz a URL ser obrigatoria (dast.sh); senao Enter pula.
dast_prompt() {
  local url_required="${1:-}"
  [[ -n "${NO_PROMPT:-}" ]] && PROMPT=false
  if ${PROMPT:-true} && [[ -t 0 ]]; then
    echo "--------------------------------------------"
    if [[ "$url_required" == "required" ]]; then
      echo " Configuração de DAST"
    else
      echo " Configuração de DAST (Enter para pular)"
    fi
    echo " ATENÇÃO: só aponte para alvos que você tem autorização para testar."
    echo "--------------------------------------------"
    while [[ -z "$DAST_TARGET" ]]; do
      read -rp "URL alvo para DAST (ex: https://app.hml.exemplo.com): " DAST_TARGET
      [[ "$url_required" == "required" ]] || break
      [[ -z "$DAST_TARGET" ]] && echo "  [!] A URL é obrigatória para o DAST (Ctrl+C para sair)"
    done
    if [[ -n "$DAST_TARGET" && -z "$WORDLIST" ]]; then
      local _try
      for _try in 1 2 3; do
        read -rp "Caminho da wordlist (.txt ou .md) para content discovery (Enter pula): " WORDLIST
        WORDLIST="${WORDLIST/#\~/$HOME}"
        WORDLIST="${WORDLIST%\"}"; WORDLIST="${WORDLIST#\"}"
        [[ -z "$WORDLIST" ]] && break
        if [[ ! -f "$WORDLIST" ]]; then
          echo "  [!] Arquivo não encontrado: $WORDLIST"
        elif [[ ! "${WORDLIST,,}" =~ \.(txt|md|markdown|lst)$ ]]; then
          echo "  [!] Use um arquivo .txt ou .md"
        else
          break
        fi
        WORDLIST=""
      done
    fi
    if [[ -n "$DAST_TARGET" && -z "${OPENAPI:-}" ]]; then
      read -rp "Spec OpenAPI/Swagger - URL ou arquivo (Enter = detectar automaticamente): " OPENAPI
      OPENAPI="${OPENAPI/#\~/$HOME}"
      OPENAPI="${OPENAPI%\"}"; OPENAPI="${OPENAPI#\"}"
    fi
  fi

  if [[ -n "${OPENAPI:-}" && ! "$OPENAPI" =~ ^https?:// && ! -f "$OPENAPI" ]]; then
    echo "[ERRO] Spec OpenAPI não encontrada: $OPENAPI" >&2
    return 1
  fi

  if [[ -n "$DAST_TARGET" && ! "$DAST_TARGET" =~ ^https?:// ]]; then
    echo "[ERRO] Target DAST precisa começar com http:// ou https:// (recebido: $DAST_TARGET)" >&2
    return 1
  fi
}

# Normaliza a wordlist (aceita .md) para $REPORT_DIR/dast/wordlist.txt
dast_prepare_wordlist() {
  WORDLIST_FILE=""
  [[ -n "$WORDLIST" ]] || return 0
  if [[ -z "$DAST_TARGET" ]]; then
    echo "[!] Wordlist informada sem target DAST - ela será ignorada."
    return 0
  fi
  mkdir -p "$REPORT_DIR/dast"
  local count
  count=$(bash "$SCRIPT_DIR/wordlist-prep.sh" "$WORDLIST" "$REPORT_DIR/dast/wordlist.txt") || return 1
  WORDLIST_FILE="$REPORT_DIR/dast/wordlist.txt"
  echo "[*] Wordlist: $WORDLIST ($count entradas)"
}

# Devolve a spec OpenAPI a usar: a informada em OPENAPI, ou a primeira URL
# conhecida que responder com um documento OpenAPI/Swagger (caminhos comuns
# de Spring, .NET, FastAPI, Express + o que o Feroxbuster achou).
dast_find_openapi() {
  if [[ -n "${OPENAPI:-}" ]]; then printf '%s' "$OPENAPI"; return; fi
  local base="${DAST_TARGET%/}" c
  local candidates=()
  if [[ -s "$REPORT_DIR/feroxbuster.json" ]]; then
    while IFS= read -r c; do candidates+=("$c"); done < <(
      jq -r 'select(.type=="response" and .status==200) | .url | select(test("(openapi|swagger|api-docs)[^/]*(\\.json|\\.ya?ml)?$"; "i"))' \
        "$REPORT_DIR/feroxbuster.json" 2>/dev/null | head -5)
  fi
  for c in openapi.json openapi.yaml v3/api-docs v2/api-docs swagger.json swagger/v1/swagger.json \
           api-docs api/swagger.json api/openapi.json docs/openapi.json; do
    candidates+=("$base/$c")
  done
  local body
  for c in "${candidates[@]}"; do
    # captura antes de testar: com pipefail, curl|head|grep -q pode "falhar"
    # por SIGPIPE mesmo quando o grep encontrou o padrao
    body=$(curl -ksL --max-time 10 "$c" 2>/dev/null | head -c 4000 || true)
    if grep -qiE '"(openapi|swagger)"[[:space:]]*:|^(openapi|swagger):' <<< "$body"; then
      printf '%s' "$c"; return
    fi
  done
}

# Executa Feroxbuster (se houver wordlist), ZAP baseline, ZAP API (se houver
# spec OpenAPI), Nuclei, Nikto e sqlmap
dast_run() {
  # Diretorio de trabalho compartilhado com os containers. Varias imagens
  # (ZAP, feroxbuster) rodam como usuario nao-root e nao conseguem escrever
  # num diretorio do host sem permissao aberta.
  local DAST_DIR="$REPORT_DIR/dast"
  mkdir -p "$DAST_DIR/sqlmap"
  chmod -R 777 "$DAST_DIR"
  printf '%s\n' "$DAST_TARGET" > "$DAST_DIR/targets.txt"

  # Feroxbuster - content discovery com a wordlist informada
  if [[ -n "$WORDLIST_FILE" ]]; then
    echo "  Feroxbuster: descobrindo endpoints com a wordlist..."
    run_step "feroxbuster" docker run --rm --init --network host -v "$DAST_DIR:/out" docker.io/epi052/feroxbuster:latest \
      -u "$DAST_TARGET" -w /out/wordlist.txt \
      --json -o /out/feroxbuster.json --no-state --silent \
      -t 20 --rate-limit 50 --depth 2 --time-limit 15m -k \
      -C 404 > /dev/null
    if [[ -s "$DAST_DIR/feroxbuster.json" ]]; then
      cp "$DAST_DIR/feroxbuster.json" "$REPORT_DIR/feroxbuster.json"
      # Endpoints descobertos alimentam o Nuclei (ataca mais superficie que so a raiz)
      jq -r 'select(.type=="response" and .status < 500) | .url' "$REPORT_DIR/feroxbuster.json" 2>/dev/null \
        | sort -u >> "$DAST_DIR/targets.txt" || true
      sort -u -o "$DAST_DIR/targets.txt" "$DAST_DIR/targets.txt"
    fi
    echo "  Feroxbuster: $(( $(wc -l < "$DAST_DIR/targets.txt") - 1 )) endpoint(s) descoberto(s)"
  else
    echo "  [SKIP] Feroxbuster - nenhuma wordlist informada (use WORDLIST=<arquivo.txt|.md>)"
  fi

  # Probe de exposicao Laravel (.env, Telescope, Ignition, logs, debug mode...)
  laravel_probe_run "$DAST_TARGET"

  # OWASP ZAP (baseline/passivo) - relatorio no volume montado
  echo "  ZAP baseline..."
  run_step "zap" docker run --rm --network host -v "$DAST_DIR:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable zap-baseline.py \
    -t "$DAST_TARGET" -J zap.json -x zap.xml -I > /dev/null
  cp "$DAST_DIR/zap.json" "$REPORT_DIR/zap.json" 2>/dev/null || true
  cp "$DAST_DIR/zap.xml" "$REPORT_DIR/zap.xml" 2>/dev/null || true

  # OWASP ZAP API scan - scan ATIVO de cada endpoint descrito na spec OpenAPI.
  # E o maior ganho de cobertura em APIs: o baseline so ve o que o spider acha,
  # o API scan testa todas as rotas/parametros documentados.
  local spec
  spec=$(dast_find_openapi)
  if [[ -n "$spec" ]]; then
    echo "  ZAP API scan (OpenAPI: $spec)..."
    local zap_t=("$spec") zap_o=()
    if [[ ! "$spec" =~ ^https?:// ]]; then
      cp "$spec" "$DAST_DIR/openapi-spec.${spec##*.}" && chmod 666 "$DAST_DIR/openapi-spec.${spec##*.}"
      zap_t=("/zap/wrk/openapi-spec.${spec##*.}")
      zap_o=(-O "$DAST_TARGET")   # spec local: forca o host do alvo
    fi
    run_step "zap-api" docker run --rm --network host -v "$DAST_DIR:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable zap-api-scan.py \
      -t "${zap_t[0]}" -f openapi "${zap_o[@]}" -J zap-api.json -x zap-api.xml -I > /dev/null
    if check_output "zap-api" "$DAST_DIR/zap-api.json"; then
      cp "$DAST_DIR/zap-api.json" "$REPORT_DIR/zap-api.json"
      cp "$DAST_DIR/zap-api.xml" "$REPORT_DIR/zap-api.xml" 2>/dev/null || true
    fi
  else
    echo "  [SKIP] ZAP API scan - nenhuma spec OpenAPI informada/encontrada (use OPENAPI=<url|arquivo>)"
  fi

  # Nuclei - alvo + todos os endpoints descobertos
  echo "  Nuclei..."
  run_step "nuclei" docker run --rm --network host -v "$DAST_DIR:/out:ro" docker.io/projectdiscovery/nuclei:latest \
    -l /out/targets.txt -jsonl -silent > "$REPORT_DIR/nuclei.json"

  # Nikto - JSON direto no volume
  echo "  Nikto..."
  run_step "nikto" docker run --rm --network host -v "$DAST_DIR:/out" docker.io/secfigo/nikto \
    -h "$DAST_TARGET" -Format json -output /out/nikto.json > /dev/null
  cp "$DAST_DIR/nikto.json" "$REPORT_DIR/nikto.json" 2>/dev/null || true

  # sqlmap (crawl basico) - resultados persistidos em dast/sqlmap
  echo "  sqlmap..."
  run_step "sqlmap" docker run --rm --network host -v "$DAST_DIR/sqlmap:/out" docker.io/paoloo/sqlmap \
    --url "$DAST_TARGET" --crawl=2 --batch --output-dir=/out > "$DAST_DIR/sqlmap.log"
  echo "  sqlmap: execução batch concluída (saída em $DAST_DIR/sqlmap)"
}

# ===================== LARAVEL =====================
# Motor unico: scripts/laravel-scan.sh (checagens proprias de exposicao/config,
# probe HTTP multi-URL, Composer Audit, Enlightn, Ward, Larastan/StackShield
# opcionais). Gera laravel-findings.json (normalizado, entra no score do
# triage.sh), laravel-probe.json (evidencia de cada requisicao) e
# laravel-tool-status.json (ok | error | skipped:<motivo>).
# Status "skipped:<motivo>" em TOOL_STATUS vira "pulado" na aba Laravel.
LARAVEL_TOOL_KEYS=(laravel-static laravel-probe composer-audit enlightn ward larastan stackshield)

# Copia laravel-tool-status.json para TOOL_STATUS/FAILED_TOOLS
laravel_merge_status() {
  local f="$REPORT_DIR/laravel-tool-status.json" t st
  [[ -s "$f" ]] || return 0
  # Sem "[[ ]] && ..." como último comando: com set -e (scan.sh), o status 1
  # do teste falso vira o retorno da função e aborta o scan inteiro.
  while IFS=$'\t' read -r t st; do
    if [[ -z "$t" ]]; then continue; fi
    st="${st%$'\r'}"
    TOOL_STATUS["$t"]="$st"
    if [[ "$st" == "error" ]]; then FAILED_TOOLS+=("$t"); fi
  done < <(jq -r 'to_entries[] | [.key, .value] | @tsv' "$f" 2>/dev/null)
  return 0
}

# URLs para o probe: DAST_TARGET + LARAVEL_URLS (hom, prod...), sem repetir
laravel_url_args() {
  local u seen=" "
  LV_URL_ARGS=()
  for u in "${LARAVEL_URLS[@]+"${LARAVEL_URLS[@]}"}" ${DAST_TARGET:+"$DAST_TARGET"}; do
    u="${u%/}"
    [[ -z "$u" || "$seen" == *" $u "* ]] && continue
    seen+="$u "; LV_URL_ARGS+=(--url "$u")
  done
  return 0
}

# Checagens de codigo/dependencias + probe das URLs conhecidas. $1 = diretorio fonte
laravel_run() {
  local src="$1"
  laravel_url_args
  bash "$SCRIPT_DIR/laravel-scan.sh" "$src" "$REPORT_DIR" "${LV_URL_ARGS[@]+"${LV_URL_ARGS[@]}"}" || true
  if [[ -s "$REPORT_DIR/laravel-tool-status.json" ]]; then
    laravel_merge_status
  else
    TOOL_STATUS["laravel-static"]="error"; FAILED_TOOLS+=("laravel-static")
    echo "  [ERRO] laravel-scan.sh não gerou laravel-tool-status.json"
  fi
}

# Probe HTTP de exposicao (DAST sem codigo-fonte). Se o laravel_run ja
# testou as URLs (scan completo), nao repete.
laravel_probe_run() {
  local st="${TOOL_STATUS[laravel-probe]:-}"
  [[ -n "$st" && "$st" != skipped:* ]] && return 0
  laravel_url_args
  [[ ${#LV_URL_ARGS[@]} -gt 0 ]] || return 0
  # exit 2 = exposicao encontrada, 3 = sem resposta: ambos ficam no status/relatorio
  bash "$SCRIPT_DIR/laravel-scan.sh" --probe-only "$REPORT_DIR" "${LV_URL_ARGS[@]}" || true
  laravel_merge_status
}

# Importa no DefectDojo se estiver no ar. $1 = nome do produto
import_defectdojo_if_up() {
  echo -e "\n[+] Importando resultados no DefectDojo..."
  if curl -s http://localhost:8888/api/v2/ 2>/dev/null | grep -q "engagements"; then
    bash "$SCRIPT_DIR/import-defectdojo.sh" "$REPORT_DIR" "$1"
  else
    echo "  [SKIP] DefectDojo não está rodando."
  fi
}

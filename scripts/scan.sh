#!/bin/bash
set -euo pipefail

# === SecOps Pipeline Orchestrator (Full) ===
# Uso: ./scan.sh <repo_url_ou_path> [--dast <target_url>] [--wordlist <arquivo.txt|.md>] [--openapi <url|arquivo>] [--image <docker_image>] [--laravel-url <url>]... [--no-prompt] [--ai]

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/preflight.sh"
preflight_check || exit 1

REPORTS_DIR="$(cd "$SCRIPT_DIR/../reports" && pwd)"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
REPORT_DIR="${REPORTS_DIR}/${TIMESTAMP}"
mkdir -p "$REPORT_DIR/logs"

REPO="${1:?Uso: $0 <repo_url_ou_path> [--dast <target_url>] [--wordlist <arquivo.txt|.md>] [--openapi <url|arquivo>] [--image <docker_image>] [--no-prompt]}"
DAST_TARGET=""
DOCKER_IMAGE=""
WORDLIST=""
OPENAPI="${OPENAPI:-}"
PROMPT=true
AI_REVIEW=false
# URLs extras (hom, prod...) so para o probe de exposicao Laravel - sem DAST completo
LARAVEL_URLS=()

shift
while [[ $# -gt 0 ]]; do
  case $1 in
    --dast) DAST_TARGET="$2"; shift 2;;
    --laravel-url) LARAVEL_URLS+=("$2"); shift 2;;
    --image) DOCKER_IMAGE="$2"; shift 2;;
    --wordlist) WORDLIST="$2"; shift 2;;
    --openapi) OPENAPI="$2"; shift 2;;
    --no-prompt) PROMPT=false; shift;;
    --ai) AI_REVIEW=true; shift;;
    *) shift;;
  esac
done

# run_step, TOOL_STATUS e funcoes de DAST (compartilhadas com dast.sh)
source "$SCRIPT_DIR/lib-scan.sh"

# Perguntas interativas (DAST + wordlist) e normalizacao da wordlist
dast_prompt || exit 1
dast_prepare_wordlist || exit 1

# Clone se for URL
if [[ "$REPO" == http* || "$REPO" == git@* ]]; then
  WORK_DIR=$(mktemp -d)
  echo "[*] Clonando $REPO..."
  git clone "$REPO" "$WORK_DIR/source"
  SOURCE="$WORK_DIR/source"
else
  SOURCE="$(realpath "$REPO")"
fi

jq -n --arg target "$(basename "$SOURCE")" --arg path "$SOURCE" '{target:$target, target_path:$path}' > "$REPORT_DIR/meta.json" 2>/dev/null || true

echo "============================================"
echo " SecOps Full Scan Pipeline - $TIMESTAMP"
echo " Target: $SOURCE"
echo "============================================"

# --- 0. Auditoria de configuração (.env, .gitignore, secrets) ---
echo -e "\n[0/14] Auditoria de configuração..."
bash "$SCRIPT_DIR/audit-config.sh" "$SOURCE" "$REPORT_DIR/audit-config.json"

# ===================== SECRETS =====================

# --- 1. Gitleaks ---
echo -e "\n[1/14] Gitleaks - Secrets no histórico git..."
# `gitleaks detect` exige repositorio git. Num alvo sem .git PROPRIO ele falha
# com "not a git repository" e o relatorio mostrava "0 secrets" como se o alvo
# estivesse limpo. So $SOURCE e montado no container, entao um .git no
# diretorio pai nao serve: sem .git proprio, varre o filesystem (--no-git).
GITLEAKS_ARGS=(detect --source /src --report-format json --report-path /src/.gitleaks-report.json)
if [ ! -e "$SOURCE/.git" ]; then
  echo "  [INFO] Alvo sem .git próprio - Gitleaks vai varrer o filesystem (--no-git), não o histórico."
  GITLEAKS_ARGS+=(--no-git)
fi
run_step "gitleaks" docker run --rm -v "$SOURCE:/src" docker.io/zricethezav/gitleaks:latest "${GITLEAKS_ARGS[@]}"
cp "$SOURCE/.gitleaks-report.json" "$REPORT_DIR/gitleaks.json" 2>/dev/null || echo '[]' > "$REPORT_DIR/gitleaks.json"
rm -f "$SOURCE/.gitleaks-report.json"
if grep -qiE "not a git repository" "$REPORT_DIR/logs/gitleaks.log" 2>/dev/null; then
  TOOL_STATUS["gitleaks"]="error"; FAILED_TOOLS+=("gitleaks")
  echo "  [ERRO] Gitleaks não executou de verdade: alvo não é repositório git (log: $REPORT_DIR/logs/gitleaks.log)"
fi

# --- 2. TruffleHog ---
echo -e "\n[2/14] TruffleHog - Secrets no filesystem..."
run_step "trufflehog" docker run --rm -v "$SOURCE:/src" docker.io/trufflesecurity/trufflehog:latest filesystem /src --json > "$REPORT_DIR/trufflehog.json"

# --- 2.1 2MS (Checkmarx Too Many Secrets) - recomendado pela OWASP ---
echo -e "\n[2.1/14] 2MS - Secrets no filesystem (Checkmarx)..."
# A imagem do 2MS exige CPU x86-64-v2; em VM com CPU generica (kvm64/qemu64)
# ela morre com "Fatal glibc error". Pula com motivo em vez de falhar.
# Cobertura: o 2MS reaproveita as regras do Gitleaks, que ja rodou no passo 1.
if cpu_x86_64_v2; then
  OUT_2MS=$(tool_outdir 2ms)
  run_step "2ms" docker run --rm -v "$SOURCE:/repo:ro" -v "$OUT_2MS:/out" docker.io/checkmarx/2ms:latest \
    filesystem --path /repo --report-path /out/2ms.sarif --ignore-on-exit results > /dev/null
  # (stdout descartado: o 2MS imprime cada segredo encontrado, em texto puro, no
  #  terminal. O resultado fica só no 2ms.sarif, dentro de reports/)
  check_output "2ms" "$OUT_2MS/2ms.sarif" && cp "$OUT_2MS/2ms.sarif" "$REPORT_DIR/2ms.sarif"
  rm -rf "$OUT_2MS"
else
  TOOL_STATUS["2ms"]="skipped:CPU sem x86-64-v2 (VM com CPU genérica) - regras equivalentes já cobertas pelo Gitleaks"
  echo "  [SKIP] CPU sem x86-64-v2 - a imagem do 2MS não roda nesta máquina (Gitleaks já cobre as mesmas regras)."
fi

# --- 2.2 Kingfisher (MongoDB) - secrets com validacao ativa ---
# Validacao ativa = testa a credencial encontrada contra a API do proprio
# provedor (ex: AWS STS) para dizer se ainda esta valida. Para desligar:
# KINGFISHER_NO_VALIDATE=1 make scan ...
echo -e "\n[2.2/14] Kingfisher - Secrets com validação..."
OUT_KF=$(tool_outdir kingfisher)
run_step "kingfisher" docker run --rm -v "$SOURCE:/src:ro" -v "$OUT_KF:/out" ghcr.io/mongodb/kingfisher:latest \
  scan /src --format sarif --output /out/kingfisher.sarif --no-update-check \
  $([[ -n "${KINGFISHER_NO_VALIDATE:-}" ]] && echo "--no-validate")
check_output "kingfisher" "$OUT_KF/kingfisher.sarif" && cp "$OUT_KF/kingfisher.sarif" "$REPORT_DIR/kingfisher.sarif"
rm -rf "$OUT_KF"

# ===================== SAST =====================

# --- 3. Semgrep ---
echo -e "\n[3/14] Semgrep - SAST (XSS, SQLi, RCE, secrets)..."
run_step "semgrep" docker run --rm -v "$SOURCE:/src" -v "$SCRIPT_DIR/../config:/rules" docker.io/semgrep/semgrep:latest \
  semgrep scan --config auto --config /rules/semgrep-rules.yml --config /rules/semgrep-laravel.yml --json --output /src/.semgrep-report.json /src
cp "$SOURCE/.semgrep-report.json" "$REPORT_DIR/semgrep.json" 2>/dev/null || echo '{}' > "$REPORT_DIR/semgrep.json"
rm -f "$SOURCE/.semgrep-report.json"

# --- 4. Bandit (Python) ---
echo -e "\n[4/14] Bandit - SAST Python (eval, pickle, subprocess)..."
if find "$SOURCE" -name "*.py" -print -quit | grep -q .; then
  run_step "bandit" docker run --rm -v "$SOURCE:/src" docker.io/cytopia/bandit -r /src -f json -o /src/.bandit-report.json
  cp "$SOURCE/.bandit-report.json" "$REPORT_DIR/bandit.json" 2>/dev/null || echo '{}' > "$REPORT_DIR/bandit.json"
  rm -f "$SOURCE/.bandit-report.json"
else
  echo "  [SKIP] Nenhum arquivo Python encontrado."
fi

# --- 5. Gosec (Go) ---
echo -e "\n[5/14] Gosec - SAST Go..."
if find "$SOURCE" -name "*.go" -print -quit | grep -q .; then
  run_step "gosec" docker run --rm -v "$SOURCE:/src" -w /src docker.io/securego/gosec -fmt json -out /src/.gosec-report.json ./...
  cp "$SOURCE/.gosec-report.json" "$REPORT_DIR/gosec.json" 2>/dev/null || echo '{}' > "$REPORT_DIR/gosec.json"
  rm -f "$SOURCE/.gosec-report.json"
else
  echo "  [SKIP] Nenhum arquivo Go encontrado."
fi

# --- 6. SpotBugs + FindSecBugs (Java) ---
# Recomendacao OWASP: SpotBugs sozinho quase nao checa seguranca; o plugin
# FindSecBugs adiciona ~140 detectores (SQLi, XXE, crypto fraca, path traversal...).
# Usamos o findsecbugs-cli oficial (SpotBugs + plugin) num JDK, com cache em volume.
# SpotBugs analisa BYTECODE: precisa de .class/.jar compilados (mvn package /
# gradle build antes do scan). So .java -> pula com aviso.
echo -e "\n[6/14] SpotBugs + FindSecBugs - SAST Java (bytecode)..."
FSB_VERSION="1.13.0"
if find "$SOURCE" \( -name "*.class" -o -name "*.jar" -o -name "*.war" \) -not -path "*/node_modules/*" -print -quit | grep -q .; then
  OUT_FSB=$(tool_outdir findsecbugs)
  run_step "findsecbugs" docker run --rm -v "$SOURCE:/src:ro" -v "$OUT_FSB:/out" -v secops-findsecbugs:/opt/fsb \
    -e FSB_VERSION="$FSB_VERSION" docker.io/library/eclipse-temurin:17-jdk bash -c '
      set -e
      if [ ! -f "/opt/fsb/$FSB_VERSION/findsecbugs.sh" ]; then
        mkdir -p "/opt/fsb/$FSB_VERSION" && cd "/opt/fsb/$FSB_VERSION"
        curl -fsSL -o fsb.zip "https://github.com/find-sec-bugs/find-sec-bugs/releases/download/version-$FSB_VERSION/findsecbugs-cli-$FSB_VERSION.zip"
        jar xf fsb.zip && rm -f fsb.zip
        sed -i "s/\r$//" findsecbugs.sh
      fi
      cd "/opt/fsb/$FSB_VERSION"
      bash findsecbugs.sh -quiet -effort:max -xml:withMessages -output /out/spotbugs.xml /src'
  check_output "findsecbugs" "$OUT_FSB/spotbugs.xml" 0 && cp "$OUT_FSB/spotbugs.xml" "$REPORT_DIR/spotbugs.xml"
  rm -rf "$OUT_FSB"
  if [[ -s "$REPORT_DIR/spotbugs.xml" ]]; then
    FSB_SEC=$(bash "$SCRIPT_DIR/spotbugs-parse.sh" "$REPORT_DIR/spotbugs.xml" | awk -F'\t' '$2=="SECURITY"' | wc -l)
    echo "  FindSecBugs: $FSB_SEC achado(s) de segurança"
  fi
elif find "$SOURCE" -name "*.java" -print -quit | grep -q .; then
  echo "  [SKIP] Só há código-fonte .java - compile antes (mvn package / gradle build) para o SpotBugs analisar o bytecode."
else
  echo "  [SKIP] Nenhum arquivo Java encontrado."
fi

# --- 7. Brakeman (Ruby on Rails) ---
echo -e "\n[7/14] Brakeman - SAST Ruby on Rails..."
if [ -f "$SOURCE/Gemfile" ] && grep -q "rails" "$SOURCE/Gemfile" 2>/dev/null; then
  run_step "brakeman" docker run --rm -v "$SOURCE:/src" docker.io/presidentbeef/brakeman -p /src -f json -o /src/.brakeman-report.json
  cp "$SOURCE/.brakeman-report.json" "$REPORT_DIR/brakeman.json" 2>/dev/null || echo '{}' > "$REPORT_DIR/brakeman.json"
  rm -f "$SOURCE/.brakeman-report.json"
else
  echo "  [SKIP] Não é um projeto Rails."
fi

# --- 7.1 Laravel - exposicao, configuracao e dependencias PHP ---
# scripts/laravel-scan.sh: checagens proprias + Composer Audit + Enlightn + Ward
# (+ Larastan com LARASTAN=1, StackShield com STACKSHIELD=1) e probe HTTP nas
# URLs de DAST= e LARAVEL_URL= (hom, prod). Regras Semgrep laravel-* rodam no passo 3.
echo -e "\n[7.1/14] Laravel - Falhas e Exposições..."
laravel_run "$SOURCE"

# ===================== SCA =====================

# --- 8. Trivy (filesystem + deps) ---
echo -e "\n[8/14] Trivy - SCA + vulnerabilidades em dependências..."
run_step "trivy-fs" docker run --rm -v "$SOURCE:/src" docker.io/aquasec/trivy:latest fs --format json --output /src/.trivy-fs-report.json /src
cp "$SOURCE/.trivy-fs-report.json" "$REPORT_DIR/trivy-fs.json" 2>/dev/null || echo '{}' > "$REPORT_DIR/trivy-fs.json"
rm -f "$SOURCE/.trivy-fs-report.json"

# --- 9. Grype + Syft (SBOM + SCA) ---
echo -e "\n[9/14] Syft + Grype - SBOM e vulnerabilidades..."
run_step "syft" docker run --rm -v "$SOURCE:/src" docker.io/anchore/syft:latest /src -o json > "$REPORT_DIR/syft-sbom.json"
run_step "grype" docker run --rm -v "$SOURCE:/src" docker.io/anchore/grype:latest dir:/src -o json > "$REPORT_DIR/grype.json"

# --- 10. OSV-Scanner ---
echo -e "\n[10/14] OSV-Scanner - Vulnerabilidades (Google OSV database)..."
run_step "osv-scanner" docker run --rm -v "$SOURCE:/src" ghcr.io/google/osv-scanner:latest --format json -r /src > "$REPORT_DIR/osv-scanner.json"

# --- 10.1 retire.js - bibliotecas JavaScript vulneraveis (recomendado pela OWASP) ---
# Pega o que os SCAs de manifesto nao veem: JS vendorizado/minificado copiado
# direto no repo (jquery.min.js em /static, bootstrap em /public...).
echo -e "\n[10.1/14] retire.js - Bibliotecas JavaScript vulneráveis..."
if find "$SOURCE" \( -name "*.js" -o -name "package.json" \) -not -path "*/.git/*" -print -quit | grep -q .; then
  OUT_RETIRE=$(tool_outdir retire)
  run_step "retire" docker run --rm -v "$SOURCE:/src:ro" -v "$OUT_RETIRE:/out" -v secops-npm-cache:/root/.npm \
    docker.io/library/node:lts-alpine \
    npx --yes retire@5 --path /src --outputformat json --outputpath /out/retire.json --exitwith 0
  if check_output "retire" "$OUT_RETIRE/retire.json"; then
    cp "$OUT_RETIRE/retire.json" "$REPORT_DIR/retire.json"
    echo "  retire.js: $(jq '[(if type=="array" then . else (.data // []) end)[]?.results[]?.vulnerabilities[]?] | length' "$REPORT_DIR/retire.json" 2>/dev/null || echo 0) vulnerabilidade(s)"
  fi
  rm -rf "$OUT_RETIRE"
else
  echo "  [SKIP] Nenhum JavaScript encontrado."
fi

# ===================== CONTAINER SECURITY =====================

# --- 11. Hadolint + Dockle + Trivy Image ---
echo -e "\n[11/14] Container Security (Hadolint, Dockle, Trivy Image)..."

# Hadolint - Dockerfile lint
# Usa process substitution (nao pipe) de proposito: um `find | while read` roda
# o loop em subshell, e mutacoes em TOOL_STATUS/FAILED_TOOLS dentro de run_step
# se perderiam ao sair do subshell - exatamente o tipo de falha silenciosa que
# essa checagem deveria pegar.
while read -r df; do
  name=$(basename "$df")
  run_step "hadolint-${name}" docker run --rm -i docker.io/hadolint/hadolint hadolint --no-color - < "$df" > "$REPORT_DIR/hadolint-${name}.txt"
done < <(find "$SOURCE" -name "Dockerfile*")

# Dockle + Trivy image scan
if [[ -n "$DOCKER_IMAGE" ]]; then
  run_step "dockle" docker run --rm docker.io/goodwithtech/dockle:latest --format json "$DOCKER_IMAGE" > "$REPORT_DIR/dockle.json"
  run_step "trivy-image" docker run --rm docker.io/aquasec/trivy:latest image --format json "$DOCKER_IMAGE" > "$REPORT_DIR/trivy-image.json"
else
  echo "  [SKIP] Nenhuma imagem Docker informada. Use: --image <image:tag>"
fi

# ===================== IaC =====================

# --- 12. Checkov + KICS (IaC Security) ---
echo -e "\n[12/14] IaC Security (Checkov, KICS)..."

# Checkov
# - Grava em arquivo (--output-file-path) em vez de stdout: qualquer aviso
#   impresso no stdout corrompia o JSON e o relatorio mostrava nada.
# - --skip-download: sem isso o checkov tenta falar com a plataforma
#   Bridgecrew/Prisma e pode travar/falhar em rede restrita.
# - secrets/SCA ja sao cobertos por Gitleaks/TruffleHog/Trivy; pular evita
#   duplicidade e deixa o scan bem mais rapido.
# - Checkov devolve um objeto quando ha 1 framework e um array quando ha
#   varios; o relatorio so contava o formato array, entao no caso comum
#   (so Dockerfile, so Terraform...) os achados sumiam. Normalizamos p/ array.
CK_OUT="$REPORT_DIR/.checkov"
mkdir -p "$CK_OUT" && chmod 777 "$CK_OUT"
run_step "checkov" docker run --rm -v "$SOURCE:/src:ro" -v "$CK_OUT:/out" docker.io/bridgecrew/checkov \
  -d /src --output json --output-file-path /out \
  --skip-download --soft-fail --quiet \
  --skip-framework secrets sca_package sca_image \
  --skip-path node_modules --skip-path vendor --skip-path '\.git/' --skip-path dist --skip-path build
if jq -e . "$CK_OUT/results_json.json" >/dev/null 2>&1; then
  jq 'if type=="array" then . else [.] end' "$CK_OUT/results_json.json" > "$REPORT_DIR/checkov.json"
  CK_FAILED=$(jq '[.[].results.failed_checks[]?] | length' "$REPORT_DIR/checkov.json")
  CK_RES=$(jq '[.[].summary.resource_count // 0] | add // 0' "$REPORT_DIR/checkov.json")
  echo "  Checkov: $CK_RES recurso(s) IaC analisado(s), $CK_FAILED falha(s)"
  [[ "$CK_RES" -eq 0 ]] && echo "  (nenhum Terraform/K8s/CloudFormation/Dockerfile/Helm/pipeline encontrado no repo)"
elif ! grep -qiE "traceback|error|unrecognized|invalid choice" "$REPORT_DIR/logs/checkov.log" 2>/dev/null; then
  echo '[]' > "$REPORT_DIR/checkov.json"
  echo "  Checkov: nenhum arquivo IaC encontrado no repo"
else
  echo '[]' > "$REPORT_DIR/checkov.json"
  if [[ "${TOOL_STATUS[checkov]:-}" == "ok" ]]; then
    TOOL_STATUS["checkov"]="error"; FAILED_TOOLS+=("checkov")
  fi
  echo "  [ERRO] Checkov não gerou resultado - veja $REPORT_DIR/logs/checkov.log"
  tail -5 "$REPORT_DIR/logs/checkov.log" 2>/dev/null | sed 's/^/    /'
fi
rm -rf "$CK_OUT"

# KICS
run_step "kics" docker run --rm -v "$SOURCE:/src" docker.io/checkmarx/kics:latest scan -p /src --output-path /src/.kics-results --report-formats json
cp "$SOURCE/.kics-results/results.json" "$REPORT_DIR/kics.json" 2>/dev/null || true
rm -rf "$SOURCE/.kics-results"

# ===================== CODE QUALITY =====================

# --- 13. SonarQube ---
echo -e "\n[13/14] SonarQube - Qualidade de código..."
if curl -s http://localhost:9000/api/system/status 2>/dev/null | grep -q '"status":"UP"'; then
  PROJECT_KEY="secops-$(basename "$SOURCE")"
  run_step "sonarqube" docker run --rm --network host -v "$SOURCE:/usr/src" docker.io/sonarsource/sonar-scanner-cli \
    -Dsonar.projectKey="$PROJECT_KEY" \
    -Dsonar.sources=/usr/src \
    -Dsonar.host.url=http://localhost:9000 \
    -Dsonar.login=admin -Dsonar.password=admin
  # sonar-scanner sai com 0 mesmo quando a analise falha por auth/token
  # invalido (o erro fica so no log, "HH:MM:SS.mmm ERROR ...").
  if grep -qE "^[0-9:.]+ ERROR" "$REPORT_DIR/logs/sonarqube.log" 2>/dev/null; then
    TOOL_STATUS["sonarqube"]="error"; FAILED_TOOLS+=("sonarqube")
    echo "  [ERRO] SonarQube: análise falhou (ver ERROR em $REPORT_DIR/logs/sonarqube.log - ex.: token/autenticação)"
  else
    echo "  Dashboard: http://localhost:9000/dashboard?id=$PROJECT_KEY"
  fi
else
  echo "  [SKIP] SonarQube não está rodando."
fi

# ===================== DAST =====================

# --- 14. DAST (Feroxbuster + ZAP + Nuclei + Nikto + sqlmap) - ver lib-scan.sh ---
echo -e "\n[14/14] DAST (Feroxbuster, ZAP, Nuclei, Nikto, sqlmap)..."
if [[ -n "$DAST_TARGET" ]]; then
  dast_run
else
  echo "  [SKIP] Nenhum target DAST informado. Use: make scan REPO=... DAST=<url> [WORDLIST=<arquivo>]"
  # (o probe Laravel pode ter rodado no passo 7.1 com LARAVEL_URL=; nao sobrescreve)
  [[ -n "${TOOL_STATUS[laravel-probe]:-}" ]] || TOOL_STATUS["laravel-probe"]="skipped:sem URL alvo (DAST= / LARAVEL_URL=)"
  echo "         (ou só o DAST: make dast DAST=<url> [WORDLIST=<arquivo>])"
fi

# ===================== DEFECTDOJO IMPORT =====================
import_defectdojo_if_up "$(basename "$SOURCE")"

write_tool_status

# ===================== RELATÓRIO HTML =====================
echo -e "\n[+] Gerando relatório HTML..."
bash "$SCRIPT_DIR/report-html.sh" "$REPORT_DIR"

# ===================== RESUMO =====================
echo -e "\n============================================"
echo " Scan completo!"
echo " Relatórios: $REPORT_DIR"
echo " HTML:       $REPORT_DIR/report.html"
echo "============================================"

print_failed_tools

echo ""
echo " Abra o relatório:"
echo "   xdg-open $REPORT_DIR/report.html"
echo "============================================"

# Revisao por IA (Claude Code) - antes do cleanup: precisa do codigo-fonte
if $AI_REVIEW; then
  echo -e "\n[+] Revisão por IA (Claude Code, skill appsec-reviewer)..."
  bash "$SCRIPT_DIR/ai-review.sh" "$REPORT_DIR" --repo "$SOURCE" --force || echo "  [!] Revisão por IA falhou - o scan em si está completo."
fi

# Cleanup
[[ -n "${WORK_DIR:-}" ]] && rm -rf "$WORK_DIR" || true

exit 0

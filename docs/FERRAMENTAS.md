# SecOps - Pipeline Completo de Revisão de Código

Pipeline de orquestração de ferramentas de segurança para garantir que aplicações sejam publicadas sem vulnerabilidades conhecidas.

---

## Arquitetura do Pipeline

```
┌─────────────────────────────────────────────────────────────────────┐
│                        SecOps Pipeline                               │
├─────────────┬──────────────┬──────────────┬────────────┬────────────┤
│   SECRETS   │     SAST     │     SCA      │ CONTAINER  │    DAST    │
├─────────────┼──────────────┼──────────────┼────────────┼────────────┤
│ Gitleaks    │ Semgrep      │ Trivy FS     │ Hadolint   │ Feroxbuster│
│ TruffleHog  │ Bandit (Py)  │ Grype + Syft │ Dockle     │ ZAP basel. │
│ 2MS         │ Gosec (Go)   │ OSV-Scanner  │ Trivy Img  │ ZAP API    │
│ Kingfisher  │ SpotBugs +   │ retire.js    │ Checkov    │ Nuclei     │
│             │ FindSecBugs  │              │ KICS       │ Nikto      │
│             │ Brakeman (Rb)│              │            │ sqlmap     │
├─────────────┴──────────────┴──────────────┴────────────┴────────────┤
│                    SonarQube (Code Quality)                          │
│                  Dependency-Track (SCA Dashboard)                    │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Ferramentas por Camada

### Detecção de Secrets

| Ferramenta | O que faz | Output |
|---|---|---|
| **Gitleaks** | Escaneia o histórico git procurando secrets (API keys, tokens, senhas) que foram commitados acidentalmente | `gitleaks.json` - lista de secrets com arquivo, linha e tipo |
| **TruffleHog** | Escaneia o filesystem com alta entropia e regex patterns para encontrar credentials expostas | `trufflehog.json` - secrets encontrados com contexto e verificação de validade |
| **2MS** (Checkmarx) | Too Many Secrets: regras do Gitleaks + detectores próprios no filesystem | `2ms.sarif` - regra, arquivo e linha |
| **Kingfisher** (MongoDB) | Detector em Rust com centenas de regras e **validação ativa** (testa a credencial contra a API do provedor) | `kingfisher.sarif` - regra, arquivo, linha e se a credencial está válida |

2MS e Kingfisher não entram no total de achados do resumo (os mesmos secrets já são contados
pelo Gitleaks); aparecem nas seções próprias e, deduplicados, na aba OWASP Top 10 (A07).
Para desligar a validação ativa do Kingfisher: `KINGFISHER_NO_VALIDATE=1 make scan ...`.

**O que detectam:**
- AWS Access Keys, Secret Keys
- Tokens de API (GitHub, Slack, Stripe, etc.)
- Senhas hardcoded em código
- Chaves privadas (RSA, SSH, PGP)
- Connection strings de banco de dados

---

### SAST (Static Application Security Testing)

| Ferramenta | Linguagem | O que faz | Output |
|---|---|---|---|
| **Semgrep** | Multi-linguagem | Análise estática com regras customizáveis. Detecta XSS, SQLi, RCE, SSRF, path traversal | `semgrep.json` - findings com severidade, CWE, e localização |
| **Bandit** | Python | Detecta padrões inseguros específicos de Python | `bandit.json` - issues com severidade e confiança |
| **Gosec** | Go | Análise de segurança para código Go | `gosec.json` - vulnerabilidades com CWE mapping |
| **SpotBugs + FindSecBugs** | Java | Análise de bytecode com o plugin FindSecBugs (~140 detectores: SQLi, XXE, crypto fraca, path traversal...), via `findsecbugs-cli` 1.13.0 num JDK 17. **Precisa de `.class`/`.jar` compilados** (`mvn package` / `gradle build` antes) | `spotbugs.xml` - bugs com tipo, CWE e linha; só a categoria SECURITY entra no relatório |
| **Brakeman** | Ruby on Rails | Scanner específico para Rails | `brakeman.json` - vulnerabilidades web em Rails |

**O que detectam:**

| Vulnerabilidade | CWE | Ferramentas |
|---|---|---|
| SQL Injection | CWE-89 | Semgrep, Bandit, Brakeman |
| Cross-Site Scripting (XSS) | CWE-79 | Semgrep, Brakeman |
| Remote Code Execution (RCE) | CWE-94 | Semgrep, Bandit |
| Server-Side Request Forgery (SSRF) | CWE-918 | Semgrep |
| Path Traversal | CWE-22 | Semgrep, Bandit |
| Insecure Deserialization | CWE-502 | Bandit (pickle), SpotBugs |
| Command Injection | CWE-78 | Semgrep, Bandit, Gosec |
| Hardcoded Credentials | CWE-798 | Semgrep, Bandit |
| Uso de eval/exec | CWE-95 | Bandit |
| Race Conditions | CWE-362 | Gosec |
| Mass Assignment | CWE-915 | Brakeman |

---

### SCA (Software Composition Analysis)

| Ferramenta | O que faz | Output |
|---|---|---|
| **Trivy (filesystem)** | Escaneia lockfiles e manifests para encontrar dependências com CVEs conhecidas | `trivy-fs.json` - CVEs por dependência com severidade e fix version |
| **Grype** | SCA focado com matching preciso de vulnerabilidades | `grype.json` - vulnerabilidades com CVSS score |
| **Syft** | Gera SBOM (Software Bill of Materials) completo do projeto | `syft-sbom.json` - inventário completo de dependências |
| **OSV-Scanner** | Consulta o banco Google OSV que agrega múltiplas fontes (NVD, GitHub Advisories, etc.) | `osv-scanner.json` - vulnerabilidades com links para advisories |
| **retire.js** | Detecta bibliotecas JavaScript vulneráveis pelo próprio arquivo — pega JS vendorizado/minificado (`jquery.min.js` em `/static`) que os SCAs de manifesto não veem | `retire.json` - componente, versão, CVEs e arquivo |

**O que detectam:**
- Dependências com CVEs conhecidas (críticas a baixas)
- Versões desatualizadas com patches de segurança disponíveis
- Licenças incompatíveis
- Dependências transitivas vulneráveis
- Supply chain risks

**Ecossistemas suportados:**
- npm/yarn (JavaScript)
- pip/poetry/pipenv (Python)
- go.mod (Go)
- Maven/Gradle (Java)
- Gemfile (Ruby)
- Cargo (Rust)
- Composer (PHP)

---

### Container Security

| Ferramenta | O que faz | Output |
|---|---|---|
| **Hadolint** | Lint de Dockerfile - verifica best practices e padrões inseguros | `hadolint-Dockerfile.txt` - warnings e erros por regra |
| **Dockle** | Verifica imagem Docker contra CIS Benchmark e best practices | `dockle.json` - findings categorizados (FATAL, WARN, INFO) |
| **Trivy (image)** | Escaneia imagem Docker para CVEs no OS e pacotes instalados | `trivy-image.json` - CVEs na imagem com fix disponível |
| **Checkov** | Escaneia IaC (Terraform, CloudFormation, K8s, Helm, Dockerfile, pipelines de CI) | `checkov.json` - misconfigurations com guideline de remediação (sempre um array, um item por framework) |
| **KICS** | Scanner multi-IaC para detectar misconfigurations de segurança | `kics.json` - findings com severidade e expected value |

**O que detectam:**

| Problema | Ferramenta |
|---|---|
| Container rodando como root | Hadolint, Dockle, Checkov |
| Imagem base com CVEs | Trivy image |
| Secrets em layers da imagem | Dockle, Trivy |
| Dockerfile usando :latest | Hadolint |
| Portas desnecessárias expostas | Checkov, KICS |
| Security groups abertos (0.0.0.0/0) | Checkov, KICS |
| S3 buckets públicos | Checkov, KICS |
| Encryption desabilitada | Checkov, KICS |
| IAM policies permissivas | Checkov, KICS |
| K8s pods sem security context | Checkov, KICS |

**Como o Checkov roda no pipeline:** `--skip-download` (não depende da plataforma Bridgecrew/Prisma),
`--soft-fail`, sem os frameworks `secrets`/`sca_*` (cobertos por Gitleaks/TruffleHog/Trivy) e ignorando
`node_modules`, `vendor`, `.git`, `dist`, `build`. O terminal mostra quantos recursos IaC foram
analisados; se nenhum resultado for gerado, ele entra na lista de ferramentas que não executaram
(log em `reports/<ts>/logs/checkov.log`).

---

### Laravel — Falhas e Exposições

| Ferramenta | O que faz | Output |
|---|---|---|
| **Checagens próprias** | Rota `welcome`/teste/debug, arquivos indevidos em `public/`, pacotes de debug em `require`, `APP_DEBUG`/`APP_KEY` em `.env` versionado ou hardcoded, painéis com gate liberado, Scribe sem middleware, CORS `*`, cookie de sessão, docroot fora de `public/`, `artisan serve` em deploy | `laravel-findings.json` |
| **Probe HTTP** | ~55 GETs por URL (várias URLs: hom, prod): `/.env*`, `.git`, logs, Telescope, Horizon, Pulse, Log Viewer, Debugbar, Clockwork, Ignition, docs da API, phpinfo, dumps, backups, phpunit eval-stdin; APP_DEBUG ligado; controle de soft-404 | `laravel-probe.json` (evidência) + `laravel-findings.json` |
| **Composer Audit** / **Enlightn** | SCA PHP sobre o `composer.lock` | `composer-audit.json` / `enlightn.json` |
| **Ward** | Scanner Laravel em Go | `ward.json` (entra no score) ou `ward.txt` |
| **Semgrep `laravel-*`** | Regras em `config/semgrep-laravel.yml` | `semgrep.json` |
| **Larastan** (opcional, `LARASTAN=1`) | PHPStan + regras Laravel (qualidade) | `larastan.json` |
| **StackShield** (opcional, `STACKSHIELD=1`) | Config/runtime da app bootada, pacote composer em modo `--offline` | `stackshield.json` |

Motor: `scripts/laravel-scan.sh`. Todos os achados entram no score de risco ([TRIAGEM.md](TRIAGEM.md)).

Roda sozinho no `make scan` quando o repositório é Laravel; `make laravel-check URL=<hom>` serve
de gate antes de promover para produção. Detalhes: [LARAVEL.md](LARAVEL.md).

---

### DAST (Dynamic Application Security Testing)

| Ferramenta | O que faz | Output |
|---|---|---|
| **Feroxbuster** | Content discovery (diretórios, arquivos, rotas de API) usando a **wordlist** informada (.txt ou .md) | `feroxbuster.json` - endpoints encontrados com status e tamanho |
| **OWASP ZAP** | Baseline scan: spider + regras passivas (headers, cookies, info disclosure) | `zap.json` / `zap.xml` - alertas com risco, URL, evidência e solução |
| **OWASP ZAP API scan** | Scan **ativo** de cada endpoint da spec OpenAPI/Swagger (informada em `OPENAPI=` ou detectada em `/v3/api-docs`, `/swagger.json`, `/openapi.json`...) | `zap-api.json` / `zap-api.xml` |
| **Nuclei** | Scanner rápido com templates community-driven para CVEs conhecidos e misconfigs. Roda contra a URL **e os endpoints descobertos pelo Feroxbuster** | `nuclei.json` - findings com template ID, severidade e matched URL |
| **Nikto** | Scanner de web server para misconfigurations e arquivos expostos | `nikto.json` - issues no servidor web |
| **sqlmap** | Ferramenta especializada em detectar e explorar SQL Injection (crawl profundidade 2, modo batch) | `dast/sqlmap/` e `dast/sqlmap.log` |

Pode rodar junto com o pipeline (`make scan REPO=... DAST=<url> WORDLIST=<arq>`) ou sozinho
(`make dast`). Sem parâmetros, ambos perguntam a URL e a wordlist no terminal.
Detalhes, formato da wordlist e troubleshooting: [DAST.md](DAST.md).

**O que detectam:**

| Vulnerabilidade | Ferramentas |
|---|---|
| XSS (Reflected, Stored, DOM) | ZAP, Nuclei |
| SQL Injection | ZAP, sqlmap |
| CSRF | ZAP |
| Directory Traversal | ZAP, Nikto |
| Information Disclosure | ZAP, Nuclei, Nikto |
| Security Headers ausentes | ZAP, Nuclei |
| CVEs conhecidos em serviços | Nuclei |
| Default credentials | Nuclei |
| Open redirects | ZAP, Nuclei |
| Server misconfigurations | Nikto |
| Rotas/arquivos esquecidos (`.env`, backups, `/actuator`, swagger) | Feroxbuster + Nuclei |

---

### Code Quality & Dashboards

| Ferramenta | O que faz | Acesso |
|---|---|---|
| **SonarQube Community** | Análise contínua de qualidade - code smells, bugs, vulnerabilidades, cobertura, duplicação | http://localhost:9000 |
| **Dependency-Track** | Dashboard de SCA com tracking contínuo de vulnerabilidades em dependências | http://localhost:8080 |

---

## Quick Start

```bash
# 1. Baixar todas as imagens (primeira vez)
make pull

# 2. Subir infraestrutura (SonarQube, Dependency-Track, ZAP)
make up

# 3. Scan completo em um repositório
make scan REPO=https://github.com/org/repo

# 4. Scan com DAST (app rodando)
make scan REPO=./meu-app DAST=http://localhost:3000

# 5. Scan com análise de imagem Docker
make scan REPO=./meu-app IMAGE=meu-app:latest

# 6. Scan completo (tudo junto) com wordlist para o DAST
make scan REPO=./meu-app DAST=http://localhost:3000 WORDLIST=./wordlists/appsec.md IMAGE=meu-app:latest

# 7. Somente DAST (sem código-fonte) - pergunta URL e wordlist se omitidos
make dast
make dast DAST=https://app.hml.exemplo.com WORDLIST=./wordlists/appsec.md

# CI: sem perguntas interativas
make scan REPO=./meu-app NO_PROMPT=1
```

---

## Relatórios Gerados

Todos os relatórios ficam em `reports/<timestamp>/`:

```
reports/20250101_120000/
├── audit-config.json     # Auditoria de .env, .gitignore, keys
├── gitleaks.json         # Secrets no git
├── trufflehog.json       # Secrets no filesystem
├── 2ms.sarif             # Secrets (2MS)
├── kingfisher.sarif      # Secrets com validação (Kingfisher)
├── semgrep.json          # SAST multi-linguagem
├── bandit.json           # SAST Python
├── gosec.json            # SAST Go
├── spotbugs.xml          # SAST Java (SpotBugs + FindSecBugs)
├── brakeman.json         # SAST Rails
├── trivy-fs.json         # SCA filesystem
├── grype.json            # SCA vulnerabilidades
├── syft-sbom.json        # SBOM completo
├── osv-scanner.json      # SCA (Google OSV)
├── retire.json           # SCA JavaScript (retire.js)
├── hadolint-*.txt        # Dockerfile lint
├── dockle.json           # Container CIS benchmark
├── trivy-image.json      # CVEs na imagem
├── checkov.json          # IaC security
├── kics.json             # IaC misconfigs
├── feroxbuster.json      # DAST endpoints descobertos (wordlist)
├── zap.json / zap.xml    # DAST ZAP baseline
├── zap-api.json / .xml   # DAST ZAP API scan (OpenAPI)
├── nuclei.json           # DAST Nuclei
├── nikto.json            # DAST Nikto
├── dast/                 # wordlist.txt, targets.txt, sqlmap/
├── tool-status.json      # status de execução por ferramenta
├── logs/                 # stderr de cada ferramenta
└── report.html           # relatório visual (abas: Visão geral | OWASP Top 10)
```

### Aba OWASP Top 10 do relatório

Gerada por `scripts/owasp-top10.sh`. Junta os achados de todas as ferramentas e classifica
cada um numa categoria OWASP Top 10:2021, nesta ordem:

1. **Tag OWASP 2021 da regra** — Semgrep traz em `metadata.owasp` (ex.: `A03:2021 - Injection`).
2. **CWE do achado** → categoria, usando um subconjunto do mapeamento oficial (ex.: CWE-89 → A03,
   CWE-918 → A10, CWE-502 → A08).
3. **Natureza da ferramenta** quando não há CWE mapeável: SCA (Trivy, Grype, OSV, retire.js) → A06;
   IaC/container/Nikto/ZAP/Nuclei → A05; secrets (Gitleaks, TruffleHog, 2MS, Kingfisher) → A07 (CWE-798).
4. Senão → **Não classificado** (revisão manual).

O mesmo achado reportado por várias ferramentas (ex.: a mesma CVE no Trivy e no Grype) aparece
uma vez, com todas as ferramentas listadas. Cada categoria mostra até 200 achados, ordenados
por severidade. Os cards no topo levam direto para a categoria.

`make dast` gera `reports/<timestamp>_dast/` só com os arquivos de DAST.

---

## Requisitos

- Docker + Docker Compose
- ~6GB RAM disponível (SonarQube + Dependency-Track + scans paralelos)
- ~15GB disco (imagens Docker das ferramentas)

---

## Fluxo Recomendado

```
1. Desenvolvedor faz push
2. Pipeline executa:
   ├── Secrets (Gitleaks + TruffleHog)     → BLOQUEIA se encontrar
   ├── SAST (Semgrep + linguagem-specific) → BLOQUEIA se HIGH/CRITICAL
   ├── SCA (Trivy + Grype + OSV)           → BLOQUEIA se CRITICAL
   ├── Container (Hadolint + Trivy image)  → WARN
   ├── IaC (Checkov + KICS)                → BLOQUEIA se HIGH
   └── DAST (Feroxbuster + ZAP + Nuclei)   → BLOQUEIA se HIGH (ambiente de homologação)
3. Se tudo passar → Deploy permitido
```

---

## Referências

| Ferramenta | Documentação |
|---|---|
| Semgrep | https://semgrep.dev/docs |
| SonarQube | https://docs.sonarqube.org |
| TruffleHog | https://trufflesecurity.com/trufflehog |
| Gitleaks | https://github.com/gitleaks/gitleaks |
| Dependency-Track | https://docs.dependencytrack.org |
| OWASP ZAP | https://www.zaproxy.org/docs |
| Trivy | https://aquasecurity.github.io/trivy |
| Grype | https://github.com/anchore/grype |
| Syft | https://github.com/anchore/syft |
| OSV-Scanner | https://google.github.io/osv-scanner |
| Bandit | https://bandit.readthedocs.io |
| Gosec | https://github.com/securego/gosec |
| SpotBugs | https://spotbugs.github.io |
| Brakeman | https://brakemanscanner.org |
| Hadolint | https://github.com/hadolint/hadolint |
| Dockle | https://github.com/goodwithtech/dockle |
| Checkov | https://www.checkov.io/1.Welcome/Quick%20Start.html |
| KICS | https://docs.kics.io |
| Feroxbuster | https://epi052.github.io/feroxbuster-docs/ |
| 2MS | https://github.com/checkmarx/2ms |
| Kingfisher | https://github.com/mongodb/kingfisher |
| retire.js | https://retirejs.github.io/retire.js/ |
| FindSecBugs | https://find-sec-bugs.github.io |
| OWASP Free for Open Source AppSec Tools | https://owasp.org/www-community/Free_for_Open_Source_Application_Security_Tools |
| OWASP Top 10:2021 | https://owasp.org/Top10/ |
| Nuclei | https://docs.projectdiscovery.io/tools/nuclei |
| Nikto | https://github.com/sullo/nikto |
| sqlmap | https://sqlmap.org |

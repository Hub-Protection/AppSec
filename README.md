# AppSec SecOps

Orquestracao de **20+ ferramentas open source** de seguranca para analise completa de repositorios. Um unico comando escaneia secrets, vulnerabilidades, dependencias, containers, IaC e aplicacoes web.

Todos os direitos reservados a Carlos Eduardo ([https://github.com/Cadush](https://github.com/Cadush)).

---

## O que faz

```
Repositorio (+ app no ar, opcional) --> Relatorio HTML + JSON + DefectDojo
App no ar (so DAST)                 --> Relatorio HTML + JSON + DefectDojo
```

O pipeline analisa codigo em **7 camadas**:

| Camada | O que verifica | Ferramentas |
|---|---|---|
| Secrets | API keys, tokens, senhas expostas | Gitleaks, TruffleHog, 2MS, Kingfisher |
| SAST | XSS, SQLi, RCE, command injection | Semgrep, Bandit, Gosec, SpotBugs + FindSecBugs, Brakeman |
| SCA | Dependencias com CVEs conhecidas | Trivy, Grype, Syft, OSV-Scanner, retire.js |
| Container | Dockerfile inseguro, imagem com CVEs | Hadolint, Dockle, Trivy |
| IaC | Terraform, K8s, CloudFormation, Helm, pipelines mal configurados | Checkov, KICS |
| DAST | Vulnerabilidades em app rodando (com wordlist propria e spec OpenAPI) | Feroxbuster, OWASP ZAP (baseline + API scan), Nuclei, Nikto, sqlmap |
| Laravel | Rotas/paineis/arquivos expostos, debug ligado, config insegura, deps PHP | Checagens proprias, probe HTTP, Composer Audit, Enlightn, Ward, Semgrep `laravel-*`, Larastan (opcional) |
| Quality | Code smells, bugs, duplicacao | SonarQube |

2MS, Kingfisher, retire.js, FindSecBugs e ZAP API scan vêm da lista
[OWASP Free for Open Source Application Security Tools](https://owasp.org/www-community/Free_for_Open_Source_Application_Security_Tools).
Só entraram as ferramentas open source que rodam **localmente** em Docker: as opções
SaaS dessa lista são gratuitas só para repositórios públicos e exigiriam enviar código
de cliente para terceiros, e o CodeQL tem licença que não cobre código privado.

O `report.html` tem tres abas: **Visão geral** (resumo executivo, **Priorização** por score
de risco 0–100 / P1–P4 e detalhamento por ferramenta), **OWASP Top 10** (todos os achados agrupados em A01–A10:2021
pela tag OWASP da regra, pelo CWE ou pela natureza da ferramenta, com duplicatas entre
ferramentas unificadas) e **Laravel — Falhas e Exposições** (ver [docs/LARAVEL.md](docs/LARAVEL.md)).

O nível de risco e a Priorização não somam a saída bruta das ferramentas: o `scripts/triage.sh`
agrupa ocorrências (mesma regra no mesmo arquivo, mesmo pacote, mesma linha em ferramentas
diferentes), pesa pela **superfície** (exposto, público, frontend, backend, infra, build/teste,
documentação) e pela confiança da regra, e aplica a **baseline** de falsos positivos já triados.
Ver [docs/TRIAGEM.md](docs/TRIAGEM.md).

Alem do pipeline de scan, o projeto inclui:

- **Dependency Audit** - analise profunda de libs com Snyk, OWASP Dependency-Check, npm audit, Dependabot
- **Legacy Doc** - documentacao automatica de codigo legado usando LLM (Ollama local, open source)
- **DefectDojo** - dashboard centralizado que agrega todos os findings com tracking ao longo do tempo
- **Vault + SOPS** - gerenciamento de secrets (nao so detectar, mas proteger)
- **Deploy EC2** - servidor centralizado para equipes

---

## Dashboards

| Servico | URL | Credenciais |
|---|---|---|
| DefectDojo | http://localhost:8888 | admin / gerada em `.env` (veja `make up`) |
| SonarQube | http://localhost:9000 | admin / admin (troca de senha exigida no 1o login) |
| Dependency-Track | http://localhost:8080 | (setup inicial) |
| Vault | http://localhost:8200 | token gerado em `.env` (veja `make up`) |
| ZAP API | http://localhost:8090 | - |

`make up` roda `scripts/init-env.sh` automaticamente na primeira vez, gerando um
`.env` local (nao versionado) com senha do DefectDojo e token do Vault
aleatorios. Rode `cat .env` para ve-los, ou apague o arquivo e rode `make up`
de novo para gerar credenciais novas.

---

## Modos de scan

### Rapido — container unico, zero dependencias externas

Um unico `docker build` empacota todas as ferramentas. Ideal para rodar localmente ou em CI sem precisar de infra.

```bash
make build                          # uma vez (~3GB)
make scan-docker REPO=./meu-projeto # secrets + SAST + SCA + IaC + relatorio HTML
```

Ferramentas: Gitleaks, TruffleHog, Semgrep, Bandit, Trivy, Syft, Grype, OSV-Scanner, Hadolint, Checkov

---

### Completo — ferramentas separadas + infraestrutura

Cada ferramenta roda no proprio container oficial. Inclui SonarQube, DefectDojo e ZAP.

```bash
make pull                           # baixa ~15GB de imagens (uma vez)
make up                             # sobe SonarQube, DefectDojo, Vault, ZAP
make scan REPO=./meu-projeto        # todas as 14 etapas
make down
```

Opcoes extras:

```bash
# + DAST (app precisa estar rodando)
make scan REPO=./meu-projeto DAST=http://localhost:3000

# + analise de imagem Docker
make scan REPO=./meu-projeto IMAGE=meu-app:latest

# scan de repositorio remoto
make scan REPO=https://github.com/org/repo
```

#### DAST com wordlist

Rodando `make scan REPO=...` num terminal, o script **pergunta** a URL alvo do DAST
o caminho de uma wordlist (`.txt` ou `.md`) e a spec OpenAPI (URL ou arquivo; Enter = detectar
automaticamente) — Enter pula. Também dá para passar direto:

```bash
make scan REPO=./meu-projeto DAST=https://app.hml.exemplo.com WORDLIST=./wordlists/appsec.md
make scan REPO=./meu-projeto DAST=https://api.hml.exemplo.com OPENAPI=https://api.hml.exemplo.com/v3/api-docs
make scan REPO=./meu-projeto NO_PROMPT=1   # CI / sem perguntas
```

**Só o DAST** (sem código-fonte, só a aplicação no ar):

```bash
make dast                                                         # pergunta URL e wordlist
make dast DAST=https://app.hml.exemplo.com WORDLIST=./wordlists/appsec.md
```

Gera `reports/<timestamp>_dast/` com o `report.html` só das seções de DAST e importa no
DefectDojo usando o host da URL como nome do produto.

- A wordlist é normalizada (`scripts/wordlist-prep.sh`): em `.md` aceita bullets, listas
  numeradas, checkboxes, blocos de código e 1a coluna de tabelas; ignora títulos, texto
  corrido e duplicadas. Cópia final em `reports/<ts>/dast/wordlist.txt`.
- **Feroxbuster** usa a wordlist para descobrir endpoints; os endpoints encontrados viram
  alvos extras do **Nuclei** (mais superfície que só a raiz). ZAP, Nikto e sqlmap continuam
  rodando contra a URL principal.
- **ZAP API scan**: com uma spec OpenAPI/Swagger (informada ou achada em caminhos comuns como
  `/v3/api-docs`, `/swagger.json`, `/openapi.json`), o ZAP testa ativamente cada endpoint documentado.
- Resultados de Nuclei, ZAP (baseline e API) e endpoints descobertos aparecem no `report.html`.
- Só aponte para alvos que você tem autorização para testar.

Guia completo (formato da wordlist, fluxo, saídas, troubleshooting): [docs/DAST.md](docs/DAST.md).

---

### Dependencias — auditoria profunda de libs

Foco exclusivo em CVEs de dependencias. Mais rapido que o scan completo.

```bash
make dep-audit REPO=./meu-projeto

# com Snyk (fix PRs automaticos)
make dep-audit REPO=./meu-projeto SNYK_TOKEN=xxx

# via container (para CI/CD)
make dep-audit-build
make dep-audit-docker REPO=./meu-projeto FAIL_ON=high
```

Ferramentas: npm audit, pip-audit, bundle-audit, govulncheck, OWASP Dependency-Check, Snyk

---

### Remoto — envia scan para EC2 centralizada

```bash
make scan-remote REPO=./meu-projeto SERVER=<IP_DA_EC2>
```

Findings ficam acumulados no DefectDojo da EC2 com historico por sprint.

---

## Todos os comandos (Makefile)

| Comando | Descricao |
|---|---|
| `make preflight` | Verifica docker/git/jq/curl e se o daemon do Docker esta acessivel |
| `make build` | Constroi imagem unica (Dockerfile.scanner) |
| `make scan-docker REPO=<path>` | Scan rapido via container unico |
| `make scan REPO=<path>` | Scan completo via ferramentas separadas |
| `make dast [DAST=<url>] [WORDLIST=<arquivo>] [OPENAPI=<url\|arquivo>]` | Somente DAST contra app no ar (Feroxbuster, ZAP baseline + API, Nuclei, Nikto, sqlmap) |
| `make scan REPO=<path> AI=1` | Scan completo + revisao por IA (Claude Code) -> `report-ai.html` |
| `make ai-review [DIR=reports/<ts>\|"reports/*"] [FORCE=1] [AI_MAX=40]` | Revisao por IA de scans existentes: verdadeiro / falso positivo / revisar, com arquivo:linha ([docs/AI-REVIEW.md](docs/AI-REVIEW.md)) |
| `make scan REPO=<path> LARAVEL_URL="<hom> <prod>"` | Scan completo + probe de exposicao Laravel nessas URLs (sem DAST completo) |
| `make laravel-check URL="<hom> <prod>" [REPO=<path>] [FAIL_ON=high] [LARASTAN=1] [STACKSHIELD=1]` | Somente Laravel: probe de exposicao HTTP (varias URLs) e/ou checagens de codigo. Exit 2 = bloquear, 3 = inconclusivo (gate hom → prod, evidencia de BO) |
| `make up` | Sobe infraestrutura (SonarQube, DefectDojo, Vault, ZAP) |
| `make down` | Para infraestrutura |
| `make pull` | Baixa todas as imagens Docker |
| `make status` | Mostra status dos containers |
| `make dep-audit REPO=<path>` | Auditoria profunda de dependencias |
| `make dep-audit-build` | Constroi imagem dep-audit para CI |
| `make dep-audit-docker REPO=<path>` | Dep-audit via container |
| `make legacy-doc REPO=<path>` | Documenta codigo legado com LLM |
| `make ollama-setup` | Instala Ollama + modelos open source |
| `make ollama-up` | Sobe Ollama em container Docker |
| `make scan-remote REPO=<path> SERVER=<ip>` | Scan remoto (envia para EC2) |
| `make vault-setup` | Configura HashiCorp Vault |
| `make sops-setup` | Configura SOPS + age para encriptacao |
| `make report DIR=reports/<ts>` | Regenera relatorio HTML (e a triagem) de scan anterior — use depois de ajustar `config/triage-rules.json` ou a baseline |
| `make triage DIR=reports/<ts>` | So a triagem: `triage.json` + resumo P1–P4 no terminal |
| `make clear` | Remove TODOS os dados Docker (~15GB) |

---

## Dependency Audit (analise de libs)

Ferramenta dedicada para revisao profunda de dependencias. Roda localmente ou em CI/CD.

```bash
# Scan basico (open source)
make dep-audit REPO=./meu-projeto

# Com Snyk (monitoramento + fix PRs)
make dep-audit REPO=./meu-projeto SNYK_TOKEN=xxx

# Via container (para pipelines)
make dep-audit-build
make dep-audit-docker REPO=./meu-projeto FAIL_ON=high
```

Ferramentas: npm audit, pip-audit, bundle-audit, govulncheck, OWASP Dependency-Check, Snyk, Dependabot config.

Templates CI prontos em `ci/` para Bitbucket, GitHub Actions e GitLab.

---

## Legacy Doc (documentacao de codigo legado)

Analisa um codebase sem documentacao e gera docs automaticamente usando LLM. Roda 100% local e open source com Ollama.

```bash
# Setup (uma vez - instala Ollama + modelos)
make ollama-setup

# Gerar documentacao
make legacy-doc REPO=./codigo-legado

# Modelo menor (8GB RAM)
make legacy-doc REPO=./codigo-legado MODEL=qwen2.5-coder:7b
```

Gera: README.md, ARCHITECTURE.md, SECURITY-REVIEW.md

Tambem suporta OpenAI, OpenRouter e AWS Bedrock se preferir.

---

## Secrets Management

### Vault (secrets em runtime)
```bash
make vault-setup
bash scripts/vault.sh put db/prod password=s3cr3t
bash scripts/vault.sh get db/prod
bash scripts/vault.sh inject app/dev .env
```

### SOPS (secrets encriptados no git)
```bash
make sops-setup
bash scripts/sops.sh encrypt secrets.yml
bash scripts/sops.sh decrypt secrets.yml
```

---

## Deploy Centralizado (EC2)

Sobe o SecOps Orchestrator numa EC2 para centralizar findings de todos os projetos da equipe ao longo do tempo.

```bash
# Via Terraform
cd infra/ && terraform apply

# Via script (SSH na EC2)
bash infra/setup-ec2.sh

# Scan remoto (dev local -> EC2)
make scan-remote REPO=./meu-app SERVER=<IP_DA_EC2>
```

DefectDojo na EC2 acumula findings e gera metricas: MTTR, tendencias, findings por sprint.

---

## Integracao com VSCode

- Semgrep sublinha XSS/SQLi enquanto digita
- SonarLint mostra code smells inline
- Pre-commit hook bloqueia commits com secrets

```bash
cp scripts/pre-commit .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

---

## Resultado esperado

Apos executar `make scan REPO=./test-vulnerable-app`, o pipeline gera:

```
reports/20260525_093216/
├── report.html            <-- Relatorio visual (abrir no navegador)
├── audit-config.json      # .env expostos, .gitignore, chaves privadas
├── gitleaks.json          # Secrets no historico git
├── trufflehog.json        # Secrets no filesystem
├── 2ms.sarif              # Secrets (Checkmarx 2MS)
├── kingfisher.sarif       # Secrets com validacao ativa (Kingfisher)
├── semgrep.json           # SAST (XSS, SQLi, RCE)
├── bandit.json            # SAST Python
├── spotbugs.xml           # SAST Java (SpotBugs + FindSecBugs, precisa de .class/.jar)
├── trivy-fs.json          # SCA (CVEs em dependencias)
├── grype.json             # SCA
├── syft-sbom.json         # SBOM (inventario de dependencias)
├── osv-scanner.json       # CVEs (Google OSV database)
├── retire.json            # Bibliotecas JavaScript vulneraveis (inclusive JS vendorizado)
├── laravel-findings.json  # Laravel: todos os achados normalizados (codigo, probe, Composer, Ward...)
├── laravel-probe.json     # Laravel: cada requisicao do probe HTTP (evidencia de BO)
├── triage.json            # Score 0-100, prioridade P1-P4, superficie e baseline (docs/TRIAGEM.md)
├── composer-audit.json    # SCA PHP (Composer Audit) / enlightn.json, ward.json|txt, larastan.json, stackshield.json
├── checkov.json           # IaC (Terraform, K8s, CloudFormation, Dockerfile, Helm...)
├── kics.json              # IaC
├── hadolint-Dockerfile.txt # Lint de Dockerfile
├── feroxbuster.json       # DAST: endpoints descobertos com a wordlist
├── zap.json / zap.xml     # DAST: OWASP ZAP baseline
├── zap-api.json / .xml    # DAST: ZAP API scan (quando ha spec OpenAPI)
├── nuclei.json            # DAST: Nuclei (alvo + endpoints descobertos)
├── nikto.json             # DAST: Nikto
├── dast/                  # wordlist normalizada, targets.txt, saida do sqlmap
├── tool-status.json       # quais ferramentas rodaram / falharam
├── logs/                  # stderr de cada ferramenta (diagnostico)
└── ...
```

Os arquivos de DAST so aparecem quando ha URL alvo. `make dast` grava em
`reports/<timestamp>_dast/` apenas a parte de DAST.

### Checkov (IaC)

O Checkov roda em todo `make scan` e no terminal mostra `N recurso(s) IaC analisado(s), M falha(s)`
ou `nenhum arquivo IaC encontrado no repo`. No relatorio a secao **IaC - Checkov** aparece sempre,
mesmo com 0 falhas. Se ele falhar, aparece como ferramenta que nao executou — veja
`reports/<ts>/logs/checkov.log`. Secrets e SCA ficam de fora do Checkov (ja cobertos por
Gitleaks/TruffleHog/Trivy), assim como `node_modules`, `vendor`, `dist` e `build`.

---

## Exportar PDF

1. Abra o `report.html` no navegador
2. Clique no botao "Exportar PDF"
3. No dialogo de impressao, selecione "Salvar como PDF"
4. O PDF gerado pode ser armazenado para auditoria

---

## Limpeza

```bash
make clear
```

Remove todos os containers, volumes e imagens (~15GB liberados). Para usar novamente, execute `make build` ou `make pull`.

---

## Requisitos

Instale antes de rodar qualquer comando:

| Dependencia | Uso | Instalacao |
|---|---|---|
| **Docker Engine** (20.10+) | Roda todas as ferramentas de scan como containers | https://docs.docker.com/engine/install/ |
| **Docker Compose** (v2, `docker compose`) | Sobe SonarQube, DefectDojo, Vault, ZAP | incluso no Docker Desktop / `docker-compose-plugin` |
| **make** | Atalhos do Makefile | `apt install make` / `brew install make` |
| **git** | Clonar repositorios remotos para scan | `apt install git` |
| **jq** | Parsing de JSON no relatorio HTML | `apt install jq` |
| **bash** 4+ | Todos os scripts | Linux/macOS ja tem; no Windows use WSL2 |
| **curl** | Health-check de servicos (SonarQube, DefectDojo) | `apt install curl` |

Recursos de hardware:
- ~8GB RAM disponivel (se usar `make up` com SonarQube + DefectDojo)
- ~3GB disco (se usar `make build` com container unico)
- ~15GB disco (se usar `make pull` com ferramentas separadas)

Para o legacy-doc com Ollama:
- ~16GB RAM (modelo 14B) ou ~8GB RAM (modelo 7B)
- GPU NVIDIA opcional (acelera geracao)

Antes do primeiro scan, rode `make preflight` (ou `bash scripts/preflight.sh`) para
confirmar que Docker, git, jq e curl estao instalados e que o daemon do Docker
esta acessivel. `make scan`/`make dep-audit` já rodam essa checagem sozinhos e
abortam com uma mensagem explicativa se algo estiver faltando — em vez de
seguir em frente e gerar um relatorio vazio.

### Rodando como root / com sudo

**Não rode `make scan`/`make dep-audit` com `sudo` a menos que seu Docker também
esteja configurado para root.** Se você usa Docker rootless (comum em setups
recentes de Linux desktop), o daemon roda no seu usuário — `sudo su` ou `sudo
bash` enxergam um Docker diferente (ou nenhum). Nesse caso, `docker run` falha
silenciosamente para todas as ferramentas e o pipeline antigo gerava um
relatório "0 vulnerabilidades encontradas", indistinguível de um scan real e limpo.

A partir desta versão, `scripts/preflight.sh` detecta esse cenário antes de
iniciar qualquer scan e interrompe com uma mensagem explicando o problema e como
corrigir (rodar sem sudo, adicionar seu usuário ao grupo `docker`, ou exportar
`DOCKER_HOST` apontando para o socket rootless correto). Se, mesmo assim, uma
ferramenta específica falhar no meio do scan, o relatório HTML final mostra um
aviso destacado no topo listando quais ferramentas não executaram — o relatório
nunca mais deve ser lido como "limpo" sem checar esse aviso primeiro.

---

## Estrutura do Projeto

```
SECops/
├── config/
│   ├── semgrep-rules.yml       # Regras custom SAST
│   ├── .sops.yaml              # Config de encriptacao SOPS
│   └── oh-my-openagent.json    # Config multi-agente para legacy-doc
├── ci/
│   ├── bitbucket-pipelines.yml # Template Bitbucket
│   ├── github-actions.yml      # Template GitHub Actions
│   └── gitlab-ci.yml           # Template GitLab CI
├── docs/                       # Documentacao completa
├── scripts/
│   ├── preflight.sh             # Checagem de dependencias e do daemon Docker
│   ├── init-env.sh              # Gera .env com credenciais aleatorias (make up)
│   ├── scan.sh                 # Orquestrador principal (14 etapas)
│   ├── dast.sh                 # Somente DAST (make dast)
│   ├── lib-scan.sh             # Funcoes compartilhadas: run_step, DAST, DefectDojo
│   ├── wordlist-prep.sh        # Normaliza wordlist .txt/.md para o DAST
│   ├── owasp-top10.sh          # Gera a aba OWASP Top 10 do relatorio (CWE -> A01..A10)
│   ├── laravel-check.sh        # Somente Laravel (make laravel-check)
│   ├── laravel-scan.sh         # Motor Laravel: checagens, probe HTTP multi-URL, Composer/Enlightn/Ward
│   ├── triage.sh               # Score/prioridade/superficie/baseline (config/triage-rules.json)
│   ├── lib-report.sh           # Correlacao SCA, dedup Semgrep e tabelas de triagem do relatorio
│   ├── laravel-tab.sh          # Gera a aba Laravel do relatorio
│   ├── ai-review.sh            # Revisao por IA (Claude Code, skill appsec-reviewer)
│   ├── report-ai-html.sh       # Gera report-ai.html a partir de ai-triage.json
│   ├── spotbugs-parse.sh       # Converte spotbugs.xml (FindSecBugs) em TSV
│   ├── scan-local.sh           # Orquestrador (container unico)
│   ├── scan-remote.sh          # Scan remoto (envia para EC2)
│   ├── audit-config.sh         # Auditoria de .env, .gitignore
│   ├── dep-audit.sh            # Analise profunda de dependencias
│   ├── dep-audit-docker.sh     # Dep-audit (entrypoint container)
│   ├── legacy-doc.sh           # Documentacao de codigo legado
│   ├── setup-ollama.sh         # Setup Ollama + modelos
│   ├── import-defectdojo.sh    # Importa reports no DefectDojo
│   ├── report-html.sh          # Gerador de relatorio HTML
│   ├── vault.sh                # Operacoes com Vault
│   ├── sops.sh                 # Operacoes com SOPS
│   ├── clear.sh                # Limpeza completa do Docker
│   └── pre-commit              # Git hook de seguranca
├── infra/
│   ├── main.tf                 # Terraform para EC2
│   └── setup-ec2.sh            # Bootstrap da EC2
├── reports/                    # Output dos scans
├── docker-compose.yml          # Infra (SonarQube, DefectDojo, Vault)
├── docker-compose.ollama.yml   # Ollama (LLM local)
├── Dockerfile.dep-audit        # Imagem dep-audit para CI
└── Makefile                    # Atalhos
```

---

## Documentacao

| Doc | Conteudo |
|---|---|
| [docs/FERRAMENTAS.md](docs/FERRAMENTAS.md) | Detalhes de cada ferramenta |
| [docs/DAST.md](docs/DAST.md) | DAST com wordlist, `make dast`, saidas e troubleshooting |
| [docs/TRIAGEM.md](docs/TRIAGEM.md) | Score de risco, superficie (frontend × backend × ruido), baseline de falsos positivos e calibracao |
| [docs/LARAVEL.md](docs/LARAVEL.md) | Etapa Laravel, `make laravel-check`, ferramentas e checklist de PR |
| [docs/AI-REVIEW.md](docs/AI-REVIEW.md) | Revisao por IA com Claude Code (assinatura, sem API), skill `appsec-reviewer`, `report-ai.html` |
| [docs/DEFECTDOJO.md](docs/DEFECTDOJO.md) | Dashboard agregador |
| [docs/VAULT-SOPS.md](docs/VAULT-SOPS.md) | Gerenciamento de secrets |
| [docs/VSCODE-INTEGRACAO.md](docs/VSCODE-INTEGRACAO.md) | Integracao com IDE |
| [docs/DEPLOY-EC2.md](docs/DEPLOY-EC2.md) | Deploy na AWS EC2 |
| [docs/DEP-AUDIT.md](docs/DEP-AUDIT.md) | Analise profunda de dependencias |
| [docs/LEGACY-DOC.md](docs/LEGACY-DOC.md) | Documentacao de codigo legado |

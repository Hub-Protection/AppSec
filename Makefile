.PHONY: up down scan dast laravel-check laravel-scan ai-review status pull vault-setup sops-setup clear report triage build scan-docker preflight

preflight:
	bash scripts/preflight.sh

up:
	bash scripts/init-env.sh
	docker compose up -d
	@echo ""
	@echo "SonarQube:        http://localhost:9000 (admin/admin - troca de senha exigida no 1o login)"
	@echo "Dependency-Track: http://localhost:8080"
	@echo "DefectDojo:       http://localhost:8888 (credenciais geradas em .env)"
	@echo "Vault:            http://localhost:8200 (token gerado em .env)"
	@echo "ZAP API:          http://localhost:8090"

down:
	bash scripts/init-env.sh
	docker compose down

status:
	bash scripts/init-env.sh
	docker compose ps

pull:
	bash scripts/init-env.sh
	@echo "Baixando imagens das ferramentas..."
	docker compose pull
	docker pull docker.io/zricethezav/gitleaks:latest
	docker pull docker.io/trufflesecurity/trufflehog:latest
	docker pull docker.io/semgrep/semgrep:latest
	docker pull docker.io/cytopia/bandit
	docker pull docker.io/securego/gosec
	docker pull docker.io/presidentbeef/brakeman
	docker pull docker.io/aquasec/trivy:latest
	docker pull docker.io/anchore/syft:latest
	docker pull docker.io/anchore/grype:latest
	docker pull ghcr.io/google/osv-scanner:latest
	docker pull docker.io/hadolint/hadolint
	docker pull docker.io/goodwithtech/dockle:latest
	docker pull docker.io/bridgecrew/checkov
	docker pull docker.io/checkmarx/kics:latest
	docker pull docker.io/projectdiscovery/nuclei:latest
	docker pull docker.io/secfigo/nikto
	docker pull docker.io/paoloo/sqlmap
	docker pull docker.io/epi052/feroxbuster:latest
	docker pull ghcr.io/zaproxy/zaproxy:stable
	docker pull docker.io/checkmarx/2ms:latest
	docker pull ghcr.io/mongodb/kingfisher:latest
	docker pull docker.io/library/node:lts-alpine
	docker pull docker.io/library/eclipse-temurin:17-jdk
	docker pull docker.io/library/composer:2
	docker pull docker.io/library/golang:1
	docker pull docker.io/sonarsource/sonar-scanner-cli
	@echo "Todas as imagens baixadas!"

# LARAVEL_URL="<hom> <prod>": probe de exposicao Laravel nessas URLs (sem DAST completo)
scan:
	@test -n "$(REPO)" || (echo "Uso: make scan REPO=<url_ou_path> [DAST=<url>] [LARAVEL_URL=\"<hom> <prod>\"] [WORDLIST=<arquivo.txt|.md>] [OPENAPI=<url|arquivo>] [IMAGE=<docker_image>] [NO_PROMPT=1] [AI=1]" && exit 1)
	LARASTAN=$(LARASTAN) STACKSHIELD=$(STACKSHIELD) bash scripts/scan.sh "$(REPO)" $(if $(DAST),--dast "$(DAST)",) $(foreach u,$(LARAVEL_URL),--laravel-url "$(u)") $(if $(WORDLIST),--wordlist "$(WORDLIST)",) $(if $(OPENAPI),--openapi "$(OPENAPI)",) $(if $(IMAGE),--image "$(IMAGE)",) $(if $(NO_PROMPT),--no-prompt,) $(if $(AI),--ai,)

# Somente DAST (app no ar, sem codigo-fonte). Sem DAST= o script pergunta a URL e a wordlist.
dast:
	bash scripts/dast.sh $(if $(DAST),--dast "$(DAST)",) $(if $(WORDLIST),--wordlist "$(WORDLIST)",) $(if $(OPENAPI),--openapi "$(OPENAPI)",) $(if $(NO_PROMPT),--no-prompt,)

# Somente Laravel: probe HTTP de exposicao (URL, uma ou varias) e/ou checagens de codigo (REPO).
# Gate antes de promover hom -> prod e evidencia para fechar/reabrir BO de exposicao.
# Exit 2 = bloquear (exposicao >= FAIL_ON ou Laravel P1 no codigo); 3 = inconclusivo (sem resposta).
laravel-check:
	@test -n "$(URL)$(REPO)" || (echo "Uso: make laravel-check URL=\"<hom> <prod>\" [REPO=<path>] [FAIL_ON=high] [LARASTAN=1] [STACKSHIELD=1]" && exit 1)
	LARASTAN=$(LARASTAN) STACKSHIELD=$(STACKSHIELD) bash scripts/laravel-check.sh $(foreach u,$(URL),--url "$(u)") $(if $(REPO),--repo "$(REPO)",) --fail-on $(or $(FAIL_ON),high)

# Alias do ambiente anterior (appsec): bateria Laravel de um repositorio, com relatorio
laravel-scan:
	@test -n "$(REPO)" || (echo "Uso: make laravel-scan REPO=<path> [URL=\"<hom> <prod>\"]" && exit 1)
	@$(MAKE) --no-print-directory laravel-check REPO="$(REPO)" URL="$(URL)" FAIL_ON="$(FAIL_ON)" LARASTAN="$(LARASTAN)" STACKSHIELD="$(STACKSHIELD)"

# Revisao por IA (Claude Code + skill appsec-reviewer) de scans existentes -> report-ai.html
# DIR aceita um ou varios (DIR="reports/*"); sem DIR usa o scan mais recente.
# REPO so e necessario se o codigo mudou de lugar desde o scan. Usa a assinatura do Claude (sem API).
ai-review:
	AI_MAX=$(or $(AI_MAX),40) bash scripts/ai-review.sh $(DIR) $(if $(REPO),--repo "$(REPO)",) $(if $(FORCE),--force,)

build:
	docker build -f Dockerfile.scanner -t secops-scanner .
	@echo "Imagem secops-scanner construida com sucesso"

scan-docker:
	@test -n "$(REPO)" || (echo "Uso: make scan-docker REPO=<path>" && exit 1)
	@mkdir -p reports
	docker run --rm -v "$(shell realpath $(REPO)):/src" -v "$(shell pwd)/reports:/reports" secops-scanner
	@echo ""
	@echo "Abra: xdg-open $$(ls -td reports/*/ | head -1)report.html"

scan-remote:
	@test -n "$(REPO)" || (echo "Uso: make scan-remote REPO=<path> SERVER=<ip>" && exit 1)
	@test -n "$(SERVER)" || (echo "Uso: make scan-remote REPO=<path> SERVER=<ip>" && exit 1)
	bash scripts/scan-remote.sh $(REPO) --server $(SERVER)

dep-audit:
	@test -n "$(REPO)" || (echo "Uso: make dep-audit REPO=<path> [SNYK_TOKEN=<token>]" && exit 1)
	bash scripts/dep-audit.sh $(REPO) $(if $(SNYK_TOKEN),--snyk-token $(SNYK_TOKEN),)

# Build da imagem dep-audit para CI/CD
dep-audit-build:
	docker build -t secops/dep-audit:latest -f Dockerfile.dep-audit .

# Rodar dep-audit via container (para integrar em pipelines)
dep-audit-docker:
	@test -n "$(REPO)" || (echo "Uso: make dep-audit-docker REPO=<path> [SNYK_TOKEN=<token>] [FAIL_ON=high]" && exit 1)
	docker run --rm \
		-v $(shell realpath $(REPO)):/src \
		-v $(shell pwd)/reports:/reports \
		$(if $(SNYK_TOKEN),-e SNYK_TOKEN=$(SNYK_TOKEN),) \
		secops/dep-audit:latest /src \
		$(if $(SNYK_TOKEN),--snyk-token $(SNYK_TOKEN),) \
		$(if $(FAIL_ON),--fail-on $(FAIL_ON),)

vault-setup:
	bash scripts/vault.sh setup

sops-setup:
	bash scripts/sops.sh setup

ollama-setup:
	bash scripts/setup-ollama.sh

ollama-up:
	docker compose -f docker-compose.ollama.yml up -d
	@echo "Ollama rodando em http://localhost:11434"
	@echo "Baixar modelo: docker compose -f docker-compose.ollama.yml exec ollama ollama pull qwen2.5-coder:14b"

legacy-doc:
	@test -n "$(REPO)" || (echo "Uso: make legacy-doc REPO=<path> [PROVIDER=openai|ollama|bedrock] [MODEL=gpt-4o-mini]" && exit 1)
	OPENAI_API_KEY=$(OPENAI_API_KEY) LEGACY_DOC_PROVIDER=$(or $(PROVIDER),openai) LEGACY_DOC_MODEL=$(or $(MODEL),gpt-4o-mini) \
		bash scripts/legacy-doc.sh $(REPO) $(if $(OUTPUT),--output $(OUTPUT),)

clear:
	bash scripts/clear.sh

# Regera o HTML (e a triagem/score) de um scan existente - use depois de editar
# config/triage-rules.json ou a baseline, sem escanear de novo.
report:
	@test -n "$(DIR)" || (echo "Uso: make report DIR=reports/<timestamp>" && exit 1)
	bash scripts/report-html.sh $(DIR)

# So a triagem (triage.json + resumo P1-P4 no terminal)
triage:
	@test -n "$(DIR)" || (echo "Uso: make triage DIR=reports/<timestamp>" && exit 1)
	bash -c 'source scripts/lib-report.sh && build_sca_correlation "$(DIR)" && build_semgrep_dedup "$(DIR)" && bash scripts/triage.sh "$(DIR)"'

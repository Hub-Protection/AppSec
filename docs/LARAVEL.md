# Laravel — Falhas e Exposições

Bateria específica para projetos Laravel. O foco principal é **o que fica público quando a aplicação sobe**: rotas de template esquecidas, `.env`, logs, painéis, docs da API e debug ativo. Esse tipo de BO as ferramentas genéricas de SAST/SCA não pegam. Os resultados ficam na aba **"Laravel — Falhas e Exposições"** do `report.html`, com o mesmo score/prioridade da Visão geral ([TRIAGEM.md](TRIAGEM.md)).

Caso que motivou a integração: a rota `GET /` retornando `view('welcome')` (template padrão do Laravel) continuava no `routes/web.php` do backend, inclusive nas branches de correção, e a URL seguia acessível em hom.

Motor único: `scripts/laravel-scan.sh`, chamado pelo `make scan`, `make dast` e `make laravel-check`.

## Comandos

```bash
# Dentro do scan completo (roda sozinho quando acha artisan + laravel/framework até 4 níveis abaixo do REPO)
make scan REPO=./spirit-backend
make scan REPO=./spirit-backend LARAVEL_URL="https://hom.exemplo.com https://exemplo.com"   # + probe em hom/prod
make scan REPO=./spirit-backend DAST=https://hom.exemplo.com                                # DAST completo (inclui o probe)

# Só Laravel, com relatório (código + probe opcional)
make laravel-check REPO=./spirit-backend [URL="https://hom.exemplo.com https://exemplo.com"]
make laravel-scan  REPO=./spirit-backend [URL="..."]        # alias do comando antigo

# Validar um BO de exposição em um ambiente (sem precisar do código)
make laravel-check URL="https://hom.exemplo.com https://exemplo.com" [FAIL_ON=high]
```

Códigos de saída do `make laravel-check`:

| Código | Significado |
|---|---|
| 0 | Nada bloqueante |
| **2** | **Bloquear**: exposição confirmada com severidade ≥ `FAIL_ON` (padrão `high`) em alguma URL, ou, com `REPO`, achado Laravel **P1** ativo (score ≥ 80, fora da baseline) |
| **3** | **Inconclusivo**: nenhuma URL respondeu (verifique VPN/rede/DNS) |
| 1 | Erro de uso/ambiente |

Relatório em `reports/<timestamp>_laravel/report.html#laravel`. A tabela "Validação de exposição em ambiente" lista **todas** as requisições feitas, por URL. Essa tabela é a evidência para fechar ou reabrir o BO. Use o mesmo comando como gate pós-deploy de hom antes de promover para produção.

## O que roda

| Ferramenta | O que verifica | Como roda |
|---|---|---|
| **Checagens de exposição/configuração (SecOps)** | rota `welcome` e template padrão; rotas `/test`, `/debug`, `/phpinfo`; `.php` extra, dumps, backups, logs, HTML de demo e documentos em `public/`; `public/storage` como diretório real; pacotes de debug em `require` (telescope, debugbar, ignition, clockwork, log-viewer, l5-swagger, scribe…); gate de Telescope/Horizon/Pulse com `return true`; Scribe sem middleware ou em modo static; `APP_DEBUG=true` fora de ambiente local; `APP_KEY` em `.env` versionado ou hardcoded em `config/app.php`; `debug` com default/forçado `true`; CORS `*` (com/sem credentials); cookie de sessão sem HttpOnly/Secure; docroot do nginx/apache fora de `public/`; `artisan serve` em deploy | bash local, sem Docker |
| **Probe HTTP (SecOps)** | ~55 caminhos **por URL** (várias URLs por execução): `/` com template padrão ou Debugbar, APP_DEBUG (stack trace em 404, HTML e JSON), `.env*`, `laravel.log`, `.git`, `artisan`, `composer.*`, `vendor/composer/installed.json`, listagem de `/storage` e `/vendor`, Telescope, Horizon, Pulse, Ignition (`/_ignition/*`, CVE-2021-3129), Debugbar, Clockwork, Log Viewer, docs Scribe/Swagger/OpenAPI/Postman, phpinfo, Adminer, server-status, dumps `.sql`, backups `.zip`, phpunit `eval-stdin.php` (CVE-2017-9841) | `curl` do host, só GET |
| **Composer Audit** | advisories (Packagist/GitHub) do `composer.lock` e pacotes abandonados | `composer:2` |
| **Enlightn Security Checker** | advisories (base FriendsOfPHP) do `composer.lock` | `composer:2`, binário em cache |
| **Ward** ([eljakani/ward](https://github.com/eljakani/ward)) | scanner Laravel: env, config, rotas e deps via OSV | `golang:1` + `go install`. Se gerar JSON, entra no score; senão, o texto aparece na aba, fora do score |
| **Semgrep `laravel-*`** | SQL raw interpolado, `$request->all()` em create/update/fill, `$guarded = []`, `unserialize` de input, `dd()`/`dump()`, open redirect, `{!! !!}`, `env()` fora de `config/`, CSRF `except ['*']` | `config/semgrep-laravel.yml` (passo SAST; também roda no VSCode) |
| **Larastan** *(opcional)* | erros de tipo e de lógica | só com `LARASTAN=1` |
| **StackShield** *(opcional)* | config/runtime da app bootada: debug, cookies, headers, painéis, CSRF, CORS | só com `STACKSHIELD=1`: `composer require --dev stackshield/scanner` numa **cópia** do projeto, `artisan stackshield:scan --offline` |

**Padrões de código ficam no Semgrep**, não nas checagens próprias, para o mesmo achado não ser contado duas vezes.

**Larastan fica desligado por padrão.** É ferramenta de qualidade de código, não de segurança: quanto maior o nível, mais apontamentos de padrão de código, sem ganho de segurança. Quando ligado, os achados entram como INFO, fora do score, com um resumo por tipo na aba.

**StackShield fica desligado por padrão.** Roda só com o pacote composer em modo `--offline` (nada sai da máquina) numa cópia do projeto; o serviço SaaS deles não é usado. Os resultados refletem o `.env` usado para bootar (`LARAVEL_ENV_FILE`, padrão `.env.example`), não o ambiente real; para o ambiente real, use o probe.

## Como os achados são contados

- O probe só marca **EXPOSTO** quando há assinatura no corpo da resposta **e** a resposta é diferente da de um caminho aleatório (controle de soft-404). HTTP 200 sozinho não basta: front SPA devolve 200 para qualquer caminho. A exceção é `/`: um fallback que serve o welcome para tudo também é exposição.
- Tudo vai para `laravel-findings.json` (normalizado) e entra no score do `triage.sh`. Exposição confirmada no ambiente tem superfície "Exposto" e mínimo 90 quando HIGH/CRITICAL, ou seja, é P1.
- Todas as vulnerabilidades de um pacote (Composer Audit, Enlightn, Ward, Trivy, Grype, OSV-Scanner, com IDs CVE, GHSA ou PKSA) viram uma linha só, com todas as fontes em "Detectado por" e as versões corrigidas sugeridas.
- Alvo com vários projetos Laravel: todos são analisados (`composer-audit-2.json`, `ward-2.json`… para o segundo em diante) e cada achado é classificado pelo projeto onde está.
- No DefectDojo: `laravel-defectdojo.json` (`Generic Findings Import`) com exposições e configuração; dependências entram pelo parser nativo do `composer-audit.json`.

## Variáveis

| Variável | Padrão | Uso |
|---|---|---|
| `LARAVEL_URL` (make scan) / `URL` (make laravel-check) | — | Uma ou mais URLs separadas por espaço para o probe |
| `FAIL_ON` | `high` | Severidade mínima de exposição que bloqueia no `laravel-check` |
| `LARAVEL_PHP_IMAGE` | `composer:2` | Imagem com php+composer. Use a imagem da própria app se o boot exigir extensões (ex.: `ext-mongodb`) |
| `LARAVEL_ENV_FILE` | `.env.example` do projeto | `.env` usado para bootar a app no Larastan/StackShield |
| `LARASTAN=1` / `LARASTAN_LEVEL` | desligado / 5 | Liga o Larastan |
| `STACKSHIELD=1` | desligado | Liga o StackShield (offline) |
| `WARD_VERSION` / `WARD_UPDATE=1` | `latest` / 0 | Versão do Ward (binário em cache no volume `secops-go`) |

Imagens (no `make pull`): `composer:2`, `golang:1`. Caches: volumes `secops-composer-home` e `secops-go` (removidos pelo `make clear`).

## Status das ferramentas

A tabela "Ferramentas Laravel" mostra `ok`, `erro` (com link para `logs/<ferramenta>.log`) ou `pulado` com o motivo: não é projeto Laravel, sem `composer.lock`, sem URL, sem código-fonte, Larastan/StackShield não habilitados.

## Revisão de código

- **pre-commit** (`scripts/pre-commit`): bloqueia, **só nas linhas adicionadas**, rota `welcome`, `dd()`/`phpinfo()` em `routes/`, `APP_DEBUG=true` em `.env*`, `$guarded = []`, SQL raw com variável interpolada, gate de painel com `return true` e arquivo novo em `public/`.
- **Checklist de PR**: no fim da aba Laravel do relatório.
- **Revisão por IA** (`make ai-review`): pega os grupos de código/config com maior score, incluindo os Laravel, e lê o código para separar real de falso positivo. Ver [AI-REVIEW.md](AI-REVIEW.md).

## Limitações conhecidas

- O formato JSON do Ward não é documentado publicamente, então a leitura é defensiva. Se o Ward aparecer como "ok" mas sem achados no score, a saída em texto está na aba (recolhida).
- O StackShield precisa que a app dê boot (`composer install` + `package:discover`). Se faltar extensão PHP na imagem `composer:2`, ele aparece como "erro" e o log fica em `logs/laravel-prepare.log`. Nesse caso, use `LARAVEL_PHP_IMAGE`.
- O modo container único (`make scan-docker`) não inclui a bateria Laravel. Use `make scan` ou `make laravel-check`.

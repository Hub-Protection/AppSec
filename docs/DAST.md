# DAST - Testes dinâmicos com wordlist

Guia de uso do DAST (Dynamic Application Security Testing): testes contra a aplicação
**em execução**, complementando o que SAST/SCA veem no código.

> **Autorização:** DAST envia tráfego de ataque real (fuzzing, SQLi, varredura de
> diretórios). Só aponte para ambientes que você tem autorização formal para testar —
> de preferência homologação, nunca produção sem janela combinada.

---

## Duas formas de rodar

| Comando | Quando usar |
|---|---|
| `make scan REPO=<path> [DAST=<url>] [WORDLIST=<arq>]` | Pipeline completo (código + app no ar) |
| `make dast [DAST=<url>] [WORDLIST=<arq>]` | **Só o DAST** — sem código-fonte, só a aplicação |

### Modo interativo

Rodando num terminal, os dois comandos **perguntam** o que faltar:

```
$ make dast
--------------------------------------------
 Configuração de DAST
 ATENÇÃO: só aponte para alvos que você tem autorização para testar.
--------------------------------------------
URL alvo para DAST (ex: https://app.hml.exemplo.com): https://app.hml.exemplo.com
Caminho da wordlist (.txt ou .md) para content discovery (Enter pula): ./wordlists/appsec.md
[*] Wordlist: ./wordlists/appsec.md (182 entradas)
```

- No `make dast` a URL é **obrigatória**; no `make scan`, Enter pula o DAST inteiro.
- A wordlist é opcional: sem ela o Feroxbuster é pulado e o resto do DAST roda normalmente.
- O caminho aceita `~` e aspas (útil ao arrastar o arquivo para o terminal). Há 3 tentativas
  se o arquivo não existir ou não for `.txt`/`.md`.

### Modo não interativo (CI)

```bash
make dast DAST=https://app.hml.exemplo.com WORDLIST=./wordlists/appsec.md
make dast DAST=https://app.hml.exemplo.com NO_PROMPT=1
make scan REPO=./meu-app DAST=https://app.hml.exemplo.com WORDLIST=./wl.txt NO_PROMPT=1
```

Sem terminal (pipeline de CI, `| tee`, etc.) nada é perguntado — vale só o que veio por
parâmetro. Equivalente direto: `bash scripts/dast.sh --dast <url> --wordlist <arq> --no-prompt`.

---

## Wordlist (.txt ou .md)

A wordlist alimenta o **Feroxbuster** (content discovery: diretórios, arquivos, rotas de API).
Antes de usar, ela é normalizada por `scripts/wordlist-prep.sh`, então dá para manter a lista
da equipe em Markdown, documentada, junto com o resto da documentação de AppSec.

| Formato | O que é aproveitado | O que é ignorado |
|---|---|---|
| `.txt` / `.lst` | uma entrada por linha | linhas vazias, comentários `#`, duplicadas |
| `.md` | bullets (`-`, `*`, `+`), listas numeradas, checkboxes `[ ]`, conteúdo de blocos de código, 1ª coluna de tabelas, texto entre crases | títulos, texto corrido (linhas com espaço), separadores de tabela, duplicadas |

Exemplo de `wordlists/appsec.md`:

````markdown
# Wordlist AppSec - rotas sensíveis

Rotas que já apareceram expostas em incidentes anteriores.

## Admin
- admin
- `admin/login`
- [ ] painel

## APIs e docs
```
swagger.json
api/v1
actuator/health
graphql
```

| path | motivo |
|---|---|
| `.env` | secrets |
| `backup.zip` | dump |
````

Resultado em `reports/<ts>/dast/wordlist.txt`:

```
admin
admin/login
painel
swagger.json
api/v1
actuator/health
graphql
path
.env
backup.zip
```

> O cabeçalho da tabela (`path`) entra como entrada — inofensivo, gera só uma requisição a mais.

**Dica:** mantenha wordlists curtas e focadas no stack da aplicação (Spring → `actuator/*`,
Node → `.env`, `package.json`; PHP → `phpinfo.php`...). Para listas grandes e genéricas use
SecLists (`Discovery/Web-Content/raft-medium-directories.txt`), sabendo que o scan demora mais.

---

## Spec OpenAPI (ZAP API scan)

Se a aplicação expõe uma API documentada, o **ZAP API scan** (`zap-api-scan.py`) testa
**ativamente** cada endpoint e parâmetro da especificação. É o maior ganho de cobertura em
APIs: o baseline só enxerga o que o spider encontra navegando.

| Como informar | Exemplo |
|---|---|
| Parâmetro | `make dast DAST=https://api.hml.exemplo.com OPENAPI=https://api.hml.exemplo.com/v3/api-docs` |
| Arquivo local | `make dast DAST=https://api.hml.exemplo.com OPENAPI=./specs/openapi.yaml` (o host do alvo substitui o `servers` da spec) |
| Pergunta interativa | `Spec OpenAPI/Swagger - URL ou arquivo (Enter = detectar automaticamente)` |
| Automático | Sem nada informado, testa `/openapi.json`, `/openapi.yaml`, `/v3/api-docs`, `/v2/api-docs`, `/swagger.json`, `/swagger/v1/swagger.json`, `/api-docs`, `/api/swagger.json`, `/api/openapi.json`, `/docs/openapi.json` e URLs com `openapi`/`swagger`/`api-docs` achadas pelo Feroxbuster |

Sem spec encontrada, o passo é pulado com `[SKIP]`. Saída: `zap-api.json` / `zap-api.xml`
(seção própria no relatório; alertas HIGH entram em "Principais Riscos").

---

## O que roda e em que ordem

```
URL alvo ──► Feroxbuster (wordlist) ──► endpoints descobertos
                                              │
          ┌───────────────────────────────────┤
          ▼                                   ▼
   targets.txt = URL + endpoints ──────► Nuclei (templates CVE/misconfig)
          │
URL alvo ─┼──► OWASP ZAP baseline (passivo)
          ├──► OWASP ZAP API scan (ativo, se houver spec OpenAPI)
          ├──► Nikto (web server)
          └──► sqlmap (crawl depth 2, --batch)
```

| Ferramenta | Função | Parâmetros principais | Saída |
|---|---|---|---|
| **Feroxbuster** | Content discovery com a wordlist | 20 threads, rate limit 50 req/s, profundidade 2, limite 15 min, ignora 404, aceita TLS inválido | `feroxbuster.json` |
| **OWASP ZAP** | Baseline scan (spider + regras passivas: headers, cookies, info disclosure) | `zap-baseline.py`, não falha em warnings | `zap.json`, `zap.xml` |
| **OWASP ZAP API** | Scan ativo de cada endpoint da spec OpenAPI | `zap-api-scan.py -f openapi` | `zap-api.json`, `zap-api.xml` |
| **Nuclei** | Templates de CVEs, misconfigs, painéis expostos | roda contra a URL **e todos os endpoints achados pelo Feroxbuster** | `nuclei.json` (JSON Lines) |
| **Nikto** | Misconfiguration do web server, arquivos padrão | — | `nikto.json` |
| **sqlmap** | SQL Injection | `--crawl=2 --batch` | `dast/sqlmap/`, `dast/sqlmap.log` |

O ganho de usar wordlist: sem ela o Nuclei só testa a raiz da aplicação. Com ela, cada rota
descoberta (ex.: `/actuator/env`, `/swagger.json`) vira alvo dos templates.

---

## Saída

`make dast` grava em `reports/<timestamp>_dast/`; `make scan` grava em `reports/<timestamp>/`
(junto com o resto do pipeline).

```
reports/20261118_101500_dast/
├── report.html          # Seções: Nuclei, ZAP, endpoints descobertos
├── meta.json            # alvo, URL, wordlist usada
├── tool-status.json     # ferramentas que rodaram / falharam
├── feroxbuster.json     # endpoints descobertos
├── zap.json / zap.xml   # alertas ZAP (xml é o importado no DefectDojo)
├── zap-api.json / .xml  # ZAP API scan (quando há spec OpenAPI)
├── nuclei.json          # findings Nuclei (JSON Lines)
├── nikto.json
├── dast/
│   ├── wordlist.txt     # wordlist normalizada
│   ├── targets.txt      # URL + endpoints passados ao Nuclei
│   ├── sqlmap/          # saída completa do sqlmap
│   └── sqlmap.log
└── logs/                # stderr de cada ferramenta
```

No `report.html`:
- **Principais Riscos** inclui achados CRITICAL/HIGH do Nuclei e alertas HIGH do ZAP.
- Nuclei e ZAP entram na contagem por severidade; seções aparecem mesmo com 0 achados.
- Endpoints descobertos aparecem como inventário (não contam como vulnerabilidade); até 300 linhas.

**DefectDojo:** se estiver no ar, os resultados são importados automaticamente. No `make dast`
o Product é o **host da URL** (ex.: `app.hml.exemplo.com`); no `make scan`, o nome do repositório.

---

## Problemas comuns

| Sintoma | Causa provável / ação |
|---|---|
| `Target DAST precisa começar com http:// ou https://` | Informe a URL completa com o esquema |
| `Nenhuma entrada válida extraída` | A wordlist `.md` só tem texto corrido/títulos — coloque as entradas em bullets, blocos de código ou tabela |
| Feroxbuster: 0 endpoints | WAF bloqueando (veja `logs/feroxbuster.log`), wordlist pouco aderente ao stack, ou a app responde 200 para tudo (soft-404) |
| ZAP sem `zap.json` | Permissão no volume — o diretório `dast/` é criado com `chmod 777`; confira `logs/zap.log` |
| Ferramenta listada como "NÃO executou" | Docker inacessível; rode `make preflight` |
| `localhost` não responde de dentro do container | Os containers usam `--network host` (Linux/WSL2). No Docker Desktop (Mac/Windows) use `http://host.docker.internal:<porta>` |

Imagens usadas (baixadas no `make pull`): `epi052/feroxbuster`, `ghcr.io/zaproxy/zaproxy:stable`,
`projectdiscovery/nuclei`, `secfigo/nikto`, `paoloo/sqlmap`.

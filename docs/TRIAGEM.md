# Triagem: score, superfície e baseline

O relatório não soma mais a saída bruta das ferramentas. Antes de gerar o HTML, o `scripts/triage.sh` junta todas as ferramentas num formato único e para cada achado:

1. **Classifica a superfície**, ou seja, onde o achado está e quem consegue alcançá-lo.
2. **Calcula um score de 0 a 100** e a prioridade P1–P4.
3. **Agrupa**: a mesma regra no mesmo arquivo vira 1 linha com N ocorrências; todas as vulnerabilidades de um pacote viram 1 linha (as ferramentas usam IDs diferentes para a mesma falha: CVE, GHSA, PKSA, URL do advisory, e a ação é uma só, atualizar o pacote); e a mesma linha de código apontada por ferramentas diferentes vira 1 achado corroborado.
4. **Aplica a baseline** (falsos positivos e riscos aceitos já triados).

O nível de risco, o gráfico e a seção **Priorização** vêm dessa triagem. O **Detalhamento Técnico** mais abaixo continua mostrando a saída de cada ferramenta sem filtro, para auditoria.

Arquivos: `config/triage-rules.json` (pesos e padrões, que é o que se ajusta) e `<relatório>/triage.json` (resultado).

## Como o score é calculado

```
score = severidade × peso da superfície × confiança da regra  (+5 por ferramenta extra que confirma, até +10)
```

| Severidade | Base |  | Prioridade | Score | Leitura |
|---|---|---|---|---|---|
| CRITICAL | 95 | | **P1** | ≥ 80 | Corrigir agora |
| HIGH | 75 | | **P2** | 60–79 | Próximo ciclo |
| MEDIUM | 50 | | **P3** | 35–59 | Backlog |
| LOW | 25 | | **P4** | < 35 | Baixa / provável ruído |

**Superfícies**, inferidas pelo caminho e pelo tipo do achado:

| Superfície | Peso | Exemplos |
|---|---|---|
| Exposto (confirmado) | ×1.0, mínimo 90 se HIGH+ | Achado do probe HTTP (`make laravel-check`) e DAST |
| Segredo versionado | ×1.0, mínimo 80 (85 em `.env` de prod/hom/stg) | `.env*`, `*.key`, `*.pem` com segredo real (AWS, chave privada, `KEY=valor`) |
| Público | ×1.0 | `routes/web.php`, `public/` |
| Frontend (navegador) | ×0.8 | Código de app frontend; dependência npm que vai para o bundle |
| Backend (runtime) | ×0.85 | `app/`, `config/`, dependências composer de produção |
| Infra / container / CI | ×0.6 | docker-compose, Dockerfile, supervisord, nginx, CI |
| Build/teste | ×0.3 | `tests/`, `database/seeders`, `factories`, `require-dev`, npm só de build (vite, postcss…) |
| Documentação / exemplos | ×0.15 | `resources/views/scribe*`, `.scribe/`, `storage/scribe*`, `public/docs`; arquivos de agentes de IA (`.claude/`, `.junie/`, `.agents/`, `.cursor/`…), `README*.md`, `docs/**/*.md` |

Exceção importante: **segredo de alto sinal** (AWS, chave privada, `KEY=valor`, MongoDB…) encontrado em doc gerada, infra ou backend recebe peso mínimo ×0.9. Credencial real vazada em resposta de exemplo da doc continua sendo P2. Em exemplos escritos à mão (skills de agentes, README), o piso só vale para detector específico (AWS, chave privada…), não para `generic-api-key`.

**Alvo com vários projetos.** Se o alvo é uma pasta com mais de um projeto (ex.: `spirit-backend/` Laravel + `spirit-frontend/` Nuxt), cada achado é classificado pelo projeto onde está, e os padrões de caminho são aplicados ao caminho **relativo à raiz desse projeto**. Os achados do Ward/StackShield, que rodam dentro da raiz Laravel, recebem o prefixo do subprojeto, para fundir com o Semgrep na mesma linha.

**Nome da variável do segredo** (`secret_names` nas regras):
- *Pública por design* (`REVERB_APP_KEY`, `PUSHER_APP_KEY`, `*_PUBLISHABLE_KEY`, `SENTRY_DSN`): vai para o navegador de qualquer forma → score baixo, num grupo separado dos segredos reais do mesmo arquivo.
- *Segredo com prefixo de bundle* (`VITE_*`, `NUXT_PUBLIC_*`, `NEXT_PUBLIC_*`… contendo `SECRET`, `TOKEN`, `PASSWORD`, `API_KEY`): o bundler injeta o valor no JavaScript entregue ao usuário → superfície "Frontend", mínimo 85 (P1).

**Dependências npm/pnpm, frontend × build:** a flag `dev` não serve para isso, porque no Laravel tudo fica em `devDependencies`, inclusive o axios que vai para o navegador. A triagem parte das dependências diretas que não são ferramenta de build (`npm_build_tools` nas regras) e percorre o grafo do `package-lock.json` / `pnpm-lock.yaml`, **sem atravessar** ferramentas de build (o Nuxt depende de `@nuxt/vite-builder` → `vite` → `rollup`; isso tudo fica como build). O que for alcançável é classificado como "frontend" (navegador/SSR). O que só é alcançável via vite/postcss/devtools é "build". Pacote que não está em nenhum lockfile cai em "build" se o nome casar com `npm_build_tools`, senão em "frontend".

**Dependências composer:** `packages-dev` do `composer.lock` → build; o resto → backend.

**Confiança** (`confidence` nas regras): por ferramenta e por regra. Exemplos: `curl-auth-header` do Gitleaks ×0.3; "Bearer token hardcoded" do Ward ×0.3; regex do `audit-config` ×0.5; `confidence` do próprio Semgrep (LOW ×0.6, MEDIUM ×0.8, HIGH ×1.0).

### Limite da análise

É análise estática. "Backend" significa *código que roda no servidor*, não *rota protegida por login*. Saber se um endpoint está atrás de autenticação exige o probe HTTP (`make laravel-check URL=...`), que é o único jeito de marcar algo como "Exposto". A superfície é heurística de caminho: se o projeto tiver estrutura fora do padrão, ajuste `paths` em `config/triage-rules.json`.

## Baseline: marcar falso positivo uma vez

Depois da triagem manual, registre o que foi decidido. Na próxima execução, o item sai das contagens e vai para a seção "Na baseline", com o motivo.

Onde fica (os dois são carregados):
- `config/baselines/<alvo>.json`, no SecOps. `<alvo>` é o nome da pasta do repositório (ex.: `spirit-backend.json`).
- `.secops-baseline.json` na raiz do repositório escaneado, versionado junto com o código. Dá ao time do produto a autonomia de registrar as próprias decisões.

Duas formas de entrada (ver `config/baselines/_exemplo.json`):

```json
{ "suppress": [
  { "fingerprint": "ward|Debug bar or Clockwork left enabled|config/scribe.php",
    "reason": "FP: chave 'enabled' do Scribe", "by": "fulano", "date": "2026-11-05" },

  { "tool": "ward", "rule": "Bearer token hardcoded", "path": "^resources/views/scribe",
    "reason": "FP: exemplos da doc Scribe", "by": "fulano", "date": "2026-11-05" }
]}
```

- **`fingerprint`** suprime exatamente um achado. O valor aparece em cinza embaixo de cada achado no relatório; é só copiar. Para dependência o fingerprint é o pacote (`dep|league/commonmark`): suprimir aceita o risco de **todas** as vulnerabilidades atuais dele. Para aceitar só uma, use `rule` com o ID (`{"tool": "trivy", "rule": "CVE-2026-86428", ...}`); como o grupo é por pacote, o grupo inteiro sai se qualquer `rule` casar, então prefira atualizar o pacote.
- **`tool` / `rule` / `path`** (regex) suprime um padrão. Use para ruído recorrente. É obrigatório informar pelo menos `rule` ou `path`.
- Sempre preencha `reason`, `by` e `date`: baseline sem motivo vira lixo escondido.

Para reaplicar a baseline num relatório já gerado, sem escanear de novo:

```bash
make report DIR=reports/<timestamp>
```

## Calibração

Tudo fica em `config/triage-rules.json`: pesos de superfície, padrões de caminho, confiança por ferramenta/regra e limites de P1–P4. Fluxo sugerido:
1. Ajustar o JSON.
2. Rodar `make report DIR=...` num relatório recente.
3. Comparar a seção Priorização com a triagem manual.

Quando um falso positivo for de uma regra inteira (não de um caso), prefira baixar a `confidence` da regra a encher a baseline.

## Revisão por IA + baseline

`make ai-review` (ou `make scan ... AI=1`) usa esta triagem para escolher o que a IA lê: grupos de código/config/IaC fora da baseline, do maior score para o menor, até `AI_MAX`. O veredito aparece em cada achado revisado na seção Priorização, e os falsos positivos de confiança ALTA saem em `<relatório>/ai-baseline-candidates.json`, já no formato `suppress` desta página. O fluxo fica:

1. `make scan` → Priorização com score.
2. `make ai-review` → vereditos nos achados de maior score.
3. Revisar `ai-baseline-candidates.json`, copiar o que concordar para `config/baselines/<alvo>.json` (troque `by` pelo seu nome).
4. `make report DIR=...` → o item sai das contagens e vai para "Na baseline".

A IA nunca suprime nada sozinha: um falso positivo aceito sem conferir esconde vulnerabilidade real.

## Fontes que entram na triagem

Semgrep (deduplicado por linha), Gitleaks, TruffleHog, audit-config, Trivy/Grype/OSV (correlacionados por CVE), retire.js, Composer Audit, Enlightn, Ward, StackShield, checagens e probe Laravel (`laravel-findings.json`), KICS, Checkov, Bandit, Gosec, Brakeman, FindSecBugs (categoria SECURITY), ZAP (baseline e API scan) e Nuclei. 2MS e Kingfisher ficam de fora para não triplicar os mesmos segredos do Gitleaks; Larastan é INFO de qualidade.

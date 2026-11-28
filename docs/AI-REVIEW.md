# Revisão por IA — Claude Code como revisor AppSec

Depois do scan, o Claude Code lê o código de cada achado de **SAST, IaC e Laravel**, rastreia a
origem do dado e classifica em **verdadeiro / falso positivo / revisar**, sempre citando
`arquivo:linha`. Resultado em `report-ai.html`, ao lado do `report.html` (que ganha o botão
"Revisão por IA →").

Usa a **assinatura do Claude** (login do `claude`), sem chave de API.

## Pré-requisitos (uma vez, como SEU usuário — não root)

```bash
curl -fsSL https://claude.ai/install.sh | bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc && source ~/.bashrc
claude            # login com sua conta; depois /exit
```

A CPU precisa de SSE4.2 (em VM, tipo de CPU `host` / `x86-64-v2`).
Se o scan roda com `sudo`, o Claude é executado como o usuário que chamou o sudo (`SUDO_USER`).

## Uso

| Comando | O que faz |
|---|---|
| `make scan REPO=repos/classes AI=1` | Scan completo + revisão por IA no final |
| `make ai-review` | Revisa o scan mais recente |
| `make ai-review DIR=reports/20261118_145325` | Revisa um scan existente |
| `make ai-review DIR="reports/*"` | Revisa todos os scans (pula `_dast` e os já revisados) |
| `make ai-review DIR=... FORCE=1` | Refaz uma revisão existente |
| `make ai-review DIR=... REPO=repos/classes` | Quando o código mudou de lugar desde o scan |
| `AI_MAX=80 make ai-review DIR=...` | Mais achados por scan (padrão 40) |

## O que vai para a IA — e o que não vai

| Vai | Não vai (e por quê) |
|---|---|
| Semgrep, Bandit, Gosec, Brakeman, FindSecBugs, Checkov, KICS, checagens Laravel de código | **Secrets** (resposta já conhecida: rotacionar; e evita a IA ler credenciais) · **SCA** (atualizar a dependência) · **DAST** (não há código; é comportamento observado) |

A seleção usa a **triagem** (`triage.json`, ver [TRIAGEM.md](TRIAGEM.md)): grupos de código,
configuração e IaC, **fora da baseline**, ordenados pelo **score** e limitados a `AI_MAX` por scan,
em lotes de 12 — cada lote é uma chamada e consome cota da assinatura. Assim a cota vai para o
que mais pesa no risco (não para ruído de doc gerada/teste/build), e as N ocorrências da mesma
regra no mesmo arquivo vão como um item só. Scans antigos sem triagem caem na ordem por
severidade (mesmo formato da aba OWASP Top 10).

O veredito volta para o `report.html`: cada achado revisado ganha a etiqueta
"IA: VERDADEIRO / FALSO POSITIVO / REVISAR" na seção Priorização (passe o mouse para ver a
justificativa). Os falsos positivos de confiança ALTA saem em `ai-baseline-candidates.json`, **já
no formato da baseline** com o fingerprint do grupo: revise e copie para
`config/baselines/<alvo>.json`. Nada é suprimido automaticamente.

## Como funciona

1. `scripts/ai-review.sh` seleciona os grupos pela triagem (score).
2. Para cada lote, monta o prompt = instruções da skill
   [`.claude/skills/appsec-reviewer/SKILL.md`](../.claude/skills/appsec-reviewer/SKILL.md)
   + contexto da aplicação + lista de achados (`F01`, `F02`...).
3. Executa `claude -p --allowedTools "Read,Grep,Glob"` **dentro do repositório escaneado**:
   a IA só lê e busca arquivos — não edita, não executa comandos.
4. Junta os vereditos em `ai-triage.json`; achados sem resposta aparecem como "sem resposta".
5. `scripts/report-ai-html.sh` gera o HTML (todo texto da IA é escapado).

## Contexto da aplicação (o que mais melhora o resultado)

`config/ai-context/default.md` é usado por padrão. Para um repositório específico, crie
`config/ai-context/<alvo>.md` — `<alvo>` é o `target` do `meta.json` do scan (ex.: `classes`,
`spirit-admin`). Diga o que é público, o que é interno e de onde vêm os dados, por exemplo:

```markdown
## Contexto da aplicação
- Stack: PHP 8 legado; workers RabbitMQ em RABBITMQ/PROCESSORS.
- Exposição: classes chamadas pelo portal com login (HTTP autenticado);
  RABBITMQ/PROCESSORS consome fila com arquivos enviados por parceiros (não confiável).
- Entradas não confiáveis: requisições HTTP, mensagens da fila, arquivos de parceiros.
```

Não coloque segredos nesse arquivo.

## Saídas (no diretório do scan)

| Arquivo | Conteúdo |
|---|---|
| `report-ai.html` | Relatório: verdadeiros, revisar, falsos positivos (recolhidos), correção sugerida |
| `ai-triage.json` | Vereditos completos (veredito, confiança, severidade real, origem, defesa, alcançável por, justificativa, correção) |
| `ai-baseline-candidates.json` | Falsos positivos com confiança ALTA no formato da baseline (`{"suppress": [{fingerprint, reason, by, date}]}`) — revisar e copiar para `config/baselines/<alvo>.json` |
| `ai-baseline-candidates.txt` | Os mesmos candidatos em texto (`ferramenta\|achado\|local`) |
| `ai/` | Prompts, respostas brutas e erros de cada lote (diagnóstico) |

Se o diretório do scan não for gravável pelo seu usuário (scan feito como root), a saída vai
para `~/secops-ai/<timestamp>/`.

## Uso interativo da skill

Abra `claude` na raiz deste projeto e peça, por exemplo:
*"use a skill appsec-reviewer para revisar os achados do Semgrep em reports/20261118_145325"*.
Coloque em **plan mode** (Shift+Tab) para garantir só leitura.

## Limites

- É apoio à triagem: confirme verdadeiros antes de abrir ticket e falsos positivos antes da baseline.
- Rastreio limitado a 3 saltos entre arquivos; fluxos mais longos viram "revisar".
- O código lido vai para a Anthropic pela conta da empresa (plano Team).

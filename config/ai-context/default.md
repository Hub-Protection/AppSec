<!--
Contexto da aplicação enviado ao revisor de IA (make ai-review / make scan AI=1).
É o que mais muda a qualidade dos vereditos: dizer o que é público, o que é interno
e de onde vêm os dados.

Para um repositório específico, crie config/ai-context/<nome-do-alvo>.md
(o nome é o "target" do meta.json do scan, ex.: classes, spirit-admin).
Esse arquivo substitui este default.
NÃO coloque segredos aqui.
-->
## Contexto da aplicação
- Stack: não informado (deduzir pelo código).
- Exposição: não informada. Trate rotas/controllers HTTP como potencialmente públicos e
  workers/CLI como internos, a menos que o código mostre o contrário.
- Entradas não confiáveis: requisições HTTP, mensagens de fila, arquivos enviados por usuário,
  respostas de APIs de terceiros.

#!/bin/bash
# === Normaliza uma wordlist .txt ou .md para uso nas ferramentas de DAST ===
# Uso: bash scripts/wordlist-prep.sh <wordlist.txt|wordlist.md> <saida.txt>
#
# Ferramentas como feroxbuster esperam 1 entrada por linha, sem lixo. Uma
# wordlist mantida em Markdown (README da equipe, checklist, tabela) tem
# titulos, bullets, crases, tabelas e texto corrido - isso vira requisicao
# inutil (ou quebra a ferramenta). Aqui extraimos so as entradas:
#   - remove CRLF, linhas vazias e comentarios (# ...)
#   - .md: ignora titulos, cercas de codigo (```), separadores de tabela,
#          tira bullets (-, *, +, 1.), checkboxes ([ ], [x]) e crases;
#          em linhas de tabela usa a 1a celula
#   - descarta linhas com espaco (texto corrido, nao e entrada de wordlist)
#   - remove duplicadas mantendo a ordem

set -euo pipefail

IN="${1:?Uso: $0 <wordlist.txt|wordlist.md> <saida.txt>}"
OUT="${2:?Uso: $0 <wordlist.txt|wordlist.md> <saida.txt>}"

[[ -f "$IN" ]] || { echo "[ERRO] Wordlist não encontrada: $IN" >&2; exit 1; }

case "${IN,,}" in
  *.md|*.markdown) MODE=md ;;
  *.txt|*.lst)     MODE=txt ;;
  *) echo "[ERRO] Formato não suportado: $IN (use .txt ou .md)" >&2; exit 1 ;;
esac

awk -v mode="$MODE" '
  { sub(/\r$/, "") }
  mode == "md" && /^[[:space:]]*(```|~~~)/ { next }                 # cerca de codigo
  mode == "md" && /^[[:space:]]*\|?[[:space:]:|-]+\|[[:space:]:|-]*$/ { next }  # |---|---|
  mode == "md" && /^[[:space:]]*\|/ {                                 # linha de tabela -> 1a celula
    line = $0; sub(/^[[:space:]]*\|/, "", line); sub(/\|.*/, "", line); $0 = line
  }
  mode == "md" {
    sub(/^[[:space:]]*>[[:space:]]*/, "")                             # citacao
    sub(/^[[:space:]]*([-*+]|[0-9]+[.)])[[:space:]]+/, "")            # bullet / lista numerada
    sub(/^\[[ xX]\][[:space:]]+/, "")                                 # checkbox
    gsub(/`/, "")
  }
  { sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, "") }
  $0 == "" || /^#/ { next }                                          # vazio, comentario, titulo md
  /[[:space:]]/ { next }                                             # texto corrido
  !seen[$0]++ { print }
' "$IN" > "$OUT"

COUNT=$(wc -l < "$OUT" | tr -d ' ')
if [[ "$COUNT" -eq 0 ]]; then
  echo "[ERRO] Nenhuma entrada válida extraída de $IN" >&2
  exit 1
fi
echo "$COUNT"

#!/bin/bash
# === Converte o XML do SpotBugs/FindSecBugs (-xml:withMessages) em TSV ===
# Uso: bash scripts/spotbugs-parse.sh <spotbugs.xml>
# Saida (1 linha por BugInstance, separada por TAB):
#   severidade  categoria  tipo  cwe  mensagem  arquivo:linha
# severidade: priority 1=HIGH, 2=MEDIUM, 3=LOW
# Sem dependencia de xmllint: awk simples (compativel com mawk e gawk).

XML="${1:?Uso: $0 <spotbugs.xml>}"
[ -s "$XML" ] || exit 0

awk '
function attr(s, n,   pat) {
  pat = " " n "=\"[^\"]*\""
  if (match(s, pat)) return substr(s, RSTART + length(n) + 3, RLENGTH - length(n) - 4)
  return ""
}
function unxml(s) {
  gsub(/&lt;/, "<", s); gsub(/&gt;/, ">", s); gsub(/&quot;/, "\"", s); gsub(/&apos;/, "\047", s); gsub(/&amp;/, "\\&", s)
  gsub(/\t/, " ", s)
  return s
}
/<BugInstance / {
  inb = 1; msg = ""; loc = ""
  type = attr($0, "type"); pri = attr($0, "priority"); cat = attr($0, "category"); cwe = attr($0, "cweid")
}
inb && /<ShortMessage>/ {
  m = $0; sub(/.*<ShortMessage>/, "", m); sub(/<\/ShortMessage>.*/, "", m); msg = unxml(m)
}
inb && loc == "" && /<SourceLine / && / start="/ {
  p = attr($0, "sourcepath"); if (p == "") p = attr($0, "sourcefile")
  loc = p ":" attr($0, "start")
}
/<\/BugInstance>/ {
  if (inb) {
    sev = (pri == "1") ? "HIGH" : (pri == "2") ? "MEDIUM" : "LOW"
    if (msg == "") msg = type
    print sev "\t" cat "\t" type "\t" cwe "\t" msg "\t" loc
  }
  inb = 0
}
' "$XML"

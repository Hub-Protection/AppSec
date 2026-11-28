#!/bin/bash
# === SecOps Preflight Check ===
# Verifica dependencias e conectividade com o Docker ANTES de rodar qualquer scan.
# Uso: bash scripts/preflight.sh   (ou 'source' a partir de outro script)
#
# Por que isso existe: sem essa checagem, um `docker run` que falha
# (daemon inacessivel, permissao negada, imagem ausente) e silenciado
# pelos scripts de scan (`2>/dev/null || true`) e o pipeline segue em
# frente gerando relatorios JSON vazios - o resultado final parece um
# "scan limpo" quando na verdade nenhuma ferramenta rodou.

preflight_check() {
  local missing=()
  local cmd

  for cmd in docker git jq curl; do
    command -v "$cmd" &>/dev/null || missing+=("$cmd")
  done

  if [ "${#missing[@]}" -gt 0 ]; then
    echo "[ERRO] Dependencias ausentes: ${missing[*]}" >&2
    echo "" >&2
    echo "Instale antes de continuar:" >&2
    echo "  - docker: https://docs.docker.com/engine/install/" >&2
    echo "  - git/jq/curl: apt install git jq curl  (ou equivalente da sua distro)" >&2
    return 1
  fi

  if ! docker_error=$(docker info 2>&1 >/dev/null); then
    echo "[ERRO] Docker esta instalado mas o daemon nao respondeu." >&2
    echo "" >&2
    echo "Detalhe retornado pelo Docker:" >&2
    echo "  $docker_error" >&2
    echo "" >&2

    if [ "$(id -u)" -eq 0 ]; then
      echo "Voce esta rodando como root (sudo su / sudo bash). Causa mais comum:" >&2
      echo "  Se o Docker foi instalado em modo rootless (padrao em várias distros" >&2
      echo "  desktop), o socket roda em \$XDG_RUNTIME_DIR do SEU usuario, não do root." >&2
      echo "  O root não enxerga esse socket, então 'docker run' falha silenciosamente" >&2
      echo "  em qualquer script que engula erros com '2>/dev/null || true'." >&2
      echo "" >&2
      echo "Correções possíveis:" >&2
      echo "  1. Rode SEM sudo, como o usuário dono do Docker: bash scripts/scan.sh ..." >&2
      echo "  2. Ou adicione seu usuário ao grupo docker e evite sudo:" >&2
      echo "       sudo usermod -aG docker \$USER && newgrp docker" >&2
      echo "  3. Se for Docker rootless de fato, exporte o socket certo:" >&2
      echo "       export DOCKER_HOST=unix:///run/user/\$(id -u)/docker.sock" >&2
    else
      echo "Verifique se o serviço do Docker está rodando:" >&2
      echo "  sudo systemctl status docker" >&2
      echo "  sudo systemctl start docker" >&2
      echo "" >&2
      echo "Se o erro for 'permission denied', adicione seu usuário ao grupo docker:" >&2
      echo "  sudo usermod -aG docker \$USER && newgrp docker" >&2
    fi

    echo "" >&2
    echo "O pipeline foi interrompido aqui de propósito: rodar os scans sem Docker" >&2
    echo "acessível geraria relatórios vazios que parecem 'sem vulnerabilidades'." >&2
    return 1
  fi

  # Aviso (nao bloqueia): algumas imagens (ex.: 2MS, base RHEL9/UBI9) exigem
  # CPU x86-64-v2 e morrem com "Fatal glibc error: CPU does not support x86-64-v2".
  if ! cpu_x86_64_v2; then
    echo "[AVISO] A CPU desta máquina não expõe x86-64-v2 (SSE4.2/POPCNT)." >&2
    echo "        Ferramentas cuja imagem exige isso (2MS) serão puladas." >&2
    echo "        Em VM (Proxmox/KVM/VirtualBox), troque o tipo de CPU para 'host'" >&2
    echo "        ou 'x86-64-v2-AES' para habilitar." >&2
  fi

  return 0
}

# true se a CPU suporta x86-64-v2 (ou se nao da para saber / nao e x86)
cpu_x86_64_v2() {
  [[ -r /proc/cpuinfo ]] || return 0
  [[ "$(uname -m)" == "x86_64" ]] || return 0
  local flags
  flags=$(grep -m1 '^flags' /proc/cpuinfo)
  local f
  for f in cx16 lahf_lm popcnt sse4_1 sse4_2 ssse3; do
    [[ " $flags " == *" $f "* ]] || return 1
  done
  return 0
}

# Se o script for executado diretamente (não via 'source'), roda a checagem e sai.
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  if preflight_check; then
    echo "[OK] docker, git, jq, curl presentes e o daemon Docker respondeu."
    exit 0
  else
    exit 1
  fi
fi

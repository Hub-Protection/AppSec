#!/bin/bash
# === SecOps - Geracao de credenciais locais ===
# Cria um .env com senhas/tokens aleatorios na primeira execucao, em vez de
# depender das credenciais fixas que antes viviam hardcoded no
# docker-compose.yml (admin/admin, defectdojo/defectdojo, token de Vault
# fixo). Isso importa principalmente em deploys na EC2 (docs/DEPLOY-EC2.md):
# sem isso, qualquer pessoa com o repo no GitHub conhece as credenciais do
# seu DefectDojo/Vault publicados na internet.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ENV_FILE="$SCRIPT_DIR/../.env"

if [ -f "$ENV_FILE" ]; then
  exit 0
fi

rand_hex() {
  local bytes="$1"
  if command -v openssl &>/dev/null; then
    openssl rand -hex "$bytes"
  else
    head -c "$bytes" /dev/urandom | od -An -tx1 | tr -d ' \n'
  fi
}

DEFECTDOJO_ADMIN_PASSWORD=$(rand_hex 9)
DEFECTDOJO_DB_PASSWORD=$(rand_hex 16)
DEFECTDOJO_SECRET_KEY=$(rand_hex 32)
DEFECTDOJO_AES_256_KEY=$(rand_hex 16)   # precisa ter exatamente 32 caracteres
VAULT_DEV_ROOT_TOKEN=$(rand_hex 16)

cat > "$ENV_FILE" <<EOF
# Gerado automaticamente por scripts/init-env.sh - NAO COMMITAR (ja esta no .gitignore)
# Apague este arquivo e rode 'make up' de novo para gerar credenciais novas.

DEFECTDOJO_ADMIN_USER=admin
DEFECTDOJO_ADMIN_PASSWORD=${DEFECTDOJO_ADMIN_PASSWORD}
DEFECTDOJO_DB_PASSWORD=${DEFECTDOJO_DB_PASSWORD}
DEFECTDOJO_SECRET_KEY=${DEFECTDOJO_SECRET_KEY}
DEFECTDOJO_AES_256_KEY=${DEFECTDOJO_AES_256_KEY}
VAULT_DEV_ROOT_TOKEN=${VAULT_DEV_ROOT_TOKEN}
EOF

chmod 600 "$ENV_FILE"

echo "[*] .env gerado com credenciais aleatorias (arquivo nao versionado):"
echo "    DefectDojo: admin / ${DEFECTDOJO_ADMIN_PASSWORD}"
echo "    Vault token: ${VAULT_DEV_ROOT_TOKEN}"
echo "    (valores completos em: $ENV_FILE)"

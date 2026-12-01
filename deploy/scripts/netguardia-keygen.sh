#!/bin/bash
set -euo pipefail

ENV_DIR="/etc/netguardia"
ENV_FILE="${ENV_DIR}/netguardia.env"

if [[ -e "${ENV_FILE}" ]]; then
    exit 0
fi

command -v openssl &>/dev/null || { echo "openssl is required to generate keys" >&2; exit 1; }

install -d -m 0700 "${ENV_DIR}"
umask 077
TMP_FILE="$(mktemp "${ENV_DIR}/.netguardia.env.XXXXXX")"
trap 'rm -f "${TMP_FILE}"' EXIT
{
    echo "NETGUARDIA_DB_KEY=$(openssl rand -hex 32)"
} > "${TMP_FILE}"
mv -n "${TMP_FILE}" "${ENV_FILE}"
echo "Generated ${ENV_FILE}; back it up, the database cannot be decrypted without it."

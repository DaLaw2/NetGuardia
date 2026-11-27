#!/bin/bash
# netguardia-keygen — Create /etc/netguardia/netguardia.env with fresh encryption keys.
#
# Runs once per machine (netguardia-keygen.service). It never overwrites an existing
# file: a new key cannot decrypt the existing database or stored secrets.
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
    echo "NETGUARDIA_SECRETS_KEY=$(openssl rand -hex 32)"
} > "${TMP_FILE}"
mv -n "${TMP_FILE}" "${ENV_FILE}"
echo "Generated ${ENV_FILE}; back it up, the database cannot be decrypted without it."

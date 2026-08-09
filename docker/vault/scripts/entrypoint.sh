#!/bin/sh
# Start Vault with file storage, auto-init/unseal, and seed local test config.
set -eu

KEYS_DIR=/vault/keys
INIT_FILE="${KEYS_DIR}/init.txt"
ROOT_TOKEN_FILE="${KEYS_DIR}/root_token"
SEED_MARKER="${KEYS_DIR}/.vepm_seeded"
POLICY_DIR=/vault/policies

mkdir -p "${KEYS_DIR}" /vault/file
# Image runs the server as the vault user; keep file storage writable.
chown -R vault:vault /vault/file 2>/dev/null || chmod -R a+rwX /vault/file

# Official image entrypoint already injects -config=/vault/config.
# Do not pass -config again or Vault loads the listener twice and fails with
# "bind: address already in use".
docker-entrypoint.sh server &
VAULT_PID=$!

export VAULT_ADDR=http://127.0.0.1:8200

# Wait until the API answers (exit 2 = sealed/uninitialized but reachable).
i=0
while [ "$i" -lt 60 ]; do
  status=0
  vault status >/dev/null 2>&1 || status=$?
  if [ "$status" -eq 0 ] || [ "$status" -eq 2 ]; then
    break
  fi
  i=$((i + 1))
  sleep 0.5
done

# If storage was wiped but keys remain, drop stale init material.
if [ -f "${INIT_FILE}" ]; then
  init_check=0
  vault status >/dev/null 2>&1 || init_check=$?
  # Uninitialized Vault still returns sealed-style status; detect via text.
  if vault status 2>&1 | grep -q 'Initialized.*false'; then
    echo "Storage is uninitialized; removing stale key material..."
    rm -f "${INIT_FILE}" "${ROOT_TOKEN_FILE}" "${SEED_MARKER}"
  fi
fi

if [ ! -f "${INIT_FILE}" ]; then
  echo "Initializing Vault (one-time)..."
  vault operator init -key-shares=1 -key-threshold=1 > "${INIT_FILE}"
  chmod 600 "${INIT_FILE}"
fi

UNSEAL_KEY=$(awk '/^Unseal Key 1:/ {print $NF}' "${INIT_FILE}")
ROOT_TOKEN=$(awk '/^Initial Root Token:/ {print $NF}' "${INIT_FILE}")

if [ -z "${UNSEAL_KEY}" ] || [ -z "${ROOT_TOKEN}" ]; then
  echo "Failed to parse unseal key/root token from ${INIT_FILE}" >&2
  exit 1
fi

status=0
vault status >/dev/null 2>&1 || status=$?
if [ "$status" -eq 2 ]; then
  echo "Unsealing Vault..."
  vault operator unseal "${UNSEAL_KEY}" >/dev/null
fi

printf '%s\n' "${ROOT_TOKEN}" > "${ROOT_TOKEN_FILE}"
chmod 600 "${ROOT_TOKEN_FILE}"
export VAULT_TOKEN="${ROOT_TOKEN}"

# Memorable fixed token for local CLI use (idempotent).
if ! vault token lookup root >/dev/null 2>&1; then
  echo "Creating fixed local token id=root..."
  vault token create -id=root -policy=root -orphan >/dev/null
fi

# Policies are always refreshed from mounted files so edits survive restarts.
vault policy write app-read "${POLICY_DIR}/app-read.hcl" >/dev/null
vault policy write ops "${POLICY_DIR}/ops.hcl" >/dev/null

if [ ! -f "${SEED_MARKER}" ]; then
  echo "Seeding local auth methods and secret engines..."

  if ! vault auth list -format=json 2>/dev/null | grep -q '"userpass/"'; then
    vault auth enable userpass
  fi

  if ! vault secrets list -format=json 2>/dev/null | grep -q '"secret/"'; then
    vault secrets enable -path=secret kv-v2
  fi

  touch "${SEED_MARKER}"
  echo "Seed complete."
fi

echo "Vault is ready at ${VAULT_ADDR} (token: root)"
wait "${VAULT_PID}"

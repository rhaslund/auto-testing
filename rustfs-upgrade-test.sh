#!/usr/bin/env bash
# Copyright 2024 RustFS Team
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# rustfs-upgrade-test.sh
# RustFS upgrade compatibility test suite (UPG-*).
#
# Verifies that an in-place package upgrade preserves data, identity and
# configuration. Every topology runs the same cycle:
#
#   clean VMs -> install OLD deb -> start cluster -> seed golden state
#   -> snapshot -> upgrade in place to NEW deb (keep /data + /etc) -> verify
#   -> tear environment down
#
# Topologies (same as the S3/KMS/Tier suites):
#   1. single-single  (vm000, /data/rustfs1/mnmd)
#   2. single-multi   (vm000, /data/rustfs{1...4}/mnmd)
#   3. multi-multi    (vm000+vm001+vm002, 3x4)
#
# KMS backends mirror the KMS suite (local, vault-kv2); KMS keys created on
# the old version must stay usable after the upgrade.
#
# Usage:
#   ./rustfs-upgrade-test.sh --all-topologies -y \
#       --from-version 1.0.0-rc.3 --to-url <nightly-deb-url>
#   ./rustfs-upgrade-test.sh --topology single-single -y \
#       --from-url <old.deb> --to-url <new.deb>
#
# Environment:
#   RUSTFS_ACCESS_KEY / RUSTFS_SECRET_KEY   admin credentials
#   RUSTFS_NODES / RUSTFS_SSH_USER          shared test VMs (default vm000..003 / azureuser)
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
JQ_LIB="${SCRIPT_DIR}/scripts/lib"

TEST_TMP="$(mktemp -d "${TMPDIR:-/tmp}/rustfs-upgrade.XXXXXX")"
trap 'upgrade_exit "$?"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
ARTIFACTS_DIR="${RUSTFS_UPGRADE_ARTIFACTS_DIR:-}"
UPGRADE_PYTHON="${RUSTFS_UPGRADE_PYTHON:-python3}"
GROUP_ACTIVE=0
ARTIFACTS_READY=0
GROUP_INDEX=0
UPGRADE_GROUPS=()
CURRENT_DONE=" "
CURRENT_STARTED=" "
CURRENT_PHASE=PREPARE
CURRENT_RESULT=""
DIAGNOSTICS_DONE=0
DIAGNOSTICS_STATUS=NOT_RUN
DELETE_BATCH=0

# ==================== Configuration ====================
read -r -a NODES <<<"${RUSTFS_NODES:-vm000 vm001 vm002 vm003}"
SSH_USER="${RUSTFS_SSH_USER:-azureuser}"
SSH_PORT="${RUSTFS_SSH_PORT:-22}"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -p "${SSH_PORT}")

FROM_VERSION="${FROM_VERSION:-1.0.0-rc.3}"
FROM_URL="${FROM_URL:-}"
TO_VERSION="${TO_VERSION:-}"
TO_URL="${TO_URL:-}"
ARCH="${RUSTFS_ARCH:-amd64}"
PACKAGES_DIR="/home/rustfs/packages"
PACKAGE_FILE="rustfs.deb"
FROM_SHA256="${FROM_SHA256:-}"
TO_SHA256="${TO_SHA256:-}"
REQUIRE_UPGRADE_AVAILABILITY=0
UPGRADE_PROBE_PID=""
UPGRADE_PROBE_STOP=""
UPGRADE_PROBE_TIMEOUT_SECONDS="${RUSTFS_UPGRADE_PROBE_TIMEOUT_SECONDS:-15}"
TO_NIGHTLY_URL="${TO_NIGHTLY_URL:-https://dl.rustfs.com/artifacts/rustfs/packages/nightly/rustfs-nightly-latest.deb}"

ACCESS_KEY="${RUSTFS_ACCESS_KEY:-rustfs@test}"
SECRET_KEY="${RUSTFS_SECRET_KEY:-rustfs@test}"
REGION="us-east-1"

KMS_LOCAL_MASTER_KEY="${RUSTFS_KMS_LOCAL_MASTER_KEY:-MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=}"
KMS_BACKUP_KEK="${RUSTFS_KMS_BACKUP_KEK:-QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=}"
KMS_BACKUP_KEK_ID="${RUSTFS_KMS_BACKUP_KEK_ID:-backup-kek-1}"
KMS_DEFAULT_KEY_ID="kms-default"

VAULT_CONTAINER="rustfs-vault"
VAULT_IMAGE="${RUSTFS_VAULT_IMAGE:-hashicorp/vault:1.15.6}"
VAULT_ADDRESS="${RUSTFS_VAULT_ADDRESS:-http://10.0.0.4:8200}"
VAULT_TOKEN="${RUSTFS_VAULT_TOKEN:-rustfs-dev-token}"
VAULT_KV_MOUNT="secret"
VAULT_KEY_PATH_PREFIX="rustfs"
VAULT_DATA_DIR="${RUSTFS_VAULT_DATA_DIR:-${TMPDIR:-/tmp}/rustfs-vault-data}"
VAULT_CONFIG_DIR="${RUSTFS_VAULT_CONFIG_DIR:-/var/lib/rustfs-vault-config}"
HEAL_HOST="heal"
HEAL_SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new)

heal_run() {
  if command -v docker >/dev/null 2>&1; then
    if docker info >/dev/null 2>&1; then
      "$@"
    else
      # runner user without docker group: run the same command via sudo.
      # Pass "$@" verbatim (like the KMS suite) — the first word is already
      # the full binary path; prefixing `docker` here would execute
      # `docker docker run -d ...` and fail with "unknown shorthand flag".
      sudo -n "$@" 2>/dev/null || sudo "$@"
    fi
  else
    ssh "${HEAL_SSH_OPTS[@]}" "${HEAL_HOST}" "$(printf '%q ' "$@")"
  fi
}

heal_curl() {
  local url="$1"
  if command -v docker >/dev/null 2>&1; then curl -s --max-time 5 "${url}"; else ssh "${HEAL_SSH_OPTS[@]}" "${HEAL_HOST}" "curl -s --max-time 5 '${url}'"; fi
}

RUSTFS_CONFIG_FILE="/etc/default/rustfs"
RUSTFS_SERVICE="rustfs"
RUSTFS_PACKAGE_NAME="rustfs"
RUSTFS_USER="rustfs"
RUSTFS_ADDRESS=":9000"
RUSTFS_CONSOLE_ADDRESS=":9001"
RUSTFS_CONSOLE_ENABLE=true
RUSTFS_OBS_LOGGER_LEVEL=error
RUSTFS_OBS_LOG_DIRECTORY="/var/log/rustfs/"

TOPO_SINGLE_SINGLE="single-single"
TOPO_SINGLE_MULTI="single-multi"
TOPO_MULTI_MULTI="multi-multi"

ENDPOINT_SINGLE_SINGLE="http://rustfs-node1:9000"
ENDPOINT_SINGLE_MULTI="http://rustfs-node1:9000"
ENDPOINT_MULTI_MULTI="http://rustfs-node1:9000"

VOLUMES_SINGLE_SINGLE="/data/rustfs1/mnmd"
VOLUMES_SINGLE_MULTI="/data/rustfs{1...4}/mnmd"
VOLUMES_MULTI_MULTI="http://rustfs-node{1...4}:9000/data/rustfs{1...4}/mnmd"

SERVICE_TIMEOUT=300

API_ENDPOINT="${ENDPOINT_SINGLE_SINGLE}"
SIGV4_REGION="${REGION}"
SIGV4_SERVICE="s3"
API_REQUEST_TIMEOUT=120
ADMIN_API_CODE_FILE="${TEST_TMP}/api-code"

GOLDEN_FILE="${TEST_TMP}/golden.tsv"

# ==================== Runtime options ====================
DRY_RUN=0
ASSUME_YES=0
KEEP_ENV=0
UPGRADE_MODE="in-place"
WITH_ROLLBACK=0
EXPECT_INCOMPATIBLE_DOWNGRADE=0
ROLLING_LB_ENDPOINT="${RUSTFS_ROLLING_LB_ENDPOINT:-}"
ROLLING_ROLLBACK_RAN=0
SELECTED_TOPOLOGIES=()
BACKENDS=()
KMS_BACKEND="local"
ENDPOINT=""
VOLUMES=""
SELECTED_CASES=""
VALIDATION_CASE=""
VALIDATION_ARTIFACTS_DIR=""
VALIDATION_CANDIDATE_MANIFEST=""
VALIDATION_TESTING_COMMIT=""
VALIDATION_BINARY_SHA256=""

# ==================== Helpers ====================

log()  { printf '\033[1;36m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; exit 1; }

confirm() {
  [ "${ASSUME_YES}" -eq 1 ] && return 0
  printf '\033[1;33m[CONFIRM]\033[0m %s (y/N) ' "$1"
  read -r answer
  case "${answer}" in y|Y|yes|YES) return 0 ;; *) die "cancelled" ;; esac
}

need_cmd() {
  [ "${DRY_RUN}" -eq 1 ] && return 0
  command -v "$1" >/dev/null 2>&1 || die "missing command: $1 ($2); install it first"
}

build_package_url() {
  local tag="${1#v}" asset
  asset="${tag//-/.}"
  printf 'https://github.com/rustfs/rustfs/releases/download/%s/rustfs_%s_%s.deb' "${tag}" "${asset}" "${ARCH}"
}

resolve_from_url() {
  if [ -n "${FROM_URL}" ]; then printf '%s' "${FROM_URL}"; else build_package_url "${FROM_VERSION}"; fi
}

resolve_to_url() {
  if [ -n "${TO_URL}" ]; then printf '%s' "${TO_URL}";
  elif [ -n "${TO_VERSION}" ]; then build_package_url "${TO_VERSION}";
  else printf '%s' "${TO_NIGHTLY_URL}"; fi
}

run_remote() {
  local node="$1" script
  script="$(cat)"
  if [ "${DRY_RUN}" -eq 1 ]; then
    log "DRY-RUN: ssh ${SSH_USER}@${node} <<'REMOTE'"
    printf '%s\n' "${script}" | sed 's/^/    | /'
    return 0
  fi
  ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" 'bash -s' <<<"${script}"
}

run_remote_all() {
  local script pids=() i=0 fail=0 pid
  script="$(cat)"
  if [ "${DRY_RUN}" -eq 1 ]; then
    log "DRY-RUN: ssh to all nodes: ${NODES[*]}"
    return 0
  fi
  for node in "${NODES[@]}"; do
    ( printf '%s\n' "${script}" | ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" 'bash -s' ) & pids[$i]=$!; i=$((i+1))
  done
  for pid in "${pids[@]}"; do wait "${pid}" || fail=1; done
  [ "${fail}" -eq 0 ] || die "remote command failed on one or more nodes"
}

service_action() {
  local action="$1" node="$2"
  log "${node}: systemctl ${action} ${RUSTFS_SERVICE}"
  [ "${DRY_RUN}" -eq 1 ] && return 0
  ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" \
    "if [ \"\$(id -u)\" -ne 0 ]; then sudo -n systemctl ${action} ${RUSTFS_SERVICE}; else systemctl ${action} ${RUSTFS_SERVICE}; fi" \
    || die "${node}: systemctl ${action} failed"
}

wait_service_active() {
  local node="$1" waited=0
  [ "${DRY_RUN}" -eq 1 ] && return 0
  while [ "${waited}" -lt "${SERVICE_TIMEOUT}" ]; do
    if ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" "systemctl is-active --quiet ${RUSTFS_SERVICE}" 2>/dev/null; then
      log "${node}: ${RUSTFS_SERVICE} is active"; return 0
    fi
    sleep 5; waited=$((waited+5))
  done
  die "${node}: timed out waiting for ${RUSTFS_SERVICE} (${SERVICE_TIMEOUT}s)"
}

start_and_wait_nodes() {
  local nodes=("$@") pids=() i=0 fail=0
  for node in "${nodes[@]}"; do service_action start "${node}" & pids[$i]=$!; i=$((i+1)); done
  if [ "${#pids[@]}" -gt 0 ]; then
    for pid in "${pids[@]}"; do wait "${pid}" || fail=1; done
  fi
  [ "${fail}" -eq 0 ] || die "systemctl start failed on one or more nodes"
  for node in "${nodes[@]}"; do wait_service_active "${node}"; done
}

cleanup_node() {
  local node="$1"
  log "cleanup: purge ${RUSTFS_PACKAGE_NAME} and remove data dirs on ${node}"
  {
    printf 'set -euo pipefail\n'
    printf 'SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"\n'
    printf '${SUDO} systemctl stop %s 2>/dev/null || true\n' "${RUSTFS_SERVICE}"
    printf 'if ${SUDO} dpkg -l %s 2>/dev/null | grep -q "^ii"; then ${SUDO} dpkg -P %s; fi\n' "${RUSTFS_PACKAGE_NAME}" "${RUSTFS_PACKAGE_NAME}"
    printf 'for i in 1 2 3 4; do ${SUDO} rm -rf /data/rustfs${i}/mnmd; done\n'
    printf '${SUDO} rm -rf /var/log/rustfs /var/lib/rustfs/kms /var/lib/rustfs/kms-backup\n'
    printf 'if ${SUDO} systemctl is-active --quiet rustfs; then exit 1; fi\n'
    printf 'if ${SUDO} dpkg -l rustfs 2>/dev/null | grep -q "^ii"; then exit 1; fi\n'
    printf 'for i in 1 2 3 4; do [ ! -e /data/rustfs${i}/mnmd ] || exit 1; done\n'
    printf 'for p in /var/log/rustfs /var/lib/rustfs/kms /var/lib/rustfs/kms-backup; do [ ! -e "$p" ] || exit 1; done\n'
  } | run_remote "${node}"
}

volume_dirs() {
  local volumes="$1" expr path prefix suffix i start end
  for expr in ${volumes}; do
    path="${expr#*://}"; path="${path#*/}"; path="/${path}"
    if [[ "${path}" =~ \{([0-9]+)\.\.\.([0-9]+)\} ]]; then
      start="${BASH_REMATCH[1]}"; end="${BASH_REMATCH[2]}"
      prefix="${path%%\{*}"; suffix="${path#*\}}"
      for ((i=start; i<=end; i++)); do printf '%s%s%s\n' "${prefix}" "${i}" "${suffix}"; done
    else
      printf '%s\n' "${path}"
    fi
  done
}

ensure_volume_dirs() {
  local node="$1" volumes="$2" dirs=() d
  while IFS= read -r d; do dirs+=("${d}"); done < <(volume_dirs "${volumes}" | sort -u)
  log "${node}: ensuring data dirs (${dirs[*]})"
  {
    printf 'set -euo pipefail\n'
    printf 'SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"\n'
    printf 'id -u %s >/dev/null 2>&1 || ${SUDO} useradd -r -s /bin/false -d /opt/%s %s\n' "${RUSTFS_USER}" "${RUSTFS_USER}" "${RUSTFS_USER}"
    for d in "${dirs[@]}"; do
      printf '${SUDO} mkdir -p %s\n' "${d}"
      printf '${SUDO} chown -R %s:%s %s\n' "${RUSTFS_USER}" "${RUSTFS_USER}" "${d}"
    done
    printf '${SUDO} mkdir -p /var/lib/rustfs/kms /var/lib/rustfs/kms-backup\n'
    printf '${SUDO} chown -R %s:%s /var/lib/rustfs/kms /var/lib/rustfs/kms-backup\n' "${RUSTFS_USER}" "${RUSTFS_USER}"
  } | run_remote "${node}"
}

rustfs_config_body() {
  local volumes="$1"
  cat <<EOF
RUSTFS_ACCESS_KEY=${ACCESS_KEY}
RUSTFS_SECRET_KEY=${SECRET_KEY}
RUSTFS_VOLUMES="${volumes}"
RUSTFS_SSE_S3_MASTER_KEY=QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=
RUSTFS_KMS_ENABLE=true
RUSTFS_KMS_BACKEND=${KMS_BACKEND}
RUSTFS_KMS_DEFAULT_KEY_ID=${KMS_DEFAULT_KEY_ID}
EOF
  case "${KMS_BACKEND}" in
    local)
      cat <<EOF
RUSTFS_KMS_KEY_DIR=/var/lib/rustfs/kms
RUSTFS_KMS_LOCAL_MASTER_KEY=${KMS_LOCAL_MASTER_KEY}
EOF
      ;;
    vault-kv2)
      cat <<EOF
RUSTFS_KMS_VAULT_ADDRESS=${VAULT_ADDRESS}
RUSTFS_KMS_VAULT_TOKEN=${VAULT_TOKEN}
RUSTFS_KMS_VAULT_KV_MOUNT=${VAULT_KV_MOUNT}
RUSTFS_KMS_VAULT_KEY_PREFIX=${VAULT_KEY_PATH_PREFIX}
RUSTFS_KMS_ALLOW_INSECURE_DEV_DEFAULTS=true
EOF
      ;;
  esac
  cat <<EOF
RUSTFS_KMS_ALLOW_IMMEDIATE_DELETION=true
RUSTFS_KMS_BACKUP_KEK=${KMS_BACKUP_KEK}
RUSTFS_KMS_BACKUP_KEK_ID=${KMS_BACKUP_KEK_ID}
RUSTFS_KMS_BACKUP_DIR=/var/lib/rustfs/kms-backup
RUSTFS_ADDRESS="${RUSTFS_ADDRESS}"
RUSTFS_CONSOLE_ADDRESS="${RUSTFS_CONSOLE_ADDRESS}"
RUSTFS_CONSOLE_ENABLE=${RUSTFS_CONSOLE_ENABLE}
RUSTFS_OBS_LOGGER_LEVEL=${RUSTFS_OBS_LOGGER_LEVEL}
RUSTFS_OBS_LOG_DIRECTORY="${RUSTFS_OBS_LOG_DIRECTORY}"
EOF
}

write_rustfs_config() {
  local node="$1" volumes="$2" body
  body="$(rustfs_config_body "${volumes}")"
  log "${node}: writing config ${RUSTFS_CONFIG_FILE} (volumes=${volumes}, kms=${KMS_BACKEND})"
  {
    printf 'set -euo pipefail\n'
    printf 'SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"\n'
    printf 'if [ -f %s ]; then ${SUDO} cp -a %s %s.bak.$(date +%%Y%%m%%d%%H%%M%%S); fi\n' "${RUSTFS_CONFIG_FILE}" "${RUSTFS_CONFIG_FILE}" "${RUSTFS_CONFIG_FILE}"
    printf '%s tee %s >/dev/null <<RUSTFS_EOF\n' '${SUDO}' "${RUSTFS_CONFIG_FILE}"
    printf '%s' "${body}"
    printf '\nRUSTFS_EOF\n'
    printf '${SUDO} systemctl daemon-reload\n'
  } | run_remote "${node}"
}

# ==================== Vault (docker on heal) ====================

vault_local() { command -v docker >/dev/null 2>&1; }

vault_remote_bash() {
  local script="$1"
  if vault_local; then bash -c "${script}"; else ssh "${HEAL_SSH_OPTS[@]}" "${HEAL_HOST}" 'bash -s' <<<"${script}"; fi
}

vault_ensure_config() {
  # chmod 0777 like the KMS suite: the vault process inside the container
  # (running as its own uid) must be able to create /vault/data/core on this
  # host-mounted dir, or `vault operator init` fails with
  # "failed to persist keyring: mkdir /vault/data/core: permission denied".
  if vault_local; then
    heal_run bash -lc "set -e; rm -rf '${VAULT_DATA_DIR}'; mkdir -p '${VAULT_DATA_DIR}'; chmod 0777 '${VAULT_DATA_DIR}'"
  else
    vault_remote_bash "
set -e
rm -rf '${VAULT_DATA_DIR}'
mkdir -p '${VAULT_DATA_DIR}'
chmod 0777 '${VAULT_DATA_DIR}'
"
  fi
}

vault_read_init() {
  if vault_local; then
    cat "${VAULT_DATA_DIR}/init.json" 2>/dev/null || true
  else
    ssh "${HEAL_SSH_OPTS[@]}" "${HEAL_HOST}" "cat '${VAULT_DATA_DIR}/init.json' 2>/dev/null" 2>/dev/null || true
  fi
}

vault_unseal() {
  local init key
  init="$(vault_read_init)"
  key="$(printf '%s' "${init}" | jq -r '.unseal_keys_b64[0] // empty' 2>/dev/null)"
  [ -n "${key}" ] || { warn "no stored unseal key; vault will stay sealed"; return 0; }
  heal_run docker exec -e "VAULT_ADDR=http://127.0.0.1:8200" "${VAULT_CONTAINER}" \
    vault operator unseal "${key}" >/dev/null 2>&1 || true
}

vault_ensure_ready() {
  local init
  if ! heal_curl "${VAULT_ADDRESS}/v1/sys/health" >/dev/null 2>&1; then
    die "vault not reachable at ${VAULT_ADDRESS}"
  fi
  init="$(vault_read_init)"
  if [ -z "${init}" ] || [ -z "$(printf '%s' "${init}" | jq -r '.root_token // empty' 2>/dev/null)" ]; then
    log "initializing vault (1-of-1 unseal key)"
    if vault_local; then
      # Mirror the KMS suite: capture init output in a temp file and its
      # stderr separately (so a failure shows the real vault error instead
      # of swallowing it into /dev/null), then write init.json via
      # heal_run tee — VAULT_DATA_DIR may not be writable by the runner
      # user directly, but heal_run's sudo path is.
      local tmp_init tmp_err
      tmp_init="${TEST_TMP}/vault-init.json"
      tmp_err="${TEST_TMP}/vault-init.stderr"
      heal_run docker exec -e "VAULT_ADDR=http://127.0.0.1:8200" "${VAULT_CONTAINER}" \
        vault operator init -key-shares=1 -key-threshold=1 -format=json \
        > "${tmp_init}" 2>"${tmp_err}" || {
          cat "${tmp_err}" >&2 || true
          die "vault init failed"
        }
      cat "${tmp_init}" | heal_run tee "${VAULT_DATA_DIR}/init.json" >/dev/null || die "vault init failed"
    else
      local tmp
      tmp="$(mktemp)"
      ssh "${HEAL_SSH_OPTS[@]}" "${HEAL_HOST}" "docker exec -e VAULT_ADDR=http://127.0.0.1:8200 ${VAULT_CONTAINER} vault operator init -key-shares=1 -key-threshold=1 -format=json" > "${tmp}" 2>/dev/null \
        || { rm -f "${tmp}"; die "vault init failed"; }
      scp -q "${tmp}" "${HEAL_HOST}:${VAULT_DATA_DIR}/init.json" 2>/dev/null || { rm -f "${tmp}"; die "vault init failed"; }
      rm -f "${tmp}"
    fi
    init="$(vault_read_init)"
    VAULT_TOKEN="$(printf '%s' "${init}" | jq -r '.root_token // empty')"
    [ -n "${VAULT_TOKEN}" ] || die "vault init did not return a root token"
    log "vault initialized; root token acquired"
  else
    VAULT_TOKEN="$(printf '%s' "${init}" | jq -r '.root_token // empty')"
    [ -n "${VAULT_TOKEN}" ] || die "vault init file missing root token"
  fi
  vault_unseal
  heal_run docker exec -e "VAULT_ADDR=http://127.0.0.1:8200" -e "VAULT_TOKEN=${VAULT_TOKEN}" "${VAULT_CONTAINER}" \
    vault secrets enable -path="${VAULT_KV_MOUNT}" kv-v2 >/dev/null 2>&1 || true
  heal_run docker exec -e "VAULT_ADDR=http://127.0.0.1:8200" -e "VAULT_TOKEN=${VAULT_TOKEN}" "${VAULT_CONTAINER}" \
    vault kv put "${VAULT_KV_MOUNT}/_probe" ping=pong >/dev/null 2>&1 || true
}

vault_start() {
  [ "${DRY_RUN}" -eq 1 ] && { log "DRY-RUN: start vault container on ${HEAL_HOST}"; return 0; }
  if heal_run docker inspect "${VAULT_CONTAINER}" >/dev/null 2>&1; then
    log "vault container already present on ${HEAL_HOST}"
    vault_ensure_ready
    return 0
  fi
  vault_ensure_config
  log "starting vault container ${VAULT_CONTAINER} on ${HEAL_HOST}"
  heal_run docker run -d --name "${VAULT_CONTAINER}" --network host --cap-add=IPC_LOCK --user root \
    -v "${VAULT_DATA_DIR}:/vault/data" \
    -e "VAULT_LOCAL_CONFIG=storage \"file\" { path = \"/vault/data\" }
listener \"tcp\" { address = \"0.0.0.0:8200\" tls_disable = true }
disable_mlock = true
ui = false" \
    "${VAULT_IMAGE}" server >/dev/null || die "failed to start vault container"
  local waited=0
  while [ "${waited}" -lt 120 ]; do
    if heal_curl "${VAULT_ADDRESS}/v1/sys/health" >/dev/null 2>&1; then
      log "vault is up at ${VAULT_ADDRESS}"
      break
    fi
    sleep 3; waited=$((waited+3))
  done
  [ "${waited}" -lt 120 ] || die "vault did not start within 120s"
  vault_ensure_ready
  log "vault is healthy and unsealed at ${VAULT_ADDRESS}"
}

vault_stop() {
  [ "${DRY_RUN}" -eq 1 ] && { log "DRY-RUN: remove vault container on ${HEAL_HOST}"; return 0; }
  log "stopping and removing vault container ${VAULT_CONTAINER} on ${HEAL_HOST}"
  heal_run docker rm -f "${VAULT_CONTAINER}" >/dev/null 2>&1 || true
  local remaining
  remaining="$(heal_run docker ps -aq --filter "name=^/${VAULT_CONTAINER}$")" || return 1
  [ -z "${remaining}" ] || { warn "vault container removal failed"; return 1; }
  # rm through heal_run: vault creates core/sys/logical with restrictive
  # modes inside the data dir, so the runner user cannot remove them
  # directly (rm exits 1 under set -e and kills the suite mid-loop).
  if vault_local; then
    heal_run rm -rf "${VAULT_DATA_DIR}" "${VAULT_CONFIG_DIR}" || return 1
    heal_run bash -c '[ ! -e "$1" ] && [ ! -e "$2" ]' -- "${VAULT_DATA_DIR}" "${VAULT_CONFIG_DIR}"
  else
    vault_remote_bash "rm -rf '${VAULT_DATA_DIR}' '${VAULT_CONFIG_DIR}' && [ ! -e '${VAULT_DATA_DIR}' ] && [ ! -e '${VAULT_CONFIG_DIR}' ]"
  fi
}

# ==================== Topology / environment ====================

resolve_topology() {
  case "$1" in
    "${TOPO_SINGLE_SINGLE}") ENDPOINT="${ENDPOINT_SINGLE_SINGLE}"; VOLUMES="${VOLUMES_SINGLE_SINGLE}"; return 0 ;;
    "${TOPO_SINGLE_MULTI}")  ENDPOINT="${ENDPOINT_SINGLE_MULTI}";  VOLUMES="${VOLUMES_SINGLE_MULTI}";  return 0 ;;
    "${TOPO_MULTI_MULTI}")   ENDPOINT="${ENDPOINT_MULTI_MULTI}";   VOLUMES="${VOLUMES_MULTI_MULTI}";   return 0 ;;
    *) die "unknown topology: $1 (single-single|single-multi|multi-multi)" ;;
  esac
}

topology_nodes() {
  case "$1" in
    "${TOPO_SINGLE_SINGLE}"|"${TOPO_SINGLE_MULTI}") printf '%s' "${NODES[0]}" ;;
    *) printf '%s' "${NODES[*]}" ;;
  esac
}

wait_cluster_ready() {
  # Liveness only proves that a process is running. Upgrade reads need every
  # participating node to have joined the cluster and passed its read quorum
  # checks before the endpoint is considered usable.
  local nodes=("$@") waited=0 node all_ready
  [ "${DRY_RUN}" -eq 1 ] && return 0
  while [ "${waited}" -lt "${SERVICE_TIMEOUT}" ]; do
    all_ready=1
    for node in "${nodes[@]}"; do
      if ! ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" \
          "curl -fsS --max-time 5 http://127.0.0.1:9000/minio/health/ready >/dev/null" 2>/dev/null; then
        all_ready=0
        break
      fi
    done
    if [ "${all_ready}" -eq 1 ] && curl -fsS --max-time 5 "${ENDPOINT}/minio/health/ready" >/dev/null 2>&1; then
      log "S3 cluster ready: ${ENDPOINT} (nodes: ${nodes[*]})"
      return 0
    fi
    sleep 5; waited=$((waited+5))
  done
  return 1
}

node_rustfs_version() {
  # Print the version string reported by the installed rustfs binary on a
  # node, e.g. "rustfs 1.0.0-rc.3 (built ...)" -> "1.0.0-rc.3". Falls back to
  # the dpkg package version when the binary is missing (e.g. installed but
  # service not on PATH over ssh).
  local node="$1" out
  out="$(ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" '
    SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"
    if command -v rustfs >/dev/null 2>&1; then
      rustfs --version 2>/dev/null || true
    elif [ -x /usr/local/bin/rustfs ]; then
      /usr/local/bin/rustfs --version 2>/dev/null || true
    elif [ -x /opt/rustfs/bin/rustfs ]; then
      /opt/rustfs/bin/rustfs --version 2>/dev/null || true
    fi
  ' 2>/dev/null || true)"
  if [ -z "${out}" ]; then
    out="$(ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" \
      "dpkg-query -W -f='\${Version}' ${RUSTFS_PACKAGE_NAME} 2>/dev/null" 2>/dev/null || true)"
  fi
  [ -n "${out}" ] || out="unknown"
  out="$(printf '%s' "${out}" | head -1)"
  # "rustfs 1.0.0-rc.3 (built ...)" -> "1.0.0-rc.3"; keep the line as-is
  # for any other shape.
  if [[ "${out}" == rustfs\ * ]]; then
    out="$(printf '%s' "${out}" | awk '{print $2}')"
    [ -n "${out}" ] || out="unknown"
  fi
  printf '%s' "${out}"
}

install_deb_on_nodes() {
  # usage: install_deb_on_nodes "URL" [SHA256] nodes...
  local url="$1" sha="${2:-}"; shift 2
  local nodes=("$@") node
  for node in "${nodes[@]}"; do
    {
      printf 'set -euo pipefail\n'
      printf 'SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"\n'
      printf '${SUDO} mkdir -p %s\n' "${PACKAGES_DIR}"
      printf 'PKG_TMP="$(mktemp /tmp/rustfs-upgrade-pkg.XXXXXX.deb)"\n'
      printf 'curl -fSL --retry 3 -o "${PKG_TMP}" "%s"\n' "${url}"
      printf '${SUDO} install -m 0644 "${PKG_TMP}" "%s/%s"\n' "${PACKAGES_DIR}" "${PACKAGE_FILE}"
      printf 'rm -f "${PKG_TMP}"\n'
      if [ -n "${sha}" ]; then
        printf 'echo "%s  %s/%s" | sha256sum -c - || exit 1\n' "${sha}" "${PACKAGES_DIR}" "${PACKAGE_FILE}"
      fi
      printf '${SUDO} dpkg -i --force-confold "%s/%s"\n' "${PACKAGES_DIR}" "${PACKAGE_FILE}"
      printf '${SUDO} systemctl daemon-reload\n'
    } | run_remote "${node}"
  done
}

env_setup_old() {
  local topo="$1"
  resolve_topology "${topo}"
  read -r -a nodes <<<"$(topology_nodes "${topo}")"
  local from_url
  from_url="$(resolve_from_url)"
  log "environment setup (OLD): topology=${topo} nodes=${nodes[*]} endpoint=${ENDPOINT} kms=${KMS_BACKEND}"
  API_ENDPOINT="${ENDPOINT}"

  for node in "${NODES[@]}"; do cleanup_node "${node}"; done
  install_deb_on_nodes "${from_url}" "${FROM_SHA256}" "${nodes[@]}"

  for node in "${nodes[@]}"; do
    write_rustfs_config "${node}" "${VOLUMES}"
    ensure_volume_dirs "${node}" "${VOLUMES}"
  done

  start_and_wait_nodes "${nodes[@]}"
  wait_cluster_ready "${nodes[@]}" || die "OLD cluster ${ENDPOINT} not ready"

  OLD_VERSION_ACTUAL="$(node_rustfs_version "${nodes[0]}")"
  log "OLD version in place: ${OLD_VERSION_ACTUAL}"

  export AWS_ACCESS_KEY_ID="${ACCESS_KEY}"
  export AWS_SECRET_ACCESS_KEY="${SECRET_KEY}"
  export AWS_DEFAULT_REGION="${REGION}"
  export AWS_EC2_METADATA_DISABLED=true
  rc alias set local "${ENDPOINT}" "${ACCESS_KEY}" "${SECRET_KEY}" >/dev/null 2>&1 \
    || die "rc alias set failed for ${ENDPOINT}"
  if rc admin kms key create local --name "${KMS_DEFAULT_KEY_ID}" --json >/dev/null 2>&1; then
    log "created default KMS key ${KMS_DEFAULT_KEY_ID}"
  else
    log "default KMS key ${KMS_DEFAULT_KEY_ID} already present or create skipped"
  fi
  if ! rc admin kms key status local "${KMS_DEFAULT_KEY_ID}" --json >/dev/null 2>&1; then
    die "default KMS key ${KMS_DEFAULT_KEY_ID} is not usable after setup"
  fi
}

monitor_upgrade_io() {
  local ledger="$1" stop="$2" fixture="$3" count=0 read_rc write_rc start
  local upload="${TEST_TMP}/upgrade-probe-body" download="${TEST_TMP}/upgrade-probe-read"
  local request_timeout="${UPGRADE_PROBE_TIMEOUT_SECONDS:-15}"
  local -a command=(aws --endpoint-url "${ENDPOINT}" --region "${REGION}" s3api)
  while [ ! -e "${stop}" ]; do
    count=$((count + 1))
    start="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    read_rc=0 write_rc=0
    rm -f "${download}" || return 1
    AWS_MAX_ATTEMPTS=1 timeout --kill-after=2 "${request_timeout}" "${command[@]}" get-object \
      --bucket upg-plain --key plain "${download}" >/dev/null 2>&1 || read_rc=$?
    if [ "${read_rc}" -eq 0 ] && ! cmp -s "${fixture}" "${download}"; then read_rc=1; fi

    printf 'upgrade observation %d\n' "${count}" > "${upload}" || return 1
    AWS_MAX_ATTEMPTS=1 timeout --kill-after=2 "${request_timeout}" "${command[@]}" put-object \
      --bucket upg-plain --key upgrade-probe --body "${upload}" >/dev/null 2>&1 || write_rc=$?
    if [ "${write_rc}" -eq 0 ]; then
      rm -f "${download}" || return 1
      AWS_MAX_ATTEMPTS=1 timeout --kill-after=2 "${request_timeout}" "${command[@]}" get-object \
        --bucket upg-plain --key upgrade-probe "${download}" >/dev/null 2>&1 || write_rc=$?
      if [ "${write_rc}" -eq 0 ] && ! cmp -s "${upload}" "${download}"; then write_rc=1; fi
    fi
    printf '%s\t%s\t%d\t%d\t%d\n' "${start}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
      "${count}" "${read_rc}" "${write_rc}" >> "${ledger}" || return 1
    [ -e "${stop}" ] || sleep 1
  done
}

stop_upgrade_observation() {
  [ -n "${UPGRADE_PROBE_PID:-}" ] || return 0
  touch "${UPGRADE_PROBE_STOP}" || {
    kill "${UPGRADE_PROBE_PID}" 2>/dev/null || true
  }
  local result=0
  wait "${UPGRADE_PROBE_PID}" || result=$?
  UPGRADE_PROBE_PID=""
  return "${result}"
}

upgrade_observation_status() {
  awk -F '\t' '
    NR == 1 { next }
    NF != 5 || $3 != NR - 1 || $4 != "0" || $5 != "0" { failed = 1 }
    END { print failed ? "FAIL" : (NR < 3 ? "UNVERIFIED" : "SAMPLED") }
  ' "$1"
}

upgrade_in_place() {
  local topo="$1"
  read -r -a nodes <<<"$(topology_nodes "${topo}")"
  local to_url
  to_url="$(resolve_to_url)"
  log "upgrading in place to ${to_url} on ${nodes[*]} (keeping /data and ${RUSTFS_CONFIG_FILE})"
  local ledger="${GROUP_DIR}/upgrade-observations.tsv" node coverage=UNVERIFIED
  printf 'start_utc\tfinish_utc\tsample\tbaseline_read_exit\twrite_and_readback_exit\n' > "${ledger}"
  UPGRADE_PROBE_STOP="${TEST_TMP}/upgrade-probe-stop"
  rm -f "${UPGRADE_PROBE_STOP}"
  monitor_upgrade_io "${ledger}" "${UPGRADE_PROBE_STOP}" "${TEST_TMP}/plain.bin" &
  UPGRADE_PROBE_PID=$!
  install_deb_on_nodes "${to_url}" "${TO_SHA256}" "${nodes[@]}"
  # dpkg postinst usually restarts the service; make sure it is up and healthy.
  start_and_wait_nodes "${nodes[@]}"
  wait_cluster_ready "${nodes[@]}" || die "NEW cluster ${ENDPOINT} not ready after upgrade"

  if stop_upgrade_observation; then
    coverage="$(upgrade_observation_status "${ledger}")"
  fi
  aws_run s3api delete-object --bucket upg-plain --key upgrade-probe
  assert_aws_ok "cleanup upgrade observation object" || die "could not clean up upgrade observation"
  if [ "${REQUIRE_UPGRADE_AVAILABILITY}" -eq 1 ]; then
    source "${SCRIPT_DIR}/scripts/lib/package_candidate.sh"
    printf 'node\texpected_package_sha256\trunning_binary_sha256\tservice_pid\n' > "${GROUP_DIR}/upgrade-candidate.tsv"
    for node in "${nodes[@]}"; do
      if ! verify_running_package_candidate "${node}" "${PACKAGES_DIR}/${PACKAGE_FILE}" "${TO_SHA256}" >> "${GROUP_DIR}/upgrade-candidate.tsv"; then
        evidence_line "[UPG-AVAILABILITY] ${topo} ${KMS_BACKEND} UNVERIFIED running candidate on ${node}"
        die "running candidate binary not verified on ${node}"
      fi
    done
    if [ "${coverage}" != SAMPLED ]; then
      evidence_line "[UPG-AVAILABILITY] ${topo} ${KMS_BACKEND} ${coverage} see upgrade-observations.tsv"
      die "upgrade did not pass the sampled read/write check"
    fi
    evidence_line "[UPG-AVAILABILITY] ${topo} ${KMS_BACKEND} PASS sampled install-window I/O; running candidate verified"
  else
    evidence_line "[UPG-AVAILABILITY] ${topo} ${KMS_BACKEND} ${coverage} see upgrade-observations.tsv"
  fi

  NEW_VERSION_ACTUAL="$(node_rustfs_version "${nodes[0]}")"
  log "NEW version in place: ${NEW_VERSION_ACTUAL}"
  if [ "${OLD_VERSION_ACTUAL}" = "${NEW_VERSION_ACTUAL}" ]; then
    if [ "${ALLOW_SAME_VERSION_UPGRADE:-0}" = "1" ]; then
      warn "version reported by rustfs --version did not change across the upgrade (${OLD_VERSION_ACTUAL}); allowed by ALLOW_SAME_VERSION_UPGRADE=1"
    else
      die "version reported by rustfs --version did not change across the upgrade (${OLD_VERSION_ACTUAL}); set ALLOW_SAME_VERSION_UPGRADE=1 to override"
    fi
  fi
  printf '\n=== UPGRADE MATRIX ===\n'
  printf 'old_version: %s\n' "${OLD_VERSION_ACTUAL}"
  printf 'new_version: %s\n' "${NEW_VERSION_ACTUAL}"
}

effective_topo_mode() {
  local topo="${1:-}"
  if [ "${topo}" != "${TOPO_MULTI_MULTI}" ]; then
    printf 'in-place'
  elif [ "${UPGRADE_MODE}" = "rolling-ha-with-rollback" ] || [ "${WITH_ROLLBACK}" -eq 1 ]; then
    printf 'rolling-ha-with-rollback'
  elif [ "${UPGRADE_MODE}" = "rolling-ha" ]; then
    printf 'rolling-ha'
  else
    printf 'in-place'
  fi
}

rolling_node_endpoints_csv() {
  local count="$1" i parts=()
  for ((i=1; i<=count; i++)); do
    parts+=("http://rustfs-node${i}:9000")
  done
  (IFS=,; printf '%s' "${parts[*]}")
}

sanitize_rolling_artifacts() {
  local out_dir="$1"
  if [ -f "${out_dir}/rolling-upgrade-verdict.json" ]; then
    sanitize_upgrade_log "${out_dir}/rolling-upgrade-verdict.json" "${GROUP_DIR}/rolling-upgrade-verdict.json"
  fi
  if [ -f "${out_dir}/rolling-upgrade-report.md" ]; then
    sanitize_upgrade_log "${out_dir}/rolling-upgrade-report.md" "${GROUP_DIR}/rolling-upgrade-report.md"
  fi
}

upgrade_rolling_ha() {
  local topo="$1" eff_mode from_url to_url endpoints_csv nodes_csv rolling_out
  eff_mode="$(effective_topo_mode "${topo}")"
  read -r -a nodes <<<"$(topology_nodes "${topo}")"
  from_url="$(resolve_from_url)"
  to_url="$(resolve_to_url)"
  nodes_csv="$(IFS=,; printf '%s' "${nodes[*]}")"
  endpoints_csv="$(rolling_node_endpoints_csv "${#nodes[@]}")"
  rolling_out="${TEST_TMP}/rolling-out"
  rm -rf "${rolling_out}"
  mkdir -p "${rolling_out}"

  local -a r_args=(
    --cluster-mode ssh
    --phase upgrade-to-new
    --state-file "${TEST_TMP}/rolling-state.json"
    --output-dir "${rolling_out}"
    --nodes "${nodes_csv}"
    --endpoints "${endpoints_csv}"
    --ssh-user "${SSH_USER}"
    --ssh-port "${SSH_PORT}"
    --service "${RUSTFS_SERVICE}"
    --old-deb-url "${from_url}"
    --new-deb-url "${to_url}"
    --region "${REGION}"
    --enable-kms
    --kms-key-id "${KMS_DEFAULT_KEY_ID}"
  )
  [ -n "${FROM_SHA256}" ] && r_args+=(--old-sha256 "${FROM_SHA256}")
  [ -n "${TO_SHA256}" ] && r_args+=(--new-sha256 "${TO_SHA256}")
  [ -n "${ROLLING_LB_ENDPOINT}" ] && r_args+=(--lb-endpoint "${ROLLING_LB_ENDPOINT}")
  [ "${eff_mode}" = "rolling-ha" ] && r_args+=(--skip-rollback)
  [ "${EXPECT_INCOMPATIBLE_DOWNGRADE}" -eq 1 ] && r_args+=(--expect-incompatible-downgrade)
  [ "${ALLOW_SAME_VERSION_UPGRADE:-0}" = "1" ] && r_args+=(--allow-same-version)

  log "executing rolling HA mixed-version upgrade + crash recovery (${eff_mode}) on ${nodes[*]}"
  local r_rc=0
  RUSTFS_ACCESS_KEY="${ACCESS_KEY}" RUSTFS_SECRET_KEY="${SECRET_KEY}" \
    "${UPGRADE_PYTHON}" "${SCRIPT_DIR}/scripts/rolling_upgrade_rollback.py" "${r_args[@]}" || r_rc=$?
  sanitize_rolling_artifacts "${rolling_out}"
  [ -f "${GROUP_DIR}/rolling-upgrade-verdict.json" ] \
    || die "rolling HA upgrade did not produce rolling-upgrade-verdict.json (exit ${r_rc})"

  wait_cluster_ready "${nodes[@]}" || die "NEW cluster ${ENDPOINT} not ready after rolling HA upgrade"
  NEW_VERSION_ACTUAL="$(node_rustfs_version "${nodes[0]}")"
  log "NEW version in place after rolling upgrade: ${NEW_VERSION_ACTUAL}"
  if [ "${OLD_VERSION_ACTUAL}" = "${NEW_VERSION_ACTUAL}" ]; then
    if [ "${ALLOW_SAME_VERSION_UPGRADE:-0}" = "1" ]; then
      warn "version reported by rustfs --version did not change across rolling upgrade (${OLD_VERSION_ACTUAL}); allowed by ALLOW_SAME_VERSION_UPGRADE=1"
    else
      die "version reported by rustfs --version did not change across rolling upgrade (${OLD_VERSION_ACTUAL}); set ALLOW_SAME_VERSION_UPGRADE=1 to override"
    fi
  fi
  printf '\n=== UPGRADE MATRIX ===\n'
  printf 'old_version: %s\n' "${OLD_VERSION_ACTUAL}"
  printf 'new_version: %s\n' "${NEW_VERSION_ACTUAL}"
}

run_rolling_rollback_phase() {
  [ "${ROLLING_ROLLBACK_RAN}" -eq 0 ] || return 0
  ROLLING_ROLLBACK_RAN=1
  local nodes=() from_url to_url nodes_csv endpoints_csv rolling_out
  read -r -a nodes <<<"$(topology_nodes "${CURRENT_TOPO}")"
  from_url="$(resolve_from_url)"
  to_url="$(resolve_to_url)"
  nodes_csv="$(IFS=,; printf '%s' "${nodes[*]}")"
  endpoints_csv="$(rolling_node_endpoints_csv "${#nodes[@]}")"
  rolling_out="${TEST_TMP}/rolling-out"
  mkdir -p "${rolling_out}"

  local -a r_args=(
    --cluster-mode ssh
    --phase rollback-to-old
    --state-file "${TEST_TMP}/rolling-state.json"
    --output-dir "${rolling_out}"
    --nodes "${nodes_csv}"
    --endpoints "${endpoints_csv}"
    --ssh-user "${SSH_USER}"
    --ssh-port "${SSH_PORT}"
    --service "${RUSTFS_SERVICE}"
    --old-deb-url "${from_url}"
    --new-deb-url "${to_url}"
    --region "${REGION}"
    --enable-kms
    --kms-key-id "${KMS_DEFAULT_KEY_ID}"
  )
  [ -n "${FROM_SHA256}" ] && r_args+=(--old-sha256 "${FROM_SHA256}")
  [ -n "${TO_SHA256}" ] && r_args+=(--new-sha256 "${TO_SHA256}")
  [ -n "${ROLLING_LB_ENDPOINT}" ] && r_args+=(--lb-endpoint "${ROLLING_LB_ENDPOINT}")
  [ "${EXPECT_INCOMPATIBLE_DOWNGRADE}" -eq 1 ] && r_args+=(--expect-incompatible-downgrade)
  [ "${ALLOW_SAME_VERSION_UPGRADE:-0}" = "1" ] && r_args+=(--allow-same-version)

  RUSTFS_ACCESS_KEY="${ACCESS_KEY}" RUSTFS_SECRET_KEY="${SECRET_KEY}" \
    "${UPGRADE_PYTHON}" "${SCRIPT_DIR}/scripts/rolling_upgrade_rollback.py" "${r_args[@]}" || true
  sanitize_rolling_artifacts "${rolling_out}"
}

env_teardown() {
  local topo="$1" fail=0
  log "environment teardown: ${topo} (kms=${KMS_BACKEND})"
  for node in "${NODES[@]}"; do cleanup_node "${node}" || fail=1; done
  return "${fail}"
}

# Evidence is written synchronously; report generation never races tee.
evidence_line() {
  printf '%s\n' "$*"
  if [ "${ARTIFACTS_READY}" -eq 1 ]; then printf '%s\n' "$*" >> "${ARTIFACTS_DIR}/events.log"; fi
}

collect_upgrade_diagnostics() {
  [ "${DIAGNOSTICS_DONE}" -eq 0 ] || return 0
  if [ "${DIAGNOSTICS_STATUS}" != NOT_RUN ]; then
    # Re-entry after interruption must preserve an incomplete/failed archive.
    DIAGNOSTICS_STATUS=FAIL
    return 1
  fi
  DIAGNOSTICS_STATUS=RUNNING
  [ "${DRY_RUN}" -eq 0 ] || return 0
  local node fail=0 nodes=()
  local warp_log
  for warp_log in "${TEST_TMP}"/warp-put-*.log; do
    [ -f "${warp_log}" ] || continue
    sanitize_upgrade_log "${warp_log}" "${GROUP_DIR}/$(basename "${warp_log}")" || fail=1
  done
  read -r -a nodes <<<"$(topology_nodes "${CURRENT_TOPO}")"
  for node in "${nodes[@]}"; do
    # Only inspect the current suite's log directory, before its teardown.
    if ! timeout 35 ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" 'bash -s' >"${TEST_TMP}/diagnostic.log" 2>&1 <<'UPG_DIAGNOSTICS'
set -euo pipefail
SUDO=""; [ "$(id -u)" -eq 0 ] || SUDO="sudo -n"
${SUDO} python3 - <<'UPG_PY'
import json, pathlib, subprocess
budget = 16 * 1024 * 1024
logs = []
for path in sorted(pathlib.Path('/var/log/rustfs').rglob('*')):
    if not path.is_file() or path.is_symlink():
        continue
    size = path.stat().st_size
    take = min(size, 4 * 1024 * 1024, budget)
    with path.open('rb') as stream:
        stream.seek(max(0, size - take))
        content = stream.read(take).decode('utf-8', errors='replace')
    logs.append({'path': str(path), 'truncated': take < size, 'content': content})
    budget -= take
    if budget <= 0:
        break
result = subprocess.run(['journalctl', '-u', 'rustfs', '-n', '1500', '--no-pager'],
                        capture_output=True, text=True, timeout=15)
print(json.dumps({'file_logs': logs, 'journal_exit': result.returncode,
                  'journal': result.stdout, 'journal_error': result.stderr}, indent=2))
raise SystemExit(0 if result.returncode == 0 else 1)
UPG_PY
UPG_DIAGNOSTICS
    then fail=1; fi
    sanitize_upgrade_log "${TEST_TMP}/diagnostic.log" "${GROUP_DIR}/diagnostics-${node}.log" || fail=1
  done
  if [ "${fail}" -ne 0 ]; then DIAGNOSTICS_STATUS=FAIL; return 1; fi
  DIAGNOSTICS_STATUS=PASS
  DIAGNOSTICS_DONE=1
  return 0
}

record_upgrade_cleanup() {
  printf '%s\n' "$1" >"${ARTIFACTS_DIR}/fleet-cleanup.state.tmp" && \
    mv "${ARTIFACTS_DIR}/fleet-cleanup.state.tmp" "${ARTIFACTS_DIR}/fleet-cleanup.state"
}

sanitize_upgrade_log() {
  UPGRADE_REDACT_VAULT_TOKEN="${VAULT_TOKEN}" UPGRADE_REDACT_MASTER_KEY="${KMS_LOCAL_MASTER_KEY}" \
  UPGRADE_REDACT_ACCESS_KEY="${ACCESS_KEY}" UPGRADE_REDACT_SECRET_KEY="${SECRET_KEY}" \
  UPGRADE_REDACT_BACKUP_KEK="${KMS_BACKUP_KEK}" \
    "${UPGRADE_PYTHON}" "${SCRIPT_DIR}/scripts/upgrade_evidence.py" sanitize \
    --input "$1" --output "$2" --golden "${GOLDEN_FILE}"
}

finish_upgrade_group() {
  local fail=0 cleanup=RETAINED diagnostics=PASS
  collect_upgrade_diagnostics || { fail=1; diagnostics=FAIL; }
  if [ "${KEEP_ENV}" -eq 0 ]; then
    cleanup=PASS
    env_teardown "${CURRENT_TOPO}" || { fail=1; cleanup=FAIL; }
    if [ "${KMS_BACKEND}" = vault-kv2 ]; then vault_stop || { fail=1; cleanup=FAIL; }; fi
  fi
  if [ "${CURRENT_RESULT}" = PASS ]; then
    if [ "${cleanup}" = FAIL ]; then CURRENT_RESULT=CLEANUP_FAILED
    elif [ "${diagnostics}" = FAIL ]; then CURRENT_RESULT=DIAGNOSTICS_FAILED; fi
  fi
  evidence_line "[UPG-CLEANUP] ${CURRENT_TOPO} ${KMS_BACKEND} ${cleanup}"
  evidence_line "[UPG-DIAGNOSTICS] ${CURRENT_TOPO} ${KMS_BACKEND} ${diagnostics}"
  evidence_line "[UPG-STATE] ${CURRENT_TOPO} ${KMS_BACKEND} ${OLD_VERSION_ACTUAL:-unknown} ${NEW_VERSION_ACTUAL:-unknown} ${CURRENT_RESULT}"
  record_upgrade_cleanup "${cleanup}" || fail=1
  GROUP_ACTIVE=0
  return "${fail}"
}

emit_unrun_cases() {
  local topo="${1:-${CURRENT_TOPO:-}}" i
  populate_topo_cases "${topo}"
  for i in "${!ACTIVE_UPGRADE_IDS[@]}"; do
    if [[ "${CURRENT_DONE}" != *" ${ACTIVE_UPGRADE_IDS[i]} "* ]]; then
      if [[ "${CURRENT_STARTED}" != *" ${ACTIVE_UPGRADE_IDS[i]} "* ]]; then
        evidence_line "--- ${ACTIVE_UPGRADE_IDS[i]} ${ACTIVE_UPGRADE_NAMES[i]} ---"
      fi
      evidence_line "[NOT_RUN] ${ACTIVE_UPGRADE_IDS[i]} ${ACTIVE_UPGRADE_NAMES[i]}"
    fi
  done
}

upgrade_exit() {
  local rc="$1" index group topo backend
  trap - EXIT INT TERM
  set +e
  stop_upgrade_observation || rc=1
  if [ "${ARTIFACTS_READY}" -eq 1 ]; then
    if [ "${GROUP_ACTIVE}" -eq 1 ]; then
      if [ "${rc}" -eq 130 ] || [ "${rc}" -eq 143 ]; then CURRENT_RESULT=INTERRUPTED; fi
      [ -n "${CURRENT_RESULT}" ] || CURRENT_RESULT="${CURRENT_PHASE}_FAILED"
      emit_unrun_cases "${CURRENT_TOPO}"
      finish_upgrade_group || rc=1
      GROUP_INDEX=$((GROUP_INDEX+1))
    fi
    for ((index=GROUP_INDEX; index<${#UPGRADE_GROUPS[@]}; index++)); do
      group="${UPGRADE_GROUPS[index]}"; topo="${group%/*}"; backend="${group#*/}"
      evidence_line "[INFO] == topology: ${topo}  kms-backend: ${backend} =="
      CURRENT_DONE=" "
      CURRENT_STARTED=" "
      emit_unrun_cases "${topo}"
      evidence_line "[UPG-CLEANUP] ${topo} ${backend} NOT_TOUCHED"
      evidence_line "[UPG-DIAGNOSTICS] ${topo} ${backend} NOT_RUN"
      local unrun_state=NOT_RUN
      if [ "${index}" -eq 0 ] && [ "${rc}" -ne 0 ]; then unrun_state=PREPARE_FAILED; fi
      evidence_line "[UPG-STATE] ${topo} ${backend} unknown unknown ${unrun_state}"
    done
    "${UPGRADE_PYTHON}" "${SCRIPT_DIR}/scripts/functional_case_report.py" \
      "${ARTIFACTS_DIR}/events.log" "${ARTIFACTS_DIR}/cases.md" "${ARTIFACTS_DIR}/matrix.md" \
      --json "${ARTIFACTS_DIR}/results.json" || rc=1
  fi
  rm -rf "${TEST_TMP}"
  exit "${rc}"
}

# ==================== Admin API (SigV4, optional JSON body) ====================

sha256_hex() { printf '%s' "$1" | openssl dgst -sha256 -hex 2>/dev/null | awk '{print $NF}'; }
hmac_sha256_hex() { printf '%s' "$2" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$1" -hex 2>/dev/null | awk '{print $NF}'; }
hex_of_ascii() { printf '%s' "$1" | od -An -vtx1 | tr -d ' \n'; }

# SigV4 URI-encode one query name or value: keep RFC 3986 unreserved
# characters, percent-encode every other byte as uppercase %XX.
sigv4_uri_encode() {
  local LC_ALL=C
  local s="$1" out="" i c
  for (( i = 0; i < ${#s}; i++ )); do
    c="${s:i:1}"
    case "${c}" in
      [A-Za-z0-9_.~-]) out+="${c}" ;;
      *) out+="$(printf '%%%02X' "$(( $(printf '%d' "'${c}") & 255 ))")" ;;
    esac
  done
  printf '%s' "${out}"
}

canonical_query() {
  local q="$1"
  [ -z "${q}" ] && return 0
  # The server percent-decodes the raw query and re-encodes every pair for
  # the canonical request (name and value, RFC 3986 unreserved only), and a
  # valueless param (?flag) comes back as "flag=". Callers pass raw values,
  # so encode here and send the same encoded string on the wire; anything
  # signed verbatim (e.g. "@" in an access key, ":" in an ARN) fails with
  # SignatureDoesNotMatch.
  local pairs=() pair name value
  IFS='&' read -r -a pairs <<< "${q}"
  for pair in "${pairs[@]}"; do
    [ -n "${pair}" ] || continue
    name="${pair%%=*}"
    if [ "${name}" = "${pair}" ]; then value=""; else value="${pair#*=}"; fi
    printf '%s=%s\n' "$(sigv4_uri_encode "${name}")" "$(sigv4_uri_encode "${value}")"
  done | LC_ALL=C sort | paste -sd '&' -
}

admin_api() {
  local method="$1" path="$2" query="${3:-}" body="${4:-}"
  local amz_date date_stamp host_port
  local canonical_headers signed_headers canonical_request string_to_sign
  local scope k_date k_region k_service k_signing signature auth
  local url tmp code

  if [ "${DRY_RUN}" -eq 1 ]; then
    printf '200' > "${ADMIN_API_CODE_FILE}"
    return 0
  fi

  # Callers often embed the query in the path (e.g. add-user?accessKey=x).
  # Split it so the canonical request separates URI and query like the server.
  local path_only="${path%%\?*}" embedded_query="${path#*\?}"
  if [ "${embedded_query}" != "${path}" ]; then
    if [ -n "${query}" ]; then query="${query}&${embedded_query}"; else query="${embedded_query}"; fi
    path="${path_only}"
  fi

  # The S3-compatible admin channel on these builds accepts only the
  # UNSIGNED-PAYLOAD signing form (matching the KMS suite); body-hash signing
  # is rejected with SignatureDoesNotMatch on some versions.
  local payload_hash="UNSIGNED-PAYLOAD"

  host_port="${API_ENDPOINT#*://}"
  host_port="${host_port%%/*}"
  amz_date="$(date -u +%Y%m%dT%H%M%SZ)"
  date_stamp="${amz_date:0:8}"
  query="$(canonical_query "${query}")"

  canonical_headers="host:${host_port}
x-amz-content-sha256:${payload_hash}
x-amz-date:${amz_date}
"
  signed_headers="host;x-amz-content-sha256;x-amz-date"
  if [ -n "${body}" ]; then
    canonical_headers="content-type:application/json
${canonical_headers}"
    signed_headers="content-type;${signed_headers}"
  fi
  canonical_request="${method}
${path}
${query}
${canonical_headers}
${signed_headers}
${payload_hash}"

  scope="${date_stamp}/${SIGV4_REGION}/${SIGV4_SERVICE}/aws4_request"
  string_to_sign="AWS4-HMAC-SHA256
${amz_date}
${scope}
$(sha256_hex "${canonical_request}")"

  k_date="$(hmac_sha256_hex "$(hex_of_ascii "AWS4${SECRET_KEY}")" "${date_stamp}")"
  k_region="$(hmac_sha256_hex "${k_date}" "${SIGV4_REGION}")"
  k_service="$(hmac_sha256_hex "${k_region}" "${SIGV4_SERVICE}")"
  k_signing="$(hmac_sha256_hex "${k_service}" "aws4_request")"
  signature="$(hmac_sha256_hex "${k_signing}" "${string_to_sign}")"
  auth="AWS4-HMAC-SHA256 Credential=${ACCESS_KEY}/${scope}, SignedHeaders=${signed_headers}, Signature=${signature}"

  url="http://${host_port}${path}${query:+?${query}}"
  tmp="$(mktemp)"
  local curl_args=()
  [ -n "${body}" ] && curl_args+=(--data-binary "${body}" -H 'Content-Type: application/json')
  code="$(curl -sS --max-time "${API_REQUEST_TIMEOUT}" -o "${tmp}" -w '%{http_code}' \
    -H "Host: ${host_port}" \
    -H "x-amz-content-sha256: ${payload_hash}" \
    -H "x-amz-date: ${amz_date}" \
    -H "Authorization: ${auth}" \
    "${curl_args[@]}" \
    -X "${method}" "${url}")" || code="000"
  printf '%s' "${code}" > "${ADMIN_API_CODE_FILE}"
  cat "${tmp}"
  rm -f "${tmp}"
}

admin_api_code() { cat "${ADMIN_API_CODE_FILE}"; }

assert_admin_ok() {
  local expected="$1" context="$2" code
  code="$(admin_api_code)"
  [ "${code}" = "${expected}" ] || {
    echo "admin ${context}: expected HTTP ${expected}, got ${code}" >&2
    return 1
  }
}

# ==================== AWS / S3 helpers ====================

aws_run() {
  # The if-context suppresses `set -e` so a failing aws CLI cannot silently
  # kill the suite; the exit code is captured explicitly.
  if AWS_OUT="$(aws --endpoint-url "${ENDPOINT}" --region "${REGION}" "$@" 2>&1)"; then
    AWS_CODE=0
  else
    AWS_CODE=$?
  fi
}

aws_run_as() {
  # usage: aws_run_as AK SK [TOKEN] -- args...
  local ak="$1" sk="$2" token=""
  shift 2
  if [ "${1:-}" != "--" ]; then token="$1"; shift; fi
  [ "${1:-}" = "--" ] && shift
  local env_args=(AWS_ACCESS_KEY_ID="${ak}" AWS_SECRET_ACCESS_KEY="${sk}" AWS_EC2_METADATA_DISABLED=true AWS_DEFAULT_REGION="${REGION}")
  if [ -n "${token}" ]; then env_args+=(AWS_SESSION_TOKEN="${token}"); fi
  if AWS_OUT="$(env "${env_args[@]}" aws --endpoint-url "${ENDPOINT}" --region "${REGION}" "$@" 2>&1)"; then
    AWS_CODE=0
  else
    AWS_CODE=$?
  fi
}

assert_aws_ok() {
  [ "${AWS_CODE}" -eq 0 ] || { echo "aws failed (exit ${AWS_CODE}): $*"; echo "${AWS_OUT}"; return 1; }
}

assert_aws_fails() {
  [ "${AWS_CODE}" -ne 0 ] || { echo "aws unexpectedly succeeded: $*"; echo "${AWS_OUT}"; return 1; }
}

new_bucket() {
  local b="$1"
  aws_run s3api create-bucket --bucket "${b}"
  assert_aws_ok || return 1
}

rm_bucket() {
  local b="$1"
  aws_run s3api delete-bucket --bucket "${b}" 2>/dev/null || true
}

make_test_file() {
  local path="$1" size="$2"
  if [ "${size}" -eq 0 ]; then : > "${path}"; else head -c "${size}" /dev/urandom > "${path}"; fi
}


golden_set() {
  # golden_set KEY VALUE
  printf '%s\t%s\n' "$1" "$2" >> "${GOLDEN_FILE}"
}

golden_get() {
  # golden_get KEY ; prints value
  awk -F '\t' -v k="$1" '$1 == k { print $2; exit }' "${GOLDEN_FILE}"
}

seed_warp_bucket() {
  # seed_warp_bucket <bucket> <obj-size> <duration> <keep-objects>
  # Fill a bucket with warp at a fixed object size. warp is duration-driven
  # (no object-count flag) and small sizes write thousands of objects per
  # second — a 10s 1KiB run produced 22k objects and the per-object post-
  # upgrade verification then needed 5h per topology. So run warp only long
  # enough to prove warp semantics (multi-threaded PUTs with warp-chosen
  # keys/content), then trim the bucket down to <keep-objects> and record
  # that exact count as golden state; verification lists and compares counts.
  local bucket="$1" size="$2" duration="$3" keep="$4"
  new_bucket "${bucket}" || die "seed: ${bucket}"
  log "seeding ${bucket} (obj.size=${size}, keep=${keep})"
  if [ "${DRY_RUN}" -eq 1 ]; then
    log "DRY-RUN: warp put skipped"
    golden_set "warp:${bucket}" "0"
    return 0
  fi
  # A time-driven 100MiB run filled nearly 18GiB just to retain 200MiB.
  # Seed the two large objects directly; keep Warp-generated small objects.
  if [ "${size}" = 100MiB ]; then
    local i
    make_test_file "${TEST_TMP}/large-seed.bin" 104857600
    for ((i=1; i<=keep; i++)); do
      aws_run s3api put-object --bucket "${bucket}" --key "seed-${i}" --body "${TEST_TMP}/large-seed.bin"
      assert_aws_ok || die "seed: ${bucket}/seed-${i} put failed"
    done
    golden_set "warp:${bucket}" "${keep}"
    log "seeded ${bucket}: ${keep} bounded objects of ${size}"
    return 0
  fi
  warp put --host "${ENDPOINT#http://}" \
    --bucket "${bucket}" \
    --access-key "${ACCESS_KEY}" \
    --secret-key "${SECRET_KEY}" \
    --obj.size "${size}" \
    --duration "${duration}" \
    --autoterm --autoterm.dur 10s \
    --concurrent 4 \
    --noprefix --noclear >"${TEST_TMP}/warp-put-${bucket}.log" 2>&1 \
    || die "seed: warp put ${bucket} failed (see ${TEST_TMP}/warp-put-${bucket}.log)"
  aws_run s3api list-objects-v2 --bucket "${bucket}" --query 'Contents[].Key' --output json
  assert_aws_ok || die "seed: list ${bucket}"
  local keys_json written remaining
  keys_json="${AWS_OUT}"
  written="$(printf '%s' "${keys_json}" | jq 'length')"
  [ "${written}" -gt 0 ] \
    || die "seed: ${bucket}: warp wrote 0 objects"
  if [ "${written}" -gt "${keep}" ]; then
    # Trim to <keep> objects: delete the extras in batches of 1000 (the S3
    # delete-objects limit). jq builds one compact JSON payload per batch.
    # Check payload generation explicitly; process substitution hides jq failures.
    printf '%s' "${keys_json}" \
      | jq -c --argjson k "${keep}" -L "${JQ_LIB}" \
        'include "jq_nwise"; .[0:(length - $k)] | nwise(1000)[] | {Objects: [.[] | {Key: .}], Quiet: true}' \
      >"${TEST_TMP}/delete-payloads.jsonl" || die "seed: ${bucket}: delete payload generation failed"
    while IFS= read -r payload; do
      [ -n "${payload}" ] || continue
      DELETE_BATCH=$((DELETE_BATCH+1))
      printf '%s' "${payload}" >"${TEST_TMP}/delete-request.json"
      local delete_rc=0
      AWS_MAX_ATTEMPTS=1 AWS_RETRY_MODE=standard aws --debug --endpoint-url "${ENDPOINT}" --region "${REGION}" \
        --cli-connect-timeout 5 --cli-read-timeout 60 s3api delete-objects --bucket "${bucket}" \
        --delete "file://${TEST_TMP}/delete-request.json" --output json \
        >"${TEST_TMP}/delete-response.json" 2>"${TEST_TMP}/delete-debug.log" || delete_rc=$?
      UPGRADE_REDACT_ACCESS_KEY="${ACCESS_KEY}" UPGRADE_REDACT_SECRET_KEY="${SECRET_KEY}" \
      UPGRADE_REDACT_VAULT_TOKEN="${VAULT_TOKEN}" UPGRADE_REDACT_MASTER_KEY="${KMS_LOCAL_MASTER_KEY}" \
      UPGRADE_REDACT_BACKUP_KEK="${KMS_BACKUP_KEK}" \
      "${UPGRADE_PYTHON}" "${SCRIPT_DIR}/scripts/upgrade_evidence.py" validate-delete \
        --request "${TEST_TMP}/delete-request.json" --response "${TEST_TMP}/delete-response.json" \
        --debug "${TEST_TMP}/delete-debug.log" --exit-code "${delete_rc}" \
        --output "${GROUP_DIR}/delete-${bucket}-${DELETE_BATCH}.json" \
        || die "seed: trim ${bucket} (delete batch failed)"
      rm -f "${TEST_TMP}/delete-debug.log"
    done < "${TEST_TMP}/delete-payloads.jsonl"
    aws_run s3api list-objects-v2 --bucket "${bucket}" --query 'length(Contents)'
    assert_aws_ok || die "seed: post-trim list ${bucket}"
    remaining="$(printf '%s' "${AWS_OUT}" | tr -d '[:space:]')"
    [ "${remaining}" = "${keep}" ] \
      || die "seed: ${bucket}: trim left ${remaining} objects (wanted exactly ${keep})"
    golden_set "warp:${bucket}" "${keep}"
    log "seeded ${bucket}: ${keep} objects of ${size} bytes (warp wrote ${written}, trimmed)"
  else
    golden_set "warp:${bucket}" "${written}"
    log "seeded ${bucket}: ${written} objects of ${size} bytes (warp wrote fewer than keep=${keep}, kept all)"
  fi
}

capture_seed_manifest() {
  [ "${DRY_RUN}" -eq 0 ] || return 0
  local bucket="$1" encoded key
  aws_run s3api list-objects-v2 --bucket "${bucket}" --query 'Contents[].Key' --output json
  assert_aws_ok || die "seed: manifest list ${bucket}"
  printf '%s' "${AWS_OUT}" >"${TEST_TMP}/seed-keys.json"
  jq -r '.[] | @base64' "${TEST_TMP}/seed-keys.json" >"${TEST_TMP}/seed-keys.txt" || die "seed: invalid key list"
  while IFS= read -r encoded; do
    key="$(printf '%s' "${encoded}" | base64 -d)"
    aws_run s3api get-object --bucket "${bucket}" --key "${key}" "${TEST_TMP}/seed-download.bin"
    assert_aws_ok || die "seed: manifest read ${bucket}"
    "${UPGRADE_PYTHON}" "${SCRIPT_DIR}/scripts/upgrade_evidence.py" seed-record \
      --manifest "${GROUP_DIR}/seed-${bucket}.json" --key "${key}" --body "${TEST_TMP}/seed-download.bin" \
      || die "seed: manifest ${bucket}"
  done < "${TEST_TMP}/seed-keys.txt"
}

# ==================== Golden seed (on OLD version) ====================

seed_golden() {
  : > "${GOLDEN_FILE}"
  log "seeding golden state on old version (kms=${KMS_BACKEND})"

  # KMS keys created on the old version must survive the upgrade.
  if rc admin kms key create local --name "upg-key" --json >/dev/null 2>&1; then
    log "seeded KMS key upg-key"
  else
    warn "KMS key create returned non-zero (proceeding; key may pre-exist)"
  fi
  local upg_kid
  upg_kid="$(rc admin kms key status local upg-key --json 2>/dev/null | jq -r '.key_id // .data.key_id // empty' 2>/dev/null || true)"
  upg_kid="${upg_kid:-upg-key}"
  golden_set "kms:upg-key" "${upg_kid}"
  log "seeded KMS key id ${upg_kid}"

  # Data buckets.
  new_bucket upg-plain || die "seed: upg-plain"
  new_bucket upg-versioned || die "seed: upg-versioned"
  new_bucket upg-mp || die "seed: upg-mp"
  new_bucket upg-large || die "seed: upg-large"
  new_bucket upg-sse || die "seed: upg-sse"
  new_bucket upg-kms || die "seed: upg-kms"
  new_bucket upg-ctx || die "seed: upg-ctx"
  new_bucket upg-def || die "seed: upg-def"
  log "seeded buckets"

  aws_run s3api put-bucket-versioning --bucket upg-versioned --versioning-configuration Status=Enabled
  assert_aws_ok || die "seed: enable versioning"

  # UPG-101 plain object.
  make_test_file "${TEST_TMP}/plain.bin" 1048576
  aws_run s3api put-object --bucket upg-plain --key plain --body "${TEST_TMP}/plain.bin"
  assert_aws_ok || die "seed: plain put"

  # UPG-102 versioned object: two versions + delete marker.
  make_test_file "${TEST_TMP}/v1.bin" 65536
  make_test_file "${TEST_TMP}/v2.bin" 65536
  aws_run s3api put-object --bucket upg-versioned --key obj --body "${TEST_TMP}/v1.bin"
  assert_aws_ok || die "seed: version v1"
  local vid1 vid2
  vid1="$(printf '%s' "${AWS_OUT}" | jq -r '.VersionId' 2>/dev/null || true)"
  [ -n "${vid1}" ] || die "seed: no version id for v1: ${AWS_OUT}"
  aws_run s3api put-object --bucket upg-versioned --key obj --body "${TEST_TMP}/v2.bin"
  assert_aws_ok || die "seed: version v2"
  vid2="$(printf '%s' "${AWS_OUT}" | jq -r '.VersionId' 2>/dev/null || true)"
  [ -n "${vid2}" ] || die "seed: no version id for v2: ${AWS_OUT}"
  aws_run s3api delete-object --bucket upg-versioned --key obj
  assert_aws_ok || die "seed: delete marker"
  local dm_vid
  dm_vid="$(printf '%s' "${AWS_OUT}" | jq -r '.VersionId // empty' 2>/dev/null || true)"
  [ -n "${dm_vid}" ] || die "seed: no delete marker VersionId: ${AWS_OUT}"
  golden_set "versions:upg-versioned:obj" "${vid1}|${vid2}|${dm_vid}"
  log "seeded versioned object"

  # UPG-103 multipart (5MiB frame-aligned parts + small tail).
  make_test_file "${TEST_TMP}/mp.bin" 12582912
  aws_run s3api create-multipart-upload --bucket upg-mp --key mp
  assert_aws_ok || die "seed: mp create"
  local uid
  uid="$(printf '%s' "${AWS_OUT}" | jq -r '.UploadId' 2>/dev/null || true)"
  [ -n "${uid}" ] || die "seed: no UploadId: ${AWS_OUT}"
  split -b 5242880 "${TEST_TMP}/mp.bin" "${TEST_TMP}/mp-part."
  local etags=() i=0 p
  for p in "${TEST_TMP}"/mp-part.*; do
    i=$((i+1))
    aws_run s3api upload-part --bucket upg-mp --key mp --part-number "${i}" --upload-id "${uid}" --body "${p}"
    assert_aws_ok || die "seed: mp part ${i}"
    etags+=("{\"PartNumber\":${i},\"ETag\":\"$(printf '%s' "${AWS_OUT}" | jq -r '.ETag' | tr -d '"')\"}")
  done
  local parts
  parts="$(printf '%s,' "${etags[@]}")"; parts="${parts%,}"
  aws_run s3api complete-multipart-upload --bucket upg-mp --key mp --upload-id "${uid}" \
    --multipart-upload "{\"Parts\":[${parts}]}"
  assert_aws_ok || die "seed: mp complete"
  log "seeded multipart object"

  # UPG-104 large object.
  make_test_file "${TEST_TMP}/large.bin" 20971520
  aws_run s3api put-object --bucket upg-large --key large --body "${TEST_TMP}/large.bin"
  assert_aws_ok || die "seed: large put"
  log "seeded large object"

  # UPG-108/109/110 warp-written data at mixed object sizes. warp generates
  # its own content and key names; each bucket is trimmed to a handful of
  # objects after seeding (see seed_warp_bucket) so post-upgrade per-object
  # verification stays fast. The golden state records the final count per
  # bucket, and the verification side re-reads everything.
  seed_warp_bucket "upg-warp-1kib"  1KiB   2s 5
  seed_warp_bucket "upg-warp-1mib"  1MiB   2s 5
  seed_warp_bucket "upg-warp-100mib" 100MiB 30s 2
  for bucket in upg-warp-1kib upg-warp-1mib upg-warp-100mib; do capture_seed_manifest "${bucket}"; done

  # UPG-105 SSE-S3.
  make_test_file "${TEST_TMP}/sse3.bin" 65536
  aws_run s3api put-object --bucket upg-sse --key sse3 --body "${TEST_TMP}/sse3.bin" --server-side-encryption AES256
  assert_aws_ok || die "seed: SSE-S3 put"
  log "seeded SSE-S3 object"

  # UPG-106 SSE-KMS with a pre-upgrade key.
  make_test_file "${TEST_TMP}/ssek.bin" 65536
  aws_run s3api put-object --bucket upg-kms --key ssek --body "${TEST_TMP}/ssek.bin" \
    --server-side-encryption aws:kms --ssekms-key-id "${upg_kid:-upg-key}"
  assert_aws_ok || die "seed: SSE-KMS put"
  log "seeded SSE-KMS object"

  # UPG-107 encryption context.
  local ctx_b64
  ctx_b64="$(printf '%s' '{"purpose":"upgrade"}' | base64 | tr -d '\n')"
  aws_run s3api put-object --bucket upg-ctx --key ctx --body "${TEST_TMP}/ssek.bin" \
    --server-side-encryption aws:kms --ssekms-key-id "${upg_kid:-upg-key}" \
    --ssekms-encryption-context "${ctx_b64}"
  assert_aws_ok || die "seed: context put"
  log "seeded context object"

  # UPG-201 user with a scoped policy.
  local out code
  out="$(admin_api PUT "/rustfs/admin/v3/add-user?accessKey=upguser" "" "{\"secretKey\":\"upgsecret\",\"status\":\"enabled\"}")"; code="$(admin_api_code)"
  [ "${code}" = "200" ] || die "seed: add-user upguser: ${out}"
  out="$(admin_api PUT "/rustfs/admin/v3/add-canned-policy?name=upgpolicy" "" "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"s3:GetObject\",\"s3:ListBucket\"],\"Resource\":[\"arn:aws:s3:::upg-plain\",\"arn:aws:s3:::upg-plain/*\"]}]}")"; code="$(admin_api_code)"
  [ "${code}" = "200" ] || die "seed: add policy: ${out}"
  out="$(admin_api POST /rustfs/admin/v3/idp/builtin/policy/attach "" "{\"policies\":[\"upgpolicy\"],\"user\":\"upguser\"}")"; code="$(admin_api_code)"
  [ "${code}" = "200" ] || die "seed: attach policy: ${out}"
  golden_set "creds:user" "upguser|upgsecret"
  log "seeded IAM user"

  # UPG-202 service account.
  out="$(admin_api PUT /rustfs/admin/v3/add-service-accounts "" "{\"targetUser\":\"${ACCESS_KEY}\"}")"; code="$(admin_api_code)"
  [ "${code}" = "200" ] || die "seed: add service account: ${out}"
  local sa_ak sa_sk
  sa_ak="$(printf '%s' "${out}" | jq -r '.credentials.accessKey')"
  sa_sk="$(printf '%s' "${out}" | jq -r '.credentials.secretKey')"
  golden_set "creds:sa" "${sa_ak}|${sa_sk}"
  log "seeded service account"

  # UPG-203 STS credentials.
  aws_run sts assume-role --role-arn arn:aws:iam::123456789012:role/test \
    --role-session-name upgsts --duration-seconds 3600
  assert_aws_ok || die "seed: sts assume-role failed: ${AWS_OUT}"
  local sts_ak sts_sk sts_tok
  sts_ak="$(printf '%s' "${AWS_OUT}" | jq -r '.Credentials.AccessKeyId // empty')"
  sts_sk="$(printf '%s' "${AWS_OUT}" | jq -r '.Credentials.SecretAccessKey // empty')"
  sts_tok="$(printf '%s' "${AWS_OUT}" | jq -r '.Credentials.SessionToken // empty')"
  [ -n "${sts_ak}" ] && [ -n "${sts_sk}" ] && [ -n "${sts_tok}" ] \
    || die "seed: sts assume-role returned incomplete credentials: ${AWS_OUT}"
  golden_set "creds:sts" "${sts_ak}|${sts_sk}|${sts_tok}"
  log "seeded STS credentials"

  # UPG-303 bucket default encryption.
  aws_run s3api put-bucket-encryption --bucket upg-def \
    --server-side-encryption-configuration "{\"Rules\":[{\"ApplyServerSideEncryptionByDefault\":{\"SSEAlgorithm\":\"aws:kms\",\"KMSMasterKeyID\":\"${upg_kid:-upg-key}\"}}]}"
  assert_aws_ok || die "seed: bucket default encryption"
  log "seeded bucket default encryption"

  # UPG-111 WORM Object Lock (COMPLIANCE, GOVERNANCE, LegalHold=ON).
  aws_run s3api create-bucket --bucket upg-worm --object-lock-enabled-for-bucket
  assert_aws_ok || die "seed: upg-worm create"
  make_test_file "${TEST_TMP}/worm.bin" 8192
  aws_run s3api put-object --bucket upg-worm --key compliance --body "${TEST_TMP}/worm.bin"
  assert_aws_ok || die "seed: worm compliance put"
  local comp_vid gov_vid lh_vid
  comp_vid="$(printf '%s' "${AWS_OUT}" | jq -r '.VersionId // empty' 2>/dev/null || true)"
  [ -n "${comp_vid}" ] || die "seed: worm compliance missing VersionId: ${AWS_OUT}"
  aws_run s3api put-object-retention --bucket upg-worm --key compliance --version-id "${comp_vid}" \
    --retention 'Mode=COMPLIANCE,RetainUntilDate=2099-01-01T00:00:00Z'
  assert_aws_ok || die "seed: worm compliance retention"

  aws_run s3api put-object --bucket upg-worm --key governance --body "${TEST_TMP}/worm.bin"
  assert_aws_ok || die "seed: worm governance put"
  gov_vid="$(printf '%s' "${AWS_OUT}" | jq -r '.VersionId // empty' 2>/dev/null || true)"
  [ -n "${gov_vid}" ] || die "seed: worm governance missing VersionId: ${AWS_OUT}"
  aws_run s3api put-object-retention --bucket upg-worm --key governance --version-id "${gov_vid}" \
    --retention 'Mode=GOVERNANCE,RetainUntilDate=2099-01-01T00:00:00Z'
  assert_aws_ok || die "seed: worm governance retention"

  aws_run s3api put-object --bucket upg-worm --key legalhold --body "${TEST_TMP}/worm.bin"
  assert_aws_ok || die "seed: worm legalhold put"
  lh_vid="$(printf '%s' "${AWS_OUT}" | jq -r '.VersionId // empty' 2>/dev/null || true)"
  [ -n "${lh_vid}" ] || die "seed: worm legalhold missing VersionId: ${AWS_OUT}"
  aws_run s3api put-object-legal-hold --bucket upg-worm --key legalhold --version-id "${lh_vid}" \
    --legal-hold Status=ON
  assert_aws_ok || die "seed: worm legal hold ON"
  golden_set "worm:upg-worm" "${comp_vid}|${gov_vid}|${lh_vid}"
  log "seeded WORM Object Lock state"

  # UPG-304 bucket policy, bucket/object tagging, lifecycle ILM, and Admin v3 quota.
  new_bucket upg-ctrl || die "seed: upg-ctrl"
  aws_run s3api put-bucket-policy --bucket upg-ctrl \
    --policy '{"Version":"2012-10-17","Statement":[{"Sid":"AllowPublicPrefixRead","Effect":"Allow","Principal":"*","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::upg-ctrl/public/*"]}]}'
  assert_aws_ok || die "seed: upg-ctrl policy"
  aws_run s3api put-bucket-tagging --bucket upg-ctrl \
    --tagging 'TagSet=[{Key=env,Value=prod-upgrade},{Key=owner,Value=storage-ha}]'
  assert_aws_ok || die "seed: upg-ctrl bucket tagging"
  make_test_file "${TEST_TMP}/ctrl-obj.bin" 4096
  aws_run s3api put-object --bucket upg-ctrl --key tagged-obj --body "${TEST_TMP}/ctrl-obj.bin"
  assert_aws_ok || die "seed: upg-ctrl tagged-obj put"
  aws_run s3api put-object-tagging --bucket upg-ctrl --key tagged-obj \
    --tagging 'TagSet=[{Key=stage,Value=golden-old},{Key=tier,Value=critical}]'
  assert_aws_ok || die "seed: upg-ctrl object tagging"
  aws_run s3api put-bucket-lifecycle-configuration --bucket upg-ctrl \
    --lifecycle-configuration '{"Rules":[{"ID":"expire-logs-365d","Filter":{"Prefix":"logs/"},"Status":"Enabled","Expiration":{"Days":365}}]}'
  assert_aws_ok || die "seed: upg-ctrl lifecycle"
  out="$(admin_api PUT /rustfs/admin/v3/quota/upg-ctrl "" '{"quota":1073741824,"quota_type":"HARD"}')"; code="$(admin_api_code)"
  [ "${code}" = "200" ] || die "seed: upg-ctrl quota: ${out}"
  log "seeded bucket control-plane state (policy, tags, lifecycle, quota)"

  log "golden state seeded (${GOLDEN_FILE})"
}

# ==================== Verification cases (on NEW version) ====================

run_test() {
  local id="$1" name="$2" fn="$3" case_failed=0
  if [ "${DRY_RUN}" -eq 1 ]; then
    printf '  [DRY-RUN] %s %s\n' "${id}" "${name}"
    return 0
  fi
  CURRENT_STARTED="${CURRENT_STARTED}${id} "
  evidence_line "--- ${id} ${name} ---"
  if "${fn}" > "${TEST_TMP}/${id}.out" 2>&1; then
    PASS=$((PASS+1)); evidence_line "[PASS] ${id} ${name}"
  else
    case_failed=1
    FAIL=$((FAIL+1)); FAILED_TESTS+=("${id} ${name}")
    evidence_line "[FAIL] ${id} ${name}"
  fi
  CURRENT_DONE="${CURRENT_DONE}${id} "
  sanitize_upgrade_log "${TEST_TMP}/${id}.out" "${GROUP_DIR}/${id}.log" \
    || { CURRENT_RESULT=DIAGNOSTICS_FAILED; die "case diagnostics failed: ${id}"; }
  if [ "${case_failed}" -eq 1 ]; then
    sed 's/^/      | /' "${GROUP_DIR}/${id}.log" | tail -50
  fi
}

verify_plain() {
  aws_run s3api get-object --bucket upg-plain --key plain "${TEST_TMP}/plain-dl.bin"
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/plain-dl.bin" "${TEST_TMP}/plain.bin" || { echo "plain object mismatch after upgrade"; return 1; }
}

verify_versioned() {
  local versions vid1 vid2 dm_vid=""
  versions="$(golden_get "versions:upg-versioned:obj")"
  IFS='|' read -r vid1 vid2 dm_vid <<<"${versions}"
  [ -n "${vid1}" ] && [ -n "${vid2}" ] || { echo "missing golden version IDs: ${versions}"; return 1; }
  aws_run s3api get-object --bucket upg-versioned --key obj --version-id "${vid1}" "${TEST_TMP}/v1-dl.bin"
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/v1-dl.bin" "${TEST_TMP}/v1.bin" || { echo "version v1 mismatch"; return 1; }
  aws_run s3api get-object --bucket upg-versioned --key obj --version-id "${vid2}" "${TEST_TMP}/v2-dl.bin"
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/v2-dl.bin" "${TEST_TMP}/v2.bin" || { echo "version v2 mismatch"; return 1; }
  # Delete marker must survive the upgrade: bare GET returns 404/NoSuchKey AND
  # list-object-versions still reports the latest delete marker.
  aws_run s3api get-object --bucket upg-versioned --key obj "${TEST_TMP}/obj-bare-dl.bin"
  if [ "${AWS_CODE}" -eq 0 ]; then
    echo "bare GET unexpectedly succeeded despite delete marker"
    return 1
  fi
  printf '%s' "${AWS_OUT}" | grep -qiE '404|NoSuchKey' \
    || { echo "bare GET on delete-marked object returned unexpected error: ${AWS_OUT}"; return 1; }
  aws_run s3api list-object-versions --bucket upg-versioned --prefix obj
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e --arg dm "${dm_vid}" '
    (.DeleteMarkers // [])
    | any(.Key == "obj" and .IsLatest == true and ($dm == "" or .VersionId == $dm))
  ' >/dev/null || { echo "delete marker missing or not latest after upgrade: ${AWS_OUT}"; return 1; }
}

verify_multipart() {
  aws_run s3api get-object --bucket upg-mp --key mp "${TEST_TMP}/mp-dl.bin"
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/mp-dl.bin" "${TEST_TMP}/mp.bin" || { echo "multipart object mismatch"; return 1; }
}

verify_large() {
  aws_run s3api get-object --bucket upg-large --key large "${TEST_TMP}/large-dl.bin"
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/large-dl.bin" "${TEST_TMP}/large.bin" || { echo "large object mismatch"; return 1; }
}

verify_sse_s3() {
  aws_run s3api head-object --bucket upg-sse --key sse3
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | grep -q '"ServerSideEncryption": "AES256"' || { echo "SSE-S3 header lost: ${AWS_OUT}"; return 1; }
  aws_run s3api get-object --bucket upg-sse --key sse3 "${TEST_TMP}/sse3-dl.bin"
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/sse3-dl.bin" "${TEST_TMP}/sse3.bin" || { echo "SSE-S3 object mismatch"; return 1; }
}

verify_sse_kms() {
  local kid
  kid="$(golden_get "kms:upg-key")"
  aws_run s3api get-object --bucket upg-kms --key ssek "${TEST_TMP}/ssek-dl.bin"
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/ssek-dl.bin" "${TEST_TMP}/ssek.bin" || { echo "SSE-KMS object mismatch"; return 1; }
  # key still usable for new writes after upgrade.
  aws_run s3api put-object --bucket upg-kms --key new --body "${TEST_TMP}/ssek.bin" \
    --server-side-encryption aws:kms --ssekms-key-id "${kid}"
  assert_aws_ok || { echo "SSE-KMS write with pre-upgrade key failed"; return 1; }
}

verify_context() {
  aws_run s3api get-object --bucket upg-ctx --key ctx "${TEST_TMP}/ctx-dl.bin"
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/ctx-dl.bin" "${TEST_TMP}/ssek.bin" || { echo "context object mismatch"; return 1; }
}

verify_identity_user() {
  local creds user secret out code
  creds="$(golden_get "creds:user")"
  user="${creds%%|*}"; secret="${creds#*|}"
  aws_run_as "${user}" "${secret}" -- s3api get-object --bucket upg-plain --key plain "${TEST_TMP}/plain-user.bin"
  assert_aws_ok || { echo "pre-upgrade user credential failed after upgrade"; return 1; }
  aws_run_as "${user}" "${secret}" -- s3api put-object --bucket upg-plain --key denied --body "${TEST_TMP}/plain.bin"
  assert_aws_fails || { echo "pre-upgrade user policy boundary lost after upgrade"; return 1; }
  # The policy itself and its attachment must survive the upgrade.
  out="$(admin_api GET /rustfs/admin/v3/list-canned-policies "")"; code="$(admin_api_code)"
  [ "${code}" = "200" ] || { echo "list-canned-policies -> HTTP ${code}: ${out}"; return 1; }
  printf '%s' "${out}" | jq -e 'has("upgpolicy")' >/dev/null \
    || { echo "pre-upgrade policy upgpolicy missing after upgrade: ${out}"; return 1; }
  out="$(admin_api GET "/rustfs/admin/v3/user-info?accessKey=${user}" "")"; code="$(admin_api_code)"
  [ "${code}" = "200" ] || { echo "user-info -> HTTP ${code}: ${out}"; return 1; }
  printf '%s' "${out}" | grep -q "upgpolicy" \
    || { echo "policy upgpolicy no longer attached to ${user} after upgrade: ${out}"; return 1; }
}

verify_identity_sa() {
  local creds sa_ak sa_sk
  creds="$(golden_get "creds:sa")"
  sa_ak="${creds%%|*}"; sa_sk="${creds#*|}"
  aws_run_as "${sa_ak}" "${sa_sk}" -- s3 ls; assert_aws_ok || { echo "pre-upgrade service account failed after upgrade"; return 1; }
  local out code
  out="$(admin_api DELETE "/rustfs/admin/v3/delete-service-account?accessKey=${sa_ak}")"; code="$(admin_api_code)"
  [ "${code}" = "200" ] || { echo "delete-service-account -> HTTP ${code}: ${out}"; return 1; }
  aws_run_as "${sa_ak}" "${sa_sk}" -- s3 ls; assert_aws_fails || { echo "deleted service account still works"; return 1; }
}

verify_identity_sts() {
  local creds
  creds="$(golden_get "creds:sts")"
  [ -n "${creds}" ] || { echo "no STS creds seeded (UPG-203 prerequisite missing)"; return 1; }
  local sts_ak sts_sk sts_tok
  sts_ak="${creds%%|*}"; creds="${creds#*|}"
  sts_sk="${creds%%|*}"; sts_tok="${creds#*|}"
  [ -n "${sts_ak}" ] && [ -n "${sts_sk}" ] && [ -n "${sts_tok}" ] \
    || { echo "incomplete STS creds in golden state"; return 1; }
  aws_run_as "${sts_ak}" "${sts_sk}" "${sts_tok}" -- s3 ls
  if [ "${AWS_CODE}" -ne 0 ]; then
    # Only a genuine token expiration (if upgrade exceeded duration) is acceptable;
    # 5xx, AccessDenied, InvalidToken, or broken STS auth must fail.
    if printf '%s' "${AWS_OUT}" | grep -qiE 'ExpiredToken'; then
      aws_run sts assume-role --role-arn arn:aws:iam::123456789012:role/test \
        --role-session-name upgsts-post --duration-seconds 900
      assert_aws_ok || { echo "post-upgrade STS assume-role failed after token expiry: ${AWS_OUT}"; return 1; }
      sts_ak="$(printf '%s' "${AWS_OUT}" | jq -r '.Credentials.AccessKeyId // empty')"
      sts_sk="$(printf '%s' "${AWS_OUT}" | jq -r '.Credentials.SecretAccessKey // empty')"
      sts_tok="$(printf '%s' "${AWS_OUT}" | jq -r '.Credentials.SessionToken // empty')"
      aws_run_as "${sts_ak}" "${sts_sk}" "${sts_tok}" -- s3 ls
      assert_aws_ok || { echo "fresh post-upgrade STS credentials failed: ${AWS_OUT}"; return 1; }
    else
      echo "pre-upgrade STS credential failed after upgrade: ${AWS_OUT}"
      return 1
    fi
  fi
}

verify_config_persisted() {
  local node="${NODES[0]}" out
  out="$(ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" 'grep -E "^(RUSTFS_ACCESS_KEY|RUSTFS_SECRET_KEY|RUSTFS_VOLUMES)=" /etc/default/rustfs' 2>/dev/null || true)"
  printf '%s' "${out}" | grep -q "RUSTFS_ACCESS_KEY=${ACCESS_KEY}" || { echo "/etc/default/rustfs lost access key"; return 1; }
  printf '%s' "${out}" | grep -q 'RUSTFS_VOLUMES=' || { echo "/etc/default/rustfs lost volumes"; return 1; }
}

verify_kms_config() {
  local body code
  body="$(admin_api GET /rustfs/admin/v3/kms/status "")"; code="$(admin_api_code)"
  [ "${code}" = "200" ] || { echo "KMS status -> HTTP ${code}: ${body}"; return 1; }
  printf '%s' "${body}" | grep -qiE 'running|ready|ok|healthy' || { echo "KMS not running after upgrade: ${body}"; return 1; }
  rc_run admin kms key list local --json
  assert_rc_ok || return 1
  local kid
  kid="$(golden_get "kms:upg-key")"
  printf '%s' "${RC_OUT}" | grep -qF "${kid}" || { echo "pre-upgrade KMS key missing after upgrade: ${RC_OUT}"; return 1; }
}

verify_bucket_default_encryption() {
  make_test_file "${TEST_TMP}/def.bin" 65536
  aws_run s3api put-object --bucket upg-def --key bare --body "${TEST_TMP}/def.bin"
  assert_aws_ok || { echo "bare put under bucket default encryption failed after upgrade"; return 1; }
  aws_run s3api head-object --bucket upg-def --key bare
  printf '%s' "${AWS_OUT}" | grep -q '"ServerSideEncryption": "aws:kms"' || { echo "bucket default encryption lost after upgrade: ${AWS_OUT}"; return 1; }
}

verify_smoke_crud() {
  new_bucket "upg-smoke" || return 1
  aws_run s3api put-object --bucket upg-smoke --key hello.txt --body "${TEST_TMP}/plain.bin"
  assert_aws_ok || { echo "post-upgrade put failed"; rm_bucket upg-smoke; return 1; }
  aws_run s3api get-object --bucket upg-smoke --key hello.txt "${TEST_TMP}/smoke-dl.bin"
  assert_aws_ok || { echo "post-upgrade get failed"; rm_bucket upg-smoke; return 1; }
  cmp -s "${TEST_TMP}/smoke-dl.bin" "${TEST_TMP}/plain.bin" || { echo "post-upgrade CRUD mismatch"; rm_bucket upg-smoke; return 1; }
  rm_bucket upg-smoke
}

verify_smoke_kms_write() {
  local kid
  kid="$(golden_get "kms:upg-key")"
  aws_run s3api put-object --bucket upg-kms --key smoke2 --body "${TEST_TMP}/plain.bin" \
    --server-side-encryption aws:kms --ssekms-key-id "${kid}"
  assert_aws_ok || { echo "post-upgrade SSE-KMS write failed"; return 1; }
}

verify_warp_bucket() {
  # verify_warp_bucket <bucket> — after the upgrade, every warp-written
  # object must still be there (count matches the seeded golden value) and
  # readable with an intact ETag (head vs get ETag + full-body download
  # with S3 checksum validation on the aws CLI side).
  local bucket="$1" expected listed key etag_head etag_get
  expected="$(golden_get "warp:${bucket}")"
  [ -n "${expected}" ] || { echo "${bucket}: no seeded count in golden state"; return 1; }
  aws_run s3api list-objects-v2 --bucket "${bucket}" --query 'length(Contents)'
  assert_aws_ok || { echo "${bucket}: list failed after upgrade"; return 1; }
  listed="$(printf '%s' "${AWS_OUT}" | tr -d '[:space:]')"
  [ "${listed}" = "${expected}" ] \
    || { echo "${bucket}: object count changed across the upgrade: seeded=${expected} listed=${listed}"; return 1; }

  # Sample-read every object: full-body GET + ETag comparison between HEAD
  # and GET. Keys come from one JSON listing (jq emits one per line, with a
  # trailing newline), so the iteration cannot drop the last key.
  local keys_json encoded i=0
  aws_run s3api list-objects-v2 --bucket "${bucket}" --query 'Contents[].Key' --output json
  assert_aws_ok || { echo "${bucket}: key listing failed after upgrade"; return 1; }
  keys_json="${AWS_OUT}"
  printf '%s' "${keys_json}" >"${TEST_TMP}/verify-keys.json"
  "${UPGRADE_PYTHON}" "${SCRIPT_DIR}/scripts/upgrade_evidence.py" check-seed \
    --manifest "${GROUP_DIR}/seed-${bucket}.json" --keys-file "${TEST_TMP}/verify-keys.json" || return 1
  jq -r '.[] | @base64' "${TEST_TMP}/verify-keys.json" >"${TEST_TMP}/verify-keys.txt" || return 1
  while IFS= read -r encoded; do
    key="$(printf '%s' "${encoded}" | base64 -d)" || return 1
    aws_run s3api head-object --bucket "${bucket}" --key "${key}"
    assert_aws_ok || { echo "${bucket}/${key}: HEAD failed after upgrade"; return 1; }
    etag_head="$(printf '%s' "${AWS_OUT}" | jq -r '.ETag')"
    aws_run s3api get-object --bucket "${bucket}" --key "${key}" "${TEST_TMP}/warp-dl.bin"
    assert_aws_ok || { echo "${bucket}/${key}: GET failed after upgrade"; return 1; }
    etag_get="$(printf '%s' "${AWS_OUT}" | jq -r '.ETag')"
    [ "${etag_head}" = "${etag_get}" ] \
      || { echo "${bucket}/${key}: ETag mismatch HEAD=${etag_head} GET=${etag_get}"; return 1; }
    "${UPGRADE_PYTHON}" "${SCRIPT_DIR}/scripts/upgrade_evidence.py" check-body \
      --manifest "${GROUP_DIR}/seed-${bucket}.json" --key "${key}" --body "${TEST_TMP}/warp-dl.bin" || return 1
    i=$((i+1))
  done < "${TEST_TMP}/verify-keys.txt"
  log "${bucket}: ${i} objects readable after upgrade (count=${listed})"
}

verify_warp_1kib()  { verify_warp_bucket "upg-warp-1kib"; }
verify_warp_1mib()  { verify_warp_bucket "upg-warp-1mib"; }
verify_warp_100mib() { verify_warp_bucket "upg-warp-100mib"; }

verify_worm_lock() {
  local worm_meta comp_vid gov_vid lh_vid
  worm_meta="$(golden_get "worm:upg-worm")"
  IFS='|' read -r comp_vid gov_vid lh_vid <<<"${worm_meta}"
  [ -n "${comp_vid}" ] && [ -n "${gov_vid}" ] && [ -n "${lh_vid}" ] \
    || { echo "missing golden WORM version IDs: ${worm_meta}"; return 1; }

  local key vid
  for pair in "compliance:${comp_vid}" "governance:${gov_vid}" "legalhold:${lh_vid}"; do
    key="${pair%%:*}"; vid="${pair#*:}"
    aws_run s3api get-object --bucket upg-worm --key "${key}" --version-id "${vid}" "${TEST_TMP}/worm-${key}-dl.bin"
    assert_aws_ok || { echo "WORM ${key} GET failed after upgrade"; return 1; }
    cmp -s "${TEST_TMP}/worm-${key}-dl.bin" "${TEST_TMP}/worm.bin" \
      || { echo "WORM ${key} payload mismatch after upgrade"; return 1; }
  done

  aws_run s3api get-object-retention --bucket upg-worm --key compliance --version-id "${comp_vid}"
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | grep -q '"COMPLIANCE"' || { echo "COMPLIANCE retention mode lost: ${AWS_OUT}"; return 1; }
  aws_run s3api delete-object --bucket upg-worm --key compliance --version-id "${comp_vid}"
  assert_aws_fails || { echo "COMPLIANCE locked version allowed bare delete"; return 1; }
  aws_run s3api delete-object --bucket upg-worm --key compliance --version-id "${comp_vid}" --bypass-governance-retention
  assert_aws_fails || { echo "COMPLIANCE locked version allowed bypass-governance delete"; return 1; }

  aws_run s3api get-object-retention --bucket upg-worm --key governance --version-id "${gov_vid}"
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | grep -q '"GOVERNANCE"' || { echo "GOVERNANCE retention mode lost: ${AWS_OUT}"; return 1; }
  aws_run s3api delete-object --bucket upg-worm --key governance --version-id "${gov_vid}"
  assert_aws_fails || { echo "GOVERNANCE locked version allowed delete without bypass"; return 1; }

  aws_run s3api get-object-legal-hold --bucket upg-worm --key legalhold --version-id "${lh_vid}"
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | grep -q '"ON"' || { echo "LegalHold Status=ON lost: ${AWS_OUT}"; return 1; }
  aws_run s3api delete-object --bucket upg-worm --key legalhold --version-id "${lh_vid}"
  assert_aws_fails || { echo "LegalHold=ON version allowed delete"; return 1; }

  for pair in "compliance:${comp_vid}" "governance:${gov_vid}" "legalhold:${lh_vid}"; do
    key="${pair%%:*}"; vid="${pair#*:}"
    aws_run s3api head-object --bucket upg-worm --key "${key}" --version-id "${vid}"
    assert_aws_ok || { echo "WORM ${key} version disappeared after rejected delete"; return 1; }
  done
}

verify_bucket_control_plane() {
  local out code
  aws_run s3api get-bucket-policy --bucket upg-ctrl
  assert_aws_ok || { echo "get-bucket-policy failed after upgrade: ${AWS_OUT}"; return 1; }
  printf '%s' "${AWS_OUT}" | grep -q 'arn:aws:s3:::upg-ctrl/public/\*' \
    || { echo "bucket policy statement missing after upgrade: ${AWS_OUT}"; return 1; }

  aws_run s3api get-bucket-tagging --bucket upg-ctrl
  assert_aws_ok || { echo "get-bucket-tagging failed after upgrade: ${AWS_OUT}"; return 1; }
  printf '%s' "${AWS_OUT}" | grep -q 'prod-upgrade' \
    || { echo "bucket tag prod-upgrade missing after upgrade: ${AWS_OUT}"; return 1; }

  aws_run s3api get-object-tagging --bucket upg-ctrl --key tagged-obj
  assert_aws_ok || { echo "get-object-tagging failed after upgrade: ${AWS_OUT}"; return 1; }
  printf '%s' "${AWS_OUT}" | grep -q 'golden-old' \
    || { echo "object tag golden-old missing after upgrade: ${AWS_OUT}"; return 1; }

  aws_run s3api get-bucket-lifecycle-configuration --bucket upg-ctrl
  assert_aws_ok || { echo "get-bucket-lifecycle-configuration failed after upgrade: ${AWS_OUT}"; return 1; }
  printf '%s' "${AWS_OUT}" | jq -e '.Rules | any(.ID == "expire-logs-365d" and .Status == "Enabled" and .Expiration.Days == 365)' >/dev/null \
    || { echo "bucket lifecycle rule expire-logs-365d missing after upgrade: ${AWS_OUT}"; return 1; }

  out="$(admin_api GET /rustfs/admin/v3/quota/upg-ctrl "")"; code="$(admin_api_code)"
  [ "${code}" = "200" ] || { echo "get-bucket-quota -> HTTP ${code}: ${out}"; return 1; }
  printf '%s' "${out}" | grep -q '1073741824' \
    || { echo "bucket quota 1073741824 missing after upgrade: ${out}"; return 1; }
}

verify_rolling_case() {
  local cid="$1"
  [ -f "${GROUP_DIR}/rolling-upgrade-verdict.json" ] \
    || { echo "missing ${GROUP_DIR}/rolling-upgrade-verdict.json"; return 1; }
  "${UPGRADE_PYTHON}" "${SCRIPT_DIR}/scripts/upgrade_evidence.py" check-rolling-verdict \
    --verdict "${GROUP_DIR}/rolling-upgrade-verdict.json" --case "${cid}"
}

verify_rolling_upg_501() { verify_rolling_case "UPG-501"; }
verify_rolling_upg_502() { verify_rolling_case "UPG-502"; }
verify_rolling_upg_503() { verify_rolling_case "UPG-503"; }
verify_rolling_upg_504() { run_rolling_rollback_phase && verify_rolling_case "UPG-504"; }
verify_rolling_upg_505() { run_rolling_rollback_phase && verify_rolling_case "UPG-505"; }


# ==================== Harness / runner ====================

PASS=0; FAIL=0
FAILED_TESTS=()
UPGRADE_IDS=(UPG-101 UPG-102 UPG-103 UPG-104 UPG-105 UPG-106 UPG-107 UPG-201 UPG-202 UPG-203 UPG-301 UPG-302 UPG-303 UPG-401 UPG-402 UPG-108 UPG-109 UPG-110 UPG-111 UPG-304)
UPGRADE_NAMES=("plain object preserved" "versioned object preserved" "multipart object preserved" "large object preserved"
  "SSE-S3 object preserved" "SSE-KMS object + key preserved" "encryption-context object" "IAM user + policy survive"
  "service account survives" "STS credential behavior" "node config persisted" "KMS config + keys persisted"
  "bucket default encryption" "post-upgrade S3 CRUD smoke" "post-upgrade SSE-KMS write"
  "warp 1KiB objects readable" "warp 1MiB objects readable" "bounded 100MiB objects readable"
  "WORM Object Lock retention preserved" "bucket policy + tags + lifecycle + quota survive")
UPGRADE_FUNCTIONS=(verify_plain verify_versioned verify_multipart verify_large verify_sse_s3 verify_sse_kms verify_context
  verify_identity_user verify_identity_sa verify_identity_sts verify_config_persisted verify_kms_config
  verify_bucket_default_encryption verify_smoke_crud verify_smoke_kms_write verify_warp_1kib verify_warp_1mib verify_warp_100mib
  verify_worm_lock verify_bucket_control_plane)

ROLLING_HA_IDS=(UPG-501 UPG-502 UPG-503)
ROLLING_HA_NAMES=("rolling upgrade 50/50 mixed-version HA SLA" "50/50 mixed-version cross-node MPU + PeerDisk + CAS" "mid-upgrade SIGKILL crash recovery + 100% NEW integrity")
ROLLING_HA_FUNCTIONS=(verify_rolling_upg_501 verify_rolling_upg_502 verify_rolling_upg_503)

ROLLING_ROLLBACK_IDS=(UPG-504 UPG-505)
ROLLING_ROLLBACK_NAMES=("NEW-era seed + live reverse rolling downgrade" "post-rollback 100% OLD SHA-256 + WORM + SSE + CRUD")
ROLLING_ROLLBACK_FUNCTIONS=(verify_rolling_upg_504 verify_rolling_upg_505)

ACTIVE_UPGRADE_IDS=()
ACTIVE_UPGRADE_NAMES=()
ACTIVE_UPGRADE_FUNCTIONS=()

populate_topo_cases() {
  local topo="${1:-}" eff_mode i
  eff_mode="$(effective_topo_mode "${topo}")"
  ACTIVE_UPGRADE_IDS=("${UPGRADE_IDS[@]}")
  ACTIVE_UPGRADE_NAMES=("${UPGRADE_NAMES[@]}")
  ACTIVE_UPGRADE_FUNCTIONS=("${UPGRADE_FUNCTIONS[@]}")
  if [ "${eff_mode}" = "rolling-ha" ]; then
    ACTIVE_UPGRADE_IDS+=("${ROLLING_HA_IDS[@]}")
    ACTIVE_UPGRADE_NAMES+=("${ROLLING_HA_NAMES[@]}")
    ACTIVE_UPGRADE_FUNCTIONS+=("${ROLLING_HA_FUNCTIONS[@]}")
  elif [ "${eff_mode}" = "rolling-ha-with-rollback" ]; then
    ACTIVE_UPGRADE_IDS+=("${ROLLING_HA_IDS[@]}" "${ROLLING_ROLLBACK_IDS[@]}")
    ACTIVE_UPGRADE_NAMES+=("${ROLLING_HA_NAMES[@]}" "${ROLLING_ROLLBACK_NAMES[@]}")
    ACTIVE_UPGRADE_FUNCTIONS+=("${ROLLING_HA_FUNCTIONS[@]}" "${ROLLING_ROLLBACK_FUNCTIONS[@]}")
  fi
  if [ -n "${SELECTED_CASES:-}" ]; then
    for i in "${!ACTIVE_UPGRADE_IDS[@]}"; do
      if [[ ",${SELECTED_CASES}," != *",${ACTIVE_UPGRADE_IDS[i]},"* ]]; then
        unset 'ACTIVE_UPGRADE_IDS[i]' 'ACTIVE_UPGRADE_NAMES[i]' 'ACTIVE_UPGRADE_FUNCTIONS[i]'
      fi
    done
    [ "${#ACTIVE_UPGRADE_IDS[@]}" -gt 0 ] || die "no selected upgrade case applies to ${topo}"
  fi
}

emit_topo_result() {
  # Machine-readable line for the workflow report generator:
  # [UPG-TOPO] <topology> <backend> <old_version> <new_version> PASS=<n> FAIL=<m>
  local topo="$1" backend="$2"
  printf '[UPG-TOPO] %s %s %s %s PASS=%d FAIL=%d\n' \
    "${topo}" "${backend}" \
    "${OLD_VERSION_ACTUAL:-unknown}" "${NEW_VERSION_ACTUAL:-unknown}" \
    "${PASS}" "${FAIL}"
}

rc_run() {
  RC_OUT="$(rc "$@" 2>&1)"; RC_CODE=$?
  return "${RC_CODE}"
}

assert_rc_ok() {
  [ "${RC_CODE}" -eq 0 ] || { echo "rc failed (exit ${RC_CODE}): $*"; echo "${RC_OUT}"; return 1; }
}

run_verify_cases() {
  local topo="${1:-${CURRENT_TOPO:-}}" i
  populate_topo_cases "${topo}"
  for i in "${!ACTIVE_UPGRADE_IDS[@]}"; do
    run_test "${ACTIVE_UPGRADE_IDS[i]}" "${ACTIVE_UPGRADE_NAMES[i]}" "${ACTIVE_UPGRADE_FUNCTIONS[i]}"
  done
}

# Optional standalone rolling upgrade / rollback / package / MinIO adoption helper
# (UPG-501..UPG-504). Kept outside UPGRADE_IDS so the 18 catalogued source-suite
# upgrade procedures remain invariant.
run_rolling_upgrade_probe() {
  RUSTFS_ACCESS_KEY="${ACCESS_KEY}" RUSTFS_SECRET_KEY="${SECRET_KEY}" AWS_DEFAULT_REGION="${REGION}" \
    python3 "${SCRIPT_DIR}/scripts/rolling_upgrade_rollback.py" "$@"
}

results_summary() {
  printf '\n========================================\n'
  printf 'RESULTS: PASS=%d FAIL=%d\n' "${PASS}" "${FAIL}"
  if [ "${#FAILED_TESTS[@]}" -gt 0 ]; then
    printf '\nFailed tests:\n'
    for t in "${FAILED_TESTS[@]}"; do printf '  - %s\n' "${t}"; done
  fi
}

TOPO_RESULTS=()

record_topology_result() {
  local label="$1"
  TOPO_RESULTS+=("${label}: PASS=${PASS} FAIL=${FAIL} | ${OLD_VERSION_ACTUAL:-unknown} -> ${NEW_VERSION_ACTUAL:-unknown}")
  if [ "${#FAILED_TESTS[@]}" -gt 0 ]; then
    local t
    for t in "${FAILED_TESTS[@]}"; do TOPO_RESULTS+=("  - ${t}"); done
  fi
}

validation_write_result() {
  local verdict="$1" reason="${2:-}" cleanup_status="${3:-PASS}"
  local result_file="${VALIDATION_ARTIFACTS_DIR}/cases/${VALIDATION_CASE}.json"
  local rc_bin
  rc_bin="$(command -v rc || true)"
  [ -n "${rc_bin}" ] || die "validation result requires rc client"
  local -a args=(
    "${SCRIPT_DIR}/scripts/validation_result.py"
    --case-id "${VALIDATION_CASE}"
    --profile "single-4disk"
    --result-file "${result_file}"
    --verdict "${verdict}"
    --cleanup-status "${cleanup_status}"
  )
  [ -z "${reason}" ] || args+=(--reason "${reason}")
  if [ "${verdict}" != RUNNING ]; then
    args+=(--candidate-manifest "${VALIDATION_CANDIDATE_MANIFEST}"
      --rc-bin "${rc_bin}" --testing-commit "${VALIDATION_TESTING_COMMIT}"
      --binary-sha256 "${VALIDATION_BINARY_SHA256}"
      --evidence "evidence/${VALIDATION_CASE}/case.log")
  fi
  python3 "${args[@]}"
}

validation_prepare() {
  [ -n "${VALIDATION_ARTIFACTS_DIR}" ] || die "validation case requires --validation-artifacts-dir"
  [ -n "${VALIDATION_CANDIDATE_MANIFEST}" ] || die "validation case requires --candidate-manifest"
  [ -n "${VALIDATION_TESTING_COMMIT}" ] || die "validation case requires --testing-commit"
  [ ! -e "${VALIDATION_ARTIFACTS_DIR}" ] || die "validation artifacts directory already exists"
  TO_URL="$(python3 - "${VALIDATION_CANDIDATE_MANIFEST}" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))["package_url"])
PY
)" || die "candidate package URL missing"
  mkdir -p "${VALIDATION_ARTIFACTS_DIR}"
}

final_summary() {
  printf '\n========================================\n'
  printf 'ALL RUNS SUMMARY\n'
  local line
  for line in "${TOPO_RESULTS[@]}"; do printf '%s\n' "${line}"; done
  printf '========================================\n'
}

# ==================== main ====================

usage() {
  cat <<'USAGE'
rustfs-upgrade-test.sh — RustFS upgrade compatibility test suite (UPG-*)

Usage:
  --all-topologies          Run single-single, single-multi and multi-multi
  --topology <topo>         Run one topology (repeatable)
  --backends <list>         Comma-separated KMS backends: local,vault-kv2
                            (default: local,vault-kv2)
  --from-version <ver>      OLD RustFS release tag (default: 1.0.0-rc.3; must ship a .deb asset)
  --from-url <url>          OLD .deb URL (overrides --from-version)
  --require-upgrade-availability  Fail on missed/failed install-window reads or writes; requires --sha256-to.
  --to-version <ver>        NEW RustFS release tag (overrides --to-url default)
  --to-url <url>            NEW .deb URL (default: latest nightly deb)
  --sha256-from <hash>      Verify OLD .deb checksum
  --sha256-to <hash>        Verify NEW .deb checksum
  --mode <mode>             Upgrade mode: in-place|rolling-ha|rolling-ha-with-rollback
                            (default: in-place)
  --with-rollback           Enable UPG-501..505 rolling HA + live downgrade rollback on multi-multi
  --expect-incompatible-downgrade
                            Assert clean fail-closed startup refusal on breaking downgrade
  --lb-endpoint <url>       Optional HA load-balancer endpoint for rolling HA traffic prober
  --keep-env                Do not tear down the environment after the last run
  --ssh-user <user>         SSH user for the test nodes (default: azureuser)
  --log-file <path>         Tee output to a log file
  --artifacts-dir <path>    New directory for seed/delete, phase and cleanup evidence
  --rolling-probe           Print/invoke the standalone rolling upgrade/rollback runner (scripts/rolling_upgrade_rollback.py)
  --dry-run                 Preview commands without executing them
  -y, --yes                 Skip confirmation prompts
  -h, --help                Show this help
USAGE
}

main() {
  [ "$#" -eq 0 ] && { usage; exit 0; }
  local opt all=0 backends_arg="local,vault-kv2"
  while [ "$#" -gt 0 ]; do
    opt="$1"; shift
    case "${opt}" in
      --all-topologies) all=1 ;;
      --topology) SELECTED_TOPOLOGIES+=("$1"); shift ;;
      --backends) backends_arg="$1"; shift ;;
      --from-version) FROM_VERSION="$1"; shift ;;
      --from-url) FROM_URL="$1"; shift ;;
      --to-version) TO_VERSION="$1"; shift ;;
      --to-url) TO_URL="$1"; shift ;;
      --sha256-from) FROM_SHA256="$1"; shift ;;
      --sha256-to) TO_SHA256="$1"; shift ;;
      --require-upgrade-availability) REQUIRE_UPGRADE_AVAILABILITY=1 ;;
      --mode) UPGRADE_MODE="$1"; shift ;;
      --with-rollback) WITH_ROLLBACK=1 ;;
      --expect-incompatible-downgrade) EXPECT_INCOMPATIBLE_DOWNGRADE=1 ;;
      --lb-endpoint) ROLLING_LB_ENDPOINT="$1"; shift ;;
      --keep-env) KEEP_ENV=1 ;;
      --ssh-user) SSH_USER="$1"; shift ;;
      --log-file) LOG_FILE="$1"; shift ;;
      --artifacts-dir) ARTIFACTS_DIR="$1"; shift ;;
      --rolling-probe)
        if [ "${DRY_RUN}" -eq 1 ]; then
          log "DRY-RUN: python3 ${SCRIPT_DIR}/scripts/rolling_upgrade_rollback.py --list-cases"
          return 0
        fi
        run_rolling_upgrade_probe "$@"
        return $?
        ;;
      --validation-case)
        case "$1" in
          source-procedure.upgrade.*) VALIDATION_CASE="$1"; SELECTED_CASES="${1##*.}"; SELECTED_CASES="${SELECTED_CASES^^}" ;;
          *) die "unsupported validation case: $1" ;;
        esac
        shift ;;
      --cases) SELECTED_CASES="$1"; shift ;;
      --candidate-manifest) VALIDATION_CANDIDATE_MANIFEST="$1"; shift ;;
      --testing-commit) VALIDATION_TESTING_COMMIT="$1"; shift ;;
      --validation-artifacts-dir) VALIDATION_ARTIFACTS_DIR="$1"; shift ;;
      --dry-run) DRY_RUN=1 ;;
      -y|--yes) ASSUME_YES=1 ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option: ${opt} (see --help)" ;;
    esac
  done
  if [ -n "${VALIDATION_CASE}" ] && [ "${DRY_RUN}" -eq 0 ]; then validation_prepare; fi
  if [ "${DRY_RUN}" -eq 0 ] && [ -n "${LOG_FILE:-}" ]; then
    mkdir -p "$(dirname "${LOG_FILE}")"
    if ! touch "${LOG_FILE}" 2>/dev/null; then
      LOG_FILE="$(mktemp "${TMPDIR:-/tmp}/rustfs-upgrade.XXXXXX.log")"
      warn "log file not writable; using ${LOG_FILE}"
    fi
    exec > >(tee "${LOG_FILE}") 2>&1
  fi
  if [ "${all}" -eq 1 ]; then
    SELECTED_TOPOLOGIES=("${TOPO_SINGLE_SINGLE}" "${TOPO_SINGLE_MULTI}" "${TOPO_MULTI_MULTI}")
  fi
  case "${UPGRADE_MODE}" in
    in-place|rolling-ha|rolling-ha-with-rollback) ;;
    *) die "unknown upgrade mode: ${UPGRADE_MODE} (in-place|rolling-ha|rolling-ha-with-rollback)" ;;
  esac
  [ "${#SELECTED_TOPOLOGIES[@]}" -gt 0 ] || die "no topology selected (--all-topologies / --topology)"
  if [ -n "${VALIDATION_CASE}" ] && { [ "${#SELECTED_TOPOLOGIES[@]}" -ne 1 ] || [ "${SELECTED_TOPOLOGIES[0]}" != "${TOPO_SINGLE_MULTI}" ]; }; then
    die "upgrade validation requires one node with four drives (--topology single-multi)"
  fi
  IFS=',' read -r -a BACKENDS <<<"${backends_arg}"
  [ "${#BACKENDS[@]}" -gt 0 ] || die "no backends selected (--backends local,vault-kv2)"

  confirm "Run upgrade compatibility suite (${SELECTED_TOPOLOGIES[*]}, ${BACKENDS[*]})?"

  local group_topo group_backend
  for group_backend in "${BACKENDS[@]}"; do
    case "${group_backend}" in local|vault-kv2) ;; *) die "unknown KMS backend: ${group_backend}" ;; esac
    for group_topo in "${SELECTED_TOPOLOGIES[@]}"; do
      case "${group_topo}" in single-single|single-multi|multi-multi) ;; *) die "unknown topology: ${group_topo}" ;; esac
      if [[ " ${UPGRADE_GROUPS[*]} " = *" ${group_topo}/${group_backend} "* ]]; then
        die "duplicate upgrade group: ${group_topo}/${group_backend}"
      fi
      UPGRADE_GROUPS+=("${group_topo}/${group_backend}")
    done
  done
  if [ "${DRY_RUN}" -eq 1 ]; then
    local preview_group preview_topo preview_mode
    for preview_group in "${UPGRADE_GROUPS[@]}"; do
      preview_topo="${preview_group%/*}"
      preview_mode="$(effective_topo_mode "${preview_topo}")"
      log "DRY-RUN: ${preview_group} (mode=${preview_mode}): prepare old -> seed -> upgrade -> verify -> diagnostics -> cleanup"
      CURRENT_TOPO="${preview_topo}"
      run_verify_cases "${preview_topo}"
    done
    log "DRY-RUN: no environment or S3 commands executed"
    return 0
  fi
  if [ "${DRY_RUN}" -eq 0 ]; then
    ARTIFACTS_DIR="${ARTIFACTS_DIR:-${LOG_FILE:-${PWD}/rustfs-upgrade-$(date -u +%Y%m%d-%H%M%S)}.artifacts}"
    umask 077
    mkdir -p "$(dirname "${ARTIFACTS_DIR}")"
    mkdir "${ARTIFACTS_DIR}" || die "artifacts directory must be new: ${ARTIFACTS_DIR}"
    : >"${ARTIFACTS_DIR}/events.log"
    local planned_group planned_topo
    for planned_group in "${UPGRADE_GROUPS[@]}"; do
      planned_topo="${planned_group%/*}"
      populate_topo_cases "${planned_topo}"
      (IFS=,; printf '%s\t%s\t%s\n' "${planned_topo}" "${planned_group#*/}" "${ACTIVE_UPGRADE_IDS[*]}")
    done >"${ARTIFACTS_DIR}/plan.tsv.tmp"
    mv "${ARTIFACTS_DIR}/plan.tsv.tmp" "${ARTIFACTS_DIR}/plan.tsv"
    record_upgrade_cleanup NOT_TOUCHED
    ARTIFACTS_READY=1
    evidence_line "[UPG-PLAN-BEGIN] ${#UPGRADE_GROUPS[@]}"
    while IFS=$'\t' read -r group_topo group_backend planned_group; do
      evidence_line "[UPG-PLAN] ${group_topo} ${group_backend} ${planned_group}"
    done <"${ARTIFACTS_DIR}/plan.tsv"
    evidence_line "[UPG-PLAN-END] ${#UPGRADE_GROUPS[@]}"
  fi

  [[ "${UPGRADE_PROBE_TIMEOUT_SECONDS}" =~ ^[1-9][0-9]*$ ]] \
    || die "RUSTFS_UPGRADE_PROBE_TIMEOUT_SECONDS must be a positive integer"
  if [ "${REQUIRE_UPGRADE_AVAILABILITY}" -eq 1 ] && ! [[ "${TO_SHA256}" =~ ^[0-9A-Fa-f]{64}$ ]]; then
    die "--require-upgrade-availability requires a candidate package SHA-256 (--sha256-to)"
  fi

  local _p
  for _p in /root/.local/bin /home/*/.local/bin /usr/local/bin; do
    if [ -d "${_p}" ] && [[ ":${PATH}:" != *":${_p}:"* ]]; then PATH="${_p}:${PATH}"; fi
  done
  export PATH
  need_cmd ssh "SSH client"
  need_cmd rc "RustFS client CLI"
  need_cmd aws "AWS CLI (s3api channel)"
  need_cmd cmp "byte comparison"
  need_cmd warp "warp benchmark tool (mixed-size data seeding)"
  need_cmd jq "JSON processor"
  need_cmd curl "HTTP client"
  need_cmd openssl "OpenSSL (SigV4)"
  need_cmd "${UPGRADE_PYTHON}" "Python for upgrade evidence"
  need_cmd timeout "bounded diagnostics"
  log "nodes: ${NODES[*]}  from: $(resolve_from_url)  to: $(resolve_to_url)"
  log "backends: ${BACKENDS[*]}  topologies: ${SELECTED_TOPOLOGIES[*]}"

  local overall_fail=0 topo backend
  for backend in "${BACKENDS[@]}"; do
    KMS_BACKEND="${backend}"
    for topo in "${SELECTED_TOPOLOGIES[@]}"; do
      CURRENT_TOPO="${topo}"; CURRENT_PHASE=PREPARE; CURRENT_RESULT=""
      CURRENT_DONE=" "; CURRENT_STARTED=" "; DIAGNOSTICS_DONE=0; DIAGNOSTICS_STATUS=NOT_RUN
      ROLLING_ROLLBACK_RAN=0
      OLD_VERSION_ACTUAL=unknown; NEW_VERSION_ACTUAL=unknown
      rm -f "${TEST_TMP}"/warp-put-*.log "${TEST_TMP}/rolling-state.json"
      populate_topo_cases "${topo}"
      GROUP_DIR="${ARTIFACTS_DIR}/${topo}-${backend}"
      if [ "${ARTIFACTS_READY}" -eq 1 ]; then
        mkdir "${GROUP_DIR}"
        record_upgrade_cleanup PENDING
        GROUP_ACTIVE=1
      fi
      if [ -n "${VALIDATION_CASE}" ] && [ "${DRY_RUN}" -eq 0 ]; then
        validation_write_result RUNNING "validation case started" PENDING
      fi
      evidence_line "[INFO] == topology: ${topo}  kms-backend: ${KMS_BACKEND} =="
      if [ "${KMS_BACKEND}" = "vault-kv2" ]; then
        vault_stop
        vault_start
      fi
      env_setup_old "${topo}"
      seed_golden
      CURRENT_PHASE=UPGRADE
      if [ "$(effective_topo_mode "${topo}")" = "in-place" ]; then
        upgrade_in_place "${topo}"
      else
        upgrade_rolling_ha "${topo}"
      fi
      if [ -n "${VALIDATION_CASE}" ]; then
        VALIDATION_BINARY_SHA256="$(ssh "${SSH_OPTS[@]}" "${SSH_USER}@${NODES[0]}" 'sudo -n sha256sum /proc/$(systemctl show -p MainPID --value rustfs)/exe' | awk '{print $1}')"
        [[ "${VALIDATION_BINARY_SHA256}" =~ ^[0-9a-f]{64}$ ]] || die "installed binary SHA-256 unavailable"
        if [[ "${VALIDATION_CASE}" == source-procedure.* ]]; then
          RUSTFS_ACCESS_KEY="${ACCESS_KEY}" RUSTFS_SECRET_KEY="${SECRET_KEY}" python3 "${SCRIPT_DIR}/scripts/validation_topology.py" \
            --endpoint="${ENDPOINT}" --case-id "${VALIDATION_CASE}" --binary-sha256 "${VALIDATION_BINARY_SHA256}" \
            --output "${VALIDATION_ARTIFACTS_DIR}/evidence/${VALIDATION_CASE}/topology.json" || warn "running topology could not be verified"
        fi
      fi
      CURRENT_PHASE=VERIFY
      PASS=0; FAIL=0; FAILED_TESTS=()
      run_verify_cases "${topo}"
      results_summary
      record_topology_result "${topo}/${KMS_BACKEND}"
      emit_topo_result "${topo}" "${KMS_BACKEND}"
      CURRENT_RESULT=PASS
      if [ "${FAIL}" -gt 0 ]; then CURRENT_RESULT=VERIFY_FAILED; fi
      CURRENT_PHASE=CLEANUP
      local cleanup_failed=0
      finish_upgrade_group || cleanup_failed=1
      GROUP_INDEX=$((GROUP_INDEX+1))
      if [ -n "${VALIDATION_CASE}" ]; then
        evidence_dir="${VALIDATION_ARTIFACTS_DIR}/evidence/${VALIDATION_CASE}"
        mkdir -p "${evidence_dir}"
        cp "${GROUP_DIR}/${SELECTED_CASES}.log" "${evidence_dir}/case.log"
        if [ "${FAIL}" -eq 0 ] && [ "${cleanup_failed}" -eq 0 ]; then
          validation_write_result PASS "" PASS
        elif [ "${cleanup_failed}" -ne 0 ]; then
          validation_write_result INFRA_ERROR "environment teardown failed" FAIL
        else
          validation_write_result FAIL "case failed; inspect evidence" PASS
        fi
      fi
      [ "${cleanup_failed}" -eq 0 ] || die "upgrade diagnostics or cleanup failed"
      if [ "${FAIL}" -gt 0 ]; then overall_fail=1; fi
    done
  done
  final_summary
  [ "${overall_fail}" -eq 0 ] || exit 1
  log "all done"
}

main "$@"

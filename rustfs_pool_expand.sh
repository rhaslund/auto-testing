#!/usr/bin/env bash
#
# rustfs-pool-expand.sh
# RustFS multi-pool expansion & pool decommission test script
#
# Based on the Obsidian note "RustFS Pool Expansion Script". Full workflow:
#   1. Download the RustFS package on all nodes
#   2. Install the RustFS service on all nodes (dpkg -i)
#   3. Start the first pool on node 0 and verify it
#   4. Write data (warp) and monitor storage usage up to a threshold
#   5. Expand to a second pool (node 0 + node 1), start rebalance
#   6. Wait for rebalance to finish
#   7. Expand to a third pool (all nodes), start rebalance again
#   8. Wait for rebalance to finish
#   9. Decommission pool 0 and wait for it to complete
#
# The script is driven from an admin host (e.g. a jumpbox or a GitHub
# self-hosted runner) and operates on the target nodes over SSH.
#
# Usage:
#   ./rustfs-pool-expand.sh --all                  # run all steps 1-9
#   ./rustfs-pool-expand.sh --step 5               # run a single step
#   ./rustfs-pool-expand.sh --steps 5,7,9          # run selected steps
#   ./rustfs-pool-expand.sh --all --dry-run        # preview only
#   ./rustfs-pool-expand.sh --all -y --version 1.0.0-rc.3
#
# Notes:
#   - SSH user defaults to azureuser (passwordless sudo on the nodes);
#     pass --ssh-user root if your nodes accept root login.
#   - The script talks to the RustFS admin API directly with SigV4-signed
#     requests (no rc required). jq, openssl and curl must be installed on the
#     admin host; warp is only needed for --with-warp.
#   - RUSTFS_VOLUMES must keep existing pool expressions unchanged and in
#     order when expanding.
#
set -Eeuo pipefail
POOL_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ==================== Configuration (adjust to your environment) ====================

# Target nodes; pool N is enabled by NODES[N-1] (index order matters)
if [ -n "${RUSTFS_NODES:-}" ]; then
  read -r -a NODES <<<"${RUSTFS_NODES}"
else
  NODES=(vm000 vm001 vm002 vm003)
fi

# SSH user configured on the nodes (azureuser has passwordless sudo on heal's nodes)
SSH_USER="${RUSTFS_SSH_USER:-azureuser}"
SSH_PORT="${RUSTFS_SSH_PORT:-22}"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -p "${SSH_PORT}")

# Package: version is a GitHub release tag such as "1.0.0-rc.3".
# PACKAGE_URL is derived from RUSTFS_VERSION unless --package-url / PACKAGE_URL is given.
RUSTFS_VERSION="${RUSTFS_VERSION:-1.0.0-rc.3}"
PACKAGE_URL="${PACKAGE_URL:-}"
ARCH="${RUSTFS_ARCH:-amd64}"
PACKAGES_DIR="/home/rustfs/packages"
PACKAGE_FILE="rustfs.deb"
PACKAGE_SHA256="${PACKAGE_SHA256:-}"

# Endpoint fallback and credentials (SigV4-signed requests, no rc needed).
# The legacy endpoint remains a fallback for existing setups, while pool tests
# can pin control and data traffic to a live node and probe a load balancer
# independently.
LEGACY_ENDPOINT="${RUSTFS_API_ENDPOINT:-${RUSTFS_RC_ENDPOINT:-http://rustfs-node1:9000}}"
ADMIN_ENDPOINT="${RUSTFS_ADMIN_ENDPOINT:-${RUSTFS_CONTROL_ENDPOINT:-}}"
WARP_ENDPOINT="${RUSTFS_WARP_ENDPOINT:-}"
PROXY_ENDPOINT="${RUSTFS_PROXY_ENDPOINT:-}"
PROXY_STAGE_HOOK="${RUSTFS_PROXY_STAGE_HOOK:-}"
ACCESS_KEY="${RUSTFS_ACCESS_KEY:-rustfs@test}"
SECRET_KEY="${RUSTFS_SECRET_KEY:-rustfs@test}"
SIGV4_REGION="us-east-1"
SIGV4_SERVICE="s3"
API_REQUEST_TIMEOUT=60
# API helpers write status and timing data here so callers can read it after a
# command-substitution subshell exits ($$ is identical inside the subshell).
ADMIN_API_CODE_FILE="${TMPDIR:-/tmp}/rustfs-pool-expand-api-code.$$"
ADMIN_API_TIMING_FILE="${TMPDIR:-/tmp}/rustfs-pool-expand-api-timing.$$"
PROXY_API_CODE_FILE="${TMPDIR:-/tmp}/rustfs-pool-expand-proxy-code.$$"
PROXY_API_TIMING_FILE="${TMPDIR:-/tmp}/rustfs-pool-expand-proxy-timing.$$"
ADMIN_ANOMALY_FILE="${TMPDIR:-/tmp}/rustfs-pool-expand-admin-anomaly.$$"
PROXY_ANOMALY_FILE="${TMPDIR:-/tmp}/rustfs-pool-expand-proxy-anomaly.$$"
STORAGEINFO_PROBE_RETRIES="${RUSTFS_STORAGEINFO_PROBE_RETRIES:-3}"
STORAGEINFO_PROBE_RETRY_DELAY="${RUSTFS_STORAGEINFO_PROBE_RETRY_DELAY:-1}"

# Complete RUSTFS_VOLUMES value per stage (one space-separated expression per pool)
VOLUMES_1="http://rustfs-node1:9000/data/rustfs{1...4}/mnmd"
VOLUMES_2="http://rustfs-node1:9000/data/rustfs{1...4}/mnmd http://rustfs-node2:9000/data/rustfs{1...4}/mnmd"
VOLUMES_3="http://rustfs-node1:9000/data/rustfs{1...4}/mnmd http://rustfs-node2:9000/data/rustfs{1...4}/mnmd http://rustfs-node3:9000/data/rustfs{1...4}/mnmd"
VOLUMES_4="${VOLUMES_3} http://rustfs-node4:9000/data/rustfs{1...4}/mnmd"
# Topology after decommissioning pool 0 (used by --finalize-decommission)
VOLUMES_AFTER_DECOMMISSION="http://rustfs-node2:9000/data/rustfs{1...4}/mnmd http://rustfs-node3:9000/data/rustfs{1...4}/mnmd"
# 4x4 topology: after decommissioning pool 0, pools 2-4 remain
VOLUMES_AFTER_DECOMMISSION_4="${VOLUMES_AFTER_DECOMMISSION} http://rustfs-node4:9000/data/rustfs{1...4}/mnmd"
read -r -a NODE_ENDPOINTS <<<"${RUSTFS_NODE_ENDPOINTS:-http://rustfs-node1:9000 http://rustfs-node2:9000 http://rustfs-node3:9000 http://rustfs-node4:9000}"

# RustFS service configuration (written to /etc/default/rustfs)
RUSTFS_CONFIG_FILE="/etc/default/rustfs"
RUSTFS_SERVICE="rustfs"
RUSTFS_PACKAGE_NAME="rustfs"
RUSTFS_USER="rustfs"
RUSTFS_ADDRESS=":9000"
RUSTFS_CONSOLE_ADDRESS=":9001"
RUSTFS_CONSOLE_ENABLE=true
RUSTFS_OBS_LOGGER_LEVEL=error
RUSTFS_OBS_LOG_DIRECTORY="/var/log/rustfs/"

# Data writing & monitoring (step 4)
WARP_BUCKET="test-10mb"
WARP_OBJ_SIZE="${RUSTFS_WARP_OBJ_SIZE:-100MiB}"
WARP_CONCURRENT="${RUSTFS_WARP_CONCURRENT:-32}"
WARP_DURATION="5m"
WARP_ROUNDS="${RUSTFS_WARP_ROUNDS:-1}"
# Warp log path; empty = auto-created unique temp file (the runner user may
# not be able to write a shared /tmp path owned by another user).
WARP_LOG_FILE="${RUSTFS_WARP_LOG_FILE:-}"
# Deterministic data-integrity probe objects seeded in step 4 and SHA-256
# verified after every expand, rebalance, and decommission stage.
PROBE_BUCKET="${RUSTFS_POOL_PROBE_BUCKET:-pool-integrity-probes}"
PROBE_COUNT="${RUSTFS_POOL_PROBE_COUNT:-16}"
PROBE_MANIFEST_FILE="${RUSTFS_POOL_PROBE_MANIFEST:-}"
PROBE_MANIFEST_EPHEMERAL=0
STORAGE_THRESHOLD=85            # stop writing when usage reaches N% (note suggests 80-85)
POLL_INTERVAL=30                # status polling interval (seconds)
CAPACITY_POLL_INTERVAL="${RUSTFS_CAPACITY_POLL_INTERVAL:-2}"
CAPACITY_SAMPLE_TIMEOUT="${RUSTFS_CAPACITY_SAMPLE_TIMEOUT:-3}"
CAPACITY_MIN_FREE_BYTES="${RUSTFS_CAPACITY_MIN_FREE_BYTES:-536870912}"
CAPACITY_MAX_DISK_PERCENT="${RUSTFS_CAPACITY_MAX_DISK_PERCENT:-95}"
WARP_STOP_GRACE="${RUSTFS_WARP_STOP_GRACE:-5}"
CAPACITY_PREVIOUS_SAMPLE=""
CAPACITY_LOG_FILE=""
CAPACITY_EMERGENCY=0
WARP_TRANSPORT_FAILURE_PATTERN='502 Bad Gateway|504 Gateway Time-out|HTTP([^0-9]+)?50(2|4)|status([^0-9]+)?50(2|4)|connection (closed|reset|refused)|unexpected EOF|broken pipe|timeout awaiting response headers|context deadline exceeded|i/o timeout|Client\.Timeout exceeded|The service is unavailable|We encountered an internal error'

# Timeouts (seconds)
REBALANCE_TIMEOUT=86400
DECOMMISSION_TIMEOUT=86400
SERVICE_TIMEOUT=300
DECOMMISSION_RETRIES=3          # auto clear+retry attempts after a failed decommission
DECOMMISSION_RETRY_DELAY=30     # delay between retries (seconds)
REBALANCE_START_RETRIES=6       # rebalance start retries (fleet proof may take ~10-20s after a topology change)
REBALANCE_START_RETRY_DELAY=20  # delay between rebalance start retries (seconds)

# Pool to decommission (zero-based; 0 in the note)
DECOMMISSION_POOL_ID=0

# ==================== Runtime options (set by CLI) ====================
DRY_RUN=0
ASSUME_YES=0
WITH_WARP=0
SKIP_DOWNLOAD=0
FINALIZE_DECOMMISSION=0
HOT_RELOAD="${RUSTFS_HOT_RELOAD:-0}"
PREFLIGHT=0
RESET=0
LOG_FILE=""
SELECTED_STEPS=()
ACTIVE_WARP_PID=""
# Set by run_steps; used by the ERR trap to attribute the failure.
CURRENT_STEP_NUM=""
CURRENT_STEP_DESC=""

# ==================== Helpers ====================

log()  { printf '\033[1;36m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; exit 1; }

# Machine-readable line for the workflow report generator. One per step:
#   [POOL-STEP] <n> <desc> PASS|FAIL|SKIP
emit_step_result() {
  local n="$1" desc="$2" status="$3"
  printf '[POOL-STEP] %s %s %s\n' "${n}" "${desc}" "${status}"
}

on_step_err() {
  # ERR trap: emit the failing step's result and the overall verdict before
  # the shell exits, so the report always shows where the run died.
  local rc=$?
  [ -n "${CURRENT_STEP_NUM}" ] || return "${rc}"
  emit_step_result "${CURRENT_STEP_NUM}" "${CURRENT_STEP_DESC:-step ${CURRENT_STEP_NUM}}" "FAIL"
  printf '[POOL-RESULT] FAIL step %s failed\n' "${CURRENT_STEP_NUM}"
  return "${rc}"
}

node_rustfs_version() {
  # Version reported by the installed rustfs binary on a node, e.g.
  # "rustfs 1.0.0-rc.3 (built ...)" -> "1.0.0-rc.3"; falls back to the dpkg
  # package version when the binary is not on the ssh PATH.
  local node="$1" out
  out="$(ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" '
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
      "dpkg-query -W -f='\${Version}' rustfs 2>/dev/null" 2>/dev/null || true)"
  fi
  [ -n "${out}" ] || out="unknown"
  out="$(printf '%s' "${out}" | head -1)"
  if [[ "${out}" == rustfs\ * ]]; then
    out="$(printf '%s' "${out}" | awk '{print $2}')"
    [ -n "${out}" ] || out="unknown"
  fi
  printf '%s' "${out}"
}

emit_version_line() {
  # [POOL-VERSION] <version> — captured from the first node that has the
  # binary installed (after step 2 in a normal run).
  local node out
  for node in "${NODES[@]}"; do
    out="$(node_rustfs_version "${node}")"
    if [ "${out}" != "unknown" ]; then
      printf '[POOL-VERSION] %s (node %s)\n' "${out}" "${node}"
      return 0
    fi
  done
  printf '[POOL-VERSION] unknown\n'
}

confirm() {
  # $1: prompt text; bypassed with --yes
  if [ "${ASSUME_YES}" -eq 1 ]; then
    return 0
  fi
  printf '\033[1;33m[CONFIRM]\033[0m %s (y/N) ' "$1"
  read -r answer
  case "${answer}" in
    y|Y|yes|YES) return 0 ;;
    *) die "cancelled" ;;
  esac
}

need_cmd() {
  # $1: command name; $2: description
  if [ "${DRY_RUN}" -eq 1 ]; then return 0; fi
  command -v "$1" >/dev/null 2>&1 || die "missing command: $1 ($2); install it first"
}

normalize_http_endpoint() {
  local endpoint="${1%/}" authority port
  case "${endpoint}" in
    http://*) ;;
    https://*) die "HTTPS endpoint is not supported by this test yet: ${endpoint} (warp would require --tls)" ;;
    *) die "endpoint must start with http://: ${endpoint}" ;;
  esac
  authority="${endpoint#http://}"
  if ! [[ "${authority}" =~ ^[A-Za-z0-9._-]+(:[1-9][0-9]{0,4})?$ ]]; then
    die "endpoint must contain only an HTTP authority (host[:port]): ${endpoint}"
  fi
  if [[ "${authority}" == *:* ]]; then
    port="${authority##*:}"
    [ "${port}" -le 65535 ] || die "invalid endpoint port: ${endpoint}"
  fi
  printf '%s' "${endpoint}"
}

resolve_endpoints() {
  local capacity_value
  for capacity_value in "${CAPACITY_POLL_INTERVAL}" "${CAPACITY_SAMPLE_TIMEOUT}" "${CAPACITY_MIN_FREE_BYTES}" "${WARP_STOP_GRACE}"; do
    [[ "${capacity_value}" =~ ^[1-9][0-9]*$ ]] || die "capacity bounds must be positive integers: ${capacity_value}"
  done
  [[ "${WARP_CONCURRENT}" =~ ^[1-9][0-9]*$ ]] \
    || die "warp concurrency must be a positive integer: ${WARP_CONCURRENT}"
  [[ "${WARP_ROUNDS}" =~ ^[1-9][0-9]*$ ]] \
    || die "warp rounds must be a positive integer: ${WARP_ROUNDS}"
  [[ "${STORAGEINFO_PROBE_RETRIES}" =~ ^[1-9][0-9]*$ ]] \
    || die "storageinfo probe retries must be a positive integer: ${STORAGEINFO_PROBE_RETRIES}"
  [[ "${STORAGEINFO_PROBE_RETRY_DELAY}" =~ ^[0-9]+$ ]] \
    || die "storageinfo probe retry delay must be a non-negative integer: ${STORAGEINFO_PROBE_RETRY_DELAY}"
  ADMIN_ENDPOINT="$(normalize_http_endpoint "${ADMIN_ENDPOINT:-${LEGACY_ENDPOINT}}")"
  WARP_ENDPOINT="$(normalize_http_endpoint "${WARP_ENDPOINT:-${LEGACY_ENDPOINT}}")"
  if [ -n "${PROXY_ENDPOINT}" ]; then
    PROXY_ENDPOINT="$(normalize_http_endpoint "${PROXY_ENDPOINT}")"
  fi
  if [ -n "${PROXY_STAGE_HOOK}" ]; then
    [ -n "${PROXY_ENDPOINT}" ] || die "a proxy stage hook requires --proxy-endpoint"
    [ -x "${PROXY_STAGE_HOOK}" ] || die "proxy stage hook is not executable: ${PROXY_STAGE_HOOK}"
  fi
  [ "${#NODE_ENDPOINTS[@]}" -ge "${#NODES[@]}" ] \
    || die "RUSTFS_NODE_ENDPOINTS must provide at least ${#NODES[@]} direct node endpoints"
  local i
  for ((i=0; i<${#NODE_ENDPOINTS[@]}; i++)); do
    NODE_ENDPOINTS[i]="$(normalize_http_endpoint "${NODE_ENDPOINTS[i]}")"
  done
}

endpoint_authority() {
  local endpoint="$1"
  printf '%s' "${endpoint#http://}"
}

cleanup_runtime() {
  if [ -n "${ACTIVE_WARP_PID}" ]; then
    kill "${ACTIVE_WARP_PID}" 2>/dev/null || true
  fi
  rm -f "${ADMIN_API_CODE_FILE}" "${ADMIN_API_TIMING_FILE}" \
    "${ADMIN_API_CODE_FILE}.headers" "${PROXY_API_CODE_FILE}.headers" \
    "${PROXY_API_CODE_FILE}" "${PROXY_API_TIMING_FILE}" \
    "${ADMIN_ANOMALY_FILE}" "${PROXY_ANOMALY_FILE}"
  if [ "${PROBE_MANIFEST_EPHEMERAL:-0}" -eq 1 ] && [ -n "${PROBE_MANIFEST_FILE:-}" ]; then
    rm -f "${PROBE_MANIFEST_FILE}"
  fi
}

sha256_file() {
  local path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${path}" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${path}" | awk '{print $1}'
  else
    openssl dgst -sha256 -hex "${path}" 2>/dev/null | awk '{print $NF}'
  fi
}

ensure_probe_manifest_path() {
  if [ -n "${PROBE_MANIFEST_FILE}" ]; then
    return 0
  fi
  if [ -n "${LOG_FILE}" ] && [ -d "$(dirname "${LOG_FILE}")" ]; then
    PROBE_MANIFEST_FILE="$(dirname "${LOG_FILE}")/pool-probe-manifest.tsv"
    PROBE_MANIFEST_EPHEMERAL=0
  else
    PROBE_MANIFEST_FILE="${TMPDIR:-/tmp}/rustfs-pool-probe-manifest.$$.tsv"
    PROBE_MANIFEST_EPHEMERAL=1
  fi
}

s3_put_file() {
  local bucket="$1" key="$2" file="$3"
  local amz_date date_stamp host_port payload_hash
  local canonical_headers signed_headers canonical_request string_to_sign
  local scope k_date k_region k_service k_signing signature auth url code

  host_port="$(endpoint_authority "${ADMIN_ENDPOINT}")"
  amz_date="$(date -u +%Y%m%dT%H%M%SZ)"
  date_stamp="${amz_date:0:8}"
  payload_hash="$(sha256_file "${file}")"
  canonical_headers="host:${host_port}
x-amz-content-sha256:${payload_hash}
x-amz-date:${amz_date}
"
  signed_headers="host;x-amz-content-sha256;x-amz-date"
  canonical_request="PUT
/${bucket}/${key}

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

  url="${ADMIN_ENDPOINT}/${bucket}/${key}"
  code="$(curl -sS --max-time "${API_REQUEST_TIMEOUT}" -o /dev/null -w '%{http_code}' \
    -H "Host: ${host_port}" \
    -H "x-amz-content-sha256: ${payload_hash}" \
    -H "x-amz-date: ${amz_date}" \
    -H "Authorization: ${auth}" \
    --data-binary "@${file}" \
    -X PUT "${url}")" || code="000"
  printf '%s' "${code}" > "${ADMIN_API_CODE_FILE}"
}

s3_get_file() {
  local bucket="$1" key="$2" out_file="$3"
  local amz_date date_stamp host_port
  local canonical_headers signed_headers canonical_request string_to_sign
  local scope k_date k_region k_service k_signing signature auth url code

  host_port="$(endpoint_authority "${ADMIN_ENDPOINT}")"
  amz_date="$(date -u +%Y%m%dT%H%M%SZ)"
  date_stamp="${amz_date:0:8}"
  canonical_headers="host:${host_port}
x-amz-content-sha256:UNSIGNED-PAYLOAD
x-amz-date:${amz_date}
"
  signed_headers="host;x-amz-content-sha256;x-amz-date"
  canonical_request="GET
/${bucket}/${key}

${canonical_headers}
${signed_headers}
UNSIGNED-PAYLOAD"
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

  url="${ADMIN_ENDPOINT}/${bucket}/${key}"
  code="$(curl -sS --max-time "${API_REQUEST_TIMEOUT}" -o "${out_file}" -w '%{http_code}' \
    -H "Host: ${host_port}" \
    -H "x-amz-content-sha256: UNSIGNED-PAYLOAD" \
    -H "x-amz-date: ${amz_date}" \
    -H "Authorization: ${auth}" \
    -X GET "${url}")" || code="000"
  printf '%s' "${code}" > "${ADMIN_API_CODE_FILE}"
}

generate_probe_payload() {
  local index="$1" size="$2" out_file="$3"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "${index}" "${size}" "${out_file}" <<'PY'
import hashlib, sys
idx, size, out_path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
written = 0
block = 0
with open(out_path, "wb") as fh:
    while written < size:
        digest = hashlib.sha256(f"rustfs-pool-probe:{idx}:{block}".encode()).digest()
        chunk = digest[: min(len(digest), size - written)]
        fh.write(chunk)
        written += len(chunk)
        block += 1
PY
  else
    yes "rustfs-pool-probe-${index}-deterministic-payload" 2>/dev/null | head -c "${size}" > "${out_file}"
  fi
}

seed_pool_probe_objects() {
  if [ "${DRY_RUN}" -eq 1 ]; then
    log "DRY-RUN: seed ${PROBE_COUNT} deterministic SHA-256 probe objects in ${PROBE_BUCKET}"
    return 0
  fi
  [[ "${PROBE_COUNT}" =~ ^[1-9][0-9]*$ ]] || die "PROBE_COUNT must be a positive integer: ${PROBE_COUNT}"
  ensure_probe_manifest_path
  mkdir -p "$(dirname "${PROBE_MANIFEST_FILE}")"
  local body code tmp_dir i size key file digest actual_size
  local sizes=(4096 16384 65536 262144)
  body="$(admin_api PUT "/${PROBE_BUCKET}" "")"
  code="$(admin_api_code)"
  if [ "${code}" != "200" ] && [ "${code}" != "409" ]; then
    die "failed to create probe bucket ${PROBE_BUCKET} (HTTP ${code}): ${body}"
  fi
  tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/rustfs-pool-probes.XXXXXX")"
  : > "${PROBE_MANIFEST_FILE}"
  for ((i=1; i<=PROBE_COUNT; i++)); do
    size="${sizes[$(( (i - 1) % ${#sizes[@]} ))]}"
    key="$(printf 'probe-%02d.bin' "${i}")"
    file="${tmp_dir}/${key}"
    generate_probe_payload "${i}" "${size}" "${file}"
    actual_size="$(wc -c < "${file}" | tr -d ' ')"
    [ "${actual_size}" -eq "${size}" ] || { rm -rf "${tmp_dir}"; die "probe payload ${key} size mismatch: ${actual_size} != ${size}"; }
    digest="$(sha256_file "${file}")"
    [[ "${digest}" =~ ^[0-9a-f]{64}$ ]] || { rm -rf "${tmp_dir}"; die "invalid SHA-256 for probe ${key}: ${digest}"; }
    s3_put_file "${PROBE_BUCKET}" "${key}" "${file}"
    code="$(admin_api_code)"
    if [ "${code}" != "200" ]; then
      rm -rf "${tmp_dir}"
      die "failed to seed probe object ${PROBE_BUCKET}/${key} (HTTP ${code})"
    fi
    printf '%s\t%s\t%s\n' "${key}" "${size}" "${digest}" >> "${PROBE_MANIFEST_FILE}"
    rm -f "${file}"
  done
  rm -rf "${tmp_dir}"
  log "seeded ${PROBE_COUNT} deterministic probe object(s) in ${PROBE_BUCKET} (manifest: ${PROBE_MANIFEST_FILE})"
}

verify_pool_data_integrity() {
  local stage="$1"
  if [ "${DRY_RUN}" -eq 1 ]; then
    log "DRY-RUN: verify probe object SHA-256 checksums (${stage})"
    return 0
  fi
  ensure_probe_manifest_path
  [ -s "${PROBE_MANIFEST_FILE}" ] \
    || die "probe integrity manifest missing or empty (${PROBE_MANIFEST_FILE}) at ${stage}; run step 4 first"
  local tmp_dir key expected_size expected_sha dl_file code actual_size actual_sha verified=0
  tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/rustfs-pool-verify.XXXXXX")"
  while IFS=$'\t' read -r key expected_size expected_sha; do
    [ -n "${key}" ] || continue
    dl_file="${tmp_dir}/${key//\//_}"
    s3_get_file "${PROBE_BUCKET}" "${key}" "${dl_file}"
    code="$(admin_api_code)"
    if [ "${code}" != "200" ]; then
      rm -rf "${tmp_dir}"
      die "data integrity FAILED at ${stage}: GET ${PROBE_BUCKET}/${key} returned HTTP ${code}"
    fi
    actual_size="$(wc -c < "${dl_file}" | tr -d ' ')"
    if [ "${actual_size}" != "${expected_size}" ]; then
      rm -rf "${tmp_dir}"
      die "data integrity FAILED at ${stage}: ${PROBE_BUCKET}/${key} size ${actual_size} != expected ${expected_size}"
    fi
    actual_sha="$(sha256_file "${dl_file}")"
    if [ "${actual_sha}" != "${expected_sha}" ]; then
      rm -rf "${tmp_dir}"
      die "data integrity FAILED at ${stage}: ${PROBE_BUCKET}/${key} SHA-256 ${actual_sha} != expected ${expected_sha}"
    fi
    rm -f "${dl_file}"
    verified=$((verified + 1))
  done < "${PROBE_MANIFEST_FILE}"
  rm -rf "${tmp_dir}"
  [ "${verified}" -gt 0 ] || die "data integrity FAILED at ${stage}: manifest ${PROBE_MANIFEST_FILE} had 0 probe entries"
  log "data integrity verified (${stage}): ${verified}/${verified} probe object(s) matched exact SHA-256"
}

# ==================== Admin API (SigV4-signed) ====================

sha256_hex() {
  # $1: ascii data
  printf '%s' "$1" | openssl dgst -sha256 -hex 2>/dev/null | awk '{print $NF}'
}

hmac_sha256_hex() {
  # $1: key in hex, $2: ascii data
  printf '%s' "$2" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$1" -hex 2>/dev/null | awk '{print $NF}'
}

hex_of_ascii() {
  # $1: ascii string -> hex
  printf '%s' "$1" | od -An -vtx1 | tr -d ' \n'
}

# Sort a "k=v&k2=v2" query string by key (values are used verbatim, matching
# the RustFS signer). The same canonical form is used in the URL and in the
# SigV4 canonical request so the server-side verification always agrees.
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

# Issue a SigV4 API request. Prints the response body on stdout and writes the
# HTTP status (000 on transport failure) and curl timing data to caller-owned
# files so direct and proxy probes cannot overwrite each other.
api_request() {
  # $1: endpoint, $2: status file, $3: timing file, $4: method, $5: path, $6: query string, [$7: optional JSON body]
  local endpoint="$1" code_file="$2" timing_file="$3" method="$4" path="$5" query="$6" body="${7:-}"
  local amz_date date_stamp host_port
  local canonical_headers signed_headers canonical_request string_to_sign
  local scope k_date k_region k_service k_signing signature auth
  local url tmp header_tmp metrics code connect_time starttransfer_time total_time curl_exit=0
  local curl_extra=()

  if [ "${DRY_RUN}" -eq 1 ]; then
    log "DRY-RUN: API ${method} ${endpoint}${path}${query:+?${query}}"
    printf '200' > "${code_file}"
    : > "${code_file}.headers"
    printf 'http=200 connect=0 ttfb=0 total=0 curl_exit=0' > "${timing_file}"
    return 0
  fi

  host_port="$(endpoint_authority "${endpoint}")"

  amz_date="$(date -u +%Y%m%dT%H%M%SZ)"
  date_stamp="${amz_date:0:8}"
  query="$(canonical_query "${query}")"

  canonical_headers="host:${host_port}
x-amz-content-sha256:UNSIGNED-PAYLOAD
x-amz-date:${amz_date}
"
  signed_headers="host;x-amz-content-sha256;x-amz-date"
  canonical_request="${method}
${path}
${query}
${canonical_headers}
${signed_headers}
UNSIGNED-PAYLOAD"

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

  url="${endpoint}${path}${query:+?${query}}"
  tmp="$(mktemp)"
  header_tmp="$(mktemp)"
  if [ -n "${body}" ]; then
    curl_extra=(-H "Content-Type: application/json" --data-raw "${body}")
  fi
  if metrics="$(curl -sS --max-time "${API_REQUEST_TIMEOUT}" -o "${tmp}" -D "${header_tmp}" \
    -w $'%{http_code}\t%{time_connect}\t%{time_starttransfer}\t%{time_total}' \
    -H "Host: ${host_port}" \
    -H "x-amz-content-sha256: UNSIGNED-PAYLOAD" \
    -H "x-amz-date: ${amz_date}" \
    -H "Authorization: ${auth}" \
    ${curl_extra[@]+"${curl_extra[@]}"} \
    -X "${method}" "${url}")"; then
    curl_exit=0
  else
    curl_exit=$?
  fi
  IFS=$'\t' read -r code connect_time starttransfer_time total_time <<<"${metrics:-}"
  if [ "${curl_exit}" -ne 0 ]; then
    code="000"
  fi
  code="${code:-000}"
  printf '%s' "${code}" > "${code_file}"
  # Only retain diagnostic response headers. Never publish Authorization,
  # cookies or the full AWS debug stream to collect an error cause.
  awk 'tolower($0) ~ /^(http\/|x-rustfs-error-cause:|x-amz-request-id:|x-amz-id-2:|retry-after:)/ {sub(/\r$/, ""); print}' \
    "${header_tmp}" > "${code_file}.headers"
  printf 'http=%s connect=%s ttfb=%s total=%s curl_exit=%s' \
    "${code}" "${connect_time:-unknown}" "${starttransfer_time:-unknown}" \
    "${total_time:-unknown}" "${curl_exit}" > "${timing_file}"
  cat "${tmp}"
  rm -f "${tmp}" "${header_tmp}"
}

admin_api() {
  api_request "${ADMIN_ENDPOINT}" "${ADMIN_API_CODE_FILE}" "${ADMIN_API_TIMING_FILE}" "$@"
}

proxy_api() {
  api_request "${PROXY_ENDPOINT}" "${PROXY_API_CODE_FILE}" "${PROXY_API_TIMING_FILE}" "$@"
}

# Read the HTTP status written by the last admin_api call
admin_api_code() {
  cat "${ADMIN_API_CODE_FILE}"
}

admin_api_timing() {
  cat "${ADMIN_API_TIMING_FILE}"
}

admin_api_headers() {
  [ ! -f "${ADMIN_API_CODE_FILE}.headers" ] || cat "${ADMIN_API_CODE_FILE}.headers"
}

proxy_api_code() {
  cat "${PROXY_API_CODE_FILE}"
}

proxy_api_timing() {
  cat "${PROXY_API_TIMING_FILE}"
}

# Run an admin API request and fail loudly (with the full response body) on a
# non-success status. Prints the body on stdout.
admin_api_assert() {
  # $1: method, $2: path, $3: query, $4: description
  local method="$1" path="$2" query="$3" desc="$4" body code
  body="$(admin_api "${method}" "${path}" "${query}")"
  code="$(admin_api_code)"
  if [ "${code}" != "200" ] && [ "${code}" != "201" ] && [ "${code}" != "204" ]; then
    printf '\033[1;31m[ERROR]\033[0m %s failed (HTTP %s)\n' "${desc}" "${code}" >&2
    printf '%s\n' "${body}" >&2
    die "admin API ${method} ${path} -> HTTP ${code}"
  fi
  printf '%s' "${body}"
}

# Build the GitHub release download URL from a release tag.
# "1.0.0-rc.3" -> https://github.com/rustfs/rustfs/releases/download/1.0.0-rc.3/rustfs_1.0.0.rc.3_amd64.deb
build_package_url() {
  local tag="${RUSTFS_VERSION#v}" asset
  asset="${tag//-/.}"
  printf 'https://github.com/rustfs/rustfs/releases/download/%s/rustfs_%s_%s.deb' "${tag}" "${asset}" "${ARCH}"
}

resolve_package_url() {
  if [ -n "${PACKAGE_URL}" ]; then
    printf '%s' "${PACKAGE_URL}"
  else
    build_package_url
  fi
}

# Run a remote script on a single node (script is read from stdin)
run_remote() {
  local node="$1"
  local script
  script="$(cat)"
  if [ "${DRY_RUN}" -eq 1 ]; then
    log "DRY-RUN: ssh ${SSH_USER}@${node} <<'REMOTE'"
    printf '%s\n' "${script}" \
      | sed -E 's/^(RUSTFS_(ACCESS_KEY|SECRET_KEY)=).*/\1[REDACTED]/' \
      | sed 's/^/    | /'
    log "DRY-RUN: ----"
    return 0
  fi
  log "==> ${node}: executing remote script"
  ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" 'bash -s' <<<"${script}"
}

# Run the same remote script on all nodes in parallel (script from stdin)
run_remote_all() {
  local script
  script="$(cat)"
  local pids=() i=0 fail=0
  for node in "${NODES[@]}"; do
    if [ "${DRY_RUN}" -eq 1 ]; then
      log "DRY-RUN: ssh ${SSH_USER}@${node} <<'REMOTE'"
      printf '%s\n' "${script}" \
        | sed -E 's/^(RUSTFS_(ACCESS_KEY|SECRET_KEY)=).*/\1[REDACTED]/' \
        | sed 's/^/    | /'
      log "DRY-RUN: ----"
    else
      log "==> ${node}: executing remote script"
      ( ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" 'bash -s' <<<"${script}" ) &
      pids[$i]=$!
      i=$((i+1))
    fi
  done
  if [ "${#pids[@]}" -gt 0 ]; then
    for pid in "${pids[@]}"; do
      wait "${pid}" || fail=1
    done
  fi
  [ "${fail}" -eq 0 ] || die "one or more nodes failed"
}

# Wait for the systemd service to become active on a node
wait_service_active() {
  local node="$1" waited=0
  if [ "${DRY_RUN}" -eq 1 ]; then
    log "DRY-RUN: waiting for ${RUSTFS_SERVICE} on ${node} to become active"
    return 0
  fi
  while [ "${waited}" -lt "${SERVICE_TIMEOUT}" ]; do
    if ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" \
        "systemctl is-active --quiet ${RUSTFS_SERVICE}" 2>/dev/null; then
      log "${node}: ${RUSTFS_SERVICE} is active"
      return 0
    fi
    sleep 5
    waited=$((waited + 5))
  done
  diagnose_node_start_failure "${node}"
  die "${node}: timed out waiting for ${RUSTFS_SERVICE} (${SERVICE_TIMEOUT}s)"
}

# Known server-side issues the test can hit. Format:
#   "<error signature>|<tracking>|<hint>"
KNOWN_SERVER_ISSUES=(
  "pool activation requires a live fleet capability proof|rustfs/backlog#2031|server-side cold-start recovery is covered by this PR; if this appears, collect node journals and treat it as a regression"
)

# Print a hint when $1 matches a known server-side issue signature.
hint_server_issue() {
  local text="$1" entry sig tracking hint
  for entry in "${KNOWN_SERVER_ISSUES[@]}"; do
    sig="${entry%%|*}"
    tracking="${entry#*|}"
    hint="${tracking#*|}"
    tracking="${tracking%%|*}"
    if printf '%s' "${text}" | grep -qiF "${sig}"; then
      printf '\033[1;33m[KNOWN SERVER ISSUE]\033[0m %s (%s): %s\n' "${sig}" "${tracking}" "${hint}" >&2
      return 0
    fi
  done
  return 1
}

# Fetch the journal tail from a node whose service failed to start and
# annotate known server-side issues.
diagnose_node_start_failure() {
  local node="$1" journal
  if ! journal="$(ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" \
    "SUDO=\"\"; [ \"\$(id -u)\" -ne 0 ] && SUDO=\"sudo -n\"; \${SUDO} journalctl -u ${RUSTFS_SERVICE} --no-pager -n 60 2>/dev/null || true")"; then
    journal="unable to collect journal (SSH command failed)"
  fi
  printf '%s\n' "--- ${node}: ${RUSTFS_SERVICE} journal (last 60 lines) ---" >&2
  printf '%s\n' "${journal}" >&2
  hint_server_issue "${journal}" || true
}

# Generate the /etc/default/rustfs content
rustfs_config_body() {
  local volumes="$1"
  cat <<EOF
RUSTFS_ACCESS_KEY=${ACCESS_KEY}
RUSTFS_SECRET_KEY=${SECRET_KEY}
RUSTFS_VOLUMES="${volumes}"
RUSTFS_ADDRESS="${RUSTFS_ADDRESS}"
RUSTFS_CONSOLE_ADDRESS="${RUSTFS_CONSOLE_ADDRESS}"
RUSTFS_CONSOLE_ENABLE=${RUSTFS_CONSOLE_ENABLE}
RUSTFS_OBS_LOGGER_LEVEL=${RUSTFS_OBS_LOGGER_LEVEL}
RUSTFS_OBS_LOG_DIRECTORY="${RUSTFS_OBS_LOG_DIRECTORY}"
EOF
  if [ "${RUSTFS_POOL_VALIDATION_MODE:-0}" = 1 ]; then
    printf 'RUST_LOG=warn,rustfs::ecstore=info,rustfs::rebalance=debug\n'
    printf 'RUSTFS_SCANNER_ENABLED=true\nRUSTFS_SCANNER_START_DELAY_SECS=0\nRUSTFS_SCANNER_CYCLE=2\n'
    printf 'HTTP_PROXY=\nHTTPS_PROXY=\nALL_PROXY=\nhttp_proxy=\nhttps_proxy=\nall_proxy=\n'
    if [ -n "${RUSTFS_DECOMMISSION_ENTRY_CONCURRENCY:-}" ]; then
      printf 'RUSTFS_DECOMMISSION_ENTRY_CONCURRENCY=%s\n' "${RUSTFS_DECOMMISSION_ENTRY_CONCURRENCY}"
    fi
    if [ -n "${RUSTFS_DECOMMISSION_BUCKET_CONCURRENCY:-}" ]; then
      printf 'RUSTFS_DECOMMISSION_BUCKET_CONCURRENCY=%s\n' "${RUSTFS_DECOMMISSION_BUCKET_CONCURRENCY}"
    fi
  fi
}

# Expand a volume expression's {N...M} range into concrete local paths, e.g.:
#   http://rustfs-node1:9000/data/rustfs{1...4}/mnmd
#   -> /data/rustfs1/mnmd /data/rustfs2/mnmd /data/rustfs3/mnmd /data/rustfs4/mnmd
volume_dirs() {
  local volumes="$1" expr path prefix suffix i start end
  for expr in ${volumes}; do
    path="${expr#*://}"
    path="${path#*/}"
    path="/${path}"
    if [[ "${path}" =~ \{([0-9]+)\.\.\.([0-9]+)\} ]]; then
      start="${BASH_REMATCH[1]}"
      end="${BASH_REMATCH[2]}"
      prefix="${path%%\{*}"
      suffix="${path#*\}}"
      for ((i=start; i<=end; i++)); do
        printf '%s%s%s\n' "${prefix}" "${i}" "${suffix}"
      done
    else
      printf '%s\n' "${path}"
    fi
  done
}

# Ensure the volume directories exist on a node and are owned by the service user
ensure_volume_dirs() {
  local node="$1" volumes="$2"
  local -a dirs
  dirs=()
  while IFS= read -r d; do dirs+=("${d}"); done < <(volume_dirs "${volumes}" | sort -u)
  log "${node}: ensuring data dirs exist and are owned by ${RUSTFS_USER} (${dirs[*]})"
  {
    printf 'set -euo pipefail\n'
    printf 'SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"\n'
    for d in "${dirs[@]}"; do
      printf '${SUDO} mkdir -p %s\n' "${d}"
      printf '${SUDO} chown -R %s:%s %s\n' "${RUSTFS_USER}" "${RUSTFS_USER}" "${d}"
    done
  } | run_remote "${node}"
}

# Write the RustFS config on a single node (with a timestamped backup first)
write_rustfs_config() {
  local node="$1" volumes="$2"
  local body
  body="$(rustfs_config_body "${volumes}")"
  log "${node}: writing config ${RUSTFS_CONFIG_FILE} (volumes=${volumes})"
  {
    printf 'set -euo pipefail\n'
    printf 'SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"\n'
    printf 'if [ -f %s ]; then ${SUDO} cp -a %s %s.bak.$(date +%%Y%%m%%d%%H%%M%%S); fi\n' \
      "${RUSTFS_CONFIG_FILE}" "${RUSTFS_CONFIG_FILE}" "${RUSTFS_CONFIG_FILE}"
    printf '%s tee %s >/dev/null <<RUSTFS_EOF\n' '${SUDO}' "${RUSTFS_CONFIG_FILE}"
    printf '%s' "${body}"
    printf '\nRUSTFS_EOF\n'
    printf '${SUDO} systemctl daemon-reload\n'
  } | run_remote "${node}"
}

# Start/stop the service on one node (uses sudo automatically when not root)
service_action() {
  local action="$1" node="$2"
  log "${node}: systemctl ${action} ${RUSTFS_SERVICE}"
  if [ "${DRY_RUN}" -eq 1 ]; then return 0; fi
  local remote_command
  if [ "${action}" = "stop" ]; then
    remote_command="if ! systemctl cat ${RUSTFS_SERVICE} >/dev/null 2>&1; then echo '${RUSTFS_SERVICE} is not installed; stop skipped'; exit 0; fi; if [ \"\$(id -u)\" -ne 0 ]; then sudo -n systemctl stop ${RUSTFS_SERVICE}; else systemctl stop ${RUSTFS_SERVICE}; fi"
  else
    remote_command="if [ \"\$(id -u)\" -ne 0 ]; then sudo -n systemctl ${action} ${RUSTFS_SERVICE}; else systemctl ${action} ${RUSTFS_SERVICE}; fi"
  fi
  if ! ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" \
      "${remote_command}"; then
    if [ "${action}" = "start" ]; then
      diagnose_node_start_failure "${node}"
    fi
    die "${node}: systemctl ${action} failed"
  fi
}

service_action_all() {
  local action="$1" pids=() i=0 fail=0
  if [ "${DRY_RUN}" -eq 1 ]; then
    for node in "${NODES[@]}"; do
      service_action "${action}" "${node}"
    done
    return 0
  fi
  for node in "${NODES[@]}"; do
    service_action "${action}" "${node}" &
    pids[$i]=$!
    i=$((i+1))
  done
  if [ "${#pids[@]}" -gt 0 ]; then
    for pid in "${pids[@]}"; do
      wait "${pid}" || fail=1
    done
  fi
  [ "${fail}" -eq 0 ] || die "systemctl ${action} failed on one or more nodes"
}

# Start nodes in parallel. With multiple pools all nodes MUST start
# simultaneously, otherwise the first node fails with "not first disk".
start_and_wait_nodes() {
  local nodes=("$@") pids=() i=0 fail=0
  for node in "${nodes[@]}"; do
    service_action start "${node}" &
    pids[$i]=$!
    i=$((i+1))
  done
  if [ "${#pids[@]}" -gt 0 ]; then
    for pid in "${pids[@]}"; do
      wait "${pid}" || fail=1
    done
  fi
  [ "${fail}" -eq 0 ] || die "systemctl start failed on one or more nodes"
  for node in "${nodes[@]}"; do
    wait_service_active "${node}"
  done
}

wait_node_ready() {
  local index="$1" endpoint="${NODE_ENDPOINTS[$1]}" waited=0
  if [ "${DRY_RUN}" -eq 1 ]; then
    log "DRY-RUN: waiting for ${NODES[$index]} readiness at ${endpoint}/health/ready"
    return 0
  fi
  while [ "${waited}" -lt "${SERVICE_TIMEOUT}" ]; do
    if curl -fsS --connect-timeout 5 --max-time 10 "${endpoint}/health/ready" >/dev/null 2>&1; then
      log "${NODES[$index]}: ready at ${endpoint}"
      return 0
    fi
    sleep 5
    waited=$((waited + 5))
  done
  diagnose_node_start_failure "${NODES[$index]}"
  die "${NODES[$index]}: timed out waiting for ${endpoint}/health/ready (${SERVICE_TIMEOUT}s)"
}

assert_node_not_ready() {
  local index="$1" endpoint="${NODE_ENDPOINTS[$1]}" code
  if [ "${DRY_RUN}" -eq 1 ]; then
    log "DRY-RUN: asserting ${NODES[$index]} is not ready at ${endpoint}/health/ready"
    return 0
  fi
  code="$(curl -sS --connect-timeout 2 --max-time 5 -o /dev/null -w '%{http_code}' \
    "${endpoint}/health/ready" 2>/dev/null)" || code="000"
  case "${code}" in
    2??) die "${NODES[$index]} unexpectedly reports ready at ${endpoint} during this topology stage" ;;
    *) log "${NODES[$index]}: intentionally inactive (ready probe HTTP ${code})" ;;
  esac
}

# A topology stage is usable only after every intended member is directly
# ready and every future member is still unavailable. This prevents a shared
# proxy from hiding stale processes or routing to nodes the test has not yet
# activated.
verify_stage_readiness() {
  local active_count="$1" i
  [ "${active_count}" -le "${#NODES[@]}" ] || die "invalid active node count: ${active_count}"
  for ((i=0; i<active_count; i++)); do
    wait_node_ready "${i}"
  done
  for ((i=active_count; i<${#NODES[@]}; i++)); do
    assert_node_not_ready "${i}"
  done
}

configure_proxy_stage() {
  local active_count="$1"
  [ -n "${PROXY_STAGE_HOOK}" ] || return 0
  local -a active_endpoints=("${NODE_ENDPOINTS[@]:0:active_count}")
  if [ "${DRY_RUN}" -eq 1 ]; then
    log "DRY-RUN: ${PROXY_STAGE_HOOK} apply ${active_count} ${active_endpoints[*]}"
    return 0
  fi
  log "configuring the dedicated proxy for ${active_count} active node(s): ${active_endpoints[*]}"
  "${PROXY_STAGE_HOOK}" apply "${active_count}" "${active_endpoints[@]}"
}

record_endpoint_anomaly() {
  local file="$1" message="$2"
  printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${message}" >> "${file}"
}

log_storageinfo_failure() {
  local label="$1" endpoint="$2" attempt="$3" code="$4" timing="$5" body="$6"
  printf '\033[1;31m[ERROR]\033[0m %s %s storageinfo attempt %s failed at %s (HTTP %s; %s)\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${label}" "${attempt}" "${endpoint}" "${code}" "${timing}" >&2
  printf '%s\n' "${body}" >&2
}

log_storageinfo_success() {
  local label="$1" endpoint="$2" attempt="$3" code="$4" timing="$5" body="$6"
  printf '\033[1;36m[PROBE]\033[0m %s %s storageinfo attempt %s succeeded at %s (HTTP %s; %s)\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${label}" "${attempt}" "${endpoint}" "${code}" "${timing}" >&2
  printf '%s\n' "${body}" >&2
}

# Print a successful storageinfo response on stdout. Failures are recorded in
# a sticky file before bounded retries so a later 200 cannot turn the run into
# a clean pass.
storageinfo_with_retry() {
  local kind="$1" endpoint request_fn code_fn timing_fn anomaly_file label
  local attempt=1 body code timing
  case "${kind}" in
    admin)
      endpoint="${ADMIN_ENDPOINT}"
      request_fn=admin_api
      code_fn=admin_api_code
      timing_fn=admin_api_timing
      anomaly_file="${ADMIN_ANOMALY_FILE}"
      label="direct admin"
      ;;
    proxy)
      endpoint="${PROXY_ENDPOINT}"
      request_fn=proxy_api
      code_fn=proxy_api_code
      timing_fn=proxy_api_timing
      anomaly_file="${PROXY_ANOMALY_FILE}"
      label="proxy"
      ;;
    *) die "unknown storageinfo probe kind: ${kind}" ;;
  esac

  while [ "${attempt}" -le "${STORAGEINFO_PROBE_RETRIES}" ]; do
    body="$(${request_fn} GET /rustfs/admin/v3/storageinfo "")"
    code="$(${code_fn})"
    timing="$(${timing_fn})"
    if [ "${code}" = "200" ]; then
      log_storageinfo_success "${label}" "${endpoint}" \
        "${attempt}/${STORAGEINFO_PROBE_RETRIES}" "${code}" "${timing}" "${body}"
      printf '%s' "${body}"
      return 0
    fi
    log_storageinfo_failure "${label}" "${endpoint}" "${attempt}/${STORAGEINFO_PROBE_RETRIES}" \
      "${code}" "${timing}" "${body}"
    record_endpoint_anomaly "${anomaly_file}" \
      "${label} storageinfo ${endpoint} HTTP ${code} ${timing}"
    case "${code}" in
      000|502|503|504) ;;
      *) return 1 ;;
    esac
    if [ "${attempt}" -lt "${STORAGEINFO_PROBE_RETRIES}" ]; then
      sleep "${STORAGEINFO_PROBE_RETRY_DELAY}"
    fi
    attempt=$((attempt + 1))
  done
  return 1
}

probe_proxy_storageinfo() {
  local body
  [ -n "${PROXY_ENDPOINT}" ] || return 0
  if ! body="$(storageinfo_with_retry proxy)"; then
    warn "proxy storageinfo remained unavailable; continuing the direct pool flow to preserve diagnostics" >&2
    return 0
  fi
  if ! printf '%s' "${body}" | jq -e '(.info.disks // .disks // []) | length' >/dev/null 2>&1; then
    printf '\033[1;31m[ERROR]\033[0m proxy storageinfo returned HTTP 200 with an unexpected body:\n%s\n' "${body}" >&2
    record_endpoint_anomaly "${PROXY_ANOMALY_FILE}" \
      "proxy storageinfo ${PROXY_ENDPOINT} returned HTTP 200 with invalid JSON"
  fi
}

assert_no_endpoint_anomalies() {
  local failed=0
  if [ -s "${ADMIN_ANOMALY_FILE}" ]; then
    printf '%s\n' "--- recovered or persistent direct admin anomalies ---" >&2
    cat "${ADMIN_ANOMALY_FILE}" >&2
    failed=1
  fi
  if [ -s "${PROXY_ANOMALY_FILE}" ]; then
    printf '%s\n' "--- recovered or persistent proxy anomalies ---" >&2
    cat "${PROXY_ANOMALY_FILE}" >&2
    failed=1
  fi
  [ "${failed}" -eq 0 ] \
    || die "endpoint anomalies occurred; retries preserved diagnostics but do not qualify as a clean pass"
}

# Storage sampling while a writer is active must be bounded: no long proxy
# probe or retry loop can delay the capacity stop decision.
storage_capacity_sample() {
  local body sample_time
  if [ "${DRY_RUN}" -eq 1 ]; then
    log "DRY-RUN: GET ${ADMIN_ENDPOINT}/rustfs/admin/v3/storageinfo (storage usage)"
    printf '{"usage_percent":0}\n'
    return 0
  fi
  sample_time="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '\033[1;36m[PROBE]\033[0m %s storageinfo sample direct=%s proxy=%s\n' \
    "${sample_time}" "${ADMIN_ENDPOINT}" "${PROXY_ENDPOINT:-disabled}" >&2
  body="$(API_REQUEST_TIMEOUT="${CAPACITY_SAMPLE_TIMEOUT}" STORAGEINFO_PROBE_RETRIES=1 storageinfo_with_retry admin)" \
    || return 1
  printf '%s' "${body}" | python3 "${POOL_SCRIPT_DIR}/scripts/storage_capacity.py" sample
}

storage_usage_percent() {
  storage_capacity_sample | jq -r '.usage_percent'
}

assess_capacity() {
  local sample="$1" threshold="$2" assessment
  assessment="$(printf '%s' "${sample}" | python3 "${POOL_SCRIPT_DIR}/scripts/storage_capacity.py" assess \
    --previous "${CAPACITY_PREVIOUS_SAMPLE}" --threshold "${threshold}" \
    --max-disk-percent "${CAPACITY_MAX_DISK_PERCENT}" --min-free-bytes "${CAPACITY_MIN_FREE_BYTES}" \
    --object-size "${WARP_OBJ_SIZE}" --concurrent "${WARP_CONCURRENT}" \
    --poll-seconds "${CAPACITY_POLL_INTERVAL}" --stop-seconds "$((WARP_STOP_GRACE + 3))" \
    --sample-timeout "${CAPACITY_SAMPLE_TIMEOUT}")" || return 1
  [ -z "${CAPACITY_LOG_FILE}" ] || printf '%s\n' "${assessment}" >> "${CAPACITY_LOG_FILE}"
  printf '%s' "${assessment}"
}

check_capacity_before_write() {
  local assessment
  CAPACITY_PREVIOUS_SAMPLE="$(storage_capacity_sample)" || return 1
  assessment="$(assess_capacity "${CAPACITY_PREVIOUS_SAMPLE}" "${STORAGE_THRESHOLD}")" || return 1
  if [ "$(printf '%s' "${assessment}" | jq -r '.action')" = capacity_guard ]; then
    warn "[ENVIRONMENT-CAPACITY] refusing to start warp: ${assessment}"
    return 4
  fi
}

# Poll storage usage until it reaches the threshold
monitor_storage() {
  local threshold="${1:-${STORAGE_THRESHOLD}}" warp_pid="${2:-}" sample assessment action usage
  log "monitoring storage usage until ${threshold}% (every ${CAPACITY_POLL_INTERVAL}s, with per-disk reserves)"
  while :; do
    sample="$(storage_capacity_sample)" || return 1
    assessment="$(assess_capacity "${sample}" "${threshold}")" || return 1
    CAPACITY_PREVIOUS_SAMPLE="${sample}"
    usage="$(printf '%s' "${assessment}" | jq -r '.usage_percent')"
    action="$(printf '%s' "${assessment}" | jq -r '.action')"
    log "capacity sample: ${assessment}"
    if [ "${action}" = capacity_guard ]; then
      [ "$(printf '%s' "${assessment}" | jq -r '.emergency')" != true ] || CAPACITY_EMERGENCY=1
      warn "[ENVIRONMENT-CAPACITY] stopping before a disk exhausts its reserved space"
      return 4
    fi
    [ "${action}" != target_reached ] || break
    if [ -n "${warp_pid}" ] && ! kill -0 "${warp_pid}" 2>/dev/null; then
      warn "warp finished at ${usage}%, below the required storage threshold of ${threshold}%"
      return 3
    fi
    sleep "${CAPACITY_POLL_INTERVAL}"
  done
  log "storage usage reached ${usage}%, stopping writes"
}

warp_log_has_transport_failure() {
  local warp_log="$1"
  grep -Eiq "${WARP_TRANSPORT_FAILURE_PATTERN}" "${warp_log}"
}

report_warp_errors() {
  local warp_log="$1" slowdown_count
  [ -r "${warp_log}" ] || die "warp log is unavailable: ${warp_log}"
  slowdown_count="$(grep -Eic 'SlowDown|foreground write concurrency limit reached' "${warp_log}" || true)"
  if [ "${slowdown_count}" -gt 0 ]; then
    log "warp recorded ${slowdown_count} admission SlowDown response(s); capacity tuning remains tracked separately"
  fi
  if warp_log_has_transport_failure "${warp_log}"; then
    printf '\033[1;31m[ERROR]\033[0m warp encountered forbidden proxy/transport failures:\n' >&2
    grep -Ein "${WARP_TRANSPORT_FAILURE_PATTERN}" "${warp_log}" | head -n 50 >&2 || true
    return 1
  fi
  return 0
}

# Verify the expected number of pools via the admin API (JSON + jq assertions)
verify_pools() {
  local expected="$1"
  local body code count nonactive
  log "verifying pools via admin API (expect exactly ${expected} active): GET ${ADMIN_ENDPOINT}/rustfs/admin/v3/pools/list"
  if [ "${DRY_RUN}" -eq 1 ]; then return 0; fi
  body="$(admin_api GET /rustfs/admin/v3/pools/list "")"
  code="$(admin_api_code)"
  if [ "${code}" != "200" ]; then
    printf '\033[1;31m[ERROR]\033[0m pools/list returned HTTP %s\n' "${code}" >&2
    printf '%s\n' "${body}" >&2
    die "pools/list failed"
  fi
  if ! count="$(printf '%s' "${body}" | jq -e 'length' 2>/dev/null)"; then
    printf '\033[1;31m[ERROR]\033[0m pools/list returned an unexpected (non-JSON) body:\n%s\n' "${body}" >&2
    die "pools/list response could not be parsed as JSON"
  fi
  nonactive="$(printf '%s' "${body}" | jq '[.[] | select(.status != "active")] | length')"
  if [ "${count}" -ne "${expected}" ] || [ "${nonactive}" -ne 0 ]; then
    printf '\033[1;31m[ERROR]\033[0m pool assertion failed: expected exactly %s active pools, got %s (non-active: %s)\n' \
      "${expected}" "${count}" "${nonactive}" >&2
    printf '%s\n' "--- pool detail ---" >&2
    printf '%s' "${body}" | jq -r '.[] | "  pool id=\(.id) status=\(.status) decommission=\(.decommissionStatus) rebalance=\(.rebalanceStatus) used=\(.usedSize)/\(.totalSize) cmdline=\(.cmdline)"' >&2
    printf '%s\n' "--- full JSON ---" >&2
    printf '%s\n' "${body}" >&2
    die "pool verification failed"
  fi
  log "pools OK: ${count} pools, all active"
  printf '%s' "${body}" | jq -r '.[] | "  pool id=\(.id) status=\(.status) decommission=\(.decommissionStatus) rebalance=\(.rebalanceStatus)"'
  probe_proxy_storageinfo
}

# Print a detailed rebalance failure report (never includes credentials)
print_rebalance_failure() {
  local body="$1" reason="$2"
  printf '\033[1;31m[ERROR]\033[0m %s\n' "${reason}" >&2
  printf '%s\n' "--- rebalance summary ---" >&2
  printf '%s' "${body}" | jq -r '
    "  rebalance id=\(.id) stoppedAt=\(.stoppedAt // "null")",
    "  stopPropagation: pendingTerminalReload=\(.stopPropagation.pendingTerminalReload // false) failedPeers=[\(.stopPropagation.failedPeers // [] | join(", "))]",
    (.pools[] |
      "  pool id=\(.id) status=\(.status) stopping=\(.stopping) used=\(.used) lastError=\(.lastError // "null")"
      + (if .progress != null then
          " progress: objects=\(.progress.objects) bytes=\(.progress.bytes) remainingBuckets=\(.progress.remainingBuckets) bucket=\(.progress.bucket) object=\(.progress.object) elapsed=\(.progress.elapsed)s eta=\(.progress.eta)s"
        else " progress: null" end))' >&2
  printf '%s\n' "--- full JSON ---" >&2
  printf '%s\n' "${body}" >&2
}

# Wait for rebalance to complete (all pools must finish, not just one)
wait_rebalance() {
  local waited=0 body code active failed completed total last_error remaining
  log "waiting for rebalance to complete via admin API (timeout ${REBALANCE_TIMEOUT}s)..."
  while [ "${waited}" -lt "${REBALANCE_TIMEOUT}" ]; do
    if [ "${DRY_RUN}" -eq 1 ]; then
      log "DRY-RUN: waiting for rebalance to complete"
      return 0
    fi
    body="$(admin_api GET /rustfs/admin/v3/rebalance/status "")"
    code="$(admin_api_code)"
    if [ "${code}" != "200" ]; then
      # 404 means rebalance metadata has not been persisted yet (e.g. right
      # after start); keep polling. 000 is a transport error; also retry.
      if [ "${code}" = "404" ] || [ "${code}" = "000" ]; then
        sleep "${POLL_INTERVAL}"
        waited=$((waited + POLL_INTERVAL))
        continue
      fi
      printf '\033[1;31m[ERROR]\033[0m rebalance/status returned HTTP %s\n' "${code}" >&2
      printf '%s\n' "${body}" >&2
      die "rebalance/status failed"
    fi
    failed="$(printf '%s' "${body}" | jq '[.pools[] | select(.status == "Failed" or .status == "Stopped")] | length')"
    last_error="$(printf '%s' "${body}" | jq '[.pools[] | select(.lastError != null)] | length')"
    active="$(printf '%s' "${body}" | jq '[.pools[] | select(.status == "Started")] | length')"
    completed="$(printf '%s' "${body}" | jq '[.pools[] | select(.status == "Completed")] | length')"
    total="$(printf '%s' "${body}" | jq '.pools | length')"
    remaining="$(printf '%s' "${body}" | jq '[.pools[] | select(.progress != null) | .progress.remainingBuckets] | add // 0')"
    log "rebalance: completed=${completed}/${total} active=${active} remainingBuckets=${remaining}"
    if [ "${failed}" -gt 0 ] || [ "${last_error}" -gt 0 ]; then
      print_rebalance_failure "${body}" "rebalance entered a failure state (failed=${failed}, lastError=${last_error})"
      die "rebalance failed (see detail above)"
    fi
    if [ "${active}" -eq 0 ] && [ "${completed}" -gt 0 ]; then
      log "rebalance completed: ${completed}/${total} pools completed"
      printf '%s' "${body}" | jq -r '.pools[] | "  pool id=\(.id) status=\(.status) stopping=\(.stopping) used=\(.used)"'
      return 0
    fi
    sleep "${POLL_INTERVAL}"
    waited=$((waited + POLL_INTERVAL))
  done
  body="$(admin_api GET /rustfs/admin/v3/rebalance/status "")"
  print_rebalance_failure "${body}" "timed out waiting for rebalance (${REBALANCE_TIMEOUT}s)"
  die "timed out waiting for rebalance (${REBALANCE_TIMEOUT}s)"
}

# Start rebalance via the admin API. Nightly builds gate rebalance activation
# on a live cross-pool fence fleet capability proof that is re-established
# shortly after a pool joins, so retry a few times before failing.
start_rebalance_with_retry() {
  local attempts="${REBALANCE_START_RETRIES}" delay="${REBALANCE_START_RETRY_DELAY}" attempt=1 body code id
  while :; do
    body="$(admin_api POST /rustfs/admin/v3/rebalance/start "")"
    code="$(admin_api_code)"
    if [ "${code}" = "200" ]; then
      id="$(printf '%s' "${body}" | jq -r '.id // empty')"
      log "rebalance started: id=${id}"
      return 0
    fi
    warn "rebalance start attempt ${attempt}/${attempts} failed (HTTP ${code}): ${body}"
    if [ "${attempt}" -ge "${attempts}" ]; then
      hint_server_issue "${body}" || true
      die "rebalance start failed after ${attempts} attempts (see last error above)"
    fi
    attempt=$((attempt + 1))
    sleep "${delay}"
  done
}

# Print a detailed decommission failure/progress report for one pool
print_decommission_detail() {
  local body="$1" pool_id="$2" label="$3"
  printf '%s\n' "--- decommission detail (pool ${pool_id}) ${label} ---" >&2
  printf '%s' "${body}" | jq -r --argjson id "${pool_id}" '
    .pools[] | select(.id == $id) |
    "  pool id=\(.id) status=\(.status) poolStatus=\(.poolStatus)"
    + (if .decommissionInfo != null then
        " complete=\(.decommissionInfo.complete) failed=\(.decommissionInfo.failed) canceled=\(.decommissionInfo.canceled) queued=\(.decommissionInfo.queued)",
        "  stage=\(.decommissionInfo.stage // "null") bucket=\(.decommissionInfo.bucket // "null") prefix=\(.decommissionInfo.prefix // "null") object=\(.decommissionInfo.object // "null")",
        "  waitingReason=\(.decommissionInfo.waitingReason // "null")",
        "  objectsDecommissioned=\(.decommissionInfo.objectsDecommissioned) objectsDecommissionedFailed=\(.decommissionInfo.objectsDecommissionedFailed)",
        "  bytesDecommissioned=\(.decommissionInfo.bytesDecommissioned) bytesDecommissionedFailed=\(.decommissionInfo.bytesDecommissionedFailed)",
        "  size current=\(.decommissionInfo.currentSize)/\(.decommissionInfo.totalSize)",
        "  queuedBuckets=[\(.decommissionInfo.queuedBuckets | join(", "))]",
        "  decommissionedBuckets=[\(.decommissionInfo.decommissionedBuckets | join(", "))]",
        (if (.decommissionInfo.unresolvedEntries // [] | length) > 0 then
          "  unresolvedEntries=" + ([.decommissionInfo.unresolvedEntries[] | "bucket=" + .bucket + " object=" + .object + " reason=" + .reason] | join("; "))
         else empty end)
      else "  decommissionInfo=null (no decommission state recorded)" end)' >&2
  printf '%s\n' "--- full JSON ---" >&2
  printf '%s\n' "${body}" >&2
}

# Wait for a pool decommission to complete
wait_decommission() {
  local pool_id="$1" waited=0 body code
  local complete failed canceled queued objects_failed bytes_failed remaining done_count
  log "waiting for pool ${pool_id} decommission to complete via admin API (timeout ${DECOMMISSION_TIMEOUT}s)..."
  while [ "${waited}" -lt "${DECOMMISSION_TIMEOUT}" ]; do
    if [ "${DRY_RUN}" -eq 1 ]; then
      log "DRY-RUN: waiting for decommission to complete"
      return 0
    fi
    body="$(admin_api GET /rustfs/admin/v3/decommission/status "")"
    code="$(admin_api_code)"
    if [ "${code}" != "200" ]; then
      printf '\033[1;31m[ERROR]\033[0m decommission/status returned HTTP %s\n' "${code}" >&2
      printf '%s\n' "${body}" >&2
      die "decommission/status failed"
    fi
    if ! printf '%s' "${body}" | jq -e --argjson id "${pool_id}" '.pools[] | select(.id == $id)' >/dev/null 2>&1; then
      print_decommission_detail "${body}" "${pool_id}" "pool missing"
      die "pool ${pool_id} not found in decommission status"
    fi
    complete="$(printf '%s' "${body}" | jq -r --argjson id "${pool_id}" '.pools[] | select(.id == $id) | .decommissionInfo.complete // false')"
    failed="$(printf '%s' "${body}" | jq -r --argjson id "${pool_id}" '.pools[] | select(.id == $id) | .decommissionInfo.failed // false')"
    canceled="$(printf '%s' "${body}" | jq -r --argjson id "${pool_id}" '.pools[] | select(.id == $id) | .decommissionInfo.canceled // false')"
    queued="$(printf '%s' "${body}" | jq -r --argjson id "${pool_id}" '.pools[] | select(.id == $id) | .decommissionInfo.queued // false')"
    objects_failed="$(printf '%s' "${body}" | jq -r --argjson id "${pool_id}" '.pools[] | select(.id == $id) | .decommissionInfo.objectsDecommissionedFailed // 0')"
    bytes_failed="$(printf '%s' "${body}" | jq -r --argjson id "${pool_id}" '.pools[] | select(.id == $id) | .decommissionInfo.bytesDecommissionedFailed // 0')"
    remaining="$(printf '%s' "${body}" | jq -r --argjson id "${pool_id}" '.pools[] | select(.id == $id) | (.decommissionInfo.queuedBuckets // [] | length)')"
    done_count="$(printf '%s' "${body}" | jq -r --argjson id "${pool_id}" '.pools[] | select(.id == $id) | (.decommissionInfo.decommissionedBuckets // [] | length)')"
    if [ "${failed}" = "true" ] || [ "${canceled}" = "true" ] \
      || [ "${objects_failed}" -gt 0 ] || [ "${bytes_failed}" -gt 0 ]; then
      print_decommission_detail "${body}" "${pool_id}" "FAILED"
      warn "pool ${pool_id} decommission failed/canceled (objects_failed=${objects_failed}, bytes_failed=${bytes_failed}); see detail above"
      return 1
    fi
    if [ "${complete}" = "true" ]; then
      log "pool ${pool_id} decommission completed"
      printf '%s' "${body}" | jq -r --argjson id "${pool_id}" '.pools[] | select(.id == $id) | "  pool id=\(.id) status=\(.status) complete=\(.decommissionInfo.complete) objects=\(.decommissionInfo.objectsDecommissioned) bytes=\(.decommissionInfo.bytesDecommissioned) waitingReason=\(.decommissionInfo.waitingReason // "null")"'
      return 0
    fi
    log "pool ${pool_id} decommission in progress: doneBuckets=${done_count} queuedBuckets=${remaining} objects_failed=${objects_failed} queued=${queued}"
    sleep "${POLL_INTERVAL}"
    waited=$((waited + POLL_INTERVAL))
  done
  body="$(admin_api GET /rustfs/admin/v3/decommission/status "")"
  print_decommission_detail "${body}" "${pool_id}" "TIMED OUT"
  die "timed out waiting for pool ${pool_id} decommission (${DECOMMISSION_TIMEOUT}s)"
}

# Preflight checks before running the workflow
preflight() {
  log "preflight checks"
  need_cmd ssh "SSH client"
  need_cmd curl "HTTP client"
  need_cmd jq "JSON processor"
  need_cmd openssl "OpenSSL (SigV4 signing)"
  local url
  url="$(resolve_package_url)"
  log "package URL: ${url}"
  if [ "${DRY_RUN}" -eq 0 ]; then
    curl -fsSI --max-time 20 "${url}" >/dev/null || die "package URL not reachable: ${url}"
    for node in "${NODES[@]}"; do
      ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" "hostname" >/dev/null \
        || die "cannot SSH to ${node}"
      log "${node}: SSH OK"
    done
    log "direct admin API connectivity: GET ${ADMIN_ENDPOINT}/rustfs/admin/v3/pools/list"
    local body code
    body="$(admin_api GET /rustfs/admin/v3/pools/list "")"
    code="$(admin_api_code)"
    if [ "${code}" != "200" ]; then
      # In the automated workflow the cluster is stopped before preflight
      # (reset), so an unreachable admin API is expected there; the test
      # starts the cluster and verifies the API in step 3. Only fail hard
      # when the service is actually running but the API is broken.
      local service_state
      service_state="$(ssh "${SSH_OPTS[@]}" "${SSH_USER}@${NODES[0]}" \
        "systemctl is-active ${RUSTFS_SERVICE} 2>/dev/null || true")"
      if [ "${service_state}" = "active" ]; then
        printf '\033[1;31m[ERROR]\033[0m admin API check failed (HTTP %s) while ${RUSTFS_SERVICE} is active on %s\n' \
          "${code}" "${NODES[0]}" >&2
        printf '%s\n' "${body}" >&2
        die "cannot reach the admin API at ${ADMIN_ENDPOINT} with the configured credentials"
      fi
      printf '\033[1;33m[WARN]\033[0m admin API not reachable (HTTP %s) — ${RUSTFS_SERVICE} is not active on %s; the test will start the cluster and verify the API in step 3\n' \
        "${code}" "${NODES[0]}" >&2
      printf '%s\n' "${body}" >&2
    else
      log "admin API OK ($(printf '%s' "${body}" | jq 'length') pool(s) listed)"
    fi
    # Check that each node resolves the rustfs-node* hostnames used by the volumes
    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${NODES[0]}" \
      "grep -q rustfs-node /etc/hosts" || warn "rustfs-node* hostnames not found in /etc/hosts on ${NODES[0]}"
    log "node disk space (/data):"
    for node in "${NODES[@]}"; do
      ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" \
        "df -h /data | tail -1 | awk '{print \"  ${node}: \" \$2 \" total, \" \$4 \" avail\"}'" || true
    done
  fi
  if [ "${WITH_WARP}" -eq 1 ]; then
    need_cmd warp "warp benchmark tool"
    need_cmd python3 "capacity monitor"
  fi
  log "preflight OK"
}

# Reset the test environment: purge the rustfs package (if installed) and
# recreate the data directories on all nodes. Intended for CI so every run
# starts from a clean slate. Destructive!
step0_reset() {
  log "reset: purge rustfs package and recreate data dirs on all nodes"
  confirm "This DESTROYS the RustFS install and ALL data on ${NODES[*]} (irreversible). Continue?"
  for node in "${NODES[@]}"; do
    {
      printf 'set -euo pipefail\n'
      printf 'SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"\n'
      # Stop the service if it is still running, then purge the package
      # (skipped when rustfs is not installed).
      printf '${SUDO} systemctl stop %s 2>/dev/null || true\n' "${RUSTFS_SERVICE}"
      printf 'if ${SUDO} dpkg -l %s 2>/dev/null | grep -q "^ii"; then\n' "${RUSTFS_PACKAGE_NAME}"
      printf '  ${SUDO} dpkg -P %s\n' "${RUSTFS_PACKAGE_NAME}"
      printf '  echo "purged %s"\n' "${RUSTFS_PACKAGE_NAME}"
      printf 'else\n'
      printf '  echo "%s not installed, skip purge"\n' "${RUSTFS_PACKAGE_NAME}"
      printf 'fi\n'
      # Ensure the service user exists (created by the package postinst on
      # install; a purge keeps it, but a never-installed node needs it for chown).
      printf 'id -u %s >/dev/null 2>&1 || ${SUDO} useradd -r -s /bin/false -d /opt/%s %s\n' \
        "${RUSTFS_USER}" "${RUSTFS_USER}" "${RUSTFS_USER}"
      # Recreate the volume directories with the service user as owner.
      # Clean the volume CONTENTS, never the volume root itself: on the
      # shared fleet /data/rustfs{1..4} are mount points, and rm -rf on a
      # mount point fails with EBUSY, which aborts this whole remote script
      # under set -e (the validation flow calls step0_reset as its
      # physical-cleanup hook and turns that failure into INFRA_ERROR).
      # Every other suite already cleans mnmd the same way.
      printf 'for i in 1 2 3 4; do\n'
      printf '  ${SUDO} rm -rf /data/rustfs${i}/mnmd\n'
      printf '  ${SUDO} mkdir -p /data/rustfs${i}/mnmd\n'
      printf '  ${SUDO} chown -R %s:%s /data/rustfs${i}/mnmd\n' "${RUSTFS_USER}" "${RUSTFS_USER}"
      printf 'done\n'
    } | run_remote "${node}"
  done
  log "reset complete"
}

# ==================== Steps ====================

step1_download() {
  log "step 1: download the package on all nodes"
  local script url
  url="$(resolve_package_url)"
  script="$(cat <<EOF
set -euo pipefail
SUDO=""; [ "\$(id -u)" -ne 0 ] && SUDO="sudo -n"
if [ -f "${PACKAGES_DIR}/${PACKAGE_FILE}" ] && [ "${SKIP_DOWNLOAD}" -eq 1 ]; then
  echo "already exists: ${PACKAGES_DIR}/${PACKAGE_FILE}, skipping download"
else
  echo "downloading ${url} ..."
  curl -fSL --retry 3 -o "/tmp/${PACKAGE_FILE}" "${url}"
  \${SUDO} mkdir -p "${PACKAGES_DIR}"
  \${SUDO} install -m 0644 "/tmp/${PACKAGE_FILE}" "${PACKAGES_DIR}/${PACKAGE_FILE}"
  \${SUDO} rm -f "/tmp/${PACKAGE_FILE}"
fi
if [ -n "${PACKAGE_SHA256}" ]; then
  echo "${PACKAGE_SHA256}  ${PACKAGES_DIR}/${PACKAGE_FILE}" | sha256sum -c - || { echo "checksum verification failed"; exit 1; }
fi
ls -lh "${PACKAGES_DIR}/${PACKAGE_FILE}"
EOF
)"
  printf '%s\n' "${script}" | run_remote_all
}

step2_install() {
  log "step 2: install the RustFS service on all nodes"
  confirm "About to run dpkg -i ${PACKAGE_FILE} on all nodes. Continue?"
  local script
  script="$(
    printf 'PACKAGE_SHA256=%q\n' "${PACKAGE_SHA256}"
    cat <<'EOF'
set -euo pipefail
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"
if [ -n "${PACKAGE_SHA256}" ]; then
  [[ "${PACKAGE_SHA256}" =~ ^[a-fA-F0-9]{64}$ ]] || { echo "invalid package SHA-256"; exit 1; }
  printf '%s  %s\n' "${PACKAGE_SHA256}" /home/rustfs/packages/rustfs.deb | sha256sum -c - || { echo "checksum verification failed"; exit 1; }
fi
${SUDO} dpkg -i --force-confold /home/rustfs/packages/rustfs.deb
${SUDO} systemctl daemon-reload
echo "--- installed package ---"
dpkg -l rustfs | tail -n 1
EOF
)"
  printf '%s\n' "${script}" | run_remote_all
}

step3_start_first_pool() {
  log "step 3: start the first pool on ${NODES[0]}"
  write_rustfs_config "${NODES[0]}" "${VOLUMES_1}"
  ensure_volume_dirs "${NODES[0]}" "${VOLUMES_1}"
  service_action start "${NODES[0]}"
  wait_service_active "${NODES[0]}"
  verify_stage_readiness 1
  configure_proxy_stage 1
  log "checking service status: systemctl status ${RUSTFS_SERVICE}"
  if [ "${DRY_RUN}" -eq 0 ]; then
    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${NODES[0]}" \
      "systemctl status ${RUSTFS_SERVICE} --no-pager | head -n 15" || true
  fi
  verify_pools 1
}

step4_write_data() {
  log "step 4: write data and monitor storage usage"
  verify_stage_readiness 1
  configure_proxy_stage 1
  verify_pools 1
  if [ "${WITH_WARP}" -eq 1 ]; then
    need_cmd warp "warp benchmark tool"
    need_cmd python3 "capacity monitor"
    confirm "About to run up to ${WARP_ROUNDS} warp write round(s) against bucket=${WARP_BUCKET} and monitor usage up to ${STORAGE_THRESHOLD}%. Continue?"
    if [ "${DRY_RUN}" -eq 1 ]; then
      log "DRY-RUN: warp put --host $(endpoint_authority "${WARP_ENDPOINT}") --bucket ${WARP_BUCKET} --concurrent ${WARP_CONCURRENT} ... (background)"
      log "DRY-RUN: allowing ${WARP_ROUNDS} round(s) to reach ${STORAGE_THRESHOLD}%"
      return 0
    fi
    local warp_log warp_pid round monitor_rc target_reached=0 warp_stop_waited
    warp_log="${WARP_LOG_FILE:-$(mktemp "${TMPDIR:-/tmp}/rustfs-warp.XXXXXX.log")}"
    : >"${warp_log}"
    CAPACITY_LOG_FILE="${warp_log}.capacity.jsonl"
    probe_proxy_storageinfo
    for ((round=1; round<=WARP_ROUNDS; round++)); do
      CAPACITY_EMERGENCY=0
      check_capacity_before_write || die "[ENVIRONMENT-CAPACITY] capacity admission failed; see ${CAPACITY_LOG_FILE}"
      log "starting warp round ${round}/${WARP_ROUNDS} against ${WARP_ENDPOINT} (background), log: ${warp_log}"
      warp put --host "$(endpoint_authority "${WARP_ENDPOINT}")" \
        --bucket "${WARP_BUCKET}" \
        --access-key "${ACCESS_KEY}" \
        --secret-key "${SECRET_KEY}" \
        --obj.size "${WARP_OBJ_SIZE}" \
        --concurrent "${WARP_CONCURRENT}" \
        --noprefix --duration "${WARP_DURATION}" --noclear >>"${warp_log}" 2>&1 &
      warp_pid=$!
      ACTIVE_WARP_PID="${warp_pid}"
      log "warp PID=${warp_pid}"
      if monitor_storage "${STORAGE_THRESHOLD}" "${warp_pid}"; then
        target_reached=1
      else
        monitor_rc=$?
      fi
      # Graceful stop first (SIGINT lets warp finish/abort in-flight multipart
      # uploads), then SIGTERM/KILL as fallback; see rustfs/backlog#2063.
      if [ "${CAPACITY_EMERGENCY}" -eq 1 ] || [ "${monitor_rc:-0}" -eq 1 ]; then
        kill -TERM "${warp_pid}" 2>/dev/null || true
      else
        kill -INT "${warp_pid}" 2>/dev/null || true
      fi
      warp_stop_waited=0
      while kill -0 "${warp_pid}" 2>/dev/null && [ "${warp_stop_waited}" -lt "${WARP_STOP_GRACE}" ]; do
        sleep 1
        warp_stop_waited=$((warp_stop_waited + 1))
      done
      if kill -0 "${warp_pid}" 2>/dev/null; then
        warn "warp did not exit after SIGINT; sending SIGTERM"
        kill -TERM "${warp_pid}" 2>/dev/null || true
        warp_stop_waited=0
        while kill -0 "${warp_pid}" 2>/dev/null && [ "${warp_stop_waited}" -lt 3 ]; do
          sleep 1
          warp_stop_waited=$((warp_stop_waited + 1))
        done
      fi
      if kill -0 "${warp_pid}" 2>/dev/null; then
        warn "warp still running; sending SIGKILL"
        kill -KILL "${warp_pid}" 2>/dev/null || true
      fi
      wait "${warp_pid}" 2>/dev/null || true
      ACTIVE_WARP_PID=""
      log "warp round ${round} stopped"
      abort_stale_multipart_uploads "${WARP_BUCKET}"
      report_warp_errors "${warp_log}" \
        || die "warp observed a service or transport failure; see ${warp_log}"
      probe_proxy_storageinfo
      [ "${monitor_rc:-0}" -ne 4 ] \
        || die "[ENVIRONMENT-CAPACITY] workload stopped for disk safety; target was not certified (see ${CAPACITY_LOG_FILE})"
      [ "${target_reached}" -eq 1 ] && break
      [ "${monitor_rc:-0}" -eq 3 ] \
        || die "warp monitor failed unexpectedly (status=${monitor_rc:-unknown})"
      [ "${round}" -lt "${WARP_ROUNDS}" ] \
        || die "warp exhausted ${WARP_ROUNDS} round(s) below the required storage threshold of ${STORAGE_THRESHOLD}%"
      log "storage threshold not reached; continuing with another warp round"
    done
    [ "${target_reached}" -eq 1 ] \
      || die "warp did not reach the required storage threshold of ${STORAGE_THRESHOLD}%"
  else
    cat <<NOTE
Write data manually (or re-run with --with-warp to automate):

  warp put --host "$(endpoint_authority "${WARP_ENDPOINT}")" --bucket "test-10mb" \
    --access-key "rustfs@test" --secret-key "rustfs@test" \
    --obj.size "100MiB" --concurrent ${WARP_CONCURRENT} --noprefix --duration 5m --noclear

While writing, monitor storage usage:
  GET ${ADMIN_ENDPOINT}/rustfs/admin/v3/storageinfo  (SigV4-signed)
  e.g. Storage: 30.88 GiB / 1.56 TiB (1%)

Stop writing once usage reaches 80%-85%, then continue.
NOTE
    confirm "Data has been written and usage reached 80%-85%? Continue?"
  fi
  seed_pool_probe_objects
}

node_service_main_pid() {
  local node="$1"
  if [ "${DRY_RUN}" -eq 1 ]; then
    printf '0'
    return 0
  fi
  ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" \
    "systemctl show -p MainPID --value ${RUSTFS_SERVICE}" 2>/dev/null | tr -d '[:space:]'
}

abort_pool_maintenance_safe() {
  [ "${DRY_RUN}" -eq 0 ] || return 0
  local body
  body="$(admin_api POST /rustfs/admin/v3/pools/maintenance/exit "" '{"apply":false}')" || true
  log "maintenance abort response (HTTP $(admin_api_code)): ${body}"
}

hot_reload_transition() {
  # $1: mode (expand|decommission), $2: target volumes spec, $3: expected pool count,
  # $4: space-separated surviving/existing nodes whose MainPID must remain unchanged,
  # $5: space-separated newly joining nodes to start (empty for decommission),
  # $6: space-separated all nodes receiving the updated /etc/default/rustfs file
  local mode="$1" target_volumes="$2" expected_pools="$3"
  local existing_nodes_str="$4" joining_nodes_str="$5" config_nodes_str="$6"
  local existing_nodes=() joining_nodes=() config_nodes=()
  local pid_before=() node pid_after i payload body code

  read -r -a existing_nodes <<<"${existing_nodes_str}"
  if [ -n "${joining_nodes_str}" ]; then
    read -r -a joining_nodes <<<"${joining_nodes_str}"
  fi
  read -r -a config_nodes <<<"${config_nodes_str}"

  log "hot-reload (${mode}): capturing MainPID on surviving node(s): ${existing_nodes[*]}"
  for ((i=0; i<${#existing_nodes[@]}; i++)); do
    pid_before[i]="$(node_service_main_pid "${existing_nodes[i]}")"
    if [ "${DRY_RUN}" -eq 0 ] && { [ -z "${pid_before[i]}" ] || [ "${pid_before[i]}" = "0" ]; }; then
      die "failed to query running MainPID on ${existing_nodes[i]} before hot-reload"
    fi
  done

  payload="$(jq -nc --arg mode "${mode}" --arg cfg "${RUSTFS_CONFIG_FILE}" \
    '{mode:$mode, configFilePath:$cfg, reason:"auto-testing zero-downtime hot-reload"}')"
  log "hot-reload (${mode}): entering maintenance mode"
  body="$(admin_api POST /rustfs/admin/v3/pools/maintenance/enter "" "${payload}")"
  code="$(admin_api_code)"
  [ "${code}" = "200" ] || die "maintenance/enter failed (HTTP ${code}): ${body}"
  if [ "${DRY_RUN}" -eq 0 ]; then
    [ "$(printf '%s' "${body}" | jq -r '.active // false')" = "true" ] \
      || die "maintenance/enter did not activate maintenance mode: ${body}"
    [ "$(printf '%s' "${body}" | jq -r '.configLocked // false')" = "true" ] \
      || die "maintenance/enter did not lock active config in memory: ${body}"
  fi

  for node in "${config_nodes[@]}"; do
    write_rustfs_config "${node}" "${target_volumes}"
    ensure_volume_dirs "${node}" "${target_volumes}"
  done
  if [ "${#joining_nodes[@]}" -gt 0 ]; then
    start_and_wait_nodes "${joining_nodes[@]}"
  fi

  payload="$(jq -nc --arg mode "${mode}" --arg volumesSpec "${target_volumes}" --arg cfg "${RUSTFS_CONFIG_FILE}" \
    '{mode:$mode, volumesSpec:$volumesSpec, configFilePath:$cfg}')"

  log "hot-reload (${mode}): running configuration check"
  body="$(admin_api POST /rustfs/admin/v3/pools/config/check "" "${payload}")"
  code="$(admin_api_code)"
  if [ "${code}" != "200" ] || { [ "${DRY_RUN}" -eq 0 ] && [ "$(printf '%s' "${body}" | jq -r '.valid // false')" != "true" ]; }; then
    abort_pool_maintenance_safe
    die "pools/config/check failed (HTTP ${code}): ${body}"
  fi

  log "hot-reload (${mode}): running live preflight check"
  body="$(admin_api POST /rustfs/admin/v3/pools/preflight "" "${payload}")"
  code="$(admin_api_code)"
  if [ "${code}" != "200" ] || { [ "${DRY_RUN}" -eq 0 ] && [ "$(printf '%s' "${body}" | jq -r '.readyForHotReload // false')" != "true" ]; }; then
    abort_pool_maintenance_safe
    die "pools/preflight failed (HTTP ${code}): ${body}"
  fi

  payload="$(jq -nc --arg mode "${mode}" --arg volumesSpec "${target_volumes}" --arg cfg "${RUSTFS_CONFIG_FILE}" \
    '{apply:true, mode:$mode, volumesSpec:$volumesSpec, configFilePath:$cfg}')"
  log "hot-reload (${mode}): exiting maintenance mode and applying live topology cutover"
  body="$(admin_api POST /rustfs/admin/v3/pools/maintenance/exit "" "${payload}")"
  code="$(admin_api_code)"
  [ "${code}" = "200" ] || die "pools/maintenance/exit failed (HTTP ${code}): ${body}"
  if [ "${DRY_RUN}" -eq 0 ]; then
    [ "$(printf '%s' "${body}" | jq -r '.reloaded // false')" = "true" ] \
      || die "pools/maintenance/exit did not report reloaded=true: ${body}"
    [ "$(printf '%s' "${body}" | jq -r '.zeroDowntime // false')" = "true" ] \
      || die "pools/maintenance/exit did not report zeroDowntime=true: ${body}"
    [ "$(printf '%s' "${body}" | jq -r '.newPoolCount // 0')" = "${expected_pools}" ] \
      || die "pools/maintenance/exit reported unexpected pool count (expected ${expected_pools}): ${body}"
  fi

  for ((i=0; i<${#existing_nodes[@]}; i++)); do
    pid_after="$(node_service_main_pid "${existing_nodes[i]}")"
    if [ "${DRY_RUN}" -eq 0 ] && [ "${pid_after}" != "${pid_before[i]}" ]; then
      die "zero-downtime violation: ${existing_nodes[i]} MainPID changed during hot-reload (${pid_before[i]} -> ${pid_after})"
    fi
  done
  log "hot-reload (${mode}) succeeded with MainPID preserved on all surviving node(s)"
}

step5_expand_pool2() {
  log "step 5: expand to the second pool (${NODES[0]} + ${NODES[1]})"
  if [ "${HOT_RELOAD}" -eq 1 ]; then
    confirm "About to enter expansion maintenance mode and zero-downtime hot-reload ${NODES[0]} + ${NODES[1]}. Continue?"
    hot_reload_transition "expand" "${VOLUMES_2}" 2 "${NODES[0]}" "${NODES[1]}" "${NODES[0]} ${NODES[1]}"
  else
    confirm "About to stop ${NODES[0]} and update its config. Continue?"
    service_action stop "${NODES[0]}"
    write_rustfs_config "${NODES[0]}" "${VOLUMES_2}"
    write_rustfs_config "${NODES[1]}" "${VOLUMES_2}"
    ensure_volume_dirs "${NODES[0]}" "${VOLUMES_2}"
    ensure_volume_dirs "${NODES[1]}" "${VOLUMES_2}"
    start_and_wait_nodes "${NODES[0]}" "${NODES[1]}"
  fi
  verify_stage_readiness 2
  configure_proxy_stage 2
  verify_pools 2
  verify_pool_data_integrity "step5-expand-pool2"
}

step6_rebalance() {
  log "step 6: start data rebalance (admin API)"
  confirm "About to start rebalance (POST ${ADMIN_ENDPOINT}/rustfs/admin/v3/rebalance/start). Continue?"
  if [ "${DRY_RUN}" -eq 0 ]; then
    start_rebalance_with_retry
  fi
  wait_rebalance
  verify_pool_data_integrity "step6-rebalance"
}

step7_expand_pool3() {
  local pool_count=3 volumes="${VOLUMES_3}" stop_nodes=("${NODES[0]}" "${NODES[1]}") joining_nodes=("${NODES[2]}")
  if [ "${#NODES[@]}" -ge 4 ]; then
    # 4x4 topology: the third expansion brings in node 4 as pool 4
    pool_count=4
    volumes="${VOLUMES_4}"
    stop_nodes=("${NODES[0]}" "${NODES[1]}" "${NODES[2]}")
    joining_nodes=("${NODES[2]}" "${NODES[3]}")
  fi
  log "step 7: expand to ${pool_count} pool(s) (all nodes)"
  if [ "${HOT_RELOAD}" -eq 1 ]; then
    confirm "About to enter expansion maintenance mode and zero-downtime hot-reload to ${pool_count} pool(s). Continue?"
    hot_reload_transition "expand" "${volumes}" "${pool_count}" "${stop_nodes[*]}" "${joining_nodes[*]}" "${NODES[*]}"
  else
    confirm "About to stop ${stop_nodes[*]} and update all node configs. Continue?"
    local node
    for node in "${stop_nodes[@]}"; do
      service_action stop "${node}"
    done
    for node in "${NODES[@]}"; do
      write_rustfs_config "${node}" "${volumes}"
    done
    for node in "${NODES[@]}"; do
      ensure_volume_dirs "${node}" "${volumes}"
    done
    start_and_wait_nodes "${NODES[@]}"
  fi
  verify_stage_readiness "${#NODES[@]}"
  configure_proxy_stage "${#NODES[@]}"
  verify_pools "${pool_count}"
  verify_pool_data_integrity "step7-expand-pool3"
}

step8_rebalance() {
  log "step 8: start data rebalance (admin API)"
  confirm "About to start rebalance (POST ${ADMIN_ENDPOINT}/rustfs/admin/v3/rebalance/start). Continue?"
  if [ "${DRY_RUN}" -eq 0 ]; then
    start_rebalance_with_retry
  fi
  wait_rebalance
  verify_pool_data_integrity "step8-rebalance"
}

# Abort any stale in-flight multipart uploads in a bucket. warp is killed at
# the write threshold and can leave incomplete uploads behind; decommission's
# post-check refuses to finalize a pool that still contains them ("resolve it
# before retrying decommission").
abort_stale_multipart_uploads() {
  local bucket="$1" body code key id marker_key="" marker_id="" any=0 loops=0
  while :; do
    local q="uploads"
    [ -n "${marker_key}" ] && q="${q}&key-marker=${marker_key}"
    [ -n "${marker_id}" ] && q="${q}&upload-id-marker=${marker_id}"
    body="$(admin_api GET "/${bucket}" "${q}")"
    code="$(admin_api_code)"
    [ "${code}" = "200" ] || die "list multipart uploads failed (HTTP ${code}; $(admin_api_headers)): ${body}"
    loops=$((loops + 1))
    [ "${loops}" -gt 100 ] && die "multipart upload listing did not terminate (pagination loop)"
    # Split the one-line XML into one <Upload>...</Upload> block per line.
    while IFS= read -r block; do
      [ -z "${block}" ] && continue
      key="$(printf '%s' "${block}" | grep -oE '<Key>[^<]+</Key>' | sed 's#</\?Key>##g' || true)"
      id="$(printf '%s' "${block}" | grep -oE '<UploadId>[^<]+</UploadId>' | sed 's#</\?UploadId>##g' || true)"
      if [ -n "${key}" ] && [ -n "${id}" ]; then
        any=1
        log "aborting incomplete multipart upload ${id} for ${key}"
        admin_api DELETE "/${bucket}/${key}" "uploadId=${id}" ""
        code="$(admin_api_code)"
        [ "${code}" = "200" ] || [ "${code}" = "204" ] \
          || die "abort multipart upload failed (HTTP ${code}) for ${key} ${id}"
      fi
    done < <(printf '%s' "${body}" | sed 's#</Upload>#</Upload>\n#g' | grep '<Upload>')
    marker_key="$(printf '%s' "${body}" | grep -oE '<NextKeyMarker>[^<]+</NextKeyMarker>' | sed 's#</\?NextKeyMarker>##g' | head -1 || true)"
    marker_id="$(printf '%s' "${body}" | grep -oE '<NextUploadIdMarker>[^<]+</NextUploadIdMarker>' | sed 's#</\?NextUploadIdMarker>##g' | head -1 || true)"
    [ -n "${marker_key}" ] || break
  done
  # Confirm the bucket has no incomplete uploads left before decommission.
  body="$(admin_api GET "/${bucket}" "uploads")"
  code="$(admin_api_code)"
  [ "${code}" = "200" ] || die "re-list multipart uploads failed (HTTP ${code}; $(admin_api_headers)): ${body}"
  if printf '%s' "${body}" | grep -q '<Upload>'; then
    die "multipart upload cleanup incomplete: ${bucket} still has incomplete uploads"
  fi
  if [ "${any}" -eq 1 ]; then
    log "aborted incomplete multipart uploads in ${bucket}"
  else
    log "no incomplete multipart uploads in ${bucket}"
  fi
}

step9_decommission() {
  log "step 9: decommission pool ${DECOMMISSION_POOL_ID} (admin API)"
  confirm "About to decommission pool ${DECOMMISSION_POOL_ID} (up to ${DECOMMISSION_RETRIES} automatic retries). Continue?"
  local attempt=1 body
  if [ "${DRY_RUN}" -eq 0 ]; then
    abort_stale_multipart_uploads "${WARP_BUCKET}"
  fi
  # If the previous decommission is in a failed/cancelled state, clear its metadata first
  if [ "${DRY_RUN}" -eq 0 ]; then
    body="$(admin_api POST /rustfs/admin/v3/pools/clear "by-id=true&pool=${DECOMMISSION_POOL_ID}")"
    [ "$(admin_api_code)" = "200" ] || warn "initial decommission clear returned HTTP $(admin_api_code): ${body}"
  fi
  while :; do
    log "decommission attempt ${attempt}/${DECOMMISSION_RETRIES}"
    if [ "${DRY_RUN}" -eq 0 ]; then
      body="$(admin_api POST /rustfs/admin/v3/pools/decommission "by-id=true&pool=${DECOMMISSION_POOL_ID}")"
      if [ "$(admin_api_code)" != "200" ]; then
        printf '\033[1;31m[ERROR]\033[0m decommission start returned HTTP %s\n' "$(admin_api_code)" >&2
        printf '%s\n' "${body}" >&2
        die "decommission start failed"
      fi
      log "decommission start accepted"
    fi
    if wait_decommission "${DECOMMISSION_POOL_ID}"; then
      break
    fi
    if [ "${attempt}" -ge "${DECOMMISSION_RETRIES}" ]; then
      warn "if the source bucket has many objects and the tested version is 1.0.0-rc.3, this is the known metacache-listing decommission bug; remove the test bucket (rc rb --force rustfs/${WARP_BUCKET}) or lower --storage-threshold, then re-run step 9"
      die "pool ${DECOMMISSION_POOL_ID} still failed after ${attempt} attempts; investigate manually (POST ${ADMIN_ENDPOINT}/rustfs/admin/v3/pools/clear?by-id=true&pool=${DECOMMISSION_POOL_ID} to reset)"
    fi
    warn "attempt ${attempt} failed; clearing metadata and retrying in ${DECOMMISSION_RETRY_DELAY}s"
    if [ "${DRY_RUN}" -eq 0 ]; then
      body="$(admin_api POST /rustfs/admin/v3/pools/clear "by-id=true&pool=${DECOMMISSION_POOL_ID}")"
      [ "$(admin_api_code)" = "200" ] || warn "decommission clear failed (HTTP $(admin_api_code)): ${body}; retrying anyway"
    fi
    attempt=$((attempt + 1))
    sleep "${DECOMMISSION_RETRY_DELAY}"
  done
  verify_pool_data_integrity "step9-decommission"
  if [ "${FINALIZE_DECOMMISSION}" -eq 1 ]; then
    local after_volumes="${VOLUMES_AFTER_DECOMMISSION}" expected_remaining=2
    if [ "${#NODES[@]}" -ge 4 ]; then
      after_volumes="${VOLUMES_AFTER_DECOMMISSION_4}"
      expected_remaining=3
    fi
    local retired="${NODES[0]}" retired_endpoint="${NODE_ENDPOINTS[0]}" node
    local -a NODES=("${NODES[@]:1}") NODE_ENDPOINTS=("${NODE_ENDPOINTS[@]:1}")
    local ADMIN_ENDPOINT="${NODE_ENDPOINTS[0]}"
    if [ "${HOT_RELOAD}" -eq 1 ]; then
      log "decommission done; removing pool ${DECOMMISSION_POOL_ID} through hot-reload on the surviving nodes"
      confirm "About to enter decommission maintenance mode and hot-reload surviving nodes. Continue?"
      hot_reload_transition "decommission" "${after_volumes}" "${expected_remaining}" "${NODES[*]}" "" "${NODES[*]}"
      service_action stop "${retired}"
    else
      log "decommission done; restarting the surviving nodes with the remaining pools"
      confirm "About to stop the retired node and restart the surviving services. Continue?"
      service_action stop "${retired}"
      for node in "${NODES[@]}"; do
        write_rustfs_config "${node}" "${after_volumes}"
      done
      service_action_all restart
      for node in "${NODES[@]}"; do
        wait_service_active "${node}"
      done
    fi
    (NODES=("${retired}"); NODE_ENDPOINTS=("${retired_endpoint}"); assert_node_not_ready 0)
    verify_stage_readiness "${#NODES[@]}"
    configure_proxy_stage "${#NODES[@]}"
    verify_pools "${expected_remaining}"
    verify_pool_data_integrity "step9-decommission-finalized"
  fi
}

step10_survivor_metadata() {
  # rustfs#8726: after a decommissioned pool is removed from the server
  # list, the surviving pools keep their original ids while their indexes
  # shift (id 1 sitting at index 0). The pool-metadata write path asserted
  # pool.id == index, so every later metadata write failed with 500 and the
  # server logged "pool metadata layout changed". Only meaningful after
  # step 9 finalized the removal (--finalize-decommission).
  log "step 10: surviving-pool metadata writes after pool removal"
  if [ "${FINALIZE_DECOMMISSION}" -ne 1 ]; then
    log "step 10 skipped: --finalize-decommission is off, no pool was removed"
    STEP_LAST_STATUS="SKIP"
    return 0
  fi
  if [ "${DRY_RUN}" -eq 1 ]; then
    log "DRY-RUN: step 10 survivor metadata checks"
    STEP_LAST_STATUS="PASS"
    return 0
  fi
  local body ids probe_bucket="pool-step10-survivor" code node found
  local -a NODES=("${NODES[@]:1}") NODE_ENDPOINTS=("${NODE_ENDPOINTS[@]:1}")
  local ADMIN_ENDPOINT="${NODE_ENDPOINTS[0]}"
  # (a) pool ids must stay unique after the removal (the stale-id bug also
  # collided a re-added pool with the survivor's id).
  body="$(admin_api GET /rustfs/admin/v3/pools/list "")"
  code="$(admin_api_code)"
  [ "${code}" = "200" ] || die "pools/list returned HTTP ${code}: ${body}"
  ids="$(printf '%s' "${body}" | jq -c '[.[].id]')"
  if [ "$(printf '%s' "${ids}" | jq 'length')" -ne "$(printf '%s' "${ids}" | jq 'unique | length')" ]; then
    die "duplicate pool ids after removal (rustfs#8726): ${ids}"
  fi
  log "pool ids unique after removal: ${ids}"
  # (b) bucket metadata writes must succeed on the survivors: a create +
  # delete round-trip persists pool/bucket metadata.
  body="$(admin_api PUT "/${probe_bucket}" "")"
  code="$(admin_api_code)"
  if [ "${code}" != "200" ] && [ "${code}" != "409" ]; then
    die "create-bucket on surviving pools returned HTTP ${code} (rustfs#8726): ${body}"
  fi
  body="$(admin_api DELETE "/${probe_bucket}" "")"
  code="$(admin_api_code)"
  if [ "${code}" != "200" ] && [ "${code}" != "204" ] && [ "${code}" != "404" ]; then
    die "delete-bucket on surviving pools returned HTTP ${code} (rustfs#8726): ${body}"
  fi
  log "bucket create/delete round-trip OK on surviving pools"
  # (c) the regression's log signature must be absent on every node.
  found=""
  for node in "${NODES[@]}"; do
    if ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" '
        SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"
        ${SUDO} journalctl -u rustfs --since "-15 min" --no-pager 2>/dev/null \
          | grep -F "pool metadata layout changed" | head -3' | grep -q .; then
      found="${found} ${node}"
    fi
  done
  [ -z "${found}" ] || die "survivors logged 'pool metadata layout changed' (rustfs#8726):${found}"
  # (d) one more full restart must leave the surviving layout writable.
  log "restarting all nodes to confirm the surviving layout is stable"
  service_action_all restart
  for node in "${NODES[@]}"; do
    wait_service_active "${node}"
  done
  verify_stage_readiness "${#NODES[@]}"
  verify_pools "${#NODES[@]}"
  body="$(admin_api PUT "/${probe_bucket}" "")"
  code="$(admin_api_code)"
  if [ "${code}" != "200" ] && [ "${code}" != "409" ]; then
    die "post-restart create-bucket returned HTTP ${code} (rustfs#8726): ${body}"
  fi
  body="$(admin_api DELETE "/${probe_bucket}" "")"
  code="$(admin_api_code)"
  if [ "${code}" != "200" ] && [ "${code}" != "204" ] && [ "${code}" != "404" ]; then
    die "post-restart delete-bucket returned HTTP ${code} (rustfs#8726): ${body}"
  fi
  log "step 10 OK: survivors accept metadata writes across a restart"
  STEP_LAST_STATUS="PASS"
}

# ==================== CLI parsing ====================

usage() {
  cat <<'USAGE'
Usage: rustfs-pool-expand.sh [options]

Options:
  --all                      Run the full workflow (steps 1-10)
  --step N                   Run a single step (repeatable)
  --steps 1,3,5-7            Run steps in order
  --with-warp                Automate step 4 (warp writes + usage monitoring)
  --finalize-decommission    After decommission, remove the pool from the topology and restart (or hot-reload with --hot-reload)
  --hot-reload               Use zero-downtime maintenance mode, config/preflight checks, and live hot-reload instead of restarts
  --skip-download            Skip download when the package already exists
  --version VER              RustFS release tag to test, e.g. 1.0.0-rc.3 (default from config)
  --package-url URL          Full package download URL (overrides --version)
  --sha256 HEX               Verify the downloaded package checksum
  --preflight                Run preflight checks before the selected steps
  --reset                    Reset all nodes (stop services, wipe data dirs + config). Destructive!
  --ssh-user USER            SSH user for the nodes (default azureuser)
  --ssh-port PORT            SSH port for the nodes (default 22)
  --endpoint URL             Legacy fallback for both admin and warp endpoints
  --rc-endpoint URL          Deprecated alias for --endpoint
  --admin-endpoint URL       Direct active-node endpoint for admin and S3 cleanup requests
  --warp-endpoint URL        Direct active-node endpoint used only by warp
  --proxy-endpoint URL       Optional Nginx/LB storageinfo probe; any anomaly fails clean acceptance
  --proxy-stage-hook FILE    Executable that applies stage-aware proxy membership
  --node-endpoints URLS      Space-separated direct endpoints in node order
  --storage-threshold N      Stop writing when usage reaches N% (default 85)
  --warp-duration DUR        warp write duration, e.g. 5m, 20s (default 5m)
  --warp-rounds N            Sequential warp runs allowed to reach the threshold (default 1)
  --warp-concurrent N        warp concurrent operations (default 32)
  --rebalance-timeout N      Rebalance wait timeout in seconds (default 86400)
  --decommission-timeout N   Decommission wait timeout in seconds (default 86400)
  --service-timeout N        Service start wait timeout in seconds (default 300)
  --poll-interval N          Status polling interval in seconds (default 30)
  --capacity-poll-interval N Capacity sample interval in seconds (default 2)
  --capacity-min-free-bytes N Minimum reserved bytes on every disk (default 536870912)
  --capacity-max-disk-percent N Per-disk emergency stop limit (default 95)
  --log-file FILE            Append all output to FILE
  --dry-run                  Preview commands without executing them
  -y, --yes                  Skip all confirmation prompts
  -h, --help                 Show this help

Examples:
  ./rustfs-pool-expand.sh --all
  ./rustfs-pool-expand.sh --all --with-warp --yes --version 1.0.0-rc.3
  ./rustfs-pool-expand.sh --step 5
  ./rustfs-pool-expand.sh --all --dry-run
USAGE
}

expand_steps() {
  # Expand a "1,3,5-7" step spec into SELECTED_STEPS
  local spec="$1" part start end i
  IFS=',' read -ra parts <<<"${spec}"
  for part in "${parts[@]}"; do
    if [[ "${part}" =~ ^([0-9]+)-([0-9]+)$ ]]; then
      start="${BASH_REMATCH[1]}"; end="${BASH_REMATCH[2]}"
      for ((i=start; i<=end; i++)); do SELECTED_STEPS+=("${i}"); done
    elif [[ "${part}" =~ ^[0-9]+$ ]]; then
      SELECTED_STEPS+=("${part}")
    else
      die "cannot parse step spec: ${part}"
    fi
  done
}

run_steps() {
  local step desc
  # Step descriptions mirror the stepN_* bodies; the workflow report renders
  # them next to each step's result.
  local -a STEP_DESC=(
    [1]="download package on all nodes"
    [2]="install the RustFS service on all nodes"
    [3]="start the first pool on ${NODES[0]}"
    [4]="write data and monitor storage usage"
    [5]="expand to the second pool (${NODES[0]} + ${NODES[1]})"
    [6]="start data rebalance (admin API)"
    [7]="expand to the third pool (all nodes)"
    [8]="start data rebalance (admin API)"
    [9]="decommission pool ${DECOMMISSION_POOL_ID} (admin API)"
    [10]="surviving-pool metadata writes after pool removal"
  )
  for step in "${SELECTED_STEPS[@]}"; do
    CURRENT_STEP_NUM="${step}"
    CURRENT_STEP_DESC="${STEP_DESC[${step}]:-step ${step}}"
    STEP_LAST_STATUS="PASS"
    case "${step}" in
      1) desc="${STEP_DESC[1]}"; step1_download ;;
      2) desc="${STEP_DESC[2]}"; step2_install ;;
      3) desc="${STEP_DESC[3]}"; step3_start_first_pool ;;
      4) desc="${STEP_DESC[4]}"; step4_write_data ;;
      5) desc="${STEP_DESC[5]}"; step5_expand_pool2 ;;
      6) desc="${STEP_DESC[6]}"; step6_rebalance ;;
      7) desc="${STEP_DESC[7]}"; step7_expand_pool3 ;;
      8) desc="${STEP_DESC[8]}"; step8_rebalance ;;
      9) desc="${STEP_DESC[9]}"; step9_decommission ;;
      10) desc="${STEP_DESC[10]}"; step10_survivor_metadata ;;
      *) die "unknown step: ${step}" ;;
    esac
    CURRENT_STEP_NUM=""
    if [ "${STEP_LAST_STATUS}" = "SKIP" ]; then
      log "step ${step} skipped"
    else
      log "step ${step} completed"
    fi
    emit_step_result "${step}" "${desc}" "${STEP_LAST_STATUS}"
    if [ "${step}" = "2" ]; then
      emit_version_line
    fi
  done
  # Verdict line: only emitted when the full pipeline was selected and every
  # step passed (any failing step dies, so reaching here means success).
  local want_all=1 s
  for s in 1 2 3 4 5 6 7 8 9 10; do
    [[ " ${SELECTED_STEPS[*]} " == *" ${s} "* ]] || want_all=0
  done
  if [ "${want_all}" -eq 1 ]; then
    printf '[POOL-RESULT] PASS all steps passed\n'
  fi
}

main() {
  [ "$#" -eq 0 ] && { usage; exit 0; }
  local opt all=0
  while [ "$#" -gt 0 ]; do
    opt="$1"; shift
    case "${opt}" in
      --all) all=1 ;;
      --step) SELECTED_STEPS+=("$1"); shift ;;
      --steps) expand_steps "$1"; shift ;;
      --with-warp) WITH_WARP=1 ;;
      --finalize-decommission) FINALIZE_DECOMMISSION=1 ;;
      --hot-reload) HOT_RELOAD=1 ;;
      --skip-download) SKIP_DOWNLOAD=1 ;;
      --version) RUSTFS_VERSION="$1"; shift ;;
      --package-url) PACKAGE_URL="$1"; shift ;;
      --sha256) PACKAGE_SHA256="$1"; shift ;;
      --preflight) PREFLIGHT=1 ;;
      --reset) RESET=1 ;;
      --ssh-user) SSH_USER="$1"; shift ;;
      --ssh-port) SSH_PORT="$1"; shift ;;
      --endpoint) LEGACY_ENDPOINT="$1"; shift ;;
      --rc-endpoint) LEGACY_ENDPOINT="$1"; shift ;;
      --admin-endpoint) ADMIN_ENDPOINT="$1"; shift ;;
      --warp-endpoint) WARP_ENDPOINT="$1"; shift ;;
      --proxy-endpoint) PROXY_ENDPOINT="$1"; shift ;;
      --proxy-stage-hook) PROXY_STAGE_HOOK="$1"; shift ;;
      --node-endpoints) read -r -a NODE_ENDPOINTS <<<"$1"; shift ;;
      --storage-threshold) STORAGE_THRESHOLD="$1"; shift ;;
      --warp-duration) WARP_DURATION="$1"; shift ;;
      --warp-rounds) WARP_ROUNDS="$1"; shift ;;
      --warp-concurrent) WARP_CONCURRENT="$1"; shift ;;
      --rebalance-timeout) REBALANCE_TIMEOUT="$1"; shift ;;
      --decommission-timeout) DECOMMISSION_TIMEOUT="$1"; shift ;;
      --service-timeout) SERVICE_TIMEOUT="$1"; shift ;;
      --poll-interval) POLL_INTERVAL="$1"; shift ;;
      --capacity-poll-interval) CAPACITY_POLL_INTERVAL="$1"; shift ;;
      --capacity-min-free-bytes) CAPACITY_MIN_FREE_BYTES="$1"; shift ;;
      --capacity-max-disk-percent) CAPACITY_MAX_DISK_PERCENT="$1"; shift ;;
      --log-file) LOG_FILE="$1"; shift ;;
      --dry-run) DRY_RUN=1 ;;
      -y|--yes) ASSUME_YES=1 ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option: ${opt} (see --help)" ;;
    esac
  done
  resolve_endpoints
  trap cleanup_runtime EXIT
  # Attribute failures to the running step in the report (see on_step_err).
  trap on_step_err ERR
  if [ -n "${LOG_FILE}" ]; then
    mkdir -p "$(dirname "${LOG_FILE}")"
    if ! touch "${LOG_FILE}" 2>/dev/null; then
      # A fixed /tmp path may be owned by another user (e.g. a previous root
      # run); fall back to a unique, always-writable temp file.
      LOG_FILE="$(mktemp "${TMPDIR:-/tmp}/rustfs-pool-test.XXXXXX.log")"
      warn "log file not writable; using ${LOG_FILE}"
    fi
    exec > >(tee -a "${LOG_FILE}") 2>&1
  fi
  if [ "${RESET}" -eq 1 ]; then
    step0_reset
    log "reset finished"
    exit 0
  fi
  if [ "${all}" -eq 1 ]; then
    SELECTED_STEPS=(1 2 3 4 5 6 7 8 9 10)
  fi
  PACKAGE_URL="$(resolve_package_url)"
  if [ "${PREFLIGHT}" -eq 1 ]; then
    preflight
    if [ "${#SELECTED_STEPS[@]}" -eq 0 ]; then
      assert_no_endpoint_anomalies
      log "preflight only (no steps selected); done"
      exit 0
    fi
  fi
  [ "${#SELECTED_STEPS[@]}" -gt 0 ] || die "no steps selected (--all / --step / --steps)"
  if [ "${DRY_RUN}" -eq 0 ]; then
    log "nodes: ${NODES[*]}  ssh user: ${SSH_USER}  version: ${RUSTFS_VERSION}"
    log "package: ${PACKAGE_URL}"
    log "endpoints: admin=${ADMIN_ENDPOINT} warp=${WARP_ENDPOINT} proxy=${PROXY_ENDPOINT:-disabled}"
  else
    warn "DRY-RUN mode: only printing the commands that would run"
  fi
  run_steps
  assert_no_endpoint_anomalies
  log "all done"
}

# Allow sourcing the file for unit tests without running main.
if [ "${RUSTFS_POOL_SCRIPT_SOURCE_ONLY:-0}" != "1" ]; then
  main "$@"
fi

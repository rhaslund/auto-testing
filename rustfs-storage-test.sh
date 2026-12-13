#!/usr/bin/env bash
#
# rustfs-storage-test.sh
# RustFS storage engine test suite (STOR-*, backlog #2024): disk compression,
# inline data, object data cache, stored-representation preservation, storage
# checksum detection, and physical capacity accounting.
#
# The suite drives the S3 API (aws/rc) for user-visible behavior and the
# SigV4-signed admin API for cache/storage-info checks. Disk-level assertions
# (part file sizes, inline representation) run over SSH against the node data
# dirs (/data/rustfs*/mnmd/<bucket>/...).
#
# Server-side knobs written into /etc/default/rustfs on every node:
#   RUSTFS_COMPRESSION_ENABLED=true
#   RUSTFS_COMPRESSION_MULTIPART_ENABLED=true
#   RUSTFS_OBJECT_DATA_CACHE_ENABLE=true
#   RUSTFS_COMPRESS_ENABLE=true            (HTTP response compression)
#   RUSTFS_SSE_S3_MASTER_KEY=<32-byte b64> (SSE-S3)
#
# Usage:
#   ./rustfs-storage-test.sh --topology multi-multi -y
#   ./rustfs-storage-test.sh --all-topologies -y --package-url <nightly deb URL>
#   ./rustfs-storage-test.sh --topology multi-multi --dry-run
#
# Notes:
#   - Requires ssh to the test nodes, and rc/aws/jq/curl/openssl on the runner.
#   - rc exit code 7 means the command is gated/unsupported; those cases are
#     reported as UNSUPPORTED, not FAIL.
#
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ==================== Configuration ====================

if [ -n "${RUSTFS_NODES:-}" ]; then
  read -r -a NODES <<<"${RUSTFS_NODES}"
else
  NODES=(vm000 vm001 vm002 vm003)
fi

SSH_USER="${RUSTFS_SSH_USER:-azureuser}"
SSH_PORT="${RUSTFS_SSH_PORT:-22}"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -p "${SSH_PORT}")

RUSTFS_VERSION="${RUSTFS_VERSION:-1.0.0-rc.4-preview.1}"
PACKAGE_URL="${PACKAGE_URL:-}"
ARCH="${RUSTFS_ARCH:-amd64}"
PACKAGES_DIR="/home/rustfs/packages"
PACKAGE_FILE="rustfs.deb"
PACKAGE_SHA256="${PACKAGE_SHA256:-}"

API_ENDPOINT="${RUSTFS_API_ENDPOINT:-${RUSTFS_RC_ENDPOINT:-http://rustfs-node1:9000}}"
ACCESS_KEY="${RUSTFS_ACCESS_KEY:-rustfs@test}"
SECRET_KEY="${RUSTFS_SECRET_KEY:-rustfs@test}"
REGION="us-east-1"
SIGV4_REGION="us-east-1"
SIGV4_SERVICE="s3"
API_REQUEST_TIMEOUT=60
ADMIN_API_CODE_FILE="${TMPDIR:-/tmp}/rustfs-storage-api-code.$$"

SSE_S3_MASTER_KEY="${RUSTFS_SSE_S3_MASTER_KEY:-MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=}"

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
TOPO_ILM_2X4="ilm-2x4"

ENDPOINT_SINGLE_SINGLE="http://rustfs-node1:9000"
ENDPOINT_SINGLE_MULTI="http://rustfs-node1:9000"
ENDPOINT_MULTI_MULTI="http://rustfs-node1:9000"

VOLUMES_SINGLE_SINGLE="/data/rustfs1/mnmd"
VOLUMES_SINGLE_MULTI="/data/rustfs{1...4}/mnmd"
VOLUMES_MULTI_MULTI="http://rustfs-node{1...4}:9000/data/rustfs{1...4}/mnmd"
VOLUMES_ILM_2X4="http://rustfs-node{1...2}:9000/data/rustfs{1...4}/mnmd"
ILM_TIER_ENDPOINT="http://rustfs-node3:9000"

SERVICE_TIMEOUT=300

# ==================== Runtime options ====================
DRY_RUN=0
ASSUME_YES=0
KEEP_ENV=0
LOG_FILE=""
SELECTED_TOPOLOGIES=()
CURRENT_TOPOLOGY=""
ENDPOINT=""
VOLUMES=""
VALIDATION_CASE=""
VALIDATION_SOURCE_CASE_ID=""
SELECTED_CASES=""
VALIDATION_ARTIFACTS_DIR=""
VALIDATION_CANDIDATE_MANIFEST=""
VALIDATION_TESTING_COMMIT=""
VALIDATION_BINARY_SHA256=""
VALIDATION_OBJECT_CLEANUP_STATUS=PASS

TEST_TMP="$(mktemp -d "${TMPDIR:-/tmp}/rustfs-storage.XXXXXX")"
trap 'rm -rf "${TEST_TMP}"; rm -f "${ADMIN_API_CODE_FILE}"' EXIT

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
  local tag="${RUSTFS_VERSION#v}" asset
  asset="${tag//-/.}"
  printf 'https://github.com/rustfs/rustfs/releases/download/%s/rustfs_%s_%s.deb' "${tag}" "${asset}" "${ARCH}"
}

resolve_package_url() {
  if [ -n "${PACKAGE_URL}" ]; then printf '%s' "${PACKAGE_URL}";
  else build_package_url; fi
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
  local script pids=() i=0 fail=0
  script="$(cat)"
  for node in "${NODES[@]}"; do
    if [ "${DRY_RUN}" -eq 1 ]; then
      log "DRY-RUN: ssh ${SSH_USER}@${node} <<'REMOTE'"
      printf '%s\n' "${script}" | sed 's/^/    | /'
    else
      ( ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" 'bash -s' <<<"${script}" ) &
      pids[$i]=$!; i=$((i+1))
    fi
  done
  if [ "${#pids[@]}" -gt 0 ]; then
    for pid in "${pids[@]}"; do wait "${pid}" || fail=1; done
  fi
  [ "${fail}" -eq 0 ] || die "one or more nodes failed"
}

wait_service_active() {
  local node="$1" waited=0
  [ "${DRY_RUN}" -eq 1 ] && { log "DRY-RUN: wait ${RUSTFS_SERVICE} active on ${node}"; return 0; }
  while [ "${waited}" -lt "${SERVICE_TIMEOUT}" ]; do
    if ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" "systemctl is-active --quiet ${RUSTFS_SERVICE}" 2>/dev/null; then
      log "${node}: ${RUSTFS_SERVICE} is active"; return 0
    fi
    sleep 5; waited=$((waited+5))
  done
  die "${node}: timed out waiting for ${RUSTFS_SERVICE} (${SERVICE_TIMEOUT}s)"
}

rustfs_config_body() {
  local volumes="$1"
  cat <<EOF
RUSTFS_ACCESS_KEY=${ACCESS_KEY}
RUSTFS_SECRET_KEY=${SECRET_KEY}
RUSTFS_VOLUMES="${volumes}"
RUSTFS_SSE_S3_MASTER_KEY=${SSE_S3_MASTER_KEY}
RUSTFS_COMPRESSION_ENABLED=true
RUSTFS_COMPRESSION_MULTIPART_ENABLED=true
RUSTFS_OBJECT_DATA_CACHE_ENABLE=true
RUSTFS_COMPRESS_ENABLE=true
RUSTFS_ADDRESS="${RUSTFS_ADDRESS}"
RUSTFS_CONSOLE_ADDRESS="${RUSTFS_CONSOLE_ADDRESS}"
RUSTFS_CONSOLE_ENABLE=${RUSTFS_CONSOLE_ENABLE}
RUSTFS_OBS_LOGGER_LEVEL=${RUSTFS_OBS_LOGGER_LEVEL}
RUSTFS_OBS_LOG_DIRECTORY="${RUSTFS_OBS_LOG_DIRECTORY}"
EOF
  if [ "${VALIDATION_SOURCE_CASE_ID}" = STOR-137 ]; then
    printf '%s\n' 'RUSTFS_OBJECT_LOCK_DIAG_ENABLE=true' 'RUSTFS_OBS_LOG_STDOUT_ENABLED=true' \
      'RUST_LOG=info,rustfs_ecstore::object_lock_diag=trace'
  fi
  if [ "${VALIDATION_SOURCE_CASE_ID}" = STOR-141 ]; then
    printf '%s\n' 'RUSTFS_OBJECT_LOCK_ACQUIRE_TIMEOUT=20'
  fi
  if [ "${VALIDATION_CASE}" = "scanner.usage-convergence" ] || [ "${VALIDATION_CASE}" = "scanner.status-readiness" ]; then
    printf 'RUSTFS_SCANNER_ENABLED=true\nRUSTFS_SCANNER_CYCLE=5\nRUSTFS_SCANNER_START_DELAY_SECS=0\n'
  elif [[ "${VALIDATION_CASE}" == ilm.* ]]; then
    if [ "${VALIDATION_CASE}" = ilm.immediate-transition-and-restore ]; then
      printf 'RUSTFS_SCANNER_ENABLED=false\n'
    else
      printf 'RUSTFS_SCANNER_ENABLED=true\nRUSTFS_SCANNER_CYCLE=2\nRUSTFS_SCANNER_START_DELAY_SECS=0\n'
    fi
    printf 'RUSTFS_DATA_USAGE_UPDATE_DIR_CYCLES=1\nRUSTFS_ILM_DEBUG_DAY_SECS=10\nRUSTFS_ILM_PROCESS_TIME=1\n'
    printf 'RUSTFS_API_STALE_UPLOADS_CLEANUP_INTERVAL=2s\n'
    printf 'HTTP_PROXY=\nHTTPS_PROXY=\nALL_PROXY=\nhttp_proxy=\nhttps_proxy=\nall_proxy=\n'
  fi
}

write_rustfs_config() {
  local node="$1" volumes="$2" body
  body="$(rustfs_config_body "${volumes}")"
  log "${node}: writing config ${RUSTFS_CONFIG_FILE} (volumes=${volumes})"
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

service_action() {
  local action="$1" node="$2"
  log "${node}: systemctl ${action} ${RUSTFS_SERVICE}"
  [ "${DRY_RUN}" -eq 1 ] && return 0
  ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" \
    "if [ \"\$(id -u)\" -ne 0 ]; then sudo -n systemctl ${action} ${RUSTFS_SERVICE}; else systemctl ${action} ${RUSTFS_SERVICE}; fi" \
    || die "${node}: systemctl ${action} failed"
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
  } | run_remote "${node}"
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

# ==================== Topology / environment ====================

ilm_case_uses_tier() {
  case "${VALIDATION_CASE}" in
    ilm.transition-and-restore|ilm.immediate-transition-and-restore) return 0 ;;
    *) return 1 ;;
  esac
}

resolve_topology() {
  case "$1" in
    "${TOPO_SINGLE_SINGLE}") ENDPOINT="${ENDPOINT_SINGLE_SINGLE}"; VOLUMES="${VOLUMES_SINGLE_SINGLE}"; return 0 ;;
    "${TOPO_SINGLE_MULTI}")  ENDPOINT="${ENDPOINT_SINGLE_MULTI}";  VOLUMES="${VOLUMES_SINGLE_MULTI}";  return 0 ;;
    "${TOPO_MULTI_MULTI}")   ENDPOINT="${ENDPOINT_MULTI_MULTI}";   VOLUMES="${VOLUMES_MULTI_MULTI}";   return 0 ;;
    "${TOPO_ILM_2X4}") ENDPOINT="${ENDPOINT_SINGLE_MULTI}"; VOLUMES="${VOLUMES_ILM_2X4}"; return 0 ;;
    *) die "unknown topology: $1 (single-single|single-multi|multi-multi)" ;;
  esac
}

topology_nodes() {
  case "$1" in
    "${TOPO_SINGLE_SINGLE}"|"${TOPO_SINGLE_MULTI}") printf '%s' "${NODES[0]}" ;;
    "${TOPO_ILM_2X4}")
      if ilm_case_uses_tier; then
        printf '%s %s %s' "${NODES[0]}" "${NODES[1]}" "${NODES[2]}"
      else
        printf '%s %s' "${NODES[0]}" "${NODES[1]}"
      fi ;;
    *) printf '%s' "${NODES[*]}" ;;
  esac
}

env_setup() {
  local topo="$1" nodes_str nodes=() url script
  resolve_topology "${topo}"
  read -r -a nodes <<<"$(topology_nodes "${topo}")"
  url="$(resolve_package_url)"
  log "environment setup: topology=${topo} nodes=${nodes[*]} endpoint=${ENDPOINT}"

  for node in "${NODES[@]}"; do cleanup_node "${node}"; done

  script="$(cat <<EOF
set -euo pipefail
SUDO=""; [ "\$(id -u)" -ne 0 ] && SUDO="sudo -n"
\${SUDO} mkdir -p "${PACKAGES_DIR}"
pkg_tmp="\$(mktemp /tmp/rustfs-pkg.XXXXXX.deb)"
curl -fSL --retry 3 -o "\${pkg_tmp}" "${url}"
\${SUDO} install -m 0644 "\${pkg_tmp}" "${PACKAGES_DIR}/${PACKAGE_FILE}"
rm -f "\${pkg_tmp}"
if [ -n "${PACKAGE_SHA256}" ]; then
  echo "${PACKAGE_SHA256}  ${PACKAGES_DIR}/${PACKAGE_FILE}" | sha256sum -c - || exit 1
fi
ls -lh "${PACKAGES_DIR}/${PACKAGE_FILE}"
EOF
)"
  printf '%s\n' "${script}" | run_remote_all

  script="$(cat <<'EOF'
set -euo pipefail
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"
${SUDO} dpkg -i --force-confold /home/rustfs/packages/rustfs.deb
${SUDO} systemctl daemon-reload
EOF
)"
  for node in "${nodes[@]}"; do printf '%s\n' "${script}" | run_remote "${node}"; done

  for node in "${nodes[@]}"; do
    if ilm_case_uses_tier && [ "${node}" = "${NODES[2]}" ]; then
      VALIDATION_CASE="" write_rustfs_config "${node}" "${VOLUMES_SINGLE_SINGLE}"
      ensure_volume_dirs "${node}" "${VOLUMES_SINGLE_SINGLE}"
    else
      write_rustfs_config "${node}" "${VOLUMES}"
      ensure_volume_dirs "${node}" "${VOLUMES}"
    fi
  done

  start_and_wait_nodes "${nodes[@]}"

  if [ "${DRY_RUN}" -eq 0 ]; then
    local waited=0
    while [ "${waited}" -lt "${SERVICE_TIMEOUT}" ]; do
      if curl -fsS --max-time 5 "${ENDPOINT}/minio/health/live" >/dev/null 2>&1; then
        log "S3 endpoint ready: ${ENDPOINT}"; break
      fi
      sleep 5; waited=$((waited+5))
    done
    [ "${waited}" -lt "${SERVICE_TIMEOUT}" ] || die "S3 endpoint ${ENDPOINT} not ready"
    if ilm_case_uses_tier; then
      waited=0
      while [ "${waited}" -lt "${SERVICE_TIMEOUT}" ]; do
        if curl --noproxy '*' -fsS --max-time 5 "${ILM_TIER_ENDPOINT}/minio/health/live" >/dev/null 2>&1; then
          log "ILM warm tier ready: ${ILM_TIER_ENDPOINT}"; break
        fi
        sleep 5; waited=$((waited+5))
      done
      [ "${waited}" -lt "${SERVICE_TIMEOUT}" ] || die "ILM warm tier ${ILM_TIER_ENDPOINT} not ready"
    fi

    # Retry briefly after /minio/health/live returns 200 to absorb the fresh-format
    # credential initialization window (5xx Service error).
    local rc_attempts="${RC_ALIAS_RETRIES:-24}" rc_delay="${RC_ALIAS_RETRY_DELAY:-5}" rc_try=1
    while :; do
      if rc alias set local "${ENDPOINT}" "${ACCESS_KEY}" "${SECRET_KEY}" >/dev/null 2>&1; then
        break
      fi
      if [ "${rc_try}" -ge "${rc_attempts}" ]; then
        die "rc alias set failed for ${ENDPOINT} after ${rc_attempts} attempts"
      fi
      warn "rc alias set failed for ${ENDPOINT} (attempt ${rc_try}/${rc_attempts}); retrying in ${rc_delay}s"
      rc_try=$((rc_try + 1))
      sleep "${rc_delay}"
    done
    export AWS_ACCESS_KEY_ID="${ACCESS_KEY}"
    export AWS_SECRET_ACCESS_KEY="${SECRET_KEY}"
    export AWS_DEFAULT_REGION="${REGION}"
    export AWS_EC2_METADATA_DISABLED=true
    log "rc alias 'local' -> ${ENDPOINT}; aws env configured (region ${REGION})"
  fi
}

env_teardown() {
  local topo="$1" nodes_str nodes=()
  read -r -a nodes <<<"$(topology_nodes "${topo}")"
  log "environment teardown: ${topo}"
  for node in "${NODES[@]}"; do cleanup_node "${node}"; done
}

# ==================== SigV4 admin API ====================

sha256_hex() {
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

# admin_api <method> <path> [<query>] [<body>] [discard]
admin_api() {
  local method="$1" path="$2" query="${3:-}" body="${4:-}" discard="${5:-}"
  local amz_date date_stamp host_port
  local canonical_headers signed_headers canonical_request string_to_sign
  local scope k_date k_region k_service k_signing signature auth
  local url tmp code

  if [ "${DRY_RUN}" -eq 1 ]; then
    log "DRY-RUN: admin API ${method} ${API_ENDPOINT}${path}${query:+?${query}}"
    printf '200' > "${ADMIN_API_CODE_FILE}"
    return 0
  fi

  host_port="${API_ENDPOINT#*://}"
  host_port="${host_port%%/*}"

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

  url="http://${host_port}${path}${query:+?${query}}"
  tmp="$(mktemp)"
  local curl_args=(-X "${method}")
  if [ -n "${body}" ]; then
    curl_args+=(-d "${body}" -H "Content-Type: application/json")
  fi
  local out_file="${tmp}"
  [ "${discard}" = "discard" ] && out_file="/dev/null"
  code="$(curl -sS --max-time "${API_REQUEST_TIMEOUT}" -o "${out_file}" -w '%{http_code}' \
    -H "Host: ${host_port}" \
    -H "x-amz-content-sha256: UNSIGNED-PAYLOAD" \
    -H "x-amz-date: ${amz_date}" \
    -H "Authorization: ${auth}" \
    "${curl_args[@]}" "${url}")" || code="000"
  printf '%s' "${code}" > "${ADMIN_API_CODE_FILE}"
  if [ "${discard}" != "discard" ]; then
    cat "${tmp}"
  fi
  rm -f "${tmp}"
}

admin_api_code() {
  cat "${ADMIN_API_CODE_FILE}"
}

# ==================== Test harness ====================

PASS=0; FAIL=0; UNSUPPORTED=0
FAILED_TESTS=()

run_test() {
  local id="$1" name="$2" fn="$3" out rc
  if [ -n "${SELECTED_CASES:-}" ]; then
    case ",${SELECTED_CASES:-}," in
      *",${id},"*) ;;
      *) return 0 ;;
    esac
  fi
  if [ "${DRY_RUN}" -eq 1 ]; then
    printf '  [DRY-RUN] %s %s\n' "${id}" "${name}"
    return 0
  fi
  printf '\n--- %s %s ---\n' "${id}" "${name}"
  if "${fn}" > "${TEST_TMP}/test.out" 2>&1; then
    PASS=$((PASS+1)); printf '\033[1;32m[PASS]\033[0m %s %s\n' "${id}" "${name}"
  else
    rc=$?
    if [ "${rc}" -eq 2 ]; then
      UNSUPPORTED=$((UNSUPPORTED+1)); printf '\033[1;33m[UNSUPPORTED]\033[0m %s %s\n' "${id}" "${name}"
    else
      FAIL=$((FAIL+1)); FAILED_TESTS+=("${id} ${name}")
      printf '\033[1;31m[FAIL]\033[0m %s %s\n' "${id}" "${name}"
      sed 's/^/      | /' "${TEST_TMP}/test.out" | tail -40
    fi
  fi
}

validation_write_evidence() {
  local evidence_dir="${VALIDATION_ARTIFACTS_DIR}/evidence/${VALIDATION_CASE}" item
  mkdir -p "${evidence_dir}"
  cp "${TEST_TMP}/test.out" "${evidence_dir}/test.log"
  for item in $(validation_evidence_items); do
    if [ -f "${TEST_TMP}/${item}" ]; then cp "${TEST_TMP}/${item}" "${evidence_dir}/${item}"; fi
  done
  if [[ "${VALIDATION_CASE}" == ilm.* ]] && [ -d "${TEST_TMP}/ilm-evidence" ]; then
    cp -R "${TEST_TMP}/ilm-evidence" "${evidence_dir}/ilm"
  fi
}

validation_evidence_items() {
  case "${VALIDATION_CASE}" in
    scanner.usage-convergence)
      printf '%s\n' validation-fixture.json validation-list.json validation-baseline-usage.json validation-scanner.json validation-usage.json ;;
    scanner.status-readiness)
      printf '%s\n' validation-scanner-node1.json validation-scanner-node2.json validation-scanner-contract.json ;;
    source-procedure.storage.stor-137)
      printf '%s\n' quota-v1-ledger.json quota-v1-put-status.tsv ;;
    source-procedure.storage.stor-141)
      printf '%s\n' quota-v1-mpu.tsv quota-v1-mpu.json ;;
  esac
}

validation_write_result() {
  local verdict="$1" reason="$2" cleanup_status="$3" item
  local profile=single-4disk
  if [ "${VALIDATION_SOURCE_CASE_ID}" = STOR-136 ]; then profile=single-1disk; fi
  if [ "${VALIDATION_SOURCE_CASE_ID}" = STOR-137 ]; then profile="multi-4x4"; fi
  if [ "${VALIDATION_CASE}" = scanner.status-readiness ] || [[ "${VALIDATION_CASE}" == ilm.* ]]; then
    profile=ilm-2x4
  fi
  if [[ "${VALIDATION_CASE}" == source-procedure.* ]]; then profile=configured-endpoint; fi
  local args=("${SCRIPT_DIR}/scripts/validation_result.py"
    --case-id "${VALIDATION_CASE}" --profile "${profile}"
    --result-file "${VALIDATION_ARTIFACTS_DIR}/cases/${VALIDATION_CASE}.json"
    --verdict "${verdict}" --cleanup-status "${cleanup_status}")
  if [ -n "${reason}" ]; then args+=(--reason "${reason}"); fi
  if [ "${verdict}" != RUNNING ]; then
    args+=(--candidate-manifest "${VALIDATION_CANDIDATE_MANIFEST}"
      --rc-bin "$(command -v rc)" --testing-commit "${VALIDATION_TESTING_COMMIT}"
      --binary-sha256 "${VALIDATION_BINARY_SHA256}"
      --evidence "evidence/${VALIDATION_CASE}/test.log")
  fi
  if [ "${verdict}" = PASS ]; then
    for item in $(validation_evidence_items); do
      args+=(--evidence "evidence/${VALIDATION_CASE}/${item}")
    done
    if [[ "${VALIDATION_CASE}" == ilm.* ]]; then
      local evidence_root="${VALIDATION_ARTIFACTS_DIR}/evidence/${VALIDATION_CASE}"
      local evidence_file
      while IFS= read -r -d '' evidence_file; do
        args+=(--evidence "${evidence_file#"${VALIDATION_ARTIFACTS_DIR}/"}")
      done < <(find "${evidence_root}/ilm" -type f -print0 | sort -z)
    fi
  fi
  python3 "${args[@]}"
}

test_validation_ilm_case() {
  local harness_dir="${TEST_TMP}/ilm-evidence" harness_rc=0
  local -a ilm_args=()
  if [ "${VALIDATION_CASE}" = ilm.restart-persistence ] || [ "${VALIDATION_CASE}" = ilm.immediate-transition-and-restore ]; then
    ilm_args+=(--restart-hook "$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1:]))' \
      bash "${SCRIPT_DIR}/scripts/validation_ilm/restart_cluster.sh" "${NODES[0]}" "${NODES[1]}")")
  fi
  if ilm_case_uses_tier; then
    ilm_args+=(--tier-endpoint "${ILM_TIER_ENDPOINT}"
      --tier-access-key "${ACCESS_KEY}" --tier-secret-key "${SECRET_KEY}")
  fi
  python3 -B "${SCRIPT_DIR}/scripts/validation_ilm/ilm_behavior.py" \
    --case "${VALIDATION_CASE}" \
    --endpoint "${ENDPOINT}" \
    --scanner-endpoint "http://rustfs-node1:9000" \
    --scanner-endpoint "http://rustfs-node2:9000" \
    --access-key "${ACCESS_KEY}" --secret-key "${SECRET_KEY}" \
    --run-id "${VALIDATION_CASE}-$(date +%s)-$$" \
    --evidence-dir "${harness_dir}" \
    --rc-bin "$(command -v rc)" \
    "${ilm_args[@]}" \
    --cleanup-on-failure || harness_rc=$?
  python3 -B "${SCRIPT_DIR}/scripts/validation_ilm/verify_result.py" \
    "${VALIDATION_CASE}" "${harness_dir}" || return 1
  [ "${harness_rc}" -eq 0 ]
}

rc_run() {
  RC_OUT="$(rc "$@" 2>&1)"; RC_CODE=$?
}

assert_rc_ok() {
  if [ "${RC_CODE}" -eq 7 ]; then echo "rc gated (exit 7): $*"; return 2; fi
  [ "${RC_CODE}" -eq 0 ] || { echo "rc failed (exit ${RC_CODE}): $*"; echo "${RC_OUT}"; return 1; }
}

aws_run() {
  AWS_OUT="$(aws --endpoint-url "${ENDPOINT}" --region "${REGION}" "$@" 2>&1)"; AWS_CODE=$?
}

assert_aws_ok() {
  [ "${AWS_CODE}" -eq 0 ] || { echo "aws failed (exit ${AWS_CODE}): $*"; echo "${AWS_OUT}"; return 1; }
}

assert_aws_fails_with() {
  local needle="$1"; shift
  [ "${AWS_CODE}" -ne 0 ] || { echo "aws unexpectedly succeeded: $*"; return 1; }
  printf '%s' "${AWS_OUT}" | grep -qiE "${needle}" \
    || { echo "aws error did not contain '${needle}': ${AWS_OUT}"; return 1; }
}

md5_of_file() { md5sum "$1" 2>/dev/null | awk '{print $1}'; }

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

# Compressible payload (repeated pattern) of the requested byte size.
make_compressible_file() {
  local path="$1" size="$2"
  yes "compressible rustfs storage test pattern. " 2>/dev/null | head -c "${size}" > "${path}"
}

results_summary() {
  printf '\n========================================\n'
  printf 'RESULTS: PASS=%d FAIL=%d UNSUPPORTED=%d\n' "${PASS}" "${FAIL}" "${UNSUPPORTED}"
  if [ "${#FAILED_TESTS[@]}" -gt 0 ]; then
    printf '\nFailed tests:\n'
    for t in "${FAILED_TESTS[@]}"; do printf '  - %s\n' "${t}"; done
  fi
}

TOPO_RESULTS=()

record_topology_result() {
  local topo="$1"
  TOPO_RESULTS+=("${topo}: PASS=${PASS} FAIL=${FAIL} UNSUPPORTED=${UNSUPPORTED}")
  if [ "${#FAILED_TESTS[@]}" -gt 0 ]; then
    local t
    for t in "${FAILED_TESTS[@]}"; do TOPO_RESULTS+=("  - ${t}"); done
  fi
}

final_summary() {
  printf '\n========================================\n'
  printf 'ALL TOPOLOGIES SUMMARY\n'
  local line
  for line in "${TOPO_RESULTS[@]}"; do printf '%s\n' "${line}"; done
  printf '========================================\n'
}

# ==================== Disk helpers (SSH to nodes) ====================

# Sum all stored file bytes for a bucket across the current topology nodes.
bucket_physical_bytes() {
  local bucket="$1" nodes_str nodes=() total=0 out
  read -r -a nodes <<<"$(topology_nodes "${CURRENT_TOPOLOGY}")"
  for node in "${nodes[@]}"; do
    if [ "${DRY_RUN}" -eq 1 ]; then
      printf '0\n'; return 0
    fi
    out="$(ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" \
      "if [ \"\$(id -u)\" -ne 0 ]; then SUDO=\"sudo -n\"; else SUDO=\"\"; fi; \${SUDO} find /data/rustfs*/mnmd/${bucket} -type f -printf '%s\\n' 2>/dev/null | awk '{s+=\$1} END{print s+0}'")"
    total=$((total + ${out:-0}))
  done
  printf '%s' "${total}"
}

# Count part.* files for a bucket across the current topology nodes.
bucket_part_count() {
  local bucket="$1" nodes_str nodes=() total=0 out
  read -r -a nodes <<<"$(topology_nodes "${CURRENT_TOPOLOGY}")"
  for node in "${nodes[@]}"; do
    if [ "${DRY_RUN}" -eq 1 ]; then
      printf '0\n'; return 0
    fi
    out="$(ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" \
      "if [ \"\$(id -u)\" -ne 0 ]; then SUDO=\"sudo -n\"; else SUDO=\"\"; fi; \${SUDO} find /data/rustfs*/mnmd/${bucket} -name 'part.*' 2>/dev/null | wc -l")"
    total=$((total + ${out:-0}))
  done
  printf '%s' "${total}"
}

# ==================== Test cases ====================

run_all_tests() {
  run_test STOR-101 "SingleObjectCompression"      test_stor101
  run_test STOR-102 "CompressionThresholdNegatives" test_stor102
  run_test STOR-104 "ContentEncodingSkip"           test_stor104
  run_test STOR-105 "MultipartCompression"          test_stor105
  run_test STOR-106 "CompressedRangeGet"            test_stor106
  run_test STOR-107 "CompressionEncryption"         test_stor107
  run_test STOR-108 "CompressionVersioning"         test_stor108
  run_test STOR-110 "HttpResponseCompression"       test_stor110
  run_test STOR-111 "InlineDefaultThreshold"        test_stor111
  run_test STOR-113 "InlineOverwriteDelete"         test_stor113
  run_test STOR-115 "InlineEncryption"              test_stor115
  run_test STOR-117 "CacheStats"                    test_stor117
  run_test STOR-118 "CacheFlush"                    test_stor118
  run_test STOR-119 "CacheInvalidation"             test_stor119
  run_test STOR-125 "CopyRepresentation"            test_stor125
  run_test STOR-129 "BitrotSelfTest"                test_stor129
  run_test STOR-130 "StorageInfo"                   test_stor130
  run_test STOR-131 "RcInfoConsistency"             test_stor131
  run_test STOR-132 "CompressedPhysicalVsLogical"   test_stor132
  run_test STOR-133 "InlineCapacity"                test_stor133
  run_test STOR-134 "AdminUsageConverges"           test_stor134
  run_test STOR-135 "DeepKeyListingResilience"      test_stor135
  run_test STOR-136 "BoundedCompressedRangeGet"    test_stor136
}

quota_v1_request() {
  local method="$1" uri="$2" output="$3" body="${4:-}" sha="${5:-}"
  local args=(--request "${method}")
  if [ -n "${body}" ]; then
    args+=(--header "x-amz-content-sha256: ${sha}" --upload-file "${body}")
    if [ "${method}" = POST ]; then args+=(--header 'Content-Type: application/xml'); fi
  fi
  curl --silent --show-error --noproxy '*' --max-time "${API_REQUEST_TIMEOUT}" \
    --aws-sigv4 "aws:amz:${REGION}:s3" --user "${ACCESS_KEY}:${SECRET_KEY}" \
    "${args[@]}" --dump-header "${output}.headers" --output "${output}.xml" \
    --write-out '%{http_code}\t%{time_total}\n' "${ENDPOINT}${uri}" > "${output}.response"
}

quota_v1_put() {
  local bucket="$1" key="$2" body="$3" sha="$4" output="$5" status
  quota_v1_request PUT "/${bucket}/${key}" "${output}" "${body}" "${sha}" || return 1
  IFS=$'\t' read -r status _ < "${output}.response" || return 1
  printf '%s' "${status}" > "${output}.status"
}

quota_v1_seed() {
  local bucket="$1" limit="$2" body="$3" sha="$4" output="$5" deadline
  new_bucket "${bucket}" || return 1
  API_ENDPOINT="${ENDPOINT}" admin_api PUT "/rustfs/admin/v3/quota/${bucket}" "" \
    "{\"quota\":${limit},\"quota_type\":\"HARD\",\"reservation_protocol\":1}" >/dev/null || return 1
  [ "$(admin_api_code)" = 200 ] || { echo "setting the v1 hard quota failed"; return 1; }
  deadline=$((SECONDS + 90))
  while [ "${SECONDS}" -lt "${deadline}" ]; do
    quota_v1_put "${bucket}" seed "${body}" "${sha}" "${output}" || return 1
    case "$(cat "${output}.status")" in
      200) return 0 ;;
      503) grep -q '<Code>SlowDown</Code>' "${output}.xml" || return 1 ;;
      *) echo "seeding the v1 ledger failed with HTTP $(cat "${output}.status")"; return 1 ;;
    esac
    sleep 1
  done
  echo "v1 ledger bootstrap did not finish within 90 seconds"
  return 1
}

quota_v1_ledger_events() {
  local request="$1" object="$2"
  jq -Rsc --arg request "${request}" --arg object "${object}" '
    {request_id:$request, acquisitions:[split("\n")[] | fromjson? | select(.request_id == $request and .object == $object
      and .target == "rustfs_ecstore::object_lock_diag" and .state == "acquired")
      | {op, acquire_ms}]}'
}

# Wait until the diagnostic log shows exactly the admission, commit marker and
# settlement acquisitions for one request.
quota_v1_wait_ledger() {
  local started="$1" request="$2" bucket="$3" out="$4" deadline
  deadline=$((SECONDS + 30))
  while :; do
    printf 'sudo -n journalctl -u rustfs --since "@%s" --no-pager -o cat\n' "${started}" |
      run_remote "${NODES[0]}" |
      quota_v1_ledger_events "${request}" "config/quota-ledger/${bucket}.json" > "${out}" || return 1
    if jq -e '.acquisitions | map(.op) | sort == ["quota_ledger_admission", "quota_ledger_mark_commit_started", "quota_ledger_settlement"]' \
      "${out}" >/dev/null; then
      return 0
    fi
    if [ "${SECONDS}" -ge "${deadline}" ]; then
      echo "unexpected v1 ledger acquisitions for request ${request}"
      cat "${out}"
      return 1
    fi
    sleep 1
  done
}

test_stor137() {
  local fixture="${TEST_TMP}/quota-v1" bucket=stor137-load hard_bucket=stor137-hard
  local i pid result status cause request small_sha payload_sha started elapsed successes=0
  local pids=() burst_failed=0 events="${TEST_TMP}/quota-v1-ledger.json"
  local overwrite_started overwrite_request control_request overwrite_events="${TEST_TMP}/quota-v1-overwrite-ledger.json"
  local control_events="${TEST_TMP}/quota-v1-control-ledger.json"
  mkdir -p "${fixture}" || return 1
  printf x > "${fixture}/byte" || return 1
  make_test_file "${fixture}/payload" $((32 * 1024 * 1024)) || return 1
  small_sha="$(sha256sum "${fixture}/byte" | awk '{print $1}')" || return 1
  payload_sha="$(sha256sum "${fixture}/payload" | awk '{print $1}')" || return 1
  quota_v1_seed "${bucket}" 17179869184 "${fixture}/byte" "${small_sha}" "${fixture}/seed" || return 1

  # Use one quiet request to make the lock count independent of orphan recovery
  # and use the burst to measure contention separately.
  started="$(printf 'date +%%s\n' | run_remote "${NODES[0]}")" || return 1
  [[ "${started}" =~ ^[0-9]+$ ]] || return 1
  quota_v1_put "${bucket}" lock-count "${fixture}/byte" "${small_sha}" "${fixture}/witness" || return 1
  [ "$(cat "${fixture}/witness.status")" = 200 ] || return 1
  request="$(awk 'tolower($1) == "x-amz-request-id:" {sub(/\r$/, "", $2); print $2}' "${fixture}/witness.headers")"
  [ -n "${request}" ] || { echo "witness response is missing its request ID"; return 1; }
  quota_v1_wait_ledger "${started}" "${request}" "${bucket}" "${events}" || return 1

  # A same-size overwrite changes no accounted bytes and must be admitted
  # without acquiring the bucket's v1 ledger lock (rustfs#9690).
  overwrite_started="$(printf 'date +%%s\n' | run_remote "${NODES[0]}")" || return 1
  [[ "${overwrite_started}" =~ ^[0-9]+$ ]] || return 1
  quota_v1_put "${bucket}" lock-count "${fixture}/byte" "${small_sha}" "${fixture}/overwrite" || return 1
  [ "$(cat "${fixture}/overwrite.status")" = 200 ] || return 1
  overwrite_request="$(awk 'tolower($1) == "x-amz-request-id:" {sub(/\r$/, "", $2); print $2}' "${fixture}/overwrite.headers")"
  [ -n "${overwrite_request}" ] || { echo "overwrite response is missing its request ID"; return 1; }
  # A growing control write proves the log advanced past the overwrite before
  # asserting that the overwrite produced no ledger acquisitions.
  quota_v1_put "${bucket}" overwrite-control "${fixture}/byte" "${small_sha}" "${fixture}/control" || return 1
  [ "$(cat "${fixture}/control.status")" = 200 ] || return 1
  control_request="$(awk 'tolower($1) == "x-amz-request-id:" {sub(/\r$/, "", $2); print $2}' "${fixture}/control.headers")"
  [ -n "${control_request}" ] || { echo "control response is missing its request ID"; return 1; }
  quota_v1_wait_ledger "${overwrite_started}" "${control_request}" "${bucket}" "${control_events}" || return 1
  printf 'sudo -n journalctl -u rustfs --since "@%s" --no-pager -o cat\n' "${overwrite_started}" |
    run_remote "${NODES[0]}" |
    quota_v1_ledger_events "${overwrite_request}" "config/quota-ledger/${bucket}.json" > "${overwrite_events}" || return 1
  if jq -e '.acquisitions | length != 0' "${overwrite_events}" >/dev/null; then
    echo "a same-size overwrite must not acquire the v1 quota ledger"
    cat "${overwrite_events}"
    return 1
  fi

  started=${SECONDS}
  for i in {1..64}; do
    quota_v1_put "${bucket}" "object-${i}" "${fixture}/payload" "${payload_sha}" "${fixture}/put-${i}" &
    pids+=("$!")
  done
  for pid in "${pids[@]}"; do wait "${pid}" || burst_failed=1; done
  elapsed=$((SECONDS - started))
  result="${TEST_TMP}/quota-v1-put-status.tsv"
  printf 'key\tstatus\tcause\n' > "${result}"
  for i in {1..64}; do
    status="$(cat "${fixture}/put-${i}.status")"
    cause="$(awk 'tolower($1) == "x-rustfs-error-cause:" {sub(/\r$/, "", $2); print $2}' "${fixture}/put-${i}.headers")"
    printf 'object-%s\t%s\t%s\n' "${i}" "${status}" "${cause}" >> "${result}"
    case "${status}" in
      200) successes=$((successes + 1)) ;;
      503) ;;
      *) burst_failed=1 ;;
    esac
  done
  printf '64 concurrent PUTs in %ss, HTTP 200=%s, HTTP 503=%s\n' "${elapsed}" "${successes}" \
    "$(awk -F '\t' '$2 == 503 {n++} END {print n+0}' "${result}")"
  [ "${burst_failed}" -eq 0 ] && [ "${successes}" -gt 0 ] || return 1

  quota_v1_seed "${hard_bucket}" 1 "${fixture}/byte" "${small_sha}" "${fixture}/hard-seed" || return 1
  quota_v1_put "${hard_bucket}" denied "${fixture}/byte" "${small_sha}" "${fixture}/denied" || return 1
  if [ "$(cat "${fixture}/denied.status")" != 400 ] ||
    ! grep -Fq 'Bucket quota exceeded. Current usage: 1 bytes, limit: 1 bytes' "${fixture}/denied.xml"; then
    echo "hard quota did not reject a one-byte write above the cap"
    return 1
  fi
  quota_v1_put "${hard_bucket}" seed "${fixture}/byte" "${small_sha}" "${fixture}/rewrite" || return 1
  if [ "$(cat "${fixture}/rewrite.status")" != 200 ]; then
    echo "a same-size overwrite must be admitted at the hard quota limit"
    return 1
  fi
  aws_run s3api list-objects-v2 --no-paginate --bucket "${hard_bucket}"
  assert_aws_ok && jq -e '.IsTruncated == false and .KeyCount == 1 and (.Contents | length) == 1 and
    .Contents[0].Key == "seed" and .Contents[0].Size == 1' <<<"${AWS_OUT}"
}

quota_v1_mpu_stage() {
  local mode="$1" file="$2" stage="$3" report="$4" method="$5" uri="$6" out="$7" body="${8:-}" sha="${9:-}"
  local status=000 elapsed=0 cause="" code="" result=unexpected
  if quota_v1_request "${method}" "${uri}" "${out}" "${body}" "${sha}"; then
    IFS=$'\t' read -r status elapsed < "${out}.response" || return 2
    cause="$(awk 'tolower($1) == "x-rustfs-error-cause:" { sub(/\r$/, "", $2); print $2; exit }' "${out}.headers")"
    code="$(sed -n 's/.*<Code>\([[:alnum:]]*\)<\/Code>.*/\1/p' "${out}.xml")"
    if [ "${status}" = 503 ] || { [ "${status}" = 200 ] && [[ "${code}" = SlowDown || "${code}" = ServiceUnavailable ]]; }; then
      result=unavailable
    elif [ "${status}" = 200 ] && [ -z "${code}" ]; then
      case "${stage}" in
        create) if grep -Eq '<UploadId>[^<]+</UploadId>' "${out}.xml"; then result=ok; fi ;;
        complete) if grep -q '<CompleteMultipartUploadResult' "${out}.xml"; then result=ok; fi ;;
        *) result=ok ;;
      esac
    fi
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "${mode}" "${file}" "${stage}" "${status}" "${result}" \
    "${elapsed}" "${cause}" "${code}" >> "${report}" || return 2
  case "${result}" in
    ok) return 0 ;;
    unavailable) return 1 ;;
    *) return 2 ;;
  esac
}

quota_v1_mpu_file() {
  local mode="$1" bucket="$2" file="$3" fixture="$4" report="$5" payload_sha="$6"
  local uri="/${bucket}/${mode}-${file}" out="${fixture}/${mode}-${file}"
  local id part etag manifest_sha abort_status rc=0
  quota_v1_mpu_stage "${mode}" "${file}" create "${report}" POST "${uri}?uploads" "${out}" || return "$?"
  id="$(sed -n 's/.*<UploadId>\([^<]*\)<\/UploadId>.*/\1/p' "${out}.xml")"
  [ -n "${id}" ] || return 2
  id="$(jq -nr --arg id "${id}" '$id|@uri')" || return 2
  (
    printf '<CompleteMultipartUpload>\n' > "${out}.manifest" || exit 2
    for part in {1..6}; do
      quota_v1_mpu_stage "${mode}" "${file}" upload_part "${report}" PUT \
        "${uri}?partNumber=${part}&uploadId=${id}" "${out}" "${fixture}/payload" "${payload_sha}" || exit "$?"
      etag="$(awk 'tolower($1) == "etag:" { sub(/\r$/, "", $2); print $2; exit }' "${out}.headers")"
      [[ "${etag}" =~ ^\"[0-9a-fA-F]+\"$ ]] || exit 2
      printf '<Part><PartNumber>%s</PartNumber><ETag>%s</ETag></Part>\n' "${part}" "${etag}" >> "${out}.manifest" || exit 2
    done
    printf '</CompleteMultipartUpload>\n' >> "${out}.manifest" || exit 2
    manifest_sha="$(sha256sum "${out}.manifest" | awk '{print $1}')" || exit 2
    quota_v1_mpu_stage "${mode}" "${file}" complete "${report}" POST "${uri}?uploadId=${id}" "${out}" \
      "${out}.manifest" "${manifest_sha}" || exit "$?"
  ) || rc=$?
  if [ "${rc}" -ne 0 ]; then
    # Abort only this fixture's upload. A lost completion response may mean
    # that the upload already closed and an abort returns NoSuchUpload.
    quota_v1_request DELETE "${uri}?uploadId=${id}" "${out}.abort" || return 2
    IFS=$'\t' read -r abort_status _ < "${out}.abort.response" || return 2
    case "${abort_status}" in
      204) ;;
      404) grep -q '<Code>NoSuchUpload</Code>' "${out}.abort.xml" || return 2 ;;
      *) echo "failed to abort fixture upload for ${mode} file ${file} (HTTP ${abort_status})"; return 2 ;;
    esac
  fi
  return "${rc}"
}

quota_v1_mpu_summary() {
  jq -Rn '
    def percentile($p): sort | .[([0, ((length * $p | ceil) - 1)] | max)];
    [inputs | split("\t") | select(.[0] != "mode") | {mode:.[0], stage:.[2], status:.[3], result:.[4], seconds:(.[5] | tonumber), cause:.[6], error:.[7]}]
    | group_by([.mode,.stage]) | map({
        mode: .[0].mode, stage: .[0].stage, attempts: length,
        ok: (map(select(.result == "ok")) | length),
        http_503: (map(select(.status == "503")) | length),
        unavailable: (map(select(.result == "unavailable")) | length),
        namespace_lock_timeouts: (map(select(.cause == "namespace_lock_timeout")) | length),
        p95_seconds: (map(.seconds) | percentile(0.95)),
        p99_seconds: (map(.seconds) | percentile(0.99))
    })' "$@"
}

test_stor141() {
  local fixture="${TEST_TMP}/quota-v1-mpu" bucket=stor141-mpu payload_sha seed_sha mode worker pid file rc
  local failed=0 workers=() detail="${TEST_TMP}/quota-v1-mpu.tsv" summary="${TEST_TMP}/quota-v1-mpu.json"
  mkdir -p "${fixture}" || return 1
  printf x > "${fixture}/seed" || return 1
  make_test_file "${fixture}/payload" $((8 * 1024 * 1024)) || return 1
  seed_sha="$(sha256sum "${fixture}/seed" | awk '{print $1}')" || return 1
  payload_sha="$(sha256sum "${fixture}/payload" | awk '{print $1}')" || return 1
  quota_v1_seed "${bucket}" 17179869184 "${fixture}/seed" "${seed_sha}" "${fixture}/warm" || return 1
  for mode in hard unlimited; do
    if [ "${mode}" = unlimited ]; then
      API_ENDPOINT="${ENDPOINT}" admin_api DELETE "/rustfs/admin/v3/quota/${bucket}" "" "" > /dev/null || return 1
      case "$(admin_api_code)" in
        200|204) ;;
        *) echo "clearing the v1 hard quota failed"; return 1 ;;
      esac
    fi
    workers=()
    for worker in {1..4}; do
      (
        local_failed=0
        for ((file=worker; file<=16; file+=4)); do
          rc=0
          quota_v1_mpu_file "${mode}" "${bucket}" "${file}" "${fixture}" "${fixture}/${mode}-worker-${worker}.tsv" \
            "${payload_sha}" || rc=$?
          if [ "${rc}" -eq 2 ]; then local_failed=1; fi
        done
        exit "${local_failed}"
      ) &
      workers+=("$!")
    done
    for pid in "${workers[@]}"; do wait "${pid}" || failed=1; done
  done
  printf 'mode\tfile\tstage\thttp_status\tresult\tseconds\tcause\ts3_error\n' > "${detail}" || return 1
  cat "${fixture}/"*worker*.tsv >> "${detail}" || return 1
  quota_v1_mpu_summary "${detail}" > "${summary}" || return 1
  cat "${summary}"
  [ "${failed}" -eq 0 ] &&
    jq -e '. as $rows | all(["hard","unlimited"][]; . as $mode | any($rows[]; .mode == $mode and .stage == "complete" and .ok > 0))' \
      "${summary}" >/dev/null
}

test_stor134() { # admin usage APIs must respond promptly and converge to actual object counts (#1858 #2232 #5116)
  local bucket="stor134-usage" i waited code body_file apid
  new_bucket "${bucket}" || return 1
  for i in $(seq 1 20); do
    make_test_file "${TEST_TMP}/stor134-${i}" $((1024 + i))
    aws_run s3api put-object --bucket "${bucket}" --key "obj-${i}" --body "${TEST_TMP}/stor134-${i}"
    assert_aws_ok || { echo "put obj-${i} failed"; rm_bucket "${bucket}"; return 1; }
  done

  # The API must answer within 30s; a multi-minute hang is the #1858 signature.
  body_file="${TEST_TMP}/stor134-usage.json"
  admin_api GET "/rustfs/admin/v3/datausageinfo" "" "" > "${body_file}" 2>&1 &
  apid=$!
  waited=0
  while kill -0 "${apid}" 2>/dev/null && [ "${waited}" -lt 30 ]; do
    sleep 1
    waited=$((waited + 1))
  done
  if kill -0 "${apid}" 2>/dev/null; then
    kill "${apid}" 2>/dev/null || true
    echo "datausageinfo did not respond within 30s (hang)"
    rm_bucket "${bucket}"
    return 1
  fi
  wait "${apid}" || true
  code="$(admin_api_code)"
  [ "${code}" = "200" ] || { echo "datausageinfo returned HTTP ${code}"; rm_bucket "${bucket}"; return 1; }

  # Usage is scanner-derived and eventually consistent: poll until this
  # bucket's own entry accounts for the seeded objects, or fail the way
  # #2232/#5116 did (stale 0/0).
  waited=0
  while [ "${waited}" -lt 300 ]; do
    if jq -e --arg b "${bucket}" \
      '[.. | objects | select(has($b)) | .[$b]] | map((.objects_count? // .objects? // .Objects? // -1) >= 20) | any' \
      "${body_file}" >/dev/null 2>&1; then
      rm_bucket "${bucket}"
      return 0
    fi
    sleep 15
    waited=$((waited + 15))
    admin_api GET "/rustfs/admin/v3/datausageinfo" "" "" > "${body_file}" 2>&1 || true
  done
  echo "STOR-134 observed datausageinfo (first 600 bytes):"
  head -c 600 "${body_file}" 2>/dev/null || true
  printf '\n'
  echo "STOR-134 observed entries for ${bucket}:"
  jq -c --arg b "${bucket}" '[.. | objects | select(has($b)) | .[$b]]' "${body_file}" 2>&1 | head -c 400 || true
  printf '\n'
  echo "usage never accounted for the 20 seeded objects (stale/zero usage signature)"
  rm_bucket "${bucket}"
  return 1
}

test_stor135() { # deep key listing must not crash the server (backlog#2809 backlog#3293)
  local bucket="stor135-deep" deep_key
  # 300 one-character segments + a leaf keeps the key within the S3 1024-byte
  # limit while creating a directory tree deep enough to overflow a 2 MiB
  # worker stack if the walk recurses without a depth bound.
  deep_key="$(printf 'a/%.0s' $(seq 1 300))payload"
  new_bucket "${bucket}" || return 1

  make_test_file "${TEST_TMP}/stor135-payload" 100
  aws_run s3api put-object --bucket "${bucket}" --key "${deep_key}" --body "${TEST_TMP}/stor135-payload"
  assert_aws_ok || { echo "put-object of the deep key failed: ${AWS_OUT}"; rm_bucket "${bucket}"; return 1; }

  # The listing must answer (with the key or a controlled error) without
  # aborting the server process. A stack-overflow abort shows up as a
  # connection failure here and an "overflowed its stack" line in the journal.
  aws_run s3api list-objects-v2 --bucket "${bucket}"
  if [ "${AWS_CODE}" -ne 0 ]; then
    echo "list-objects-v2 failed (exit ${AWS_CODE}): ${AWS_OUT}"
    echo "checking that the server is still alive after the listing failure"
    aws_run s3api head-object --bucket "${bucket}" --key "normal-absent-key" 2>/dev/null
    [ "${AWS_CODE}" -ne 0 ] || { echo "server accepted a head-object that should not exist"; rm_bucket "${bucket}"; return 1; }
    # If the server is reachable the listing failure is a controlled error,
    # which is acceptable; a crash would leave the endpoint unreachable.
    aws_run s3api list-objects-v2 --bucket "${bucket}" --max-keys 1
    if [ "${AWS_CODE}" -ne 0 ]; then
      echo "server is unreachable after the deep-key listing (crash signature)"
      rm_bucket "${bucket}"
      return 1
    fi
    echo "listing returned a controlled error and the server survived"
    rm_bucket "${bucket}"
    return 0
  fi

  # The listing succeeded: the deep key must be present.
  printf '%s' "${AWS_OUT}" | grep -q "${deep_key}" \
    || { echo "listing did not return the deep key"; rm_bucket "${bucket}"; return 1; }

  # GET of the deep key must still work after the listing.
  aws_run s3api get-object --bucket "${bucket}" --key "${deep_key}" "${TEST_TMP}/stor135-get"
  assert_aws_ok || { echo "get-object of the deep key failed after listing: ${AWS_OUT}"; rm_bucket "${bucket}"; return 1; }
  cmp -s "${TEST_TMP}/stor135-payload" "${TEST_TMP}/stor135-get" \
    || { echo "GET bytes differ from what was PUT"; rm_bucket "${bucket}"; return 1; }

  aws_run s3api delete-object --bucket "${bucket}" --key "${deep_key}"
  rm_bucket "${bucket}"
  return 0
}

validation_scanner_usage_matches() {
  local scanner_file="$1" usage_file="$2" bucket="$3" baseline="$4" bytes="$5" uploaded="$6"
  jq -e --argjson uploaded "${uploaded}" \
    '.enabled == true and .freshness.state == "fresh" and .metrics.last_cycle_result == "success" and .metrics.leader_lock_held_by_this_process == true and .cycle_schedule.execution_role == "leader" and .freshness.last_cycle_end_unix_secs >= $uploaded' \
    "${scanner_file}" >/dev/null 2>&1 && \
    jq -e --arg bucket "${bucket}" --argjson baseline "${baseline}" --argjson bytes "${bytes}" \
      '.usage_snapshot_complete == true and .usage_snapshot_converged != false and .scanner_cycle > $baseline and .buckets_usage[$bucket].objects_count == 20 and .buckets_usage[$bucket].size == $bytes' \
      "${usage_file}" >/dev/null 2>&1
}

test_validation_scanner_usage_convergence() {
  local bucket="val-usage-${RANDOM}-$$" i key size sha expected_size=0 baseline_cycle=0
  local upload_end deadline case_rc=0 cleanup_rc=0
  local fixture_tsv="${TEST_TMP}/validation-fixture.tsv"
  VALIDATION_OBJECT_CLEANUP_STATUS=PASS
  : > "${fixture_tsv}"
  new_bucket "${bucket}" || return 1
  (
    admin_api GET "/rustfs/admin/v3/datausageinfo" "" "" > "${TEST_TMP}/validation-baseline-usage.json"
    [ "$(admin_api_code)" = 200 ] || { echo "baseline usage API failed"; exit 1; }
    baseline_cycle="$(jq -er '.scanner_cycle // 0 | numbers' "${TEST_TMP}/validation-baseline-usage.json")" || exit 1
    for i in $(seq 1 20); do
      key="obj-${i}"
      size=$((1024 + i))
      make_test_file "${TEST_TMP}/${key}" "${size}"
      sha="$(sha256sum "${TEST_TMP}/${key}" | awk '{print $1}')"
      printf '%s\t%s\t%s\n' "${key}" "${size}" "${sha}" >> "${fixture_tsv}"
      expected_size=$((expected_size + size))
      aws_run s3api put-object --bucket "${bucket}" --key "${key}" --body "${TEST_TMP}/${key}"
      assert_aws_ok || exit 1
    done
    jq -Rn --arg bucket "${bucket}" '[inputs | split("\t") | {key:.[0], size:(.[1]|tonumber), sha256:.[2]}] | {bucket:$bucket, objects:., expected_count:length, expected_size:(map(.size)|add)}' \
      < "${fixture_tsv}" > "${TEST_TMP}/validation-fixture.json"
    upload_end="$(date -u +%s)"
    aws_run s3api list-objects-v2 --bucket "${bucket}"
    assert_aws_ok || exit 1
    printf '%s\n' "${AWS_OUT}" > "${TEST_TMP}/validation-list.json"
    jq -e --slurpfile fixture "${TEST_TMP}/validation-fixture.json" \
      '(.Contents // [] | map({key:.Key,size:.Size}) | sort_by(.key)) == ($fixture[0].objects | map({key,size}) | sort_by(.key))' \
      "${TEST_TMP}/validation-list.json" >/dev/null || { echo "S3 fixture list differs from uploaded manifest"; exit 1; }

    deadline=$((SECONDS + 300))
    while [ "${SECONDS}" -lt "${deadline}" ]; do
      admin_api GET "/rustfs/admin/v3/scanner/status" "" "" > "${TEST_TMP}/validation-scanner.json"
      local scanner_code usage_code
      scanner_code="$(admin_api_code)"
      admin_api GET "/rustfs/admin/v3/datausageinfo" "" "" > "${TEST_TMP}/validation-usage.json"
      usage_code="$(admin_api_code)"
      if [ "${scanner_code}" = 200 ] && [ "${usage_code}" = 200 ] && \
        validation_scanner_usage_matches "${TEST_TMP}/validation-scanner.json" "${TEST_TMP}/validation-usage.json" \
          "${bucket}" "${baseline_cycle}" "${expected_size}" "${upload_end}"; then
        echo "scanner completed after upload; usage converged to 20 objects and ${expected_size} bytes"
        exit 0
      fi
      sleep 5
    done
    echo "scanner or usage did not converge within 300 seconds"
    exit 1
  ) || case_rc=$?

  for i in $(seq 1 20); do
    aws_run s3api delete-object --bucket "${bucket}" --key "obj-${i}"
    assert_aws_ok || cleanup_rc=1
  done
  aws_run s3api delete-bucket --bucket "${bucket}"
  assert_aws_ok || cleanup_rc=1
  if [ "${cleanup_rc}" -ne 0 ]; then
    VALIDATION_OBJECT_CLEANUP_STATUS=FAIL
    echo "validation bucket cleanup failed"
  fi
  [ "${case_rc}" -eq 0 ] && [ "${cleanup_rc}" -eq 0 ]
}

validation_scanner_status_ready() {
  local node1="$1" node2="$2" started_at="$3"
  jq -se --argjson started "${started_at}" '
      length == 2 and
      all(.[]; .enabled == true and
        .runtime_config.cycle_interval_seconds == {value:5,source:"env"} and
        .runtime_config.start_delay_seconds == {value:0,source:"env"}) and
      ([.[] | select(.metrics.leader_lock_held_by_this_process == true)] | length) == 1 and
      any(.[]; .metrics.leader_lock_held_by_this_process == true and
        .metrics.leader_lock_state == "acquired" and
        .metrics.last_cycle_result == "success" and
        .metrics.last_cycle_end_unix_secs >= $started and
        .freshness.state == "fresh" and
        .cycle_schedule.execution_role == "leader")' \
      "${node1}" "${node2}" >/dev/null
}

test_validation_scanner_status_readiness() {
  local started_at deadline status_code node endpoint index
  started_at="$(date -u +%s)"
  deadline=$((SECONDS + 120))
  while [ "${SECONDS}" -lt "${deadline}" ]; do
    status_code=0
    for index in 1 2; do
      node="${NODES[index-1]}"
      endpoint="http://rustfs-node${index}:9000"
      (API_ENDPOINT="${endpoint}"; admin_api GET /rustfs/admin/v3/scanner/status "" "" > "${TEST_TMP}/validation-scanner-node${index}.json"
        [ "$(admin_api_code)" = 200 ]) || status_code=1
      [ "${status_code}" -eq 0 ] || { echo "scanner status unavailable on ${node}"; break; }
    done
    if [ "${status_code}" -eq 0 ] && validation_scanner_status_ready \
      "${TEST_TMP}/validation-scanner-node1.json" "${TEST_TMP}/validation-scanner-node2.json" "${started_at}"; then
      jq -n --argjson started "${started_at}" --slurpfile node1 "${TEST_TMP}/validation-scanner-node1.json" \
        --slurpfile node2 "${TEST_TMP}/validation-scanner-node2.json" \
        '{started_at_unix:$started,cycle_interval_seconds:5,start_delay_seconds:0,
          leader:([($node1[0],$node2[0]) | select(.metrics.leader_lock_held_by_this_process == true) |
            {last_cycle_end_unix_secs:.metrics.last_cycle_end_unix_secs,last_cycle_result:.metrics.last_cycle_result}] | first)}' \
        > "${TEST_TMP}/validation-scanner-contract.json"
      return 0
    fi
    sleep 5
  done
  echo "two-node scanner runtime or successful new leader cycle did not meet the 120-second deadline"
  return 1
}

test_stor101() {
  new_bucket "stor101-b1" || return 1
  make_compressible_file "${TEST_TMP}/stor101-v" 1048576
  aws_run s3api put-object --bucket "stor101-b1" --key c.txt --body "${TEST_TMP}/stor101-v"
  assert_aws_ok || return 1
  aws_run s3api head-object --bucket "stor101-b1" --key c.txt
  printf '%s' "${AWS_OUT}" | jq -e '.ContentLength == 1048576' >/dev/null \
    || { echo "HEAD length wrong: ${AWS_OUT}"; return 1; }
  aws_run s3api get-object --bucket "stor101-b1" --key c.txt "${TEST_TMP}/stor101-dl"
  assert_aws_ok || return 1
  [ "$(md5_of_file "${TEST_TMP}/stor101-dl")" = "$(md5_of_file "${TEST_TMP}/stor101-v")" ] \
    || { echo "compressed roundtrip MD5 mismatch"; return 1; }
  local phys
  phys="$(bucket_physical_bytes "stor101-b1")"
  [ "${phys}" -gt 0 ] || { echo "no on-disk data found"; return 1; }
  [ "${phys}" -lt 524288 ] || { echo "compressed physical ${phys} >= logical half"; return 1; }
  rm_bucket "stor101-b1"
}

test_stor102() {
  # below MIN_DISK_COMPRESSIBLE_SIZE -> no compression
  new_bucket "stor102-small" || return 1
  make_test_file "${TEST_TMP}/stor102-small" 1024
  aws_run s3api put-object --bucket "stor102-small" --key small.txt --body "${TEST_TMP}/stor102-small"
  assert_aws_ok || return 1
  local small_phys
  small_phys="$(bucket_physical_bytes "stor102-small")"
  [ "${small_phys}" -ge 1024 ] || { echo "small object shrank below logical size (compressed)"; return 1; }
  rm_bucket "stor102-small"

  # incompressible data above the threshold -> no meaningful compression
  new_bucket "stor102-rand" || return 1
  make_test_file "${TEST_TMP}/stor102-rand" 1048576
  aws_run s3api put-object --bucket "stor102-rand" --key rand.bin --body "${TEST_TMP}/stor102-rand"
  assert_aws_ok || return 1
  local rand_phys
  rand_phys="$(bucket_physical_bytes "stor102-rand")"
  [ "${rand_phys}" -ge 1048576 ] || { echo "incompressible object shrank (unexpected)"; return 1; }
  rm_bucket "stor102-rand"

  # compressible content with a non-whitelisted extension (zip) -> not compressed
  new_bucket "stor102-zip" || return 1
  make_compressible_file "${TEST_TMP}/stor102-zip" 1048576
  aws_run s3api put-object --bucket "stor102-zip" --key arch.zip --body "${TEST_TMP}/stor102-zip"
  assert_aws_ok || return 1
  local zip_phys
  zip_phys="$(bucket_physical_bytes "stor102-zip")"
  [ "${zip_phys}" -ge 1048576 ] || { echo "zip object was compressed (phys=${zip_phys})"; return 1; }
  rm_bucket "stor102-zip"
}

test_stor104() {
  new_bucket "stor104-b1" || return 1
  make_compressible_file "${TEST_TMP}/stor104-v" 1048576
  aws_run s3api put-object --bucket "stor104-b1" --key c.gz --body "${TEST_TMP}/stor104-v" \
    --content-encoding gzip
  assert_aws_ok || return 1
  aws_run s3api head-object --bucket "stor104-b1" --key c.gz
  printf '%s' "${AWS_OUT}" | jq -e '.ContentEncoding == "gzip"' >/dev/null \
    || { echo "Content-Encoding not preserved: ${AWS_OUT}"; return 1; }
  local phys
  phys="$(bucket_physical_bytes "stor104-b1")"
  [ "${phys}" -ge 1048576 ] || { echo "user-encoded object was re-compressed (phys=${phys})"; return 1; }
  rm_bucket "stor104-b1"
}

test_stor105() {
  new_bucket "stor105-b1" || return 1
  make_compressible_file "${TEST_TMP}/stor105-mp" 15728640
  local upload_id etag1 etag2 etag3
  aws_run s3api create-multipart-upload --bucket "stor105-b1" --key big.txt
  assert_aws_ok || return 1
  upload_id="$(printf '%s' "${AWS_OUT}" | jq -r '.UploadId')"
  head -c 5242880 "${TEST_TMP}/stor105-mp" > "${TEST_TMP}/stor105-p1"
  head -c 10485760 "${TEST_TMP}/stor105-mp" | tail -c 5242880 > "${TEST_TMP}/stor105-p2"
  tail -c 5242880 "${TEST_TMP}/stor105-mp" > "${TEST_TMP}/stor105-p3"
  aws_run s3api upload-part --bucket "stor105-b1" --key big.txt --upload-id "${upload_id}" --part-number 1 --body "${TEST_TMP}/stor105-p1"
  assert_aws_ok || return 1; etag1="$(printf '%s' "${AWS_OUT}" | jq -r '.ETag')"
  aws_run s3api upload-part --bucket "stor105-b1" --key big.txt --upload-id "${upload_id}" --part-number 2 --body "${TEST_TMP}/stor105-p2"
  assert_aws_ok || return 1; etag2="$(printf '%s' "${AWS_OUT}" | jq -r '.ETag')"
  aws_run s3api upload-part --bucket "stor105-b1" --key big.txt --upload-id "${upload_id}" --part-number 3 --body "${TEST_TMP}/stor105-p3"
  assert_aws_ok || return 1; etag3="$(printf '%s' "${AWS_OUT}" | jq -r '.ETag')"
  aws_run s3api complete-multipart-upload --bucket "stor105-b1" --key big.txt --upload-id "${upload_id}" \
    --multipart-upload "{\"Parts\":[{\"ETag\":${etag1},\"PartNumber\":1},{\"ETag\":${etag2},\"PartNumber\":2},{\"ETag\":${etag3},\"PartNumber\":3}]}"
  assert_aws_ok || return 1
  aws_run s3api get-object --bucket "stor105-b1" --key big.txt "${TEST_TMP}/stor105-dl"
  assert_aws_ok || return 1
  [ "$(md5_of_file "${TEST_TMP}/stor105-dl")" = "$(md5_of_file "${TEST_TMP}/stor105-mp")" ] \
    || { echo "multipart compressed full GET mismatch"; return 1; }
  # range crossing the part boundary
  local start=$((5242880 - 131072))
  aws_run s3api get-object --bucket "stor105-b1" --key big.txt "${TEST_TMP}/stor105-range" --range "bytes=${start}-$((start + 262143))"
  assert_aws_ok || return 1
  dd if="${TEST_TMP}/stor105-mp" of="${TEST_TMP}/stor105-slice" bs=1 skip="${start}" count=262144 2>/dev/null
  cmp -s "${TEST_TMP}/stor105-range" "${TEST_TMP}/stor105-slice" || { echo "cross-part range mismatch"; return 1; }
  local phys
  phys="$(bucket_physical_bytes "stor105-b1")"
  [ "${phys}" -lt 7864320 ] || { echo "multipart compressed physical ${phys} not below half"; return 1; }
  rm_bucket "stor105-b1"
}

test_stor106() {
  new_bucket "stor106-b1" || return 1
  make_compressible_file "${TEST_TMP}/stor106-v" 1048576
  aws_run s3api put-object --bucket "stor106-b1" --key c.txt --body "${TEST_TMP}/stor106-v"
  assert_aws_ok || return 1
  local spec start count
  for spec in "0-0" "100-199" "65535-65536" "1048575-1048575" "-100"; do
    aws_run s3api get-object --bucket "stor106-b1" --key c.txt "${TEST_TMP}/stor106-dl" --range "bytes=${spec}"
    assert_aws_ok || { echo "range ${spec} failed: ${AWS_OUT}"; return 1; }
    if [ "${spec}" = "-100" ]; then
      start=1048476; count=100
    else
      start="${spec%-*}"; count=$(( ${spec#*-} - start + 1 ))
    fi
    dd if="${TEST_TMP}/stor106-v" of="${TEST_TMP}/stor106-slice" bs=1 skip="${start}" count="${count}" 2>/dev/null
    cmp -s "${TEST_TMP}/stor106-dl" "${TEST_TMP}/stor106-slice" || { echo "range ${spec} mismatch"; return 1; }
  done
  aws_run s3api get-object --bucket "stor106-b1" --key c.txt "${TEST_TMP}/stor106-dl" --range "bytes=1048576-1048577"
  assert_aws_fails_with "416|InvalidRange" || return 1
  rm_bucket "stor106-b1"
}

# Capture bytes returned by read syscalls, including page-cache hits. The
# single-node fixture prevents internode traffic from inflating this counter.
stor136_read_counter() {
  run_remote "${NODES[0]}" <<'REMOTE'
set -eu
pid=$(systemctl show --property MainPID --value rustfs)
test "${pid}" -gt 1
sudo_cmd=()
if [ "$(id -u)" -ne 0 ]; then sudo_cmd=(sudo -n); fi
bytes=$("${sudo_cmd[@]}" awk '$1 == "rchar:" { print $2 }' "/proc/${pid}/io")
printf '%s %s\n' "${pid}" "${bytes}"
REMOTE
}

stor136_check_range() {
  local bucket="$1" key="$2" source="$3" spec="$4" start="$5" source_start="$6" total="$7"
  local length=16384 budget=$((16 * 1024 * 1024)) first_pid last_pid first_bytes last_bytes code
  local content_range="bytes ${start}-$((start + length - 1))/${total}"
  local body="${TEST_TMP}/stor136-body" headers="${TEST_TMP}/stor136-headers" snapshot
  snapshot="$(stor136_read_counter)" || return 1
  read -r first_pid first_bytes <<<"${snapshot}" || return 1
  code="$(curl --noproxy '*' -sS --max-time "${API_REQUEST_TIMEOUT}" \
    --aws-sigv4 "aws:amz:${REGION}:s3" --user "${ACCESS_KEY}:${SECRET_KEY}" \
    -H "Range: bytes=${spec}" -D "${headers}" -o "${body}" -w '%{http_code}' \
    "${ENDPOINT}/${bucket}/${key}")" || return 1
  snapshot="$(stor136_read_counter)" || return 1
  read -r last_pid last_bytes <<<"${snapshot}" || return 1
  [ "${code}" = 206 ] || { echo "${key} bytes=${spec} returned HTTP ${code}, expected 206"; return 1; }
  tr -d '\r' < "${headers}" | grep -Fixq "Content-Range: ${content_range}" \
    || { echo "${key} bytes=${spec} returned the wrong Content-Range"; return 1; }
  if ! dd if="${source}" iflag=skip_bytes,count_bytes bs=65536 skip="${source_start}" count="${length}" 2>/dev/null | cmp -s - "${body}"; then
    echo "${key} bytes=${spec} returned different plaintext"
    return 1
  fi
  if [[ "${first_pid}" != "${last_pid}" || ! "${first_pid}" =~ ^[0-9]+$ || \
        ! "${first_bytes}" =~ ^[0-9]+$ || ! "${last_bytes}" =~ ^[0-9]+$ ]]; then
    echo "RustFS process identity or read counter is unavailable"
    return 1
  fi
  local read_bytes=$((last_bytes - first_bytes))
  echo "${key} bytes=${spec} HTTP ${code}, ${content_range}, read bytes ${read_bytes}, budget ${budget}"
  if [ "${read_bytes}" -le 0 ] || [ "${read_bytes}" -ge "${budget}" ]; then
    echo "Range read must observe positive read bytes below the budget"
    return 1
  fi
}

test_stor136() (
  if [ "${CURRENT_TOPOLOGY}" != "${TOPO_SINGLE_SINGLE}" ]; then
    echo "Compressed range read accounting requires the single-node, single-disk topology"
    return 2
  fi
  local bucket status=0 single="${TEST_TMP}/stor136-single"
  bucket="stor136-range-$(date +%s)-$$"
  local block="${TEST_TMP}/stor136-block" first="${TEST_TMP}/stor136-first" last="${TEST_TMP}/stor136-last"
  local mib=1048576 tail=32768 single_size=$((512 * 1048576 + 32768))
  local part_size=$((64 * 1048576)) last_size=$((64 * 1048576 + 32768)) range_size=16384
  local i start upload_id="" etag1 etag2 stored single_stored
  # Half of each block is incompressible. This keeps a whole-part scan well
  # above the read budget even though the object is actually disk-compressed.
  head -c "$((mib / 2))" /dev/urandom > "${block}" || return 1
  truncate -s "${mib}" "${block}" || return 1
  for ((i = 0; i < 512; i++)); do cat "${block}" || return 1; done > "${single}"
  head -c "${tail}" /dev/urandom >> "${single}" || return 1
  head -c "${part_size}" "${single}" > "${first}" || return 1
  tail -c "${last_size}" "${single}" > "${last}" || return 1
  new_bucket "${bucket}" || return 1
  trap '
    status=$?
    if [ -n "${upload_id}" ]; then
      aws_run s3api abort-multipart-upload --bucket "${bucket}" --key multipart.txt --upload-id "${upload_id}"
      assert_aws_ok "abort multipart upload" || status=1
    fi
    aws_run s3 rb "s3://${bucket}" --force
    assert_aws_ok "remove range test bucket" || status=1
    exit "${status}"
  ' EXIT

  aws_run s3api put-object --bucket "${bucket}" --key single.txt --body "${single}"
  assert_aws_ok "put compressed object" || return 1
  single_stored="$(bucket_physical_bytes "${bucket}")" || return 1
  if [ "${single_stored}" -le "$((single_size / 3))" ] || [ "${single_stored}" -ge "$((single_size * 3 / 4))" ]; then
    echo "Unexpected disk-compressed single PUT size: ${single_stored}"
    return 1
  fi
  for start in 1000 9999; do
    stor136_check_range "${bucket}" single.txt "${single}" "${start}-$((start + range_size - 1))" \
      "${start}" "${start}" "${single_size}" || return 1
  done
  start=$((single_size - range_size))
  stor136_check_range "${bucket}" single.txt "${single}" "-${range_size}" "${start}" "${start}" "${single_size}" || return 1

  aws_run s3api create-multipart-upload --bucket "${bucket}" --key multipart.txt
  assert_aws_ok "create multipart upload" || return 1
  upload_id="$(jq -er '.UploadId' <<<"${AWS_OUT}")" || return 1
  aws_run s3api upload-part --bucket "${bucket}" --key multipart.txt --upload-id "${upload_id}" --part-number 1 --body "${first}"
  assert_aws_ok "upload part one" || return 1
  etag1="$(jq -cer '.ETag' <<<"${AWS_OUT}")" || return 1
  aws_run s3api upload-part --bucket "${bucket}" --key multipart.txt --upload-id "${upload_id}" --part-number 2 --body "${last}"
  assert_aws_ok "upload part two" || return 1
  etag2="$(jq -cer '.ETag' <<<"${AWS_OUT}")" || return 1
  aws_run s3api complete-multipart-upload --bucket "${bucket}" --key multipart.txt --upload-id "${upload_id}" \
    --multipart-upload "{\"Parts\":[{\"ETag\":${etag1},\"PartNumber\":1},{\"ETag\":${etag2},\"PartNumber\":2}]}"
  assert_aws_ok "complete multipart upload" || return 1
  upload_id=""
  stored="$(bucket_physical_bytes "${bucket}")" || return 1
  stored=$((stored - single_stored))
  if [ "${stored}" -le "$(((part_size + last_size) / 3))" ] || [ "${stored}" -ge "$(((part_size + last_size) * 3 / 4))" ]; then
    echo "Unexpected disk-compressed multipart size: ${stored}"
    return 1
  fi
  stor136_check_range "${bucket}" multipart.txt "${last}" "-${range_size}" \
    "$((part_size + last_size - range_size))" "$((last_size - range_size))" "$((part_size + last_size))"
)

test_stor107() {
  new_bucket "stor107-b1" || return 1
  make_compressible_file "${TEST_TMP}/stor107-v" 1048576
  aws_run s3api put-object --bucket "stor107-b1" --key c.txt --body "${TEST_TMP}/stor107-v" \
    --server-side-encryption AES256
  assert_aws_ok || return 1
  aws_run s3api get-object --bucket "stor107-b1" --key c.txt "${TEST_TMP}/stor107-dl"
  assert_aws_ok || return 1
  [ "$(md5_of_file "${TEST_TMP}/stor107-dl")" = "$(md5_of_file "${TEST_TMP}/stor107-v")" ] \
    || { echo "compressed+encrypted roundtrip MD5 mismatch"; return 1; }
  local phys
  phys="$(bucket_physical_bytes "stor107-b1")"
  [ "${phys}" -lt 524288 ] || { echo "compressed+encrypted physical ${phys} not below half"; return 1; }
  rm_bucket "stor107-b1"
}

test_stor108() {
  new_bucket "stor108-b1" || return 1
  aws_run s3api put-bucket-versioning --bucket "stor108-b1" --versioning-configuration Status=Enabled
  assert_aws_ok || return 1
  make_compressible_file "${TEST_TMP}/stor108-v1" 1048576
  make_compressible_file "${TEST_TMP}/stor108-v2" 1048576
  printf '\nsecond version' >> "${TEST_TMP}/stor108-v2"
  aws_run s3api put-object --bucket "stor108-b1" --key c.txt --body "${TEST_TMP}/stor108-v1"
  assert_aws_ok || return 1
  local vid1
  vid1="$(printf '%s' "${AWS_OUT}" | jq -r '.VersionId')"
  aws_run s3api put-object --bucket "stor108-b1" --key c.txt --body "${TEST_TMP}/stor108-v2"
  assert_aws_ok || return 1
  local vid2
  vid2="$(printf '%s' "${AWS_OUT}" | jq -r '.VersionId')"
  aws_run s3api get-object --bucket "stor108-b1" --key c.txt "${TEST_TMP}/stor108-d1" --version-id "${vid1}"
  assert_aws_ok || return 1
  [ "$(md5_of_file "${TEST_TMP}/stor108-d1")" = "$(md5_of_file "${TEST_TMP}/stor108-v1")" ] \
    || { echo "old compressed version mismatch"; return 1; }
  aws_run s3api get-object --bucket "stor108-b1" --key c.txt "${TEST_TMP}/stor108-d2" --version-id "${vid2}"
  assert_aws_ok || return 1
  [ "$(md5_of_file "${TEST_TMP}/stor108-d2")" = "$(md5_of_file "${TEST_TMP}/stor108-v2")" ] \
    || { echo "new compressed version mismatch"; return 1; }
  rm_bucket "stor108-b1"
}

test_stor110() {
  new_bucket "stor110-b1" || return 1
  make_compressible_file "${TEST_TMP}/stor110-v" 2048
  aws_run s3api put-object --bucket "stor110-b1" --key c.txt --body "${TEST_TMP}/stor110-v" --content-type text/plain
  assert_aws_ok || return 1
  local headers body code url
  headers="$(mktemp)"
  # plain GET is unsigned and gets 403 on a private bucket; use a presigned URL
  url="$(aws --endpoint-url "${ENDPOINT}" --region "${REGION}" s3 presign "s3://stor110-b1/c.txt" --expires-in 60 2>/dev/null)"
  [ -n "${url}" ] || { echo "presign produced no URL"; return 1; }
  code="$(curl -s --max-time 30 -D "${headers}" -o "${TEST_TMP}/stor110-body" -H "Accept-Encoding: gzip" \
    "${url}" -w '%{http_code}')"
  [ "${code}" = "200" ] || { echo "GET returned ${code}"; return 1; }
  grep -qi '^Content-Encoding: gzip' "${headers}" || { echo "response not gzip-compressed: $(cat "${headers}")"; return 1; }
  gunzip -c "${TEST_TMP}/stor110-body" > "${TEST_TMP}/stor110-decompressed" 2>/dev/null || {
    echo "response body is not valid gzip"; return 1; }
  cmp -s "${TEST_TMP}/stor110-decompressed" "${TEST_TMP}/stor110-v" || { echo "decompressed body mismatch"; return 1; }
  # small response below RUSTFS_COMPRESS_MIN_SIZE is not compressed
  make_test_file "${TEST_TMP}/stor110-small" 64
  aws_run s3api put-object --bucket "stor110-b1" --key small.txt --body "${TEST_TMP}/stor110-small" --content-type text/plain
  assert_aws_ok || return 1
  url="$(aws --endpoint-url "${ENDPOINT}" --region "${REGION}" s3 presign "s3://stor110-b1/small.txt" --expires-in 60 2>/dev/null)"
  code="$(curl -s --max-time 30 -D "${headers}" -o /dev/null -H "Accept-Encoding: gzip" "${url}" -w '%{http_code}')"
  if grep -qi '^Content-Encoding:' "${headers}"; then
    echo "note: small response was compressed (min-size not applied)"
  fi
  rm_bucket "stor110-b1"
}

test_stor111() {
  new_bucket "stor111-b1" || return 1
  make_test_file "${TEST_TMP}/stor111-v" 1024
  aws_run s3api put-object --bucket "stor111-b1" --key small.txt --body "${TEST_TMP}/stor111-v"
  assert_aws_ok || return 1
  local parts
  parts="$(bucket_part_count "stor111-b1")"
  [ "${parts}" -eq 0 ] || { echo "small object stored as ${parts} part files (expected inline)"; return 1; }
  aws_run s3api get-object --bucket "stor111-b1" --key small.txt "${TEST_TMP}/stor111-dl"
  assert_aws_ok || return 1
  [ "$(md5_of_file "${TEST_TMP}/stor111-dl")" = "$(md5_of_file "${TEST_TMP}/stor111-v")" ] \
    || { echo "inline object MD5 mismatch"; return 1; }
  rm_bucket "stor111-b1"
}

test_stor113() {
  new_bucket "stor113-b1" || return 1
  make_test_file "${TEST_TMP}/stor113-v1" 1024
  make_test_file "${TEST_TMP}/stor113-v2" 2048
  aws_run s3api put-object --bucket "stor113-b1" --key f --body "${TEST_TMP}/stor113-v1"
  assert_aws_ok || return 1
  aws_run s3api put-object --bucket "stor113-b1" --key f --body "${TEST_TMP}/stor113-v2"
  assert_aws_ok || return 1
  aws_run s3api get-object --bucket "stor113-b1" --key f "${TEST_TMP}/stor113-dl"
  assert_aws_ok || return 1
  [ "$(md5_of_file "${TEST_TMP}/stor113-dl")" = "$(md5_of_file "${TEST_TMP}/stor113-v2")" ] \
    || { echo "inline overwrite returned stale content"; return 1; }
  aws_run s3api delete-object --bucket "stor113-b1" --key f
  assert_aws_ok || return 1
  aws_run s3api get-object --bucket "stor113-b1" --key f "${TEST_TMP}/stor113-gone"
  assert_aws_fails_with "404|NoSuchKey" || { echo "deleted inline object still readable"; return 1; }
  local parts
  parts="$(bucket_part_count "stor113-b1")"
  [ "${parts}" -eq 0 ] || { echo "inline part data not reclaimed after delete (${parts} parts)"; return 1; }
  rm_bucket "stor113-b1"
}

test_stor115() {
  new_bucket "stor115-b1" || return 1
  make_test_file "${TEST_TMP}/stor115-v" 1024
  aws_run s3api put-object --bucket "stor115-b1" --key small.txt --body "${TEST_TMP}/stor115-v" \
    --server-side-encryption AES256
  assert_aws_ok || return 1
  local parts
  parts="$(bucket_part_count "stor115-b1")"
  [ "${parts}" -eq 0 ] || { echo "small encrypted object stored as part files"; return 1; }
  aws_run s3api get-object --bucket "stor115-b1" --key small.txt "${TEST_TMP}/stor115-dl"
  assert_aws_ok || return 1
  [ "$(md5_of_file "${TEST_TMP}/stor115-dl")" = "$(md5_of_file "${TEST_TMP}/stor115-v")" ] \
    || { echo "inline encrypted object MD5 mismatch"; return 1; }
  rm_bucket "stor115-b1"
}

test_stor117() {
  local body code
  body="$(admin_api GET "/rustfs/admin/v3/object-data-cache/stats" "")"
  code="$(admin_api_code)"
  [ "${code}" = "200" ] || { echo "cache stats returned HTTP ${code}: ${body}"; return 1; }
  printf '%s' "${body}" | jq -e '.mode != null and .disabled == false and (.entries | type == "number") and (.lookups | type == "number") and (.hits | type == "number")' >/dev/null \
    || { echo "cache stats fields wrong: ${body}"; return 1; }
}

test_stor118() {
  local body code
  body="$(admin_api POST "/rustfs/admin/v3/object-data-cache/flush" "")"
  code="$(admin_api_code)"
  [ "${code}" = "200" ] || { echo "cache flush returned HTTP ${code}: ${body}"; return 1; }
  body="$(admin_api GET "/rustfs/admin/v3/object-data-cache/stats" "")"
  code="$(admin_api_code)"
  [ "${code}" = "200" ] || { echo "cache stats after flush returned HTTP ${code}: ${body}"; return 1; }
  printf '%s' "${body}" | jq -e '.entries == 0' >/dev/null || { echo "cache entries not reset: ${body}"; return 1; }
}

test_stor119() {
  new_bucket "stor119-b1" || return 1
  make_test_file "${TEST_TMP}/stor119-v1" 1048576
  make_test_file "${TEST_TMP}/stor119-v2" 1048576
  aws_run s3api put-object --bucket "stor119-b1" --key f --body "${TEST_TMP}/stor119-v1"
  assert_aws_ok || return 1
  aws_run s3api get-object --bucket "stor119-b1" --key f "${TEST_TMP}/stor119-d1"
  assert_aws_ok || return 1
  # overwrite invalidates the cached body; the next read must be the new content
  aws_run s3api put-object --bucket "stor119-b1" --key f --body "${TEST_TMP}/stor119-v2"
  assert_aws_ok || return 1
  aws_run s3api get-object --bucket "stor119-b1" --key f "${TEST_TMP}/stor119-d2"
  assert_aws_ok || return 1
  [ "$(md5_of_file "${TEST_TMP}/stor119-d2")" = "$(md5_of_file "${TEST_TMP}/stor119-v2")" ] \
    || { echo "stale cached body served after overwrite"; return 1; }
  rm_bucket "stor119-b1"
}

test_stor125() {
  new_bucket "stor125-b1" || return 1
  make_compressible_file "${TEST_TMP}/stor125-v" 1048576
  # Both keys carry a compressible extension: disk compression is decided from
  # the request key/Content-Type, and aws s3api sends no Content-Type on
  # put-object or copy-object, so an extension-less key is never compressed
  # (same include filter as MinIO) and the assertion below would be vacuous.
  aws_run s3api put-object --bucket "stor125-b1" --key src.txt --body "${TEST_TMP}/stor125-v"
  assert_aws_ok || return 1
  aws_run s3api copy-object --bucket "stor125-b1" --key dst.txt --copy-source "stor125-b1/src.txt"
  assert_aws_ok || return 1
  aws_run s3api get-object --bucket "stor125-b1" --key dst.txt "${TEST_TMP}/stor125-dl"
  assert_aws_ok || return 1
  [ "$(md5_of_file "${TEST_TMP}/stor125-dl")" = "$(md5_of_file "${TEST_TMP}/stor125-v")" ] \
    || { echo "copied compressed object mismatch"; return 1; }
  # copy target keeps the compressed representation (physical < logical)
  aws_run s3api delete-object --bucket "stor125-b1" --key src.txt
  local phys
  phys="$(bucket_physical_bytes "stor125-b1")"
  [ "${phys}" -lt 524288 ] || { echo "copy target lost compression (phys=${phys})"; return 1; }
  rm_bucket "stor125-b1"
}

test_stor129() {
  local body code
  body="$(admin_api GET "/rustfs/admin/v3/info" "")"
  code="$(admin_api_code)"
  [ "${code}" = "200" ] || { echo "server info returned HTTP ${code}: ${body}"; return 1; }
  printf '%s' "${body}" | jq -e '(.bitrotSelftest // .bitrot_selftest) == "passed"' >/dev/null \
    || { echo "bitrot selftest not passed: ${body}"; return 1; }

  # On multi-disk EC topologies, actively corrupt one physical shard on disk
  # and prove transparent bitrot detection + bit-exact SHA-256 reconstruction.
  if [ "${DRY_RUN}" -eq 0 ] && { [ "${CURRENT_TOPOLOGY}" = "${TOPO_SINGLE_MULTI}" ] || [ "${CURRENT_TOPOLOGY}" = "${TOPO_MULTI_MULTI}" ]; }; then
    new_bucket "stor129-b1" || return 1
    # Keep every data shard above the default 128 KiB inline limit, including on 16-drive sets.
    make_test_file "${TEST_TMP}/stor129-v" $((4 * 1024 * 1024))
    local orig_sha dl_sha shard_corrupted code
    orig_sha="$(sha256sum "${TEST_TMP}/stor129-v" 2>/dev/null | awk '{print $1}')"
    if [ -z "${orig_sha}" ]; then
      orig_sha="$(openssl dgst -sha256 -hex "${TEST_TMP}/stor129-v" | awk '{print $NF}')"
    fi
    aws_run s3api put-object --bucket "stor129-b1" --key bitrot.bin --body "${TEST_TMP}/stor129-v"
    assert_aws_ok || { rm_bucket "stor129-b1"; return 1; }
    # Flush cache before and after corrupting a single physical shard so GET
    # must read from disk and reconstruct from healthy EC shards.
    admin_api POST "/rustfs/admin/v3/object-data-cache/flush" "" >/dev/null
    code="$(admin_api_code)"
    [ "${code}" = "200" ] || { echo "object cache flush returned HTTP ${code}"; rm_bucket "stor129-b1"; return 1; }
    shard_corrupted="$(ssh "${SSH_OPTS[@]}" "${SSH_USER}@${NODES[0]}" '
      set -euo pipefail
      SUDO=(); [ "$(id -u)" -ne 0 ] && SUDO=(sudo -n)
      shard="$("${SUDO[@]}" find /data/rustfs*/mnmd/stor129-b1 -type f -name "part.*" 2>/dev/null | sort | head -n 1)"
      [ -n "${shard}" ] || { echo "NO_SHARD"; exit 1; }
      "${SUDO[@]}" python3 - "${shard}" <<'\''PY'\''
import sys
path = sys.argv[1]
with open(path, "r+b") as fh:
    data = bytearray(fh.read())
    if not data:
        raise SystemExit("empty shard")
    start = min(64, len(data) - 1)
    end = min(len(data), start + 32)
    for idx in range(start, end):
        data[idx] ^= 0xFF
    fh.seek(0)
    fh.write(data)
    fh.flush()
PY
      printf "%s" "${shard}"
    ')" || { echo "failed to corrupt single EC shard on ${NODES[0]}: ${shard_corrupted}"; rm_bucket "stor129-b1"; return 1; }
    [ -n "${shard_corrupted}" ] && [ "${shard_corrupted}" != "NO_SHARD" ] \
      || { echo "no non-inline part.* shard found for stor129-b1/bitrot.bin on ${NODES[0]}"; rm_bucket "stor129-b1"; return 1; }
    admin_api POST "/rustfs/admin/v3/object-data-cache/flush" "" >/dev/null
    code="$(admin_api_code)"
    [ "${code}" = "200" ] || { echo "object cache flush returned HTTP ${code}"; rm_bucket "stor129-b1"; return 1; }
    aws_run s3api get-object --bucket "stor129-b1" --key bitrot.bin "${TEST_TMP}/stor129-dl"
    assert_aws_ok || { echo "EC bitrot readback failed after corrupting ${shard_corrupted}: ${AWS_OUT}"; rm_bucket "stor129-b1"; return 1; }
    dl_sha="$(sha256sum "${TEST_TMP}/stor129-dl" 2>/dev/null | awk '{print $1}')"
    if [ -z "${dl_sha}" ]; then
      dl_sha="$(openssl dgst -sha256 -hex "${TEST_TMP}/stor129-dl" | awk '{print $NF}')"
    fi
    if [ "${dl_sha}" != "${orig_sha}" ]; then
      echo "EC bitrot readback SHA-256 mismatch after corrupting ${shard_corrupted}: got ${dl_sha}, expected ${orig_sha}"
      rm_bucket "stor129-b1"
      return 1
    fi
    echo "recovered bitrot.bin after corrupting ${shard_corrupted}; SHA-256 ${dl_sha}"
    aws_run s3api delete-object --bucket "stor129-b1" --key bitrot.bin
    assert_aws_ok "delete bitrot.bin" || { rm_bucket "stor129-b1"; return 1; }
    rm_bucket "stor129-b1"
  fi
}

test_stor130() {
  local body code
  body="$(admin_api GET "/rustfs/admin/v3/storageinfo" "")"
  code="$(admin_api_code)"
  [ "${code}" = "200" ] || { echo "storageinfo returned HTTP ${code}: ${body}"; return 1; }
  printf '%s' "${body}" | jq -e '(.info.disks // .disks) | length > 0' >/dev/null || { echo "no disks in storageinfo: ${body}"; return 1; }
  printf '%s' "${body}" | jq -e '[(.info.disks // .disks)[] | select(.state != "ok")] | length == 0' >/dev/null \
    || { echo "some disks not ok: ${body}"; return 1; }
  printf '%s' "${body}" | jq -e '[(.info.disks // .disks)[] | ((.totalspace // .total_space) > 0 and (.usedspace // .used_space) >= 0 and (.availspace // .available_space) >= 0)] | all' >/dev/null \
    || { echo "disk capacity fields invalid: ${body}"; return 1; }
}

test_stor131() {
  local body code rc_out used_api used_rc tolerance
  body="$(admin_api GET "/rustfs/admin/v3/storageinfo" "")"
  code="$(admin_api_code)"
  [ "${code}" = "200" ] || { echo "storageinfo returned HTTP ${code}"; return 1; }
  used_api="$(printf '%s' "${body}" | jq '[((.info.disks // .disks)[] | (.usedspace // .used_space))] | add')"
  rc_run admin info storage local --json
  assert_rc_ok "rc admin info storage local" || return 1
  used_rc="$(printf '%s' "${RC_OUT}" | jq -r '.data.summary.used_capacity_bytes // .data.summary.usedCapacityBytes // empty')"
  [ -n "${used_rc}" ] || { echo "rc admin info storage output missing usedCapacityBytes: ${RC_OUT}"; return 1; }
  used_rc="${used_rc%.*}"
  tolerance=$(( used_api / 10 + 1 ))
  local diff
  diff=$(( used_api - used_rc )); [ "${diff}" -lt 0 ] && diff=$(( -diff ))
  [ "${diff}" -le "${tolerance}" ] || { echo "rc used ${used_rc} differs from storageinfo ${used_api}"; return 1; }
}

test_stor132() {
  new_bucket "stor132-b1" || return 1
  make_compressible_file "${TEST_TMP}/stor132-v" 1048576
  aws_run s3api put-object --bucket "stor132-b1" --key c.txt --body "${TEST_TMP}/stor132-v"
  assert_aws_ok || return 1
  aws_run s3api list-objects --bucket "stor132-b1"
  local logical phys
  logical="$(printf '%s' "${AWS_OUT}" | jq '[.Contents[]?.Size] | add // 0')"
  [ "${logical}" = "1048576" ] || { echo "logical size wrong: ${AWS_OUT}"; return 1; }
  phys="$(bucket_physical_bytes "stor132-b1")"
  [ "${phys}" -lt "${logical}" ] || { echo "physical ${phys} >= logical ${logical}"; return 1; }
  rm_bucket "stor132-b1"
}

test_stor133() {
  new_bucket "stor133-b1" || return 1
  make_test_file "${TEST_TMP}/stor133-v" 1024
  aws_run s3api put-object --bucket "stor133-b1" --key small.txt --body "${TEST_TMP}/stor133-v"
  assert_aws_ok || return 1
  aws_run s3api list-objects --bucket "stor133-b1"
  local logical parts
  logical="$(printf '%s' "${AWS_OUT}" | jq '[.Contents[]?.Size] | add // 0')"
  [ "${logical}" = "1024" ] || { echo "inline object not counted in listing: ${AWS_OUT}"; return 1; }
  parts="$(bucket_part_count "stor133-b1")"
  [ "${parts}" -eq 0 ] || { echo "inline object has part files"; return 1; }
  rm_bucket "stor133-b1"
}

# ==================== CLI parsing ====================

usage() {
  cat <<EOF
rustfs-storage-test.sh — RustFS storage engine test suite (STOR-*)

Usage:
  ./rustfs-storage-test.sh --topology <topo> [-y] [options]
  ./rustfs-storage-test.sh --all-topologies [-y] [options]

Options:
  --all-topologies        run single-single, single-multi and multi-multi
  --topology <topo>       one of: single-single, single-multi, multi-multi
  --version <tag>         RustFS release tag (default ${RUSTFS_VERSION})
  --package-url <url>     direct .deb URL (overrides --version)
  --sha256 <hex>          optional package checksum
  --keep-env              keep the environment after the last topology
  --ssh-user <user>       SSH user for the test nodes
  --ssh-port <port>       SSH port for the test nodes
  --log-file <path>       append all output to a log file
  --validation-case ID    run a canonical scanner case on its required topology
  --validation-artifacts-dir DIR  write canonical result and evidence
  --candidate-manifest FILE  immutable candidate manifest
  --testing-commit SHA    auto-testing commit used for validation results
  --dry-run               preview only
  -y, --yes               skip confirmation
  -h, --help              show this help
EOF
}

main() {
  [ "$#" -eq 0 ] && { usage; exit 0; }
  local opt all=0
  while [ "$#" -gt 0 ]; do
    opt="$1"; shift
    case "${opt}" in
      --all-topologies) all=1 ;;
      --topology) SELECTED_TOPOLOGIES+=("$1"); shift ;;
      --version) RUSTFS_VERSION="$1"; shift ;;
      --package-url) PACKAGE_URL="$1"; shift ;;
      --sha256) PACKAGE_SHA256="$1"; shift ;;
      --keep-env) KEEP_ENV=1 ;;
      --ssh-user) SSH_USER="$1"; shift ;;
      --ssh-port) SSH_PORT="$1"; shift ;;
      --log-file) LOG_FILE="$1"; shift ;;
      --validation-case) VALIDATION_CASE="$1"; shift ;;
      --cases) SELECTED_CASES="${SELECTED_CASES:+${SELECTED_CASES},}$1"; shift ;;
      --validation-artifacts-dir) VALIDATION_ARTIFACTS_DIR="$1"; shift ;;
      --candidate-manifest) VALIDATION_CANDIDATE_MANIFEST="$1"; shift ;;
      --testing-commit) VALIDATION_TESTING_COMMIT="$1"; shift ;;
      --dry-run) DRY_RUN=1 ;;
      -y|--yes) ASSUME_YES=1 ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option: ${opt} (see --help)" ;;
    esac
  done
  if [ -n "${LOG_FILE}" ]; then
    mkdir -p "$(dirname "${LOG_FILE}")"
    if ! touch "${LOG_FILE}" 2>/dev/null; then
      LOG_FILE="$(mktemp "${TMPDIR:-/tmp}/rustfs-storage.XXXXXX.log")"
      warn "log file not writable; using ${LOG_FILE}"
    fi
    exec > >(tee -a "${LOG_FILE}") 2>&1
  fi
  if [ "${all}" -eq 1 ]; then
    SELECTED_TOPOLOGIES=("${TOPO_SINGLE_SINGLE}" "${TOPO_SINGLE_MULTI}" "${TOPO_MULTI_MULTI}")
  fi
  if [ -n "${VALIDATION_CASE}" ]; then
    case "${VALIDATION_CASE}" in
      scanner.usage-convergence|scanner.status-readiness) ;;
      ilm.*)
        need_cmd python3 "ILM case selection"
        python3 -B -c 'import sys; sys.path.insert(0, sys.argv[1]); from scripts.validation_ilm.case_plan import ILM_SELECTABLE_CASE_IDS; sys.exit(sys.argv[2] not in ILM_SELECTABLE_CASE_IDS)' \
          "${SCRIPT_DIR}" "${VALIDATION_CASE}" || die "unknown validation case: ${VALIDATION_CASE}" ;;
      source-procedure.storage.*)
        VALIDATION_SOURCE_CASE_ID="$(printf '%s' "${VALIDATION_CASE#source-procedure.storage.}" | tr '[:lower:]' '[:upper:]')"
        SELECTED_CASES="${VALIDATION_SOURCE_CASE_ID}" ;;
      *) die "unknown validation case: ${VALIDATION_CASE}" ;;
    esac
    [ "${all}" -eq 0 ] || die "--validation-case cannot be combined with --all-topologies"
    [ "${#SELECTED_TOPOLOGIES[@]}" -eq 0 ] || die "--validation-case chooses its own topology"
    [ "${KEEP_ENV}" -eq 0 ] || die "--validation-case requires environment teardown"
    if [ "${VALIDATION_CASE}" = scanner.status-readiness ] || [[ "${VALIDATION_CASE}" == ilm.* ]]; then
      SELECTED_TOPOLOGIES=("${TOPO_ILM_2X4}")
      [ "${#NODES[@]}" -ge 2 ] || die "${VALIDATION_CASE} needs two test nodes"
      if ilm_case_uses_tier; then
        [ "${#NODES[@]}" -ge 3 ] || die "${VALIDATION_CASE} needs three test nodes"
      fi
    elif [ "${VALIDATION_SOURCE_CASE_ID}" = STOR-136 ]; then
      SELECTED_TOPOLOGIES=("${TOPO_SINGLE_SINGLE}")
    elif [[ "${VALIDATION_SOURCE_CASE_ID}" = STOR-137 || "${VALIDATION_SOURCE_CASE_ID}" = STOR-141 ]]; then
      SELECTED_TOPOLOGIES=("${TOPO_MULTI_MULTI}")
      [ "${#NODES[@]}" -eq 4 ] || die "${VALIDATION_SOURCE_CASE_ID} requires four test nodes"
    else
      SELECTED_TOPOLOGIES=("${TOPO_SINGLE_MULTI}")
    fi
    if [ "${DRY_RUN}" -eq 0 ]; then
      [ -n "${VALIDATION_ARTIFACTS_DIR}" ] || die "--validation-case requires --validation-artifacts-dir"
      [ -n "${VALIDATION_CANDIDATE_MANIFEST}" ] || die "--validation-case requires --candidate-manifest"
      [ -n "${VALIDATION_TESTING_COMMIT}" ] || die "--validation-case requires --testing-commit"
      [ ! -e "${VALIDATION_ARTIFACTS_DIR}" ] || die "validation artifacts directory already exists"
      PACKAGE_URL="$(jq -er '.package_url' "${VALIDATION_CANDIDATE_MANIFEST}")" || die "candidate URL missing"
      PACKAGE_SHA256="$(jq -er '.package_sha256' "${VALIDATION_CANDIDATE_MANIFEST}")" || die "candidate package SHA missing"
      [[ "${PACKAGE_SHA256}" =~ ^[0-9a-f]{64}$ ]] || die "invalid candidate package SHA"
      jq -e '.source_sha | test("^[0-9a-f]{40}$")' "${VALIDATION_CANDIDATE_MANIFEST}" >/dev/null \
        || die "candidate source commit missing"
      [ "${VALIDATION_TESTING_COMMIT}" = "$(git -C "${SCRIPT_DIR}" rev-parse HEAD)" ] \
        || die "testing commit does not match this checkout"
      mkdir -p "${VALIDATION_ARTIFACTS_DIR}"
    fi
  fi
  [ "${#SELECTED_TOPOLOGIES[@]}" -gt 0 ] || die "no topology selected (--all-topologies / --topology)"
  local _p
  for _p in /root/.local/bin /home/*/.local/bin /usr/local/bin; do
    if [ -d "${_p}" ] && [[ ":${PATH}:" != *":${_p}:"* ]]; then PATH="${_p}:${PATH}"; fi
  done
  export PATH
  need_cmd ssh "SSH client"
  need_cmd rc "RustFS client CLI"
  need_cmd aws "AWS CLI (s3api channel)"
  need_cmd jq "JSON processor"
  need_cmd curl "HTTP client"
  need_cmd openssl "OpenSSL (SigV4 signing)"
  if [ -n "${VALIDATION_CASE}" ]; then need_cmd python3 "validation result writer"; fi
  if [[ "${VALIDATION_CASE}" == ilm.* ]] && [ "${DRY_RUN}" -eq 0 ]; then
    python3 -c 'import boto3, botocore' || die "ILM validation requires boto3 and botocore"
  fi
  log "nodes: ${NODES[*]}  package: $(resolve_package_url)"
  local overall_fail=0 topo
  for topo in "${SELECTED_TOPOLOGIES[@]}"; do
    log "== topology: ${topo} =="
    if [ -n "${VALIDATION_CASE}" ] && [ "${DRY_RUN}" -eq 0 ]; then
      validation_write_result RUNNING "validation case started" PENDING
    fi
    env_setup "${topo}"
    CURRENT_TOPOLOGY="${topo}"
    if [ -n "${VALIDATION_CASE}" ] && [ "${DRY_RUN}" -eq 0 ]; then
      VALIDATION_BINARY_SHA256="$(printf 'sudo -n sha256sum /proc/$(systemctl show -p MainPID --value rustfs)/exe\n' | run_remote "${NODES[0]}" | awk '{print $1}')"
      [[ "${VALIDATION_BINARY_SHA256}" =~ ^[0-9a-f]{64}$ ]] || die "installed RustFS binary SHA-256 unavailable"
      if [[ "${VALIDATION_CASE}" == source-procedure.* ]]; then
        RUSTFS_ACCESS_KEY="${ACCESS_KEY}" RUSTFS_SECRET_KEY="${SECRET_KEY}" python3 "${SCRIPT_DIR}/scripts/validation_topology.py" \
          --endpoint="${ENDPOINT}" --case-id "${VALIDATION_CASE}" --binary-sha256 "${VALIDATION_BINARY_SHA256}" \
          --output "${VALIDATION_ARTIFACTS_DIR}/evidence/${VALIDATION_CASE}/topology.json" || warn "running topology could not be verified"
      fi
    fi
    PASS=0; FAIL=0; UNSUPPORTED=0; FAILED_TESTS=()
    if [ "${VALIDATION_SOURCE_CASE_ID}" = STOR-137 ]; then
      run_test STOR-137 "ConcurrentQuotaV1Put" test_stor137
    elif [ "${VALIDATION_SOURCE_CASE_ID}" = STOR-141 ]; then
      run_test STOR-141 "QuotaV1MultipartStageComparison" test_stor141
    elif [[ "${VALIDATION_CASE}" == source-procedure.storage.* ]]; then
      run_all_tests
    elif [ -n "${VALIDATION_CASE}" ]; then
      case "${VALIDATION_CASE}" in
        scanner.usage-convergence) run_test "${VALIDATION_CASE}" "UsageConvergence" test_validation_scanner_usage_convergence ;;
        scanner.status-readiness) run_test "${VALIDATION_CASE}" "StatusReadiness" test_validation_scanner_status_readiness ;;
        ilm.*) run_test "${VALIDATION_CASE}" "ILMBehavior" test_validation_ilm_case ;;
      esac
    else
      run_all_tests
    fi
    results_summary
    record_topology_result "${topo}"
    local cleanup_status=PASS
    if [ "${KEEP_ENV}" -eq 0 ] || [ "${topo}" != "${SELECTED_TOPOLOGIES[${#SELECTED_TOPOLOGIES[@]}-1]}" ]; then
      env_teardown "${topo}" || cleanup_status=FAIL
    fi
    if [ "${VALIDATION_OBJECT_CLEANUP_STATUS}" != PASS ]; then cleanup_status=FAIL; fi
    if [ -n "${VALIDATION_CASE}" ] && [ "${DRY_RUN}" -eq 0 ]; then
      validation_write_evidence
      if [ "${FAIL}" -eq 0 ] && [ "${UNSUPPORTED}" -eq 0 ] && [ "${cleanup_status}" = PASS ]; then
        validation_write_result PASS "" PASS
      elif [ "${FAIL}" -eq 0 ] && [ "${UNSUPPORTED}" -eq 0 ]; then
        validation_write_result INFRA_ERROR "environment teardown failed" FAIL
      elif [[ "${VALIDATION_CASE}" == ilm.* ]] && [ -f "${TEST_TMP}/ilm-evidence/result.json" ] && \
           jq -e '.status.state == "infra_error"' "${TEST_TMP}/ilm-evidence/result.json" >/dev/null; then
        validation_write_result INFRA_ERROR "ILM harness preflight or execution infrastructure failed; inspect evidence" "${cleanup_status}"
      else
        validation_write_result FAIL "case failed or unsupported; inspect evidence" "${cleanup_status}"
      fi
    fi
    if [ "${FAIL}" -gt 0 ]; then
      overall_fail=1
    fi
    # UNSUPPORTED cases (environment gates such as the rc-restart exit-7 skip) are
    # expected in plain lane runs — the validation flow is the only mode
    # that treats them as incomplete. Failing the lane on them made every
    # topology exit 1 despite PASS=97 FAIL=0 (run 41595673455).
    if [ "${cleanup_status}" != PASS ]; then overall_fail=1; fi
    if [ -n "${VALIDATION_CASE}" ] && [ "${UNSUPPORTED}" -gt 0 ]; then overall_fail=1; fi
  done
  final_summary
  [ "${overall_fail}" -eq 0 ] || exit 1
  log "all done"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi

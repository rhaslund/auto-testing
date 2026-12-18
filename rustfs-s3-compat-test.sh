#!/usr/bin/env bash
#
# rustfs-s3-compat-test.sh
# RustFS S3 compatibility test suite (backlog #2024)
#
# Runs the S3C-* cases (bucket/object/multipart/listing/versioning/lock/tags/
# lifecycle/policy/encryption/signing/conditional/errors) against a RustFS
# cluster in three topologies, in order:
#   1. single-node single-disk  (vm000, /data/rustfs1/mnmd)
#   2. single-node multi-disk   (vm000, /data/rustfs{1...4}/mnmd)
#   3. multi-node multi-disk    (vm000+vm001+vm002, 3x4)
#
# Driven from the admin host (heal). Environment setup follows the Obsidian
# note "RustFS Environment Setup.md"; each case has an explicit pass criterion and
# reports PASS / FAIL / UNSUPPORTED with error detail on failure.
#
# Usage:
#   ./rustfs-s3-compat-test.sh --all-topologies -y --package-url <deb url>
#   ./rustfs-s3-compat-test.sh --topology single-single -y --version 1.0.0-rc.4-preview.1
#   ./rustfs-s3-compat-test.sh --topology single-single -y --suite worm --package-url <deb url>
#   ./rustfs-s3-compat-test.sh --all-topologies --dry-run
# Deep Object Lock against an already-running endpoint (no deploy):
#   ./scripts/campaign/run-worm-object-lock.sh --endpoint http://127.0.0.1:9000
#
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Per-run temp dir (shared runners may leave stale /tmp files owned by other users)
TEST_TMP="$(mktemp -d "${TMPDIR:-/tmp}/rustfs-test.XXXXXX")"
trap 'rm -rf "${TEST_TMP}"' EXIT


# ==================== Configuration ====================
NODES=(vm000 vm001 vm002 vm003)                    # hardcoded per request
SSH_USER="${RUSTFS_SSH_USER:-azureuser}"
SSH_PORT="${RUSTFS_SSH_PORT:-22}"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -p "${SSH_PORT}")

RUSTFS_VERSION="${RUSTFS_VERSION:-1.0.0-rc.4-preview.1}"
PACKAGE_URL="${PACKAGE_URL:-}"
ARCH="${RUSTFS_ARCH:-amd64}"
PACKAGES_DIR="/home/rustfs/packages"
PACKAGE_FILE="rustfs.deb"
PACKAGE_SHA256="${PACKAGE_SHA256:-}"

ACCESS_KEY="${RUSTFS_ACCESS_KEY:-rustfs@test}"
SECRET_KEY="${RUSTFS_SECRET_KEY:-rustfs@test}"
REGION="us-east-1"
# Test SSE-S3 master key (base64 of a 32-byte key) and a dummy notify target so
# SSE-S3 and notification-config CRUD work without external services.
SSE_S3_MASTER_KEY="${RUSTFS_SSE_S3_MASTER_KEY:-MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=}"
# Public dummy host: the outbound policy rejects loopback notify targets; only
# config CRUD is tested, delivery is not asserted.
NOTIFY_WEBHOOK_ENDPOINT="${RUSTFS_NOTIFY_WEBHOOK_ENDPOINT:-http://example.com/notify}"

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

# Endpoint used by the S3 clients for each topology.
ENDPOINT_SINGLE_SINGLE="http://rustfs-node1:9000"
ENDPOINT_SINGLE_MULTI="http://rustfs-node1:9000"
ENDPOINT_MULTI_MULTI="http://rustfs-node1:9000"

# Volumes per topology (from the Obsidian setup note).
VOLUMES_SINGLE_SINGLE="/data/rustfs1/mnmd"
VOLUMES_SINGLE_MULTI="/data/rustfs{1...4}/mnmd"
VOLUMES_MULTI_MULTI="http://rustfs-node{1...4}:9000/data/rustfs{1...4}/mnmd"

SERVICE_TIMEOUT=300
POLL_INTERVAL=15

# ==================== Runtime options ====================
DRY_RUN=0
ASSUME_YES=0
KEEP_ENV=0
LOG_FILE=""
SELECTED_TOPOLOGIES=()
VALIDATION_CASE=""
VALIDATION_SELECTED_CASE=""
VALIDATION_ARTIFACTS_DIR=""
VALIDATION_CANDIDATE_MANIFEST=""
VALIDATION_TESTING_COMMIT=""
VALIDATION_OBJECT_CLEANUP_STATUS=PASS
VALIDATION_BINARY_SHA256=""
ENDPOINT=""
VOLUMES=""
S3_BULK_RESULTS_DIR="${RUSTFS_S3_BULK_RESULTS_DIR:-}"
S3_BULK_PROFILE="compatibility"
S3_BULK_KEY_SHAPE="short"
S3_BULK_KEY_BYTES=""
S3_BULK_PUT_TARGETS=""
S3_BULK_RESTART_HOOK="${RUSTFS_S3_BULK_RESTART_HOOK:-}"
S3_BULK_PYTHON="${RUSTFS_S3_BULK_PYTHON:-python3}"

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

# run_remote_all_of <node>... — run the stdin script on the given nodes in
# parallel; nonzero if any node fails (like run_remote_all but for a subset,
# e.g. only the nodes of the current topology).
run_remote_all_of() {
  local nodes=("$@") script pids=() i=0 fail=0
  script="$(cat)"
  for node in "${nodes[@]}"; do
    if [ "${DRY_RUN}" -eq 1 ]; then
      log "DRY-RUN: ssh ${SSH_USER}@${node} <<'REMOTE'"
      printf '%s\n' "${script}" | sed 's/^/    | /'
    else
      ( ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" 'bash -s' <<<"${script}" ) &
      pids[$i]=$!; i=$((i+1))
    fi
  done
  for pid in "${pids[@]}"; do wait "${pid}" || fail=1; done
  return "${fail}"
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
RUSTFS_NOTIFY_ENABLE=true
RUSTFS_NOTIFY_WEBHOOK_ENABLE_PRIMARY=true
RUSTFS_NOTIFY_WEBHOOK_ENDPOINT_PRIMARY=${NOTIFY_WEBHOOK_ENDPOINT}
RUSTFS_ADDRESS="${RUSTFS_ADDRESS}"
RUSTFS_CONSOLE_ADDRESS="${RUSTFS_CONSOLE_ADDRESS}"
RUSTFS_CONSOLE_ENABLE=${RUSTFS_CONSOLE_ENABLE}
RUSTFS_OBS_LOGGER_LEVEL=${RUSTFS_OBS_LOGGER_LEVEL}
RUSTFS_OBS_LOG_DIRECTORY="${RUSTFS_OBS_LOG_DIRECTORY}"
EOF
  if [ -n "${RUSTFS_OUTBOUND_ALLOW_ORIGINS:-}" ]; then
    printf 'RUSTFS_OUTBOUND_ALLOW_ORIGINS=%s\n' "${RUSTFS_OUTBOUND_ALLOW_ORIGINS}"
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

# Retry only dpkg lock contention. Other failures may have changed package state.
retry_dpkg_lock() {
  local deadline=$((SECONDS + $1)) output status
  shift
  while true; do
    if output=$("$@" 2>&1); then
      [[ -z "$output" ]] || printf '%s\n' "$output"
      return 0
    else
      status=$?
    fi
    printf '%s\n' "$output" >&2
    case "$output" in
      *"dpkg: error: dpkg frontend lock was locked by "*|*"dpkg: error: dpkg database lock was locked by "*) ;;
      *) return "$status" ;;
    esac
    (( SECONDS < deadline )) || return "$status"
    sleep 1
  done
}

# Clean a node: purge rustfs + remove data dirs (from the setup note's cleanup).
cleanup_node() {
  local node="$1"
  log "cleanup: purge ${RUSTFS_PACKAGE_NAME} and remove data dirs on ${node}"
  {
    printf 'set -euo pipefail\n'
    printf 'SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"\n'
    printf '${SUDO} systemctl stop %s 2>/dev/null || true\n' "${RUSTFS_SERVICE}"
    declare -f retry_dpkg_lock
    printf 'if ${SUDO} dpkg -l %s 2>/dev/null | grep -q "^ii"; then retry_dpkg_lock 120 ${SUDO} env LC_ALL=C dpkg -P %s; fi\n' "${RUSTFS_PACKAGE_NAME}" "${RUSTFS_PACKAGE_NAME}"
    printf 'for i in 1 2 3 4; do ${SUDO} rm -rf /data/rustfs${i}/mnmd; done\n'
    printf '${SUDO} rm -rf /var/log/rustfs\n'
  } | run_remote "${node}"
}

# Ensure volume dirs exist with the service user as owner.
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

# Expand a volume expression's {N...M} ranges (path part) into local paths.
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

# The node probe waits for object admission; liveness only checks the listener.
# Native restarts also require systemd to report every test node active.
wait_for_s3_readiness() {
  local deadline=$((SECONDS + SERVICE_TIMEOUT)) active node code
  while (( SECONDS < deadline )); do
    active=1
    for node in "$@"; do
      ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" "systemctl is-active --quiet ${RUSTFS_SERVICE}" 2>/dev/null || active=0
    done
    if [ "${active}" -eq 1 ] &&
      code="$(curl --noproxy '*' -s --max-time 5 -o /dev/null -w '%{http_code}' "${ENDPOINT}/minio/health/ready")" &&
      [ "${code}" = "200" ]; then
      log "S3 endpoint ready: ${ENDPOINT}"
      return 0
    fi
    sleep 1
  done
  echo "S3 endpoint ${ENDPOINT} was not ready within ${SERVICE_TIMEOUT}s" >&2
  return 1
}

env_setup() {
  local topo="$1" nodes_str nodes=() url script
  resolve_topology "${topo}"
  read -r -a nodes <<<"$(topology_nodes "${topo}")"
  url="$(resolve_package_url)"
  log "environment setup: topology=${topo} nodes=${nodes[*]} endpoint=${ENDPOINT}"

  # Clean slate on all three nodes (even if only some are used by this topology).
  for node in "${NODES[@]}"; do cleanup_node "${node}"; done

  # Download the package on the nodes used by this topology.
  script="$(cat <<EOF
set -euo pipefail
SUDO=""; [ "\$(id -u)" -ne 0 ] && SUDO="sudo -n"
\${SUDO} mkdir -p "${PACKAGES_DIR}"
curl -fSL --retry 3 -o "/tmp/${PACKAGE_FILE}" "${url}"
\${SUDO} install -m 0644 "/tmp/${PACKAGE_FILE}" "${PACKAGES_DIR}/${PACKAGE_FILE}"
\${SUDO} rm -f "/tmp/${PACKAGE_FILE}"
if [ -n "${PACKAGE_SHA256}" ]; then
  echo "${PACKAGE_SHA256}  ${PACKAGES_DIR}/${PACKAGE_FILE}" | sha256sum -c - || exit 1
fi
ls -lh "${PACKAGES_DIR}/${PACKAGE_FILE}"
EOF
)"
  printf '%s\n' "${script}" | run_remote_all

  # Install on the nodes used by this topology.
  script="$(declare -f retry_dpkg_lock
cat <<'EOF'
set -euo pipefail
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"
retry_dpkg_lock 120 ${SUDO} env LC_ALL=C dpkg -i --force-confold /home/rustfs/packages/rustfs.deb
${SUDO} systemctl daemon-reload
EOF
)"
  for node in "${nodes[@]}"; do printf '%s\n' "${script}" | run_remote "${node}"; done

  # Write config + dirs on the nodes used by this topology.
  for node in "${nodes[@]}"; do
    write_rustfs_config "${node}" "${VOLUMES}"
    ensure_volume_dirs "${node}" "${VOLUMES}"
  done

  start_and_wait_nodes "${nodes[@]}"

  if [ "${DRY_RUN}" -eq 0 ]; then
    wait_for_s3_readiness || die "S3 endpoint ${ENDPOINT} not ready"

    # rc alias (named "local" to match the backlog #2024 table) and AWS env.
    # Retry credential initialization after the node readiness probe succeeds.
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
  local topo="$1" nodes_str nodes=() failed=0 node
  read -r -a nodes <<<"$(topology_nodes "${topo}")"
  log "environment teardown: ${topo}"
  for node in "${NODES[@]}"; do cleanup_node "${node}" || failed=1; done
  return "${failed}"
}

# ==================== Server-domain / virtual-hosted-style helpers ====================

# Topology currently under test (set by main; needed by cases that touch
# every node of the topology, like S3C-1006's config restart).
CURRENT_TOPOLOGY=""

# Append RUSTFS_SERVER_DOMAINS to the config file on every topology node and
# restart the service. Empty arg removes the line (restore). The restart
# preserves the data dirs, so buckets survive; the caller must wait for the
# endpoint again if it needs readiness.
set_server_domains() {
  local domains="$1" nodes=() line
  read -r -a nodes <<<"$(topology_nodes "${CURRENT_TOPOLOGY}")"
  if [ -n "${domains}" ]; then line="RUSTFS_SERVER_DOMAINS=\"${domains}\""; fi
  log "setting RUSTFS_SERVER_DOMAINS='${domains}' on ${nodes[*]} (restart)"
  {
    printf 'set -euo pipefail\n'
    printf 'SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"\n'
    printf '${SUDO} sed -i "/^RUSTFS_SERVER_DOMAINS=/d" %s\n' "${RUSTFS_CONFIG_FILE}"
    if [ -n "${domains}" ]; then
      # Appended via heredoc + tee: the value contains spaces and colons, and
      # sudo cannot redirect, so sed append and >> are both awkward here.
      printf '${SUDO} tee -a %s >/dev/null <<"EOF_DOMAINS"\n%s\nEOF_DOMAINS\n' "${RUSTFS_CONFIG_FILE}" "${line}"
    fi
    printf '${SUDO} systemctl restart %s\n' "${RUSTFS_SERVICE}"
  } | run_remote_all_of "${nodes[@]}" || { echo "failed to set RUSTFS_SERVER_DOMAINS"; return 1; }
  wait_for_s3_readiness "${nodes[@]}"
}

# Restart all nodes in the active topology and wait for S3 readiness without
# mutating on-disk bucket data. Operators running outside systemd/SSH can supply
# S3C_RESTART_HOOK to override the restart mechanism.
restart_topology_nodes() {
  if [ -n "${S3C_RESTART_HOOK:-}" ]; then
    sh -c "${S3C_RESTART_HOOK}" || { echo "S3C_RESTART_HOOK failed"; return 1; }
    wait_for_s3_readiness
    return $?
  fi
  local nodes=()
  read -r -a nodes <<<"$(topology_nodes "${CURRENT_TOPOLOGY}")"
  log "restarting ${RUSTFS_SERVICE} on ${nodes[*]}"
  {
    printf 'set -euo pipefail\n'
    printf 'SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"\n'
    printf '${SUDO} systemctl restart %s\n' "${RUSTFS_SERVICE}"
  } | run_remote_all_of "${nodes[@]}" || { echo "failed to restart ${RUSTFS_SERVICE}"; return 1; }
  wait_for_s3_readiness "${nodes[@]}"
}

# Like s3_signed_curl but sends a virtual-hosted-style Host header (<bucket>
# .<domain>[:port]) so the server must resolve the bucket from the host, not
# the path. Prints the HTTP status code; body lands in ${TEST_TMP}/curl.out.
vhost_curl() {
  local vhost="$1" method="$2" path="$3"
  local host_port amz_date date_stamp canonical_headers signed_headers
  local canonical_request string_to_sign scope k_date k_region k_service k_signing signature
  local p="${path%%\?*}" q="${path#*\?}"
  [ "${q}" = "${path}" ] && q=""
  host_port="${ENDPOINT#*://}"
  amz_date="$(date -u +%Y%m%dT%H%M%SZ)"
  date_stamp="${amz_date:0:8}"
  canonical_headers="host:${vhost}
x-amz-content-sha256:UNSIGNED-PAYLOAD
x-amz-date:${amz_date}
"
  signed_headers="host;x-amz-content-sha256;x-amz-date"
  canonical_request="${method}
${p}
${q}
${canonical_headers}
${signed_headers}
UNSIGNED-PAYLOAD"
  scope="${date_stamp}/${REGION}/s3/aws4_request"
  string_to_sign="AWS4-HMAC-SHA256
${amz_date}
${scope}
$(printf '%s' "${canonical_request}" | openssl dgst -sha256 -hex 2>/dev/null | awk '{print $NF}')"
  k_date="$(printf '%s' "${date_stamp}" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$(printf 'AWS4%s' "${SECRET_KEY}" | od -An -vtx1 | tr -d ' \n')" -hex 2>/dev/null | awk '{print $NF}')"
  k_region="$(printf '%s' "${REGION}" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:${k_date}" -hex 2>/dev/null | awk '{print $NF}')"
  k_service="$(printf '%s' "s3" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:${k_region}" -hex 2>/dev/null | awk '{print $NF}')"
  k_signing="$(printf '%s' "aws4_request" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:${k_service}" -hex 2>/dev/null | awk '{print $NF}')"
  signature="$(printf '%s' "${string_to_sign}" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:${k_signing}" -hex 2>/dev/null | awk '{print $NF}')"
  curl -s -o "${TEST_TMP}/curl.out" -w '%{http_code}' \
    -H "Host: ${vhost}" \
    -H "x-amz-content-sha256: UNSIGNED-PAYLOAD" \
    -H "x-amz-date: ${amz_date}" \
    -H "Authorization: AWS4-HMAC-SHA256 Credential=${ACCESS_KEY}/${scope}, SignedHeaders=${signed_headers}, Signature=${signature}" \
    -X "${method}" "http://${host_port}${path}"
}

# ==================== Test harness ====================

PASS=0; FAIL=0; UNSUPPORTED=0; SCHEDULED=0
FAILED_TESTS=()
# Comma-separated case ids. Empty runs the whole suite. --suite worm sets
# S3C-602..605 so a campaign can select deep Object Lock without a new harness.
SELECTED_CASES=""

# run_test <id> <name> <function>
run_test() {
  local id="$1" name="$2" fn="$3" out rc
  if [ -n "${SELECTED_CASES:-}" ]; then
    case ",${SELECTED_CASES:-}," in
      *",${id},"*) ;;
      *) return 0 ;;
    esac
  fi
  SCHEDULED=$((SCHEDULED+1))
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

validation_observe_topology() {
  VALIDATION_BINARY_SHA256="$(run_remote "${NODES[0]}" <<'REMOTE' | awk '{print $1}'
set -eu
pid=$(systemctl show -p MainPID --value rustfs)
[ "$pid" -gt 1 ]
if [ "$(id -u)" -eq 0 ]; then sha256sum "/proc/$pid/exe"; else sudo -n sha256sum "/proc/$pid/exe"; fi
REMOTE
  )" || { VALIDATION_BINARY_SHA256=""; return 1; }
  [[ "${VALIDATION_BINARY_SHA256}" =~ ^[0-9a-f]{64}$ ]] || { VALIDATION_BINARY_SHA256=""; return 1; }
  RUSTFS_ACCESS_KEY="${ACCESS_KEY}" RUSTFS_SECRET_KEY="${SECRET_KEY}" python3 "${SCRIPT_DIR}/scripts/validation_topology.py" \
    --endpoint="${ENDPOINT}" --case-id "${VALIDATION_CASE}" --binary-sha256 "${VALIDATION_BINARY_SHA256}" \
    --output "${VALIDATION_ARTIFACTS_DIR}/evidence/${VALIDATION_CASE}/topology.json"
}

validation_write_evidence() {
  local evidence_dir="${VALIDATION_ARTIFACTS_DIR}/evidence/${VALIDATION_CASE}"
  local item
  mkdir -p "${evidence_dir}"
  cp "${TEST_TMP}/test.out" "${evidence_dir}/test.log"
  if [ "${VALIDATION_CASE}" = "s3.basic-object-round-trip" ]; then
    for item in validation-put.json validation-head.json validation-list.json validation-missing.txt; do
      if [ -f "${TEST_TMP}/${item}" ]; then cp "${TEST_TMP}/${item}" "${evidence_dir}/${item}"; fi
    done
  fi
}

validation_setup_exit() {
  local status="$1" topo="$2" cleanup=PASS
  trap - EXIT
  cat "${TEST_TMP}/setup.log" >&2
  # Keep the setup diagnostic even if the service never started.
  cp "${TEST_TMP}/setup.log" "${TEST_TMP}/test.out"
  env_teardown "$topo" || cleanup=FAIL
  validation_write_evidence
  validation_write_result INFRA_ERROR "environment setup failed (exit $status)" "$cleanup"
  rm -rf "${TEST_TMP}"
  exit "$status"
}

validation_write_result() {
  local verdict="$1" reason="$2" cleanup_status="$3"
  local result_file="${VALIDATION_ARTIFACTS_DIR}/cases/${VALIDATION_CASE}.json"
  local args=(
    "${SCRIPT_DIR}/scripts/validation_result.py"
    --case-id "${VALIDATION_CASE}"
    --profile "single-1disk"
    --result-file "${result_file}"
    --verdict "${verdict}"
    --cleanup-status "${cleanup_status}"
  )
  if [ -n "${reason}" ]; then args+=(--reason "${reason}"); fi
  if [ "${verdict}" != RUNNING ]; then
    [ -n "${VALIDATION_CANDIDATE_MANIFEST}" ] || die "validation result requires --candidate-manifest"
    [ -n "${VALIDATION_TESTING_COMMIT}" ] || die "validation result requires --testing-commit"
    args+=(
      --candidate-manifest "${VALIDATION_CANDIDATE_MANIFEST}"
      --rc-bin "$(command -v rc)"
      --testing-commit "${VALIDATION_TESTING_COMMIT}"
    )
    if [ -n "${VALIDATION_BINARY_SHA256}" ]; then args+=(--binary-sha256 "${VALIDATION_BINARY_SHA256}"); fi
    args+=(--evidence "evidence/${VALIDATION_CASE}/test.log")
  fi
  if [ "${verdict}" = PASS ]; then
    if [ "${VALIDATION_CASE}" = "s3.basic-object-round-trip" ]; then
      local item
      for item in validation-put.json validation-head.json validation-list.json validation-missing.txt; do
        args+=(--evidence "evidence/${VALIDATION_CASE}/${item}")
      done
    fi
  fi
  python3 "${args[@]}"
}

# rc helper: capture output + exit code. rc exit 7 = gated/unsupported.
rc_run() {
  # usage: rc_run <args...>; sets RC_OUT, RC_CODE
  RC_OUT="$(rc "$@" 2>&1)"; RC_CODE=$?
}

assert_rc_ok() {
  if [ "${RC_CODE}" -eq 7 ]; then echo "rc gated (exit 7): $*"; return 2; fi
  [ "${RC_CODE}" -eq 0 ] || { echo "rc failed (exit ${RC_CODE}): $*"; echo "${RC_OUT}"; return 1; }
}

assert_rc_code() {
  local expected="$1"; shift
  if [ "${RC_CODE}" -eq 7 ]; then echo "rc gated (exit 7): $*"; return 2; fi
  [ "${RC_CODE}" -eq "${expected}" ] || { echo "rc exit ${RC_CODE}, expected ${expected}: $*"; echo "${RC_OUT}"; return 1; }
}

# aws helper: capture stdout+stderr and http status is not directly available;
# rely on aws exit code and output. Sets AWS_OUT, AWS_CODE.
aws_run() {
  AWS_OUT="$(aws --endpoint-url "${ENDPOINT}" --region "${REGION}" "$@" 2>&1)"; AWS_CODE=$?
}

assert_aws_ok() {
  [ "${AWS_CODE}" -eq 0 ] || { echo "aws failed (exit ${AWS_CODE}): $*"; echo "${AWS_OUT}"; return 1; }
}

assert_aws_fails_with() {
  # $1: expected error substring
  local needle="$1"; shift
  [ "${AWS_CODE}" -ne 0 ] || { echo "aws unexpectedly succeeded: $*"; return 1; }
  printf '%s' "${AWS_OUT}" | grep -qiE "${needle}" \
    || { echo "aws error did not contain '${needle}': ${AWS_OUT}"; return 1; }
}

# SigV4-signed raw HTTP request (for cases aws CLI validates client-side, or
# when we need custom headers such as conditional writes). Uses the S3
# UNSIGNED-PAYLOAD marker. Prints the HTTP status code.
# usage: s3_signed_curl <method> <path> [-H <header>...] [--data <file>] [--presign]
s3_signed_curl() {
  S3_ACCESS_KEY="${ACCESS_KEY}" S3_SECRET_KEY="${SECRET_KEY}" \
    python3 - "${ENDPOINT}" "${REGION}" "${TEST_TMP}/curl.out" "$@" <<'PY_SIGN'
import argparse
import datetime
import hashlib
import hmac
import os
import subprocess
from urllib.parse import parse_qsl, quote, urlsplit

parser = argparse.ArgumentParser()
parser.add_argument('endpoint')
parser.add_argument('region')
parser.add_argument('output')
parser.add_argument('method')
parser.add_argument('path')
parser.add_argument('-H', dest='headers', action='append', default=[])
parser.add_argument('--data')
parser.add_argument('--presign', action='store_true')
parser.add_argument('--amz-date')
parser.add_argument('--tamper-signature', action='store_true')
args = parser.parse_args()
amz_date = args.amz_date or datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
date_stamp = amz_date[:8]
scope = f'{date_stamp}/{args.region}/s3/aws4_request'
headers = {'host': urlsplit(args.endpoint).netloc}
if not args.presign:
    headers.update({'x-amz-content-sha256': 'UNSIGNED-PAYLOAD', 'x-amz-date': amz_date})
for header in args.headers:
    name, separator, value = header.partition(':')
    name = name.strip().lower()
    if not separator or not name or name in ('host', 'authorization', 'x-amz-date', 'x-amz-content-sha256'):
        parser.error(f'invalid or signer-owned header: {name}')
    value = ' '.join(value.split())
    headers[name] = f'{headers[name]},{value}' if name in headers else value
signed_headers = ';'.join(sorted(headers))
canonical_headers = ''.join(f'{name}:{headers[name]}\n' for name in sorted(headers))
path, _, raw_query = args.path.partition('?')
query = parse_qsl(raw_query, keep_blank_values=True)
if args.presign:
    query.extend([
        ('X-Amz-Algorithm', 'AWS4-HMAC-SHA256'),
        ('X-Amz-Credential', f'{os.environ["S3_ACCESS_KEY"]}/{scope}'),
        ('X-Amz-Date', amz_date),
        ('X-Amz-Expires', '60'),
        ('X-Amz-SignedHeaders', signed_headers),
    ])
# Sort encoded pairs and send exactly the query that is signed, including
# extension parameters and credentials containing characters such as '@'.
canonical_query = '&'.join(f'{key}={value}' for key, value in sorted(
    (quote(key, safe='~'), quote(value, safe='~')) for key, value in query
))
canonical_request = '\n'.join([
    args.method, path, canonical_query, canonical_headers, signed_headers, 'UNSIGNED-PAYLOAD',
])
string_to_sign = '\n'.join([
    'AWS4-HMAC-SHA256', amz_date, scope, hashlib.sha256(canonical_request.encode()).hexdigest(),
])
key = ('AWS4' + os.environ['S3_SECRET_KEY']).encode()
for value in (date_stamp, args.region, 's3', 'aws4_request'):
    key = hmac.new(key, value.encode(), hashlib.sha256).digest()
signature = hmac.new(key, string_to_sign.encode(), hashlib.sha256).hexdigest()
if args.tamper_signature:
    flipped = '0' if signature[-1] != '0' else '1'
    signature = signature[:-1] + flipped
if args.presign:
    canonical_query += '&X-Amz-Signature=' + signature
else:
    headers['authorization'] = (
        f'AWS4-HMAC-SHA256 Credential={os.environ["S3_ACCESS_KEY"]}/{scope}, '
        f'SignedHeaders={signed_headers}, Signature={signature}'
    )
url = args.endpoint + path + ('?' + canonical_query if canonical_query else '')
command = ['curl', '-sS', '--max-time', '30', '-D', args.output + '.hdr', '-o', args.output, '-w', '%{http_code}']
if args.method == 'HEAD':
    command.insert(1, '-I')
for name, value in headers.items():
    command.extend(['-H', f'{name}: {value}'])
if args.data:
    command.extend(['--data-binary', '@' + args.data])
command.extend(['-X', args.method, url])
raise SystemExit(subprocess.call(command))
PY_SIGN
}

md5_of_file() {
  python3 - "$1" <<'PY_MD5'
import hashlib
import sys

digest = hashlib.md5()
with open(sys.argv[1], "rb") as stream:
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(block)
print(digest.hexdigest())
PY_MD5
}

utc_after() {
  python3 - "$1" "$2" <<'PY_DATE'
from datetime import datetime, timedelta, timezone
import sys

print((datetime.now(timezone.utc) + timedelta(hours=int(sys.argv[1]))).strftime(sys.argv[2]))
PY_DATE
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

# ==================== Test cases ====================

test_s3c1401() { # COPY-directive CopyObject keeps source metadata, ignores request-only fields (regression #5511)
  local code
  new_bucket "s3c1401-src" || return 1
  new_bucket "s3c1401-dst" || return 1
  make_test_file "${TEST_TMP}/s3c1401" 65536
  aws_run s3api put-object --bucket "s3c1401-src" --key f --body "${TEST_TMP}/s3c1401" \
    --content-type "application/x-rustfs-src" --cache-control "max-age=60" --metadata src=1
  assert_aws_ok || { echo "put src failed"; return 1; }
  code="$(s3_signed_curl PUT "/s3c1401-dst/f" \
    -H "x-amz-copy-source: /s3c1401-src/f" \
    -H "content-type: application/x-request-only" \
    -H "x-amz-meta-request-only: ignored")"
  [ "${code}" = "200" ] || { echo "COPY with metadata-like headers returned ${code}: $(head -c 200 "${TEST_TMP}/curl.out")"; return 1; }
  aws_run s3api head-object --bucket "s3c1401-dst" --key f
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e \
    '.ContentType == "application/x-rustfs-src" and .Metadata.src == "1" and (.Metadata | has("request-only") | not)' >/dev/null \
    || { echo "COPY did not preserve source metadata / drop request-only metadata: ${AWS_OUT}"; return 1; }
  rm_bucket "s3c1401-src"; rm_bucket "s3c1401-dst"
}

test_s3c1402() { # Content-Encoding: aws-chunked without decoded-content-length is a normal signed upload (regression #4962)
  local code
  new_bucket "s3c1402-b" || return 1
  make_test_file "${TEST_TMP}/s3c1402" 65536
  code="$(s3_signed_curl PUT "/s3c1402-b/f" -H "content-encoding: aws-chunked" --data "${TEST_TMP}/s3c1402")"
  [ "${code}" = "200" ] || { echo "aws-chunked PUT returned ${code}: $(head -c 200 "${TEST_TMP}/curl.out")"; return 1; }
  aws_run s3api head-object --bucket "s3c1402-b" --key f
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e '.ContentLength == 65536' >/dev/null \
    || { echo "wrong stored size: ${AWS_OUT}"; return 1; }
  aws_run s3api get-object --bucket "s3c1402-b" --key f "${TEST_TMP}/s3c1402-dl"
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/s3c1402-dl" "${TEST_TMP}/s3c1402" \
    || { echo "content mismatch"; return 1; }
  rm_bucket "s3c1402-b"
}

test_s3c1403() { # concurrent UploadPart must not fail while write quorum is met (regressions #6133 #6350)
  local bucket="s3c1403-b" parts=32 psize=5242880 up_id i rc=0
  local pids
  new_bucket "${bucket}" || return 1
  aws_run s3api create-multipart-upload --bucket "${bucket}" --key big
  assert_aws_ok || return 1
  up_id="$(printf '%s' "${AWS_OUT}" | jq -r '.UploadId // empty')"
  [ -n "${up_id}" ] || { echo "no UploadId"; return 1; }
  for ((i = 1; i <= parts; i++)); do make_test_file "${TEST_TMP}/s3c1403-p${i}" "${psize}"; done
  for ((i = 1; i <= parts; i++)); do
    aws --endpoint-url "${ENDPOINT}" --region "${REGION}" s3api upload-part \
      --bucket "${bucket}" --key big --upload-id "${up_id}" --part-number "${i}" \
      --body "${TEST_TMP}/s3c1403-p${i}" >"${TEST_TMP}/s3c1403-up${i}.json" 2>&1 &
    pids[${i}]=$!
  done
  for ((i = 1; i <= parts; i++)); do
    wait "${pids[${i}]}" || { echo "part ${i} failed:"; head -c 300 "${TEST_TMP}/s3c1403-up${i}.json"; rc=1; }
  done
  if [ "${rc}" -ne 0 ]; then
    aws_run s3api abort-multipart-upload --bucket "${bucket}" --key big --upload-id "${up_id}"
    rm_bucket "${bucket}"
    return 1
  fi
  {
    printf '{"Parts":['
    for ((i = 1; i <= parts; i++)); do
      if [ "${i}" -gt 1 ]; then printf ','; fi
      jq -c --argjson n "${i}" '{PartNumber: $n, ETag: .ETag}' "${TEST_TMP}/s3c1403-up${i}.json"
    done
    printf ']}'
  } > "${TEST_TMP}/s3c1403-complete.json"
  aws_run s3api complete-multipart-upload --bucket "${bucket}" --key big --upload-id "${up_id}" \
    --multipart-upload "file://${TEST_TMP}/s3c1403-complete.json"
  assert_aws_ok || { echo "complete failed: ${AWS_OUT}"; return 1; }
  aws_run s3api head-object --bucket "${bucket}" --key big
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e --argjson n "$((parts * psize))" '.ContentLength == $n' >/dev/null \
    || { echo "wrong object size: ${AWS_OUT}"; return 1; }
  aws_run s3api get-object --bucket "${bucket}" --key big "${TEST_TMP}/s3c1403-dl"
  assert_aws_ok || return 1
  if ! { for ((i = 1; i <= parts; i++)); do cat "${TEST_TMP}/s3c1403-p${i}" || exit 1; done; } |
    cmp -s - "${TEST_TMP}/s3c1403-dl"; then
    echo "assembled content mismatch"
    return 1
  fi
  rm_bucket "${bucket}"
}

test_s3c1404() { # re-deleting an object whose latest version is a delete marker must succeed (rustfs#8742)
  local bucket="s3c1404-b"
  new_bucket "${bucket}" || return 1
  aws_run s3api put-bucket-versioning --bucket "${bucket}" --versioning-configuration Status=Enabled
  assert_aws_ok "enable versioning" || { rm_bucket "${bucket}"; return 1; }
  make_test_file "${TEST_TMP}/s3c1404-v" 1024
  aws_run s3api put-object --bucket "${bucket}" --key f --body "${TEST_TMP}/s3c1404-v"
  assert_aws_ok "put-object f" || { rm_bucket "${bucket}"; return 1; }
  aws_run s3api delete-object --bucket "${bucket}" --key f
  assert_aws_ok "first delete (creates the marker)" || { rm_bucket "${bucket}"; return 1; }
  # The latest version is now a delete marker. AWS S3 treats deleting an
  # already-deleted (or nonexistent) object as success; the regression
  # answered the second delete with 503 SlowDown instead.
  aws_run s3api delete-object --bucket "${bucket}" --key f
  assert_aws_ok "second delete over the delete marker (rustfs#8742)" || { rm_bucket "${bucket}"; return 1; }
  aws_run s3api delete-object --bucket "${bucket}" --key never-existed
  assert_aws_ok "delete of a key that never existed" || { rm_bucket "${bucket}"; return 1; }
  rm_bucket "${bucket}"
}

test_s3c1405() { # CreateBucket on an existing bucket must not 503 under write load (rustfs#8741)
  local bucket="s3c1405-b" i rc=0 ok_puts=0
  new_bucket "${bucket}" || return 1
  make_test_file "${TEST_TMP}/s3c1405-v" 1048576
  # Steady PutObject traffic holds the bucket lifecycle read lock; the
  # existence check used to run only after the exclusive locks were taken,
  # so an overlapping CreateBucket waited out the 5s lock timeout and came
  # back 503 SlowDown. Load must overlap every create attempt below.
  (
    local_end=$((SECONDS + 24))
    while [ "${SECONDS}" -lt "${local_end}" ]; do
      aws --endpoint-url "${ENDPOINT}" --region "${REGION}" s3api put-object \
        --bucket "${bucket}" --key "load-${RANDOM}" --body "${TEST_TMP}/s3c1405-v" >/dev/null 2>&1 || true
    done
  ) &
  local loader_pid=$!
  for i in 1 2 3 4; do
    if aws --endpoint-url "${ENDPOINT}" --region "${REGION}" s3api create-bucket --bucket "${bucket}" \
      >"${TEST_TMP}/s3c1405-cb-${i}.json" 2>&1; then
      : # owner/already-exists response is fine
    elif grep -q 'SlowDown' "${TEST_TMP}/s3c1405-cb-${i}.json"; then
      echo "create-bucket attempt ${i} returned SlowDown under write load (rustfs#8741):"
      head -c 300 "${TEST_TMP}/s3c1405-cb-${i}.json"
      rc=1
    fi
    sleep 3
  done
  wait "${loader_pid}"
  aws_run s3api list-objects-v2 --bucket "${bucket}" --query 'length(Contents || `[]`)'
  [ "${AWS_CODE}" -eq 0 ] || { echo "list after load failed: ${AWS_OUT}"; return 1; }
  ok_puts="${AWS_OUT}"
  [ "${ok_puts}" -ge 3 ] || { echo "write load did not materialize (${ok_puts} objects); run is vacuous"; return 1; }
  return "${rc}"
}

test_s3c1406() { # a bucket emptied of all objects must be deletable (rustfs#8499)
  local bucket="s3c1406-b" i
  new_bucket "${bucket}" || return 1
  make_test_file "${TEST_TMP}/s3c1406-v" 4096
  for i in $(seq 1 20); do
    aws_run s3api put-object --bucket "${bucket}" --key "obj-${i}" --body "${TEST_TMP}/s3c1406-v"
    assert_aws_ok "put-object obj-${i}" || { rm_bucket "${bucket}"; return 1; }
  done
  for i in $(seq 1 20); do
    aws_run s3api delete-object --bucket "${bucket}" --key "obj-${i}"
    assert_aws_ok "delete-object obj-${i}" || { rm_bucket "${bucket}"; return 1; }
  done
  # Usage accounting may converge asynchronously; a persistently stale
  # object count keeps DeleteBucket answering BucketNotEmpty forever
  # (rustfs#8499). Tolerate a bounded convergence window, nothing more.
  local deadline=$(( $(date +%s) + 90 )) deleted=0
  while [ "$(date +%s)" -lt "${deadline}" ]; do
    aws_run s3api delete-bucket --bucket "${bucket}"
    if [ "${AWS_CODE}" -eq 0 ]; then
      deleted=1
      break
    fi
    printf '%s' "${AWS_OUT}" | grep -q 'BucketNotEmpty' \
      || { echo "unexpected delete-bucket failure: ${AWS_OUT}"; return 1; }
    sleep 5
  done
  [ "${deleted}" -eq 1 ] || { echo "bucket still BucketNotEmpty 90s after emptying (rustfs#8499)"; return 1; }
}

# Deep Object Lock: default retention, GOVERNANCE, COMPLIANCE, and legal hold.
# Campaigns with an existing endpoint should call this via
# scripts/campaign/run-worm-object-lock.sh instead of a retention-metadata check.
worm_object_lock_tests() {
  run_test S3C-602 "DefaultRetention"        test_s3c602
  run_test S3C-603 "GovernanceProtection"    test_s3c603
  run_test S3C-604 "ComplianceProtection"    test_s3c604
  run_test S3C-605 "LegalHold"               test_s3c605
}

bulk_delete_regression() {
  local id="$1" index=1 node
  local args=(--case "${id}" --endpoint "${ENDPOINT}")
  case "${id}" in
    S3C-213|S3C-1306)
      args+=(--profile "${S3_BULK_PROFILE}" --key-shape "${S3_BULK_KEY_SHAPE}")
      if [ -n "${S3_BULK_KEY_BYTES}" ]; then args+=(--key-bytes "${S3_BULK_KEY_BYTES}"); fi
      ;;
    S3C-1307|S3C-1308|S3C-1309)
      if [ "${S3_BULK_PROFILE}" != "compatibility" ]; then
        args+=(--profile "${S3_BULK_PROFILE}")
      fi
      case "${S3_BULK_KEY_SHAPE}" in
        mixed-case|with-dir) args+=(--key-shape "${S3_BULK_KEY_SHAPE}") ;;
      esac
      if [ -n "${S3_BULK_PUT_TARGETS}" ]; then args+=(--put-targets "${S3_BULK_PUT_TARGETS}"); fi
      ;;
    S3C-1310)
      if [ "${S3_BULK_PROFILE}" != "compatibility" ]; then
        args+=(--profile "${S3_BULK_PROFILE}")
      fi
      ;;
  esac
  if [ -n "${S3_BULK_RESTART_HOOK}" ]; then
    args+=(--restart-hook "${S3_BULK_RESTART_HOOK}")
  fi
  if [ -z "${S3_BULK_RESULTS_DIR}" ]; then
    S3_BULK_RESULTS_DIR="$(mktemp -d "${LOG_FILE:+$(dirname "${LOG_FILE}")/}rustfs-s3-bulk.XXXXXX")"
  fi
  mkdir -p "${S3_BULK_RESULTS_DIR}/${CURRENT_TOPOLOGY:-existing}"
  args+=(--result-dir "${S3_BULK_RESULTS_DIR}/${CURRENT_TOPOLOGY:-existing}/${id}")
  for node in $(topology_nodes "${CURRENT_TOPOLOGY}"); do
    if [ "${index}" -gt 1 ]; then args+=(--endpoint "http://${node}:9000"); fi
    index=$((index+1))
  done
  RUSTFS_ACCESS_KEY="${ACCESS_KEY}" RUSTFS_SECRET_KEY="${SECRET_KEY}" AWS_DEFAULT_REGION="${REGION}" \
    "${S3_BULK_PYTHON}" "${SCRIPT_DIR}/scripts/s3_bulk_delete_regressions.py" "${args[@]}"
}

# Strict SSE contract: exact SSE response headers, exact refusal codes, and no
# object left behind by a refused write. The helper talks to the endpoint only;
# this suite's server has RUSTFS_SSE_S3_MASTER_KEY and no KMS, which ENC-204
# relies on.
sse_contract_case() {
  RUSTFS_ACCESS_KEY="${ACCESS_KEY}" RUSTFS_SECRET_KEY="${SECRET_KEY}" \
    python3 "${SCRIPT_DIR}/scripts/sse_contract_cases.py" --endpoint "${ENDPOINT}" --case "$1"
}

test_enc201() { sse_contract_case ENC-201; }
test_enc202() { sse_contract_case ENC-202; }
test_enc203() { sse_contract_case ENC-203; }
test_enc204() { sse_contract_case ENC-204; }
test_enc205() { sse_contract_case ENC-205; }
test_enc206() { sse_contract_case ENC-206; }
test_enc207() { sse_contract_case ENC-207; }
test_enc208() { sse_contract_case ENC-208; }
test_enc209() { sse_contract_case ENC-209; }
test_enc210() { sse_contract_case ENC-210; }

test_s3c213()  { bulk_delete_regression S3C-213; }
test_s3c214()  { bulk_delete_regression S3C-214; }
test_s3c215()  { bulk_delete_regression S3C-215; }
test_s3c216()  { bulk_delete_regression S3C-216; }
test_s3c1306() { bulk_delete_regression S3C-1306; }
test_s3c1307() { bulk_delete_regression S3C-1307; }
test_s3c1308() { bulk_delete_regression S3C-1308; }
test_s3c1309() { bulk_delete_regression S3C-1309; }
test_s3c1310() { bulk_delete_regression S3C-1310; }
test_s3c1311() { bulk_delete_regression S3C-1311; }

# Standalone wire-level S3 compatibility regressions (S3C-1408..S3C-1428).
# Invoked via --suite regressions or --cases S3C-1408,... without altering the
# default catalogued case list checked by test_validation_s3_compatibility.py.
S3_COMPAT_REGRESSION_ENTRIES=(
  "S3C-1408:ConditionalIfMatchOnDeleteMarker:test_s3c1408"
  "S3C-1409:PresignedPutHoistedMetaQuery:test_s3c1409"
  "S3C-1410:ListObjectVersionsMultipartEtag:test_s3c1410"
  "S3C-1411:DeleteObjectsLeadingSlashParity:test_s3c1411"
  "S3C-1412:MultipartBadSha256Returns400:test_s3c1412"
  "S3C-1413:ObjectLockQueryErrorParity:test_s3c1413"
  "S3C-1414:DeleteUnsupportedQueryAndHealthBucket:test_s3c1414"
  "S3C-1415:ListingPaginationEdgeCases:test_s3c1415"
  "S3C-1416:CorsVaryOriginAndDateCompat:test_s3c1416"
  "S3C-1417:ConditionalMpuCopyAndHeaders:test_s3c1417"
  "S3C-1418:LargeXlMetaOver16MiBListing:test_s3c1418"
  "S3C-1419:KilledMultipartAbortable:test_s3c1419"
  "S3C-1421:ZeroByteSuffixRange416:test_s3c1421"
  "S3C-1422:SseCChecksumMpuAndCrossPartRange:test_s3c1422"
  "S3C-1423:BatchDeleteUnorderedDuplicateIdempotent:test_s3c1423"
  "S3C-1424:ListObjectsV2FoldedPrefixStartAfter:test_s3c1424"
  "S3C-1425:EmptyAndInvalidRangeReturns416:test_s3c1425"
  "S3C-1426:ListObjectsV1DelimiterDeleteMarkers:test_s3c1426_regression"
  "S3C-1427:GetPartActiveAndCompleted:test_s3c1427"
  "S3C-1428:TableListCommonPrefixPagination:test_s3c1428"
)

s3_compat_regression_case() {
  RUSTFS_ACCESS_KEY="${ACCESS_KEY}" RUSTFS_SECRET_KEY="${SECRET_KEY}" AWS_DEFAULT_REGION="${REGION}" \
    python3 "${SCRIPT_DIR}/scripts/s3_compat_regressions.py" --endpoint "${ENDPOINT}" --case "$1"
}

test_s3c1408() { s3_compat_regression_case S3C-1408; }
test_s3c1409() { s3_compat_regression_case S3C-1409; }
test_s3c1410() { s3_compat_regression_case S3C-1410; }
test_s3c1411() { s3_compat_regression_case S3C-1411; }
test_s3c1412() { s3_compat_regression_case S3C-1412; }
test_s3c1413() { s3_compat_regression_case S3C-1413; }
test_s3c1414() { s3_compat_regression_case S3C-1414; }
test_s3c1415() { s3_compat_regression_case S3C-1415; }
test_s3c1416() { s3_compat_regression_case S3C-1416; }
test_s3c1417() { s3_compat_regression_case S3C-1417; }
test_s3c1418() { s3_compat_regression_case S3C-1418; }
test_s3c1419() { s3_compat_regression_case S3C-1419; }
test_s3c1421() { s3_compat_regression_case S3C-1421; }
test_s3c1422() { s3_compat_regression_case S3C-1422; }
test_s3c1423() { s3_compat_regression_case S3C-1423; }
test_s3c1424() { s3_compat_regression_case S3C-1424; }
test_s3c1425() { s3_compat_regression_case S3C-1425; }
test_s3c1426_regression() { s3_compat_regression_case S3C-1426; }
test_s3c1427() { s3_compat_regression_case S3C-1427; }
test_s3c1428() { s3_compat_regression_case S3C-1428; }

run_s3_regression_cases() {
  local entry cid cname fn
  for entry in "${S3_COMPAT_REGRESSION_ENTRIES[@]}"; do
    IFS=':' read -r cid cname fn <<<"${entry}"
    run_test "${cid}" "${cname}" "${fn}"
  done
}

run_all_tests() {
  run_test S3C-101 "CreateBucket"            test_s3c101
  run_test S3C-102 "HeadBucket"              test_s3c102
  run_test S3C-103 "ListBuckets"             test_s3c103
  run_test S3C-104 "DeleteBucket"            test_s3c104
  run_test S3C-105 "GetBucketLocation"       test_s3c105
  run_test S3C-106 "BucketNameValidity"      test_s3c106
  run_test S3C-201 "PutObject(1KB/1MB/100MB)" test_s3c201
  run_test S3C-202 "PutObjectEmpty"          test_s3c202
  run_test S3C-203 "GetObject"               test_s3c203
  run_test S3C-204 "RangeGet"                test_s3c204
  run_test S3C-205 "HeadObject"              test_s3c205
  run_test S3C-206 "CustomMetadata"          test_s3c206
  run_test S3C-207 "DeleteObject"            test_s3c207
  run_test S3C-208 "DeleteObjectsBatch"      test_s3c208
  run_test S3C-209 "CopyObject"              test_s3c209
  run_test S3C-210 "SpecialCharKey"          test_s3c210
  run_test S3C-211 "ServerSideMove"          test_s3c211
  run_test S3C-212 "ReservedStorageNames"    test_s3c212
  run_test S3C-213 "BulkDeleteBatchMatrix"   test_s3c213
  run_test S3C-214 "BulkDeleteDuplicateKeys" test_s3c214
  run_test S3C-215 "BulkDeleteMixedDuplicateAndExplicitVersion" test_s3c215
  run_test S3C-216 "BulkDeleteDirAndNullVersionBothOrders" test_s3c216
  run_test S3C-301 "MultipartFullFlow"       test_s3c301
  run_test S3C-302 "UploadPartCopy"          test_s3c302
  run_test S3C-303 "ListPartsAndUploads"     test_s3c303
  run_test S3C-304 "AbortMultipartUpload"    test_s3c304
  run_test S3C-305 "MultipartBadComplete"    test_s3c305
  run_test S3C-306 "UploadPartChecksum"      test_s3c306
  run_test S3C-401 "ListObjectsV2"           test_s3c401
  run_test S3C-402 "PrefixDelimiter"         test_s3c402
  run_test S3C-403 "Pagination"              test_s3c403
  run_test S3C-404 "ListObjectsV1"           test_s3c404
  run_test S3C-405 "TreeAndDu"               test_s3c405
  run_test S3C-501 "VersioningToggle"        test_s3c501
  run_test S3C-502 "MultiVersionWrites"      test_s3c502
  run_test S3C-503 "GetByVersion"            test_s3c503
  run_test S3C-504 "DeleteMarker"            test_s3c504
  run_test S3C-505 "DeleteVersion"           test_s3c505
  run_test S3C-506 "RestoreByMarkerRemove"   test_s3c506
  run_test S3C-507 "SuspendedSemantics"      test_s3c507
  run_test S3C-601 "LockBucketCreate"        test_s3c601
  worm_object_lock_tests
  run_test S3C-606 "NonLockBucketReject"     test_s3c606
  run_test S3C-701 "ObjectTagCrud"           test_s3c701
  run_test S3C-702 "BucketTagCrud"           test_s3c702
  run_test S3C-703 "UploadWithTags"          test_s3c703
  run_test S3C-704 "LifecycleCrud"           test_s3c704
  run_test S3C-705 "VersionedTagCountAfterRestart" test_s3c705
  run_test S3C-801 "BucketPolicyCrud"        test_s3c801
  run_test S3C-802 "AnonymousAccess"         test_s3c802
  run_test S3C-803 "PolicyStatus"            test_s3c803
  run_test S3C-804 "PublicAccessBlock"       test_s3c804
  run_test S3C-805 "CannedAcl"               test_s3c805
  run_test S3C-901 "SseS3"                   test_s3c901
  run_test S3C-902 "SseC"                    test_s3c902
  run_test S3C-903 "BucketEncryption"        test_s3c903
  run_test S3C-904 "EncryptedCopyMultipart"  test_s3c904
  run_test ENC-101 "SseS3SizeBoundaries"     test_enc101
  run_test ENC-106 "SseCNegatives"           test_enc106
  run_test ENC-107 "SseCRangeGet"            test_enc107
  run_test ENC-108 "SseCMultipart"           test_enc108
  run_test ENC-111 "SseChecksum"             test_enc111
  run_test ENC-114 "PresignedUrlSseS3"       test_enc114
  run_test ENC-117 "SnowballSse"             test_enc117
  run_test ENC-201 "SseS3ExactHeaders"       test_enc201
  run_test ENC-202 "SseCExactHeaders"        test_enc202
  run_test ENC-203 "BucketDefaultExact"      test_enc203
  run_test ENC-204 "SseKmsNotDowngraded"     test_enc204
  run_test ENC-205 "SseCTripleNegatives"     test_enc205
  run_test ENC-206 "SseCCopySourceKey"       test_enc206
  run_test ENC-207 "SseCMultipartExact"      test_enc207
  run_test ENC-208 "SseCPartKeyMismatch"     test_enc208
  run_test ENC-209 "SseReadHeaderMismatch"   test_enc209
  run_test ENC-210 "ListingEtagByEncryptionScheme" test_enc210
  run_test S3C-1001 "SigV4Basics"            test_s3c1001
  run_test S3C-1002 "SigV2Compatibility"     test_s3c1002
  run_test S3C-1003 "PresignedUrl"           test_s3c1003
  run_test S3C-1004 "PostPolicyUpload"       test_s3c1004
  run_test S3C-1005 "AnonymousWrongCreds"    test_s3c1005
  run_test S3C-1006 "VirtualHostedStyle"    test_s3c1006
  run_test S3C-1101 "ConditionalRead"        test_s3c1101
  run_test S3C-1102 "ConditionalWrite"       test_s3c1102
  run_test S3C-1103 "ContentMd5"             test_s3c1103
  run_test S3C-1104 "ChecksumAlgorithms"     test_s3c1104
  run_test S3C-1105 "GetObjectAttributes"    test_s3c1105
  run_test S3C-1201 "Cors"                   test_s3c1201
  run_test S3C-1202 "NotificationConfig"     test_s3c1202
  run_test S3C-1203 "ReplicationConfig"      test_s3c1203
  run_test S3C-1204 "MiscBucketConfigs"      test_s3c1204
  run_test S3C-1205 "S3Select"               test_s3c1205
  run_test S3C-1206 "RestoreObject"          test_s3c1206
  run_test S3C-1301 "NoSuchBucketKey"        test_s3c1301
  run_test S3C-1302 "GetObjectTorrent"       test_s3c1302
  run_test S3C-1303 "HugeKeyMetadata"        test_s3c1303
  run_test S3C-1304 "MalformedXmlParams"     test_s3c1304
  run_test S3C-1305 "ConcurrentOverwrite"    test_s3c1305
  run_test S3C-1306 "BulkDeleteUnderGetLoad" test_s3c1306
  run_test S3C-1307 "BulkDeleteWriteRecovery" test_s3c1307
  run_test S3C-1308 "BulkDeleteCharsetAndDirFallback" test_s3c1308
  run_test S3C-1309 "BulkDeleteTailWindowContention" test_s3c1309
  run_test S3C-1310 "BulkDeleteSuspendedNullMarkerUnderV2" test_s3c1310
  run_test S3C-1311 "BulkDeleteExplicitVersionGetP99Isolation" test_s3c1311
  run_test S3C-1401 "CopyMetadataOnCopy"     test_s3c1401
  run_test S3C-1402 "AwsChunkedNoDecodedLen" test_s3c1402
  run_test S3C-1403 "ConcurrentUploadPart"   test_s3c1403
  run_test S3C-1404 "DeleteMarkerRedelete"   test_s3c1404
  run_test S3C-1405 "CreateBucketUnderLoad"  test_s3c1405
  run_test S3C-1406 "BucketDeletableAfterEmpty" test_s3c1406
  run_test S3C-1407 "VersionOnlyBucketNotEmpty" test_s3c1407
  run_test S3C-1420 "BucketConfigurationDelete" test_s3c1420
  run_test SNW-101 "BasicTarExtract"         test_snw101
  run_test SNW-102 "PrefixNormalization"     test_snw102
  run_test SNW-103 "IgnoreDirs"              test_snw103
  run_test SNW-104 "IgnoreErrors"            test_snw104
  run_test SNW-105 "PathTraversalReject"     test_snw105
  run_test SNW-106 "ArchiveFormats"          test_snw106
  run_test SNW-107 "PathLengthLimit"         test_snw107
  run_test SNW-108 "PaxPrivilegedMetadata"   test_snw108
  run_test SNW-110 "ExtractQuota"            test_snw110
  run_test SNW-112 "ExtractVersioning"       test_snw112
  run_test SNW-114 "ResponseAndChecksum"     test_snw114
}

# Check both case lists before selecting tests or setting up a topology.
validate_case_registry() (
  local ids=" " handlers=" "
  run_test() {
    [[ "${ids}" != *" $1 "* ]] || die "duplicate S3 case ID: $1"
    [[ "${handlers}" != *" $3 "* ]] || die "duplicate S3 case handler: $3 ($1)"
    ids+="$1 "
    handlers+="$3 "
  }
  run_all_tests
  run_s3_regression_cases
)

# Keep the validation fixture together so CRUD, ETag, metadata, and errors
# describe the same object rather than separate S3C-* fixtures.
test_validation_s3_basic_object_round_trip() {
  local bucket="val-basic-${RANDOM}-$$" key="object" source="${TEST_TMP}/validation-basic-source"
  local downloaded="${TEST_TMP}/validation-basic-downloaded" expected_etag put_etag
  local case_rc=0 cleanup_rc=0
  VALIDATION_OBJECT_CLEANUP_STATUS=PASS
  make_test_file "${source}" 4096
  expected_etag="$(md5_of_file "${source}")" || return 1
  expected_etag="\"${expected_etag}\""

  new_bucket "${bucket}" || return 1
  (
    aws_run s3api put-object --bucket "${bucket}" --key "${key}" --body "${source}" \
      --metadata validation=roundtrip --content-type application/octet-stream
    assert_aws_ok || exit 1
    printf '%s\n' "${AWS_OUT}" > "${TEST_TMP}/validation-put.json"
    put_etag="$(printf '%s' "${AWS_OUT}" | jq -r '.ETag // empty')"
    [ "${put_etag}" = "${expected_etag}" ] || { echo "PUT ETag mismatch: ${put_etag}"; exit 1; }

    aws_run s3api head-object --bucket "${bucket}" --key "${key}"
    assert_aws_ok || exit 1
    printf '%s\n' "${AWS_OUT}" > "${TEST_TMP}/validation-head.json"
    printf '%s' "${AWS_OUT}" | jq -e --arg etag "${expected_etag}" \
      '.ContentLength == 4096 and .ETag == $etag and .Metadata.validation == "roundtrip" and .ContentType == "application/octet-stream"' >/dev/null \
      || { echo "HEAD fields mismatch: ${AWS_OUT}"; exit 1; }

    aws_run s3api get-object --bucket "${bucket}" --key "${key}" "${downloaded}"
    assert_aws_ok || exit 1
    cmp -s "${source}" "${downloaded}" \
      || { echo "GET payload mismatch"; exit 1; }

    aws_run s3api list-objects-v2 --bucket "${bucket}"
    assert_aws_ok || exit 1
    printf '%s\n' "${AWS_OUT}" > "${TEST_TMP}/validation-list.json"
    printf '%s' "${AWS_OUT}" | jq -e --arg key "${key}" \
      'any(.Contents[]?; .Key == $key and .Size == 4096)' >/dev/null \
      || { echo "LIST omitted the object: ${AWS_OUT}"; exit 1; }

    aws_run s3api delete-object --bucket "${bucket}" --key "${key}"
    assert_aws_ok || exit 1
    aws_run s3api get-object --bucket "${bucket}" --key "${key}" "${downloaded}"
    assert_aws_fails_with "NoSuchKey" || exit 1
    printf '%s\n' "${AWS_OUT}" > "${TEST_TMP}/validation-missing.txt"
  ) || case_rc=$?

  # Finalization is explicit because the old rm_bucket helper ignores errors.
  aws_run s3api delete-object --bucket "${bucket}" --key "${key}"
  if [ "${AWS_CODE}" -ne 0 ] && ! printf '%s' "${AWS_OUT}" | grep -qiE 'NoSuchKey|not exist'; then cleanup_rc=1; fi
  aws_run s3api delete-bucket --bucket "${bucket}"
  assert_aws_ok || cleanup_rc=1
  if [ "${cleanup_rc}" -ne 0 ]; then
    VALIDATION_OBJECT_CLEANUP_STATUS=FAIL
    echo "validation bucket cleanup failed"
  fi
  [ "${case_rc}" -eq 0 ] && [ "${cleanup_rc}" -eq 0 ]
}

# ---------- 1. Bucket basics ----------

test_s3c101() {
  aws_run s3api create-bucket --bucket "s3c101-b1" --output json
  assert_aws_ok || return 1
  if [ "${REGION}" = "us-east-1" ] && ! jq -e '.Location == "/s3c101-b1"' >/dev/null <<< "${AWS_OUT}"; then
    rm_bucket "s3c101-b1"
    echo "CreateBucket did not return Location /s3c101-b1"
    return 1
  fi
  # duplicate create -> BucketAlreadyOwnedByYou (AWS); this server is idempotent
  aws_run s3api create-bucket --bucket "s3c101-b1"
  if [ "${AWS_CODE}" -eq 0 ]; then
    echo "note: duplicate create-bucket is idempotent here (AWS returns BucketAlreadyOwnedByYou)"
  else
    assert_aws_fails_with "BucketAlreadyOwnedByYou" || return 1
  fi
  rm_bucket "s3c101-b1"

  # CreateBucket carrying x-amz-bucket-namespace: global must succeed (backlog#3193).
  local ns_code
  ns_code="$(s3_signed_curl PUT "/s3c101-b2" -H "x-amz-bucket-namespace: global")"
  if [ "${ns_code}" != "200" ]; then
    rm_bucket "s3c101-b2"
    echo "CreateBucket with x-amz-bucket-namespace: global returned HTTP ${ns_code}, expected 200: $(head -c 200 "${TEST_TMP}/curl.out")"
    return 1
  fi
  aws_run s3api head-bucket --bucket "s3c101-b2"
  assert_aws_ok "head bucket created with global namespace" || { rm_bucket "s3c101-b2"; return 1; }
  rm_bucket "s3c101-b2"
}

test_s3c102() {
  new_bucket "s3c102-b1" || return 1
  aws_run s3api head-bucket --bucket "s3c102-b1"
  assert_aws_ok || return 1
  aws_run s3api head-bucket --bucket "s3c102-missing"
  assert_aws_fails_with "404" || return 1
  rm_bucket "s3c102-b1"
}

test_s3c103() {
  local started
  started="$(date +%s)"
  new_bucket "s3c103-b1" || return 1
  rc_run ls "local/"
  assert_rc_ok "rc ls local/" || return 1
  printf '%s' "${RC_OUT}" | grep -q "s3c103-b1" || { echo "bucket not listed: ${RC_OUT}"; return 1; }
  aws_run s3api list-buckets
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e '.Buckets[] | select(.Name=="s3c103-b1")' >/dev/null \
    || { echo "aws list-buckets missing bucket: ${AWS_OUT}"; return 1; }
  printf '%s' "${AWS_OUT}" | jq -e --argjson started "${started}" '
    [.Buckets[] | select(.Name=="s3c103-b1")] |
    length == 1 and (.[0].CreationDate | type == "string" and
      test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]+)?(Z|\\+00:00)$") and
      ((sub("\\.[0-9]+"; "") | sub("\\+00:00$"; "Z") | fromdateiso8601) as $created |
       $created >= ($started - 5) and $created <= (now + 5)))
  ' >/dev/null || { echo "missing or invalid bucket creation date: ${AWS_OUT}"; return 1; }
  rm_bucket "s3c103-b1"
}

test_s3c1407() {
  local bucket="s3c1407-b" version_id="" marker_id="" case_rc=0 cleanup_rc=0
  new_bucket "${bucket}" || return 1
  : > "${TEST_TMP}/s3c1407-version"
  : > "${TEST_TMP}/s3c1407-marker"
  printf 'historical version must survive bucket rejection\n' > "${TEST_TMP}/s3c1407-source"
  (
    aws_run s3api put-bucket-versioning --bucket "${bucket}" --versioning-configuration Status=Enabled
    assert_aws_ok || exit 1
    aws_run s3api put-object --bucket "${bucket}" --key f --body "${TEST_TMP}/s3c1407-source"
    assert_aws_ok || exit 1
    printf '%s' "${AWS_OUT}" | jq -er '.VersionId | strings | select(length > 0 and . != "null")' \
      > "${TEST_TMP}/s3c1407-version" || { echo "missing object version ID"; exit 1; }
    aws_run s3api delete-object --bucket "${bucket}" --key f
    assert_aws_ok || exit 1
    printf '%s' "${AWS_OUT}" | jq -er 'select(.DeleteMarker == true) | .VersionId | strings | select(length > 0 and . != "null")' \
      > "${TEST_TMP}/s3c1407-marker" || { echo "missing delete marker ID"; exit 1; }
    version_id="$(cat "${TEST_TMP}/s3c1407-version")"
    marker_id="$(cat "${TEST_TMP}/s3c1407-marker")"
    [ "${version_id}" != "${marker_id}" ] || { echo "object and marker version IDs collided"; exit 1; }
    aws_run s3api list-objects-v2 --bucket "${bucket}"
    assert_aws_ok || exit 1
    printf '%s' "${AWS_OUT}" | jq -e '(.Contents // [] | length) == 0' >/dev/null \
      || { echo "fixture still has a current object"; exit 1; }
    aws_run s3api delete-bucket --bucket "${bucket}"
    assert_aws_fails_with "BucketNotEmpty" || exit 1
    aws_run s3api get-object --bucket "${bucket}" --key f --version-id "${version_id}" "${TEST_TMP}/s3c1407-download"
    assert_aws_ok || exit 1
    cmp -s "${TEST_TMP}/s3c1407-source" "${TEST_TMP}/s3c1407-download" \
      || { echo "bucket rejection damaged historical version"; exit 1; }
    aws_run s3api delete-object --bucket "${bucket}" --key f --version-id "${version_id}"
    assert_aws_ok || exit 1
    aws_run s3api list-object-versions --bucket "${bucket}"
    assert_aws_ok || exit 1
    printf '%s' "${AWS_OUT}" | jq -e --arg marker "${marker_id}" '
      (.Versions // [] | length) == 0 and
      [.DeleteMarkers[]? | {Key, VersionId}] == [{Key:"f", VersionId:$marker}]
    ' >/dev/null || { echo "fixture does not contain only the delete marker"; exit 1; }
    aws_run s3api delete-bucket --bucket "${bucket}"
    assert_aws_fails_with "BucketNotEmpty" || exit 1
  ) || case_rc=$?
  if [ -s "${TEST_TMP}/s3c1407-version" ]; then
    version_id="$(cat "${TEST_TMP}/s3c1407-version")"
    aws_run s3api delete-object --bucket "${bucket}" --key f --version-id "${version_id}"
    assert_aws_ok || cleanup_rc=1
  fi
  if [ -s "${TEST_TMP}/s3c1407-marker" ]; then
    marker_id="$(cat "${TEST_TMP}/s3c1407-marker")"
    aws_run s3api delete-object --bucket "${bucket}" --key f --version-id "${marker_id}"
    assert_aws_ok || cleanup_rc=1
  fi
  aws_run s3api delete-bucket --bucket "${bucket}"
  assert_aws_ok || cleanup_rc=1
  [ "${cleanup_rc}" -eq 0 ] || echo "version-only bucket cleanup failed"
  [ "${case_rc}" -eq 0 ] && [ "${cleanup_rc}" -eq 0 ]
}

test_s3c1420() (
  local bucket status subresource root marker configuration replacement delete_status attempt attempts
  local response="${TEST_TMP}/curl.out"
  local xml="${TEST_TMP}/s3c1420-config.xml" payload="${TEST_TMP}/s3c1420-object"
  bucket="s3c1420-$(openssl rand -hex 8)" || exit 1
  status="$(s3_signed_curl PUT "/${bucket}")" || exit 1
  [ "${status}" = 200 ] || { echo "fixture bucket creation returned HTTP ${status}"; exit 1; }
  trap 's3_signed_curl DELETE "/${bucket}/fixture" >/dev/null; s3_signed_curl DELETE "/${bucket}" >/dev/null' EXIT

  printf 'objects must survive bucket configuration operations\n' > "${payload}" || exit 1
  status="$(s3_signed_curl PUT "/${bucket}/fixture" --data "${payload}")" || exit 1
  [ "${status}" = 200 ] || { echo "fixture object upload returned HTTP ${status}"; exit 1; }

  for subresource in notification logging requestPayment accelerate; do
    replacement=''
    delete_status=501
    case "${subresource}" in
      notification)
        delete_status=204
        root=NotificationConfiguration
        marker='<EventBridgeConfiguration'
        configuration='<EventBridgeConfiguration/>'
        ;;
      logging)
        delete_status=204
        root=BucketLoggingStatus
        marker='<LoggingEnabled'
        configuration="<LoggingEnabled><TargetBucket>${bucket}</TargetBucket><TargetPrefix>access/</TargetPrefix></LoggingEnabled>"
        ;;
      requestPayment)
        root=RequestPaymentConfiguration
        configuration='<Payer>Requester</Payer>'
        marker="${configuration}"
        replacement='<Payer>BucketOwner</Payer>'
        ;;
      accelerate)
        root=AccelerateConfiguration
        configuration='<Status>Enabled</Status>'
        marker="${configuration}"
        replacement='<Status>Suspended</Status>'
        ;;
    esac
    printf '<%s>%s</%s>' "${root}" "${configuration}" "${root}" > "${xml}" || exit 1
    status="$(s3_signed_curl PUT "/${bucket}?${subresource}" -H 'Content-Type: application/xml' --data "${xml}")" || exit 1
    [ "${status}" = 200 ] || { echo "configure ${subresource} returned HTTP ${status}"; exit 1; }

    status="$(s3_signed_curl GET "/${bucket}?${subresource}")" || exit 1
    if [ "${status}" != 200 ] || ! grep -Eq "<${root}([[:space:]/>])" "${response}" \
      || ! grep -Fq "${marker}" "${response}"; then
      echo "expected configured ${root} before DELETE ${subresource}, got HTTP ${status}"
      exit 1
    fi

    attempts=1
    if [ "${delete_status}" = 204 ]; then
      attempts=2
    fi
    for ((attempt=1; attempt<=attempts; attempt++)); do
      status="$(s3_signed_curl DELETE "/${bucket}?${subresource}")" || exit 1
      if [ "${status}" != "${delete_status}" ]; then
        echo "DELETE ${subresource} attempt ${attempt} returned HTTP ${status}, expected ${delete_status}"
        exit 1
      fi
      if [ "${delete_status}" = 204 ]; then
        [ ! -s "${response}" ] || { echo "DELETE ${subresource} attempt ${attempt} returned a body"; exit 1; }
      elif ! grep -Fq '<Code>NotImplemented</Code>' "${response}"; then
        echo "incorrect refusal for ${subresource}"
        exit 1
      fi

      status="$(s3_signed_curl GET "/${bucket}?${subresource}")" || exit 1
      if [ "${status}" != 200 ] || ! grep -Eq "<${root}([[:space:]/>])" "${response}"; then
        echo "expected a ${root} response after DELETE ${subresource} attempt ${attempt}, got HTTP ${status}"
        exit 1
      fi
      if [ "${delete_status}" = 204 ]; then
        if grep -Fq "${marker}" "${response}"; then
          echo "${subresource} configuration remained after DELETE attempt ${attempt}"
          exit 1
        fi
      elif ! grep -Fq "${marker}" "${response}"; then
        echo "${subresource} configuration did not survive the refusal"
        exit 1
      fi
    done
    if [ "${delete_status}" = 204 ]; then
      status="$(s3_signed_curl PUT "/${bucket}?${subresource}" -H 'Content-Type: application/xml' --data "${xml}")" || exit 1
      [ "${status}" = 200 ] || { echo "restore ${subresource} for PUT reset returned HTTP ${status}"; exit 1; }
      status="$(s3_signed_curl GET "/${bucket}?${subresource}")" || exit 1
      if [ "${status}" != 200 ] || ! grep -Eq "<${root}([[:space:]/>])" "${response}" \
        || ! grep -Fq "${marker}" "${response}"; then
        echo "expected restored ${root} before PUT reset ${subresource}, got HTTP ${status}"
        exit 1
      fi
    fi

    printf '<%s>%s</%s>' "${root}" "${replacement}" "${root}" > "${xml}" || exit 1
    status="$(s3_signed_curl PUT "/${bucket}?${subresource}" -H 'Content-Type: application/xml' --data "${xml}")" || exit 1
    [ "${status}" = 200 ] || { echo "reset ${subresource} returned HTTP ${status}"; exit 1; }
    status="$(s3_signed_curl GET "/${bucket}?${subresource}")" || exit 1
    if [ "${status}" != 200 ] || ! grep -Eq "<${root}([[:space:]/>])" "${response}" \
      || grep -Fq "${marker}" "${response}" \
      || { [ -n "${replacement}" ] && ! grep -Fq "${replacement}" "${response}"; }; then
      echo "${subresource} configuration was not reset by PUT"
      exit 1
    fi
  done

  status="$(s3_signed_curl GET "/${bucket}/fixture")" || exit 1
  if [ "${status}" != 200 ] || ! cmp -s "${payload}" "${response}"; then
    echo "configuration operations changed object bytes"
    exit 1
  fi
  status="$(s3_signed_curl DELETE "/${bucket}/fixture")" || exit 1
  [ "${status}" = 204 ] || { echo "fixture object cleanup returned HTTP ${status}"; exit 1; }
  status="$(s3_signed_curl DELETE "/${bucket}")" || exit 1
  [ "${status}" = 204 ] || { echo "ordinary bucket deletion returned HTTP ${status}"; exit 1; }
  trap - EXIT
  for subresource in notification logging; do
    status="$(s3_signed_curl DELETE "/${bucket}?${subresource}")" || exit 1
    if [ "${status}" != 404 ] || ! grep -Fq '<Code>NoSuchBucket</Code>' "${response}"; then
      echo "delete ${subresource} on the removed fixture bucket did not return 404 NoSuchBucket"
      exit 1
    fi
  done
)

test_s3c104() {
  new_bucket "s3c104-b1" || return 1
  aws_run s3api delete-bucket --bucket "s3c104-b1"
  assert_aws_ok || return 1
  # non-empty bucket -> BucketNotEmpty
  new_bucket "s3c104-b2" || return 1
  printf 'preserve after rejected bucket deletion\n' > "${TEST_TMP}/s3c104-source"
  aws_run s3api put-object --bucket "s3c104-b2" --key f --body "${TEST_TMP}/s3c104-source"
  assert_aws_ok || return 1
  aws_run s3api delete-bucket --bucket "s3c104-b2"
  assert_aws_fails_with "BucketNotEmpty" || return 1
  aws_run s3api get-object --bucket "s3c104-b2" --key f "${TEST_TMP}/s3c104-download"
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/s3c104-source" "${TEST_TMP}/s3c104-download" \
    || { echo "rejected bucket deletion changed object bytes"; return 1; }
  aws_run s3api delete-object --bucket "s3c104-b2" --key f
  assert_aws_ok || return 1
  aws_run s3api delete-bucket --bucket "s3c104-b2"
  assert_aws_ok || return 1

  # x-minio-force-delete accepts True/False while rejecting all-caps TRUE (backlog#3196).
  local fd_code
  new_bucket "s3c104-b3" || return 1
  aws_run s3api put-object --bucket "s3c104-b3" --key f --body "${TEST_TMP}/s3c104-source"
  assert_aws_ok || { rm_bucket "s3c104-b3"; return 1; }

  fd_code="$(s3_signed_curl DELETE "/s3c104-b3" -H "x-minio-force-delete: TRUE")"
  if [ "${fd_code}" != "400" ] || ! grep -q "InvalidArgument" "${TEST_TMP}/curl.out"; then
    rm_bucket "s3c104-b3"
    echo "x-minio-force-delete: TRUE returned HTTP ${fd_code}, expected 400 InvalidArgument: $(head -c 200 "${TEST_TMP}/curl.out")"
    return 1
  fi
  aws_run s3api get-object --bucket "s3c104-b3" --key f "${TEST_TMP}/s3c104-after-upper"
  assert_aws_ok "object survives rejected TRUE force-delete" || { rm_bucket "s3c104-b3"; return 1; }

  fd_code="$(s3_signed_curl DELETE "/s3c104-b3" -H "x-minio-force-delete: False")"
  if [ "${fd_code}" != "409" ] || ! grep -q "BucketNotEmpty" "${TEST_TMP}/curl.out"; then
    rm_bucket "s3c104-b3"
    echo "x-minio-force-delete: False on non-empty bucket returned HTTP ${fd_code}, expected 409 BucketNotEmpty: $(head -c 200 "${TEST_TMP}/curl.out")"
    return 1
  fi

  fd_code="$(s3_signed_curl DELETE "/s3c104-b3" -H "x-minio-force-delete: True")"
  if [ "${fd_code}" != "204" ]; then
    rm_bucket "s3c104-b3"
    echo "x-minio-force-delete: True on non-empty bucket returned HTTP ${fd_code}, expected 204: $(head -c 200 "${TEST_TMP}/curl.out")"
    return 1
  fi
  aws_run s3api head-bucket --bucket "s3c104-b3"
  assert_aws_fails_with "404" "bucket removed by x-minio-force-delete: True" || return 1

  new_bucket "s3c104-b4" || return 1
  fd_code="$(s3_signed_curl DELETE "/s3c104-b4" -H "x-minio-force-delete: False")"
  if [ "${fd_code}" != "204" ]; then
    rm_bucket "s3c104-b4"
    echo "x-minio-force-delete: False on empty bucket returned HTTP ${fd_code}, expected 204: $(head -c 200 "${TEST_TMP}/curl.out")"
    return 1
  fi
  aws_run s3api head-bucket --bucket "s3c104-b4"
  assert_aws_fails_with "404" "empty bucket removed with x-minio-force-delete: False" || return 1
}

test_s3c105() {
  new_bucket "s3c105-b1" || return 1
  aws_run s3api get-bucket-location --bucket "s3c105-b1"
  assert_aws_ok || return 1
  # Accept whatever the server reports (usually null/us-east-1); must be valid XML/JSON.
  printf '%s' "${AWS_OUT}" | jq -e 'has("LocationConstraint")' >/dev/null \
    || { echo "unexpected location response: ${AWS_OUT}"; return 1; }
  rm_bucket "s3c105-b1"
}

test_s3c106() {
  # aws CLI validates bucket names client-side, so use signed raw requests to
  # exercise the server's own validation.
  local invalid code
  for invalid in "UPPER" "a_b" "1.2.3.4" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; do
    code="$(s3_signed_curl PUT "/${invalid}")"
    if [ "${code}" != "400" ]; then
      echo "invalid bucket '${invalid}' returned HTTP ${code}, expected 400: $(head -c 200 "${TEST_TMP}/curl.out")"
      return 1
    fi
    python3 - "${TEST_TMP}/curl.out" <<'PY_ERROR' || return 1
import sys
from xml.etree import ElementTree

root = ElementTree.parse(sys.argv[1]).getroot()
code = root.findtext("{*}Code")
if root.tag.rsplit("}", 1)[-1] != "Error" or code != "InvalidBucketName":
    raise SystemExit(f"Expected InvalidBucketName, received {code!r}")
PY_ERROR
  done
}

# ---------- 2. Object read/write ----------

test_s3c201() {
  new_bucket "s3c201-b1" || return 1
  local size exp got
  for size in 1024 1048576 104857600; do
    make_test_file ${TEST_TMP}/s3c-file "${size}"
    exp="$(md5_of_file "${TEST_TMP}/s3c-file")" || return 1
    aws_run s3api put-object --bucket "s3c201-b1" --key "f-${size}" --body ${TEST_TMP}/s3c-file
    assert_aws_ok || return 1
    got="$(printf '%s' "${AWS_OUT}" | jq -r '.ETag' | tr -d '"')"
    [ "${got}" = "${exp}" ] || { echo "ETag ${got} != MD5 ${exp} for size ${size}"; return 1; }
    aws_run s3api get-object --bucket "s3c201-b1" --key "f-${size}" ${TEST_TMP}/s3c-dl
    assert_aws_ok || return 1
    cmp -s "${TEST_TMP}/s3c-file" "${TEST_TMP}/s3c-dl" || { echo "downloaded MD5 mismatch for size ${size}"; return 1; }
  done
  rm_bucket "s3c201-b1"
}

test_s3c202() {
  new_bucket "s3c202-b1" || return 1
  : > ${TEST_TMP}/s3c-empty
  aws_run s3api put-object --bucket "s3c202-b1" --key empty --body ${TEST_TMP}/s3c-empty
  assert_aws_ok || return 1
  local len
  len="$(printf '%s' "${AWS_OUT}" | jq -r '.ETag // empty' >/dev/null; echo ok)"
  aws_run s3api head-object --bucket "s3c202-b1" --key empty
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e '.ContentLength == 0' >/dev/null \
    || { echo "empty object not 0 bytes: ${AWS_OUT}"; return 1; }
  aws_run s3api get-object --bucket "s3c202-b1" --key empty ${TEST_TMP}/s3c-empty-dl
  assert_aws_ok || return 1
  [ -f "${TEST_TMP}/s3c-empty-dl" ] && [ ! -s "${TEST_TMP}/s3c-empty-dl" ] || { echo "empty object downloaded non-empty"; return 1; }
  rm_bucket "s3c202-b1"
}

test_s3c203() {
  new_bucket "s3c203-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-file 1048576
  aws_run s3api put-object --bucket "s3c203-b1" --key f --body "${TEST_TMP}/s3c-file" --expires "Tue, 01 Jan 2030 00:00:00 GMT"
  assert_aws_ok || return 1
  aws_run s3api get-object --bucket "s3c203-b1" --key f ${TEST_TMP}/s3c-dl
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e '.Expires == "2030-01-01T00:00:00+00:00" or .Expires == "Tue, 01 Jan 2030 00:00:00 GMT"' >/dev/null \
    || { echo "get-object did not return the stored Expires header: ${AWS_OUT}"; return 1; }
  cmp -s "${TEST_TMP}/s3c-file" "${TEST_TMP}/s3c-dl" || { echo "get-object MD5 mismatch"; return 1; }
  rm_bucket "s3c203-b1"
}

test_s3c204() {
  new_bucket "s3c204-b1" || return 1
  make_test_file "${TEST_TMP}/s3c-file" 2048 || return 1
  aws_run s3api put-object --bucket "s3c204-b1" --key f --body "${TEST_TMP}/s3c-file"
  assert_aws_ok || return 1
  aws_run s3api get-object --bucket "s3c204-b1" --key f --range "bytes=0-99" "${TEST_TMP}/s3c-range"
  assert_aws_ok || return 1
  jq -e '.ContentRange == "bytes 0-99/2048" and .ContentLength == 100' <<< "${AWS_OUT}" >/dev/null \
    || { echo "wrong range metadata: ${AWS_OUT}"; return 1; }
  head -c 100 "${TEST_TMP}/s3c-file" > "${TEST_TMP}/s3c-range-expected" || return 1
  cmp -s "${TEST_TMP}/s3c-range-expected" "${TEST_TMP}/s3c-range" \
    || { echo "range GET payload differs from the requested source bytes"; return 1; }
  aws_run s3api get-object --bucket "s3c204-b1" --key f --range "bytes=99999-100000" "${TEST_TMP}/s3c-range2"
  assert_aws_fails_with "InvalidRange" || return 1
  rm_bucket "s3c204-b1"
}

test_s3c205() {
  new_bucket "s3c205-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-file 4096
  aws_run s3api put-object --bucket "s3c205-b1" --key f --content-type "text/plain" --body ${TEST_TMP}/s3c-file
  assert_aws_ok || return 1
  aws_run s3api head-object --bucket "s3c205-b1" --key f
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e '.ContentLength == 4096 and .ContentType == "text/plain" and (.LastModified != null) and (.ETag != null)' >/dev/null \
    || { echo "head-object fields wrong: ${AWS_OUT}"; return 1; }
  rm_bucket "s3c205-b1"
}

test_s3c206() {
  new_bucket "s3c206-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-file 1024
  aws_run s3api put-object --bucket "s3c206-b1" --key f --body "${TEST_TMP}/s3c-file" \
    --metadata '{"k":"v","caption":"=?UTF-8?B?5Lit5paH?="}'
  assert_aws_ok || return 1
  aws_run s3api head-object --bucket "s3c206-b1" --key f
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e '.Metadata.k == "v" and .Metadata.caption == "=?UTF-8?B?5Lit5paH?="' >/dev/null \
    || { echo "unexpected object metadata: ${AWS_OUT}"; return 1; }
  rm_bucket "s3c206-b1"
}

test_s3c207() {
  new_bucket "s3c207-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-file 1024
  aws_run s3api put-object --bucket "s3c207-b1" --key f --body ${TEST_TMP}/s3c-file
  assert_aws_ok || return 1
  aws_run s3api delete-object --bucket "s3c207-b1" --key f
  assert_aws_ok || return 1
  aws_run s3api get-object --bucket "s3c207-b1" --key f ${TEST_TMP}/s3c-dl
  assert_aws_fails_with "NoSuchKey" || return 1
  rm_bucket "s3c207-b1"
}

test_s3c208() {
  new_bucket "s3c208-b1" || return 1
  printf 's3 fixture\n' > "${TEST_TMP}/object-fixture" || return 1
  local i
  for i in $(seq 1 5); do
    aws_run s3api put-object --bucket "s3c208-b1" --key "prefix/o${i}" --body "${TEST_TMP}/object-fixture"
    assert_aws_ok || return 1
  done
  aws_run s3api delete-objects --bucket "s3c208-b1" --delete '{"Objects":[{"Key":"prefix/o1"},{"Key":"prefix/o2"},{"Key":"prefix/o3"}]}'
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e '([.Deleted[]?.Key] | sort) == ["prefix/o1","prefix/o2","prefix/o3"] and ((.Errors // []) | length == 0)' >/dev/null \
    || { echo "batch delete did not acknowledge exactly the requested keys: ${AWS_OUT}"; return 1; }
  aws_run s3api list-objects-v2 --bucket "s3c208-b1"
  assert_aws_ok "list remaining keys" || return 1
  printf '%s' "${AWS_OUT}" | jq -e '[.Contents[]?.Key] == ["prefix/o4","prefix/o5"]' >/dev/null \
    || { echo "unexpected remaining keys: ${AWS_OUT}"; return 1; }
  rm_bucket "s3c208-b1"
}

# Dates bracket the Last-Modified time of the source just written by the case.
copy_date_past='Sat, 01 Jan 2000 00:00:00 GMT'
copy_date_future='Fri, 01 Jan 2100 00:00:00 GMT'

assert_copy_precondition_failed() {
  local target="$1" source="$2" status
  shift 2
  status="$(s3_signed_curl PUT "${target}" -H "x-amz-copy-source: ${source}" "$@")" || return 1
  [ "${status}" = 412 ] && grep -q '<Code>PreconditionFailed</Code>' "${TEST_TMP}/curl.out" \
    || { echo "copy to ${target%%\?*} expected HTTP 412 PreconditionFailed, got HTTP ${status}"; return 1; }
}

test_s3c209() {
  new_bucket "s3c209-b1" || return 1
  new_bucket "s3c209-b2" || return 1
  make_test_file ${TEST_TMP}/s3c-file 2048
  aws_run s3api put-object --bucket "s3c209-b1" --key f --metadata src=1 --body ${TEST_TMP}/s3c-file
  assert_aws_ok || return 1
  aws_run s3api copy-object --bucket "s3c209-b2" --key f --copy-source "s3c209-b1/f"
  assert_aws_ok || return 1
  aws_run s3api get-object --bucket "s3c209-b2" --key f ${TEST_TMP}/s3c-dl
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/s3c-dl" "${TEST_TMP}/s3c-file" || { echo "copy content mismatch"; return 1; }
  # REPLACE metadata directive
  aws_run s3api copy-object --bucket "s3c209-b2" --key f --copy-source "s3c209-b1/f" --metadata-directive REPLACE --metadata dst=1
  assert_aws_ok || return 1
  aws_run s3api head-object --bucket "s3c209-b2" --key f
  printf '%s' "${AWS_OUT}" | jq -e '.Metadata.dst == "1"' >/dev/null || { echo "REPLACE metadata failed: ${AWS_OUT}"; return 1; }
  local etag condition
  aws_run s3api head-object --bucket "s3c209-b1" --key f
  assert_aws_ok || return 1
  etag="$(jq -er '.ETag' <<< "${AWS_OUT}")" || return 1
  printf 'original destination' > "${TEST_TMP}/s3c-original"
  aws_run s3api put-object --bucket "s3c209-b2" --key guarded --body "${TEST_TMP}/s3c-original"
  assert_aws_ok || return 1
  for condition in "x-amz-copy-source-if-unmodified-since: ${copy_date_past}" \
                   "x-amz-copy-source-if-modified-since: ${copy_date_future}"; do
    assert_copy_precondition_failed "/s3c209-b2/guarded" "/s3c209-b1/f" -H "${condition}" || return 1
    aws_run s3api get-object --bucket "s3c209-b2" --key guarded "${TEST_TMP}/s3c-dl"
    assert_aws_ok || return 1
    cmp -s "${TEST_TMP}/s3c-original" "${TEST_TMP}/s3c-dl" || { echo "rejected copy changed destination"; return 1; }
  done
  aws_run s3api copy-object --bucket "s3c209-b2" --key guarded --copy-source "s3c209-b1/f" \
    --copy-source-if-modified-since "${copy_date_past}" --copy-source-if-unmodified-since "${copy_date_future}"
  assert_aws_ok "copy with satisfied dates" || return 1
  aws_run s3api get-object --bucket "s3c209-b2" --key guarded "${TEST_TMP}/s3c-dl"
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/s3c-file" "${TEST_TMP}/s3c-dl" || { echo "date-conditional copy content mismatch"; return 1; }
  aws_run s3api copy-object --bucket "s3c209-b2" --key matched --copy-source "s3c209-b1/f" \
    --copy-source-if-match "${etag}" --copy-source-if-unmodified-since "${copy_date_past}"
  assert_aws_ok "matching source ETag takes precedence over date" || return 1
  aws_run s3api get-object --bucket "s3c209-b2" --key matched "${TEST_TMP}/s3c-dl"
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/s3c-file" "${TEST_TMP}/s3c-dl" || { echo "conditional copy content mismatch"; return 1; }
  rm_bucket "s3c209-b1"; rm_bucket "s3c209-b2"
}

test_s3c210() {
  new_bucket "s3c210-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-file 1024
  local key="a b/中文/%20+#?.txt"
  aws_run s3api put-object --bucket "s3c210-b1" --key "${key}" --body ${TEST_TMP}/s3c-file
  assert_aws_ok || return 1
  aws_run s3api get-object --bucket "s3c210-b1" --key "${key}" ${TEST_TMP}/s3c-dl
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/s3c-dl" "${TEST_TMP}/s3c-file" || { echo "special-char key download mismatch"; return 1; }
  aws_run s3api list-objects-v2 --bucket "s3c210-b1"
  printf '%s' "${AWS_OUT}" | jq -e --arg k "${key}" '.Contents[]? | select(.Key == $k)' >/dev/null \
    || { echo "special-char key not listed: ${AWS_OUT}"; return 1; }
  aws_run s3api delete-object --bucket "s3c210-b1" --key "${key}"
  assert_aws_ok || return 1
  rm_bucket "s3c210-b1"
}

test_s3c211() {
  new_bucket "s3c211-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-file 1024
  aws_run s3api put-object --bucket "s3c211-b1" --key f --body ${TEST_TMP}/s3c-file
  assert_aws_ok || return 1
  rc_run mv "local/s3c211-b1/f" "local/s3c211-b1/g"
  assert_rc_ok "rc mv" || return 1
  aws_run s3api get-object --bucket "s3c211-b1" --key g ${TEST_TMP}/s3c-dl
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/s3c-dl" "${TEST_TMP}/s3c-file" || { echo "moved content mismatch"; return 1; }
  aws_run s3api head-object --bucket "s3c211-b1" --key f
  assert_aws_fails_with "404" || return 1
  rm_bucket "s3c211-b1"
}

test_s3c212() {
  local bucket="s3c212-b" key name method case_rc=0 cleanup_rc=0
  local keys=(XL.META nested/Xl.MeTa/child)
  for name in xl.meta xl.meta.bkp delete-prepared delete-quorum-committed; do
    keys+=("${name}" "nested/${name}")
  done
  new_bucket "${bucket}" || return 1
  printf 'source must survive reserved destination rejection\n' > "${TEST_TMP}/s3c212-source"
  (
    aws_run s3api put-object --bucket "${bucket}" --key source --body "${TEST_TMP}/s3c212-source"
    assert_aws_ok || exit 1
    for key in "${keys[@]}"; do
      for method in put-object copy-object create-multipart-upload; do
        case "${method}" in
          put-object) aws_run s3api "${method}" --bucket "${bucket}" --key "${key}" --body "${TEST_TMP}/s3c212-source" ;;
          copy-object) aws_run s3api "${method}" --bucket "${bucket}" --key "${key}" --copy-source "${bucket}/source" ;;
          create-multipart-upload) aws_run s3api "${method}" --bucket "${bucket}" --key "${key}" ;;
        esac
        assert_aws_fails_with 'InvalidArgument' "${method} ${key}" || exit 1
        printf '%s' "${AWS_OUT}" | grep -q 'Object key contains a reserved storage filename' \
          || { echo "${method} ${key}: wrong rejection reason: ${AWS_OUT}"; exit 1; }
      done
    done
    aws_run s3api list-objects-v2 --bucket "${bucket}"
    assert_aws_ok || exit 1
    printf '%s' "${AWS_OUT}" | jq -e '[.Contents[]?.Key] == ["source"]' >/dev/null \
      || { echo "reserved write created an object: ${AWS_OUT}"; exit 1; }
    aws_run s3api list-multipart-uploads --bucket "${bucket}"
    assert_aws_ok || exit 1
    printf '%s' "${AWS_OUT}" | jq -e '(.Uploads // [] | length) == 0' >/dev/null \
      || { echo "reserved write created an upload: ${AWS_OUT}"; exit 1; }
    aws_run s3api get-object --bucket "${bucket}" --key source "${TEST_TMP}/s3c212-download"
    assert_aws_ok || exit 1
    cmp -s "${TEST_TMP}/s3c212-source" "${TEST_TMP}/s3c212-download" \
      || { echo "reserved destination rejection damaged source"; exit 1; }
  ) || case_rc=$?
  aws_run s3api delete-object --bucket "${bucket}" --key source
  assert_aws_ok || cleanup_rc=1
  aws_run s3api delete-bucket --bucket "${bucket}"
  assert_aws_ok || cleanup_rc=1
  [ "${case_rc}" -eq 0 ] && [ "${cleanup_rc}" -eq 0 ]
}

# ---------- 3. Multipart ----------

test_s3c301() {
  new_bucket "s3c301-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-mp 15728640   # 15 MiB
  local upload_id etag1 etag2 etag3 final_etag
  aws_run s3api create-multipart-upload --bucket "s3c301-b1" --key big
  assert_aws_ok || return 1
  upload_id="$(printf '%s' "${AWS_OUT}" | jq -r '.UploadId')"
  [ -n "${upload_id}" ] || { echo "no UploadId"; return 1; }
  head -c 5242880 ${TEST_TMP}/s3c-mp > ${TEST_TMP}/s3c-p1
  head -c 10485760 ${TEST_TMP}/s3c-mp | tail -c 5242880 > ${TEST_TMP}/s3c-p2
  tail -c 5242880 ${TEST_TMP}/s3c-mp > ${TEST_TMP}/s3c-p3
  aws_run s3api upload-part --bucket "s3c301-b1" --key big --upload-id "${upload_id}" --part-number 1 --body ${TEST_TMP}/s3c-p1
  assert_aws_ok || return 1; etag1="$(printf '%s' "${AWS_OUT}" | jq -r '.ETag')"
  aws_run s3api upload-part --bucket "s3c301-b1" --key big --upload-id "${upload_id}" --part-number 2 --body ${TEST_TMP}/s3c-p2
  assert_aws_ok || return 1; etag2="$(printf '%s' "${AWS_OUT}" | jq -r '.ETag')"
  aws_run s3api upload-part --bucket "s3c301-b1" --key big --upload-id "${upload_id}" --part-number 3 --body ${TEST_TMP}/s3c-p3
  assert_aws_ok || return 1; etag3="$(printf '%s' "${AWS_OUT}" | jq -r '.ETag')"
  aws_run s3api complete-multipart-upload --bucket "s3c301-b1" --key big --upload-id "${upload_id}" \
    --multipart-upload "{\"Parts\":[{\"ETag\":${etag1},\"PartNumber\":1},{\"ETag\":${etag2},\"PartNumber\":2},{\"ETag\":${etag3},\"PartNumber\":3}]}"
  assert_aws_ok || return 1
  final_etag="$(printf '%s' "${AWS_OUT}" | jq -r '.ETag')"
  printf '%s' "${final_etag}" | grep -q -- "-3\"" || { echo "ETag not -3 form: ${final_etag}"; return 1; }
  printf '%s' "${AWS_OUT}" | jq -e '
    .Bucket == "s3c301-b1" and .Key == "big" and
    (.Location | type == "string" and test("^https?://[^/]+/.+"))
  ' >/dev/null || { echo "multipart completion omitted Location/Bucket/Key: ${AWS_OUT}"; return 1; }
  aws_run s3api head-object --bucket "s3c301-b1" --key big
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e --arg etag "${final_etag}" \
    '.ETag == $etag and .ContentLength == 15728640' >/dev/null \
    || { echo "multipart HEAD disagrees with completion: ${AWS_OUT}"; return 1; }
  aws_run s3api get-object --bucket "s3c301-b1" --key big ${TEST_TMP}/s3c-dl
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e --arg etag "${final_etag}" \
    '.ETag == $etag and .ContentLength == 15728640' >/dev/null \
    || { echo "multipart GET disagrees with completion: ${AWS_OUT}"; return 1; }
  cmp -s "${TEST_TMP}/s3c-dl" "${TEST_TMP}/s3c-mp" || { echo "multipart download MD5 mismatch"; return 1; }
  rm_bucket "s3c301-b1"
}

test_s3c302() {
  new_bucket "s3c302-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-mp 10485760
  aws_run s3api put-object --bucket "s3c302-b1" --key src --body ${TEST_TMP}/s3c-mp
  assert_aws_ok || return 1
  local upload_id etag source_etag condition copy_target second_etag
  source_etag="$(jq -er '.ETag' <<< "${AWS_OUT}")" || return 1
  aws_run s3api create-multipart-upload --bucket "s3c302-b1" --key dst
  assert_aws_ok || return 1
  upload_id="$(jq -er '.UploadId' <<< "${AWS_OUT}")" || return 1
  aws_run s3api upload-part-copy --bucket "s3c302-b1" --key dst --upload-id "${upload_id}" --part-number 1 \
    --copy-source "s3c302-b1/src" --copy-source-range "bytes=0-5242879"
  assert_aws_ok || return 1
  etag="$(printf '%s' "${AWS_OUT}" | jq -r '.CopyPartResult.ETag')"
  copy_target="/s3c302-b1/dst?partNumber=1&uploadId=$(jq -rn --arg id "${upload_id}" '$id | @uri')"
  for condition in "x-amz-copy-source-if-unmodified-since: ${copy_date_past}" \
                   "x-amz-copy-source-if-modified-since: ${copy_date_future}"; do
    assert_copy_precondition_failed "${copy_target}" "/s3c302-b1/src" -H "${condition}" \
      -H 'x-amz-copy-source-range: bytes=5242880-10485759' || return 1
    aws_run s3api list-parts --bucket "s3c302-b1" --key dst --upload-id "${upload_id}"
    assert_aws_ok || return 1
    jq -e --arg etag "${etag}" '.Parts | length == 1 and .[0].PartNumber == 1 and .[0].Size == 5242880 and .[0].ETag == $etag' \
      <<< "${AWS_OUT}" >/dev/null || { echo "rejected copy replaced the existing part"; return 1; }
  done
  aws_run s3api upload-part-copy --bucket "s3c302-b1" --key dst --upload-id "${upload_id}" --part-number 1 \
    --copy-source "s3c302-b1/src" --copy-source-range "bytes=5242880-10485759" \
    --copy-source-if-modified-since "${copy_date_past}" --copy-source-if-unmodified-since "${copy_date_future}"
  assert_aws_ok "copy part with satisfied dates" || return 1
  tail -c 5242880 "${TEST_TMP}/s3c-mp" > "${TEST_TMP}/s3c-second-part"
  second_etag="$(md5_of_file "${TEST_TMP}/s3c-second-part")" || return 1
  second_etag="\"${second_etag}\""
  aws_run s3api list-parts --bucket "s3c302-b1" --key dst --upload-id "${upload_id}"
  assert_aws_ok || return 1
  jq -e --arg etag "${second_etag}" '.Parts | length == 1 and .[0].ETag == $etag' <<< "${AWS_OUT}" >/dev/null \
    || { echo "date-conditional part copy did not store the second range"; return 1; }
  aws_run s3api upload-part-copy --bucket "s3c302-b1" --key dst --upload-id "${upload_id}" --part-number 1 \
    --copy-source "s3c302-b1/src" --copy-source-range "bytes=0-5242879" \
    --copy-source-if-match "${source_etag}" --copy-source-if-unmodified-since "${copy_date_past}"
  assert_aws_ok "matching source ETag takes precedence over date" || return 1
  etag="$(jq -er '.CopyPartResult.ETag' <<< "${AWS_OUT}")" || return 1
  aws_run s3api complete-multipart-upload --bucket "s3c302-b1" --key dst --upload-id "${upload_id}" \
    --multipart-upload "{\"Parts\":[{\"ETag\":${etag},\"PartNumber\":1}]}"
  assert_aws_ok || return 1
  aws_run s3api get-object --bucket "s3c302-b1" --key dst ${TEST_TMP}/s3c-dl
  assert_aws_ok || return 1
  head -c 5242880 "${TEST_TMP}/s3c-mp" > "${TEST_TMP}/s3c-first-part"
  cmp -s "${TEST_TMP}/s3c-first-part" "${TEST_TMP}/s3c-dl" || { echo "conditional part-copy content mismatch"; return 1; }
  rm_bucket "s3c302-b1"
}

test_s3c303() {
  new_bucket "s3c303-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-p1 5242880
  local upload_id
  aws_run s3api create-multipart-upload --bucket "s3c303-b1" --key mp
  upload_id="$(printf '%s' "${AWS_OUT}" | jq -r '.UploadId')"
  aws_run s3api upload-part --bucket "s3c303-b1" --key mp --upload-id "${upload_id}" --part-number 1 --body ${TEST_TMP}/s3c-p1
  assert_aws_ok || return 1
  aws_run s3api list-parts --bucket "s3c303-b1" --key mp --upload-id "${upload_id}"
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e '.Parts[0].PartNumber == 1 and .Parts[0].Size == 5242880' >/dev/null \
    || { echo "list-parts wrong: ${AWS_OUT}"; return 1; }
  aws_run s3api list-multipart-uploads --bucket "s3c303-b1"
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e --arg u "${upload_id}" '.Uploads[]? | select(.UploadId == $u)' >/dev/null \
    || { echo "incomplete upload not listed: ${AWS_OUT}"; return 1; }
  aws_run s3api list-multipart-uploads --bucket "s3c303-b1" --max-uploads 0
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e '.MaxUploads == 0 and .IsTruncated == false and ((.Uploads // []) | length) == 0' >/dev/null \
    || { echo "zero max-uploads wrong: ${AWS_OUT}"; return 1; }
  aws_run s3api list-multipart-uploads --bucket "s3c303-b1" --max-uploads 1001
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e --arg u "${upload_id}" \
    '.MaxUploads == 1000 and .IsTruncated == false and ([.Uploads[]? | select(.UploadId == $u)] | length) == 1' >/dev/null \
    || { echo "clamped max-uploads wrong: ${AWS_OUT}"; return 1; }
  aws_run s3api list-multipart-uploads --bucket "s3c303-b1" --max-uploads=-1
  assert_aws_fails_with 'InvalidArgument' "negative max-uploads must be refused" || return 1
  printf '%s' "${AWS_OUT}" | grep -qF 'Argument max-uploads must be an integer between 0 and 2147483647' \
    || { echo "negative max-uploads wording wrong: ${AWS_OUT}"; return 1; }
  aws_run s3api abort-multipart-upload --bucket "s3c303-b1" --key mp --upload-id "${upload_id}"
  rm_bucket "s3c303-b1"
}

test_s3c304() {
  new_bucket "s3c304-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-p1 5242880
  local upload_id
  aws_run s3api create-multipart-upload --bucket "s3c304-b1" --key mp
  upload_id="$(printf '%s' "${AWS_OUT}" | jq -r '.UploadId')"
  aws_run s3api upload-part --bucket "s3c304-b1" --key mp --upload-id "${upload_id}" --part-number 1 --body ${TEST_TMP}/s3c-p1
  assert_aws_ok || return 1
  aws_run s3api abort-multipart-upload --bucket "s3c304-b1" --key mp --upload-id "${upload_id}"
  assert_aws_ok || return 1
  aws_run s3api list-parts --bucket "s3c304-b1" --key mp --upload-id "${upload_id}"
  assert_aws_fails_with "NoSuchUpload" || return 1
  rm_bucket "s3c304-b1"
}

test_s3c305() {
  local bucket="s3c305-b1" scenario key first second expected rc=0
  make_test_file "${TEST_TMP}/s3c305-large" 5242880 || return 1
  make_test_file "${TEST_TMP}/s3c305-small" 1048576 || return 1
  # Live S3 accepts 64 KiB non-final parts; 65,535 bytes is refused.
  make_test_file "${TEST_TMP}/s3c305-min" 65536 || return 1
  make_test_file "${TEST_TMP}/s3c305-below-min" 65535 || return 1
  new_bucket "${bucket}" || return 1

  for scenario in     'out-of-order:large:large:InvalidPartOrder'     'below-min-non-final:below-min:large:EntityTooSmall'     'min-non-final:min:large:'     'small-final:large:small:'     'small-only:small::'
  do
    IFS=: read -r key first second expected <<< "${scenario}"
    (
      upload_id=""
      trap '
        if [ -n "${upload_id}" ]; then
          aws_run s3api abort-multipart-upload --bucket "${bucket}" --key "${key}" --upload-id "${upload_id}"
        fi
        aws_run s3api delete-object --bucket "${bucket}" --key "${key}"
      ' EXIT
      aws_run s3api create-multipart-upload --bucket "${bucket}" --key "${key}"
      assert_aws_ok || exit 1
      upload_id="$(jq -er '.UploadId | strings | select(length > 0)' <<< "${AWS_OUT}")" || exit 1
      encoded_upload_id="$(jq -rn --arg id "${upload_id}" '$id | @uri')" || exit 1

      part_files=("${TEST_TMP}/s3c305-${first}")
      if [ -n "${second}" ]; then part_files+=("${TEST_TMP}/s3c305-${second}"); fi
      manifest=()
      for i in "${!part_files[@]}"; do
        number=$((i + 1))
        aws_run s3api upload-part --bucket "${bucket}" --key "${key}" --upload-id "${upload_id}"           --part-number "${number}" --body "${part_files[i]}"
        assert_aws_ok || exit 1
        etag="$(jq -er '.ETag | strings | select(length > 0)' <<< "${AWS_OUT}")" || exit 1
        manifest+=("${number}" "${etag}")
      done
      if [ "${key}" = "out-of-order" ]; then
        manifest=("${manifest[@]:2:2}" "${manifest[@]:0:2}")
      fi

      python3 - "${TEST_TMP}/s3c305-complete.xml" "${manifest[@]}" <<'PY_MANIFEST' || exit 1
import sys
from xml.etree import ElementTree

root = ElementTree.Element("CompleteMultipartUpload", xmlns="http://s3.amazonaws.com/doc/2006-03-01/")
for number, etag in zip(sys.argv[2::2], sys.argv[3::2]):
    part = ElementTree.SubElement(root, "Part")
    ElementTree.SubElement(part, "PartNumber").text = number
    ElementTree.SubElement(part, "ETag").text = etag
ElementTree.ElementTree(root).write(sys.argv[1], encoding="utf-8")
PY_MANIFEST

      status="$(s3_signed_curl POST "/${bucket}/${key}?uploadId=${encoded_upload_id}"         -H "Content-Type: application/xml" --data "${TEST_TMP}/s3c305-complete.xml")" || exit 1
      python3 - "${TEST_TMP}/curl.out" "${status}" "${expected}" "${key}" <<'PY_RESULT' || exit 1
import sys
from xml.etree import ElementTree

path, status, expected, key = sys.argv[1:]
try:
    response = ElementTree.parse(path).getroot()
except ElementTree.ParseError as error:
    raise SystemExit(f"{key}: HTTP {status} returned malformed completion XML: {error}")
kind = response.tag.rsplit("}", 1)[-1]
code = response.findtext("{*}Code")
print(f"{key}: HTTP {status} {kind}" + (f" {code}" if code else ""), flush=True)
if expected:
    if (status, kind, code) != ("400", "Error", expected):
        raise SystemExit(f"{key}: expected HTTP 400 with S3 error {expected}")
elif (status != "200" or kind != "CompleteMultipartUploadResult"
      or response.findtext("{*}Key") != key or not response.findtext("{*}ETag")):
    raise SystemExit(f"{key}: expected HTTP 200 with a successful completion result for this key")
PY_RESULT

      if [ -n "${expected}" ]; then
        aws_run s3api head-object --bucket "${bucket}" --key "${key}"
        assert_aws_fails_with '[(]404[)]' "rejected completion must not publish the object" || exit 1
        aws_run s3api abort-multipart-upload --bucket "${bucket}" --key "${key}" --upload-id "${upload_id}"
        assert_aws_ok || exit 1
      else
        aws_run s3api get-object --bucket "${bucket}" --key "${key}" "${TEST_TMP}/s3c305-download"
        assert_aws_ok || exit 1
        cat "${part_files[@]}" > "${TEST_TMP}/s3c305-expected" || exit 1
        cmp -s "${TEST_TMP}/s3c305-expected" "${TEST_TMP}/s3c305-download"           || { echo "${key}: assembled object differs from its parts"; exit 1; }
        echo "${key}: assembled bytes match"
      fi
      upload_id=""
    ) || rc=1
  done
  rm_bucket "${bucket}"
  return "${rc}"
}

# UploadPart with a checksum algorithm declared at initiation (backlog #3434).
test_s3c306() (
  local bucket="s3c306-b1" key="checksum" part_file="${TEST_TMP}/s3c306-part"
  local upload_path="" part_path response="${TEST_TMP}/s3c306.xml" headers="${TEST_TMP}/s3c306.headers"
  local sha256 status scenario header code message upload_id
  local -a request=(curl --silent --show-error --max-time 30
    --aws-sigv4 "aws:amz:${REGION}:s3" --user "${ACCESS_KEY}:${SECRET_KEY}"
    --output "${response}" --dump-header "${headers}" --write-out '%{http_code}')

  # CRC32 of 5 MiB of zeros is yTuzdQ==.
  dd if=/dev/zero of="${part_file}" bs=1048576 count=5 2>/dev/null || return 1
  sha256="$(openssl dgst -sha256 -binary "${part_file}" | openssl base64 -A)" || return 1
  status="$("${request[@]}" -X PUT "${ENDPOINT}/${bucket}")" || return 1
  [ "${status}" = 200 ] || { echo "CreateBucket: HTTP ${status}"; return 1; }
  trap '
    if [ -n "${upload_path}" ]; then
      "${request[@]}" -X DELETE "${ENDPOINT}${upload_path}" >/dev/null || true
    fi
    "${request[@]}" -X DELETE "${ENDPOINT}/${bucket}" >/dev/null || true
  ' EXIT
  status="$("${request[@]}" -X POST -H 'x-amz-checksum-algorithm: SHA256' --data '' "${ENDPOINT}/${bucket}/${key}?uploads=")" || return 1
  [ "${status}" = 200 ] || { echo "CreateMultipartUpload: HTTP ${status}"; return 1; }
  upload_id="$(sed -n 's/.*<UploadId>\([^<]*\)<\/UploadId>.*/\1/p' "${response}")"
  [ -n "${upload_id}" ] || { echo "CreateMultipartUpload: missing UploadId"; return 1; }
  upload_path="/${bucket}/${key}?uploadId=$(jq -rn --arg id "${upload_id}" '$id | @uri')"
  part_path="${upload_path}&partNumber=1"

  for scenario in missing other wrong; do
    local -a checksum=()
    code=InvalidRequest
    message=x-amz-checksum-sha256
    case "${scenario}" in
      other) checksum=(-H 'x-amz-checksum-crc32: yTuzdQ==') ;;
      wrong)
        checksum=(-H 'x-amz-checksum-sha256: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=')
        code=BadDigest
        message='The SHA256 you specified did not match the calculated checksum.'
        ;;
    esac
    status="$("${request[@]}" "${checksum[@]+"${checksum[@]}"}" --upload-file "${part_file}" "${ENDPOINT}${part_path}")" || return 1
    if [ "${status}" != 400 ] || ! grep -Fq "<Code>${code}</Code>" "${response}" || ! grep -Fq "${message}" "${response}"; then
      echo "UploadPart ${scenario}: expected HTTP 400 ${code} and ${message}, got HTTP ${status}"
      cat "${response}"
      return 1
    fi
  done

  status="$("${request[@]}" "${ENDPOINT}${upload_path}")" || return 1
  if [ "${status}" != 200 ] || ! grep -Fq '<ListPartsResult' "${response}" || grep -Fq '<Part>' "${response}"; then
    echo "Expected an empty ListParts after rejected requests, got HTTP ${status}"
    cat "${response}"
    return 1
  fi

  status="$("${request[@]}" -H "x-amz-checksum-sha256: ${sha256}" --upload-file "${part_file}" "${ENDPOINT}${part_path}")" || return 1
  header="$(awk 'tolower($1) == "x-amz-checksum-sha256:" { sub(/\r$/, "", $2); print $2 }' "${headers}")"
  if [ "${status}" != 200 ] || [ "${header}" != "${sha256}" ]; then
    echo "UploadPart correct SHA256: expected HTTP 200 and matching checksum header, got HTTP ${status}"
    return 1
  fi
)

# ---------- 4. Listing ----------

test_s3c401() {
  new_bucket "s3c401-b1" || return 1
  local i method key
  printf 'user object, not internal metadata\n' > "${TEST_TMP}/s3c401-source"
  for i in a b c d e; do
    aws_run s3api put-object --bucket "s3c401-b1" --key "obj-${i}" --body "${TEST_TMP}/s3c401-source"
    assert_aws_ok || return 1
  done
  # Exact sidecar path segments are reserved for new writes. Near-miss names
  # remain ordinary user keys and must not be filtered by listing.
  for key in xl.meta.txt nested/xl.meta.txt; do
    aws_run s3api put-object --bucket "s3c401-b1" --key "${key}" --body "${TEST_TMP}/s3c401-source"
    assert_aws_ok || return 1
  done
  for method in list-objects list-objects-v2; do
    aws_run s3api "${method}" --bucket "s3c401-b1"
    assert_aws_ok || return 1
    printf '%s' "${AWS_OUT}" | jq -e '
      [.Contents[]?.Key] == ["nested/xl.meta.txt","obj-a","obj-b","obj-c","obj-d","obj-e","xl.meta.txt"]
    ' >/dev/null || { echo "${method} omitted or misordered user keys: ${AWS_OUT}"; return 1; }
  done
  for key in xl.meta.txt nested/xl.meta.txt; do
    aws_run s3api get-object --bucket "s3c401-b1" --key "${key}" "${TEST_TMP}/s3c401-download"
    assert_aws_ok || return 1
    cmp -s "${TEST_TMP}/s3c401-source" "${TEST_TMP}/s3c401-download" \
      || { echo "user key ${key} content mismatch"; return 1; }
  done
  for key in obj-a obj-b obj-c obj-d obj-e xl.meta.txt nested/xl.meta.txt; do
    aws_run s3api delete-object --bucket "s3c401-b1" --key "${key}"
    assert_aws_ok || return 1
  done
  rm_bucket "s3c401-b1"
}

test_s3c402() {
  new_bucket "s3c402-b1" || return 1
  printf 's3 fixture\n' > "${TEST_TMP}/object-fixture" || return 1
  aws_run s3api put-object --bucket "s3c402-b1" --key "dir/a.txt" --body "${TEST_TMP}/object-fixture"
  assert_aws_ok "seed listing fixture" || return 1
  aws_run s3api put-object --bucket "s3c402-b1" --key "dir/b.txt" --body "${TEST_TMP}/object-fixture"
  assert_aws_ok "seed listing fixture" || return 1
  aws_run s3api put-object --bucket "s3c402-b1" --key "top.txt" --body "${TEST_TMP}/object-fixture"
  assert_aws_ok "seed listing fixture" || return 1
  aws_run s3api list-objects-v2 --bucket "s3c402-b1" --prefix "dir/" --delimiter "/"
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e '[.Contents[]?.Key] == ["dir/a.txt","dir/b.txt"]' >/dev/null || { echo "unexpected keys under dir/: ${AWS_OUT}"; return 1; }
  aws_run s3api list-objects-v2 --bucket "s3c402-b1" --delimiter "/"
  assert_aws_ok "list with delimiter" || return 1
  printf '%s' "${AWS_OUT}" | jq -e '[.CommonPrefixes[].Prefix] | index("dir/") != null' >/dev/null \
    || { echo "CommonPrefixes missing dir/: ${AWS_OUT}"; return 1; }
  rm_bucket "s3c402-b1"
}

test_s3c403() {
  new_bucket "s3c403-b1" || return 1
  printf 's3 fixture\n' > "${TEST_TMP}/object-fixture" || return 1
  local i
  for i in $(seq 1 5); do
    aws_run s3api put-object --bucket "s3c403-b1" --key "k${i}" --body "${TEST_TMP}/object-fixture"
    assert_aws_ok "seed listing fixture" || return 1
  done
  local expected token="" next_token
  local -a continuation=()
  for expected in '["k1","k2"]' '["k3","k4"]' '["k5"]'; do
    aws_run s3api list-objects-v2 --bucket "s3c403-b1" --max-keys 2 "${continuation[@]}"
    assert_aws_ok || return 1
    jq -e --argjson expected "${expected}" \
      '[.Contents[]?.Key] == $expected and .KeyCount == ($expected | length)
       and .IsTruncated == (($expected | length) == 2)' <<< "${AWS_OUT}" >/dev/null \
      || { echo "unexpected listing page: ${AWS_OUT}"; return 1; }
    if [ "${expected}" != '["k5"]' ]; then
      next_token="$(jq -er '.NextContinuationToken | strings | select(length > 0)' <<< "${AWS_OUT}")" || return 1
      [ "${next_token}" != "${token}" ] || { echo "listing repeated its continuation token"; return 1; }
      token="${next_token}"
      continuation=(--continuation-token "${token}")
    fi
  done
  rm_bucket "s3c403-b1"
}

test_s3c404() {
  new_bucket "s3c404-b1" || return 1
  printf 's3 fixture\n' > "${TEST_TMP}/object-fixture" || return 1
  aws_run s3api put-object --bucket "s3c404-b1" --key a --body "${TEST_TMP}/object-fixture"
  assert_aws_ok "seed listing fixture" || return 1
  aws_run s3api put-object --bucket "s3c404-b1" --key b --body "${TEST_TMP}/object-fixture"
  assert_aws_ok "seed listing fixture" || return 1
  aws_run s3api put-object --bucket "s3c404-b1" --key c --body "${TEST_TMP}/object-fixture"
  assert_aws_ok "seed listing fixture" || return 1
  aws_run s3api list-objects --bucket "s3c404-b1" --marker a
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e '[.Contents[].Key] == ["b","c"]' >/dev/null \
    || { echo "list-objects v1 marker wrong: ${AWS_OUT}"; return 1; }
  rm_bucket "s3c404-b1"
}

test_s3c405() {
  new_bucket "s3c405-b1" || return 1
  local fixture="${TEST_TMP}/s3c405-object" expected_bytes
  printf 'usage fixture\n' > "${fixture}"
  expected_bytes="$(wc -c < "${fixture}" | tr -d ' ')"
  aws_run s3api put-object --bucket "s3c405-b1" --key "a/x" --body "${fixture}"
  assert_aws_ok || { rm_bucket "s3c405-b1"; return 1; }
  rc_run tree "local/s3c405-b1" -L 3
  if [ "${RC_CODE}" -eq 7 ]; then echo "rc tree gated"; return 2; fi
  assert_rc_ok "rc tree" || return 1
  printf '%s' "${RC_OUT}" | grep -q 'x' || { echo "tree output missing object x"; return 1; }
  # Prefix usage needs an explicit S3 scan; a fresh bucket has no scanner snapshot yet.
  rc_run du "local/s3c405-b1/a/" --fallback --json
  if [ "${RC_CODE}" -eq 7 ]; then echo "rc du gated"; return 2; fi
  assert_rc_ok "rc du" || return 1
  printf '%s' "${RC_OUT}" | jq -e --argjson bytes "${expected_bytes}" \
    '.data.object_count == 1 and .data.total_bytes == $bytes and .data.partial == false' >/dev/null \
    || { echo "du returned incorrect object count or size: ${RC_OUT}"; return 1; }
  rm_bucket "s3c405-b1"
}

# ---------- 5. Versioning ----------

test_s3c501() {
  new_bucket "s3c501-b1" || return 1
  aws_run s3api put-bucket-versioning --bucket "s3c501-b1" --versioning-configuration Status=Enabled
  assert_aws_ok || return 1
  aws_run s3api get-bucket-versioning --bucket "s3c501-b1"
  printf '%s' "${AWS_OUT}" | jq -e '.Status == "Enabled"' >/dev/null || { echo "versioning not Enabled: ${AWS_OUT}"; return 1; }
  aws_run s3api put-bucket-versioning --bucket "s3c501-b1" --versioning-configuration Status=Suspended
  assert_aws_ok || return 1
  aws_run s3api get-bucket-versioning --bucket "s3c501-b1"
  printf '%s' "${AWS_OUT}" | jq -e '.Status == "Suspended"' >/dev/null || { echo "versioning not Suspended: ${AWS_OUT}"; return 1; }
  rm_bucket "s3c501-b1"
}

test_s3c502() {
  new_bucket "s3c502-b1" || return 1
  aws_run s3api put-bucket-versioning --bucket "s3c502-b1" --versioning-configuration Status=Enabled
  assert_aws_ok || return 1
  local i
  for i in 1 2 3; do
    make_test_file ${TEST_TMP}/s3c-v 512
    aws_run s3api put-object --bucket "s3c502-b1" --key f --body ${TEST_TMP}/s3c-v
    assert_aws_ok || return 1
  done
  aws_run s3api list-object-versions --bucket "s3c502-b1"
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e '[.Versions[]] | length == 3' >/dev/null || { echo "not 3 versions: ${AWS_OUT}"; return 1; }
  printf '%s' "${AWS_OUT}" | jq -e '[.Versions[].VersionId] | unique | length == 3' >/dev/null || { echo "versionIds not unique: ${AWS_OUT}"; return 1; }
  printf '%s' "${AWS_OUT}" | jq -e '[.Versions[] | select(.IsLatest == true)] | length == 1' >/dev/null || { echo "IsLatest not unique: ${AWS_OUT}"; return 1; }
  rm_bucket "s3c502-b1"
}

test_s3c503() {
  new_bucket "s3c503-b1" || return 1
  aws_run s3api put-bucket-versioning --bucket "s3c503-b1" --versioning-configuration Status=Enabled
  make_test_file ${TEST_TMP}/s3c-v1 1024; make_test_file ${TEST_TMP}/s3c-v2 2048
  aws_run s3api put-object --bucket "s3c503-b1" --key f --body ${TEST_TMP}/s3c-v1
  local v1
  v1="$(printf '%s' "${AWS_OUT}" | jq -r '.VersionId')"
  aws_run s3api put-object --bucket "s3c503-b1" --key f --body ${TEST_TMP}/s3c-v2
  aws_run s3api get-object --bucket "s3c503-b1" --key f --version-id "${v1}" ${TEST_TMP}/s3c-dl
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/s3c-dl" "${TEST_TMP}/s3c-v1" || { echo "version read mismatch"; return 1; }
  rm_bucket "s3c503-b1"
}

test_s3c504() {
  new_bucket "s3c504-b1" || return 1
  aws_run s3api put-bucket-versioning --bucket "s3c504-b1" --versioning-configuration Status=Enabled
  make_test_file ${TEST_TMP}/s3c-v 1024
  aws_run s3api put-object --bucket "s3c504-b1" --key f --body ${TEST_TMP}/s3c-v
  aws_run s3api delete-object --bucket "s3c504-b1" --key f
  assert_aws_ok || return 1
  aws_run s3api list-objects-v2 --bucket "s3c504-b1"
  printf '%s' "${AWS_OUT}" | jq -e '(.Contents // [] | length) == 0' >/dev/null \
    || { echo "object still visible after delete marker: ${AWS_OUT}"; return 1; }
  aws_run s3api list-object-versions --bucket "s3c504-b1"
  printf '%s' "${AWS_OUT}" | jq -e '[.DeleteMarkers[]?] | length == 1' >/dev/null || { echo "delete marker missing: ${AWS_OUT}"; return 1; }
  rm_bucket "s3c504-b1"
}

test_s3c505() {
  new_bucket "s3c505-b1" || return 1
  aws_run s3api put-bucket-versioning --bucket "s3c505-b1" --versioning-configuration Status=Enabled
  make_test_file ${TEST_TMP}/s3c-v1 1024; make_test_file ${TEST_TMP}/s3c-v2 1024
  aws_run s3api put-object --bucket "s3c505-b1" --key f --body ${TEST_TMP}/s3c-v1
  local v1
  v1="$(printf '%s' "${AWS_OUT}" | jq -r '.VersionId')"
  aws_run s3api put-object --bucket "s3c505-b1" --key f --body ${TEST_TMP}/s3c-v2
  aws_run s3api delete-object --bucket "s3c505-b1" --key f --version-id "${v1}"
  assert_aws_ok || return 1
  aws_run s3api get-object --bucket "s3c505-b1" --key f --version-id "${v1}" ${TEST_TMP}/s3c-dl
  [ "${AWS_CODE}" -ne 0 ] || { echo "deleted version unexpectedly remained readable"; return 1; }
  rm_bucket "s3c505-b1"
}

test_s3c506() {
  new_bucket "s3c506-b1" || return 1
  aws_run s3api put-bucket-versioning --bucket "s3c506-b1" --versioning-configuration Status=Enabled
  make_test_file ${TEST_TMP}/s3c-v 1024
  aws_run s3api put-object --bucket "s3c506-b1" --key f --body ${TEST_TMP}/s3c-v
  aws_run s3api delete-object --bucket "s3c506-b1" --key f
  local marker
  marker="$(aws --endpoint-url "${ENDPOINT}" --region "${REGION}" s3api list-object-versions \
    --bucket "s3c506-b1" | jq -r '.DeleteMarkers[0].VersionId')"
  aws_run s3api delete-object --bucket "s3c506-b1" --key f --version-id "${marker}"
  assert_aws_ok || return 1
  aws_run s3api get-object --bucket "s3c506-b1" --key f ${TEST_TMP}/s3c-dl
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/s3c-dl" "${TEST_TMP}/s3c-v" || { echo "restored content mismatch"; return 1; }
  rm_bucket "s3c506-b1"
}

test_s3c507() {
  new_bucket "s3c507-b1" || return 1
  aws_run s3api put-bucket-versioning --bucket "s3c507-b1" --versioning-configuration Status=Enabled
  make_test_file ${TEST_TMP}/s3c-v 512
  aws_run s3api put-object --bucket "s3c507-b1" --key f --body ${TEST_TMP}/s3c-v
  aws_run s3api put-bucket-versioning --bucket "s3c507-b1" --versioning-configuration Status=Suspended
  aws_run s3api put-object --bucket "s3c507-b1" --key f --body ${TEST_TMP}/s3c-v
  local v
  v="$(printf '%s' "${AWS_OUT}" | jq -r '.VersionId // ""')"
  [ -z "${v}" ] || [ "${v}" = "null" ] || { echo "suspended write versionId should be null: ${AWS_OUT}"; return 1; }
  aws_run s3api list-object-versions --bucket "s3c507-b1"
  printf '%s' "${AWS_OUT}" | jq -e '[.Versions[]? | select(.VersionId == "null" or .VersionId == "" or .VersionId == "00000000-0000-0000-0000-000000000000")] | length >= 1' >/dev/null \
    || { echo "null version not present: ${AWS_OUT}"; return 1; }
  rm_bucket "s3c507-b1"
}

# ---------- 6. Object Lock / retention / legal hold ----------

# Remove one version or delete marker. Caller must already know the id.
worm_delete_version() {
  local bucket="$1" key="$2" vid="$3"
  [ -n "${vid}" ] && [ "${vid}" != "null" ] || { echo "missing version id for ${bucket}/${key}"; return 1; }
  aws_run s3api delete-object --bucket "${bucket}" --key "${key}" --version-id "${vid}"
  assert_aws_ok || return 1
}

# GOVERNANCE cleanup only. COMPLIANCE must not call this; bypass cannot lift it.
worm_bypass_delete_version() {
  local bucket="$1" key="$2" vid="$3"
  [ -n "${vid}" ] && [ "${vid}" != "null" ] || { echo "missing version id for ${bucket}/${key}"; return 1; }
  aws_run s3api delete-object --bucket "${bucket}" --key "${key}" --version-id "${vid}" --bypass-governance-retention
  assert_aws_ok || return 1
}

worm_delete_bucket() {
  local bucket="$1"
  aws_run s3api delete-bucket --bucket "${bucket}"
  assert_aws_ok || { echo "bucket ${bucket} still not empty after WORM cleanup"; return 1; }
}

# Prove one version cannot be replaced or deleted.
# A same-key PUT may create a new version; its id is stored in WORM_OVERWRITE_VID.
# The original version's bytes must still match ${expected}.
WORM_OVERWRITE_VID=""
assert_object_lock_protects_version() {
  local bucket="$1" key="$2" vid="$3" expected="$4"
  local got="${TEST_TMP}/worm-got" overwrite="${TEST_TMP}/worm-overwrite" overwrite_vid
  WORM_OVERWRITE_VID=""
  aws_run s3api get-object --bucket "${bucket}" --key "${key}" --version-id "${vid}" "${got}"
  assert_aws_ok || return 1
  cmp -s "${got}" "${expected}" \
    || { echo "protected version ${vid} bytes differ before overwrite"; return 1; }
  printf 'worm-overwrite-%s\n' "${vid}" > "${overwrite}"
  if cmp -s "${overwrite}" "${expected}"; then
    printf 'x' >> "${overwrite}"
  fi
  aws_run s3api put-object --bucket "${bucket}" --key "${key}" --body "${overwrite}"
  assert_aws_ok || return 1
  overwrite_vid="$(printf '%s' "${AWS_OUT}" | jq -r '.VersionId // empty')"
  [ -n "${overwrite_vid}" ] && [ "${overwrite_vid}" != "null" ] \
    || { echo "overwrite put returned no VersionId"; return 1; }
  [ "${overwrite_vid}" != "${vid}" ] \
    || { echo "overwrite reused protected version ${vid}"; return 1; }
  aws_run s3api get-object --bucket "${bucket}" --key "${key}" --version-id "${vid}" "${got}"
  assert_aws_ok || return 1
  cmp -s "${got}" "${expected}" \
    || { echo "overwrite replaced protected version ${vid}"; return 1; }
  aws_run s3api delete-object --bucket "${bucket}" --key "${key}" --version-id "${vid}"
  assert_aws_fails_with "AccessDenied" || return 1
  aws_run s3api get-object --bucket "${bucket}" --key "${key}" --version-id "${vid}" "${got}"
  assert_aws_ok || return 1
  cmp -s "${got}" "${expected}" \
    || { echo "protected version ${vid} changed after denied delete"; return 1; }
  WORM_OVERWRITE_VID="${overwrite_vid}"
}

test_s3c601() {
  aws_run s3api create-bucket --bucket "s3c601-lk" --object-lock-enabled-for-bucket
  assert_aws_ok || return 1
  aws_run s3api get-object-lock-configuration --bucket "s3c601-lk"
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e '.ObjectLockConfiguration.ObjectLockEnabled == "Enabled"' >/dev/null \
    || { echo "lock config not Enabled: ${AWS_OUT}"; return 1; }
  aws_run s3api get-bucket-versioning --bucket "s3c601-lk"
  printf '%s' "${AWS_OUT}" | jq -e '.Status == "Enabled"' >/dev/null \
    || { echo "versioning not auto-enabled for lock bucket: ${AWS_OUT}"; return 1; }
  rm_bucket "s3c601-lk"
}

test_s3c602() {
  local bucket="s3c602-lk-${RANDOM}-$$" vid
  aws_run s3api create-bucket --bucket "${bucket}" --object-lock-enabled-for-bucket
  assert_aws_ok || return 1
  # Default retention applies only to objects written after this configuration.
  # Writing first, then setting the bucket rule, leaves that version unlocked.
  aws_run s3api put-object-lock-configuration --bucket "${bucket}" \
    --object-lock-configuration '{"ObjectLockEnabled":"Enabled","Rule":{"DefaultRetention":{"Mode":"GOVERNANCE","Days":1}}}'
  assert_aws_ok || return 1
  make_test_file "${TEST_TMP}/s3c-v" 512
  aws_run s3api put-object --bucket "${bucket}" --key f --body "${TEST_TMP}/s3c-v"
  assert_aws_ok || return 1
  vid="$(printf '%s' "${AWS_OUT}" | jq -r '.VersionId // empty')"
  [ -n "${vid}" ] && [ "${vid}" != "null" ] || { echo "put-object returned no VersionId"; return 1; }
  aws_run s3api head-object --bucket "${bucket}" --key f
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e '.ObjectLockMode == "GOVERNANCE" and .ObjectLockRetainUntilDate != null' >/dev/null \
    || { echo "default retention not applied to object written after configuration: ${AWS_OUT}"; return 1; }
  assert_object_lock_protects_version "${bucket}" f "${vid}" "${TEST_TMP}/s3c-v" || return 1
  # The same bucket default also locks the version created by the overwrite PUT.
  worm_bypass_delete_version "${bucket}" f "${WORM_OVERWRITE_VID}" || return 1
  worm_bypass_delete_version "${bucket}" f "${vid}" || return 1
  worm_delete_bucket "${bucket}"
}

test_s3c603() {
  local bucket="s3c603-lk-${RANDOM}-$$" vid until marker
  aws_run s3api create-bucket --bucket "${bucket}" --object-lock-enabled-for-bucket
  assert_aws_ok || return 1
  make_test_file "${TEST_TMP}/s3c-v" 512
  aws_run s3api put-object --bucket "${bucket}" --key f --body "${TEST_TMP}/s3c-v"
  assert_aws_ok || return 1
  vid="$(printf '%s' "${AWS_OUT}" | jq -r '.VersionId // empty')"
  [ -n "${vid}" ] && [ "${vid}" != "null" ] || { echo "put-object returned no VersionId"; return 1; }
  until="$(utc_after 24 '%Y-%m-%dT%H:%M:%SZ')" || return 1
  # Attach GOVERNANCE to this version before any delete or overwrite probe.
  aws_run s3api put-object-retention --bucket "${bucket}" --key f --version-id "${vid}" \
    --retention "{\"Mode\":\"GOVERNANCE\",\"RetainUntilDate\":\"${until}\"}"
  assert_aws_ok || return 1
  assert_object_lock_protects_version "${bucket}" f "${vid}" "${TEST_TMP}/s3c-v" || return 1
  # Simple delete without --version-id only creates a delete marker; Object Lock
  # does not block delete markers (AWS S3 semantics), so this must succeed.
  aws_run s3api delete-object --bucket "${bucket}" --key f
  assert_aws_ok || return 1
  marker="$(printf '%s' "${AWS_OUT}" | jq -r '.VersionId // empty')"
  [ -n "${marker}" ] && [ "${marker}" != "null" ] || { echo "simple delete returned no delete-marker version"; return 1; }
  aws_run s3api list-object-versions --bucket "${bucket}" --prefix f
  printf '%s' "${AWS_OUT}" | jq -e --arg v "${vid}" \
    '[.Versions[]? | select(.VersionId == $v and .Size > 0)] | length > 0' >/dev/null \
    || { echo "protected version missing after simple delete"; return 1; }
  aws_run s3api delete-object --bucket "${bucket}" --key f --version-id "${vid}"
  assert_aws_fails_with "AccessDenied" || return 1
  aws_run s3api get-object --bucket "${bucket}" --key f --version-id "${vid}" "${TEST_TMP}/s3c-got"
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/s3c-got" "${TEST_TMP}/s3c-v" \
    || { echo "protected version bytes changed after denied delete"; return 1; }
  worm_bypass_delete_version "${bucket}" f "${vid}" || return 1
  worm_delete_version "${bucket}" f "${WORM_OVERWRITE_VID}" || return 1
  worm_delete_version "${bucket}" f "${marker}" || return 1
  worm_delete_bucket "${bucket}"
}

test_s3c604() {
  local bucket="s3c604-lk-${RANDOM}-$$" vid until marker
  aws_run s3api create-bucket --bucket "${bucket}" --object-lock-enabled-for-bucket
  assert_aws_ok || return 1
  make_test_file "${TEST_TMP}/s3c-v" 512
  aws_run s3api put-object --bucket "${bucket}" --key f --body "${TEST_TMP}/s3c-v"
  assert_aws_ok || return 1
  vid="$(printf '%s' "${AWS_OUT}" | jq -r '.VersionId // empty')"
  [ -n "${vid}" ] && [ "${vid}" != "null" ] || { echo "put-object returned no VersionId"; return 1; }
  until="$(utc_after 24 '%Y-%m-%dT%H:%M:%SZ')" || return 1
  aws_run s3api put-object-retention --bucket "${bucket}" --key f --version-id "${vid}" \
    --retention "{\"Mode\":\"COMPLIANCE\",\"RetainUntilDate\":\"${until}\"}"
  assert_aws_ok || return 1
  assert_object_lock_protects_version "${bucket}" f "${vid}" "${TEST_TMP}/s3c-v" || return 1
  # Simple delete without --version-id only creates a delete marker (allowed).
  aws_run s3api delete-object --bucket "${bucket}" --key f
  assert_aws_ok || return 1
  marker="$(printf '%s' "${AWS_OUT}" | jq -r '.VersionId // empty')"
  [ -n "${marker}" ] && [ "${marker}" != "null" ] || { echo "simple delete returned no delete-marker version"; return 1; }
  aws_run s3api list-object-versions --bucket "${bucket}" --prefix f
  printf '%s' "${AWS_OUT}" | jq -e --arg v "${vid}" \
    '[.Versions[]? | select(.VersionId == $v and .Size > 0)] | length > 0' >/dev/null \
    || { echo "protected version missing after simple delete"; return 1; }
  # Direct delete of the protected version is denied and cannot be bypassed.
  aws_run s3api delete-object --bucket "${bucket}" --key f --version-id "${vid}"
  assert_aws_fails_with "AccessDenied" || return 1
  aws_run s3api delete-object --bucket "${bucket}" --key f --version-id "${vid}" --bypass-governance-retention
  assert_aws_fails_with "AccessDenied" || return 1
  aws_run s3api get-object --bucket "${bucket}" --key f --version-id "${vid}" "${TEST_TMP}/s3c-got"
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/s3c-got" "${TEST_TMP}/s3c-v" \
    || { echo "COMPLIANCE version bytes changed after denied delete"; return 1; }
  # The overwrite version and delete marker are not under COMPLIANCE.
  worm_delete_version "${bucket}" f "${WORM_OVERWRITE_VID}" || return 1
  worm_delete_version "${bucket}" f "${marker}" || return 1
  # The COMPLIANCE version cannot be removed before ${until}. Leave the bucket.
  rm_bucket "${bucket}"
}

test_s3c605() {
  local bucket="s3c605-lk-${RANDOM}-$$" vid marker
  aws_run s3api create-bucket --bucket "${bucket}" --object-lock-enabled-for-bucket
  assert_aws_ok || return 1
  make_test_file "${TEST_TMP}/s3c-v" 512
  aws_run s3api put-object --bucket "${bucket}" --key f --body "${TEST_TMP}/s3c-v"
  assert_aws_ok || return 1
  vid="$(printf '%s' "${AWS_OUT}" | jq -r '.VersionId // empty')"
  [ -n "${vid}" ] && [ "${vid}" != "null" ] || { echo "put-object returned no VersionId"; return 1; }
  aws_run s3api put-object-legal-hold --bucket "${bucket}" --key f --version-id "${vid}" --legal-hold Status=ON
  assert_aws_ok || return 1
  assert_object_lock_protects_version "${bucket}" f "${vid}" "${TEST_TMP}/s3c-v" || return 1
  # Simple delete without --version-id only creates a delete marker (allowed).
  aws_run s3api delete-object --bucket "${bucket}" --key f
  assert_aws_ok || return 1
  marker="$(printf '%s' "${AWS_OUT}" | jq -r '.VersionId // empty')"
  [ -n "${marker}" ] && [ "${marker}" != "null" ] || { echo "simple delete returned no delete-marker version"; return 1; }
  aws_run s3api list-object-versions --bucket "${bucket}" --prefix f
  printf '%s' "${AWS_OUT}" | jq -e --arg v "${vid}" \
    '[.Versions[]? | select(.VersionId == $v and .Size > 0)] | length > 0' >/dev/null \
    || { echo "protected version missing after simple delete"; return 1; }
  aws_run s3api delete-object --bucket "${bucket}" --key f --version-id "${vid}"
  assert_aws_fails_with "AccessDenied" || return 1
  aws_run s3api get-object-legal-hold --bucket "${bucket}" --key f --version-id "${vid}"
  printf '%s' "${AWS_OUT}" | jq -e '.LegalHold.Status == "ON"' >/dev/null || { echo "legal hold not ON: ${AWS_OUT}"; return 1; }
  aws_run s3api put-object-legal-hold --bucket "${bucket}" --key f --version-id "${vid}" --legal-hold Status=OFF
  assert_aws_ok || return 1
  worm_delete_version "${bucket}" f "${vid}" || return 1
  worm_delete_version "${bucket}" f "${WORM_OVERWRITE_VID}" || return 1
  worm_delete_version "${bucket}" f "${marker}" || return 1
  worm_delete_bucket "${bucket}"
}

test_s3c606() {
  new_bucket "s3c606-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-v 512
  aws_run s3api put-object --bucket "s3c606-b1" --key f --body ${TEST_TMP}/s3c-v
  aws_run s3api put-object-retention --bucket "s3c606-b1" --key f \
    --retention '{"Mode":"GOVERNANCE","RetainUntilDate":"2099-01-01T00:00:00Z"}'
  assert_aws_fails_with "InvalidRequest" || return 1
  rm_bucket "s3c606-b1"
}

# ---------- 7. Tags & lifecycle ----------

test_s3c701() {
  new_bucket "s3c701-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-v 512
  aws_run s3api put-object --bucket "s3c701-b1" --key f --body ${TEST_TMP}/s3c-v
  aws_run s3api put-object-tagging --bucket "s3c701-b1" --key f --tagging 'TagSet=[{Key=k1,Value=v1}]'
  assert_aws_ok || return 1
  aws_run s3api get-object-tagging --bucket "s3c701-b1" --key f
  printf '%s' "${AWS_OUT}" | jq -e '.TagSet[0] == {"Key":"k1","Value":"v1"}' >/dev/null || { echo "tag mismatch: ${AWS_OUT}"; return 1; }
  aws_run s3api delete-object-tagging --bucket "s3c701-b1" --key f
  assert_aws_ok || return 1
  aws_run s3api get-object-tagging --bucket "s3c701-b1" --key f
  printf '%s' "${AWS_OUT}" | jq -e '.TagSet | length == 0' >/dev/null || { echo "tags not cleared: ${AWS_OUT}"; return 1; }
  rm_bucket "s3c701-b1"
}

test_s3c702() {
  new_bucket "s3c702-b1" || return 1
  aws_run s3api put-bucket-tagging --bucket "s3c702-b1" --tagging 'TagSet=[{Key=team,Value=qa}]'
  assert_aws_ok || return 1
  aws_run s3api get-bucket-tagging --bucket "s3c702-b1"
  printf '%s' "${AWS_OUT}" | jq -e '.TagSet[0] == {"Key":"team","Value":"qa"}' >/dev/null || { echo "bucket tag mismatch: ${AWS_OUT}"; return 1; }
  aws_run s3api delete-bucket-tagging --bucket "s3c702-b1"
  assert_aws_ok || return 1
  aws_run s3api get-bucket-tagging --bucket "s3c702-b1"
  assert_aws_fails_with "NoSuchTagSet" || return 1
  rm_bucket "s3c702-b1"
}

test_s3c703() {
  new_bucket "s3c703-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-v 512
  aws_run s3api put-object --bucket "s3c703-b1" --key f --body ${TEST_TMP}/s3c-v --tagging "k=v"
  assert_aws_ok || return 1
  aws_run s3api get-object-tagging --bucket "s3c703-b1" --key f
  printf '%s' "${AWS_OUT}" | jq -e '.TagSet[0] == {"Key":"k","Value":"v"}' >/dev/null || { echo "upload tagging mismatch: ${AWS_OUT}"; return 1; }
  aws_run s3api get-object --bucket "s3c703-b1" --key f "${TEST_TMP}/s3c-got"
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e '.TagCount == 1' >/dev/null || { echo "GetObject TagCount != 1: ${AWS_OUT}"; return 1; }
  aws_run s3api head-object --bucket "s3c703-b1" --key f
  assert_aws_ok || return 1
  if printf '%s' "${AWS_OUT}" | jq -e 'has("TagCount")' >/dev/null 2>&1; then
    printf '%s' "${AWS_OUT}" | jq -e '.TagCount == 1' >/dev/null \
      || { echo "HeadObject TagCount != 1: ${AWS_OUT}"; return 1; }
  else
    # Older botocore (<1.38 / awscli <2.27) omits HeadObjectOutput.TagCount from JSON; verify raw header.
    local code
    code="$(s3_signed_curl HEAD "/s3c703-b1/f")"
    [ "${code}" = "200" ] || { echo "HEAD /s3c703-b1/f returned ${code}"; return 1; }
    grep -qiE '^x-amz-tagging-count:[[:space:]]*1[[:space:]]*$' "${TEST_TMP}/curl.out.hdr" \
      || { echo "HEAD missing x-amz-tagging-count: 1: $(cat "${TEST_TMP}/curl.out.hdr")"; return 1; }
  fi
  rm_bucket "s3c703-b1"
}

test_s3c704() {
  new_bucket "s3c704-b1" || return 1
  aws_run s3api put-bucket-lifecycle-configuration --bucket "s3c704-b1" \
    --lifecycle-configuration '{"Rules":[{"ID":"expire1","Status":"Enabled","Filter":{"Prefix":"logs/"},"Expiration":{"Days":30}}]}'
  assert_aws_ok || return 1
  aws_run s3api get-bucket-lifecycle-configuration --bucket "s3c704-b1"
  printf '%s' "${AWS_OUT}" | jq -e '.Rules[0].ID == "expire1" and .Rules[0].Expiration.Days == 30' >/dev/null \
    || { echo "lifecycle rule mismatch: ${AWS_OUT}"; return 1; }
  aws_run s3api delete-bucket-lifecycle --bucket "s3c704-b1"
  assert_aws_ok || return 1
  aws_run s3api get-bucket-lifecycle-configuration --bucket "s3c704-b1"
  assert_aws_fails_with "NoSuchLifecycleConfiguration" || return 1
  rm_bucket "s3c704-b1"
}

# Verify versioned GetObject/HeadObject TagCount parity across cluster restart
# and ensure x-amz-tagging-count is gated on s3:GetObjectVersionTagging rather
# than s3:GetObjectVersion alone (rustfs#9892).
test_s3c705() {
  local bucket="s3c705-b1" v1="" v2="" code=""
  local hdr_no_tag="${TEST_TMP}/s3c705-no-tag.hdr" hdr_with_tag="${TEST_TMP}/s3c705-with-tag.hdr"
  new_bucket "${bucket}" || return 1
  aws_run s3api put-bucket-versioning --bucket "${bucket}" --versioning-configuration Status=Enabled
  assert_aws_ok || { rm_bucket "${bucket}"; return 1; }
  printf 'version-one-tagged-payload\n' > "${TEST_TMP}/s3c705-v1"
  printf 'version-two-tagged-payload\n' > "${TEST_TMP}/s3c705-v2"
  aws_run s3api put-object --bucket "${bucket}" --key f --body "${TEST_TMP}/s3c705-v1" --tagging "k1=v1&k2=v2"
  assert_aws_ok || { rm_bucket "${bucket}"; return 1; }
  v1="$(printf '%s' "${AWS_OUT}" | jq -er '.VersionId // empty')" \
    || { echo "v1 missing VersionId: ${AWS_OUT}"; rm_bucket "${bucket}"; return 1; }
  aws_run s3api put-object --bucket "${bucket}" --key f --body "${TEST_TMP}/s3c705-v2" --tagging "k1=v2"
  assert_aws_ok || { rm_bucket "${bucket}"; return 1; }
  v2="$(printf '%s' "${AWS_OUT}" | jq -er '.VersionId // empty')" \
    || { echo "v2 missing VersionId: ${AWS_OUT}"; rm_bucket "${bucket}"; return 1; }

  _s3c705_verify_phase() {
    local phase="$1"
    aws_run s3api get-object --bucket "${bucket}" --key f --version-id "${v1}" "${TEST_TMP}/s3c705-got-v1"
    assert_aws_ok || return 1
    printf '%s' "${AWS_OUT}" | jq -e '.TagCount == 2' >/dev/null \
      || { echo "${phase}: GetObject v1 TagCount != 2: ${AWS_OUT}"; return 1; }
    cmp -s "${TEST_TMP}/s3c705-v1" "${TEST_TMP}/s3c705-got-v1" \
      || { echo "${phase}: GetObject v1 payload mismatch"; return 1; }

    aws_run s3api head-object --bucket "${bucket}" --key f --version-id "${v1}"
    assert_aws_ok || return 1
    printf '%s' "${AWS_OUT}" | jq -e '.TagCount == 2' >/dev/null \
      || { echo "${phase}: HeadObject v1 TagCount != 2: ${AWS_OUT}"; return 1; }

    aws_run s3api get-object --bucket "${bucket}" --key f --version-id "${v2}" "${TEST_TMP}/s3c705-got-v2"
    assert_aws_ok || return 1
    printf '%s' "${AWS_OUT}" | jq -e '.TagCount == 1' >/dev/null \
      || { echo "${phase}: GetObject v2 TagCount != 1: ${AWS_OUT}"; return 1; }
    cmp -s "${TEST_TMP}/s3c705-v2" "${TEST_TMP}/s3c705-got-v2" \
      || { echo "${phase}: GetObject v2 payload mismatch"; return 1; }

    aws_run s3api head-object --bucket "${bucket}" --key f --version-id "${v2}"
    assert_aws_ok || return 1
    printf '%s' "${AWS_OUT}" | jq -e '.TagCount == 1' >/dev/null \
      || { echo "${phase}: HeadObject v2 TagCount != 1: ${AWS_OUT}"; return 1; }

    aws_run s3api get-object-tagging --bucket "${bucket}" --key f --version-id "${v1}"
    assert_aws_ok || return 1
    printf '%s' "${AWS_OUT}" | jq -e '(.TagSet | sort_by(.Key)) == [{"Key":"k1","Value":"v1"},{"Key":"k2","Value":"v2"}]' >/dev/null \
      || { echo "${phase}: GetObjectTagging v1 mismatch: ${AWS_OUT}"; return 1; }

    # Grant only s3:GetObjectVersion (no s3:GetObjectVersionTagging): GET must
    # succeed and MUST omit x-amz-tagging-count.
    aws_run s3api put-bucket-policy --bucket "${bucket}" \
      --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:GetObjectVersion\",\"Resource\":\"arn:aws:s3:::${bucket}/*\"}]}"
    assert_aws_ok || return 1
    : > "${hdr_no_tag}"
    code="$(curl -sS --noproxy '*' -D "${hdr_no_tag}" -o "${TEST_TMP}/s3c705-anon-v1" -w '%{http_code}' \
      "${ENDPOINT}/${bucket}/f?versionId=${v1}")"
    [ "${code}" = "200" ] || { echo "${phase}: GetObjectVersion-only GET returned ${code}"; return 1; }
    if grep -qiE '^x-amz-tagging-count:' "${hdr_no_tag}"; then
      echo "${phase}: x-amz-tagging-count leaked without s3:GetObjectVersionTagging: $(cat "${hdr_no_tag}")"
      return 1
    fi

    # Grant both s3:GetObjectVersion and s3:GetObjectVersionTagging: GET must
    # include x-amz-tagging-count: 2.
    aws_run s3api put-bucket-policy --bucket "${bucket}" \
      --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":[\"s3:GetObjectVersion\",\"s3:GetObjectVersionTagging\"],\"Resource\":\"arn:aws:s3:::${bucket}/*\"}]}"
    assert_aws_ok || return 1
    : > "${hdr_with_tag}"
    code="$(curl -sS --noproxy '*' -D "${hdr_with_tag}" -o "${TEST_TMP}/s3c705-anon-v1-tagged" -w '%{http_code}' \
      "${ENDPOINT}/${bucket}/f?versionId=${v1}")"
    [ "${code}" = "200" ] || { echo "${phase}: GetObjectVersion+Tagging GET returned ${code}"; return 1; }
    grep -qiE '^x-amz-tagging-count:[[:space:]]*2[[:space:]]*$' "${hdr_with_tag}" \
      || { echo "${phase}: missing x-amz-tagging-count: 2 with GetObjectVersionTagging: $(cat "${hdr_with_tag}")"; return 1; }
  }

  _s3c705_verify_phase "pre-restart" || { rm_bucket "${bucket}"; return 1; }
  restart_topology_nodes || { rm_bucket "${bucket}"; return 1; }
  _s3c705_verify_phase "post-restart" || { rm_bucket "${bucket}"; return 1; }
  rm_bucket "${bucket}"
}

# ---------- 8. Access control ----------

test_s3c801() {
  new_bucket "s3c801-b1" || return 1
  aws_run s3api put-bucket-policy --bucket "s3c801-b1" \
    --policy '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::s3c801-b1/*"}]}'
  assert_aws_ok || return 1
  aws_run s3api get-bucket-policy --bucket "s3c801-b1"
  printf '%s' "${AWS_OUT}" | jq -e '.Policy | contains("s3c801-b1/*")' >/dev/null || { echo "policy mismatch: ${AWS_OUT}"; return 1; }
  aws_run s3api delete-bucket-policy --bucket "s3c801-b1"
  assert_aws_ok || return 1
  aws_run s3api get-bucket-policy --bucket "s3c801-b1"
  assert_aws_fails_with "NoSuchBucketPolicy" || return 1
  rm_bucket "s3c801-b1"
}

test_s3c802() {
  new_bucket "s3c802-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-v 512
  aws_run s3api put-object --bucket "s3c802-b1" --key "pub/f" --body ${TEST_TMP}/s3c-v
  aws_run s3api put-object --bucket "s3c802-b1" --key "priv/f" --body ${TEST_TMP}/s3c-v
  aws_run s3api put-bucket-policy --bucket "s3c802-b1" \
    --policy '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::s3c802-b1/pub/*"}]}'
  assert_aws_ok || return 1
  local code
  code="$(curl -s -o /dev/null -w '%{http_code}' "${ENDPOINT}/s3c802-b1/pub/f")"
  [ "${code}" = "200" ] || { echo "anonymous public GET returned ${code}"; return 1; }
  code="$(curl -s -o /dev/null -w '%{http_code}' "${ENDPOINT}/s3c802-b1/priv/f")"
  [ "${code}" = "403" ] || { echo "anonymous private GET returned ${code}"; return 1; }
  rm_bucket "s3c802-b1"
}

test_s3c803() (
  new_bucket "s3c803-b1" || exit 1
  trap 'rm_bucket "s3c803-b1"' EXIT

  expect_no_policy_status() {
    local status
    status="$(s3_signed_curl GET "/s3c803-b1?policyStatus")" || return 1
    if [ "${status}" != 404 ] || ! grep -Fq '<Code>NoSuchBucketPolicy</Code>' "${TEST_TMP}/curl.out"; then
      echo "expected 404 NoSuchBucketPolicy for policy status, got HTTP ${status}"
      return 1
    fi
  }

  expect_no_policy_status || exit 1
  aws_run s3api put-bucket-policy --bucket "s3c803-b1" \
    --policy '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::s3c803-b1/*"}]}'
  assert_aws_ok || exit 1
  aws_run s3api get-bucket-policy-status --bucket "s3c803-b1"
  assert_aws_ok || exit 1
  printf '%s' "${AWS_OUT}" | jq -e '.PolicyStatus.IsPublic == false' >/dev/null \
    || { echo "private bucket policy should report IsPublic=false: ${AWS_OUT}"; exit 1; }

  aws_run s3api put-bucket-policy --bucket "s3c803-b1" \
    --policy '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::s3c803-b1/*"}]}'
  assert_aws_ok || exit 1
  aws_run s3api get-bucket-policy-status --bucket "s3c803-b1"
  assert_aws_ok || exit 1
  printf '%s' "${AWS_OUT}" | jq -e '.PolicyStatus.IsPublic == true' >/dev/null \
    || { echo "public bucket policy should report IsPublic=true: ${AWS_OUT}"; exit 1; }

  aws_run s3api delete-bucket-policy --bucket "s3c803-b1"
  assert_aws_ok || exit 1
  expect_no_policy_status || exit 1
)

test_s3c804() {
  new_bucket "s3c804-b1" || return 1
  aws_run s3api put-public-access-block --bucket "s3c804-b1" \
    --public-access-block-configuration BlockPublicPolicy=true,RestrictPublicBuckets=true
  assert_aws_ok || return 1
  aws_run s3api put-bucket-policy --bucket "s3c804-b1" \
    --policy '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::s3c804-b1/*"}]}'
  assert_aws_fails_with "AccessDenied|MalformedPolicy" || return 1
  aws_run s3api get-public-access-block --bucket "s3c804-b1"
  printf '%s' "${AWS_OUT}" | jq -e '.PublicAccessBlockConfiguration.BlockPublicPolicy == true' >/dev/null \
    || { echo "public access block mismatch: ${AWS_OUT}"; return 1; }
  aws_run s3api delete-public-access-block --bucket "s3c804-b1"
  assert_aws_ok || return 1
  rm_bucket "s3c804-b1"
}

assert_owner_full_control_acl() {
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e '
    .Owner.ID as $owner |
    ($owner | type == "string" and length > 0) and
    (.Grants | length == 1) and
    (.Grants[0] | .Permission == "FULL_CONTROL" and
      .Grantee.Type == "CanonicalUser" and .Grantee.ID == $owner)
  ' >/dev/null || { echo "ACL grant does not identify its owner: ${AWS_OUT}"; return 1; }
}

test_s3c805() {
  new_bucket "s3c805-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-v 512
  aws_run s3api put-object --bucket "s3c805-b1" --key f --body ${TEST_TMP}/s3c-v --acl private
  assert_aws_ok || return 1
  aws_run s3api get-bucket-acl --bucket "s3c805-b1"
  assert_owner_full_control_acl || return 1
  aws_run s3api get-object-acl --bucket "s3c805-b1" --key f
  assert_owner_full_control_acl || return 1
  aws_run s3api delete-object --bucket "s3c805-b1" --key f
  assert_aws_ok || return 1
  rm_bucket "s3c805-b1"
}

# ---------- 9. Encryption ----------

test_s3c901() {
  new_bucket "s3c901-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-v 1048576
  aws_run s3api put-object --bucket "s3c901-b1" --key f --body ${TEST_TMP}/s3c-v --server-side-encryption AES256
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e '.ServerSideEncryption == "AES256"' >/dev/null \
    || { echo "SSE-S3 header missing: ${AWS_OUT}"; return 1; }
  aws_run s3api get-object --bucket "s3c901-b1" --key f ${TEST_TMP}/s3c-dl
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/s3c-dl" "${TEST_TMP}/s3c-v" || { echo "SSE-S3 download MD5 mismatch"; return 1; }
  rm_bucket "s3c901-b1"
}

test_s3c902() {
  new_bucket "s3c902-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-v 1048576
  local key
  key="0123456789abcdef0123456789abcdef"
  aws_run s3api put-object --bucket "s3c902-b1" --key f --body ${TEST_TMP}/s3c-v \
    --sse-customer-algorithm AES256 --sse-customer-key "${key}"
  if [ "${AWS_CODE}" -ne 0 ]; then
    if printf '%s' "${AWS_OUT}" | grep -qi "must be 32 bytes"; then
      echo "server rejected the AWS CLI generated SSE-C key headers"
    else
      echo "SSE-C put failed: ${AWS_OUT}"
    fi
    return 1
  fi
  # correct key read
  aws_run s3api get-object --bucket "s3c902-b1" --key f ${TEST_TMP}/s3c-dl \
    --sse-customer-algorithm AES256 --sse-customer-key "${key}"
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/s3c-dl" "${TEST_TMP}/s3c-v" || { echo "SSE-C download MD5 mismatch"; return 1; }
  # missing key -> 400/403
  aws_run s3api get-object --bucket "s3c902-b1" --key f ${TEST_TMP}/s3c-dl2
  assert_aws_fails_with "400|403|InvalidRequest|AccessDenied" || return 1
  rm_bucket "s3c902-b1"
}

test_s3c903() {
  new_bucket "s3c903-b1" || return 1
  aws_run s3api put-bucket-encryption --bucket "s3c903-b1" \
    --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
  assert_aws_ok || return 1
  make_test_file ${TEST_TMP}/s3c-v 512
  aws_run s3api put-object --bucket "s3c903-b1" --key f --body ${TEST_TMP}/s3c-v
  assert_aws_ok || return 1
  aws_run s3api head-object --bucket "s3c903-b1" --key f
  printf '%s' "${AWS_OUT}" | jq -e '.ServerSideEncryption == "AES256"' >/dev/null \
    || { echo "bucket default encryption not applied: ${AWS_OUT}"; return 1; }
  aws_run s3api get-bucket-encryption --bucket "s3c903-b1"
  assert_aws_ok || return 1
  aws_run s3api delete-bucket-encryption --bucket "s3c903-b1"
  assert_aws_ok || return 1
  rm_bucket "s3c903-b1"
}

test_s3c904() {
  new_bucket "s3c904-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-v 1048576
  aws_run s3api put-object --bucket "s3c904-b1" --key src --body ${TEST_TMP}/s3c-v --server-side-encryption AES256
  assert_aws_ok || return 1
  aws_run s3api copy-object --bucket "s3c904-b1" --key dst --copy-source "s3c904-b1/src" --server-side-encryption AES256
  assert_aws_ok || return 1
  aws_run s3api get-object --bucket "s3c904-b1" --key dst ${TEST_TMP}/s3c-dl
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/s3c-dl" "${TEST_TMP}/s3c-v" || { echo "encrypted copy MD5 mismatch"; return 1; }
  # multipart with SSE-S3
  make_test_file ${TEST_TMP}/s3c-mp 15728640
  aws_run s3api create-multipart-upload --bucket "s3c904-b1" --key mp --server-side-encryption AES256
  local upload_id etag1 etag2 etag3
  upload_id="$(printf '%s' "${AWS_OUT}" | jq -r '.UploadId')"
  head -c 5242880 ${TEST_TMP}/s3c-mp > ${TEST_TMP}/s3c-p1
  head -c 10485760 ${TEST_TMP}/s3c-mp | tail -c 5242880 > ${TEST_TMP}/s3c-p2
  tail -c 5242880 ${TEST_TMP}/s3c-mp > ${TEST_TMP}/s3c-p3
  aws_run s3api upload-part --bucket "s3c904-b1" --key mp --upload-id "${upload_id}" --part-number 1 --body ${TEST_TMP}/s3c-p1
  etag1="$(printf '%s' "${AWS_OUT}" | jq -r '.ETag')"
  aws_run s3api upload-part --bucket "s3c904-b1" --key mp --upload-id "${upload_id}" --part-number 2 --body ${TEST_TMP}/s3c-p2
  etag2="$(printf '%s' "${AWS_OUT}" | jq -r '.ETag')"
  aws_run s3api upload-part --bucket "s3c904-b1" --key mp --upload-id "${upload_id}" --part-number 3 --body ${TEST_TMP}/s3c-p3
  etag3="$(printf '%s' "${AWS_OUT}" | jq -r '.ETag')"
  aws_run s3api complete-multipart-upload --bucket "s3c904-b1" --key mp --upload-id "${upload_id}" \
    --multipart-upload "{\"Parts\":[{\"ETag\":${etag1},\"PartNumber\":1},{\"ETag\":${etag2},\"PartNumber\":2},{\"ETag\":${etag3},\"PartNumber\":3}]}"
  assert_aws_ok || return 1
  aws_run s3api get-object --bucket "s3c904-b1" --key mp ${TEST_TMP}/s3c-dl
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/s3c-dl" "${TEST_TMP}/s3c-mp" || { echo "encrypted multipart MD5 mismatch"; return 1; }
  rm_bucket "s3c904-b1"
}

# ---------- 9b. Encryption supplements (ENC-*) ----------

# AWS CLI blob parameters take the raw 32-byte SSE-C key and base64-encode it.
ssec_key_a() { printf '0123456789abcdef0123456789abcdef'; }
ssec_key_b() { printf 'fedcba9876543210fedcba9876543210'; }

test_enc101() {
  new_bucket "enc101-b1" || return 1
  local size i
  for size in 0 1 5242880; do
    make_test_file "${TEST_TMP}/enc101-v" "${size}"
    aws_run s3api put-object --bucket "enc101-b1" --key "f-${size}" --body "${TEST_TMP}/enc101-v" \
      --server-side-encryption AES256
    assert_aws_ok || { echo "SSE-S3 put size=${size} failed: ${AWS_OUT}"; return 1; }
    aws_run s3api get-object --bucket "enc101-b1" --key "f-${size}" "${TEST_TMP}/enc101-dl"
    assert_aws_ok || return 1
    cmp -s "${TEST_TMP}/enc101-dl" "${TEST_TMP}/enc101-v" \
      || { echo "SSE-S3 size=${size} payload mismatch"; return 1; }
  done
  rm_bucket "enc101-b1"
}

test_enc106() {
  new_bucket "enc106-b1" || return 1
  make_test_file "${TEST_TMP}/enc106-v" 1048576
  local key_a key_b
  key_a="$(ssec_key_a)"
  key_b="$(ssec_key_b)"
  aws_run s3api put-object --bucket "enc106-b1" --key f --body "${TEST_TMP}/enc106-v" \
    --sse-customer-algorithm AES256 --sse-customer-key "${key_a}"
  assert_aws_ok || return 1
  # wrong key on read -> reject before any plaintext is emitted
  aws_run s3api get-object --bucket "enc106-b1" --key f "${TEST_TMP}/enc106-dl" \
    --sse-customer-algorithm AES256 --sse-customer-key "${key_b}"
  assert_aws_fails_with "400|403|InvalidRequest|AccessDenied" || return 1
  [ ! -s "${TEST_TMP}/enc106-dl" ] || { echo "wrong SSE-C key returned a non-empty body"; return 1; }
  # non-32-byte key on write -> 400
  local short_key
  short_key="0123456789abcdef"
  aws_run s3api put-object --bucket "enc106-b1" --key short --body "${TEST_TMP}/enc106-v" \
    --sse-customer-algorithm AES256 --sse-customer-key "${short_key}"
  assert_aws_fails_with "400|InvalidArgument|InvalidKey|InvalidRequest" || return 1
  rm_bucket "enc106-b1"
}

test_enc107() {
  new_bucket "enc107-b1" || return 1
  make_test_file "${TEST_TMP}/enc107-v" 1048576
  local key_a
  key_a="$(ssec_key_a)"
  aws_run s3api put-object --bucket "enc107-b1" --key f --body "${TEST_TMP}/enc107-v" \
    --sse-customer-algorithm AES256 --sse-customer-key "${key_a}"
  assert_aws_ok || return 1
  # first byte, mid range, cross-frame boundary (DARE frame ~64KiB), suffix
  local spec start count
  for spec in "0-0" "100-199" "65535-65536" "1048575-1048575" "-100"; do
    aws_run s3api get-object --bucket "enc107-b1" --key f "${TEST_TMP}/enc107-dl" --range "bytes=${spec}" \
      --sse-customer-algorithm AES256 --sse-customer-key "${key_a}"
    assert_aws_ok || { echo "SSE-C range ${spec} failed: ${AWS_OUT}"; return 1; }
    if [ "${spec}" = "-100" ]; then
      start=1048476; count=100
    else
      start="${spec%-*}"; count=$(( ${spec#*-} - start + 1 ))
    fi
    dd if="${TEST_TMP}/enc107-v" of="${TEST_TMP}/enc107-slice" bs=1 skip="${start}" count="${count}" 2>/dev/null
    cmp -s "${TEST_TMP}/enc107-dl" "${TEST_TMP}/enc107-slice" \
      || { echo "SSE-C range ${spec} mismatch"; return 1; }
  done
  # out-of-range -> 416
  aws_run s3api get-object --bucket "enc107-b1" --key f "${TEST_TMP}/enc107-dl" --range "bytes=1048576-1048577" \
    --sse-customer-algorithm AES256 --sse-customer-key "${key_a}"
  assert_aws_fails_with "416|InvalidRange" || return 1
  rm_bucket "enc107-b1"
}

test_enc108() {
  new_bucket "enc108-b1" || return 1
  make_test_file "${TEST_TMP}/enc108-mp" 15728640
  local key_a upload_id etag1 etag2 etag3
  key_a="$(ssec_key_a)"
  aws_run s3api create-multipart-upload --bucket "enc108-b1" --key mp \
    --sse-customer-algorithm AES256 --sse-customer-key "${key_a}"
  assert_aws_ok || return 1
  upload_id="$(printf '%s' "${AWS_OUT}" | jq -r '.UploadId')"
  head -c 5242880 "${TEST_TMP}/enc108-mp" > "${TEST_TMP}/enc108-p1"
  head -c 10485760 "${TEST_TMP}/enc108-mp" | tail -c 5242880 > "${TEST_TMP}/enc108-p2"
  tail -c 5242880 "${TEST_TMP}/enc108-mp" > "${TEST_TMP}/enc108-p3"
  aws_run s3api upload-part --bucket "enc108-b1" --key mp --upload-id "${upload_id}" --part-number 1 \
    --body "${TEST_TMP}/enc108-p1" --sse-customer-algorithm AES256 --sse-customer-key "${key_a}"
  assert_aws_ok || return 1; etag1="$(printf '%s' "${AWS_OUT}" | jq -r '.ETag')"
  aws_run s3api upload-part --bucket "enc108-b1" --key mp --upload-id "${upload_id}" --part-number 2 \
    --body "${TEST_TMP}/enc108-p2" --sse-customer-algorithm AES256 --sse-customer-key "${key_a}"
  assert_aws_ok || return 1; etag2="$(printf '%s' "${AWS_OUT}" | jq -r '.ETag')"
  aws_run s3api upload-part --bucket "enc108-b1" --key mp --upload-id "${upload_id}" --part-number 3 \
    --body "${TEST_TMP}/enc108-p3" --sse-customer-algorithm AES256 --sse-customer-key "${key_a}"
  assert_aws_ok || return 1; etag3="$(printf '%s' "${AWS_OUT}" | jq -r '.ETag')"
  aws_run s3api complete-multipart-upload --bucket "enc108-b1" --key mp --upload-id "${upload_id}" \
    --multipart-upload "{\"Parts\":[{\"ETag\":${etag1},\"PartNumber\":1},{\"ETag\":${etag2},\"PartNumber\":2},{\"ETag\":${etag3},\"PartNumber\":3}]}"
  assert_aws_ok || return 1
  aws_run s3api get-object --bucket "enc108-b1" --key mp "${TEST_TMP}/enc108-dl" \
    --sse-customer-algorithm AES256 --sse-customer-key "${key_a}"
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/enc108-dl" "${TEST_TMP}/enc108-mp" \
    || { echo "SSE-C multipart MD5 mismatch"; return 1; }
  rm_bucket "enc108-b1"
}

test_enc111() {
  new_bucket "enc111-b1" || return 1
  make_test_file "${TEST_TMP}/enc111-v" 1024
  aws_run s3api put-object --bucket "enc111-b1" --key f --body "${TEST_TMP}/enc111-v" \
    --server-side-encryption AES256 --checksum-algorithm CRC32
  assert_aws_ok || return 1
  aws_run s3api head-object --bucket "enc111-b1" --key f --checksum-mode ENABLED
  printf '%s' "${AWS_OUT}" | jq -e '.ChecksumCRC32 != null and .ServerSideEncryption == "AES256"' >/dev/null \
    || { echo "SSE-S3 checksum echo missing: ${AWS_OUT}"; return 1; }
  # bad Content-MD5 with SSE-S3 -> BadDigest, object not stored
  aws_run s3api put-object --bucket "enc111-b1" --key bad --body "${TEST_TMP}/enc111-v" \
    --server-side-encryption AES256 --content-md5 "AAAAAAAAAAAAAAAAAAAAAA=="
  if [ "${AWS_CODE}" -eq 0 ]; then
    echo "note: server accepted bad Content-MD5 with SSE-S3 (expected BadDigest)"
    return 1
  fi
  assert_aws_fails_with "BadDigest|InvalidDigest" || return 1
  aws_run s3api head-object --bucket "enc111-b1" --key bad
  assert_aws_fails_with "404" || { echo "object stored despite bad Content-MD5"; return 1; }
  rm_bucket "enc111-b1"
}

test_enc114() {
  new_bucket "enc114-b1" || return 1
  make_test_file "${TEST_TMP}/enc114-v" 1048576
  aws_run s3api put-object --bucket "enc114-b1" --key f --body "${TEST_TMP}/enc114-v" \
    --server-side-encryption AES256
  assert_aws_ok || return 1
  local url
  url="$(aws --endpoint-url "${ENDPOINT}" --region "${REGION}" s3 presign "s3://enc114-b1/f" --expires-in 60 2>/dev/null)"
  [ -n "${url}" ] || { echo "presign produced no URL"; return 1; }
  curl -fsS --max-time 30 -o "${TEST_TMP}/enc114-dl" "${url}" || { echo "presigned GET failed"; return 1; }
  cmp -s "${TEST_TMP}/enc114-dl" "${TEST_TMP}/enc114-v" \
    || { echo "presigned SSE-S3 GET MD5 mismatch"; return 1; }
  # expired URL -> 403
  url="$(aws --endpoint-url "${ENDPOINT}" --region "${REGION}" s3 presign "s3://enc114-b1/f" --expires-in 1 2>/dev/null)"
  sleep 2
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "${url}")"
  [ "${code}" = "403" ] || { echo "expired presigned GET returned ${code}"; return 1; }
  rm_bucket "enc114-b1"
}

test_enc117() {
  new_bucket "enc117-b1" || return 1
  mkdir -p "${TEST_TMP}/enc117-src"
  printf 'snowball-encrypted-payload\n' > "${TEST_TMP}/enc117-src/f.txt"
  tar -cf "${TEST_TMP}/enc117.tar" -C "${TEST_TMP}/enc117-src" f.txt
  # SSE-S3 extract
  aws_run s3api put-object --bucket "enc117-b1" --key "fixture.tar" --body "${TEST_TMP}/enc117.tar" \
    --metadata '{"snowball-auto-extract":"true"}' --server-side-encryption AES256
  assert_aws_ok || { echo "SSE-S3 extract put failed: ${AWS_OUT}"; return 1; }
  aws_run s3api head-object --bucket "enc117-b1" --key f.txt
  printf '%s' "${AWS_OUT}" | jq -e '.ServerSideEncryption == "AES256"' >/dev/null \
    || { echo "extracted entry not SSE-S3 encrypted: ${AWS_OUT}"; return 1; }
  aws_run s3api get-object --bucket "enc117-b1" --key f.txt "${TEST_TMP}/enc117-dl"
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/enc117-dl" "${TEST_TMP}/enc117-src/f.txt" || { echo "SSE-S3 extract content mismatch"; return 1; }
  rm_bucket "enc117-b1"

  # SSE-C extract
  new_bucket "enc117-b2" || return 1
  local key_a
  key_a="$(ssec_key_a)"
  aws_run s3api put-object --bucket "enc117-b2" --key "fixture.tar" --body "${TEST_TMP}/enc117.tar" \
    --metadata '{"snowball-auto-extract":"true"}' \
    --sse-customer-algorithm AES256 --sse-customer-key "${key_a}"
  assert_aws_ok || { echo "SSE-C extract put failed: ${AWS_OUT}"; return 1; }
  aws_run s3api get-object --bucket "enc117-b2" --key f.txt "${TEST_TMP}/enc117-dl" \
    --sse-customer-algorithm AES256 --sse-customer-key "${key_a}"
  assert_aws_ok || { echo "SSE-C extract entry read failed: ${AWS_OUT}"; return 1; }
  cmp -s "${TEST_TMP}/enc117-dl" "${TEST_TMP}/enc117-src/f.txt" || { echo "SSE-C extract content mismatch"; return 1; }
  aws_run s3api get-object --bucket "enc117-b2" --key f.txt "${TEST_TMP}/enc117-dl"
  assert_aws_fails_with "400|403|InvalidRequest|AccessDenied" || { echo "SSE-C entry readable without key"; return 1; }
  rm_bucket "enc117-b2"
}

# ---------- 10. Signing / presigned / POST ----------

test_s3c1001() {
  new_bucket "s3c1001-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-v 512
  aws_run s3api put-object --bucket "s3c1001-b1" --key f --body ${TEST_TMP}/s3c-v
  assert_aws_ok || { rm_bucket "s3c1001-b1"; return 1; }
  # 1) Clock skew > 15 min (+1 hour SigV4-signed request) -> HTTP 403 RequestTimeTooSkewed
  local fake_date code
  fake_date="$(utc_after 1 '%Y%m%dT%H%M%SZ')" || { rm_bucket "s3c1001-b1"; return 1; }
  code="$(s3_signed_curl GET "/s3c1001-b1/f" --amz-date "${fake_date}")"
  if [ "${code}" != "403" ] || ! grep -qiE 'RequestTimeTooSkewed' "${TEST_TMP}/curl.out"; then
    echo "skewed SigV4 request expected 403 RequestTimeTooSkewed, got HTTP ${code}: $(head -c 300 "${TEST_TMP}/curl.out")"
    rm_bucket "s3c1001-b1"
    return 1
  fi
  # 2) Genuinely tampered SigV4 Authorization signature -> HTTP 403 SignatureDoesNotMatch
  code="$(s3_signed_curl GET "/s3c1001-b1/f" --tamper-signature)"
  if [ "${code}" != "403" ] || ! grep -qiE 'SignatureDoesNotMatch' "${TEST_TMP}/curl.out"; then
    echo "tampered SigV4 signature expected 403 SignatureDoesNotMatch, got HTTP ${code}: $(head -c 300 "${TEST_TMP}/curl.out")"
    rm_bucket "s3c1001-b1"
    return 1
  fi
  rm_bucket "s3c1001-b1"
}

test_s3c1002() {
  if ! command -v s3cmd >/dev/null 2>&1; then
    echo "s3cmd not installed; SigV2 channel unavailable"
    return 2
  fi
  new_bucket "s3c1002-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-v 512
  s3cmd --host "${ENDPOINT#http://}" --host-bucket "" --access_key="${ACCESS_KEY}" --secret_key="${SECRET_KEY}" \
    --no-ssl --signature-v2 put ${TEST_TMP}/s3c-v "s3://s3c1002-b1/f" >/dev/null 2>&1
  local rc=$?
  [ "${rc}" -eq 0 ] || { echo "s3cmd SigV2 put failed (exit ${rc})"; return 1; }
  aws_run s3api head-object --bucket "s3c1002-b1" --key f
  assert_aws_ok || return 1
  rm_bucket "s3c1002-b1"
}

test_s3c1003() {
  new_bucket "s3c1003-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-v 512
  aws_run s3api put-object --bucket "s3c1003-b1" --key f --body ${TEST_TMP}/s3c-v
  local url code
  url="$(aws --endpoint-url "${ENDPOINT}" --region "${REGION}" s3 presign "s3://s3c1003-b1/f" --expires-in 3600)"
  code="$(curl -s -o ${TEST_TMP}/s3c-presign-dl -w '%{http_code}' "${url}")"
  [ "${code}" = "200" ] || { echo "presigned GET returned ${code}"; return 1; }
  cmp -s "${TEST_TMP}/s3c-presign-dl" "${TEST_TMP}/s3c-v" || { echo "presigned download MD5 mismatch"; return 1; }
  # tampered param -> 403
  local tampered
  tampered="${url/&X-Amz-Expires=/&X-Amz-Expires=99999}"
  code="$(curl -s -o /dev/null -w '%{http_code}' "${tampered}")"
  [ "${code}" = "403" ] || [ "${code}" = "400" ] \
    || { echo "tampered presigned URL returned ${code}"; return 1; }
  rm_bucket "s3c1003-b1"
}

test_s3c1004() {
  new_bucket "s3c1004-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-v 512
  local signed_fields policy amz_date credential sig bad_sig code
  signed_fields="$(S3_ACCESS_KEY="${ACCESS_KEY}" S3_SECRET_KEY="${SECRET_KEY}" \
    python3 - "s3c1004-b1" "post/f" "${REGION}" <<'PY_POST'
import base64, datetime, hashlib, hmac, json, os, sys

bucket, key, region = sys.argv[1], sys.argv[2], sys.argv[3]
ak, sk = os.environ["S3_ACCESS_KEY"], os.environ["S3_SECRET_KEY"]
now = datetime.datetime.now(datetime.timezone.utc)
amz_date = now.strftime("%Y%m%dT%H%M%SZ")
date_stamp = amz_date[:8]
exp = (now + datetime.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
credential = f"{ak}/{date_stamp}/{region}/s3/aws4_request"
doc = {
    "expiration": exp,
    "conditions": [
        {"bucket": bucket},
        {"key": key},
        {"x-amz-algorithm": "AWS4-HMAC-SHA256"},
        {"x-amz-credential": credential},
        {"x-amz-date": amz_date},
        ["content-length-range", 0, 1048576],
    ],
}
policy_b64 = base64.b64encode(json.dumps(doc, separators=(",", ":")).encode("utf-8")).decode("ascii")
k = ("AWS4" + sk).encode("utf-8")
for part in (date_stamp, region, "s3", "aws4_request"):
    k = hmac.new(k, part.encode("utf-8"), hashlib.sha256).digest()
sig = hmac.new(k, policy_b64.encode("ascii"), hashlib.sha256).hexdigest()
bad_sig = sig[:-1] + ("0" if sig[-1] != "0" else "1")
print(f"{policy_b64}\t{amz_date}\t{credential}\t{sig}\t{bad_sig}")
PY_POST
  )" || { rm_bucket "s3c1004-b1"; return 1; }
  IFS=$'\t' read -r policy amz_date credential sig bad_sig <<<"${signed_fields}"

  code="$(curl -s -o "${TEST_TMP}/post.out" -w '%{http_code}' \
    -F "key=post/f" \
    -F "policy=${policy}" \
    -F "x-amz-algorithm=AWS4-HMAC-SHA256" \
    -F "x-amz-credential=${credential}" \
    -F "x-amz-date=${amz_date}" \
    -F "x-amz-signature=${sig}" \
    -F "file=@${TEST_TMP}/s3c-v" "${ENDPOINT}/s3c1004-b1")"
  if [ "${code}" != "204" ] && [ "${code}" != "201" ]; then
    echo "valid SigV4 POST policy upload failed with HTTP ${code}: $(head -c 300 "${TEST_TMP}/post.out")"
    rm_bucket "s3c1004-b1"
    return 1
  fi
  aws_run s3api head-object --bucket "s3c1004-b1" --key post/f
  assert_aws_ok || { rm_bucket "s3c1004-b1"; return 1; }
  aws_run s3api get-object --bucket "s3c1004-b1" --key post/f "${TEST_TMP}/post-dl"
  assert_aws_ok || { rm_bucket "s3c1004-b1"; return 1; }
  [ "$(md5_of_file "${TEST_TMP}/post-dl")" = "$(md5_of_file "${TEST_TMP}/s3c-v")" ] \
    || { echo "POST uploaded object MD5 mismatch"; rm_bucket "s3c1004-b1"; return 1; }

  # Negative: tampered SigV4 POST signature must be rejected with HTTP 403
  code="$(curl -s -o "${TEST_TMP}/post-bad.out" -w '%{http_code}' \
    -F "key=post/f" \
    -F "policy=${policy}" \
    -F "x-amz-algorithm=AWS4-HMAC-SHA256" \
    -F "x-amz-credential=${credential}" \
    -F "x-amz-date=${amz_date}" \
    -F "x-amz-signature=${bad_sig}" \
    -F "file=@${TEST_TMP}/s3c-v" "${ENDPOINT}/s3c1004-b1")"
  if [ "${code}" != "403" ]; then
    echo "tampered SigV4 POST policy upload expected HTTP 403, got ${code}: $(head -c 300 "${TEST_TMP}/post-bad.out")"
    rm_bucket "s3c1004-b1"
    return 1
  fi
  rm_bucket "s3c1004-b1"
}

test_s3c1005() {
  new_bucket "s3c1005-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-v 512
  local code
  code="$(curl -s -o /dev/null -w '%{http_code}' "${ENDPOINT}/s3c1005-b1/f")"
  [ "${code}" = "403" ] || [ "${code}" = "400" ] || { echo "anonymous GET returned ${code}"; return 1; }
  code="$(AWS_ACCESS_KEY_ID="wrong" AWS_SECRET_ACCESS_KEY="wrong" AWS_DEFAULT_REGION="${REGION}" \
    aws --endpoint-url "${ENDPOINT}" s3api head-object --bucket "s3c1005-b1" --key f 2>/dev/null; echo $?)"
  [ "${code}" != "0" ] || { echo "wrong credentials unexpectedly succeeded"; return 1; }
  rm_bucket "s3c1005-b1"
}

test_s3c1006() {
  # rustfs/rustfs#7042: a node configured with RUSTFS_SERVER_DOMAINS in the
  # bare form every proxy-fronted deployment uses (oss.example.com, no port)
  # crash-looped on rc.5 with "Some subdomains overlap with each other" — the
  # startup code synthesized a listener-port variant of every domain and s3s
  # started rejecting port-equivalent entries as overlapping. Fixed in rustfs
  # PR #7051; this case pins both the startup and the vhost routing.
  local domain="s3c1006.example.com" bucket="s3c1006-b1" code body
  [ "${DRY_RUN}" -eq 1 ] && return 0

  new_bucket "${bucket}" || return 1
  make_test_file ${TEST_TMP}/s3c-v 512
  aws_run s3api put-object --bucket "${bucket}" --key f --body ${TEST_TMP}/s3c-v
  assert_aws_ok || { rm_bucket "${bucket}"; return 1; }

  # Restart with domains configured: the bare form plus the listener-port form
  # of the same host — port-equivalent entries that must not be rejected as
  # overlapping (and must both route to the same bucket). Comma-separated:
  # the parser treats a space-separated list as one invalid domain.
  if ! set_server_domains "${domain},${domain}:9000"; then
    rm_bucket "${bucket}"; return 1
  fi

  # The service must have survived the restart (an overlapping-domain config
  # exits fatally within ~1s of start, so active == not crashed).
  local node
  for node in $(topology_nodes "${CURRENT_TOPOLOGY}"); do
    if ! ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" "systemctl is-active --quiet ${RUSTFS_SERVICE}" 2>/dev/null; then
      echo "${node}: ${RUSTFS_SERVICE} not active after restart with RUSTFS_SERVER_DOMAINS"
      set_server_domains ""
      rm_bucket "${bucket}"
      return 1
    fi
  done

  # Virtual-hosted-style request against the configured domain must resolve
  # the bucket from the Host header. Signed against the endpoint; curl sends
  # the vhost Host, which is what the server must honor.
  code="$(vhost_curl "${bucket}.${domain}" GET "/?list-type=2")"
  if [ "${code}" != "200" ]; then
    echo "vhost-style ListObjectsV2 returned HTTP ${code}: $(head -c 300 "${TEST_TMP}/curl.out")"
    set_server_domains ""
    rm_bucket "${bucket}"
    return 1
  fi
  body="$(cat "${TEST_TMP}/curl.out")"
  printf '%s' "${body}" | grep -q "ListBucketResult" \
    || { echo "vhost-style response is not a bucket listing: ${body}"; set_server_domains ""; rm_bucket "${bucket}"; return 1; }
  # With the port-carrying form of the same domain, s3s strips the port before
  # matching, so this must resolve the bucket as well.
  code="$(vhost_curl "${bucket}.${domain}:9000" GET "/?list-type=2")"
  if [ "${code}" != "200" ]; then
    echo "vhost-style (Host with port) ListObjectsV2 returned HTTP ${code}: $(head -c 300 "${TEST_TMP}/curl.out")"
    set_server_domains ""
    rm_bucket "${bucket}"
    return 1
  fi
  # Path-style against the plain endpoint must still see this bucket — the
  # same cluster, addressed the way every other case does.
  code="$(s3_signed_curl GET "/${bucket}/?list-type=2")"
  if [ "${code}" != "200" ]; then
    echo "path-style ListObjectsV2 returned HTTP ${code}: $(head -c 300 "${TEST_TMP}/curl.out")"
    set_server_domains ""
    rm_bucket "${bucket}"
    return 1
  fi

  set_server_domains ""
  rm_bucket "${bucket}"
}

# ---------- 11. Conditional & checksum ----------

test_s3c1101() {
  new_bucket "s3c1101-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-v 1024
  aws_run s3api put-object --bucket "s3c1101-b1" --key f --body ${TEST_TMP}/s3c-v
  local etag last_mod code
  etag="$(aws --endpoint-url "${ENDPOINT}" --region "${REGION}" s3api head-object --bucket "s3c1101-b1" --key f | jq -r '.ETag')"
  # If-Match match -> 200
  aws_run s3api get-object --bucket "s3c1101-b1" --key f ${TEST_TMP}/s3c-dl --if-match "${etag}"
  assert_aws_ok || return 1
  # If-Match mismatch -> 412
  aws_run s3api get-object --bucket "s3c1101-b1" --key f ${TEST_TMP}/s3c-dl --if-match '"deadbeef"'
  assert_aws_fails_with "412|PreconditionFailed" || return 1
  # If-None-Match match -> 304
  aws_run s3api get-object --bucket "s3c1101-b1" --key f ${TEST_TMP}/s3c-dl --if-none-match "${etag}"
  assert_aws_fails_with "304|NotModified" || return 1
  # If-Unmodified-Since in future -> 200
  local future
  future="$(utc_after 24 '%Y-%m-%dT%H:%M:%SZ')" || return 1
  aws_run s3api get-object --bucket "s3c1101-b1" --key f ${TEST_TMP}/s3c-dl --if-unmodified-since "${future}"
  assert_aws_ok || return 1
  rm_bucket "s3c1101-b1"
}

test_s3c1102() {
  new_bucket "s3c1102-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-v 512
  aws_run s3api put-object --bucket "s3c1102-b1" --key f --body ${TEST_TMP}/s3c-v
  local code
  code="$(s3_signed_curl PUT "/s3c1102-b1/f" -H "If-None-Match: *" --data ${TEST_TMP}/s3c-v)"
  [ "${code}" = "412" ] || { echo "If-None-Match:* on existing object returned ${code}: $(head -c 200 "${TEST_TMP}/curl.out")"; return 1; }
  rm_bucket "s3c1102-b1"
}

test_s3c1103() {
  new_bucket "s3c1103-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-v 512
  aws_run s3api put-object --bucket "s3c1103-b1" --key f --body ${TEST_TMP}/s3c-v --content-md5 "AAAAAAAAAAAAAAAAAAAAAA=="
  assert_aws_fails_with "BadDigest|InvalidDigest" || return 1
  aws_run s3api head-object --bucket "s3c1103-b1" --key f
  assert_aws_fails_with "404" || { echo "object should not have been stored after BadDigest"; return 1; }
  rm_bucket "s3c1103-b1"
}

test_s3c1104() {
  new_bucket "s3c1104-b1" || return 1
  make_test_file "${TEST_TMP}/s3c-v" 1024 || { rm_bucket "s3c1104-b1"; return 1; }
  local alg field checksum code
  for alg in CRC32 CRC32C SHA1 SHA256 CRC64NVME; do
    field="Checksum${alg}"
    aws_run s3api put-object --bucket "s3c1104-b1" --key "f-${alg}" --body "${TEST_TMP}/s3c-v" --checksum-algorithm "${alg}"
    assert_aws_ok "PUT with ${alg}" || { rm_bucket "s3c1104-b1"; return 1; }
    checksum="$(jq -er --arg field "${field}" '.[$field] | strings | select(length > 0)' <<< "${AWS_OUT}")" \
      || { echo "PUT omitted ${field}"; rm_bucket "s3c1104-b1"; return 1; }
    aws_run s3api head-object --bucket "s3c1104-b1" --key "f-${alg}" --checksum-mode ENABLED
    assert_aws_ok "HEAD with checksum mode" || { rm_bucket "s3c1104-b1"; return 1; }
    jq -e --arg field "${field}" --arg checksum "${checksum}" \
      '.[$field] == $checksum' <<< "${AWS_OUT}" >/dev/null \
      || { echo "HEAD ${field} differs from the PUT checksum"; rm_bucket "s3c1104-b1"; return 1; }
    aws_run s3api get-object --bucket "s3c1104-b1" --key "f-${alg}" --checksum-mode ENABLED "${TEST_TMP}/s3c-checksum-dl"
    assert_aws_ok "GET with checksum mode" || { rm_bucket "s3c1104-b1"; return 1; }
    cmp -s "${TEST_TMP}/s3c-v" "${TEST_TMP}/s3c-checksum-dl" \
      || { echo "GET payload mismatch for ${alg}"; rm_bucket "s3c1104-b1"; return 1; }
  done
  # Negative: mismatched SHA256 checksum header must be rejected with HTTP 400 BadDigest/InvalidDigest
  code="$(s3_signed_curl PUT "/s3c1104-b1/f-bad-sha256" \
    -H "x-amz-checksum-sha256: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" \
    --data "${TEST_TMP}/s3c-v")"
  if [ "${code}" != "400" ] || ! grep -qiE 'BadDigest|InvalidDigest|InvalidRequest|Checksum' "${TEST_TMP}/curl.out"; then
    echo "corrupted x-amz-checksum-sha256 expected HTTP 400 BadDigest/InvalidDigest, got HTTP ${code}: $(head -c 300 "${TEST_TMP}/curl.out")"
    rm_bucket "s3c1104-b1"
    return 1
  fi
  aws_run s3api head-object --bucket "s3c1104-b1" --key f-bad-sha256
  assert_aws_fails_with "404" || { echo "object stored despite corrupted checksum"; rm_bucket "s3c1104-b1"; return 1; }
  rm_bucket "s3c1104-b1"
}

test_s3c1105() {
  new_bucket "s3c1105-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-v 1048576
  aws_run s3api put-object --bucket "s3c1105-b1" --key f --body ${TEST_TMP}/s3c-v
  aws_run s3api get-object-attributes --bucket "s3c1105-b1" --key f --object-attributes "ETag,ObjectSize,StorageClass"
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e '.ETag != null and .ObjectSize == 1048576' >/dev/null \
    || { echo "get-object-attributes wrong: ${AWS_OUT}"; return 1; }
  rm_bucket "s3c1105-b1"
}

# ---------- 12. Other bucket configs ----------

test_s3c1201() {
  new_bucket "s3c1201-b1" || return 1
  aws_run s3api put-bucket-cors --bucket "s3c1201-b1" \
    --cors-configuration '{"CORSRules":[{"AllowedOrigins":["https://example.com"],"AllowedMethods":["GET"],"AllowedHeaders":["*"]}]}'
  assert_aws_ok || return 1
  aws_run s3api get-bucket-cors --bucket "s3c1201-b1"
  printf '%s' "${AWS_OUT}" | jq -e '.CORSRules[0].AllowedOrigins[0] == "https://example.com"' >/dev/null \
    || { echo "CORS mismatch: ${AWS_OUT}"; return 1; }
  local code
  code="$(curl -s -o /dev/null -w '%{http_code}' -X OPTIONS -H 'Origin: https://example.com' -H 'Access-Control-Request-Method: GET' "${ENDPOINT}/s3c1201-b1/f")"
  [ "${code}" = "200" ] || { echo "OPTIONS preflight returned ${code}"; return 1; }
  aws_run s3api delete-bucket-cors --bucket "s3c1201-b1"
  assert_aws_ok || return 1
  rm_bucket "s3c1201-b1"
}

test_s3c1202() {
  new_bucket "s3c1202-b1" || return 1
  aws_run s3api put-bucket-notification-configuration --bucket "s3c1202-b1" \
    --notification-configuration '{"TopicConfigurations":[]}'
  assert_aws_ok || return 1
  aws_run s3api get-bucket-notification-configuration --bucket "s3c1202-b1"
  assert_aws_ok || return 1
  rm_bucket "s3c1202-b1"
}

test_s3c1203() {
  local src=s3c1203-b1 dst=s3c1203-dst request="${TEST_TMP}/s3c1203-target.json" bucket arn config code
  new_bucket "${src}" && new_bucket "${dst}" || return 1
  for bucket in "${src}" "${dst}"; do
    aws_run s3api put-bucket-versioning --bucket "${bucket}" --versioning-configuration Status=Enabled
    assert_aws_ok || return 1
  done
  # A distinct bucket on this endpoint is sufficient for the disabled configuration.
  S3C_AK="${ACCESS_KEY}" S3C_SK="${SECRET_KEY}" jq -n --arg ep "${ENDPOINT#*://}" --arg dst "${dst}" \
    --argjson secure "$([[ "${ENDPOINT}" == https://* ]] && echo true || echo false)" \
    '{endpoint:$ep, credentials:{accessKey:env.S3C_AK, secretKey:env.S3C_SK}, targetbucket:$dst, secure:$secure, type:"replication"}' > "${request}" || return 1
  code="$(s3_signed_curl PUT "/rustfs/admin/v3/set-remote-target?bucket=${src}" -H 'Content-Type: application/json' --data "${request}")"
  rm -f "${request}"
  [ "${code}" = 200 ] || { echo "register replication target returned HTTP ${code}"; return 1; }
  arn="$(jq -er 'strings | select(startswith("arn:"))' "${TEST_TMP}/curl.out")" || return 1
  config="$(jq -nc --arg arn "${arn}" '{Role:$arn, Rules:[{ID:"s3c1203", Status:"Disabled", Priority:1, Filter:{Prefix:""}, DeleteMarkerReplication:{Status:"Disabled"}, Destination:{Bucket:$arn}}]}')" || return 1
  aws_run s3api put-bucket-replication --bucket "${src}" --replication-configuration "${config}"
  assert_aws_ok || return 1
  aws_run s3api get-bucket-replication --bucket "${src}"
  assert_aws_ok && jq -e --arg arn "${arn}" '.ReplicationConfiguration | .Role == $arn and any(.Rules[]; .ID == "s3c1203" and .Status == "Disabled" and .Destination.Bucket == $arn)' <<<"${AWS_OUT}" >/dev/null || return 1
  aws_run s3api delete-bucket-replication --bucket "${src}"
  assert_aws_ok || return 1
  aws_run s3api get-bucket-replication --bucket "${src}"
  assert_aws_fails_with ReplicationConfigurationNotFound || return 1
  code="$(s3_signed_curl GET "/rustfs/admin/v3/list-remote-targets?bucket=${src}")"
  [ "${code}" = 200 ] && jq -e 'type == "array"' "${TEST_TMP}/curl.out" >/dev/null || return 1
  if jq -e --arg arn "${arn}" 'any(.[]; .arn == $arn)' "${TEST_TMP}/curl.out" >/dev/null; then
    code="$(s3_signed_curl DELETE "/rustfs/admin/v3/remove-remote-target?bucket=${src}&arn=${arn}")"
    [[ "${code}" = 200 || "${code}" = 204 ]] || return 1
  fi
  aws_run s3api delete-bucket --bucket "${dst}"
  assert_aws_ok || return 1
  aws_run s3api delete-bucket --bucket "${src}"
  assert_aws_ok
}

test_s3c1204() {
  new_bucket "s3c1204-b1" || return 1
  # website
  aws_run s3api put-bucket-website --bucket "s3c1204-b1" --website-configuration '{"IndexDocument":{"Suffix":"index.html"}}'
  assert_aws_ok || return 1
  aws_run s3api get-bucket-website --bucket "s3c1204-b1"
  printf '%s' "${AWS_OUT}" | jq -e '.IndexDocument.Suffix == "index.html"' >/dev/null || { echo "website config mismatch"; return 1; }
  aws_run s3api delete-bucket-website --bucket "s3c1204-b1"
  # logging
  aws_run s3api put-bucket-logging --bucket "s3c1204-b1" --bucket-logging-status '{}'
  assert_aws_ok || return 1
  aws_run s3api get-bucket-logging --bucket "s3c1204-b1"
  assert_aws_ok || return 1
  # Accelerate configuration must reject unknown status values without changing the stored setting.
  aws_run s3api put-bucket-accelerate-configuration --bucket "s3c1204-b1" --accelerate-configuration Status=Enabled
  assert_aws_ok "enable bucket acceleration" || return 1
  aws_run s3api get-bucket-accelerate-configuration --bucket "s3c1204-b1"
  assert_aws_ok "read enabled acceleration" || return 1
  jq -e '.Status == "Enabled"' <<< "${AWS_OUT}" >/dev/null || { echo "acceleration was not enabled"; return 1; }

  aws_run s3api put-bucket-accelerate-configuration --bucket "s3c1204-b1" --accelerate-configuration Status=Fast
  assert_aws_fails_with '\(MalformedXML\)' "invalid acceleration status" || return 1
  aws_run s3api get-bucket-accelerate-configuration --bucket "s3c1204-b1"
  assert_aws_ok "read acceleration after rejected update" || return 1
  jq -e '.Status == "Enabled"' <<< "${AWS_OUT}" >/dev/null || { echo "rejected update changed acceleration"; return 1; }

  aws_run s3api put-bucket-accelerate-configuration --bucket "s3c1204-b1" --accelerate-configuration Status=Suspended
  assert_aws_ok "suspend bucket acceleration" || return 1
  aws_run s3api get-bucket-accelerate-configuration --bucket "s3c1204-b1"
  assert_aws_ok "read suspended acceleration" || return 1
  jq -e '.Status == "Suspended"' <<< "${AWS_OUT}" >/dev/null || { echo "acceleration was not suspended"; return 1; }

  # Request payment
  aws_run s3api put-bucket-request-payment --bucket "s3c1204-b1" --request-payment-configuration Payer=Requester
  assert_aws_ok "set requester pays" || return 1
  aws_run s3api get-bucket-request-payment --bucket "s3c1204-b1"
  assert_aws_ok "read requester pays" || return 1
  jq -e '.Payer == "Requester"' <<< "${AWS_OUT}" >/dev/null || { echo "requester pays was not stored"; return 1; }

  local payment_xml="${TEST_TMP}/s3c1204-payment.xml" payment_md5 payment_status
  printf '%s' '<RequestPaymentConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Payer>Nobody</Payer></RequestPaymentConfiguration>' > "${payment_xml}"
  payment_md5="$(openssl dgst -md5 -binary "${payment_xml}" | openssl base64 -A)" || return 1
  payment_status="$(s3_signed_curl PUT '/s3c1204-b1?requestPayment' --data "${payment_xml}" \
    -H 'Content-Type: application/xml' -H "Content-MD5: ${payment_md5}")" || return 1
  [ "${payment_status}" = 400 ] && grep -q '<Code>InvalidArgument</Code>' "${TEST_TMP}/curl.out" \
    || { echo "unknown payer expected HTTP 400 InvalidArgument, got HTTP ${payment_status}"; return 1; }
  aws_run s3api get-bucket-request-payment --bucket "s3c1204-b1"
  assert_aws_ok "read payer after rejected update" || return 1
  jq -e '.Payer == "Requester"' <<< "${AWS_OUT}" >/dev/null || { echo "rejected update changed payer"; return 1; }

  aws_run s3api put-bucket-request-payment --bucket "s3c1204-b1" --request-payment-configuration Payer=BucketOwner
  assert_aws_ok "set bucket owner pays" || return 1
  aws_run s3api get-bucket-request-payment --bucket "s3c1204-b1"
  assert_aws_ok "read bucket owner pays" || return 1
  jq -e '.Payer == "BucketOwner"' <<< "${AWS_OUT}" >/dev/null || { echo "bucket owner pays was not stored"; return 1; }
  rm_bucket "s3c1204-b1"
}

test_s3c1205() {
  new_bucket "s3c1205-b1" || return 1
  printf 'a,1\nb,2\nc,3\n' > "${TEST_TMP}/s3c.csv"
  aws_run s3api put-object --bucket "s3c1205-b1" --key x.csv --body "${TEST_TMP}/s3c.csv"
  rc_run sql --query "select * from s3object" "local/s3c1205-b1/x.csv"
  if [ "${RC_CODE}" -eq 7 ]; then echo "rc sql gated"; return 2; fi
  assert_rc_ok "rc sql" || return 1
  printf '%s' "${RC_OUT}" | grep -q "b" || { echo "select output missing row: ${RC_OUT}"; return 1; }
  rm_bucket "s3c1205-b1"
}

test_s3c1206() (
  local src=s3c1206-b1 dst=s3c1206-warm tier=S3C1206WARM input="${TEST_TMP}/s3c1206.bin" code deadline
  local src_owned=0 dst_owned=0 tier_owned=0
  cleanup_restore_tier() {
    if [ "${src_owned}" -eq 1 ]; then
      if [ "${tier_owned}" -eq 1 ]; then
        aws_run s3api delete-bucket-lifecycle --bucket "${src}"
        assert_aws_ok || return 1
      fi
      aws_run s3api delete-object --bucket "${src}" --key f
      assert_aws_ok || return 1
    fi
    if [ "${tier_owned}" -eq 1 ]; then
      rc_run ilm tier remove "${tier}" local --force
      assert_rc_ok || return 1
      rc_run rm --recursive --force "local/${dst}/"
      assert_rc_ok || return 1
    fi
    if [ "${dst_owned}" -eq 1 ]; then
      aws_run s3api delete-bucket --bucket "${dst}"
      assert_aws_ok || return 1
    fi
    if [ "${src_owned}" -eq 1 ]; then
      aws_run s3api delete-bucket --bucket "${src}"
      assert_aws_ok || return 1
    fi
  }
  aws_run s3api list-buckets
  assert_aws_ok || return 1
  jq -e --arg src "${src}" --arg dst "${dst}" '
    (.Buckets | type == "array") and all(.Buckets[]; .Name != $src and .Name != $dst)
  ' <<<"${AWS_OUT}" >/dev/null || { echo "restore fixture buckets already exist or cannot be verified"; return 1; }
  trap 'cleanup_restore_tier || exit 1' EXIT
  new_bucket "${src}" || return 1
  src_owned=1
  new_bucket "${dst}" || return 1
  dst_owned=1
  make_test_file "${input}" 1048576
  aws_run s3api put-object --bucket "${src}" --key f --body "${input}"
  assert_aws_ok || return 1
  aws_run s3api restore-object --bucket "${src}" --key f --restore-request '{"Days":1}'
  assert_aws_fails_with InvalidObjectState || return 1
  rc_run ilm tier add rustfs "${tier}" local --endpoint "${ENDPOINT}" --bucket "${dst}" --access-key "${ACCESS_KEY}" --secret-key "${SECRET_KEY}"
  assert_rc_ok || return 1
  tier_owned=1
  rc_run ilm rule add "local/${src}" --storage-class "${tier}" --transition-days 0
  assert_rc_ok || return 1
  code="$(s3_signed_curl POST "/rustfs/admin/v3/ilm/transition/run?bucket=${src}")"
  [[ "${code}" = 200 || "${code}" = 201 || "${code}" = 202 ]] || { echo "transition returned HTTP ${code}"; return 1; }
  deadline=$((SECONDS+120))
  while :; do
    aws_run s3api head-object --bucket "${src}" --key f
    if [ "${AWS_CODE}" -eq 0 ] && jq -e --arg tier "${tier}" '.StorageClass == $tier' <<<"${AWS_OUT}" >/dev/null; then break; fi
    [ "${SECONDS}" -lt "${deadline}" ] || { echo "object did not reach the configured tier"; return 1; }
    sleep 2
  done
  aws_run s3api restore-object --bucket "${src}" --key f --restore-request '{"Days":1}'
  assert_aws_ok || return 1
  deadline=$((SECONDS+90))
  while :; do
    aws_run s3api head-object --bucket "${src}" --key f
    if [ "${AWS_CODE}" -eq 0 ] && jq -e '(.Restore // "") | startswith("ongoing-request=\"false\"")' <<<"${AWS_OUT}" >/dev/null; then break; fi
    [ "${SECONDS}" -lt "${deadline}" ] || { echo "archived object did not finish restoring"; return 1; }
    sleep 2
  done
  aws_run s3api get-object --bucket "${src}" --key f "${TEST_TMP}/s3c1206-restored.bin"
  assert_aws_ok && cmp -s "${input}" "${TEST_TMP}/s3c1206-restored.bin" || { echo "restored readback differs or failed"; return 1; }
  echo "RestoreObject completed and the archived payload matched"
)

# ---------- 13. Error semantics ----------

test_s3c1301() {
  new_bucket "s3c1301-b1" || return 1
  aws_run s3api head-bucket --bucket "s3c1301-nope"
  assert_aws_fails_with "404" || return 1
  aws_run s3api get-object --bucket "s3c1301-b1" --key nope ${TEST_TMP}/s3c-dl
  assert_aws_fails_with "NoSuchKey" || return 1
  rm_bucket "s3c1301-b1"
}

test_s3c1302() {
  new_bucket "s3c1302-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-v 512
  aws_run s3api put-object --bucket "s3c1302-b1" --key f --body ${TEST_TMP}/s3c-v
  aws_run s3api get-object-torrent --bucket "s3c1302-b1" --key f ${TEST_TMP}/s3c-torrent
  # By design the server returns NoSuchKey (404), not 501.
  assert_aws_fails_with "NoSuchKey" || return 1
  rm_bucket "s3c1302-b1"
}

test_s3c1303() {
  new_bucket "s3c1303-b1" || return 1
  printf 's3 fixture\n' > "${TEST_TMP}/object-fixture" || return 1
  local bigkey
  bigkey="$(printf 'k%.0s' $(seq 1 1100))"
  aws_run s3api put-object --bucket "s3c1303-b1" --key "${bigkey}" --body "${TEST_TMP}/object-fixture"
  if [ "${AWS_CODE}" -eq 0 ]; then
    echo "note: server accepts a 1100-byte key (AWS returns KeyTooLongError)"
    aws_run s3api delete-object --bucket "s3c1303-b1" --key "${bigkey}"
  else
    assert_aws_fails_with "KeyTooLong|InvalidArgument|400" || return 1
  fi
  make_test_file ${TEST_TMP}/s3c-v 512
  aws_run s3api put-object --bucket "s3c1303-b1" --key f --body ${TEST_TMP}/s3c-v \
    --metadata "m=$(printf 'v%.0s' $(seq 1 3000))"
  if [ "${AWS_CODE}" -eq 0 ]; then
    echo "note: server accepts >2KB metadata (AWS returns MetadataTooLarge)"
  else
    assert_aws_fails_with "MetadataTooLarge|InvalidArgument|400" || return 1
  fi
  rm_bucket "s3c1303-b1"
}

test_s3c1304() {
  new_bucket "s3c1304-b1" || return 1
  local code
  printf '%s' '<LifecycleConfiguration><Rule>' > "${TEST_TMP}/s3c1304.xml"
  local md5
  md5="$(openssl dgst -md5 -binary "${TEST_TMP}/s3c1304.xml" | openssl base64 -A)" || return 1
  code="$(s3_signed_curl PUT "/s3c1304-b1?lifecycle" -H 'Content-Type: application/xml' -H "Content-MD5: ${md5}" --data "${TEST_TMP}/s3c1304.xml")"
  [ "${code}" = 400 ] && grep -Eq '<Code>(MalformedXML|InvalidRequest)</Code>' "${TEST_TMP}/curl.out" \
    || { echo "truncated lifecycle XML did not receive an S3 parse error (HTTP ${code})"; return 1; }
  code="$(s3_signed_curl GET "/s3c1304-b1?list-type=2&max-keys=notanumber")"
  [ "${code}" = "400" ] || { echo "invalid max-keys returned ${code}: $(head -c 200 "${TEST_TMP}/curl.out")"; return 1; }
  rm_bucket "s3c1304-b1"
}

test_s3c1305() {
  new_bucket "s3c1305-b1" || return 1
  make_test_file ${TEST_TMP}/s3c-v 1048576
  local i pids=() fail=0
  for i in $(seq 1 16); do
    ( aws --endpoint-url "${ENDPOINT}" --region "${REGION}" s3api put-object \
        --bucket "s3c1305-b1" --key f --body ${TEST_TMP}/s3c-v >/dev/null 2>&1 ) &
    pids[$i]=$!
  done
  for pid in "${pids[@]}"; do wait "${pid}" || fail=1; done
  [ "${fail}" -eq 0 ] || { echo "some concurrent writes failed (5xx)"; return 1; }
  aws_run s3api get-object --bucket "s3c1305-b1" --key f ${TEST_TMP}/s3c-dl
  assert_aws_ok || return 1
  cmp -s "${TEST_TMP}/s3c-dl" "${TEST_TMP}/s3c-v" || { echo "concurrent overwrite produced torn object"; return 1; }
  rm_bucket "s3c1305-b1"
}

# ---------- 14. Snowball auto-extract (SNW-*) ----------

# Build a plain tar with one file and one directory marker.
snw_build_basic_tar() {
  local out="$1" src="$2"
  rm -rf "${src}"; mkdir -p "${src}/dir" "${src}/empty-dir"
  printf 'root payload\n' > "${src}/root.txt"
  printf 'nested payload\n' > "${src}/dir/file.txt"
  tar -cf "${out}" -C "${src}" root.txt dir/file.txt empty-dir/
}

# Build a tar with a valid file plus a >1024-byte-path entry (PAX long name).
snw_build_tar_with_long_name() {
  python3 - "$1" <<'PY'
import io, sys, tarfile
path = sys.argv[1]
tf = tarfile.open(path, 'w', format=tarfile.PAX_FORMAT)
data = b'valid-body'
ti = tarfile.TarInfo('valid.txt')
ti.size = len(data)
tf.addfile(ti, io.BytesIO(data))
bad = b'ignored-body'
ti2 = tarfile.TarInfo('a' * 1100 + '.txt')
ti2.size = len(bad)
tf.addfile(ti2, io.BytesIO(bad))
tf.close()
PY
}

test_snw101() {
  new_bucket "snw101-b1" || return 1
  snw_build_basic_tar "${TEST_TMP}/snw101.tar" "${TEST_TMP}/snw101-src" || return 1
  aws_run s3api put-object --bucket "snw101-b1" --key "fixture.tar" --body "${TEST_TMP}/snw101.tar" \
    --metadata '{"snowball-auto-extract":"true","snowball-prefix":"/tenant/"}' 
  assert_aws_ok || return 1
  aws_run s3api get-object --bucket "snw101-b1" --key "tenant/root.txt" "${TEST_TMP}/snw101-dl"
  assert_aws_ok || { echo "extracted root.txt missing: ${AWS_OUT}"; return 1; }
  [ "$(cat "${TEST_TMP}/snw101-dl")" = "root payload" ] || { echo "root payload mismatch"; return 1; }
  aws_run s3api get-object --bucket "snw101-b1" --key "tenant/dir/file.txt" "${TEST_TMP}/snw101-dl2"
  assert_aws_ok || return 1
  [ "$(cat "${TEST_TMP}/snw101-dl2")" = "nested payload" ] || { echo "nested payload mismatch"; return 1; }
  aws_run s3api head-object --bucket "snw101-b1" --key "tenant/empty-dir/"
  assert_aws_ok || { echo "directory marker missing: ${AWS_OUT}"; return 1; }
  # the archive object itself is consumed, not stored
  aws_run s3api head-object --bucket "snw101-b1" --key "fixture.tar"
  assert_aws_fails_with "404|NoSuchKey" || { echo "archive object was stored"; return 1; }
  rm_bucket "snw101-b1"
}

test_snw102() {
  new_bucket "snw102-b1" || return 1
  snw_build_basic_tar "${TEST_TMP}/snw102.tar" "${TEST_TMP}/snw102-src" || return 1
  # "///" normalizes to no prefix -> entries land at the bucket root
  aws_run s3api put-object --bucket "snw102-b1" --key "a.tar" --body "${TEST_TMP}/snw102.tar" \
    --metadata '{"snowball-auto-extract":"true","snowball-prefix":"///"}'
  assert_aws_ok || return 1
  aws_run s3api head-object --bucket "snw102-b1" --key "root.txt"
  assert_aws_ok || { echo "no-prefix extraction failed: ${AWS_OUT}"; return 1; }
  # leading/trailing slashes are trimmed
  aws_run s3api put-object --bucket "snw102-b1" --key "b.tar" --body "${TEST_TMP}/snw102.tar" \
    --metadata '{"snowball-auto-extract":"true","snowball-prefix":"/tenant-b/"}'
  assert_aws_ok || return 1
  aws_run s3api head-object --bucket "snw102-b1" --key "tenant-b/root.txt"
  assert_aws_ok || { echo "trimmed-prefix extraction failed: ${AWS_OUT}"; return 1; }
  # unsafe prefix with parent components -> InvalidArgument
  aws_run s3api put-object --bucket "snw102-b1" --key "c.tar" --body "${TEST_TMP}/snw102.tar" \
    --metadata '{"snowball-auto-extract":"true","snowball-prefix":"../victim/"}'
  assert_aws_fails_with "InvalidArgument" || return 1
  rm_bucket "snw102-b1"
}

test_snw103() {
  new_bucket "snw103-b1" || return 1
  snw_build_basic_tar "${TEST_TMP}/snw103.tar" "${TEST_TMP}/snw103-src" || return 1
  aws_run s3api put-object --bucket "snw103-b1" --key "fixture.tar" --body "${TEST_TMP}/snw103.tar" \
    --metadata '{"snowball-auto-extract":"true","snowball-ignore-dirs":"true"}'
  assert_aws_ok || return 1
  aws_run s3api head-object --bucket "snw103-b1" --key "empty-dir/"
  assert_aws_fails_with "404|NoSuchKey" || { echo "directory marker not skipped"; return 1; }
  aws_run s3api get-object --bucket "snw103-b1" --key "root.txt" "${TEST_TMP}/snw103-dl"
  assert_aws_ok || return 1
  rm_bucket "snw103-b1"
}

test_snw104() {
  new_bucket "snw104-b1" || return 1
  snw_build_tar_with_long_name "${TEST_TMP}/snw104.tar" || return 1
  # without ignore-errors the whole extract is rejected
  aws_run s3api put-object --bucket "snw104-b1" --key "fixture.tar" --body "${TEST_TMP}/snw104.tar" \
    --metadata '{"snowball-auto-extract":"true"}'
  assert_aws_fails_with "InvalidArgument" || return 1
  # with ignore-errors the valid entry lands and the bad entry is skipped
  aws_run s3api put-object --bucket "snw104-b1" --key "fixture2.tar" --body "${TEST_TMP}/snw104.tar" \
    --metadata '{"snowball-auto-extract":"true","snowball-ignore-errors":"true"}'
  assert_aws_ok || return 1
  aws_run s3api get-object --bucket "snw104-b1" --key "valid.txt" "${TEST_TMP}/snw104-dl"
  assert_aws_ok || { echo "valid entry missing with ignore-errors: ${AWS_OUT}"; return 1; }
  [ "$(cat "${TEST_TMP}/snw104-dl")" = "valid-body" ] || { echo "valid entry payload mismatch"; return 1; }
  rm_bucket "snw104-b1"
}

test_snw105() {
  new_bucket "snw105-attacker" || return 1
  new_bucket "snw105-victim" || return 1
  python3 - "${TEST_TMP}/snw105.tar" <<'PY'
import io, sys, tarfile
path = sys.argv[1]
tf = tarfile.open(path, 'w', format=tarfile.PAX_FORMAT)
data = b'injected-body'
ti = tarfile.TarInfo('../snw105-victim/evil-injected.txt')
ti.size = len(data)
tf.addfile(ti, io.BytesIO(data))
tf.close()
PY
  aws_run s3api put-object --bucket "snw105-attacker" --key "fixture.tar" --body "${TEST_TMP}/snw105.tar" \
    --metadata '{"snowball-auto-extract":"true"}'
  assert_aws_fails_with "InvalidArgument" || return 1
  aws_run s3api head-object --bucket "snw105-victim" --key "evil-injected.txt"
  assert_aws_fails_with "404|NoSuchKey" || { echo "traversal entry escaped into victim bucket"; return 1; }
  rm_bucket "snw105-attacker"
  rm_bucket "snw105-victim"
}

test_snw106() {
  new_bucket "snw106-b1" || return 1
  snw_build_basic_tar "${TEST_TMP}/snw106.tar" "${TEST_TMP}/snw106-src" || return 1
  local fmt
  for fmt in tar tgz; do
    cp "${TEST_TMP}/snw106.tar" "${TEST_TMP}/snw106-${fmt}"
    if [ "${fmt}" = "tgz" ]; then
      tar -czf "${TEST_TMP}/snw106-${fmt}" -C "${TEST_TMP}/snw106-src" root.txt
    fi
    aws_run s3api put-object --bucket "snw106-b1" --key "f.${fmt}" --body "${TEST_TMP}/snw106-${fmt}" \
      --metadata '{"snowball-auto-extract":"true"}'
    assert_aws_ok || { echo "format ${fmt} failed: ${AWS_OUT}"; return 1; }
  done
  # zip is a known-but-unsupported streaming format
  python3 - "${TEST_TMP}/snw106.zip" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], 'w') as zf:
    zf.writestr('root.txt', b'zip-body')
PY
  aws_run s3api put-object --bucket "snw106-b1" --key "f.zip" --body "${TEST_TMP}/snw106.zip" \
    --metadata '{"snowball-auto-extract":"true"}'
  assert_aws_fails_with "InvalidArgument" || { echo "zip extract unexpectedly succeeded"; return 1; }
  # Archive detection is content-based, so a valid tar with an unknown extension extracts.
  cp "${TEST_TMP}/snw106.tar" "${TEST_TMP}/snw106.xyz"
  aws_run s3api put-object --bucket "snw106-b1" --key "f.xyz" --body "${TEST_TMP}/snw106.xyz" \
    --metadata '{"snowball-auto-extract":"true"}'
  assert_aws_ok || { echo "content-detected tar extract failed: ${AWS_OUT}"; return 1; }
  rm_bucket "snw106-b1"
}

test_snw107() {
  new_bucket "snw107-b1" || return 1
  snw_build_tar_with_long_name "${TEST_TMP}/snw107.tar" || return 1
  aws_run s3api put-object --bucket "snw107-b1" --key "fixture.tar" --body "${TEST_TMP}/snw107.tar" \
    --metadata '{"snowball-auto-extract":"true"}'
  assert_aws_fails_with "InvalidArgument" || return 1
  # the over-limit entry must not be stored (earlier entries may remain, matching
  # the per-entry commit semantics)
  aws_run s3api list-objects-v2 --bucket "snw107-b1"
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e '[.Contents[]?.Key | select(length > 1024)] | length == 0' >/dev/null \
    || { echo "over-limit entry was stored: ${AWS_OUT}"; return 1; }
  rm_bucket "snw107-b1"
}

test_snw108() {
  # PAX user metadata (tagging) on a plain bucket
  new_bucket "snw108-b1" || return 1
  python3 - "${TEST_TMP}/snw108-tag.tar" <<'PY'
import io, sys, tarfile
path = sys.argv[1]
tf = tarfile.open(path, 'w', format=tarfile.PAX_FORMAT)
data = b'pax-body'
ti = tarfile.TarInfo('pax.txt')
ti.size = len(data)
ti.pax_headers = {'minio.metadata.x-amz-tagging': 'k=v'}
tf.addfile(ti, io.BytesIO(data))
tf.close()
PY
  aws_run s3api put-object --bucket "snw108-b1" --key "fixture.tar" --body "${TEST_TMP}/snw108-tag.tar" \
    --metadata '{"snowball-auto-extract":"true"}'
  assert_aws_ok || { echo "PAX tagging extract failed: ${AWS_OUT}"; return 1; }
  aws_run s3api get-object-tagging --bucket "snw108-b1" --key "pax.txt"
  assert_aws_ok || return 1
  printf '%s' "${AWS_OUT}" | jq -e '.TagSet[]? | select(.Key == "k" and .Value == "v")' >/dev/null \
    || { echo "PAX tagging not applied: ${AWS_OUT}"; return 1; }
  rm_bucket "snw108-b1"

  # PAX object-lock retention + legal hold on a lock-enabled bucket
  aws_run s3api create-bucket --bucket "snw108-lk" --object-lock-enabled-for-bucket
  assert_aws_ok || return 1
  local until
  until="$(utc_after 24 '%Y-%m-%dT%H:%M:%SZ')" || return 1
  python3 - "${TEST_TMP}/snw108-lock.tar" "${until}" <<'PY'
import io, sys, tarfile
path, until = sys.argv[1], sys.argv[2]
tf = tarfile.open(path, 'w', format=tarfile.PAX_FORMAT)
data = b'locked-body'
ti = tarfile.TarInfo('locked.txt')
ti.size = len(data)
ti.pax_headers = {
    'minio.metadata.x-amz-object-lock-mode': 'GOVERNANCE',
    'minio.metadata.x-amz-object-lock-retain-until-date': until,
    'minio.metadata.x-amz-object-lock-legal-hold': 'ON',
}
tf.addfile(ti, io.BytesIO(data))
tf.close()
PY
  aws_run s3api put-object --bucket "snw108-lk" --key "fixture.tar" --body "${TEST_TMP}/snw108-lock.tar" \
    --metadata '{"snowball-auto-extract":"true"}'
  assert_aws_ok || { echo "PAX object-lock extract failed: ${AWS_OUT}"; return 1; }
  aws_run s3api head-object --bucket "snw108-lk" --key "locked.txt"
  printf '%s' "${AWS_OUT}" | jq -e '.ObjectLockMode == "GOVERNANCE" and .ObjectLockLegalHoldStatus == "ON" and .ObjectLockRetainUntilDate != null' >/dev/null \
    || { echo "PAX object-lock metadata not applied: ${AWS_OUT}"; return 1; }
  rm_bucket "snw108-lk"

  # invalid PAX values are rejected (replication status must be REPLICA)
  new_bucket "snw108-b2" || return 1
  python3 - "${TEST_TMP}/snw108-bad.tar" <<'PY'
import io, sys, tarfile
path = sys.argv[1]
tf = tarfile.open(path, 'w', format=tarfile.PAX_FORMAT)
data = b'bad-body'
ti = tarfile.TarInfo('bad.txt')
ti.size = len(data)
ti.pax_headers = {'minio.metadata.x-amz-replication-status': 'PENDING'}
tf.addfile(ti, io.BytesIO(data))
tf.close()
PY
  aws_run s3api put-object --bucket "snw108-b2" --key "fixture.tar" --body "${TEST_TMP}/snw108-bad.tar" \
    --metadata '{"snowball-auto-extract":"true"}'
  assert_aws_fails_with "InvalidArgument" || { echo "invalid PAX replication status accepted"; return 1; }
  rm_bucket "snw108-b2"
}

test_snw110() {
  new_bucket "snw110-b1" || return 1
  rc_run quota set "local/snw110-b1" 1KB
  assert_rc_ok "set quota 1KB" || return 1
  snw_build_basic_tar "${TEST_TMP}/snw110.tar" "${TEST_TMP}/snw110-src" || return 1
  # unpacked total (~30B) is below the 1KB quota -> accepted
  local attempt
  for attempt in $(seq 1 60); do
    aws_run s3api put-object --bucket "snw110-b1" --key "a.tar" --body "${TEST_TMP}/snw110.tar" \
      --metadata '{"snowball-auto-extract":"true"}'
    [ "${AWS_CODE}" -eq 0 ] && break
    printf '%s' "${AWS_OUT}" | grep -qiE '[(]SlowDown[)] when calling the PutObject operation|ServiceUnavailable|quota check temporarily unavailable' || break
    sleep 1
  done
  assert_aws_ok || { echo "below-quota extract failed: ${AWS_OUT}"; return 1; }
  # a 2KB entry exceeds the 1KB quota -> rejected before any entry is stored
  python3 - "${TEST_TMP}/snw110-big.tar" <<'PY'
import io, sys, tarfile
path = sys.argv[1]
tf = tarfile.open(path, 'w', format=tarfile.PAX_FORMAT)
data = b'x' * 2048
ti = tarfile.TarInfo('big.txt')
ti.size = len(data)
tf.addfile(ti, io.BytesIO(data))
tf.close()
PY
  aws_run s3api put-object --bucket "snw110-b1" --key "b.tar" --body "${TEST_TMP}/snw110-big.tar" \
    --metadata '{"snowball-auto-extract":"true"}'
  if printf '%s' "${AWS_OUT}" | grep -qi 'IncompleteBody'; then
    echo "over-quota extract misclassified as IncompleteBody: ${AWS_OUT}"
    return 1
  fi
  assert_aws_fails_with "InvalidRequest|QuotaExceeded|quota|InvalidArgument" || { echo "over-quota extract accepted or wrong error: ${AWS_OUT}"; return 1; }
  aws_run s3api head-object --bucket "snw110-b1" --key "big.txt"
  assert_aws_fails_with "404|NoSuchKey" || { echo "partial entries stored after quota rejection"; return 1; }
  # quota violations must remain fatal even when snowball-ignore-errors is enabled
  aws_run s3api put-object --bucket "snw110-b1" --key "c.tar" --body "${TEST_TMP}/snw110-big.tar" \
    --metadata '{"snowball-auto-extract":"true","snowball-ignore-errors":"true"}'
  if printf '%s' "${AWS_OUT}" | grep -qi 'IncompleteBody'; then
    echo "over-quota ignore-errors extract misclassified as IncompleteBody: ${AWS_OUT}"
    return 1
  fi
  assert_aws_fails_with "InvalidRequest|QuotaExceeded|quota|InvalidArgument" || { echo "over-quota extract bypassed with ignore-errors: ${AWS_OUT}"; return 1; }
  aws_run s3api head-object --bucket "snw110-b1" --key "big.txt"
  assert_aws_fails_with "404|NoSuchKey" || { echo "over-quota entry stored with ignore-errors"; return 1; }
  rc_run quota clear "local/snw110-b1"
  rm_bucket "snw110-b1"
}

test_snw112() {
  new_bucket "snw112-b1" || return 1
  aws_run s3api put-bucket-versioning --bucket "snw112-b1" --versioning-configuration Status=Enabled
  assert_aws_ok || return 1
  printf 'version one\n' > "${TEST_TMP}/snw112-v1"
  printf 'version two\n' > "${TEST_TMP}/snw112-v2"
  mkdir -p "${TEST_TMP}/snw112-s1" "${TEST_TMP}/snw112-s2"
  cp "${TEST_TMP}/snw112-v1" "${TEST_TMP}/snw112-s1/root.txt"
  cp "${TEST_TMP}/snw112-v2" "${TEST_TMP}/snw112-s2/root.txt"
  tar -cf "${TEST_TMP}/snw112-a.tar" -C "${TEST_TMP}/snw112-s1" root.txt
  tar -cf "${TEST_TMP}/snw112-b.tar" -C "${TEST_TMP}/snw112-s2" root.txt
  aws_run s3api put-object --bucket "snw112-b1" --key "a.tar" --body "${TEST_TMP}/snw112-a.tar" \
    --metadata '{"snowball-auto-extract":"true"}'
  assert_aws_ok || return 1
  aws_run s3api put-object --bucket "snw112-b1" --key "b.tar" --body "${TEST_TMP}/snw112-b.tar" \
    --metadata '{"snowball-auto-extract":"true"}'
  assert_aws_ok || return 1
  aws_run s3api list-object-versions --bucket "snw112-b1" --prefix root.txt
  printf '%s' "${AWS_OUT}" | jq -e '[.Versions[]?] | length == 2' >/dev/null \
    || { echo "expected 2 versions of extracted entry: ${AWS_OUT}"; return 1; }
  rm_bucket "snw112-b1"
}

test_snw114() {
  new_bucket "snw114-b1" || return 1
  snw_build_basic_tar "${TEST_TMP}/snw114.tar" "${TEST_TMP}/snw114-src" || return 1
  local archive_md5 etag
  archive_md5="$(md5_of_file "${TEST_TMP}/snw114.tar")" || return 1
  aws_run s3api put-object --bucket "snw114-b1" --key "fixture.tar" --body "${TEST_TMP}/snw114.tar" \
    --metadata '{"snowball-auto-extract":"true"}'
  assert_aws_ok || return 1
  etag="$(printf '%s' "${AWS_OUT}" | jq -r '.ETag')"
  [ "${etag}" = "\"${archive_md5}\"" ] || { echo "extract ETag ${etag} != archive MD5 ${archive_md5}"; return 1; }
  # Sign the size capability and extraction header before presigning so this
  # reaches the archive-extraction guard, rather than a signature/auth error.
  local code
  code="$(s3_signed_curl PUT "/snw114-b1/fixture2.tar?x-rustfs-max-content-length=1" --presign \
    -H "x-amz-meta-snowball-auto-extract: true" --data "${TEST_TMP}/snw114.tar")"
  [ "${code}" = "400" ] || { echo "max-content-length extract returned ${code}: $(head -c 200 "${TEST_TMP}/curl.out")"; return 1; }
  python3 - "${TEST_TMP}/curl.out" <<'PY_ERROR' || return 1
import sys
import xml.etree.ElementTree as ET

root = ET.parse(sys.argv[1]).getroot()
# Accept the optional S3 XML namespace without weakening the error assertion.
fields = {node.tag.rsplit('}', 1)[-1]: node.text for node in root}
if (fields.get('Code') != 'InvalidRequest' or
        fields.get('Message') != 'x-rustfs-max-content-length is not supported for archive extraction'):
    raise SystemExit(f'unexpected extraction error: {fields}')
PY_ERROR
  rm_bucket "snw114-b1"
}

# ==================== CLI parsing ====================

usage() {
  cat <<'USAGE'
Usage: rustfs-s3-compat-test.sh [options]

Options:
  --all-topologies           Run all three topologies in order
  --topology NAME            single-single | single-multi | multi-multi (repeatable)
  --suite NAME               Run a focused subset: worm (S3C-602..605) or regressions (S3C-1408..1424)
  --cases ID[,ID...]         Run only these case ids (repeatable flag; commas or repeats)
  --version VER              RustFS release tag to test (default 1.0.0-rc.4-preview.1)
  --package-url URL          Direct .deb URL (overrides --version)
  --sha256 HEX               Verify the downloaded package checksum
  --keep-env                 Do not tear down the environment after the last topology
  --ssh-user USER            SSH user for the nodes (default azureuser)
  --ssh-port PORT            SSH port for the nodes (default 22)
  --log-file FILE            Append all output to FILE
  --bulk-delete-results-dir DIR  Retain bulk-delete JSON, request traces and Markdown
  --bulk-delete-profile NAME     S3C-213/1306/1307+: compatibility (default) or client-10s
  --bulk-delete-key-shape NAME   short (default), short-shallow, long-shallow, long-deep, mixed-case or with-dir
  --bulk-delete-key-bytes N      Long shapes only: UTF-8 key length (128 to 1024)
  --bulk-delete-put-targets MODE Write-load targets: hot (default), tail, or hot-and-tail
  --bulk-delete-restart-hook CMD Optional shell command for post-restart cross-node inventory
  --validation-case ID       Run only s3.basic-object-round-trip (single-single)
  --validation-artifacts-dir DIR  Write canonical validation result and evidence
  --candidate-manifest FILE  Immutable candidate manifest for validation results
  --testing-commit SHA       auto-testing commit used for validation results
  --dry-run                  Preview commands without executing them
  -y, --yes                  Skip all confirmation prompts
  -h, --help                 Show this help
USAGE
}

append_selected_cases() {
  local raw="$1" item
  local -a items=()
  [ -n "${raw}" ] || die "--cases requires a case id"
  IFS=',' read -r -a items <<<"${raw}"
  for item in "${items[@]}"; do
    [ -n "${item}" ] || die "--cases requires a case id"
    if [ -n "${SELECTED_CASES}" ]; then SELECTED_CASES="${SELECTED_CASES},${item}";
    else SELECTED_CASES="${item}"; fi
  done
}

main() {
  [ "$#" -eq 0 ] && { usage; exit 0; }
  local opt all=0 suite_set=0 cases_set=0
  while [ "$#" -gt 0 ]; do
    opt="$1"; shift
    case "${opt}" in
      --all-topologies) all=1 ;;
      --topology) SELECTED_TOPOLOGIES+=("$1"); shift ;;
      --suite)
        [ "${suite_set}" -eq 0 ] || die "--suite cannot be repeated"
        suite_set=1
        case "$1" in
          worm|object-lock) append_selected_cases "S3C-602,S3C-603,S3C-604,S3C-605" ;;
          regressions) append_selected_cases "S3C-1408,S3C-1409,S3C-1410,S3C-1411,S3C-1412,S3C-1413,S3C-1414,S3C-1415,S3C-1416,S3C-1417,S3C-1418,S3C-1419,S3C-1421,S3C-1422,S3C-1423,S3C-1424,S3C-1425,S3C-1426,S3C-1427,S3C-1428" ;;
          *) die "unknown suite: $1 (supported: worm, regressions)" ;;
        esac
        shift
        ;;
      --cases) cases_set=1; append_selected_cases "$1"; shift ;;
      --version) RUSTFS_VERSION="$1"; shift ;;
      --package-url) PACKAGE_URL="$1"; shift ;;
      --sha256) PACKAGE_SHA256="$1"; shift ;;
      --keep-env) KEEP_ENV=1 ;;
      --ssh-user) SSH_USER="$1"; shift ;;
      --ssh-port) SSH_PORT="$1"; shift ;;
      --log-file) LOG_FILE="$1"; shift ;;
      --bulk-delete-results-dir) S3_BULK_RESULTS_DIR="$1"; shift ;;
      --bulk-delete-profile)
        case "${1:-}" in
          compatibility|client-10s) S3_BULK_PROFILE="$1"; shift ;;
          *) die "invalid bulk delete profile (see --help)" ;;
        esac
        ;;
      --bulk-delete-key-bytes)
        [[ "${1:-}" =~ ^[1-9][0-9]{2,3}$ ]] && (( $1 >= 128 && $1 <= 1024 )) || die "bulk delete key length must be 128 through 1024 bytes"
        S3_BULK_KEY_BYTES="$1"; shift
        ;;
      --bulk-delete-key-shape)
        case "${1:-}" in
          short|short-shallow|long-shallow|long-deep|mixed-case|with-dir) S3_BULK_KEY_SHAPE="$1"; shift ;;
          *) die "invalid bulk delete key shape (see --help)" ;;
        esac
        ;;
      --bulk-delete-put-targets)
        case "${1:-}" in
          hot|tail|hot-and-tail) S3_BULK_PUT_TARGETS="$1"; shift ;;
          *) die "invalid bulk delete put targets (see --help)" ;;
        esac
        ;;
      --bulk-delete-restart-hook) S3_BULK_RESTART_HOOK="$1"; shift ;;
      --validation-case) VALIDATION_CASE="$1"; shift ;;
      --validation-artifacts-dir) VALIDATION_ARTIFACTS_DIR="$1"; shift ;;
      --candidate-manifest) VALIDATION_CANDIDATE_MANIFEST="$1"; shift ;;
      --testing-commit) VALIDATION_TESTING_COMMIT="$1"; shift ;;
      --dry-run) DRY_RUN=1 ;;
      -y|--yes) ASSUME_YES=1 ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option: ${opt} (see --help)" ;;
    esac
  done
  [ "${suite_set}" -eq 0 ] || [ "${cases_set}" -eq 0 ] || die "--suite cannot be combined with --cases"
  if [ -n "${S3_BULK_KEY_BYTES}" ] && [[ "${S3_BULK_KEY_SHAPE}" != long-* ]]; then
    die "--bulk-delete-key-bytes requires a long key shape"
  fi
  if [ -n "${LOG_FILE}" ]; then
    mkdir -p "$(dirname "${LOG_FILE}")"
    if ! touch "${LOG_FILE}" 2>/dev/null; then
      LOG_FILE="$(mktemp "${TMPDIR:-/tmp}/rustfs-s3-compat.XXXXXX.log")"
      warn "log file not writable; using ${LOG_FILE}"
    fi
    exec > >(tee -a "${LOG_FILE}") 2>&1
  fi
  if [ "${all}" -eq 1 ]; then
    SELECTED_TOPOLOGIES=("${TOPO_SINGLE_SINGLE}" "${TOPO_SINGLE_MULTI}" "${TOPO_MULTI_MULTI}")
  fi
  if [ -n "${VALIDATION_CASE}" ]; then
    case "${VALIDATION_CASE}" in
      s3.basic-object-round-trip) ;;
      s3.compatibility.*)
        VALIDATION_SELECTED_CASE="$(printf '%s' "${VALIDATION_CASE#s3.compatibility.}" | tr '[:lower:]' '[:upper:]')"
        [ -n "${VALIDATION_SELECTED_CASE}" ] || die "unknown validation case: ${VALIDATION_CASE}"
        ;;
      *) die "unknown validation case: ${VALIDATION_CASE}" ;;
    esac
    [ -z "${SELECTED_CASES}" ] || die "--validation-case cannot be combined with --suite or --cases"
    [ "${all}" -eq 0 ] || die "--validation-case cannot be combined with --all-topologies"
    [ "${#SELECTED_TOPOLOGIES[@]}" -eq 0 ] || die "--validation-case chooses its own topology"
    SELECTED_TOPOLOGIES=("${TOPO_SINGLE_SINGLE}")
    [ "${KEEP_ENV}" -eq 0 ] || die "--validation-case requires environment teardown"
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
  validate_case_registry || return 1
  # aws may be installed under a user-local bin not present in the default PATH.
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
  need_cmd openssl "OpenSSL (SigV4)"
  need_cmd python3 "Python 3 (archive fixtures)"
  [ -f "${SCRIPT_DIR}/scripts/sse_contract_cases.py" ] || die "missing scripts/sse_contract_cases.py"
  need_cmd tar "tar archive tool"
  need_cmd cmp "byte comparison tool"
  if [ "${DRY_RUN}" -eq 0 ] && [ -z "${VALIDATION_CASE}" ]; then
    case ",${SELECTED_CASES}," in
      ,,|*,S3C-213,*|*,S3C-214,*|*,S3C-215,*|*,S3C-216,*|*,S3C-1306,*|*,S3C-1307,*|*,S3C-1308,*|*,S3C-1309,*|*,S3C-1310,*|*,S3C-1311,*)
        "${S3_BULK_PYTHON}" -c 'import boto3' >/dev/null 2>&1 || die "bulk-delete regressions require Python boto3"
        ;;
    esac
  fi
  log "nodes: ${NODES[*]}  package: $(resolve_package_url)"
  local overall_fail=0 topo
  for topo in "${SELECTED_TOPOLOGIES[@]}"; do
    log "== topology: ${topo} =="
    CURRENT_TOPOLOGY="${topo}"
    if [ -n "${VALIDATION_CASE}" ] && [ "${DRY_RUN}" -eq 0 ]; then
      validation_write_result RUNNING "validation case started" PENDING
    fi
    if [ "${DRY_RUN}" -eq 0 ] && [ -n "${VALIDATION_SELECTED_CASE}" ]; then
      case ",${VALIDATION_SELECTED_CASE}," in
        *,S3C-213,*|*,S3C-214,*|*,S3C-215,*|*,S3C-216,*|*,S3C-1306,*|*,S3C-1307,*|*,S3C-1308,*|*,S3C-1309,*|*,S3C-1310,*|*,S3C-1311,*)
          "${S3_BULK_PYTHON}" -c 'import boto3' >/dev/null 2>&1 || die "bulk-delete regressions require Python boto3"
          ;;
      esac
    fi
    if [ -n "${VALIDATION_SELECTED_CASE}" ]; then
      SELECTED_CASES="${VALIDATION_SELECTED_CASE}"
    fi
    if [ -n "${VALIDATION_CASE}" ] && [ "${DRY_RUN}" -eq 0 ]; then
      trap 'validation_setup_exit "$?" "$CURRENT_TOPOLOGY"' EXIT
      env_setup "${topo}" >"${TEST_TMP}/setup.log" 2>&1
      trap 'rm -rf "${TEST_TMP}"' EXIT
      cat "${TEST_TMP}/setup.log"
    else
      env_setup "${topo}"
    fi
    local topology_verified=1
    if [ -n "${VALIDATION_CASE}" ] && [ "${DRY_RUN}" -eq 0 ]; then
      validation_observe_topology || topology_verified=0
    fi
    PASS=0; FAIL=0; UNSUPPORTED=0; SCHEDULED=0; FAILED_TESTS=()
    if [ "${VALIDATION_CASE}" = "s3.basic-object-round-trip" ]; then
      run_test "${VALIDATION_CASE}" "BasicObjectRoundTrip" test_validation_s3_basic_object_round_trip
    else
      run_all_tests
      if [ -n "${SELECTED_CASES}" ]; then
        run_s3_regression_cases
      fi
    fi
    if [ -n "${SELECTED_CASES}" ] && [ "${SCHEDULED}" -eq 0 ]; then
      FAIL=$((FAIL+1))
      FAILED_TESTS+=("no tests matched ${SELECTED_CASES}")
      printf '\033[1;31m[FAIL]\033[0m no tests matched %s\n' "${SELECTED_CASES}"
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
      if [ "${topology_verified}" -eq 0 ]; then
        validation_write_result INFRA_ERROR "could not verify the running RustFS executable and topology" "${cleanup_status}"
        overall_fail=1
      elif [ "${FAIL}" -eq 0 ] && [ "${UNSUPPORTED}" -eq 0 ] && [ "${cleanup_status}" = PASS ]; then
        validation_write_result PASS "" PASS
      elif [ "${FAIL}" -eq 0 ] && [ "${UNSUPPORTED}" -eq 0 ]; then
        validation_write_result INFRA_ERROR "environment teardown failed" FAIL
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

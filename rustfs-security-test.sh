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

# rustfs-security-test.sh
# RustFS unified IAM / STS / OIDC security test suite (backlog #2024).
#
# Integrates the backlog security case matrix (IAM-102..115, SA-101..104,
# STS-101..112, OIDC-101..108) with the request flows proven by
# admin_iam_crud_test / sts_query_compat_test / oidc_keycloak_live.sh.
#
# Every case runs in three topologies, matching the other functional suites:
#   1. single-single  (vm000, /data/rustfs1/mnmd)
#   2. single-multi   (vm000, /data/rustfs{1...4}/mnmd)
#   3. multi-multi    (vm000+vm001+vm002, 3x4)
#
# Per topology the flow is identical to the S3/KMS/Tier suites: clean the
# shared VMs, install the package, start the cluster, run the cases, tear
# the environment down, and aggregate one report for the dashboard.
#
# Usage:
#   ./rustfs-security-test.sh --all-topologies -y --package-url <deb url>
#   ./rustfs-security-test.sh --topology single-single -y --version 1.0.0-rc.4-preview.1
#   ./rustfs-security-test.sh --all-topologies -y --oidc-live --package-url <deb url>
#
# Environment:
#   RUSTFS_ACCESS_KEY / RUSTFS_SECRET_KEY   admin credentials
#   RUSTFS_NODES / RUSTFS_SSH_USER          shared test VMs (default vm000..002 / azureuser)
#   RUSTFS_API_ENDPOINT                     override the topology endpoint
#   REPORT_FILE                             markdown report path (default /tmp/rustfs-security-report.md)
#   LOG_FILE                                append suite output to this file
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEST_TMP="$(mktemp -d "${TMPDIR:-/tmp}/rustfs-security.XXXXXX")"
STS_DIAGNOSTICS_FILE="${TEST_TMP}/sts105-diagnostics.log"
KEEP_TMP=0
cleanup_tmp() {
  if [ "${KEEP_TMP}" -eq 1 ]; then
    echo "security suite logs retained in ${TEST_TMP}" >&2
  else
    rm -rf "${TEST_TMP}"
  fi
}
trap cleanup_tmp EXIT

# ==================== Configuration ====================
read -r -a NODES <<< "${RUSTFS_NODES:-vm000 vm001 vm002 vm003}"
SSH_USER="${RUSTFS_SSH_USER:-azureuser}"
SSH_PORT="${RUSTFS_SSH_PORT:-22}"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -p "${SSH_PORT}")

RUSTFS_VERSION="${RUSTFS_VERSION:-1.0.0-rc.4-preview.1}"
PACKAGE_URL="${PACKAGE_URL:-}"
ARCH="${RUSTFS_ARCH:-amd64}"
PACKAGES_DIR="/home/rustfs/packages"
PACKAGE_FILE="rustfs.deb"
PACKAGE_SHA256="${PACKAGE_SHA256:-}"

ACCESS_KEY="${RUSTFS_ACCESS_KEY:-rustfsadmin}"
SECRET_KEY="${RUSTFS_SECRET_KEY:-rustfsadmin}"
REGION="us-east-1"

RUSTFS_CONFIG_FILE="/etc/default/rustfs"
RUSTFS_SERVICE="rustfs"
RUSTFS_PACKAGE_NAME="rustfs"
RUSTFS_USER="rustfs"
RUSTFS_ADDRESS=":9000"
RUSTFS_CONSOLE_ADDRESS=":9001"
RUSTFS_CONSOLE_ENABLE=true
RUSTFS_OBS_LOGGER_LEVEL="${RUSTFS_OBS_LOGGER_LEVEL:-error,rustfs::admin::auth=debug}"
RUSTFS_OBS_LOG_DIRECTORY="/var/log/rustfs/"

TOPO_SINGLE_SINGLE="single-single"
TOPO_SINGLE_MULTI="single-multi"
TOPO_MULTI_MULTI="multi-multi"

# Endpoints used by the S3 clients for each topology (same as the S3 suite).
ENDPOINT_SINGLE_SINGLE="http://rustfs-node1:9000"
ENDPOINT_SINGLE_MULTI="http://rustfs-node1:9000"
ENDPOINT_MULTI_MULTI="http://rustfs-node1:9000"

# Volumes per topology (same as the S3 suite).
VOLUMES_SINGLE_SINGLE="/data/rustfs1/mnmd"
VOLUMES_SINGLE_MULTI="/data/rustfs{1...4}/mnmd"
VOLUMES_MULTI_MULTI="http://rustfs-node{1...4}:9000/data/rustfs{1...4}/mnmd"

SERVICE_TIMEOUT=300

API_ENDPOINT="${ENDPOINT_SINGLE_SINGLE}"
SIGV4_REGION="${REGION}"
SIGV4_SERVICE="s3"
API_REQUEST_TIMEOUT=120
ADMIN_API_CODE_FILE="${TEST_TMP}/api-code"

REPORT_FILE="${REPORT_FILE:-/tmp/rustfs-security-report.md}"
LOG_FILE="${LOG_FILE:-}"
REPORT_SECTIONS_FILE="${TEST_TMP}/report-sections.md"
RUSTFS_VERSION_INFO=""

# ==================== Runtime options ====================
DRY_RUN=0
ASSUME_YES=0
KEEP_ENV=0
OIDC_LIVE=0
OIDC_RUN=0
SELECTED_TOPOLOGIES=()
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
RUN_TOKEN=""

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
    printf '${SUDO} rm -rf /var/log/rustfs /var/lib/rustfs/kms\n'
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
    printf '${SUDO} mkdir -p /var/lib/rustfs/kms\n'
    printf '${SUDO} chown -R %s:%s /var/lib/rustfs/kms\n' "${RUSTFS_USER}" "${RUSTFS_USER}"
  } | run_remote "${node}"
}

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
  if [ "${VALIDATION_CASE}" = oidc.login-and-session ]; then
    if [[ "${VALIDATION_OIDC_ORIGIN}" == http://* ]]; then
      echo 'RUSTFS_IDENTITY_OPENID_ALLOW_INSECURE_TRANSPORT=true'
    fi
    cat <<EOF
RUSTFS_OUTBOUND_ALLOW_ORIGINS=${VALIDATION_OIDC_ORIGIN}
RUSTFS_IDENTITY_OPENID_ENABLE=on
RUSTFS_IDENTITY_OPENID_CONFIG_URL=${VALIDATION_OIDC_CONFIG_URL}
RUSTFS_IDENTITY_OPENID_ISSUER=${VALIDATION_OIDC_ISSUER}
RUSTFS_IDENTITY_OPENID_CLIENT_ID=rustfs-validation
RUSTFS_IDENTITY_OPENID_CLIENT_SECRET=${VALIDATION_OIDC_CLIENT_SECRET}
RUSTFS_IDENTITY_OPENID_SCOPES=openid,profile,email
RUSTFS_IDENTITY_OPENID_ROLE_POLICY=readonly
RUSTFS_IDENTITY_OPENID_ALLOWED_GROUPS=/company/devops
RUSTFS_IDENTITY_OPENID_ALLOWED_GROUPS_CLAIM=groups_direct
EOF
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

env_setup() {
  local topo="$1" url script
  resolve_topology "${topo}"
  if [ -n "${RUSTFS_API_ENDPOINT:-}" ]; then
    ENDPOINT="${RUSTFS_API_ENDPOINT}"
  fi
  url="$(resolve_package_url)"
  read -r -a nodes <<<"$(topology_nodes "${topo}")"
  log "environment setup: topology=${topo} nodes=${nodes[*]} endpoint=${ENDPOINT}"
  API_ENDPOINT="${ENDPOINT}"

  # Clean slate on all three nodes (even if only some are used by this topology).
  for node in "${NODES[@]}"; do cleanup_node "${node}"; done

  # Download + install on the nodes used by this topology.
  for node in "${nodes[@]}"; do
    script="$(cat <<EOF
set -euo pipefail
SUDO=""; [ "\$(id -u)" -ne 0 ] && SUDO="sudo -n"
\${SUDO} mkdir -p "${PACKAGES_DIR}"
PKG_TMP="\$(mktemp /tmp/rustfs-security-pkg.XXXXXX.deb)"
curl -fSL --retry 3 -o "\${PKG_TMP}" "${url}"
\${SUDO} install -m 0644 "\${PKG_TMP}" "${PACKAGES_DIR}/${PACKAGE_FILE}"
rm -f "\${PKG_TMP}"
if [ -n "${PACKAGE_SHA256}" ]; then
  echo "${PACKAGE_SHA256}  ${PACKAGES_DIR}/${PACKAGE_FILE}" | sha256sum -c - || exit 1
fi
\${SUDO} dpkg -i --force-confold "${PACKAGES_DIR}/${PACKAGE_FILE}"
\${SUDO} systemctl daemon-reload
EOF
)"
    printf '%s\n' "${script}" | run_remote "${node}"
  done

  for node in "${nodes[@]}"; do
    write_rustfs_config "${node}" "${VOLUMES}"
    ensure_volume_dirs "${node}" "${VOLUMES}"
  done

  start_and_wait_nodes "${nodes[@]}"

  if [ "${DRY_RUN}" -eq 0 ]; then
    local waited=0
    while [ "${waited}" -lt "${SERVICE_TIMEOUT}" ]; do
      if curl -fsS --max-time 5 "${ENDPOINT}/minio/health/live" >/dev/null 2>&1; then
        log "endpoint ready: ${ENDPOINT}"; break
      fi
      sleep 5; waited=$((waited+5))
    done
    [ "${waited}" -lt "${SERVICE_TIMEOUT}" ] || die "endpoint ${ENDPOINT} not ready"
    export AWS_ACCESS_KEY_ID="${ACCESS_KEY}"
    export AWS_SECRET_ACCESS_KEY="${SECRET_KEY}"
    export AWS_DEFAULT_REGION="${REGION}"
    export AWS_EC2_METADATA_DISABLED=true
  fi
}

env_teardown() {
  local topo="$1"
  log "environment teardown: ${topo}"
  for node in "${NODES[@]}"; do cleanup_node "${node}"; done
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
  local url tmp headers code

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

  # The S3-compatible admin channel accepts only the UNSIGNED-PAYLOAD signing
  # form on the functional nightlies; body-hash signing is rejected.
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
  headers="$(mktemp)"
  local curl_args=()
  [ -n "${body}" ] && curl_args+=(--data-binary "${body}" -H 'Content-Type: application/json')
  code="$(curl -sS --max-time "${API_REQUEST_TIMEOUT}" -o "${tmp}" -D "${headers}" -w '%{http_code}' \
    -H "Host: ${host_port}" \
    -H "x-amz-content-sha256: ${payload_hash}" \
    -H "x-amz-date: ${amz_date}" \
    -H "Authorization: ${auth}" \
    ${curl_args[@]+"${curl_args[@]}"} \
    -X "${method}" "${url}")" || code="000"
  printf '%s' "${code}" > "${ADMIN_API_CODE_FILE}"
  if [ "${path}" = /rustfs/admin/v3/revoke-tokens/builtin ]; then
    {
      printf 'STS-105 revoke: endpoint=%s http_status=%s signed_at=%s\n' "${API_ENDPOINT}" "${code}" "${amz_date}"
      printf '%s\n' '--- response headers ---'
      cat "${headers}"
      printf '%s\n' '--- response body ---'
      cat "${tmp}"
      printf '\n%s\n' '--- end revoke response ---'
    } >> "${STS_DIAGNOSTICS_FILE}"
  fi
  cat "${tmp}"
  rm -f "${tmp}" "${headers}"
}

admin_api_code() { cat "${ADMIN_API_CODE_FILE}"; }

assert_admin_ok() {
  local expected="$1" context="$2"
  local code
  code="$(admin_api_code)"
  [ "${code}" = "${expected}" ] || {
    assertion_failed=1
    echo "admin ${context}: expected HTTP ${expected}, got ${code}" >&2
    return 1
  }
}

# ==================== AWS / S3 helpers ====================

aws_run() {
  AWS_OUT="$(aws --endpoint-url "${ENDPOINT}" --region "${REGION}" "$@" 2>&1)"; AWS_CODE=$?
}

aws_run_as() {
  # usage: aws_run_as AK SK [TOKEN] -- args...
  local ak="$1" sk="$2" token=""
  shift 2
  if [ "${1:-}" != "--" ]; then token="$1"; shift; fi
  [ "${1:-}" = "--" ] && shift
  local env_args=(AWS_ACCESS_KEY_ID="${ak}" AWS_SECRET_ACCESS_KEY="${sk}" AWS_EC2_METADATA_DISABLED=true AWS_DEFAULT_REGION="${REGION}")
  if [ -n "${token}" ]; then env_args+=(AWS_SESSION_TOKEN="${token}"); fi
  AWS_OUT="$(env -u AWS_SESSION_TOKEN -u AWS_SECURITY_TOKEN "${env_args[@]}" aws --endpoint-url "${ENDPOINT}" --region "${REGION}" "$@" 2>&1)"; AWS_CODE=$?
}

assert_aws_ok() {
  [ "${AWS_CODE}" -eq 0 ] || { assertion_failed=1; echo "aws failed (exit ${AWS_CODE}): $*"; echo "${AWS_OUT}"; return 1; }
}

aws_error_code() {
  local line pattern='An error occurred \(([A-Za-z0-9]+)\) when calling '
  while IFS= read -r line; do
    if [[ "${line}" =~ ${pattern} ]]; then
      printf '%s\n' "${BASH_REMATCH[1]}"
      return 0
    fi
  done <<< "${AWS_OUT}"
}

assert_aws_denied() {
  local context="$1" code expected
  shift
  code="$(aws_error_code)"
  if [ "${AWS_CODE}" -ne 0 ]; then
    for expected in "$@"; do
      [ "${code}" != "${expected}" ] || return 0
    done
  fi
  assertion_failed=1
  echo "${context}: expected AWS error ($*), got exit ${AWS_CODE}, code ${code:-none}" >&2
  return 1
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

# ==================== Test harness ====================

collect_sts_server_diagnostics() {
  local since="$1" node
  local nodes=()
  read -r -a nodes <<< "$(topology_nodes "${CURRENT_TOPOLOGY}")"
  for node in "${nodes[@]}"; do
    printf 'STS-105 server node: %s\n' "${node}"
    # Collect before the suite removes the service and its log directory.
    ssh "${SSH_OPTS[@]}" -o ServerAliveInterval=5 -o ServerAliveCountMax=2 "${SSH_USER}@${node}" \
      "timeout 25s bash -s -- '${since}'" <<'REMOTE' || printf 'STS-105 server logs unavailable: %s\n' "${node}"
since="${1/T/ }"
since="${since%Z} UTC"
SUDO=()
[ "$(id -u)" -eq 0 ] || SUDO=(sudo -n)
date -u +server_time=%Y-%m-%dT%H:%M:%SZ
rustfs --version
printf '%s\n' '--- rustfs journal ---'
"${SUDO[@]}" journalctl -u rustfs --since "${since}" --no-pager -o short-iso -n 200
printf '%s\n' '--- rustfs log files (recent tails) ---'
"${SUDO[@]}" bash -o pipefail -c '
  find /var/log/rustfs -maxdepth 1 -type f -printf "%T@ %p\0" |
    sort -z -n | tail -z -n 3 | cut -z -d " " -f 2- |
    xargs -0 -r tail -v -c 65536
'
REMOTE
  done
}

declare -a FAILED_TESTS=()
declare -a CASE_RESULTS=()
PASS=0
FAIL=0
SKIP=0

run_test() {
  local id="$1" name="$2" fn="$3"
  local out="${TEST_TMP}/${id}.out"
  local started_at assertion_failed=0
  if [ -n "${SELECTED_CASES:-}" ]; then
    case ",${SELECTED_CASES:-}," in
      *",${id},"*) ;;
      *) return 0 ;;
    esac
  fi
  if [ "${DRY_RUN}" -eq 1 ]; then
    printf '  [DRY-RUN] %s %s\n' "${id}" "${name}"
    CASE_RESULTS+=("${id}|${name}|PASS")
    return 0
  fi
  if [ "${id}" = STS-105 ]; then
    started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf 'STS-105 context: topology=%s started_at=%s method=POST path=/rustfs/admin/v3/revoke-tokens/builtin\n' \
      "${CURRENT_TOPOLOGY}" "${started_at}" > "${STS_DIAGNOSTICS_FILE}"
  fi
  printf '\n--- %s %s ---\n' "${id}" "${name}"
  if "${fn}" > "${out}" 2>&1 && [ "${assertion_failed}" -eq 0 ]; then
    PASS=$((PASS+1)); printf '\033[1;32m[PASS]\033[0m %s %s\n' "${id}" "${name}"
    CASE_RESULTS+=("${id}|${name}|PASS")
  else
    FAIL=$((FAIL+1)); FAILED_TESTS+=("${id} ${name}")
    CASE_RESULTS+=("${id}|${name}|FAIL")
    printf '\033[1;31m[FAIL]\033[0m %s %s\n' "${id}" "${name}"
    sed 's/^/      | /' "${out}" | tail -50
    if [ "${id}" = STS-105 ]; then
      collect_sts_server_diagnostics "${started_at}" >> "${STS_DIAGNOSTICS_FILE}" 2>&1
    fi
  fi
  if [ "${id}" = STS-105 ]; then
    cat "${STS_DIAGNOSTICS_FILE}"
  fi
}

validation_write_evidence() {
  local evidence_dir="${VALIDATION_ARTIFACTS_DIR}/evidence/${VALIDATION_CASE}"
  mkdir -p "${evidence_dir}"
  cp "${TEST_TMP}/${VALIDATION_SOURCE_CASE_ID:-${VALIDATION_CASE}}.out" "${evidence_dir}/test.log"
  for item in validation-iam-policy.json validation-iam-observations.json; do
    if [ -f "${TEST_TMP}/${item}" ]; then cp "${TEST_TMP}/${item}" "${evidence_dir}/${item}"; fi
  done
}

validation_write_result() {
  local verdict="$1" reason="$2" cleanup_status="$3"
  local profile=single-1disk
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
  if [ "${verdict}" = PASS ] && [ "${VALIDATION_CASE}" = "iam.policy-enforcement" ]; then
    args+=(--evidence "evidence/${VALIDATION_CASE}/validation-iam-policy.json"
      --evidence "evidence/${VALIDATION_CASE}/validation-iam-observations.json")
  fi
  python3 "${args[@]}"
}

skip_test() {
  local id="$1" name="$2"
  SKIP=$((SKIP+1))
  CASE_RESULTS+=("${id}|${name}|SKIP")
  printf '\033[1;33m[SKIP]\033[0m %s %s\n' "${id}" "${name}"
}

# ==================== IAM: users / groups / policies ====================

admin_user_add() { admin_api PUT "/rustfs/admin/v3/add-user?accessKey=${1}" "" "{\"secretKey\":\"${2}\",\"status\":\"enabled\"}"; }
admin_user_remove() { admin_api DELETE "/rustfs/admin/v3/remove-user?accessKey=${1}"; }
admin_policy_add() { admin_api PUT "/rustfs/admin/v3/add-canned-policy?name=${1}" "" "${2}"; }
admin_policy_attach() { admin_api POST "/rustfs/admin/v3/idp/builtin/policy/attach" "" "{\"policies\":[\"${2}\"],\"user\":\"${1}\"}"; }
admin_policy_detach() { admin_api POST "/rustfs/admin/v3/idp/builtin/policy/detach" "" "{\"policies\":[\"${2}\"],\"user\":\"${1}\"}"; }

# IAM-101 (user CRUD lifecycle) was removed: its core assertion required the
# user-info response body to echo the access key, which was confirmed
# not-a-defect by product (rustfs/backlog#2414); the user CRUD/disappearance
# behavior is still covered by IAM-103 and the policy lifecycle by IAM-106/107.

case_iam_102_user_disable() {
  local user="sec102u" secret="sec102secret" out bucket
  bucket="sec102-location-$(openssl rand -hex 8)"
  new_bucket "${bucket}" || return 1
  out="$(admin_user_add "${user}" "${secret}")"; assert_admin_ok 200 "add-user"
  admin_policy_attach "${user}" readonly >/dev/null; assert_admin_ok 200 "grant read access"
  aws_run_as "${user}" "${secret}" -- s3api get-bucket-location --bucket "${bucket}"; assert_aws_ok "enabled user works"
  out="$(admin_api PUT "/rustfs/admin/v3/set-user-status?accessKey=${user}&status=disabled")"; assert_admin_ok 200 "disable"
  aws_run_as "${user}" "${secret}" -- s3api get-bucket-location --bucket "${bucket}"; assert_aws_denied "disabled user denied" InvalidAccessKeyId AccessDenied
  out="$(admin_api PUT "/rustfs/admin/v3/set-user-status?accessKey=${user}&status=enabled")"; assert_admin_ok 200 "enable"
  aws_run_as "${user}" "${secret}" -- s3api get-bucket-location --bucket "${bucket}"; assert_aws_ok "re-enabled user works"
  admin_user_remove "${user}" >/dev/null; assert_admin_ok 200 "cleanup user"
  aws_run s3api delete-bucket --bucket "${bucket}"; assert_aws_ok "cleanup location bucket"
}

case_iam_103_delete_invalidates() {
  local user="sec103u" secret="sec103secret" out bucket
  bucket="sec103-location-$(openssl rand -hex 8)"
  new_bucket "${bucket}" || return 1
  out="$(admin_user_add "${user}" "${secret}")"; assert_admin_ok 200 "add-user"
  admin_policy_attach "${user}" readonly >/dev/null; assert_admin_ok 200 "grant read access"
  aws_run_as "${user}" "${secret}" -- s3api get-bucket-location --bucket "${bucket}"; assert_aws_ok "user works before delete"
  out="$(admin_user_remove "${user}")"; assert_admin_ok 200 "remove-user"
  aws_run_as "${user}" "${secret}" -- s3api get-bucket-location --bucket "${bucket}"; assert_aws_denied "deleted user denied" InvalidAccessKeyId AccessDenied
  aws_run s3api delete-bucket --bucket "${bucket}"; assert_aws_ok "cleanup location bucket"
}

case_iam_105_readonly_boundary() {
  local user="sec105u" secret="sec105secret" bucket="sec105-bucket" key="hello.txt"
  local original="${TEST_TMP}/sec105-original" replacement="${TEST_TMP}/sec105-replacement"
  local downloaded="${TEST_TMP}/sec105-download"
  local result=0 bucket_created=0

  admin_user_add "${user}" "${secret}" >/dev/null
  assert_admin_ok 200 "add-user" || return 1
  if new_bucket "${bucket}"; then
    bucket_created=1
    (
      admin_policy_attach "${user}" readonly >/dev/null
      assert_admin_ok 200 "attach readonly" || exit 1
      printf 'original payload\n' > "${original}" || exit 1
      printf 'replacement payload\n' > "${replacement}" || exit 1
      aws_run s3api put-object --bucket "${bucket}" --key "${key}" --body "${original}"
      assert_aws_ok "seed readonly object" || exit 1
      aws_run_as "${user}" "${secret}" -- s3api get-object --bucket "${bucket}" --key "${key}" "${downloaded}"
      assert_aws_ok "readonly can get the object" || exit 1
      cmp "${original}" "${downloaded}" || exit 1

      aws_run_as "${user}" "${secret}" -- s3api put-object --bucket "${bucket}" --key "${key}" --body "${replacement}"
      assert_aws_denied "readonly cannot overwrite the object" AccessDenied || exit 1
      rm -f "${downloaded}" || exit 1
      aws_run s3api get-object --bucket "${bucket}" --key "${key}" "${downloaded}"
      assert_aws_ok "denied overwrite preserved the object" || exit 1
      cmp "${original}" "${downloaded}" || exit 1

      aws_run s3api put-object --bucket "${bucket}" --key "${key}" --body "${replacement}"
      assert_aws_ok "administrator can send the same PUT"
    ) || result=1
  else
    result=1
  fi
  if [ "${bucket_created}" -eq 1 ]; then
    aws_run s3api delete-object --bucket "${bucket}" --key "${key}"
    assert_aws_ok "cleanup readonly object" || result=1
    aws_run s3api delete-bucket --bucket "${bucket}"
    assert_aws_ok "cleanup readonly bucket" || result=1
  fi
  admin_user_remove "${user}" >/dev/null
  assert_admin_ok 200 "cleanup readonly user" || result=1
  return "${result}"
}

case_iam_106_custom_policy_crud() {
  local policy='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::sec106-bucket/*"]}]}'
  local out
  out="$(admin_policy_add sec106p "${policy}")"; assert_admin_ok 200 "add-canned-policy"
  out="$(admin_api GET /rustfs/admin/v3/list-canned-policies)"; assert_admin_ok 200 "list-canned-policies"
  printf '%s' "${out}" | grep -q sec106p || { echo "list missing policy"; return 1; }
  out="$(admin_api GET "/rustfs/admin/v3/info-canned-policy?name=sec106p")"; assert_admin_ok 200 "info-canned-policy"
  printf '%s' "${out}" | grep -q "s3:GetObject" || { echo "policy body did not round-trip"; return 1; }
  out="$(admin_api DELETE "/rustfs/admin/v3/remove-canned-policy?name=sec106p")"; assert_admin_ok 200 "remove-canned-policy"
  out="$(admin_api GET /rustfs/admin/v3/list-canned-policies)"; assert_admin_ok 200 "list after remove"
  if printf '%s' "${out}" | grep -q sec106p; then echo "policy still listed"; return 1; fi
}

case_iam_107_attach_detach() {
  local user="sec107u" secret="sec107secret"
  local policy='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:ListBucket"],"Resource":["arn:aws:s3:::sec107-bucket"]}]}'
  local out
  out="$(admin_user_add "${user}" "${secret}")"; assert_admin_ok 200 "add-user"
  out="$(admin_policy_add sec107p "${policy}")"; assert_admin_ok 200 "add policy"
  new_bucket sec107-bucket || return 1
  out="$(admin_policy_attach "${user}" sec107p)"; assert_admin_ok 200 "attach"
  aws_run_as "${user}" "${secret}" -- s3 ls s3://sec107-bucket; assert_aws_ok "policy grants list"
  out="$(admin_policy_detach "${user}" sec107p)"; assert_admin_ok 200 "detach"
  aws_run_as "${user}" "${secret}" -- s3 ls s3://sec107-bucket; assert_aws_denied "detached user denied" AccessDenied
  out="$(admin_policy_detach "${user}" sec107p)"; assert_admin_ok 200 "detach idempotent"
  rm_bucket sec107-bucket
  admin_user_remove "${user}" >/dev/null
}

case_iam_108_list_buckets_explicit_deny() {
  local user="sec108u" secret="sec108secret" bucket="sec108-bucket-$(openssl rand -hex 8)"
  local policy='{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":["s3:ListAllMyBuckets"],"Resource":["arn:aws:s3:::*"]},{"Effect":"Allow","Action":["s3:ListBucket","s3:GetBucketLocation"],"Resource":["arn:aws:s3:::*"]}]}'
  local out result=0
  out="$(admin_user_add "${user}" "${secret}")"; assert_admin_ok 200 "add-user" || return 1
  out="$(admin_policy_add sec108p "${policy}")"; assert_admin_ok 200 "add policy" || {
    admin_user_remove "${user}" >/dev/null
    return 1
  }
  out="$(admin_policy_attach "${user}" sec108p)"; assert_admin_ok 200 "attach policy" || {
    admin_user_remove "${user}" >/dev/null
    admin_api DELETE "/rustfs/admin/v3/remove-canned-policy?name=sec108p" >/dev/null
    return 1
  }
  if new_bucket "${bucket}"; then
    aws_run_as "${user}" "${secret}" -- s3api list-buckets
    assert_aws_denied "explicit ListAllMyBuckets deny is enforced" AccessDenied || result=1
    aws_run_as "${user}" "${secret}" -- s3api list-objects-v2 --bucket "${bucket}"
    assert_aws_ok "bucket-level listing still works" || result=1
    rm_bucket "${bucket}"
  else
    result=1
  fi
  admin_user_remove "${user}" >/dev/null
  admin_api DELETE "/rustfs/admin/v3/remove-canned-policy?name=sec108p" >/dev/null
  return "${result}"
}

case_iam_109_deny_precedence() {
  local user="sec109u" secret="sec109secret"
  local allow='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:ListBucket"],"Resource":["arn:aws:s3:::sec109-bucket"]}]}'
  local deny='{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":["s3:ListBucket"],"Resource":["arn:aws:s3:::sec109-bucket"]}]}'
  local out
  out="$(admin_user_add "${user}" "${secret}")"; assert_admin_ok 200 "add-user"
  out="$(admin_policy_add sec109-allow "${allow}")"; assert_admin_ok 200 "add allow"
  out="$(admin_policy_add sec109-deny "${deny}")"; assert_admin_ok 200 "add deny"
  new_bucket sec109-bucket || return 1
  out="$(admin_policy_attach "${user}" sec109-allow)"; assert_admin_ok 200 "attach allow"
  aws_run_as "${user}" "${secret}" -- s3api list-objects-v2 --bucket sec109-bucket
  assert_aws_ok "allow grants list before attaching deny"
  out="$(admin_api POST /rustfs/admin/v3/idp/builtin/policy/attach "" "{\"policies\":[\"sec109-allow\",\"sec109-deny\"],\"user\":\"${user}\"}")"
  assert_admin_ok 200 "attach allow+deny"
  aws_run_as "${user}" "${secret}" -- s3api list-objects-v2 --bucket sec109-bucket; assert_aws_denied "deny overrides allow" AccessDenied
  rm_bucket sec109-bucket
  admin_user_remove "${user}" >/dev/null
}

validation_iam_policy_body() {
  local user="$1" secret="$2" bucket="$3" policy_name="$4" policy="$5" out
  out="$(admin_user_add "${user}" "${secret}")"; assert_admin_ok 200 "add validation user" || return 1
  out="$(admin_policy_add "${policy_name}" "${policy}")"; assert_admin_ok 200 "add validation policy" || return 1
  out="$(admin_policy_attach "${user}" "${policy_name}")"; assert_admin_ok 200 "attach validation policy" || return 1
  printf 'validation policy attached to %s\n' "${user}"
  printf '%s\n' "${policy}" > "${TEST_TMP}/validation-iam-policy.json"
  printf 'validation-payload-%s\n' "${RUN_TOKEN}" > "${TEST_TMP}/validation-iam-source.bin"
  aws_run_as "${user}" "${secret}" -- s3api put-object --bucket "${bucket}" --key object.bin --body "${TEST_TMP}/validation-iam-source.bin"
  assert_aws_ok "allowed PUT" || return 1
  aws_run_as "${user}" "${secret}" -- s3api get-object --bucket "${bucket}" --key object.bin "${TEST_TMP}/validation-iam-read.bin"
  assert_aws_ok "allowed GET" || return 1
  cmp "${TEST_TMP}/validation-iam-source.bin" "${TEST_TMP}/validation-iam-read.bin" || return 1
  aws_run_as "${user}" "${secret}" -- s3api delete-object --bucket "${bucket}" --key object.bin
  assert_aws_denied "explicit deny DELETE" AccessDenied || return 1
  aws_run s3api get-object --bucket "${bucket}" --key object.bin "${TEST_TMP}/validation-iam-root-read.bin"
  assert_aws_ok "denied DELETE preserved object" || return 1
  cmp "${TEST_TMP}/validation-iam-source.bin" "${TEST_TMP}/validation-iam-root-read.bin" || return 1
  jq -n --arg user "${user}" --arg bucket "${bucket}" \
    --arg sha256 "$(sha256sum "${TEST_TMP}/validation-iam-source.bin" | awk '{print $1}')" \
    '{principal:$user,bucket:$bucket,allowed:["PutObject","GetObject"],explicitly_denied:"DeleteObject",object_preserved:true,payload_sha256:$sha256}' \
    > "${TEST_TMP}/validation-iam-observations.json"
}

test_validation_iam_policy_enforcement() {
  local user="valiam-${RUN_TOKEN//-/}" secret
  secret="$(openssl rand -hex 24)" || return 1
  local bucket="val-iam-${RUN_TOKEN}" policy_name="valiam-${RUN_TOKEN//-/}" result=0 out
  local policy
  policy="$(jq -nc --arg bucket "${bucket}" '{Version:"2012-10-17",Statement:[
    {Effect:"Allow",Action:["s3:PutObject","s3:GetObject"],Resource:["arn:aws:s3:::"+$bucket+"/*"]},
    {Effect:"Deny",Action:["s3:DeleteObject"],Resource:["arn:aws:s3:::"+$bucket+"/*"]}
  ]}')"
  new_bucket "${bucket}" || return 1
  validation_iam_policy_body "${user}" "${secret}" "${bucket}" "${policy_name}" "${policy}" || result=$?
  if [ -f "${TEST_TMP}/validation-iam-source.bin" ]; then
    aws_run s3api delete-object --bucket "${bucket}" --key object.bin
    [ "${AWS_CODE}" -eq 0 ] || VALIDATION_OBJECT_CLEANUP_STATUS=FAIL
  fi
  out="$(admin_user_remove "${user}")"
  assert_admin_ok 200 "remove validation user" || VALIDATION_OBJECT_CLEANUP_STATUS=FAIL
  out="$(admin_api DELETE "/rustfs/admin/v3/remove-canned-policy?name=${policy_name}")"
  assert_admin_ok 200 "remove validation policy" || VALIDATION_OBJECT_CLEANUP_STATUS=FAIL
  aws_run s3api delete-bucket --bucket "${bucket}"
  [ "${AWS_CODE}" -eq 0 ] || VALIDATION_OBJECT_CLEANUP_STATUS=FAIL
  [ "${VALIDATION_OBJECT_CLEANUP_STATUS}" = PASS ] || result=1
  return "${result}"
}

case_iam_113_access_key_list_hides_secret() {
  local user="sec113u" secret="sec113secret-xyz" out
  out="$(admin_user_add "${user}" "${secret}")"; assert_admin_ok 200 "add-user"
  out="$(admin_api GET "/rustfs/admin/v3/list-access-keys-bulk?all=true")"; assert_admin_ok 200 "list-access-keys-bulk"
  if printf '%s' "${out}" | grep -q '"secretKey"'; then echo "bulk listing exposed secretKey"; return 1; fi
  if printf '%s' "${out}" | grep -q "${secret}"; then echo "bulk listing exposed secret"; return 1; fi
  admin_user_remove "${user}" >/dev/null
}

case_iam_115_sse_condition_multipart() {
  local user="sec115u" secret="sec115secret" bucket out result=0
  local policy enc_config upload_id etag1="" etag2="" sse key
  bucket="sec115-bucket-$(openssl rand -hex 8)"
  policy="$(jq -nc --arg bucket "${bucket}" '{Version:"2012-10-17",Statement:[
    {Effect:"Allow",Action:["s3:PutObject"],Resource:["arn:aws:s3:::"+$bucket+"/tasks/*"],Condition:{StringEquals:{"s3:x-amz-server-side-encryption":"AES256"}}},
    {Effect:"Allow",Action:["s3:GetObject"],Resource:["arn:aws:s3:::"+$bucket+"/tasks/*"]}
  ]}')" || return 1
  enc_config='{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
  out="$(admin_user_add "${user}" "${secret}")"; assert_admin_ok 200 "add-user" || return 1
  out="$(admin_policy_add sec115p "${policy}")"; assert_admin_ok 200 "add policy" || {
    admin_user_remove "${user}" >/dev/null
    return 1
  }
  out="$(admin_policy_attach "${user}" sec115p)"; assert_admin_ok 200 "attach policy" || {
    admin_user_remove "${user}" >/dev/null
    admin_api DELETE "/rustfs/admin/v3/remove-canned-policy?name=sec115p" >/dev/null
    return 1
  }
  if new_bucket "${bucket}"; then
    aws_run s3api put-bucket-encryption --bucket "${bucket}" --server-side-encryption-configuration "${enc_config}"
    assert_aws_ok "enable default AES256 bucket encryption" || result=1
    printf 'plain body\n' > "${TEST_TMP}/sec115-plain"
    aws_run_as "${user}" "${secret}" -- s3api put-object --bucket "${bucket}" --key tasks/plain.bin --body "${TEST_TMP}/sec115-plain"
    assert_aws_denied "headerless PutObject must not satisfy the SSE condition" AccessDenied || result=1
    aws_run_as "${user}" "${secret}" -- s3api create-multipart-upload --bucket "${bucket}" --key tasks/plain-multipart.bin
    assert_aws_denied "headerless multipart initiation must not satisfy the SSE condition" AccessDenied || result=1
    aws_run_as "${user}" "${secret}" -- s3api put-object --bucket "${bucket}" --key tasks/single.bin --body "${TEST_TMP}/sec115-plain" --server-side-encryption AES256
    assert_aws_ok "explicit AES256 PutObject is allowed" || result=1
    printf 'part-two-body\n' > "${TEST_TMP}/sec115-part2"
    aws_run s3api put-object --bucket "${bucket}" --key tasks/source.bin --body "${TEST_TMP}/sec115-part2"
    assert_aws_ok "seed copy source" || result=1
    head -c 6291456 /dev/zero > "${TEST_TMP}/sec115-part1"
    aws_run_as "${user}" "${secret}" -- s3api create-multipart-upload --bucket "${bucket}" --key tasks/multipart.bin --server-side-encryption AES256
    if assert_aws_ok "encrypted multipart initiation is allowed"; then
      upload_id="$(jq -r '.UploadId // empty' <<< "${AWS_OUT}")"
      if [ -z "${upload_id}" ]; then
        assertion_failed=1
        echo "create-multipart-upload response omitted UploadId: ${AWS_OUT}"
        result=1
      else
        aws_run_as "${user}" "${secret}" -- s3api upload-part --bucket "${bucket}" --key tasks/multipart.bin --upload-id "${upload_id}" --part-number 1 --body "${TEST_TMP}/sec115-part1"
        if assert_aws_ok "headerless UploadPart is allowed after encrypted initiation"; then
          etag1="$(jq -r '.ETag // empty' <<< "${AWS_OUT}")"
          [ -n "${etag1}" ] || {
            assertion_failed=1
            echo "upload-part response omitted ETag: ${AWS_OUT}"
            result=1
          }
        else
          result=1
        fi
        aws_run_as "${user}" "${secret}" -- s3api upload-part-copy --bucket "${bucket}" --key tasks/multipart.bin --upload-id "${upload_id}" --part-number 2 --copy-source "${bucket}/tasks/source.bin"
        if assert_aws_ok "headerless UploadPartCopy is allowed after encrypted initiation"; then
          etag2="$(jq -r '.CopyPartResult.ETag // empty' <<< "${AWS_OUT}")"
          [ -n "${etag2}" ] || {
            assertion_failed=1
            echo "upload-part-copy response omitted CopyPartResult.ETag: ${AWS_OUT}"
            result=1
          }
        else
          result=1
        fi
        if [ -n "${etag1}" ] && [ -n "${etag2}" ]; then
          aws_run_as "${user}" "${secret}" -- s3api complete-multipart-upload --bucket "${bucket}" --key tasks/multipart.bin --upload-id "${upload_id}" --multipart-upload "{\"Parts\":[{\"ETag\":${etag1},\"PartNumber\":1},{\"ETag\":${etag2},\"PartNumber\":2}]}"
          assert_aws_ok "headerless CompleteMultipartUpload is allowed after encrypted initiation" || result=1
          aws_run_as "${user}" "${secret}" -- s3api head-object --bucket "${bucket}" --key tasks/multipart.bin
          if assert_aws_ok "HEAD completed multipart object"; then
            sse="$(jq -r '.ServerSideEncryption // empty' <<< "${AWS_OUT}")"
            [ "${sse}" = "AES256" ] || {
              assertion_failed=1
              echo "completed multipart HEAD ServerSideEncryption=${sse:-none}, expected AES256"
              result=1
            }
          else
            result=1
          fi
          aws_run_as "${user}" "${secret}" -- s3api get-object --bucket "${bucket}" --key tasks/multipart.bin --range "bytes=6291450-6291465" "${TEST_TMP}/sec115-range"
          if assert_aws_ok "ranged GET across multipart part boundary"; then
            { head -c 6 /dev/zero; head -c 10 "${TEST_TMP}/sec115-part2"; } > "${TEST_TMP}/sec115-expected"
            cmp -s "${TEST_TMP}/sec115-expected" "${TEST_TMP}/sec115-range" || {
              assertion_failed=1
              echo "ranged read across part boundary did not match original bytes"
              result=1
            }
          else
            result=1
          fi
        else
          result=1
        fi
      fi
    else
      result=1
    fi
    for key in tasks/plain.bin tasks/single.bin tasks/source.bin tasks/multipart.bin; do
      aws_run s3api delete-object --bucket "${bucket}" --key "${key}" >/dev/null
    done
    rm_bucket "${bucket}"
  else
    result=1
  fi
  admin_user_remove "${user}" >/dev/null
  admin_api DELETE "/rustfs/admin/v3/remove-canned-policy?name=sec115p" >/dev/null
  return "${result}"
}

# ==================== Service accounts ====================

create_service_account() {
  # usage: create_service_account TARGET [POLICY_JSON]; prints AK<TAB>SK
  local target="$1" policy="${2:-}"
  local body="{\"targetUser\":\"${target}\"}"
  [ -n "${policy}" ] && body="{\"targetUser\":\"${target}\",\"policy\":${policy}}"
  local out
  out="$(admin_api PUT /rustfs/admin/v3/add-service-accounts "" "${body}")"
  assert_admin_ok 200 "add-service-accounts" || return 1
  printf '%s' "${out}" | jq -r '.credentials.accessKey + "\t" + .credentials.secretKey'
}

case_sa_101_create_and_use() {
  local sa
  sa="$(create_service_account "${ACCESS_KEY}")" || return 1
  local sa_ak="${sa%%$'\t'*}" sa_sk="${sa#*$'\t'}"
  aws_run_as "${sa_ak}" "${sa_sk}" -- s3 ls; assert_aws_ok "service account can list buckets"
  admin_api DELETE "/rustfs/admin/v3/delete-service-account?accessKey=${sa_ak}" >/dev/null
}

case_sa_103_parent_boundary() {
  local user="sec103p" secret="sec103secret" out
  local policy='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject"],"Resource":["arn:aws:s3:::sec103p-bucket/*"]}]}'
  out="$(admin_user_add "${user}" "${secret}")"; assert_admin_ok 200 "add-user"
  out="$(admin_policy_attach "${user}" readonly)"; assert_admin_ok 200 "attach readonly"
  new_bucket sec103p-bucket || return 1
  local sa
  sa="$(create_service_account "${user}" "${policy}")" || return 1
  local sa_ak="${sa%%$'\t'*}" sa_sk="${sa#*$'\t'}"
  printf 'authorization fixture\n' > "${TEST_TMP}/sec103p-payload" || return 1
  aws_run_as "${sa_ak}" "${sa_sk}" -- s3api put-object --bucket sec103p-bucket --key hello.txt --body "${TEST_TMP}/sec103p-payload"
  assert_aws_denied "service account cannot exceed readonly parent" AccessDenied
  admin_api DELETE "/rustfs/admin/v3/delete-service-account?accessKey=${sa_ak}" >/dev/null
  rm_bucket sec103p-bucket
  admin_user_remove "${user}" >/dev/null
}

case_sa_104_delete_invalidates() {
  local sa
  sa="$(create_service_account "${ACCESS_KEY}")" || return 1
  local sa_ak="${sa%%$'\t'*}" sa_sk="${sa#*$'\t'}"
  aws_run_as "${sa_ak}" "${sa_sk}" -- s3 ls; assert_aws_ok "service account works"
  local out
  out="$(admin_api DELETE "/rustfs/admin/v3/delete-service-account?accessKey=${sa_ak}")"; assert_admin_ok 200 "delete-service-account"
  aws_run_as "${sa_ak}" "${sa_sk}" -- s3 ls; assert_aws_denied "deleted service account denied" InvalidAccessKeyId AccessDenied
}

# ==================== STS ====================

assume_role() {
  # usage: assume_role [AK] [SK] [DURATION]; prints AWSAK<TAB>AWSK<TAB>TOKEN<TAB>EXPIRATION
  local ak="${1:-${ACCESS_KEY}}" sk="${2:-${SECRET_KEY}}" duration="${3:-900}"
  aws_run_as "${ak}" "${sk}" -- sts assume-role \
    --role-arn arn:aws:iam::123456789012:role/test \
    --role-session-name secsts \
    --duration-seconds "${duration}"
  [ "${AWS_CODE}" -eq 0 ] || return 1
  printf '%s' "${AWS_OUT}" | jq -r '.Credentials.AccessKeyId + "\t" + .Credentials.SecretAccessKey + "\t" + .Credentials.SessionToken + "\t" + .Credentials.Expiration'
}

case_sts_101_assume_role() {
  local creds
  creds="$(assume_role)" || { echo "AssumeRole failed"; return 1; }
  local sts_ak sts_sk sts_token sts_exp
  IFS=$'\t' read -r sts_ak sts_sk sts_token sts_exp <<<"${creds}"
  aws_run_as "${sts_ak}" "${sts_sk}" "${sts_token}" -- s3 ls; assert_aws_ok "STS credentials can list buckets"
}

case_sts_102_duration_clamp() {
  local creds
  creds="$(assume_role "${ACCESS_KEY}" "${SECRET_KEY}" 604800)" || { echo "AssumeRole with 7d failed"; return 1; }
  local sts_ak sts_sk sts_token sts_exp
  IFS=$'\t' read -r sts_ak sts_sk sts_token sts_exp <<<"${creds}"
  local expiry_epoch now_epoch max_epoch
  expiry_epoch="$(date -u -d "${sts_exp}" +%s)"
  now_epoch="$(date -u +%s)"
  max_epoch=$(( now_epoch + 12 * 3600 + 120 ))
  [ "${expiry_epoch}" -le "${max_epoch}" ] || {
    echo "expected DurationSeconds clamped to 12h, got expiry ${sts_exp}" >&2
    return 1
  }
}

case_sts_104_temp_boundary() {
  local user="sec104u" secret="sec104secret" out
  local policy='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["sts:AssumeRole"],"Resource":["arn:aws:s3:::*"]},{"Effect":"Allow","Action":["s3:ListBucket"],"Resource":["arn:aws:s3:::sec104-a-bucket"]}]}'
  out="$(admin_user_add "${user}" "${secret}")"; assert_admin_ok 200 "add-user"
  out="$(admin_policy_add sec104p "${policy}")"; assert_admin_ok 200 "add policy"
  out="$(admin_policy_attach "${user}" sec104p)"; assert_admin_ok 200 "attach"
  new_bucket sec104-a-bucket || return 1
  new_bucket sec104-b-bucket || return 1
  local creds
  creds="$(assume_role "${user}" "${secret}")" || { echo "user AssumeRole failed"; return 1; }
  local sts_ak sts_sk sts_token sts_exp
  IFS=$'\t' read -r sts_ak sts_sk sts_token sts_exp <<<"${creds}"
  aws_run_as "${sts_ak}" "${sts_sk}" "${sts_token}" -- s3 ls s3://sec104-a-bucket; assert_aws_ok "STS creds can list allowed bucket"
  printf 'authorization fixture\n' > "${TEST_TMP}/sec104-payload" || return 1
  aws_run_as "${sts_ak}" "${sts_sk}" "${sts_token}" -- s3api put-object --bucket sec104-b-bucket --key hello.txt --body "${TEST_TMP}/sec104-payload"
  assert_aws_denied "STS creds cannot exceed identity scope" AccessDenied
  rm_bucket sec104-a-bucket
  rm_bucket sec104-b-bucket
  admin_user_remove "${user}" >/dev/null
}

case_sts_105_revoke() {
  local creds
  creds="$(assume_role)" || { echo "AssumeRole failed"; return 1; }
  local sts_ak sts_sk sts_token sts_exp out
  IFS=$'\t' read -r sts_ak sts_sk sts_token sts_exp <<<"${creds}"
  aws_run_as "${sts_ak}" "${sts_sk}" "${sts_token}" -- s3 ls; assert_aws_ok "STS creds work before revoke" || return 1
  out="$(admin_api POST "/rustfs/admin/v3/revoke-tokens/builtin?user=${ACCESS_KEY}&fullRevoke=true")"; assert_admin_ok 200 "revoke-tokens" || return 1
  printf '%s' "${out}" | jq -e '.revoked | numbers | select(. > 0 and floor == .)' >/dev/null 2>&1 || {
    echo "revoke-tokens did not report a positive revoked count" >&2
    return 1
  }
  aws_run_as "${sts_ak}" "${sts_sk}" "${sts_token}" -- s3 ls
  {
    printf 'STS-105 post-revoke: aws_exit=%s\n' "${AWS_CODE}"
    printf '%s\n' "${AWS_OUT}"
  } >> "${STS_DIAGNOSTICS_FILE}"
  assert_aws_denied "STS creds invalid after revoke" InvalidAccessKeyId AccessDenied || return 1
  printf 'STS-105 post-revoke: aws_exit=%s error_code=%s\n' "${AWS_CODE}" "$(aws_error_code)" >> "${STS_DIAGNOSTICS_FILE}"
}

# Issue #9279 uses an S3-scoped SigV4 POST, rather than the AWS CLI's STS
# signer. Also verify every returned field and use the temporary credentials.
case_sts_106_root_query() {
  RUSTFS_ACCESS_KEY="${ACCESS_KEY}" RUSTFS_SECRET_KEY="${SECRET_KEY}" \
    python3 "${SCRIPT_DIR}/scripts/sts_root_regression.py" --endpoint "${ENDPOINT}"
}

sts_root_startup_case() {
  # The installed candidate runs on loopback with private temporary data and
  # credentials. The helper always stops its own process; systemd and the
  # topology's root credentials/data are never changed for these cases.
  local option options=()
  for option in "${SSH_OPTS[@]}"; do options+=("--ssh-option=${option}"); done
  python3 "${SCRIPT_DIR}/scripts/sts_root_regression.py" \
    --ssh-target "${SSH_USER}@${NODES[0]}" "${options[@]}" \
    --rustfs-bin /usr/bin/rustfs --case "$1"
}

case_sts_107_short_root_secret() {
  sts_root_startup_case secret-4
}

case_sts_108_seven_byte_root_secret() {
  sts_root_startup_case secret-7
}

case_sts_109_short_root_access_key() {
  sts_root_startup_case access-2
}

case_sts_110_minimum_root_credentials() {
  sts_root_startup_case minimum
}

case_sts_111_eight_byte_root_secret() {
  sts_root_startup_case secret-8
}

case_sts_112_utf8_root_secret() {
  sts_root_startup_case secret-8-utf8
}

# Issue #9730: browser/SDK presigned POST signed with STS AssumeRole credentials
# carries x-amz-security-token in the multipart form rather than an HTTP header.
case_sts_113_post_object_form_session_token() {
  local bucket="sts113-post-bucket" key="a.txt"
  local tampered_key="tampered-token.txt" missing_key="missing-token.txt"
  local downloaded="${TEST_TMP}/sts113-downloaded" expected="${TEST_TMP}/sts113-expected"
  local creds sts_ak sts_sk sts_token sts_exp
  local bucket_created=0 object_created=0 result=0

  if new_bucket "${bucket}"; then
    bucket_created=1
    if creds="$(assume_role)"; then
      IFS=$'\t' read -r sts_ak sts_sk sts_token sts_exp <<<"${creds}"
      printf 'hello' > "${expected}" || result=1
      if [ "${result}" -eq 0 ] && STS113_ENDPOINT="${ENDPOINT}" STS113_REGION="${REGION}" \
        STS113_BUCKET="${bucket}" STS113_KEY="${key}" \
        STS113_TAMPERED_KEY="${tampered_key}" STS113_MISSING_KEY="${missing_key}" \
        STS113_AK="${sts_ak}" STS113_SK="${sts_sk}" STS113_TOKEN="${sts_token}" \
        python3 - <<'PY'
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET


def sign_part(key: bytes, value: str) -> bytes:
    return hmac.new(key, value.encode("utf-8"), hashlib.sha256).digest()


def signing_key(secret: str, day: str, region: str) -> bytes:
    key = ("AWS4" + secret).encode("utf-8")
    for part in (day, region, "s3", "aws4_request"):
        key = sign_part(key, part)
    return key


def post_form(endpoint: str, region: str, bucket: str, ak: str, sk: str,
              fields: list[tuple[str, str]], payload: bytes,
              extra_headers: dict[str, str] | None = None) -> tuple[int, str]:
    now = datetime.now(timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    day = amz_date[:8]
    credential = f"{ak}/{day}/{region}/s3/aws4_request"
    expiration = (now + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    all_fields = [
        ("bucket", bucket),
        ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
        ("x-amz-credential", credential),
        ("x-amz-date", amz_date),
        *fields,
    ]
    conditions = [{name: value} for name, value in all_fields]
    conditions.append(["content-length-range", 1, 1024])
    policy_b64 = base64.b64encode(
        json.dumps({"expiration": expiration, "conditions": conditions}, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    signature = hmac.new(signing_key(sk, day, region), policy_b64.encode("ascii"), hashlib.sha256).hexdigest()
    all_fields.extend([("policy", policy_b64), ("x-amz-signature", signature)])

    boundary = "----RustFSSts113Boundary9730"
    parts = bytearray()
    for name, value in all_fields:
        parts.extend(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n".encode("utf-8"))
    parts.extend(
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n"
        f"Content-Type: application/octet-stream\r\n\r\n".encode("utf-8")
    )
    parts.extend(payload)
    parts.extend(f"\r\n--{boundary}--\r\n".encode("utf-8"))

    headers = {"Content-Type": f"multipart/form-data; boundary={boundary}", "Content-Length": str(len(parts))}
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(f"{endpoint.rstrip('/')}/{bucket}", data=bytes(parts), headers=headers, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=15) as resp:
            return resp.status, ""
    except urllib.error.HTTPError as err:
        raw = err.read(65536)
        code = ""
        try:
            code = ET.fromstring(raw).findtext(".//{*}Code", default="")
        except ET.ParseError:
            code = ""
        return err.code, code


endpoint = os.environ["STS113_ENDPOINT"]
region = os.environ["STS113_REGION"]
bucket = os.environ["STS113_BUCKET"]
key = os.environ["STS113_KEY"]
tampered_key = os.environ["STS113_TAMPERED_KEY"]
missing_key = os.environ["STS113_MISSING_KEY"]
ak = os.environ["STS113_AK"]
sk = os.environ["STS113_SK"]
token = os.environ["STS113_TOKEN"]
allowed_denial_codes = {"InvalidAccessKeyId", "InvalidToken"}

status, err_code = post_form(
    endpoint, region, bucket, ak, sk,
    [("key", key), ("x-amz-security-token", token)],
    b"hello",
)
if status != 204:
    print(f"STS-113 form-only PostObject expected HTTP 204, got {status} ({err_code or 'no-code'})", file=sys.stderr)
    sys.exit(1)

tampered = token[:-1] + ("a" if token[-1:] != "a" else "b")
bad_status, bad_code = post_form(
    endpoint, region, bucket, ak, sk,
    [("key", tampered_key), ("x-amz-security-token", tampered)],
    b"hello",
    extra_headers={"x-amz-security-token": token},
)
if bad_status != 403 or bad_code not in allowed_denial_codes:
    print(
        f"STS-113 tampered form token expected HTTP 403 InvalidAccessKeyId/InvalidToken, got {bad_status} ({bad_code or 'no-code'})",
        file=sys.stderr,
    )
    sys.exit(1)

missing_status, missing_code = post_form(
    endpoint, region, bucket, ak, sk,
    [("key", missing_key)],
    b"hello",
    extra_headers={"x-amz-security-token": token},
)
if missing_status != 403 or missing_code not in allowed_denial_codes:
    print(
        f"STS-113 missing form token expected HTTP 403 InvalidAccessKeyId/InvalidToken, got {missing_status} ({missing_code or 'no-code'})",
        file=sys.stderr,
    )
    sys.exit(1)
PY
      then
        object_created=1
        aws_run s3api get-object --bucket "${bucket}" --key "${key}" "${downloaded}"
        if ! assert_aws_ok "read PostObject uploaded with STS form session token" || ! cmp -s "${expected}" "${downloaded}"; then
          echo "STS-113 stored PostObject payload mismatch" >&2
          result=1
        fi
        aws_run s3api head-object --bucket "${bucket}" --key "${tampered_key}"
        assert_aws_denied "STS-113 tampered form token must not persist object" 404 NotFound NoSuchKey || result=1
        aws_run s3api head-object --bucket "${bucket}" --key "${missing_key}"
        assert_aws_denied "STS-113 missing form token must not persist object" 404 NotFound NoSuchKey || result=1
      else
        result=1
      fi
    else
      echo "STS-113 AssumeRole failed" >&2
      result=1
    fi
  else
    result=1
  fi

  if [ "${bucket_created}" -eq 1 ]; then
    if [ "${object_created}" -eq 1 ]; then
      aws_run s3api delete-object --bucket "${bucket}" --key "${key}"
      assert_aws_ok "cleanup STS-113 uploaded object" || result=1
    else
      aws_run s3api delete-object --bucket "${bucket}" --key "${key}" 2>/dev/null || true
    fi
    aws_run s3api delete-object --bucket "${bucket}" --key "${tampered_key}" 2>/dev/null || true
    aws_run s3api delete-object --bucket "${bucket}" --key "${missing_key}" 2>/dev/null || true
    aws_run s3api delete-bucket --bucket "${bucket}"
    assert_aws_ok "cleanup STS-113 bucket" || result=1
  fi
  return "${result}"
}

# ==================== OIDC / SSO ====================

case_oidc_102_validate_rejects_bad_config() {
  local body='{"provider_id":"bad","enabled":true,"display_name":"bad","config_url":"http://127.0.0.1:1/nope","client_id":"nope","scopes":["openid"]}'
  local code
  admin_api POST /rustfs/admin/v3/oidc/validate "" "${body}" >/dev/null
  code="$(admin_api_code)"
  if [ "${code}" != "400" ] && [ "${code}" != "403" ]; then
    assertion_failed=1
    echo "validate with unreachable config_url returned HTTP ${code} (want 400 or 403)" >&2
    return 1
  fi
}

case_oidc_108_reject_garbage_jwt() {
  local expired_jwt
  expired_jwt="$(python3 - <<'PY'
import base64
import json
import time

def b64(data: dict) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

header = b64({"alg": "none", "typ": "JWT"})
claims = b64({"iss": "https://idp.invalid", "aud": "rustfs", "exp": int(time.time()) - 3600})
print(f"{header}.{claims}.")
PY
)"
  aws_run sts assume-role-with-web-identity \
    --role-arn arn:aws:iam::123456789012:role/test \
    --role-session-name sec108 \
    --duration-seconds 900 \
    --web-identity-token "${expired_jwt}"
  assert_aws_denied "expired/garbage web identity token" AccessDenied
}

remote_rustfs_binary_path() {
  local node="${NODES[0]}"
  ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" \
    'if command -v rustfs >/dev/null 2>&1; then command -v rustfs; elif [ -x /usr/bin/rustfs ]; then echo /usr/bin/rustfs; elif [ -x /usr/local/bin/rustfs ]; then echo /usr/local/bin/rustfs; fi' \
    2>/dev/null | tr -d '\r' | head -n 1 || true
}

case_oidc_103_keycloak_live() {
  local script="${RUSTFS_SECURITY_OIDC_LIVE_SCRIPT:-}"
  [ -n "${script}" ] && [ -f "${script}" ] || { echo "oidc_keycloak_live.sh missing (set RUSTFS_SECURITY_OIDC_LIVE_SCRIPT)" >&2; return 1; }
  local binary remote_bin
  binary="$(command -v rustfs || true)"
  if [ -z "${binary}" ]; then
    remote_bin="$(remote_rustfs_binary_path)"
    [ -n "${remote_bin}" ] || { echo "rustfs binary not found locally or on ${NODES[0]}" >&2; return 1; }
    binary="${TEST_TMP}/rustfs-oidc-bin"
    scp -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -P "${SSH_PORT}" \
      "${SSH_USER}@${NODES[0]}:${remote_bin}" "${binary}" >/dev/null 2>&1 \
      || { echo "failed to stage ${remote_bin} from ${NODES[0]}" >&2; return 1; }
    chmod +x "${binary}"
  fi
  bash "${script}" "${binary}"
}

# ==================== Report ====================

detect_rustfs_version() {
  local node="${NODES[0]}" out
  [ "${DRY_RUN}" -eq 1 ] && { printf 'N/A'; return 0; }
  out="$(ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" 'rustfs --version' 2>/dev/null | tr -d '\r' | head -n 1 || true)"
  printf '%s' "${out:-N/A}"
}

write_report() {
  local package_source="${PACKAGE_URL:-$(resolve_package_url)}"
  local outcome
  outcome="success"
  [ "${FAIL}" -eq 0 ] || outcome="failure"
  {
    echo "# RustFS security test report"
    echo ""
    echo "- Run: ${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY:-rustfs/rustfs}/actions/runs/${GITHUB_RUN_ID:-local}"
    echo "- Trigger: ${GITHUB_EVENT_NAME:-local}"
    echo "- Package: ${package_source}"
    echo "- RustFS Version: ${RUSTFS_VERSION_INFO:-N/A}"
    echo "- Test Scripts Commit: ${TEST_SCRIPT_REVISION:-unknown}"
    echo "- Test Step Outcome: ${outcome}"
    echo "- Result: ${PASS} passed / ${FAIL} failed / ${SKIP} skipped"
    echo ""
  } > "${REPORT_FILE}"

  cat "${REPORT_SECTIONS_FILE}" >> "${REPORT_FILE}"

  if [ "${#FAILED_TESTS[@]}" -gt 0 ]; then
    echo "## Failure details" >> "${REPORT_FILE}"
    echo "" >> "${REPORT_FILE}"
    for failure in "${FAILED_TESTS[@]}"; do
      id="${failure%% *}"
      {
        echo "### ${failure}"
        echo ""
        echo '```text'
        tail -n 40 "${TEST_TMP}/${id}.out" 2>/dev/null || true
        echo '```'
      } >> "${REPORT_FILE}"
    done
  else
    echo "All security cases passed." >> "${REPORT_FILE}"
  fi

  cat "${REPORT_FILE}" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
}

record_topology_results() {
  local topo="$1" id desc result
  {
    echo "## Topology: ${topo}"
    echo ""
    echo "| ID | Case | Result |"
    echo "|---|---|---|"
  } >> "${REPORT_SECTIONS_FILE}"
  for entry in "${CASE_RESULTS[@]}"; do
    IFS='|' read -r id desc result <<<"${entry}"
    echo "| ${id} | ${desc} | ${result} |" >> "${REPORT_SECTIONS_FILE}"
  done
  echo "" >> "${REPORT_SECTIONS_FILE}"
  if [ -s "${STS_DIAGNOSTICS_FILE}" ]; then
    {
      echo "### STS-105 diagnostics"
      echo ''
      echo '```text'
      cat "${STS_DIAGNOSTICS_FILE}"
      echo '```'
      echo ''
    } >> "${REPORT_SECTIONS_FILE}"
  fi
}

# ==================== Runner ====================

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --all-topologies) SELECTED_TOPOLOGIES=("${TOPO_SINGLE_SINGLE}" "${TOPO_SINGLE_MULTI}" "${TOPO_MULTI_MULTI}") ;;
      --topology) [ "$#" -ge 2 ] || die "--topology requires a value"; SELECTED_TOPOLOGIES+=("$2"); shift ;;
      --package-url) [ "$#" -ge 2 ] || die "--package-url requires a value"; PACKAGE_URL="$2"; shift ;;
      --version) [ "$#" -ge 2 ] || die "--version requires a value"; RUSTFS_VERSION="$2"; shift ;;
      --oidc-live) OIDC_LIVE=1 ;;
      --validation-case) [ "$#" -ge 2 ] || die "--validation-case requires a value"; VALIDATION_CASE="$2"; shift ;;
      --cases) [ "$#" -ge 2 ] || die "--cases requires a value"; SELECTED_CASES="${SELECTED_CASES:+${SELECTED_CASES},}$2"; shift ;;
      --validation-artifacts-dir) [ "$#" -ge 2 ] || die "--validation-artifacts-dir requires a value"; VALIDATION_ARTIFACTS_DIR="$2"; shift ;;
      --candidate-manifest) [ "$#" -ge 2 ] || die "--candidate-manifest requires a value"; VALIDATION_CANDIDATE_MANIFEST="$2"; shift ;;
      --testing-commit) [ "$#" -ge 2 ] || die "--testing-commit requires a value"; VALIDATION_TESTING_COMMIT="$2"; shift ;;
      --log-file) [ "$#" -ge 2 ] || die "--log-file requires a value"; LOG_FILE="$2"; shift ;;
      --keep-env) KEEP_ENV=1 ;;
      -y) ASSUME_YES=1 ;;
      --dry-run) DRY_RUN=1 ;;
      *) die "unknown option: $1" ;;
    esac
    shift
  done
  if [ -n "${VALIDATION_CASE}" ]; then
    case "${VALIDATION_CASE}" in
      iam.policy-enforcement) ;;
      source-procedure.security.*)
        VALIDATION_SOURCE_CASE_ID="$(printf '%s' "${VALIDATION_CASE#source-procedure.security.}" | tr '[:lower:]' '[:upper:]')"
        SELECTED_CASES="${VALIDATION_SOURCE_CASE_ID}" ;;
      *) die "unknown validation case: ${VALIDATION_CASE}" ;;
    esac
    RUN_TOKEN="$(date -u +%y%m%d%H%M%S)-$$"
    [ "${#SELECTED_TOPOLOGIES[@]}" -eq 0 ] || die "--validation-case chooses its topology"
    [ "${KEEP_ENV}" -eq 0 ] || die "--validation-case requires environment teardown"
    SELECTED_TOPOLOGIES=("${TOPO_SINGLE_SINGLE}")
    if [ "${DRY_RUN}" -eq 0 ]; then
      [ -n "${VALIDATION_ARTIFACTS_DIR}" ] || die "--validation-artifacts-dir required"
      [ -n "${VALIDATION_CANDIDATE_MANIFEST}" ] || die "--candidate-manifest required"
      [ -n "${VALIDATION_TESTING_COMMIT}" ] || die "--testing-commit required"
      [ ! -e "${VALIDATION_ARTIFACTS_DIR}" ] || die "validation artifacts directory already exists"
      PACKAGE_URL="$(jq -er '.package_url' "${VALIDATION_CANDIDATE_MANIFEST}")" || die "candidate URL missing"
      PACKAGE_SHA256="$(jq -er '.package_sha256' "${VALIDATION_CANDIDATE_MANIFEST}")" || die "candidate package SHA missing"
      [[ "${PACKAGE_SHA256}" =~ ^[0-9a-f]{64}$ ]] || die "invalid candidate package SHA"
      jq -e '.source_sha | test("^[0-9a-f]{40}$")' "${VALIDATION_CANDIDATE_MANIFEST}" >/dev/null || die "candidate source commit missing"
      [ "${VALIDATION_TESTING_COMMIT}" = "$(git -C "${SCRIPT_DIR}" rev-parse HEAD)" ] || die "testing commit does not match checkout"
      mkdir -p "${VALIDATION_ARTIFACTS_DIR}"
    fi
  fi
  [ "${#SELECTED_TOPOLOGIES[@]}" -gt 0 ] || die "select a topology (--topology <name>) or --all-topologies"
}

run_security_cases() {
  run_test IAM-102 "enable/disable user revokes access" case_iam_102_user_disable
  run_test IAM-103 "user deletion invalidates credentials" case_iam_103_delete_invalidates
  run_test IAM-105 "builtin readonly policy boundary" case_iam_105_readonly_boundary
  run_test IAM-106 "custom policy CRUD" case_iam_106_custom_policy_crud
  run_test IAM-107 "policy attach/detach (idempotent)" case_iam_107_attach_detach
  run_test IAM-108 "explicit ListAllMyBuckets deny is enforced" case_iam_108_list_buckets_explicit_deny
  run_test IAM-109 "deny precedence over allow" case_iam_109_deny_precedence
  run_test IAM-113 "access-key bulk listing hides secrets" case_iam_113_access_key_list_hides_secret
  run_test IAM-115 "SSE condition applies to multipart uploads" case_iam_115_sse_condition_multipart
  run_test SA-101 "service account create and use" case_sa_101_create_and_use
  run_test SA-103 "service account cannot exceed parent" case_sa_103_parent_boundary
  run_test SA-104 "service account deletion invalidates" case_sa_104_delete_invalidates
  run_test STS-101 "AssumeRole returns usable credentials" case_sts_101_assume_role
  run_test STS-102 "AssumeRole duration clamped to 12h" case_sts_102_duration_clamp
  run_test STS-104 "temporary credentials respect identity scope" case_sts_104_temp_boundary
  run_test STS-105 "revoke-tokens invalidates temporary credentials" case_sts_105_revoke
  run_test STS-106 "root signed Query AssumeRole returns usable credentials (#9279)" case_sts_106_root_query
  run_test STS-107 "startup rejects a 4-byte root secret (#9279)" case_sts_107_short_root_secret
  run_test STS-108 "startup rejects a 7-byte root secret (#9279)" case_sts_108_seven_byte_root_secret
  run_test STS-109 "startup rejects a 2-byte root access key (#9279)" case_sts_109_short_root_access_key
  run_test STS-110 "3-byte access key and 8-byte secret support AssumeRole (#9279)" case_sts_110_minimum_root_credentials
  run_test STS-111 "root with an 8-byte secret supports AssumeRole (#9279)" case_sts_111_eight_byte_root_secret
  run_test STS-112 "root secret minimum counts UTF-8 bytes (#9279)" case_sts_112_utf8_root_secret
  run_test STS-113 "STS-signed PostObject accepts form x-amz-security-token (#9730)" case_sts_113_post_object_form_session_token
  run_test OIDC-102 "OIDC validate rejects bad provider config" case_oidc_102_validate_rejects_bad_config
  run_test OIDC-108 "STS rejects expired/garbage web identity token" case_oidc_108_reject_garbage_jwt
  if [ "${OIDC_LIVE}" -eq 1 ] && [ "${OIDC_RUN}" -eq 0 ]; then
    OIDC_RUN=1
    local has_rustfs=0
    if command -v rustfs >/dev/null 2>&1; then
      has_rustfs=1
    elif [ "${DRY_RUN}" -eq 0 ] && [ -n "$(remote_rustfs_binary_path)" ]; then
      has_rustfs=1
    fi
    if command -v docker >/dev/null 2>&1 && [ "${has_rustfs}" -eq 1 ]; then
      run_test OIDC-103 "live Keycloak SSO discovery/JWT/STS" case_oidc_103_keycloak_live
    else
      skip_test OIDC-103 "live Keycloak SSO discovery/JWT/STS (docker and rustfs on runner or ${NODES[0]} required)"
    fi
  else
    skip_test OIDC-103 "live Keycloak SSO discovery/JWT/STS (run once per suite)"
  fi
}

main() {
  parse_args "$@"
  [ -f "${SCRIPT_DIR}/scripts/sts_root_regression.py" ] || die "missing scripts/sts_root_regression.py"
  need_cmd ssh "openssh client"
  need_cmd curl "curl"
  need_cmd openssl "openssl"
  need_cmd aws "aws cli"
  need_cmd jq "jq"
  need_cmd cmp "cmp"
  need_cmd python3 "python3"
  if [ -n "${VALIDATION_CASE}" ]; then need_cmd rc "rc client provenance"; fi
  TEST_SCRIPT_REVISION="$(git -C "${SCRIPT_DIR}" rev-parse HEAD 2>/dev/null || printf unknown)"
  log "test scripts commit: ${TEST_SCRIPT_REVISION}"
  if [ "${DRY_RUN}" -eq 0 ]; then
    bash --version | head -1
    curl --version | head -1
    aws --version
  fi

  confirm "Run security suite on topologies: ${SELECTED_TOPOLOGIES[*]}?"

  for topo in "${SELECTED_TOPOLOGIES[@]}"; do
    CURRENT_TOPOLOGY="${topo}"
    log "===== topology ${topo} ====="
    if [ -n "${VALIDATION_CASE}" ] && [ "${DRY_RUN}" -eq 0 ]; then
      validation_write_result RUNNING "validation case started" PENDING
    fi
    env_setup "${topo}"
    if [ -n "${VALIDATION_CASE}" ] && [ "${DRY_RUN}" -eq 0 ]; then
      VALIDATION_BINARY_SHA256="$(printf 'sudo -n sha256sum /proc/$(systemctl show -p MainPID --value rustfs)/exe\n' | run_remote "${NODES[0]}" | awk '{print $1}')"
      [[ "${VALIDATION_BINARY_SHA256}" =~ ^[0-9a-f]{64}$ ]] || die "installed RustFS binary SHA-256 unavailable"
      if [[ "${VALIDATION_CASE}" == source-procedure.* ]]; then
        RUSTFS_ACCESS_KEY="${ACCESS_KEY}" RUSTFS_SECRET_KEY="${SECRET_KEY}" python3 "${SCRIPT_DIR}/scripts/validation_topology.py" \
          --endpoint="${ENDPOINT}" --case-id "${VALIDATION_CASE}" --binary-sha256 "${VALIDATION_BINARY_SHA256}" \
          --output "${VALIDATION_ARTIFACTS_DIR}/evidence/${VALIDATION_CASE}/topology.json" || warn "running topology could not be verified"
      fi
    fi
    if [ -z "${RUSTFS_VERSION_INFO}" ]; then
      RUSTFS_VERSION_INFO="$(detect_rustfs_version)"
    fi
    CASE_RESULTS=()
    if [ "${VALIDATION_CASE}" = "iam.policy-enforcement" ]; then
      run_test "${VALIDATION_CASE}" "PolicyEnforcement" test_validation_iam_policy_enforcement
    else
      run_security_cases
    fi
    record_topology_results "${topo}"
    local cleanup_status=PASS
    if [ "${KEEP_ENV}" -eq 0 ]; then env_teardown "${topo}" || cleanup_status=FAIL; fi
    if [ "${VALIDATION_OBJECT_CLEANUP_STATUS}" != PASS ]; then cleanup_status=FAIL; fi
    if [ -n "${VALIDATION_CASE}" ] && [ "${DRY_RUN}" -eq 0 ]; then
      validation_write_evidence
      if [ "${FAIL}" -eq 0 ] && [ "${cleanup_status}" = PASS ]; then
        validation_write_result PASS "" PASS
      elif [ "${FAIL}" -eq 0 ]; then
        validation_write_result INFRA_ERROR "environment teardown failed" FAIL
      else
        validation_write_result FAIL "IAM assertion failed; inspect evidence" "${cleanup_status}"
      fi
    fi
  done

  write_report

  if [ "${FAIL}" -gt 0 ]; then
    KEEP_TMP=1
    echo "security suite: ${PASS} passed, ${FAIL} failed, ${SKIP} skipped" >&2
    return 1
  fi
  echo "security suite: ${PASS} passed, ${FAIL} failed, ${SKIP} skipped"
}

run_main() {
  local log_file="" index
  local -a args=("$@")
  for ((index=0; index<${#args[@]}; index++)); do
    if [ "${args[index]}" = "--log-file" ]; then
      log_file="${args[index+1]:-}"
    fi
  done
  if [ -n "${log_file}" ]; then
    command -v tee >/dev/null 2>&1 || die "missing command: tee (required by --log-file)"
    mkdir -p "$(dirname "${log_file}")"
    set +e
    main "$@" 2>&1 | tee -a "${log_file}"
    local suite_rc=${PIPESTATUS[0]} tee_rc=${PIPESTATUS[1]}
    set -e
    [ "${suite_rc}" -eq 0 ] || exit "${suite_rc}"
    exit "${tee_rc}"
  fi
  main "$@"
}

if [ "${RUSTFS_SECURITY_SCRIPT_SOURCE_ONLY:-0}" != 1 ]; then
  run_main "$@"
fi

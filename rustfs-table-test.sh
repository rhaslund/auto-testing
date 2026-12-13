#!/usr/bin/env bash
# rustfs-table-test.sh — S3 Tables (Iceberg REST Catalog) functional suite.
#
# Covers the RustFS table catalog on the shared multi-node fleet:
#   - enable/get table bucket (custom REST endpoint PUT/GET {rest}/v1/buckets/{b})
#   - namespace & table CRUD through the Iceberg REST catalog API
#   - reserved-prefix protection for table buckets (.rustfs-table)
#   - optimistic-concurrency commit conflicts (version-token CAS)
#   - /_iceberg compat prefix and /v1/config discovery
#   - end-to-end write/read through PyIceberg (product smoke script, in a venv)
#
# Case rows are emitted as "[PASS|FAIL|UNSUPPORTED] TBL-1xx <name>" so the
# standard functional report generator and the backlog issue manager can
# track them like any other suite.
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ==================== Defaults ====================
ACCESS_KEY="${RUSTFS_ACCESS_KEY:-rustfs@test}"
SECRET_KEY="${RUSTFS_SECRET_KEY:-rustfs@test}"
REGION="${RUSTFS_REGION:-us-east-1}"
API_ENDPOINT="${RUSTFS_API_ENDPOINT:-http://rustfs-node1:9000}"
SSH_USER="${RUSTFS_SSH_USER:-azureuser}"
SSH_PORT="${RUSTFS_SSH_PORT:-22}"
NODES=()
if [ -n "${RUSTFS_NODES:-}" ]; then read -r -a NODES <<<"${RUSTFS_NODES}"; else NODES=(vm000 vm001 vm002 vm003); fi
PACKAGE_URL="${RUSTFS_NIGHTLY_PACKAGE_URL:-https://dl.rustfs.com/artifacts/rustfs/packages/nightly/rustfs-nightly-latest.deb}"
REST_PATH="${RUSTFS_TABLE_REST_PATH:-/iceberg}"
COMPAT_PATH="${RUSTFS_TABLE_COMPAT_PATH:-/_iceberg}"
TEST_BUCKET_PREFIX="${RUSTFS_TABLE_TEST_BUCKET:-tblsuite}"
LOG_FILE="${RUSTFS_TABLE_LOG_FILE:-}"
SMOKE_SCRIPT="${RUSTFS_TABLE_SMOKE_SCRIPT:-}"   # optional: path to product pyiceberg_smoke.py
LOCAL_SUDO=(); [ "$(id -u)" -ne 0 ] && LOCAL_SUDO=(sudo -n)
DRY_RUN=0
SKIP_SMOKE=0
PASS=0; FAIL=0; UNSUPPORTED=0
FAILED_TESTS=()
RUN_ID="$(date -u +%Y%m%d%H%M%S)"
TABLE_STAGE_NODES=()
SELECTED_CASES=""
VALIDATION_CASE=""
VALIDATION_ARTIFACTS_DIR=""
VALIDATION_CANDIDATE_MANIFEST=""
VALIDATION_TESTING_COMMIT=""
VALIDATION_BINARY_SHA256=""

usage() { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }
while [ $# -gt 0 ]; do
  case "$1" in
    -y|--yes) shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --cases) SELECTED_CASES="$2"; shift 2 ;;
    --validation-case)
      case "$2" in
        source-procedure.table.*) VALIDATION_CASE="$2"; SELECTED_CASES="${2##*.}"; SELECTED_CASES="${SELECTED_CASES^^}" ;;
        *) echo "unsupported validation case: $2" >&2; exit 2 ;;
      esac
      shift 2 ;;
    --candidate-manifest|--testing-commit|--validation-artifacts-dir)
      case "$1" in
        --candidate-manifest) VALIDATION_CANDIDATE_MANIFEST="$2" ;;
        --testing-commit) VALIDATION_TESTING_COMMIT="$2" ;;
        --validation-artifacts-dir) VALIDATION_ARTIFACTS_DIR="$2" ;;
      esac
      shift 2 ;;
    --skip-smoke) SKIP_SMOKE=1; shift ;;
    --package-url) PACKAGE_URL="$2"; shift 2 ;;
    --endpoint) API_ENDPOINT="$2"; shift 2 ;;
    --rest-path) REST_PATH="$2"; shift 2 ;;
    --bucket-prefix) TEST_BUCKET_PREFIX="$2"; shift 2 ;;
    --smoke-script) SMOKE_SCRIPT="$2"; shift 2 ;;
    --log-file) LOG_FILE="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

log()  { printf '\033[1;36m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; exit 1; }

# ==================== Test harness (same shape as other suites) ====================
run_test() {
  local id="$1" name="$2" fn="$3" rc
  if [ -n "${SELECTED_CASES:-}" ]; then
    case ",${SELECTED_CASES:-}," in
      *",${id},"*) ;;
      *) return 0 ;;
    esac
  fi
  if [ "${DRY_RUN}" -eq 1 ]; then printf '  [DRY-RUN] %s %s\n' "${id}" "${name}"; return 0; fi
  printf '\n--- %s %s ---\n' "${id}" "${name}"
  # live-tee keeps case output visible in the suite log (silent-death
  # visibility); PIPESTATUS[0] preserves the case's true exit code - a
  # silent successful case emits nothing and must still count as PASS.
  local case_rc=0
  set +e
  ( "${fn}" ) 2>&1 | tee "${TEST_TMP:-/tmp}/table-test.out"
  case_rc=${PIPESTATUS[0]}
  set -e
  echo "case-rc=${case_rc}"
  if [ "${case_rc}" -eq 0 ]; then
    PASS=$((PASS+1)); printf '\033[1;32m[PASS]\033[0m %s %s\n' "${id}" "${name}"
  elif [ "${case_rc}" -eq 2 ]; then
    UNSUPPORTED=$((UNSUPPORTED+1)); printf '\033[1;33m[UNSUPPORTED]\033[0m %s %s\n' "${id}" "${name}"
    sed 's/^/      | /' "${TEST_TMP:-/tmp}/table-test.out" | tail -10
  else
    FAIL=$((FAIL+1)); FAILED_TESTS+=("${id} ${name}")
    printf '\033[1;31m[FAIL]\033[0m %s %s\n' "${id}" "${name}"
    sed 's/^/      | /' "${TEST_TMP:-/tmp}/table-test.out" | tail -30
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
      --evidence "evidence/${VALIDATION_CASE}/test.log")
  fi
  python3 "${args[@]}"
}

validation_prepare() {
  [ -n "${VALIDATION_ARTIFACTS_DIR}" ] || die "validation case requires --validation-artifacts-dir"
  [ -n "${VALIDATION_CANDIDATE_MANIFEST}" ] || die "validation case requires --candidate-manifest"
  [ -n "${VALIDATION_TESTING_COMMIT}" ] || die "validation case requires --testing-commit"
  [ ! -e "${VALIDATION_ARTIFACTS_DIR}" ] || die "validation artifacts directory already exists"
  PACKAGE_URL="$(python3 - "${VALIDATION_CANDIDATE_MANIFEST}" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))["package_url"])
PY
)" || die "candidate package URL missing"
  mkdir -p "${VALIDATION_ARTIFACTS_DIR}"
}

# ==================== SigV4 REST client (plain curl + aws cli presign) ====================
# signed_rest <method> <path-with-query> [json-body] — SigV4 via aws-cli's
# presigning for GET/HEAD and --data + sigv4 for the rest; requires the aws
# CLI that every suite host already ships.
aws_run() {
  AWS_OUT="$(aws --endpoint-url "${API_ENDPOINT}" --region "${REGION}" "$@" 2>&1)"; AWS_CODE=$?
}
aws_code_of() { printf '%s' "$1" | grep -oE 'HTTP [0-9]{3}' | tail -1 | grep -oE '[0-9]+' || true; }

# signed_rest <method> <path> [body-json]
# Uses curl against the REST endpoint with SigV4 headers computed by the aws
# CLI's embedded signer (aws s3api is not usable for /iceberg routes, so we
# sign with a generic signed request through `aws curl` shim via presigned
# query strings - presign covers all methods with a body via expiry URL).
signed_rest() {
  local method="$1" path="$2" body="${3:-}"
  # shellcheck disable=SC2016
  RUSTFS_ACCESS_KEY="${ACCESS_KEY}" RUSTFS_SECRET_KEY="${SECRET_KEY}" RUSTFS_REGION="${REGION}" \
    python3 - "$method" "${API_ENDPOINT}${path}" "${body}" <<'PYEOF'
import sys, datetime, hashlib, hmac, os, urllib.request, urllib.error
method, url, body = sys.argv[1], sys.argv[2], sys.argv[3]
ak, sk, region = os.environ["RUSTFS_ACCESS_KEY"], os.environ["RUSTFS_SECRET_KEY"], os.environ["RUSTFS_REGION"]
service = "s3"
def _b(x): return x if isinstance(x, bytes) else x.encode("utf-8")
def csign(key, msg): return hmac.new(_b(key), _b(msg), hashlib.sha256).digest()
t = datetime.datetime.now(datetime.timezone.utc)
amzdate, datestamp = t.strftime("%Y%m%dT%H%M%SZ"), t.strftime("%Y%m%d")
payload_hash = hashlib.sha256(body.encode() if body else b"").hexdigest()
from urllib.parse import urlparse, urlsplit, parse_qsl, urlencode, quote
p = urlsplit(url)
# canonical path must keep the URL-encoded segments exactly as sent
canonical_path = p.path
host = p.netloc
canonical_query = urlencode(sorted(parse_qsl(p.query)))
canonical_headers = f"host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amzdate}\n"
signed_headers = "host;x-amz-content-sha256;x-amz-date"
canonical_request = "\n".join([method, canonical_path, canonical_query, canonical_headers, signed_headers, payload_hash])
scope = f"{datestamp}/{region}/{service}/aws4_request"
string_to_sign = "\n".join(["AWS4-HMAC-SHA256", amzdate, scope, hashlib.sha256(canonical_request.encode()).hexdigest()])
k = csign(csign(csign(csign(("AWS4" + sk).encode(), datestamp), region), service), b"aws4_request")
signature = hmac.new(k, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
auth = (f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed_headers}, Signature={signature}")
req = urllib.request.Request(url, data=(body.encode() if body else (None if method in ("GET","HEAD","DELETE") else b"")), method=method)
req.add_header("Authorization", auth)
req.add_header("x-amz-date", amzdate)
req.add_header("x-amz-content-sha256", payload_hash)
if body: req.add_header("Content-Type", "application/json")
try:
    with urllib.request.urlopen(req, timeout=20) as resp:
        print(resp.status); print(resp.read().decode("utf-8", "replace"))
except urllib.error.HTTPError as e:
    print(e.code); print(e.read().decode("utf-8", "replace"))
except Exception as e:
    print(0); print(str(e))
PYEOF
  return 0
}
rest_code() { sed -n '1p' <<<"${REST_OUT}"; }
rest_body() { sed -n '2,$p' <<<"${REST_OUT}"; }

# ==================== Environment (install + parallel start, shared-fleet style) ====================
remote() { ssh -o BatchMode=yes -o ConnectTimeout=10 -p "${SSH_PORT}" "${SSH_USER}@${1}" "$2"; }
remote_root() {
  ssh -o BatchMode=yes -o ConnectTimeout=10 -p "${SSH_PORT}" "${SSH_USER}@${1}" \
    "if [ \"\$(id -u)\" -eq 0 ]; then bash -s; else sudo -n bash -s; fi"
}

rustfs_table_config() {
  local volumes="http://rustfs-node{1...4}:9000/data/rustfs{1...4}/mnmd"
  if [ -n "${VALIDATION_CASE}" ]; then volumes="/data/rustfs{1...4}/table-${RUN_ID}"; fi
  cat <<CFG
RUSTFS_ACCESS_KEY=${ACCESS_KEY}
RUSTFS_SECRET_KEY=${SECRET_KEY}
RUSTFS_VOLUMES="${volumes}"
RUSTFS_ADDRESS=":9000"
RUSTFS_CONSOLE_ADDRESS=":9001"
RUSTFS_CONSOLE_ENABLE=true
RUSTFS_OBS_LOGGER_LEVEL=error
RUSTFS_OBS_LOG_DIRECTORY="/var/log/rustfs/"
CFG
}

setup_environment() {
  local v data_dir=mnmd
  if [ -n "${VALIDATION_CASE}" ]; then NODES=("${NODES[0]}"); fi
  for v in "${NODES[@]}"; do
    if [ -n "${VALIDATION_CASE}" ]; then
      data_dir="table-${RUN_ID}"
      remote_root "${v}" <<EOF || die "could not reserve table test directories on ${v}"
set -eu
for drive in /data/rustfs{1..4}; do
  test -d "\${drive}" && test ! -e "\${drive}/${data_dir}" && test ! -L "\${drive}/${data_dir}" || exit 1
done
mkdir -m 0700 "/data/rustfs1/.table-owner-${RUN_ID}"
EOF
      TABLE_STAGE_NODES+=("${v}")
    fi
    remote_root "${v}" <<EOF || die "install failed on ${v}"
set -euo pipefail
pkg_dir="/data/rustfs1"
pkg_tmp="\${pkg_dir}/.rustfs-table-${RUN_ID}.deb"
mkdir -p "\${pkg_dir}"
trap 'rm -f "\${pkg_tmp}"' EXIT
curl --fail --show-error --location --retry 3 --retry-all-errors \
  --connect-timeout 15 --max-time 600 -o "\${pkg_tmp}" '${PACKAGE_URL}'
if [ -n '${VALIDATION_CASE}' ]; then touch "/data/rustfs1/.table-owner-${RUN_ID}/install-started"; fi
dpkg -i --force-confold "\${pkg_tmp}" >/dev/null
mkdir -p /data/rustfs{1..4}/${data_dir}
chown -R rustfs:rustfs /data/rustfs{1..4}/${data_dir}
EOF
  done
  write_node_config() {
    remote_root "$1" <<EOF
set -e
cat > /etc/default/rustfs <<'CFG'
$(rustfs_table_config)
CFG
EOF
  }
  local cfg_pids=()
  for v in "${NODES[@]}"; do write_node_config "${v}" & cfg_pids+=("$!"); done
  # wait on explicit job pids only: a bare `wait` also waits for the log
  # process substitution (bash >= 5.1) and would hang forever on tee
  wait "${cfg_pids[@]}"
  local start_pids=()
  for v in "${NODES[@]}"; do
    remote_root "${v}" <<'EOF' &
systemctl reset-failed rustfs 2>/dev/null || true
systemctl start rustfs
EOF
    start_pids+=("$!")
  done
  wait "${start_pids[@]}"
  local deadline=$(( $(date +%s) + 180 )) i=0 ok
  while [ "$(date +%s)" -lt "${deadline}" ]; do
    ok=0
    for v in "${NODES[@]}"; do
      remote "${v}" "curl -fsS -o /dev/null --max-time 4 http://127.0.0.1:9000/health/ready" >/dev/null 2>&1 && ok=$((ok+1))
    done
    # aws cli needs explicit credentials on the runner (no instance profile);
  # must run BEFORE the success return below or it never executes
  export AWS_ACCESS_KEY_ID="${ACCESS_KEY}"
  export AWS_SECRET_ACCESS_KEY="${SECRET_KEY}"
  export AWS_DEFAULT_REGION="${REGION}"
  export AWS_EC2_METADATA_DISABLED=true
  [ "${ok}" -eq "${#NODES[@]}" ] && { log "cluster ready (${ok}/${#NODES[@]})"; return 0; }
    sleep 5
  done
  die "cluster did not become ready in 180s"
}

teardown_environment() {
  local v
  for v in "${TABLE_STAGE_NODES[@]}"; do
    remote_root "${v}" <<EOF || return 1
set -eu
owner=/data/rustfs1/.table-owner-${RUN_ID}
[ -d "\${owner}" ] || exit 0
if [ ! -f "\${owner}/install-started" ]; then rmdir "\${owner}"; exit; fi
if systemctl is-active --quiet rustfs; then systemctl stop rustfs; fi
if dpkg-query -W -f='\${db:Status-Status}' rustfs 2>/dev/null | grep -Eq '^(installed|config-files)$'; then
  dpkg -P rustfs >/dev/null
fi
rm -rf /data/rustfs{1..4}/table-${RUN_ID}
for drive in /data/rustfs{1..4}; do test ! -e "\${drive}/table-${RUN_ID}"; done
if systemctl is-active --quiet rustfs; then exit 1; fi
rm "\${owner}/install-started"
rmdir "\${owner}"
EOF
  done
  TABLE_STAGE_NODES=()
  log "environment torn down"
}

bucket="tbllib${RUN_ID}" ns="nsuite${RUN_ID}"

cleanup_all() {
  aws_run s3api delete-objects --bucket "${bucket}" --delete '{"Objects":[{"Key":"probe-x"}]}' >/dev/null 2>&1 || true
  aws_run s3api delete-bucket --bucket "${bucket}" >/dev/null 2>&1 || true
  return 0
}

# ==================== TBL-101: PyIceberg end-to-end (product smoke) ====================
test_tbl101() {
  if [ "${SKIP_SMOKE}" -eq 1 ]; then echo "smoke skipped by flag"; return 2; fi
  python3 "${SCRIPT_DIR}/scripts/prepare_table_smoke.py" check --smoke-script "${SMOKE_SCRIPT}" \
    || return 1
  echo "tbl101: smoke script ok, creating venv"
  local venv="${TEST_TMP}/venv" venv_log="${TEST_TMP}/venv.log"
  if ! python3 -m venv "${venv}" >"${venv_log}" 2>&1; then
    echo "tbl101: venv create failed, installing python3-venv: $(head -3 "${venv_log}")"
    "${LOCAL_SUDO[@]}" apt-get install -y python3-venv >/dev/null 2>&1 || true
    python3 -m venv "${venv}" >>"${venv_log}" 2>&1 \
      || { echo "tbl101: venv create failed twice: $(tail -3 "${venv_log}")"; return 2; }
  fi
  "${venv}/bin/pip" install -q 'pyiceberg[pyarrow]' boto3 >/dev/null 2>&1 || { echo "pip install failed"; return 2; }
  RUSTFS_ACCESS_KEY="${ACCESS_KEY}" RUSTFS_SECRET_KEY="${SECRET_KEY}" RUSTFS_ENDPOINT="${API_ENDPOINT}" \
    "${venv}/bin/python" "${SMOKE_SCRIPT}" \
      --endpoint "${API_ENDPOINT}" --access-key "${ACCESS_KEY}" --secret-key "${SECRET_KEY}" \
      --bucket "tblsmoke${RUN_ID}" --profile rustfs --cleanup --replace \
      --skip-catalog-api-probes
}

# ==================== TBL-102: enable + get table bucket ====================
create_table_bucket() {
  aws_run s3api create-bucket --bucket "${bucket}"
  [ "${AWS_CODE}" -eq 0 ] || { echo "create-bucket failed: ${AWS_OUT}"; return 1; }
  REST_OUT="$(signed_rest PUT "${REST_PATH}/v1/buckets/${bucket}")"
  [ "$(rest_code)" = "200" ] || { echo "enable table bucket HTTP $(rest_code): $(rest_body)"; return 1; }
}

test_tbl102() {
  create_table_bucket || return 1
  REST_OUT="$(signed_rest GET "${REST_PATH}/v1/buckets/${bucket}")"
  [ "$(rest_code)" = "200" ] || { echo "get table bucket HTTP $(rest_code): $(rest_body)"; return 1; }
  # enabling a table bucket on a missing bucket must fail with a 4xx (never 5xx)
  REST_OUT="$(signed_rest PUT "${REST_PATH}/v1/buckets/${bucket}-does-not-exist")"
  case "$(rest_code)" in 4*) : ;; *) echo "enable on missing bucket returned $(rest_code) (want 4xx): $(rest_body)"; return 1 ;; esac
  return 0
}

# ==================== TBL-103: namespace + table CRUD over REST ====================
test_tbl103() {
  local ns_path="${REST_PATH}/v1/${bucket}/namespaces"
  REST_OUT="$(signed_rest POST "${ns_path}" '{"namespace":["'"${ns}"'"]}')" 
  [ "$(rest_code)" = "200" ] || { echo "create namespace HTTP $(rest_code): $(rest_body)"; return 1; }
  REST_OUT="$(signed_rest GET "${ns_path}")"
  [ "$(rest_code)" = "200" ] && printf '%s' "$(rest_body)" | jq -e --arg n "${ns}" '(.namespaces // []) | map(join("\u001f")) | index($n) != null' >/dev/null \
    || { echo "namespace missing in list: $(rest_body)"; return 1; }
  REST_OUT="$(signed_rest GET "${ns_path}/${ns}")"
  [ "$(rest_code)" = "200" ] || { echo "get namespace HTTP $(rest_code)"; return 1; }
  # duplicate namespace must be rejected with AlreadyExists
  REST_OUT="$(signed_rest POST "${ns_path}" '{"namespace":["'"${ns}"'"]}')"
  printf '%s' "$(rest_body)" | grep -q 'AlreadyExists' || { echo "duplicate namespace not rejected: $(rest_code) $(rest_body)"; return 1; }
  # create table
  local tbl_path="${ns_path}/${ns}/tables"
  REST_OUT="$(signed_rest POST "${tbl_path}" '{"name":"events","schema":{"type":"struct","fields":[{"id":1,"name":"id","required":true,"type":"long"},{"id":2,"name":"payload","required":false,"type":"string"}]}}')"
  [ "$(rest_code)" = "200" ] || { echo "create table HTTP $(rest_code): $(rest_body)"; return 1; }
  printf '%s' "$(rest_body)" | jq -e '.["metadata-location"] != null' >/dev/null || { echo "no metadata-location: $(rest_body)"; return 1; }
  # load + list
  REST_OUT="$(signed_rest GET "${tbl_path}/events")"
  [ "$(rest_code)" = "200" ] || { echo "load table HTTP $(rest_code)"; return 1; }
  REST_OUT="$(signed_rest GET "${tbl_path}")"
  [ "$(rest_code)" = "200" ] && printf '%s' "$(rest_body)" | jq -e '(.identifiers // []) | map(.name) | index("events") != null' >/dev/null \
    || { echo "table missing in list: $(rest_body)"; return 1; }
  # drop table + drop namespace
  REST_OUT="$(signed_rest DELETE "${tbl_path}/events")"
  [ "$(rest_code)" = "200" ] || [ "$(rest_code)" = "204" ] || { echo "drop table HTTP $(rest_code): $(rest_body)"; return 1; }
  REST_OUT="$(signed_rest DELETE "${ns_path}/${ns}")"
  [ "$(rest_code)" = "200" ] || [ "$(rest_code)" = "204" ] || { echo "drop namespace HTTP $(rest_code): $(rest_body)"; return 1; }
  REST_OUT="$(signed_rest GET "${tbl_path}/events")"
  case "$(rest_code)" in 4*) : ;; *) echo "load after drop returned $(rest_code) (want 4xx)"; return 1 ;; esac
  return 0
}

# ==================== TBL-104: reserved-prefix protection (.rustfs-table) ====================
test_tbl104() {
  # enable table bucket state on a fresh bucket
  local b="tblresv${RUN_ID}"
  aws_run s3api create-bucket --bucket "${b}"; [ "${AWS_CODE}" -eq 0 ] || return 1
  REST_OUT="$(signed_rest PUT "${REST_PATH}/v1/buckets/${b}")"; [ "$(rest_code)" = "200" ] || { echo "enable failed"; return 1; }
  # plain S3 write into the reserved prefix of an ENABLED bucket must be rejected
  printf 'x' > "${TEST_TMP}/resv.bin"
  aws_run s3api put-object --bucket "${b}" --key ".rustfs-table/warehouses/default/probe" --body "${TEST_TMP}/resv.bin"
  # any rejection is correct protection: the product answers AccessDenied
  # (403); InvalidRequest/reserved wording is also fine
  if [ "${AWS_CODE}" -eq 0 ]; then
    echo "write into reserved prefix was ACCEPTED on table bucket: ${AWS_OUT}"
    aws_run s3api delete-bucket --bucket "${b}"
    return 1
  fi
  printf '%s' "${AWS_OUT}" | grep -qE 'AccessDenied|InvalidRequest|ReservedCatalogObject|reserved|Forbidden' \
    || { echo "rejection reason unclear: ${AWS_OUT}"; aws_run s3api delete-bucket --bucket "${b}"; return 1; }
  # the same write on a NORMAL bucket must stay allowed (protection is
  # table-bucket-scoped): use a freshly created plain bucket - ${bucket}
  # is a table bucket by now (TBL-102 enabled it)
  local nb="tblnorm${RUN_ID}"
  aws_run s3api create-bucket --bucket "${nb}"
  [ "${AWS_CODE}" -eq 0 ] || { echo "plain bucket create failed: ${AWS_OUT}"; return 1; }
  aws_run s3api put-object --bucket "${nb}" --key ".rustfs-table/innocent" --body "${TEST_TMP}/resv.bin"
  [ "${AWS_CODE}" -eq 0 ] || { echo "plain bucket write wrongly rejected: ${AWS_OUT}"; aws_run s3api delete-bucket --bucket "${nb}"; return 1; }
  aws_run s3api delete-object --bucket "${nb}" --key ".rustfs-table/innocent" >/dev/null 2>&1 || true
  aws_run s3api delete-bucket --bucket "${nb}" >/dev/null 2>&1 || true
  aws_run s3api delete-bucket --bucket "${b}" >/dev/null 2>&1 || true
  return 0
}

# ==================== TBL-105: commit CAS conflict (optimistic concurrency) ====================
test_tbl105() {
  # split declarations: under set -u a multi-assignment `local` expands all
  # words before any assignment runs, so tbl_path would read ns_path while
  # it is still unset ("ns_path: unbound variable") - TBL-105 never ran
  local ns2="ncas${RUN_ID}"
  local ns_path="${REST_PATH}/v1/${bucket}/namespaces"
  local tbl_path="${ns_path}/${ns2}/tables"
  echo "tbl105: creating namespace ${ns2}"
  REST_OUT="$(signed_rest POST "${ns_path}" '{"namespace":["'"${ns2}"'"]}')" ; [ "$(rest_code)" = "200" ] || { echo "ns create failed: $(rest_body)"; return 1; }
  echo "tbl105: creating table"
  REST_OUT="$(signed_rest POST "${tbl_path}" '{"name":"cas","schema":{"type":"struct","fields":[{"id":1,"name":"id","required":true,"type":"long"}]}}')"
  [ "$(rest_code)" = "200" ] || { echo "table create failed: $(rest_body)"; return 1; }
  echo "tbl105: table created, parsing metadata"
  local initial_location committed_location base_payload payload writer winner conflict idx pid
  local -a writers=(a b) payloads=() pids=()
  initial_location="$(rest_body | jq -er '.["metadata-location"] | strings | select(length > 0)')" || return 1
  base_payload="$(rest_body | jq -ce --arg ns "${ns2}" --arg loc "${initial_location}" '
    (.metadata["table-uuid"] | strings | select(length > 0)) as $uuid |
    (.["version-token"] // .config["version-token"]) as $token |
    {identifier: {namespace: [$ns], name: "cas"}, requirements: [{type: "assert-table-uuid", uuid: $uuid}],
     "expected-metadata-location": $loc}
    + (if $token then {"expected-version-token": $token} else {} end)
  ')" || return 1
  for writer in "${writers[@]}"; do
    payload="$(jq -ce --arg writer "${writer}" '
      .updates = [{action: "set-properties", updates: {"rustfs-test-writer": $writer}}]
    ' <<<"${base_payload}")" || return 1
    payloads+=("${payload}")
  done

  # Both writers commit against the same initial table state.
  for idx in "${!writers[@]}"; do
    signed_rest POST "${tbl_path}/cas" "${payloads[idx]}" > "${TEST_TMP}/tbl105-${writers[idx]}.response" &
    pids+=("$!")
  done
  local request_failed=0 successes=0
  for pid in "${pids[@]}"; do
    wait "${pid}" || request_failed=1
  done
  [ "${request_failed}" -eq 0 ] || { echo "a commit request failed to run"; return 1; }

  for writer in "${writers[@]}"; do
    REST_OUT="$(cat "${TEST_TMP}/tbl105-${writer}.response")" || return 1
    case "$(rest_code)" in
      200)
        committed_location="$(rest_body | jq -er --arg writer "${writer}" '
          select(.metadata.properties["rustfs-test-writer"] == $writer)
          | .["metadata-location"] | strings | select(length > 0)
        ')" || { echo "writer ${writer} did not return its property and metadata location"; return 1; }
        [ "${committed_location}" != "${initial_location}" ] || { echo "commit did not advance the metadata location"; return 1; }
        winner="${writer}"
        successes=$((successes + 1))
        ;;
      409)
        rest_body | jq -e '.error.type == "CommitFailedException"' >/dev/null \
          || { echo "writer ${writer} did not return CommitFailedException"; return 1; }
        ;;
      *)
        echo "writer ${writer} returned unexpected HTTP $(rest_code): $(rest_body)"
        return 1
        ;;
    esac
  done
  [ "${successes}" -eq 1 ] || { echo "expected one successful commit, observed ${successes}"; return 1; }
  echo "tbl105: writer ${winner} committed and the other writer received CommitFailedException"

  # Both files exist. Only the incorrect token should prevent restoring the previous metadata.
  conflict="$(jq -nc --arg ns "${ns2}" --arg current "${committed_location}" --arg previous "${initial_location}" '{
    identifier: {namespace: [$ns], name: "cas"}, "expected-version-token": "bogus-token-000",
    "expected-metadata-location": $current, "new-metadata-location": $previous
  }')" || return 1
  REST_OUT="$(signed_rest POST "${tbl_path}/cas" "${conflict}")"
  [ "$(rest_code)" = 409 ] && rest_body | jq -e '.error.type == "CommitFailedException"' >/dev/null \
    || { echo "wrong token returned $(rest_code): $(rest_body)"; return 1; }
  REST_OUT="$(signed_rest GET "${tbl_path}/cas")"
  [ "$(rest_code)" = 200 ] && rest_body | jq -e --arg loc "${committed_location}" --arg writer "${winner}" '
    .["metadata-location"] == $loc and .metadata.properties["rustfs-test-writer"] == $writer
  ' >/dev/null \
    || { echo "rejected commit changed the table or prevented it from being reloaded"; return 1; }
  REST_OUT="$(signed_rest DELETE "${tbl_path}/cas")"; REST_OUT="$(signed_rest DELETE "${ns_path}/${ns2}")"
  return 0
}

# ==================== TBL-106: compat prefix /_iceberg + /v1/config ====================
test_tbl106() {
  REST_OUT="$(signed_rest GET "${REST_PATH}/v1/config")"
  [ "$(rest_code)" = "200" ] || { echo "config HTTP $(rest_code): $(rest_body)"; return 1; }
  printf '%s' "$(rest_body)" | jq -e '.version != null or (has("overrides"))' >/dev/null || { echo "config body malformed: $(rest_body)"; return 1; }
  REST_OUT="$(signed_rest GET "${COMPAT_PATH}/v1/config")"
  [ "$(rest_code)" = "200" ] || { echo "compat config HTTP $(rest_code): $(rest_body)"; return 1; }
  # unauthenticated request must be rejected
  local code
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 6 "${API_ENDPOINT}${REST_PATH}/v1/config")"
  case "${code}" in 401|403) : ;; *) echo "unauthenticated config returned ${code} (want 401 or 403)"; return 1 ;; esac
  RUSTFS_ACCESS_KEY="${ACCESS_KEY}" RUSTFS_SECRET_KEY="${SECRET_KEY}" \
    python3 "${SCRIPT_DIR}/scripts/table_catalog_credential_errors.py" --endpoint "${API_ENDPOINT}" --region "${REGION}" \
    --rest-path "${REST_PATH}" --compat-path "${COMPAT_PATH}"
}

# ==================== TBL-107: list isolation on table buckets ====================
test_tbl107() {
  aws_run s3api list-objects-v2 --bucket "${bucket}" --max-keys 10
  [ "${AWS_CODE}" -eq 0 ] || { echo "list-objects-v2 on table bucket failed: ${AWS_OUT}"; return 1; }
  # catalog-internal keys must not leak into plain S3 listings
  printf '%s' "${AWS_OUT}" | grep -q '\.rustfs-table/' \
    && { echo "reserved prefix leaked into S3 listing: ${AWS_OUT}"; return 1; }
  return 0
}

# ==================== Main ====================
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  TEST_TMP="$(mktemp -d /tmp/rustfs-table-test.XXXXXX)"
  trap 'exit_code=$?; if (( ${#TABLE_STAGE_NODES[@]} )); then teardown_environment || exit_code=1; fi; rm -rf "${TEST_TMP}"; exit "${exit_code}"' EXIT
  if [ -n "${LOG_FILE}" ]; then
    mkdir -p "$(dirname "${LOG_FILE}")"
    exec > >(tee -a "${LOG_FILE}") 2>&1
  fi

  log "S3 Tables (Iceberg REST Catalog) suite"
  log "endpoint=${API_ENDPOINT} rest=${REST_PATH} bucket-prefix=${TEST_BUCKET_PREFIX}"
  if [ -n "${VALIDATION_CASE}" ] && [ "${DRY_RUN}" -eq 0 ]; then validation_prepare; fi
  [ "${DRY_RUN}" -eq 0 ] && setup_environment
  if [ -n "${VALIDATION_CASE}" ] && [ "${DRY_RUN}" -eq 0 ]; then
    VALIDATION_BINARY_SHA256="$(remote "${NODES[0]}" 'sudo -n sha256sum /proc/$(systemctl show -p MainPID --value rustfs)/exe' | awk '{print $1}')"
    [[ "${VALIDATION_BINARY_SHA256}" =~ ^[0-9a-f]{64}$ ]] || die "installed binary SHA-256 unavailable"
    if [[ "${VALIDATION_CASE}" == source-procedure.* ]]; then
      RUSTFS_ACCESS_KEY="${ACCESS_KEY}" RUSTFS_SECRET_KEY="${SECRET_KEY}" python3 "${SCRIPT_DIR}/scripts/validation_topology.py" \
        --endpoint="${API_ENDPOINT}" --case-id "${VALIDATION_CASE}" --binary-sha256 "${VALIDATION_BINARY_SHA256}" \
        --output "${VALIDATION_ARTIFACTS_DIR}/evidence/${VALIDATION_CASE}/topology.json" || warn "running topology could not be verified"
    fi
    validation_write_result RUNNING "validation case started" PENDING
  fi

  run_test TBL-101 "PyIcebergEndToEnd"            test_tbl101
  run_test TBL-102 "EnableAndGetTableBucket"      test_tbl102
  if [ "${DRY_RUN}" -eq 0 ] && [ -n "${SELECTED_CASES}" ] && [[ ",${SELECTED_CASES}," != *,TBL-102,* ]]; then
    case ",${SELECTED_CASES}," in
      *,TBL-103,*|*,TBL-105,*|*,TBL-107,*) create_table_bucket || die "failed to prepare table bucket" ;;
    esac
  fi
  run_test TBL-103 "NamespaceAndTableCrud"        test_tbl103
  run_test TBL-104 "ReservedPrefixProtection"     test_tbl104
  run_test TBL-106 "CompatPrefixAndConfig"        test_tbl106
  run_test TBL-107 "TableBucketListIsolation"     test_tbl107
  run_test TBL-105 "CommitCasConflict"            test_tbl105

  if [ "${DRY_RUN}" -eq 0 ]; then cleanup_all; fi
  log "table suite: ${PASS} passed, ${FAIL} failed, ${UNSUPPORTED} unsupported"
  [ "${FAIL}" -eq 0 ] || printf 'failed: %s\n' "${FAILED_TESTS[*]}"
  [ "${DRY_RUN}" -eq 0 ] || exit 0
  if [ -n "${VALIDATION_CASE}" ]; then
    evidence_dir="${VALIDATION_ARTIFACTS_DIR}/evidence/${VALIDATION_CASE}"
    mkdir -p "${evidence_dir}"
    cp "${TEST_TMP}/table-test.out" "${evidence_dir}/test.log"
    if ! teardown_environment; then
      validation_write_result INFRA_ERROR "table environment cleanup failed" FAIL
      exit 1
    elif [ "${FAIL}" -eq 0 ] && [ "${UNSUPPORTED}" -eq 0 ]; then
      validation_write_result PASS "" PASS
    else
      validation_write_result FAIL "case failed or unsupported; inspect evidence" PASS
    fi
  fi
  [ "${FAIL}" -eq 0 ]
fi

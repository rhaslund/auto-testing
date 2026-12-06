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

# rustfs-tls-redteam-test.sh
# End-to-end runner for RustFS TLS/mTLS verification (TLS-101..104), defensive
# security boundary validation (SEC-RED-101..110), and optional semantic-filtered
# AWS S3 conformance evaluation.

set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/rustfs-tls-redteam.XXXXXX")"
KEEP_TMP=0
CLUSTER_PIDS=()

log()  { printf '\033[1;36m[INFO]\033[0m %s\n' "$*"; }
# shellcheck disable=SC2329
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; exit 1; }

# shellcheck disable=SC2329
cleanup() {
  local pid
  if [ "${#CLUSTER_PIDS[@]}" -gt 0 ]; then
    for pid in "${CLUSTER_PIDS[@]}"; do
      if kill -0 "${pid}" 2>/dev/null; then
        kill -TERM "${pid}" 2>/dev/null || true
      fi
    done
    for pid in "${CLUSTER_PIDS[@]}"; do
      wait "${pid}" 2>/dev/null || true
    done
  fi
  if [ "${KEEP_TMP}" -eq 1 ]; then
    warn "Temporary workspace retained at ${WORK_TMP}"
  else
    rm -rf "${WORK_TMP}"
  fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
Usage:
  ./rustfs-tls-redteam-test.sh [options]

Options:
  --endpoint <url>              Primary HTTP/HTTPS RustFS endpoint
  --endpoints <u1,u2,...>       Comma-separated peer endpoints for multi-node tests
  --mtls-endpoint <url>         Optional mTLS-enforced RustFS endpoint for TLS-103
  --rustfs-bin <path>           Auto-start local 1-node or 4-node HTTPS cluster
  --nodes <1|4>                 Node count when --rustfs-bin is used (default: 4)
  --access-key <key>            Admin S3 access key (default: $RUSTFS_ACCESS_KEY or rustfsadmin)
  --secret-key <key>            Admin S3 secret key (default: $RUSTFS_SECRET_KEY or rustfsadmin)
  --region <region>             Signing region (default: us-east-1)
  --pki-dir <dir>               Pre-generated PKI bundle directory
  --ca-bundle <pem>             Root CA PEM bundle path
  --tls-live-dir <dir>          Active RUSTFS_TLS_PATH directory for TLS-104 hot reload
  --cases <ID1,ID2,...>         Run only selected case IDs
  --skip-tls                    Skip TLS-101..104 and run SEC-RED-101..110 only
  --with-s3-conformance         Run semantic-filtered S3 conformance runner alongside suite
  --conformance-mode <mode>     Mode for s3_conformance_runner.py (auto|plan|ceph-s3-tests|minio-mint|all)
  --conformance-profile <file>  Path to conformance profile JSON
  --conformance-baseline <file> Optional baseline JSON for conformance runner
  --s3-tests-dir <dir>          Path to Ceph s3-tests directory
  --mint-dir <dir>              Path to MinIO mint directory
  --results-dir <dir>           Output directory for results.json and report.md
  --keep-tmp                    Preserve temporary logs and generated PKI directory
  -h, --help                    Show this help message
EOF
}

ENDPOINT="${RUSTFS_ENDPOINT:-}"
ENDPOINTS=""
MTLS_ENDPOINT=""
RUSTFS_BIN=""
CLUSTER_NODES=4
ACCESS_KEY="${RUSTFS_ACCESS_KEY:-rustfsadmin}"
SECRET_KEY="${RUSTFS_SECRET_KEY:-rustfsadmin}"
REGION="${RUSTFS_REGION:-us-east-1}"
PKI_DIR=""
CA_BUNDLE=""
TLS_LIVE_DIR=""
SELECTED_CASES=""
SKIP_TLS=0
WITH_CONFORMANCE=0
CONFORMANCE_MODE="auto"
CONFORMANCE_PROFILE="${SCRIPT_DIR}/configs/s3-conformance-rustfs-profile.json"
CONFORMANCE_BASELINE=""
S3_TESTS_DIR=""
MINT_DIR=""
RESULTS_DIR=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --endpoint)
      [ "$#" -ge 2 ] || die "--endpoint requires a value"
      ENDPOINT="$2"; shift 2 ;;
    --endpoints)
      [ "$#" -ge 2 ] || die "--endpoints requires a value"
      ENDPOINTS="$2"; shift 2 ;;
    --mtls-endpoint)
      [ "$#" -ge 2 ] || die "--mtls-endpoint requires a value"
      MTLS_ENDPOINT="$2"; shift 2 ;;
    --rustfs-bin)
      [ "$#" -ge 2 ] || die "--rustfs-bin requires a path"
      RUSTFS_BIN="$2"; shift 2 ;;
    --nodes)
      [ "$#" -ge 2 ] || die "--nodes requires 1 or 4"
      CLUSTER_NODES="$2"; shift 2 ;;
    --access-key)
      [ "$#" -ge 2 ] || die "--access-key requires a value"
      ACCESS_KEY="$2"; shift 2 ;;
    --secret-key)
      [ "$#" -ge 2 ] || die "--secret-key requires a value"
      SECRET_KEY="$2"; shift 2 ;;
    --region)
      [ "$#" -ge 2 ] || die "--region requires a value"
      REGION="$2"; shift 2 ;;
    --pki-dir)
      [ "$#" -ge 2 ] || die "--pki-dir requires a path"
      PKI_DIR="$2"; shift 2 ;;
    --ca-bundle)
      [ "$#" -ge 2 ] || die "--ca-bundle requires a path"
      CA_BUNDLE="$2"; shift 2 ;;
    --tls-live-dir)
      [ "$#" -ge 2 ] || die "--tls-live-dir requires a path"
      TLS_LIVE_DIR="$2"; shift 2 ;;
    --cases)
      [ "$#" -ge 2 ] || die "--cases requires a comma-separated list"
      SELECTED_CASES="$2"; shift 2 ;;
    --skip-tls)
      SKIP_TLS=1; shift ;;
    --with-s3-conformance)
      WITH_CONFORMANCE=1; shift ;;
    --conformance-mode)
      [ "$#" -ge 2 ] || die "--conformance-mode requires a value"
      CONFORMANCE_MODE="$2"; shift 2 ;;
    --conformance-profile)
      [ "$#" -ge 2 ] || die "--conformance-profile requires a path"
      CONFORMANCE_PROFILE="$2"; shift 2 ;;
    --conformance-baseline)
      [ "$#" -ge 2 ] || die "--conformance-baseline requires a path"
      CONFORMANCE_BASELINE="$2"; shift 2 ;;
    --s3-tests-dir)
      [ "$#" -ge 2 ] || die "--s3-tests-dir requires a path"
      S3_TESTS_DIR="$2"; shift 2 ;;
    --mint-dir)
      [ "$#" -ge 2 ] || die "--mint-dir requires a path"
      MINT_DIR="$2"; shift 2 ;;
    --results-dir)
      [ "$#" -ge 2 ] || die "--results-dir requires a path"
      RESULTS_DIR="$2"; shift 2 ;;
    --keep-tmp)
      KEEP_TMP=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      die "Unknown argument: $1 (run with --help for usage)" ;;
  esac
done

if [ -z "${RESULTS_DIR}" ]; then
  RESULTS_DIR="${TMPDIR:-/tmp}/rustfs-tls-redteam-results"
fi
mkdir -p "${RESULTS_DIR}"

allocate_ports() {
  local count="$1"
  python3 -B - "${count}" <<'PY'
import socket, sys
count = int(sys.argv[1])
socks = []
ports = []
for _ in range(count):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    socks.append(s)
    ports.append(str(s.getsockname()[1]))
for s in socks:
    s.close()
print(" ".join(ports))
PY
}

wait_https_ready() {
  local url="$1" ca_file="$2" timeout_sec="${3:-60}"
  python3 -B - "${url}" "${ca_file}" "${timeout_sec}" <<'PY'
import ssl, sys, time
from http.client import HTTPSConnection
from urllib.parse import urlsplit

url, ca_file, timeout_s = sys.argv[1], sys.argv[2], float(sys.argv[3])
parsed = urlsplit(url)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.load_verify_locations(cafile=ca_file)
deadline = time.monotonic() + timeout_s
while time.monotonic() < deadline:
    try:
        conn = HTTPSConnection(parsed.hostname, parsed.port, timeout=1.5, context=ctx)
        conn.request("GET", "/health/ready")
        resp = conn.getresponse()
        conn.close()
        if resp.status == 200:
            sys.exit(0)
    except OSError:
        pass
    time.sleep(0.25)
sys.exit(1)
PY
}

start_local_https_cluster() {
  [ -x "${RUSTFS_BIN}" ] || die "--rustfs-bin is not executable: ${RUSTFS_BIN}"
  case "${CLUSTER_NODES}" in
    1|4) ;;
    *) die "--nodes must be 1 or 4 (got ${CLUSTER_NODES})" ;;
  esac

  PKI_DIR="${WORK_TMP}/pki"
  log "Generating isolated test PKI bundle in ${PKI_DIR}"
  python3 -B "${SCRIPT_DIR}/scripts/security_redteam_cases.py" generate-pki \
    --out-dir "${PKI_DIR}" \
    --san "127.0.0.1" \
    --san "localhost" >/dev/null
  CA_BUNDLE="${PKI_DIR}/ca.crt"

  local total_ports=$((CLUSTER_NODES + 1))
  local port_line
  port_line="$(allocate_ports "${total_ports}")"
  local ports=()
  read -r -a ports <<< "${port_line}"

  local mtls_port="${ports[${CLUSTER_NODES}]}"
  local volumes_arg=""
  local i idx node_dir tls_dir drive_idx
  if [ "${CLUSTER_NODES}" -eq 1 ]; then
    node_dir="${WORK_TMP}/node1"
    mkdir -p "${node_dir}/d1" "${node_dir}/d2" "${node_dir}/d3" "${node_dir}/d4" "${node_dir}/logs"
    volumes_arg="${node_dir}/d1 ${node_dir}/d2 ${node_dir}/d3 ${node_dir}/d4"
  else
    local vol_parts=()
    for ((i=1; i<=CLUSTER_NODES; i++)); do
      idx=$((i - 1))
      node_dir="${WORK_TMP}/node${i}"
      mkdir -p "${node_dir}/logs"
      for drive_idx in 1 2; do
        mkdir -p "${node_dir}/d${drive_idx}"
        vol_parts+=("https://127.0.0.1:${ports[${idx}]}${node_dir}/d${drive_idx}")
      done
    done
    volumes_arg="${vol_parts[*]}"
  fi

  local peer_urls=()
  for ((i=1; i<=CLUSTER_NODES; i++)); do
    idx=$((i - 1))
    node_dir="${WORK_TMP}/node${i}"
    tls_dir="${node_dir}/tls"
    mkdir -p "${tls_dir}" "${node_dir}/logs"
    cp "${PKI_DIR}/rustfs_tls/rustfs_cert.pem" "${tls_dir}/rustfs_cert.pem"
    cp "${PKI_DIR}/rustfs_tls/rustfs_key.pem" "${tls_dir}/rustfs_key.pem"
    chmod 600 "${tls_dir}/rustfs_key.pem"
    cp "${CA_BUNDLE}" "${tls_dir}/ca.crt"

    if [ "${i}" -eq 1 ]; then
      TLS_LIVE_DIR="${tls_dir}"
    fi

    log "Starting RustFS HTTPS node ${i}/${CLUSTER_NODES} on 127.0.0.1:${ports[${idx}]}"
    env \
      RUSTFS_ADDRESS="127.0.0.1:${ports[${idx}]}" \
      RUSTFS_VOLUMES="${volumes_arg}" \
      RUSTFS_ACCESS_KEY="${ACCESS_KEY}" \
      RUSTFS_SECRET_KEY="${SECRET_KEY}" \
      RUSTFS_REGION="${REGION}" \
      RUSTFS_CONSOLE_ENABLE="false" \
      RUSTFS_TLS_PATH="${tls_dir}" \
      RUSTFS_EXTRA_CA_CERT="${CA_BUNDLE}" \
      RUSTFS_TLS_RELOAD_ENABLE="1" \
      RUSTFS_TLS_RELOAD_INTERVAL="5" \
      RUSTFS_UNSAFE_BYPASS_DISK_CHECK="true" \
      RUSTFS_OBS_LOG_DIRECTORY="${node_dir}/logs" \
      RUSTFS_OBS_LOGGER_LEVEL="warn" \
      "${RUSTFS_BIN}" >"${node_dir}/stdout.log" 2>&1 &
    CLUSTER_PIDS+=("$!")
    peer_urls+=("https://127.0.0.1:${ports[${idx}]}")
  done

  for url in "${peer_urls[@]}"; do
    wait_https_ready "${url}" "${CA_BUNDLE}" 60 \
      || die "RustFS HTTPS node ${url} failed readiness check (logs in ${WORK_TMP})"
  done

  # Dedicated mTLS listener instance for TLS-103 client certificate verification
  local mtls_dir="${WORK_TMP}/node-mtls"
  mkdir -p "${mtls_dir}/data" "${mtls_dir}/tls" "${mtls_dir}/logs"
  cp "${PKI_DIR}/rustfs_tls/rustfs_cert.pem" "${mtls_dir}/tls/rustfs_cert.pem"
  cp "${PKI_DIR}/rustfs_tls/rustfs_key.pem" "${mtls_dir}/tls/rustfs_key.pem"
  chmod 600 "${mtls_dir}/tls/rustfs_key.pem"
  cp "${CA_BUNDLE}" "${mtls_dir}/tls/ca.crt"
  cp "${CA_BUNDLE}" "${mtls_dir}/tls/client_ca.crt"

  log "Starting RustFS mTLS verification instance on 127.0.0.1:${mtls_port}"
  env \
    RUSTFS_ADDRESS="127.0.0.1:${mtls_port}" \
    RUSTFS_VOLUMES="${mtls_dir}/data" \
    RUSTFS_ACCESS_KEY="${ACCESS_KEY}" \
    RUSTFS_SECRET_KEY="${SECRET_KEY}" \
    RUSTFS_REGION="${REGION}" \
    RUSTFS_CONSOLE_ENABLE="false" \
    RUSTFS_TLS_PATH="${mtls_dir}/tls" \
    RUSTFS_SERVER_MTLS_ENABLE="1" \
    RUSTFS_OBS_LOG_DIRECTORY="${mtls_dir}/logs" \
    RUSTFS_OBS_LOGGER_LEVEL="warn" \
    "${RUSTFS_BIN}" >"${mtls_dir}/stdout.log" 2>&1 &
  CLUSTER_PIDS+=("$!")
  MTLS_ENDPOINT="https://127.0.0.1:${mtls_port}"

  ENDPOINT="${peer_urls[0]}"
  local IFS=","
  ENDPOINTS="${peer_urls[*]}"
}

if [ -n "${RUSTFS_BIN}" ]; then
  start_local_https_cluster
fi

[ -n "${ENDPOINT}" ] || die "Either --endpoint or --rustfs-bin must be specified"

SECURITY_JSON="${WORK_TMP}/security-suite.json"
SECURITY_MD="${WORK_TMP}/security-suite.md"

SEC_ARGS=(
  run
  --endpoint "${ENDPOINT}"
  --access-key "${ACCESS_KEY}"
  --secret-key "${SECRET_KEY}"
  --region "${REGION}"
  --output-json "${SECURITY_JSON}"
  --output-md "${SECURITY_MD}"
)
[ -n "${ENDPOINTS}" ] && SEC_ARGS+=(--endpoints "${ENDPOINTS}")
[ -n "${MTLS_ENDPOINT}" ] && SEC_ARGS+=(--mtls-endpoint "${MTLS_ENDPOINT}")
[ -n "${PKI_DIR}" ] && SEC_ARGS+=(--pki-dir "${PKI_DIR}")
[ -n "${CA_BUNDLE}" ] && SEC_ARGS+=(--ca-bundle "${CA_BUNDLE}")
[ -n "${TLS_LIVE_DIR}" ] && SEC_ARGS+=(--tls-live-dir "${TLS_LIVE_DIR}")
[ -n "${SELECTED_CASES}" ] && SEC_ARGS+=(--cases "${SELECTED_CASES}")
[ "${SKIP_TLS}" -eq 1 ] && SEC_ARGS+=(--skip-tls)

log "Executing TLS/mTLS & defensive boundary suite against ${ENDPOINT}"
SEC_EXIT=0
python3 -B "${SCRIPT_DIR}/scripts/security_redteam_cases.py" "${SEC_ARGS[@]}" || SEC_EXIT=$?

CONF_EXIT=0
CONF_SUMMARY_JSON=""
if [ "${WITH_CONFORMANCE}" -eq 1 ]; then
  CONF_OUT_DIR="${RESULTS_DIR}/s3-conformance"
  mkdir -p "${CONF_OUT_DIR}"
  RESOLVED_CONF_MODE="${CONFORMANCE_MODE}"
  if [ "${RESOLVED_CONF_MODE}" = "auto" ]; then
    if [ -n "${S3_TESTS_DIR}" ] && [ -n "${MINT_DIR}" ]; then
      RESOLVED_CONF_MODE="all"
    elif [ -n "${S3_TESTS_DIR}" ]; then
      RESOLVED_CONF_MODE="ceph-s3-tests"
    elif [ -n "${MINT_DIR}" ]; then
      RESOLVED_CONF_MODE="minio-mint"
    else
      RESOLVED_CONF_MODE="plan"
    fi
  fi

  CONF_ARGS=(
    --mode "${RESOLVED_CONF_MODE}"
    --endpoint "${ENDPOINT}"
    --access-key "${ACCESS_KEY}"
    --secret-key "${SECRET_KEY}"
    --region "${REGION}"
    --profile "${CONFORMANCE_PROFILE}"
    --output-dir "${CONF_OUT_DIR}"
  )
  [ -n "${CA_BUNDLE}" ] && CONF_ARGS+=(--tls-ca-bundle "${CA_BUNDLE}")
  [ -n "${CONFORMANCE_BASELINE}" ] && CONF_ARGS+=(--baseline "${CONFORMANCE_BASELINE}")
  [ -n "${S3_TESTS_DIR}" ] && CONF_ARGS+=(--s3-tests-dir "${S3_TESTS_DIR}")
  [ -n "${MINT_DIR}" ] && CONF_ARGS+=(--mint-dir "${MINT_DIR}")

  log "Running S3 conformance runner (--mode ${RESOLVED_CONF_MODE})"
  python3 -B "${SCRIPT_DIR}/scripts/s3_conformance_runner.py" "${CONF_ARGS[@]}" >/dev/null || CONF_EXIT=$?
  CONF_SUMMARY_JSON="${CONF_OUT_DIR}/conformance-summary.json"
fi

FINAL_JSON="${RESULTS_DIR}/results.json"
FINAL_MD="${RESULTS_DIR}/report.md"

python3 -B - "${SECURITY_JSON}" "${CONF_SUMMARY_JSON}" "${FINAL_JSON}" "${FINAL_MD}" "${SEC_EXIT}" "${CONF_EXIT}" <<'PY'
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

sec_json_path = Path(sys.argv[1])
conf_json_arg = sys.argv[2]
final_json_path = Path(sys.argv[3])
final_md_path = Path(sys.argv[4])
sec_exit = int(sys.argv[5])
conf_exit = int(sys.argv[6])

sec_data = json.loads(sec_json_path.read_text(encoding="utf-8"))
conf_data = None
if conf_json_arg and Path(conf_json_arg).is_file():
    conf_data = json.loads(Path(conf_json_arg).read_text(encoding="utf-8"))

overall_passed = (sec_exit == 0) and (conf_exit == 0)
combined = {
    "generated_at": datetime.now(timezone.utc).isoformat(),
    "overall_passed": overall_passed,
    "exit_code": 0 if overall_passed else 1,
    "security_and_tls": sec_data,
    "s3_conformance": conf_data,
}
final_json_path.write_text(json.dumps(combined, indent=2, sort_keys=True) + "\n", encoding="utf-8")

lines = [
    "# RustFS TLS/mTLS, Defensive Red-Team & S3 Conformance Report",
    "",
    f"- **Overall Verdict**: `{'PASS' if overall_passed else 'FAIL'}`",
    f"- **Generated At (UTC)**: `{combined['generated_at']}`",
    f"- **Primary Endpoint**: `{sec_data.get('endpoint', '')}`",
    f"- **Peer Endpoints**: `{', '.join(sec_data.get('peer_endpoints') or [])}`",
    "",
    "## TLS/mTLS & Defensive Boundary Cases",
    "",
    "| Case ID | Title | Status | Duration (ms) | Detail |",
    "| --- | --- | --- | ---: | --- |",
]
for item in sec_data.get("cases") or []:
    detail = str(item.get("detail") or "").replace("|", "\\|")
    lines.append(
        f"| `{item['case_id']}` | {item['title']} | `{item['status']}` | "
        f"{item['duration_ms']:.1f} | {detail} |"
    )
lines.append("")

if conf_data is not None:
    c_counts = conf_data.get("counts") or {}
    lines.extend(
        [
            "## Semantic-Filtered S3 Conformance Summary",
            "",
            f"- **Mode**: `{conf_data.get('mode')}`",
            f"- **Profile**: `{conf_data.get('profile_id')}`",
            f"- **Gate Passed**: `{conf_data.get('gate_passed')}`",
            f"- **Counts**: `PASS={c_counts.get('PASS', 0)}`, `FAIL={c_counts.get('FAIL', 0)}`, "
            f"`REGRESSION={c_counts.get('REGRESSION', 0)}`, "
            f"`KNOWN_UNSUPPORTED={c_counts.get('KNOWN_UNSUPPORTED', 0)}`, "
            f"`EXCLUDED_VENDOR_SEMANTICS={c_counts.get('EXCLUDED_VENDOR_SEMANTICS', 0)}`",
            "",
        ]
    )

final_md_path.write_text("\n".join(lines), encoding="utf-8")
PY

log "Wrote JSON results to ${FINAL_JSON} and report to ${FINAL_MD}"
if [ "${SEC_EXIT}" -ne 0 ] || [ "${CONF_EXIT}" -ne 0 ]; then
  exit 1
fi
exit 0

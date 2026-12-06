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

# rustfs-gray-failure-test.sh
# Turnkey runner for the Linux Device-Mapper (dm-delay + dm-flakey) block-layer
# gray-failure and fsyncgate chaos suite (GRAY-101..GRAY-104).
# Produces gray-failure-verdict.json and gray-failure-report.md in --results-dir.

set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHAOS_PY="${SCRIPT_DIR}/scripts/gray_failure_storage_chaos.py"
WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/rustfs-gray-failure.XXXXXX")"
KEEP_TMP=0
DM_PREFIX="rustfs-gray-$$"

log()  { printf '\033[1;36m[INFO]\033[0m %s\n' "$*"; }
# shellcheck disable=SC2329
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; exit 1; }

# shellcheck disable=SC2329
emergency_dm_sweep() {
  # Defense-in-depth cleanup if the Python runner was interrupted abruptly.
  if [ "$(id -u)" -ne 0 ]; then
    return 0
  fi
  local watchdog_sh="${WORK_TMP}/restore-linear-watchdog.sh"
  if [ -x "${watchdog_sh}" ]; then
    /bin/sh "${watchdog_sh}" >/dev/null 2>&1 || true
  fi
  if [ -d "${WORK_TMP}/mounts" ] && command -v umount >/dev/null 2>&1; then
    local mnt
    for mnt in "${WORK_TMP}/mounts"/drive-*; do
      [ -d "${mnt}" ] || continue
      if mountpoint -q "${mnt}" 2>/dev/null; then
        umount "${mnt}" 2>/dev/null || umount -l "${mnt}" 2>/dev/null || true
      fi
    done
  fi
  if command -v dmsetup >/dev/null 2>&1; then
    local dm_idx dm_dev
    for ((dm_idx=15; dm_idx>=0; dm_idx--)); do
      dm_dev="${DM_PREFIX}-${dm_idx}"
      if [ -e "/dev/mapper/${dm_dev}" ]; then
        dmsetup resume "${dm_dev}" 2>/dev/null || true
        dmsetup remove --retry "${dm_dev}" 2>/dev/null || true
      fi
    done
  fi
  if [ -d "${WORK_TMP}/images" ] && command -v losetup >/dev/null 2>&1; then
    local img lo
    for img in "${WORK_TMP}/images"/drive-*.img; do
      [ -f "${img}" ] || continue
      while IFS= read -r lo; do
        [ -n "${lo}" ] && losetup -d "${lo}" 2>/dev/null || true
      done < <(losetup -j "${img}" 2>/dev/null | cut -d: -f1)
    done
  fi
}

# shellcheck disable=SC2329
cleanup() {
  emergency_dm_sweep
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
  ./rustfs-gray-failure-test.sh [options]

Options:
  --rustfs-bin <path>       Path to rustfs binary to start over dmsetup XFS mounts
  --endpoint <url>          Existing RustFS endpoint mounted over --dm-prefix drives
  --server-pid <pid>        Optional RustFS PID when using --endpoint
  --drives <4..16>          Number of loop+dmsetup block drives (e.g. 4 or 16, default: 4)
  --image-size-mib <mib>    Sparse image size per drive in MiB (default: 512)
  --fs-type <xfs|ext4>      Filesystem formatted onto each dm target (default: xfs)
  --dm-prefix <prefix>      Device-mapper name prefix (default: rustfs-gray-<pid>)
  --cases <all|GRAY-101..>  Cases to execute: all or comma-separated GRAY-101..GRAY-104
  --access-key <key>        Admin S3 access key (default: $RUSTFS_ACCESS_KEY or rustfsadmin)
  --secret-key <key>        Admin S3 secret key (default: $RUSTFS_SECRET_KEY or rustfsadmin)
  --region <region>         Signing region (default: us-east-1)
  --results-dir <dir>       Output directory for gray-failure-verdict.json & gray-failure-report.md
  --preflight-only          Check Linux root / losetup / dmsetup / mkfs capabilities only
  --keep-tmp                Retain temporary workspace directory after completion
  -h, --help                Show this help message
EOF
}

RUSTFS_BIN="${RUSTFS_BIN:-}"
ENDPOINT="${RUSTFS_ENDPOINT:-}"
SERVER_PID=""
DRIVES=4
IMAGE_SIZE_MIB=512
FS_TYPE="xfs"
CASES="all"
ACCESS_KEY="${RUSTFS_ACCESS_KEY:-rustfsadmin}"
SECRET_KEY="${RUSTFS_SECRET_KEY:-rustfsadmin}"
REGION="${RUSTFS_REGION:-us-east-1}"
RESULTS_DIR=""
MODE="run"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --rustfs-bin)
      [ "$#" -ge 2 ] || die "--rustfs-bin requires a binary path"
      RUSTFS_BIN="$2"; shift 2 ;;
    --endpoint)
      [ "$#" -ge 2 ] || die "--endpoint requires a URL"
      ENDPOINT="$2"; shift 2 ;;
    --server-pid)
      [ "$#" -ge 2 ] || die "--server-pid requires a PID"
      SERVER_PID="$2"; shift 2 ;;
    --drives)
      [ "$#" -ge 2 ] || die "--drives requires an integer (4..16)"
      DRIVES="$2"; shift 2 ;;
    --image-size-mib)
      [ "$#" -ge 2 ] || die "--image-size-mib requires an integer"
      IMAGE_SIZE_MIB="$2"; shift 2 ;;
    --fs-type)
      [ "$#" -ge 2 ] || die "--fs-type requires xfs or ext4"
      FS_TYPE="$2"; shift 2 ;;
    --dm-prefix)
      [ "$#" -ge 2 ] || die "--dm-prefix requires a prefix string"
      DM_PREFIX="$2"; shift 2 ;;
    --cases)
      [ "$#" -ge 2 ] || die "--cases requires 'all' or comma-separated case IDs"
      CASES="$2"; shift 2 ;;
    --access-key)
      [ "$#" -ge 2 ] || die "--access-key requires a value"
      ACCESS_KEY="$2"; shift 2 ;;
    --secret-key)
      [ "$#" -ge 2 ] || die "--secret-key requires a value"
      SECRET_KEY="$2"; shift 2 ;;
    --region)
      [ "$#" -ge 2 ] || die "--region requires a value"
      REGION="$2"; shift 2 ;;
    --results-dir)
      [ "$#" -ge 2 ] || die "--results-dir requires a directory path"
      RESULTS_DIR="$2"; shift 2 ;;
    --preflight-only)
      MODE="preflight"; shift ;;
    --keep-tmp)
      KEEP_TMP=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      die "Unknown option: $1 (run with --help for usage)" ;;
  esac
done

command -v python3 >/dev/null 2>&1 || die "python3 is required"
[ -f "${CHAOS_PY}" ] || die "Missing Python runner: ${CHAOS_PY}"

if ! [[ "${DRIVES}" =~ ^[0-9]+$ ]] || [ "${DRIVES}" -lt 4 ] || [ "${DRIVES}" -gt 16 ]; then
  die "--drives must be an integer between 4 and 16 (got: ${DRIVES})"
fi

case "${FS_TYPE}" in
  xfs|ext4) ;;
  *) die "--fs-type must be xfs or ext4 (got: ${FS_TYPE})" ;;
esac

if [ -z "${RESULTS_DIR}" ]; then
  RESULTS_DIR="${TMPDIR:-/tmp}/rustfs-gray-failure-results"
fi
mkdir -p "${RESULTS_DIR}"

PY_ARGS=(
  --mode "${MODE}"
  --drives "${DRIVES}"
  --image-size-mib "${IMAGE_SIZE_MIB}"
  --fs-type "${FS_TYPE}"
  --dm-prefix "${DM_PREFIX}"
  --cases "${CASES}"
  --access-key "${ACCESS_KEY}"
  --secret-key "${SECRET_KEY}"
  --region "${REGION}"
  --work-dir "${WORK_TMP}"
  --results-dir "${RESULTS_DIR}"
)

[ -n "${RUSTFS_BIN}" ] && PY_ARGS+=(--rustfs-bin "${RUSTFS_BIN}")
[ -n "${ENDPOINT}" ] && PY_ARGS+=(--endpoint "${ENDPOINT}")
[ -n "${SERVER_PID}" ] && PY_ARGS+=(--server-pid "${SERVER_PID}")
[ "${KEEP_TMP}" -eq 1 ] && PY_ARGS+=(--keep-work-dir)

log "Running Linux block-layer gray-failure suite (mode=${MODE}, drives=${DRIVES}, cases=${CASES})"
EXIT_CODE=0
python3 -B "${CHAOS_PY}" "${PY_ARGS[@]}" || EXIT_CODE=$?

VERDICT_JSON="${RESULTS_DIR}/gray-failure-verdict.json"
REPORT_MD="${RESULTS_DIR}/gray-failure-report.md"

if [ -f "${VERDICT_JSON}" ]; then
  log "Verdict JSON written to ${VERDICT_JSON}"
fi
if [ -f "${REPORT_MD}" ]; then
  log "Markdown report written to ${REPORT_MD}"
fi

if [ "${EXIT_CODE}" -eq 2 ]; then
  warn "Suite exited with BLOCKED_CAPABILITY (exit code 2): Linux root + dmsetup + ${FS_TYPE} required"
  exit 2
elif [ "${EXIT_CODE}" -ne 0 ]; then
  warn "Gray-failure suite reported failures (exit code ${EXIT_CODE})"
  exit "${EXIT_CODE}"
fi

log "Gray-failure suite completed cleanly (PASS)"
exit 0

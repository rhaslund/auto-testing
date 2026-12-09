#!/usr/bin/env bash
#
# rustfs-performance-test.sh
# RustFS 4x4 cluster performance test (full lifecycle)
#
# Based on the Obsidian note "RustFS Performance Test". Full workflow:
#   1. Cleanup: stop & purge rustfs, remove data dirs on all nodes
#   2. Download the RustFS package on all nodes
#   3. Install RustFS on all nodes (dpkg -i), recreate volume dirs
#   4. Write /etc/default/rustfs (4-node x 4-drive MNMD), start all nodes
#      in parallel and verify the service is Running
#   5. Run the benchmark (warp GET/PUT/MIXED via rustfs-performance-testing.sh)
#   6. Analyze results (summary.tsv / summary.md)
#   7. Final cleanup: stop & purge rustfs, remove data dirs
#
# The script is driven from an admin host (e.g. a jumpbox) and operates on
# the target nodes over SSH, mirroring scripts/test/rustfs_*_test.sh.
#
# Usage:
#   ./rustfs-performance-test.sh --all                  # run all steps 1-7
#   ./rustfs-performance-test.sh --step 5               # run a single step
#   ./rustfs-performance-test.sh --steps 2,3,4          # run selected steps
#   ./rustfs-performance-test.sh --all --dry-run        # preview only
#   ./rustfs-performance-test.sh --all -y --package-url <deb URL>
#
# Notes:
#   - SSH user defaults to azureuser (passwordless sudo on the nodes);
#     pass --ssh-user root if your nodes accept root login.
#   - The benchmark runner defaults to
#     ~/Documents/Obsidian Vault/rustfs-performance-testing.sh; override with
#     --bench-script / RUSTFS_BENCH_SCRIPT. warp must be installed on the
#     admin host.
#   - Steps 1 and 7 destroy the RustFS install and all data (confirmed).
#
set -Eeuo pipefail

# ==================== Configuration (adjust to your environment) ====================

# Target nodes (4x4: 4 nodes x 4 drives each)
if [ -n "${RUSTFS_NODES:-}" ]; then
  read -r -a NODES <<<"${RUSTFS_NODES}"
else
  NODES=(vm000 vm001 vm002 vm003)
fi

SSH_USER="${RUSTFS_SSH_USER:-azureuser}"
SSH_PORT="${RUSTFS_SSH_PORT:-22}"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -p "${SSH_PORT}")

# Package: GitHub release tag, e.g. "1.0.0-rc.3". PACKAGE_URL is derived from
# RUSTFS_VERSION unless --package-url / RUSTFS_PACKAGE_URL is given. The banner
# only prints the resolved URL when a package is actually needed (steps 2-4) or
# was explicitly requested; other steps never download anything, so they report
# "not set" instead of the version-derived URL.
RUSTFS_VERSION="${RUSTFS_VERSION:-1.0.0-rc.3}"
PACKAGE_URL="${RUSTFS_PACKAGE_URL:-}"
ARCH="${RUSTFS_ARCH:-amd64}"
PACKAGES_DIR="/home/rustfs/packages"
PACKAGE_FILE="rustfs.deb"
PACKAGE_SHA256="${RUSTFS_PACKAGE_SHA256:-${PACKAGE_SHA256:-}}"

# 4x4 topology: 4 nodes x 4 drives each, same expression on every node
DRIVES_PER_NODE="${RUSTFS_DRIVES_PER_NODE:-4}"
VOLUMES="http://rustfs-node{1...4}:9000/data/rustfs{1...4}/mnmd"

# RustFS service configuration (written to /etc/default/rustfs)
RUSTFS_CONFIG_FILE="/etc/default/rustfs"
RUSTFS_SERVICE="rustfs"
RUSTFS_PACKAGE_NAME="rustfs"
RUSTFS_USER="rustfs"
ACCESS_KEY="${RUSTFS_ACCESS_KEY:-rustfs@test}"
SECRET_KEY="${RUSTFS_SECRET_KEY:-rustfs@test}"
RUSTFS_ADDRESS=":9000"
RUSTFS_CONSOLE_ADDRESS=":9001"
RUSTFS_CONSOLE_ENABLE=true
RUSTFS_OBS_LOGGER_LEVEL=error
RUSTFS_OBS_LOG_DIRECTORY="/var/log/rustfs/"

# Benchmark runner (step 5/6): prefer the default Obsidian location when HOME
# is available, then fall back to a runner next to this script.
_SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
_DEFAULT_BENCH=""
if [ -n "${HOME:-}" ]; then
  _DEFAULT_BENCH="${HOME}/Documents/Obsidian Vault/rustfs-performance-testing.sh"
fi
if [ -n "${_DEFAULT_BENCH}" ] && [ -x "${_DEFAULT_BENCH}" ]; then
  _BENCH_RESOLVED="${_DEFAULT_BENCH}"
elif [ -x "${_SCRIPT_DIR}/rustfs-performance-testing.sh" ]; then
  _BENCH_RESOLVED="${_SCRIPT_DIR}/rustfs-performance-testing.sh"
elif [ -x "${_SCRIPT_DIR}/rustfs_performance_testing.sh" ]; then
  _BENCH_RESOLVED="${_SCRIPT_DIR}/rustfs_performance_testing.sh"
else
  _BENCH_RESOLVED="${_DEFAULT_BENCH:-${_SCRIPT_DIR}/rustfs_performance_testing.sh}"
fi
BENCH_SCRIPT="${RUSTFS_BENCH_SCRIPT:-${_BENCH_RESOLVED}}"
RESULT_DIR="${RUSTFS_RESULT_DIR:-$(pwd)/warp-bench-results-$(date +%Y%m%d-%H%M%S)}"
WARP_HOST="${RUSTFS_WARP_HOST:-rustfs-node1:9000,rustfs-node2:9000,rustfs-node3:9000,rustfs-node4:9000}"
WARP_BUCKET="${RUSTFS_WARP_BUCKET:-warp-benchmark-bucket}"
WARP_CLEANUP_TIMEOUT="${RUSTFS_WARP_CLEANUP_TIMEOUT:-1800}"
WARP_CLEANUP_ATTEMPTS="${RUSTFS_WARP_CLEANUP_ATTEMPTS:-3}"
WARP_BUDGET_FILE="${RUSTFS_WARP_BUDGET_FILE:-${WARP_BUDGET_FILE:-}}"
WARP_CONCURRENCY="${RUSTFS_WARP_CONCURRENCY:-64}"
WARP_DURATION="${RUSTFS_WARP_DURATION:-5m}"
WARP_GET_OBJECTS="${RUSTFS_WARP_GET_OBJECTS:-2500}"
WARP_SLEEP="${RUSTFS_WARP_SLEEP:-60}"
WARP_ROUND_TIMEOUT="${RUSTFS_WARP_ROUND_TIMEOUT:-900}"
WARP_MAX_CONSECUTIVE_FAILURES="${RUSTFS_WARP_MAX_CONSECUTIVE_FAILURES:-0}"
# Manual method/size selection (passed through to the benchmark runner; empty = full run)
WARP_METHODS="${RUSTFS_WARP_METHODS:-}"
WARP_SIZES="${RUSTFS_WARP_SIZES:-}"

# Timeouts (seconds)
SERVICE_TIMEOUT="${RUSTFS_SERVICE_TIMEOUT:-300}"
POLL_INTERVAL="${RUSTFS_POLL_INTERVAL:-10}"

# ==================== Runtime options (set by CLI) ====================
DRY_RUN=0
ASSUME_YES=0
SKIP_DOWNLOAD=0
PREFLIGHT=0
LOG_FILE=""
SELECTED_STEPS=()

# ==================== Helpers ====================

log()  { printf '\033[1;36m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; exit 1; }

confirm() {
  if [ "${ASSUME_YES}" -eq 1 ] || [ "${DRY_RUN}" -eq 1 ]; then return 0; fi
  printf '\033[1;33m[CONFIRM]\033[0m %s (y/N) ' "$1"
  read -r answer
  case "${answer}" in
    y|Y|yes|YES) return 0 ;;
    *) die "cancelled" ;;
  esac
}

need_cmd() {
  [ "${DRY_RUN}" -eq 1 ] && return 0
  command -v "$1" >/dev/null 2>&1 || die "missing command: $1 ($2); install it first"
}

# Run a remote script on a single node (script is read from stdin)
run_remote() {
  local node="$1" script
  script="$(cat)"
  if [ "${DRY_RUN}" -eq 1 ]; then
    log "DRY-RUN: ssh ${SSH_USER}@${node} <<'REMOTE'"
    printf '%s\n' "${script}" | sed 's/^/    | /'
    return 0
  fi
  log "==> ${node}: executing remote script" >&2
  ( ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" 'bash -s' <<<"${script}" )
}

# Run the same remote script on all nodes in parallel (script from stdin)
run_remote_all() {
  local script pids=() i=0 fail=0
  script="$(cat)"
  for node in "${NODES[@]}"; do
    if [ "${DRY_RUN}" -eq 1 ]; then
      log "DRY-RUN: ssh ${SSH_USER}@${node} <<'REMOTE'"
      printf '%s\n' "${script}" | sed 's/^/    | /'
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
  [ "${fail}" -eq 0 ] || die "one or more remote executions failed"
}

rustfs_config_body() {
  cat <<EOF
RUSTFS_ACCESS_KEY=${ACCESS_KEY}
RUSTFS_SECRET_KEY=${SECRET_KEY}
RUSTFS_VOLUMES="${VOLUMES}"
RUSTFS_ADDRESS="${RUSTFS_ADDRESS}"
RUSTFS_CONSOLE_ADDRESS="${RUSTFS_CONSOLE_ADDRESS}"
RUSTFS_CONSOLE_ENABLE=${RUSTFS_CONSOLE_ENABLE}
RUSTFS_OBS_LOGGER_LEVEL=${RUSTFS_OBS_LOGGER_LEVEL}
RUSTFS_OBS_LOG_DIRECTORY="${RUSTFS_OBS_LOG_DIRECTORY}"
EOF
}

write_rustfs_config() {
  local node="$1" body
  body="$(rustfs_config_body)"
  log "${node}: writing config ${RUSTFS_CONFIG_FILE}"
  {
    printf 'set -euo pipefail\n'
    printf 'SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"\n'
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

wait_service_active() {
  local node="$1" elapsed=0
  log "${node}: waiting for ${RUSTFS_SERVICE} to become active"
  [ "${DRY_RUN}" -eq 1 ] && { log "${node}: (dry-run) skip wait"; return 0; }
  while [ "${elapsed}" -lt "${SERVICE_TIMEOUT}" ]; do
    if ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" \
        "systemctl is-active ${RUSTFS_SERVICE} 2>/dev/null" | grep -q active; then
      log "${node}: service active"
      return 0
    fi
    sleep "${POLL_INTERVAL}"
    elapsed=$((elapsed + POLL_INTERVAL))
  done
  die "${node}: ${RUSTFS_SERVICE} did not become active within ${SERVICE_TIMEOUT}s"
}

verify_service_running() {
  local node="$1"
  log "${node}: checking service status"
  if [ "${DRY_RUN}" -eq 0 ]; then
    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" \
      "systemctl status ${RUSTFS_SERVICE} --no-pager | head -n 12" || true
  fi
}

build_package_url() {
  local asset
  asset="rustfs_$(printf '%s' "${RUSTFS_VERSION}" | tr '-' '.')_${ARCH}.deb"
  printf 'https://github.com/rustfs/rustfs/releases/download/%s/%s' "${RUSTFS_VERSION}" "${asset}"
}

resolve_package_url() {
  if [ -n "${PACKAGE_URL}" ]; then printf '%s' "${PACKAGE_URL}"; else build_package_url; fi
}

# True when the selected steps download/install the package, or a package URL
# was explicitly given. Only then does the banner show a resolved package URL.
banner_needs_package() {
  local step
  if [ -n "${PACKAGE_URL}" ] || [ -n "${RUSTFS_PACKAGE_URL:-}" ]; then return 0; fi
  for step in "${SELECTED_STEPS[@]}"; do
    case "${step}" in
      2|3|4) return 0 ;;
    esac
  done
  return 1
}

preflight() {
  log "preflight checks"
  need_cmd ssh "openssh client"
  need_cmd curl "http client"
  need_cmd warp "warp benchmark tool (for step 5)"
  local step
  for step in "${SELECTED_STEPS[@]}"; do
    if [[ "${step}" == 5 && "${DRY_RUN}" -eq 0 ]]; then
      need_cmd python3 "verified benchmark cleanup"
      need_cmd timeout "bounded benchmark cleanup"
      python3 -c 'import boto3; from botocore.config import Config' \
        || die "Python 3 with boto3 is required for verified benchmark cleanup"
    fi
  done
  if [ ! -x "${BENCH_SCRIPT}" ]; then
    die "benchmark script not found or not executable: ${BENCH_SCRIPT}"
  fi
  if [ "${DRY_RUN}" -eq 0 ]; then
    for node in "${NODES[@]}"; do
      ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" 'echo ok' >/dev/null \
        || die "cannot ssh to ${node}"
    done
    log "all nodes reachable: ${NODES[*]}"
    check_hosts_map
  fi
  log "preflight OK"
}

# The cluster addresses nodes by name (rustfs-node1..4); every node must
# resolve those names to the same IPs. Other test suites that share these VMs
# rewrite /etc/hosts mid-run, which silently splits the cluster and makes
# every node fail storage quorum with a Type=notify timeout. Fail fast with
# the offending mapping instead.
check_hosts_map() {
  local node map bad=0
  for node in "${NODES[@]}"; do
    map="$(ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" \
      "for i in 1 2 3 4; do printf '%s=' \"\$i\"; getent hosts rustfs-node\$i | awk '{printf \"%s,\", \$1}'; echo; done")"
    if [ -z "${map}" ] || printf '%s' "${map}" | grep -q '=$'; then
      warn "${node}: incomplete rustfs-node* resolution:"
      printf '%s\n' "${map}" | sed 's/^/    | /'
      bad=1
    elif [ -z "${HOSTS_MAP_REF:-}" ]; then
      HOSTS_MAP_REF="${map}"
      log "${node}: rustfs-node map: $(printf '%s' "${map}" | tr '\n' ' ')"
    elif [ "${map}" != "${HOSTS_MAP_REF}" ]; then
      warn "${node}: rustfs-node map differs from ${NODES[0]}:"
      printf 'ref:  %s\nnew:  %s\n' "$(printf '%s' "${HOSTS_MAP_REF}" | tr '\n' ' ')" "$(printf '%s' "${map}" | tr '\n' ' ')" | sed 's/^/    | /'
      bad=1
    fi
  done
  [ "${bad}" -eq 0 ] || die "rustfs-node1..4 must resolve identically on all nodes (check /etc/hosts)"
}

# Pin rustfs-node1..4 on every node to the primary address of each VM, so
# concurrent test suites that rewrite /etc/hosts on shared VMs cannot split
# the cluster mid-run. Each node contributes its own address; NODES[i] is
# rustfs-node(i+1) by this suite's fixed topology.
enforce_hosts_map() {
  [ "${DRY_RUN}" -eq 1 ] && return 0
  local node ip block="" i
  [ "${#NODES[@]}" -eq 4 ] || die "expected 4 nodes for the rustfs-node1..4 mapping, got ${#NODES[@]}"
  for i in "${!NODES[@]}"; do
    node="${NODES[$i]}"
    ip="$(ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" "hostname -I | awk '{print \$1}'")"
    [ -n "${ip}" ] || die "cannot determine primary address of ${node}"
    block+="${ip} rustfs-node$((i + 1))\n"
    log "rustfs-node$((i + 1)) -> ${ip} (${node})"
  done
  for node in "${NODES[@]}"; do
    run_remote "${node}" <<REMOTE
set -euo pipefail
SUDO=""; [ "\$(id -u)" -ne 0 ] && SUDO="sudo -n"
# Drop any conflicting entries for the cluster names (other suites keep
# re-adding their own), then append the authoritative mapping.
\${SUDO} sed -i '/[[:space:]]rustfs-node[1-4]\([[:space:]]\|$\)/d' /etc/hosts
printf '%b' "${block}" | \${SUDO} tee -a /etc/hosts >/dev/null
REMOTE
  done
}

# ==================== Steps ====================

step1_cleanup() {
  log "step 1: cleanup environment on all nodes (stop & purge rustfs, remove data dirs)"
  confirm "This DESTROYS the RustFS install and ALL data on ${NODES[*]} (irreversible). Continue?"
  local script
  script="$(cat <<EOF
set -euo pipefail
SUDO=""; [ "\$(id -u)" -ne 0 ] && SUDO="sudo -n"
\${SUDO} systemctl stop rustfs 2>/dev/null || true
if \${SUDO} dpkg -l rustfs 2>/dev/null | grep -q "^ii"; then
  \${SUDO} dpkg -P rustfs
  echo "purged rustfs"
else
  echo "rustfs not installed, skip purge"
fi
for i in \$(seq 1 ${DRIVES_PER_NODE}); do
  \${SUDO} rm -rf /data/rustfs\${i}/mnmd
  \${SUDO} mkdir -p /data/rustfs\${i}/mnmd
  \${SUDO} chown -R rustfs:rustfs /data/rustfs\${i}/mnmd
done
echo "cleanup done on \$(hostname)"
EOF
)"
  printf '%s\n' "${script}" | run_remote_all
  log "step 1 complete"
}

step2_download() {
  log "step 2: download the package on all nodes"
  local url script
  url="$(resolve_package_url)"
  script="$(cat <<EOF
set -euo pipefail
SUDO=""; [ "\$(id -u)" -ne 0 ] && SUDO="sudo -n"
if [ -f "${PACKAGES_DIR}/${PACKAGE_FILE}" ] && [ "${SKIP_DOWNLOAD}" -eq 1 ]; then
  echo "already exists: ${PACKAGES_DIR}/${PACKAGE_FILE}, skipping download"
else
  echo "downloading ${url} ..."
  pkg_tmp="\$(mktemp /tmp/rustfs-pkg.XXXXXX.deb)"
curl -fSL --retry 3 -o "\${pkg_tmp}" "${url}"
  \${SUDO} mkdir -p "${PACKAGES_DIR}"
  \${SUDO} install -m 0644 "\${pkg_tmp}" "${PACKAGES_DIR}/${PACKAGE_FILE}"
  rm -f "\${pkg_tmp}"
fi
if [ -n "${PACKAGE_SHA256}" ]; then
  echo "${PACKAGE_SHA256}  ${PACKAGES_DIR}/${PACKAGE_FILE}" | sha256sum -c - || { echo "checksum verification failed"; exit 1; }
fi
ls -lh "${PACKAGES_DIR}/${PACKAGE_FILE}"
EOF
)"
  printf '%s\n' "${script}" | run_remote_all
  log "step 2 complete"
}

step3_install() {
  log "step 3: install the RustFS service on all nodes"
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
# 1.0.0+ debs ship /etc/default/rustfs as a conffile; without this flag dpkg
# prompts interactively and dies with "end of file on stdin at conffile
# prompt". Keep the on-disk config -- step 4 rewrites it from scratch anyway.
${SUDO} dpkg -i --force-confold /home/rustfs/packages/rustfs.deb
# A stale /etc/systemd/system/rustfs.service and/or rustfs.service.d drop-ins
# (e.g. left by ad-hoc node cleanup or other test suites that share these VMs)
# shadow the unit shipped in /lib/systemd/system. They can repoint ExecStart
# at a different binary or strip the server subcommand, so the perf cluster
# never starts and every node dies with a Type=notify timeout. The unit
# shipped by the deb is authoritative; drop all overrides so it wins.
if [ -e /etc/systemd/system/rustfs.service ]; then
  ${SUDO} rm -f /etc/systemd/system/rustfs.service
fi
if [ -d /etc/systemd/system/rustfs.service.d ]; then
  ${SUDO} rm -rf /etc/systemd/system/rustfs.service.d
fi
${SUDO} systemctl daemon-reload
# Fail fast if anything still overrides the deb unit: the service must run
# /usr/bin/rustfs server with EnvironmentFile=/etc/default/rustfs. Skipped
# when systemd cannot describe the unit (no output), e.g. harnesses that
# stub systemctl out; on perf nodes systemctl cat always emits the unit.
UNIT_DUMP="$(${SUDO} systemctl cat rustfs 2>/dev/null || true)"
if [ -n "${UNIT_DUMP}" ]; then
  printf '%s\n' "${UNIT_DUMP}" | grep -q '^ExecStart=/usr/bin/rustfs server$' \
    || { echo "unexpected rustfs unit: ExecStart is not /usr/bin/rustfs server"; printf '%s\n' "${UNIT_DUMP}"; exit 1; }
  printf '%s\n' "${UNIT_DUMP}" | grep -q '^EnvironmentFile=/etc/default/rustfs' \
    || { echo "unexpected rustfs unit: EnvironmentFile missing"; printf '%s\n' "${UNIT_DUMP}"; exit 1; }
fi
unset UNIT_DUMP
echo "--- installed package ---"
dpkg -l rustfs | tail -n 1
EOF
)"
  printf '%s\n' "${script}" | run_remote_all
  log "step 3 complete"
}

step4_configure_start() {
  log "step 4: write config, start and verify the service on all nodes"
  enforce_hosts_map
  local node pids=() i=0 fail=0 pid
  for node in "${NODES[@]}"; do
    write_rustfs_config "${node}"
  done
  # Wait only on the service_action PIDs: a bare `wait` also waits on the
  # `exec > >(tee ...)` process substitution, deadlocking the step forever.
  for node in "${NODES[@]}"; do
    service_action start "${node}" &
    pids[$i]=$!
    i=$((i+1))
  done
  for pid in "${pids[@]}"; do
    wait "${pid}" || fail=1
  done
  [ "${fail}" -eq 0 ] || die "one or more nodes failed to start ${RUSTFS_SERVICE}"
  for node in "${NODES[@]}"; do
    wait_service_active "${node}"
    verify_service_running "${node}"
  done
  log "step 4 complete"
}

record_performance_candidate() {
  local path="$1" node index target address node_addresses receipt
  local -a targets
  local -A seen_addresses=()
  IFS=',' read -r -a targets <<< "${WARP_HOST}"
  [ "${#targets[@]}" -eq "${#NODES[@]}" ] || die "candidate budget requires one Warp target per node"
  printf 'warp_target\taddress\tnode\texpected_package_sha256\trunning_binary_sha256\tservice_pid\n' > "${path}"
  for index in "${!NODES[@]}"; do
    node="${NODES[index]}"
    target="${targets[index]}"
    [[ "${target}" =~ ^[[:alnum:]][[:alnum:].-]*:9000$ ]] \
      || die "candidate budget requires a direct Warp target at port 9000: ${target}"
    address="$(getent ahostsv4 "${target%:9000}" | awk '$2 == "STREAM" {print $1}' | sort -u)"
    [[ "${address}" =~ ^[0-9.]+$ ]] || die "Warp target must resolve to a single IPv4 address: ${target}"
    [ -z "${seen_addresses[${address}]:-}" ] || die "Warp targets share an address: ${address}"
    seen_addresses[${address}]=1
    node_addresses="$(run_remote "${node}" <<< 'hostname -I')"
    [[ " ${node_addresses} " == *" ${address} "* ]] \
      || die "Warp target ${target} does not resolve to candidate node ${node}"
    receipt="$(verify_running_package_candidate "${node}" "${PACKAGES_DIR}/${PACKAGE_FILE}" "${PACKAGE_SHA256}")" \
      || die "benchmark candidate could not be verified on ${node}"
    printf '%s\t%s\t%s\n' "${target}" "${address}" "${receipt}" >> "${path}"
  done
}

step5_benchmark() {
  log "step 5: run the benchmark (${BENCH_SCRIPT})"
  need_cmd warp "warp benchmark tool"
  confirm "About to run the full GET/PUT/MIXED benchmark (~6-10 hours). Continue?"
  if [ "${DRY_RUN}" -eq 1 ]; then
    log "DRY-RUN: WARP_HOST=${WARP_HOST} WARP_RESULT_DIR=${RESULT_DIR} bash ${BENCH_SCRIPT}"
    return 0
  fi
  local benchmark_rc=0
  if [ -n "${WARP_BUDGET_FILE}" ]; then
    need_cmd getent "resolve direct Warp targets"
    need_cmd cmp "compare candidate receipts"
    [[ "${PACKAGE_SHA256}" =~ ^[0-9A-Fa-f]{64}$ ]] || die "a performance budget requires the candidate package SHA-256"
    [[ "${BENCH_SCRIPT}" -ef "${_SCRIPT_DIR}/rustfs_performance_testing.sh" ]] \
      || die "a performance budget requires the repository benchmark script"
    source "${_SCRIPT_DIR}/scripts/lib/package_candidate.sh"
    [ ! -e "${RESULT_DIR}/master.log" ] || die "performance budget requires a fresh result directory"
    mkdir -p "${RESULT_DIR}"
    record_performance_candidate "${RESULT_DIR}/candidate-before.tsv"
  fi
  WARP_HOST="${WARP_HOST}" \
  WARP_ACCESS_KEY="${ACCESS_KEY}" \
  WARP_SECRET_KEY="${SECRET_KEY}" \
  WARP_BUCKET="${WARP_BUCKET}" \
  WARP_CONCURRENCY="${WARP_CONCURRENCY}" \
  WARP_DURATION="${WARP_DURATION}" \
  WARP_GET_OBJECTS="${WARP_GET_OBJECTS}" \
  WARP_SLEEP_BETWEEN_ROUNDS="${WARP_SLEEP}" \
  WARP_ROUND_TIMEOUT="${WARP_ROUND_TIMEOUT}" \
  WARP_MAX_CONSECUTIVE_FAILURES="${WARP_MAX_CONSECUTIVE_FAILURES}" \
  WARP_CLEANUP_TIMEOUT="${WARP_CLEANUP_TIMEOUT}" \
  WARP_BUDGET_FILE="${WARP_BUDGET_FILE}" \
  WARP_CLEANUP_ATTEMPTS="${WARP_CLEANUP_ATTEMPTS}" \
  WARP_METHODS="${WARP_METHODS}" \
  WARP_SIZES="${WARP_SIZES}" \
  WARP_RESULT_DIR="${RESULT_DIR}" \
  bash "${BENCH_SCRIPT}" || benchmark_rc=$?
  if [ -n "${WARP_BUDGET_FILE}" ]; then
    record_performance_candidate "${RESULT_DIR}/candidate-after.tsv"
    cmp -s "${RESULT_DIR}/candidate-before.tsv" "${RESULT_DIR}/candidate-after.tsv" \
      || die "running candidate changed during the benchmark"
    log "candidate package, running binaries and service processes match before and after the benchmark"
  fi
  [ "${benchmark_rc}" -eq 0 ] || return "${benchmark_rc}"
  log "step 5 complete (results in ${RESULT_DIR})"
}

step6_analyze() {
  local summary="${RESULT_DIR}/summary.md"
  log "step 6: analyze results from ${RESULT_DIR}"
  if [ "${DRY_RUN}" -eq 1 ]; then
    log "DRY-RUN: bash ${BENCH_SCRIPT} --parse-only ${RESULT_DIR}"
    return 0
  fi
  if [ ! -d "${RESULT_DIR}" ]; then
    die "result directory not found: ${RESULT_DIR}"
  fi
  if [ -f "${summary}" ]; then
    log "summary already generated: ${summary}"
  else
    log "generating summary with --parse-only"
    WARP_METHODS="${WARP_METHODS}" \
    WARP_SIZES="${WARP_SIZES}" \
    bash "${BENCH_SCRIPT}" --parse-only "${RESULT_DIR}"
    summary="${RESULT_DIR}/summary.reparsed.md"
  fi
  log "----- ${summary} -----"
  cat "${summary}"
  log "step 6 complete"
}

step7_cleanup() {
  log "step 7: final cleanup on all nodes (stop & purge rustfs, remove data dirs)"
  confirm "This DESTROYS the RustFS install and ALL data on ${NODES[*]} (irreversible). Continue?"
  local script
  script="$(cat <<EOF
set -euo pipefail
SUDO=""; [ "\$(id -u)" -ne 0 ] && SUDO="sudo -n"
\${SUDO} systemctl stop rustfs 2>/dev/null || true
if \${SUDO} dpkg -l rustfs 2>/dev/null | grep -q "^ii"; then
  \${SUDO} dpkg -P rustfs
  echo "purged rustfs"
fi
for i in \$(seq 1 ${DRIVES_PER_NODE}); do
  \${SUDO} rm -rf /data/rustfs\${i}/mnmd
done
echo "cleanup done on \$(hostname)"
EOF
)"
  printf '%s\n' "${script}" | run_remote_all
  log "step 7 complete"
}

# ==================== CLI ====================

usage() {
  cat <<'USAGE'
Usage: ./rustfs-performance-test.sh [options]

Steps:
  1  cleanup environment (purge rustfs, remove data dirs)   [destructive]
  2  download the RustFS package on all nodes
  3  install RustFS (dpkg -i)
  4  write config, start service, verify Running
  5  run benchmark (warp GET/PUT/MIXED)
  6  analyze results (summary.tsv / summary.md)
  7  final cleanup (purge rustfs, remove data dirs)         [destructive]

Options:
  --all                     Run all steps 1-7
  --step N                  Run a single step
  --steps 1,3,5-7           Run selected steps
  --version VERSION         GitHub release tag (default 1.0.0-rc.3, used only when
                            no --package-url is given for a download/install step)
  --package-url URL         Direct deb URL (overrides --version)
  --sha256 HASH             Verify package checksum
  --skip-download           Keep an existing package file
  --bench-script PATH       Benchmark runner (default: Obsidian Vault rustfs-performance-testing.sh)
  --result-dir DIR          Benchmark result directory
  --warp-duration DUR       warp duration per round (default 5m)
  --warp-round-timeout N    hard timeout per round in seconds (default 900)
  --warp-max-consecutive-failures N
                            abort after N consecutive failed rounds (default 0 = never)
  --warp-concurrency N      warp concurrency (default 64)
  --ssh-user USER           SSH user (default azureuser)
  --ssh-port PORT           SSH port (default 22)
  --preflight               Check environment and exit
  --log-file FILE           Append all output to FILE
  --dry-run                 Preview commands without executing them
  -y, --yes                 Skip all confirmation prompts
  -h, --help                Show this help

Examples:
  ./rustfs-performance-test.sh --all
  ./rustfs-performance-test.sh --all --dry-run
  ./rustfs-performance-test.sh --all -y --package-url https://dl.rustfs.com/...deb
  ./rustfs-performance-test.sh --step 5
USAGE
}

expand_steps() {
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
  local step
  for step in "${SELECTED_STEPS[@]}"; do
    case "${step}" in
      1) step1_cleanup ;;
      2) step2_download ;;
      3) step3_install ;;
      4) step4_configure_start ;;
      5) step5_benchmark ;;
      6) step6_analyze ;;
      7) step7_cleanup ;;
      *) die "unknown step: ${step}" ;;
    esac
    log "step ${step} completed"
  done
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
      --version) RUSTFS_VERSION="$1"; shift ;;
      --package-url) PACKAGE_URL="$1"; shift ;;
      --sha256) PACKAGE_SHA256="$1"; shift ;;
      --skip-download) SKIP_DOWNLOAD=1 ;;
      --bench-script) BENCH_SCRIPT="$1"; shift ;;
      --result-dir) RESULT_DIR="$1"; shift ;;
      --warp-duration) WARP_DURATION="$1"; shift ;;
      --warp-round-timeout) WARP_ROUND_TIMEOUT="$1"; shift ;;
      --warp-max-consecutive-failures) WARP_MAX_CONSECUTIVE_FAILURES="$1"; shift ;;
      --warp-concurrency) WARP_CONCURRENCY="$1"; shift ;;
      --ssh-user) SSH_USER="$1"; shift ;;
      --ssh-port) SSH_PORT="$1"; shift ;;
      --preflight) PREFLIGHT=1 ;;
      --log-file) LOG_FILE="$1"; shift ;;
      --dry-run) DRY_RUN=1 ;;
      -y|--yes) ASSUME_YES=1 ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option: ${opt} (see --help)" ;;
    esac
  done
  if [ -n "${LOG_FILE}" ]; then
    mkdir -p "$(dirname "${LOG_FILE}")"
    exec > >(tee -a "${LOG_FILE}") 2>&1
  fi
  if [ "${all}" -eq 1 ]; then
    SELECTED_STEPS=(1 2 3 4 5 6 7)
  fi
  if [ "${PREFLIGHT}" -eq 1 ]; then
    preflight
    if [ "${#SELECTED_STEPS[@]}" -eq 0 ]; then
      log "preflight only; done"
      exit 0
    fi
  fi
  [ "${#SELECTED_STEPS[@]}" -gt 0 ] || die "no steps selected (--all / --step / --steps)"
  log "nodes: ${NODES[*]}  ssh user: ${SSH_USER}"
  if banner_needs_package; then
    log "package: $(resolve_package_url)"
  else
    log "package: not set (no download/install step selected)"
  fi
  log "result dir: ${RESULT_DIR}"
  [ "${DRY_RUN}" -eq 1 ] && warn "DRY-RUN mode: only printing the commands that would run"
  run_steps
  log "all done"
}

# Allow sourcing the file for unit tests without running main.
if [ "${RUSTFS_PERF_SCRIPT_SOURCE_ONLY:-0}" != "1" ]; then
  main "$@"
fi

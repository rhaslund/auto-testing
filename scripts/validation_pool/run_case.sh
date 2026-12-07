#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUSTFS_POOL_SCRIPT_SOURCE_ONLY=1 source "${ROOT}/rustfs_pool_expand.sh"
export RUSTFS_POOL_VALIDATION_MODE=1
RUSTFS_OBS_LOGGER_LEVEL=info

configure_pool_layout() {
  local case_id="$1"
  [ "${#NODES[@]}" -ge 2 ] || die "pool validation needs two auto-testing nodes"
  POOL1_VOLUMES="http://rustfs-node2:9000/data/rustfs{1...4}/mnmd"
  INITIAL_POOL_NODES=("${NODES[0]}")
  JOINING_POOL_NODES=()
  if [[ "${case_id}" == pool.hot-reload-* && "${#NODES[@]}" -ge 4 ]]; then
    NODES=("${NODES[@]:0:4}")
    INITIAL_POOL_NODES=("${NODES[@]:0:2}")
    JOINING_POOL_NODES=("${NODES[@]:2:2}")
    VOLUMES_1="http://rustfs-node{1...2}:9000/data/rustfs{1...4}/mnmd"
    POOL1_VOLUMES="http://rustfs-node{3...4}:9000/data/rustfs{1...4}/mnmd"
    VOLUMES_2="${VOLUMES_1} ${POOL1_VOLUMES}"
  else
    NODES=("${NODES[@]:0:2}")
    if [[ "${case_id}" == pool.hot-reload-* ]]; then
      INITIAL_POOL_NODES=("${NODES[@]}")
      VOLUMES_1="http://rustfs-node{1...2}:9000/data/rustfs{1...2}/mnmd"
      POOL1_VOLUMES="http://rustfs-node{1...2}:9000/data/rustfs{3...4}/mnmd"
      VOLUMES_2="${VOLUMES_1} ${POOL1_VOLUMES}"
      HOT_RELOAD=1
    fi
  fi
  NODE_ENDPOINTS=("${NODE_ENDPOINTS[@]:0:${#NODES[@]}}")
  [ "${#NODE_ENDPOINTS[@]}" -eq "${#NODES[@]}" ] || die "missing pool node endpoints"
  LEGACY_ENDPOINT="${NODE_ENDPOINTS[0]}"
  ADMIN_ENDPOINT="${NODE_ENDPOINTS[0]}"
  WARP_ENDPOINT="${NODE_ENDPOINTS[0]}"
  ASSUME_YES=1
  resolve_endpoints
}
MARKER=/etc/rustfs-pool-validation-id

check_marker() {
  local node
  [ -n "${POOL_VALIDATION_RUN_ID:-}" ] || die "pool run identity missing"
  for node in "${NODES[@]}"; do
    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" \
      "test \"\$(cat ${MARKER})\" = \"${POOL_VALIDATION_RUN_ID}\"" \
      || die "pool environment marker does not match on ${node}"
  done
}

mark_nodes() {
  local node
  for node in "${NODES[@]}"; do
    printf 'printf %%s %q | sudo -n tee %s >/dev/null\n' \
      "${POOL_VALIDATION_RUN_ID}" "${MARKER}" | run_remote "${node}"
  done
}

reset_initial() {
  local node
  for node in "${NODES[@]}"; do
    if ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" \
        "systemctl cat ${RUSTFS_SERVICE} >/dev/null 2>&1"; then
      service_action stop "${node}"
    else
      log "${node}: ${RUSTFS_SERVICE} is not installed; stop skipped"
    fi
  done
  for node in "${NODES[@]}"; do
    run_remote "${node}" <<'REMOTE'
set -euo pipefail
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"
for i in 1 2 3 4; do
  ${SUDO} rm -rf "/data/rustfs${i}/mnmd"
  ${SUDO} install -d -o rustfs -g rustfs "/data/rustfs${i}/mnmd"
done
REMOTE
  done
  start_initial_pool
}

start_initial_pool() {
  local node
  for node in "${INITIAL_POOL_NODES[@]}"; do
    write_rustfs_config "${node}" "${VOLUMES_1}"
    ensure_volume_dirs "${node}" "${VOLUMES_1}"
  done
  start_and_wait_nodes "${INITIAL_POOL_NODES[@]}"
  wait_node_ready 0
}

prepare_expanded_pool() {
  local node
  for node in "${NODES[@]}"; do
    write_rustfs_config "${node}" "${VOLUMES_2}"
    ensure_volume_dirs "${node}" "${VOLUMES_2}"
  done
  for node in "${JOINING_POOL_NODES[@]}"; do
    # A joining process serves its drives before the coordinated cutover makes it ready.
    printf 'sudo -n systemctl start --no-block %q' "${RUSTFS_SERVICE}" | run_remote "${node}"
  done
}

expand_fixture_pools() {
  if [ -z "${JOINING_POOL_NODES[0]:-}" ]; then
    step5_expand_pool2
    return
  fi
  # Decommission and negative guards begin with two online pools and a verified object inventory.
  local node
  for node in "${INITIAL_POOL_NODES[@]}"; do service_action stop "${node}"; done
  for node in "${NODES[@]}"; do
    write_rustfs_config "${node}" "${VOLUMES_2}"
    ensure_volume_dirs "${node}" "${VOLUMES_2}"
  done
  start_and_wait_nodes "${NODES[@]}"
  verify_pools 2
}

retire_pool_config() {
  service_action stop "${NODES[0]}"
  service_action stop "${NODES[1]}"
  write_rustfs_config "${NODES[1]}" "${POOL1_VOLUMES}"
  ensure_volume_dirs "${NODES[1]}" "${POOL1_VOLUMES}"
  start_and_wait_nodes "${NODES[1]}"
  wait_node_ready 1
}

disk_probe() {
  local mode="$1" phase="$2" node index path
  printf 'phase=%s mode=%s\n' "${phase}" "${mode}"
  for node in "${NODES[@]}"; do
    for index in 1 2 3 4; do
      path="/data/rustfs${index}/mnmd"
      printf 'node=%s path=%s\n' "${node}" "${path}"
      {
        printf 'set -euo pipefail\n'
        printf 'findmnt -rn -T %q -o TARGET,SOURCE,FSTYPE,UUID\n' "${path}"
        printf "python3 - %q %q <<'POOL_DISK_PROBE'\n" "${mode}" "${path}"
        cat "${ROOT}/scripts/validation_pool/pool_disk_probe.py"
        printf '\nPOOL_DISK_PROBE\n'
      } | run_remote "${node}"
    done
  done
}

collect_decommission_logs() {
  local node="$1" since="$2"
  ssh "${SSH_OPTS[@]}" "${SSH_USER}@${node}" "
    set -u
    SUDO=''; [ \"\$(id -u)\" -ne 0 ] && SUDO='sudo -n'
    journal_ok=0
    if \${SUDO} journalctl -u ${RUSTFS_SERVICE} --since $(printf '%q' "${since}") \
        --no-pager --output=cat; then
      journal_ok=1
    fi
    file_ok=0
    for log_file in /var/log/rustfs/*.log; do
      [ -f \"\${log_file}\" ] || continue
      tail_file=\$(mktemp)
      if ! \${SUDO} tail -n 200001 \"\${log_file}\" > \"\${tail_file}\"; then
        rm -f \"\${tail_file}\"
        exit 1
      fi
      if [ \"\$(\${SUDO} head -n 1 \"\${log_file}\")\" != \"\$(head -n 1 \"\${tail_file}\")\" ]; then
        # The file has more lines than the tail window; the Python side
        # ignores the marker when the oldest retained record predates --since.
        echo '__RUSTFS_LOG_TAIL_TRUNCATED__'
      fi
      cat \"\${tail_file}\"
      rm -f \"\${tail_file}\"
      file_ok=1
    done
    [ \"\${journal_ok}\" = 1 ] || [ \"\${file_ok}\" = 1 ] || {
      echo 'no decommission logs collected' >&2
      exit 1
    }
  "
}

expand_with_integrity_probe() (
  local key ignored code
  # This hook runs in a fresh process. Its integrity probe must exist before the topology changes.
  PROBE_BUCKET="pool-probe-$(python3 -c 'import uuid; print(uuid.uuid4().hex)')"
  PROBE_MANIFEST_FILE="$(mktemp "${TMPDIR:-/tmp}/rustfs-pool-validation-probes.XXXXXX")"
  trap 'rm -f -- "${PROBE_MANIFEST_FILE}"; cleanup_runtime' EXIT
  seed_pool_probe_objects
  expand_fixture_pools
  while IFS=$'\t' read -r key ignored; do
    admin_api DELETE "/${PROBE_BUCKET}/${key}" "" >/dev/null
    code="$(admin_api_code)"
    [ "${code}" = 204 ] || die "probe object cleanup returned HTTP ${code}"
  done < "${PROBE_MANIFEST_FILE}"
  admin_api DELETE "/${PROBE_BUCKET}" "" >/dev/null
  code="$(admin_api_code)"
  [ "${code}" = 204 ] || die "probe bucket cleanup returned HTTP ${code}"
)

pool_hook() {
  local action="${1:-}" layout="" phase="" since="" node output0_file output1_file journal_since
  shift || true
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --layout) layout="$2"; shift 2 ;;
      --phase) phase="$2"; shift 2 ;;
      --since) since="$2"; shift 2 ;;
      *) die "unknown pool hook option: $1" ;;
    esac
  done
  check_marker
  case "${action}" in
    reset) reset_initial ;;
    topology)
      case "${layout}" in
        prepare-expand) prepare_expanded_pool ;;
        initial) reset_initial ;;
        expanded) expand_with_integrity_probe ;;
        retired) retire_pool_config ;;
        *) die "unknown pool layout: ${layout}" ;;
      esac ;;
    restart)
      case "${layout}" in
        expanded)
          service_action_all restart
          wait_node_ready 0
          wait_node_ready 1 ;;
        retired)
          service_action restart "${NODES[1]}"
          wait_node_ready 1 ;;
        *) die "unknown pool restart layout: ${layout}" ;;
      esac ;;
    census) disk_probe census "${phase}" ;;
    diagnostic)
      if [ -n "${since}" ]; then
        journal_since="$(python3 -c 'from datetime import datetime,timezone; import sys; value=datetime.fromisoformat(sys.argv[1].replace("Z","+00:00")); assert value.tzinfo is not None; print(value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f UTC"))' "${since}")"
        output0_file="$(mktemp "${TMPDIR:-/tmp}/pool-journal-node0.XXXXXX")"
        output1_file="$(mktemp "${TMPDIR:-/tmp}/pool-journal-node1.XXXXXX")"
        if ! collect_decommission_logs "${NODES[0]}" "${journal_since}" > "${output0_file}" \
            || ! collect_decommission_logs "${NODES[1]}" "${journal_since}" > "${output1_file}"; then
          rm -f "${output0_file}" "${output1_file}"
          die "failed to collect decommission journal evidence"
        fi
        jq -n --arg phase "${phase}" --arg since "${since}" \
          --arg node0 "${NODES[0]}" --arg node1 "${NODES[1]}" \
          --rawfile output0 "${output0_file}" --rawfile output1 "${output1_file}" \
          '{environmentId:"lifecycle-a",phase:$phase,mode:"decommission-journal",since:$since,nodes:{($node0):$output0,($node1):$output1}}'
        rm -f "${output0_file}" "${output1_file}"
      else
        disk_probe metadata "${phase}"
      fi ;;
    cleanup) step0_reset ;;
    *) die "unknown pool hook: ${action}" ;;
  esac
}

hook_json() {
  python3 -c 'import json,sys; print(json.dumps(sys.argv[1:]))' \
    bash "${ROOT}/scripts/validation_pool/run_case.sh" hook "$1"
}

setup_environment() {
  step0_reset
  step1_download
  step2_install
  if [ "${#INITIAL_POOL_NODES[@]}" -eq 1 ]; then
    step3_start_first_pool
  else
    start_initial_pool
    verify_pools 1
  fi
  mark_nodes
}

run_validation() {
  local case_id="" candidate="" testing_commit="" artifacts="" setup_rc=0 harness_rc=0 cleanup_rc=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --validation-case) case_id="$2"; shift 2 ;;
      --candidate-manifest) candidate="$2"; shift 2 ;;
      --testing-commit) testing_commit="$2"; shift 2 ;;
      --validation-artifacts-dir) artifacts="$2"; shift 2 ;;
      --dry-run) DRY_RUN=1; shift ;;
      -y|--yes) shift ;;
      *) die "unknown pool validation option: $1" ;;
    esac
  done
  configure_pool_layout "${case_id}"
  local profile=lifecycle-a
  case "${case_id}" in
    pool.hot-reload-expand|pool.hot-reload-decommission|pool.hot-reload-negative-guards) profile=multi-pool-cluster ;;
  esac
  [[ "${case_id}" == pool.* ]] || die "pool validation case required"
  python3 -B -c 'import sys; sys.path.insert(0,sys.argv[1]); from scripts.validation_pool.case_plan import POOL_CASE_IDS; sys.exit(0 if sys.argv[2] in POOL_CASE_IDS else 2)' \
    "${ROOT}" "${case_id}" || die "unknown canonical pool case: ${case_id}"
  if [ "${DRY_RUN}" -eq 1 ]; then
    POOL_VALIDATION_RUN_ID="${case_id}-dry-run"
    setup_environment
    return 0
  fi
  [ -f "${candidate}" ] || die "candidate manifest missing"
  [ -n "${artifacts}" ] && [ ! -e "${artifacts}" ] || die "fresh artifact directory required"
  [ "${testing_commit}" = "$(git -C "${ROOT}" rev-parse HEAD)" ] || die "testing commit differs from checkout"
  PACKAGE_URL="$(jq -er '.package_url' "${candidate}")"
  PACKAGE_SHA256="$(jq -er '.package_sha256' "${candidate}")"
  [[ "${PACKAGE_SHA256}" =~ ^[0-9a-f]{64}$ ]] || die "invalid candidate SHA-256"
  export RUSTFS_NODES="${NODES[*]}" RUSTFS_ADMIN_ENDPOINT="${NODE_ENDPOINTS[0]}"
  export POOL_VALIDATION_RUN_ID="${case_id}-$(date +%s)-$$"
  mkdir -p "${artifacts}/cases" "${artifacts}/evidence/${case_id}/pool"
  local evidence="${artifacts}/evidence/${case_id}" harness="${artifacts}/evidence/${case_id}/pool"
  python3 "${ROOT}/scripts/validation_result.py" --case-id "${case_id}" \
    --profile "${profile}" --result-file "${artifacts}/cases/${case_id}.json" \
    --verdict RUNNING --cleanup-status PENDING
  (setup_environment) > "${evidence}/setup.log" 2>&1 || setup_rc=$?
  if [ "${setup_rc}" -ne 0 ]; then
    cat "${evidence}/setup.log"
    (step0_reset) > "${evidence}/cleanup.log" 2>&1 || true
    return 1
  fi
  local binary_sha endpoint node_args=()
  for endpoint in "${NODE_ENDPOINTS[@]}"; do node_args+=(--node-endpoint "${endpoint}"); done
  binary_sha="$(ssh "${SSH_OPTS[@]}" "${SSH_USER}@${NODES[0]}" sha256sum /usr/bin/rustfs | awk '{print $1}')"
  [[ "${binary_sha}" =~ ^[0-9a-f]{64}$ ]] || die "installed RustFS binary SHA-256 unavailable"
  python3 -B "${ROOT}/scripts/validation_pool/pool_behavior.py" \
    --case "${case_id}" --endpoint "${NODE_ENDPOINTS[0]}" \
    "${node_args[@]}" \
    --access-key "${ACCESS_KEY}" --secret-key "${SECRET_KEY}" \
    --run-id "${POOL_VALIDATION_RUN_ID}" --evidence-dir "${harness}" \
    --rc-bin "$(command -v rc)" --cleanup-on-failure \
    --reset-hook "$(hook_json reset)" --topology-hook "$(hook_json topology)" \
    --restart-hook "$(hook_json restart)" --census-hook "$(hook_json census)" \
    --diagnostic-hook "$(hook_json diagnostic)" --cleanup-hook "$(hook_json cleanup)" \
    > "${evidence}/test.log" 2>&1 || harness_rc=$?
  cat "${evidence}/test.log"
  if ! jq -e '.cleanupOutcome.state == "pass"' "${harness}/run-manifest.json" >/dev/null 2>&1; then
    (pool_hook cleanup) > "${evidence}/fallback-cleanup.log" 2>&1 || cleanup_rc=$?
  fi
  local verdict=FAIL reason="pool behavior assertions failed; inspect evidence" cleanup_status=FAIL
  if jq -e '.cleanupOutcome.state == "pass"' "${harness}/run-manifest.json" >/dev/null 2>&1; then
    cleanup_status=PASS
  fi
  if [ "${harness_rc}" -eq 0 ] && [ "${cleanup_rc}" -eq 0 ] && \
     python3 -B "${ROOT}/scripts/validation_ilm/verify_result.py" "${case_id}" "${harness}"; then
    verdict=PASS; reason=""
  elif jq -e '.status.state == "infra_error"' "${harness}/result.json" >/dev/null 2>&1; then
    verdict=INFRA_ERROR; reason="pool environment or execution infrastructure failed; inspect evidence"
  fi
  local args=("${ROOT}/scripts/validation_result.py" --case-id "${case_id}"
    --profile "${profile}" --result-file "${artifacts}/cases/${case_id}.json"
    --verdict "${verdict}" --cleanup-status "${cleanup_status}"
    --candidate-manifest "${candidate}" --rc-bin "$(command -v rc)"
    --testing-commit "${testing_commit}" --binary-sha256 "${binary_sha}"
    --evidence "evidence/${case_id}/setup.log" --evidence "evidence/${case_id}/test.log")
  if [ -n "${reason}" ]; then args+=(--reason "${reason}"); fi
  if [ "${verdict}" = PASS ]; then
    local file
    while IFS= read -r -d '' file; do
      args+=(--evidence "${file#"${artifacts}/"}")
    done < <(find "${harness}" -type f -print0 | sort -z)
  fi
  python3 "${args[@]}"
  [ "${verdict}" = PASS ]
}

case "${1:-}" in
  hook) configure_pool_layout "${POOL_VALIDATION_RUN_ID:-}"; shift; pool_hook "$@" ;;
  *) run_validation "$@" ;;
esac

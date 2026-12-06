#!/usr/bin/env bash
# HEAL-9892: Live 3-node x 2-drive EC:3 Docker regression for interrupted
# overwrite recovery and fail-closed rollback fencing (rustfs#9892).
#
# Subcases exercised on one disposable 3x2 EC:3 cluster (data=3, parity=3,
# read_quorum=3, write_quorum=4):
#   1. Positive: remote-node POST /rustfs/admin/v3/heal/<bucket>/<key> against
#      [V2x2, V3x2(V2 bkp + 64-byte xl.meta.overwrite-aborted), V1x2] recovers
#      V2 across all 6 drives and consumes both xl.meta.bkp and
#      xl.meta.overwrite-aborted.
#   2. Negative clock-skew: [V2x2(unwitnessed V1 bkp), V3x2, V1x2] refuses
#      rollback on GET/HEAD and Admin Heal, preserving all 6 drives byte-exact.
#   3. Negative consecutive: [V4x2(V3 bkp + certified V4->V3 receipt), V2x2,
#      V3x1, V1x1] refuses uncommitted V3 resurrection on GET/HEAD and Admin
#      Heal, preserving all 6 drives byte-exact.
set -euo pipefail

# Build the exact 64-byte OverwriteRollbackProof receipt:
#   SHA256(live xl.meta) || SHA256(backup xl.meta)
build_overwrite_abort_receipt() {
  local live_meta="$1" backup_meta="$2" out_receipt="$3" size
  test -f "${live_meta}" || { echo "missing live metadata: ${live_meta}" >&2; return 1; }
  test -f "${backup_meta}" || { echo "missing backup metadata: ${backup_meta}" >&2; return 1; }
  {
    openssl dgst -sha256 -binary "${live_meta}"
    openssl dgst -sha256 -binary "${backup_meta}"
  } > "${out_receipt}"
  size="$(wc -c < "${out_receipt}" | tr -d '[:space:]')"
  if [ "${size}" != "64" ]; then
    echo "expected 64-byte overwrite-aborted receipt, got ${size}" >&2
    return 1
  fi
}

heal_receipt_reports_success() {
  local status_file="$1"
  jq -e '
    (.summary // "") == "finished"
    and ((.outcome.counters.failed // .progress.objectsFailed // 0) == 0)
    and ((.outcome.counters.unknown // 0) == 0)
  ' "${status_file}" >/dev/null 2>&1
}

heal_receipt_reports_failure() {
  local status_file="$1"
  jq -e '
    ((.outcome.counters.failed // .progress.objectsFailed // 0) > 0)
    or ((.summary // "") == "failed")
    or ((.summary // "") == "stopped")
    or ((.detail // "") | length > 0)
    or any((.outcome.objects // [])[]; (.disposition.state // "") == "failed")
  ' "${status_file}" >/dev/null 2>&1
}

slot_container() {
  local slot="$1"
  case "${slot}" in
    0|1) printf '%s\n' "${containers[0]}" ;;
    2|3) printf '%s\n' "${containers[1]}" ;;
    4|5) printf '%s\n' "${containers[2]}" ;;
    *) echo "invalid slot: ${slot}" >&2; return 1 ;;
  esac
}

slot_disk() {
  local slot="$1"
  case "${slot}" in
    0|2|4) printf '/data/disk1\n' ;;
    1|3|5) printf '/data/disk2\n' ;;
    *) echo "invalid slot: ${slot}" >&2; return 1 ;;
  esac
}

signed() {
  curl --noproxy '*' -sS --max-time 30 \
    --aws-sigv4 'aws:amz:us-east-1:s3' --user "${access}:${secret}" "$@"
}

expect_status() {
  local expected="$1" actual
  shift
  actual="$(signed -o "${evidence}/last-response" -w '%{http_code}' "$@")"
  if [ "${actual}" != "${expected}" ]; then
    echo "Expected HTTP ${expected}, got ${actual} for ${*: -1}" >&2
    cat "${evidence}/last-response" >&2
    return 1
  fi
}

expect_non_200() {
  local actual
  actual="$(signed -o "${evidence}/last-response" -w '%{http_code}' "$@")"
  if [ "${actual}" = "200" ] || [ "${actual}" = "000" ]; then
    echo "Expected non-200 S3 error, got HTTP ${actual} for ${*: -1}" >&2
    cat "${evidence}/last-response" >&2
    return 1
  fi
}

endpoint_for() {
  printf 'http://%s\n' "$(docker port "$1" 9000/tcp)"
}

all_ready() {
  local url
  for url in "${endpoints[@]}"; do
    curl --noproxy '*' -fsS --max-time 2 "${url}/health/ready" >/dev/null 2>&1 || return 1
  done
}

wait_for() {
  local description="$1" deadline=$((SECONDS + $2))
  shift 2
  until "$@"; do
    if (( SECONDS >= deadline )); then
      echo "Timed out waiting for ${description}" >&2
      return 1
    fi
    sleep 2
  done
}

refresh_endpoints() {
  local i
  for i in 0 1 2; do
    endpoints[$i]="$(endpoint_for "${containers[$i]}")"
  done
}

stop_cluster() {
  local node
  for node in "${containers[@]}"; do
    docker stop --timeout 5 "${node}" >/dev/null
  done
}

start_cluster() {
  local node
  for node in "${containers[@]}"; do
    docker start "${node}" >/dev/null
  done
  refresh_endpoints
  wait_for 'all three peers to become ready' 180 all_ready
}

make_payload() {
  local out="$1" tag="$2"
  # 256 KiB exceeds the 128 KiB inline threshold so each generation receives
  # a distinct unshared UUID data directory on disk.
  python3 - "${out}" "${tag}" <<'PY'
import hashlib, sys
path, tag = sys.argv[1], sys.argv[2]
block = hashlib.sha256(f"HEAL-9892:{tag}".encode()).digest()
with open(path, "wb") as handle:
    handle.write((block * (262144 // len(block)))[:262144])
PY
}

capture_generation() {
  local bucket="$1" key="$2" gen="$3" slot node disk snap_dir shard_name
  for slot in 0 1 2 3 4 5; do
    node="$(slot_container "${slot}")"
    disk="$(slot_disk "${slot}")"
    snap_dir="${evidence}/snapshots/${bucket}/${key}/${gen}/slot-${slot}"
    mkdir -p "${snap_dir}/shard"
    shard_name="$(docker exec "${node}" sh -ec '
      root="$1/$2/$3"
      set -- "$root"/*/part.1
      test "$#" -eq 1
      test -f "$1"
      shard_dir=${1%/*}
      printf "%s\n" "${shard_dir##*/}"
    ' sh "${disk}" "${bucket}" "${key}")"
    printf '%s\n' "${shard_name}" > "${snap_dir}/data-dir"
    docker exec "${node}" cat "${disk}/${bucket}/${key}/xl.meta" > "${snap_dir}/xl.meta"
    docker cp "${node}:${disk}/${bucket}/${key}/${shard_name}/." "${snap_dir}/shard/" >/dev/null
  done
}

install_slot_state() {
  local bucket="$1" key="$2" slot="$3" live_gen="$4" backup_gen="${5:-}" certified="${6:-0}"
  local node disk live_snap live_dir bkp_snap bkp_dir receipt_file
  node="$(slot_container "${slot}")"
  disk="$(slot_disk "${slot}")"
  live_snap="${evidence}/snapshots/${bucket}/${key}/${live_gen}/slot-${slot}"
  live_dir="$(cat "${live_snap}/data-dir")"

  docker exec "${node}" sh -ec '
    root="$1/$2/$3"
    rm -rf "$root"
    mkdir -p "$root/$4"
  ' sh "${disk}" "${bucket}" "${key}" "${live_dir}"
  docker exec -i "${node}" sh -ec 'cat > "$1/$2/$3/xl.meta"' sh "${disk}" "${bucket}" "${key}" < "${live_snap}/xl.meta"
  docker cp "${live_snap}/shard/." "${node}:${disk}/${bucket}/${key}/${live_dir}/" >/dev/null

  if [ -n "${backup_gen}" ]; then
    bkp_snap="${evidence}/snapshots/${bucket}/${key}/${backup_gen}/slot-${slot}"
    bkp_dir="$(cat "${bkp_snap}/data-dir")"
    docker exec "${node}" sh -ec 'mkdir -p "$1/$2/$3/$4"' sh "${disk}" "${bucket}" "${key}" "${bkp_dir}"
    docker cp "${bkp_snap}/shard/." "${node}:${disk}/${bucket}/${key}/${bkp_dir}/" >/dev/null
    docker exec -i "${node}" sh -ec 'cat > "$1/$2/$3/$4/xl.meta.bkp"' \
      sh "${disk}" "${bucket}" "${key}" "${bkp_dir}" < "${bkp_snap}/xl.meta"
    if [ "${certified}" = "1" ]; then
      receipt_file="${evidence}/receipt-${bucket}-${key}-slot-${slot}.bin"
      build_overwrite_abort_receipt "${live_snap}/xl.meta" "${bkp_snap}/xl.meta" "${receipt_file}"
      docker exec -i "${node}" sh -ec 'cat > "$1/$2/$3/$4/xl.meta.overwrite-aborted"' \
        sh "${disk}" "${bucket}" "${key}" "${bkp_dir}" < "${receipt_file}"
    fi
  fi
}

snapshot_live_meta_hashes() {
  local bucket="$1" key="$2" out_file="$3" slot node disk digest
  : > "${out_file}"
  for slot in 0 1 2 3 4 5; do
    node="$(slot_container "${slot}")"
    disk="$(slot_disk "${slot}")"
    digest="$(docker exec "${node}" cat "${disk}/${bucket}/${key}/xl.meta" | openssl dgst -sha256 | awk '{print $NF}')"
    printf 'slot-%s %s\n' "${slot}" "${digest}" >> "${out_file}"
  done
}

assert_no_overwrite_residue() {
  local bucket="$1" key="$2" slot node disk found
  for slot in 0 1 2 3 4 5; do
    node="$(slot_container "${slot}")"
    disk="$(slot_disk "${slot}")"
    found="$(docker exec "${node}" find "${disk}/${bucket}/${key}" \
      \( -name 'xl.meta.bkp' -o -name 'xl.meta.overwrite-aborted' \) -print 2>/dev/null || true)"
    if [ -n "${found}" ]; then
      echo "Leftover overwrite recovery residue on slot-${slot} (${node}:${disk}): ${found}" >&2
      return 1
    fi
  done
}

trigger_and_poll_admin_heal() {
  local ep="$1" bucket="$2" key="$3" label="$4"
  local body='{"recursive":false,"dryRun":false,"remove":false,"recreate":false,"scanMode":0}'
  local hash token status_file="${evidence}/${label}-heal-status.json" deadline=$((SECONDS + 120))
  hash="$(printf '%s' "${body}" | openssl dgst -sha256 | awk '{print $NF}')"
  expect_status 200 -X POST \
    -H 'Content-Type: application/json' \
    -H "x-amz-content-sha256: ${hash}" \
    --data-binary "${body}" \
    "${ep}/rustfs/admin/v3/heal/${bucket}/${key}"
  cp "${evidence}/last-response" "${evidence}/${label}-heal-trigger.json"
  token="$(jq -er '.clientToken // empty' "${evidence}/${label}-heal-trigger.json")"
  while :; do
    signed -o "${status_file}" -X POST \
      -H 'Content-Type: application/json' \
      -H "x-amz-content-sha256: ${hash}" \
      --data-binary "${body}" \
      "${ep}/rustfs/admin/v3/heal/${bucket}/${key}?clientToken=${token}" >/dev/null || true
    if jq -e '(.summary // "") | IN("finished", "failed", "stopped")' "${status_file}" >/dev/null 2>&1; then
      return 0
    fi
    if (( SECONDS >= deadline )); then
      echo "Timed out waiting for Admin Heal (${label})" >&2
      cat "${status_file}" >&2 || true
      return 1
    fi
    sleep 1
  done
}

main() {
  if [ "$#" -ne 1 ]; then
    echo "Usage: $0 <locally available RustFS Docker image>" >&2
    exit 2
  fi

  image="$1"
  evidence="$(mktemp -d)"
  network="heal-9892-${evidence##*.}"
  access="heal9892-fixture"
  secret="$(openssl rand -hex 24)"
  network_id=""
  containers=()
  endpoints=()

  cleanup() {
    local node
    for node in "${containers[@]}"; do
      docker logs "${node}" > "${evidence}/${node}.log" 2>&1 || true
      docker rm -f -v "${node}" >/dev/null || true
    done
    if [ -n "${network_id}" ]; then
      docker network rm "${network_id}" >/dev/null || true
    fi
  }
  trap cleanup EXIT
  echo "Evidence directory: ${evidence}"

  docker image inspect "${image}" --format '{{.Id}}' > "${evidence}/image"
  network_id="$(docker network create "${network}")"
  local index node
  for index in 1 2 3; do
    node="${network}-node${index}"
    docker run --pull never -d --name "${node}" --hostname "node${index}" \
      --network "${network}" --network-alias "node${index}" -p 127.0.0.1::9000 \
      -v /data/disk1 -v /data/disk2 \
      -e 'NO_PROXY=*' -e 'no_proxy=*' -e HTTP_PROXY= -e HTTPS_PROXY= -e ALL_PROXY= \
      -e http_proxy= -e https_proxy= -e all_proxy= \
      -e RUSTFS_ADDRESS=0.0.0.0:9000 -e RUSTFS_CONSOLE_ENABLE=false \
      -e RUSTFS_ACCESS_KEY="${access}" -e RUSTFS_SECRET_KEY="${secret}" \
      -e RUSTFS_STORAGE_CLASS_STANDARD=EC:3 -e RUSTFS_UNSAFE_BYPASS_DISK_CHECK=true \
      -e RUSTFS_HEAL_ENABLED=true -e RUSTFS_HEAL_MRF_ENABLE=false -e RUSTFS_SCANNER_ENABLED=false \
      -e RUSTFS_SHARD_INTEGRITY_WRITE=false -e RUSTFS_PUT_RENAME_EARLY_ACK_ENABLE=false \
      "${image}" 'http://node{1...3}:9000/data/disk{1...2}' >/dev/null
    containers+=("${node}")
    endpoints+=("$(endpoint_for "${node}")")
  done
  wait_for 'all three peers to become ready' 180 all_ready

  make_payload "${evidence}/v1.bin" "V1"
  make_payload "${evidence}/v2.bin" "V2"
  make_payload "${evidence}/v3.bin" "V3"
  make_payload "${evidence}/v4.bin" "V4"

  # ---------------------------------------------------------------------------
  # Subcase 1 (Positive): remote-node Admin Heal consumes xl.meta.bkp +
  # 64-byte xl.meta.overwrite-aborted and heals all 6 drives to V2.
  # ---------------------------------------------------------------------------
  local b_pos="heal-9892-positive" k_pos="obj-recover"
  expect_status 200 -X PUT "${endpoints[0]}/${b_pos}"
  expect_status 200 -T "${evidence}/v1.bin" "${endpoints[0]}/${b_pos}/${k_pos}"
  capture_generation "${b_pos}" "${k_pos}" "V1"
  sleep 1
  expect_status 200 -T "${evidence}/v2.bin" "${endpoints[0]}/${b_pos}/${k_pos}"
  capture_generation "${b_pos}" "${k_pos}" "V2"
  sleep 1
  expect_status 200 -T "${evidence}/v3.bin" "${endpoints[0]}/${b_pos}/${k_pos}"
  capture_generation "${b_pos}" "${k_pos}" "V3"

  stop_cluster
  install_slot_state "${b_pos}" "${k_pos}" 0 "V2"
  install_slot_state "${b_pos}" "${k_pos}" 1 "V2"
  install_slot_state "${b_pos}" "${k_pos}" 2 "V3" "V2" 1
  install_slot_state "${b_pos}" "${k_pos}" 3 "V3" "V2" 1
  install_slot_state "${b_pos}" "${k_pos}" 4 "V1"
  install_slot_state "${b_pos}" "${k_pos}" 5 "V1"
  start_cluster

  # Issue Admin Heal from node1 (remote to node2 which holds the aborted V3 + V2 witness).
  trigger_and_poll_admin_heal "${endpoints[0]}" "${b_pos}" "${k_pos}" "positive"
  heal_receipt_reports_success "${evidence}/positive-heal-status.json" \
    || { echo "Positive Admin Heal did not report clean completion:" >&2; cat "${evidence}/positive-heal-status.json" >&2; exit 1; }
  assert_no_overwrite_residue "${b_pos}" "${k_pos}"
  local url
  for url in "${endpoints[@]}"; do
    expect_status 200 "${url}/${b_pos}/${k_pos}"
    cmp "${evidence}/v2.bin" "${evidence}/last-response"
  done
  echo "[PASS] HEAL-9892 subcase 1: remote-node Admin Heal recovered V2 and consumed backup + receipt"

  # ---------------------------------------------------------------------------
  # Subcase 2 (Negative clock-skew): [V2x2(unwitnessed V1 bkp), V3x2, V1x2]
  # V2 has the newest timestamp (written after V3) with an unwitnessed V1 bkp.
  # GET, HEAD, and Admin Heal must all refuse rollback and leave all 6 drives untouched.
  # ---------------------------------------------------------------------------
  local b_skew="heal-9892-skew" k_skew="obj-skew"
  expect_status 200 -X PUT "${endpoints[0]}/${b_skew}"
  expect_status 200 -T "${evidence}/v1.bin" "${endpoints[0]}/${b_skew}/${k_skew}"
  capture_generation "${b_skew}" "${k_skew}" "V1"
  sleep 1
  expect_status 200 -T "${evidence}/v3.bin" "${endpoints[0]}/${b_skew}/${k_skew}"
  capture_generation "${b_skew}" "${k_skew}" "V3"
  sleep 1
  expect_status 200 -T "${evidence}/v2.bin" "${endpoints[0]}/${b_skew}/${k_skew}"
  capture_generation "${b_skew}" "${k_skew}" "V2"

  stop_cluster
  install_slot_state "${b_skew}" "${k_skew}" 0 "V2" "V1" 0
  install_slot_state "${b_skew}" "${k_skew}" 1 "V2" "V1" 0
  install_slot_state "${b_skew}" "${k_skew}" 2 "V3"
  install_slot_state "${b_skew}" "${k_skew}" 3 "V3"
  install_slot_state "${b_skew}" "${k_skew}" 4 "V1"
  install_slot_state "${b_skew}" "${k_skew}" 5 "V1"
  snapshot_live_meta_hashes "${b_skew}" "${k_skew}" "${evidence}/skew-before.sha256"
  start_cluster

  expect_non_200 -I "${endpoints[2]}/${b_skew}/${k_skew}"
  expect_non_200 "${endpoints[2]}/${b_skew}/${k_skew}"
  trigger_and_poll_admin_heal "${endpoints[2]}" "${b_skew}" "${k_skew}" "skew"
  heal_receipt_reports_failure "${evidence}/skew-heal-status.json" \
    || { echo "Clock-skew Admin Heal unexpectedly succeeded:" >&2; cat "${evidence}/skew-heal-status.json" >&2; exit 1; }
  snapshot_live_meta_hashes "${b_skew}" "${k_skew}" "${evidence}/skew-after.sha256"
  cmp "${evidence}/skew-before.sha256" "${evidence}/skew-after.sha256" \
    || { echo "Clock-skew negative case mutated live xl.meta!" >&2; diff -u "${evidence}/skew-before.sha256" "${evidence}/skew-after.sha256" >&2; exit 1; }
  echo "[PASS] HEAL-9892 subcase 2: clock-skew unwitnessed backup refused rollback"

  # ---------------------------------------------------------------------------
  # Subcase 3 (Negative consecutive): [V4x2(V3 bkp + certified V4->V3 receipt),
  # V2x2, V3x1, V1x1] -- V3 only reached 3 copies (< write_quorum 4), so Admin
  # Heal and GET/HEAD must refuse to resurrect uncommitted V3.
  # ---------------------------------------------------------------------------
  local b_consec="heal-9892-consecutive" k_consec="obj-consecutive"
  expect_status 200 -X PUT "${endpoints[0]}/${b_consec}"
  expect_status 200 -T "${evidence}/v1.bin" "${endpoints[0]}/${b_consec}/${k_consec}"
  capture_generation "${b_consec}" "${k_consec}" "V1"
  sleep 1
  expect_status 200 -T "${evidence}/v2.bin" "${endpoints[0]}/${b_consec}/${k_consec}"
  capture_generation "${b_consec}" "${k_consec}" "V2"
  sleep 1
  expect_status 200 -T "${evidence}/v3.bin" "${endpoints[0]}/${b_consec}/${k_consec}"
  capture_generation "${b_consec}" "${k_consec}" "V3"
  sleep 1
  expect_status 200 -T "${evidence}/v4.bin" "${endpoints[0]}/${b_consec}/${k_consec}"
  capture_generation "${b_consec}" "${k_consec}" "V4"

  stop_cluster
  install_slot_state "${b_consec}" "${k_consec}" 0 "V4" "V3" 1
  install_slot_state "${b_consec}" "${k_consec}" 1 "V4" "V3" 1
  install_slot_state "${b_consec}" "${k_consec}" 2 "V2"
  install_slot_state "${b_consec}" "${k_consec}" 3 "V2"
  install_slot_state "${b_consec}" "${k_consec}" 4 "V3"
  install_slot_state "${b_consec}" "${k_consec}" 5 "V1"
  snapshot_live_meta_hashes "${b_consec}" "${k_consec}" "${evidence}/consecutive-before.sha256"
  start_cluster

  expect_non_200 -I "${endpoints[1]}/${b_consec}/${k_consec}"
  expect_non_200 "${endpoints[1]}/${b_consec}/${k_consec}"
  trigger_and_poll_admin_heal "${endpoints[1]}" "${b_consec}" "${k_consec}" "consecutive"
  heal_receipt_reports_failure "${evidence}/consecutive-heal-status.json" \
    || { echo "Consecutive negative Admin Heal unexpectedly resurrected V3:" >&2; cat "${evidence}/consecutive-heal-status.json" >&2; exit 1; }
  snapshot_live_meta_hashes "${b_consec}" "${k_consec}" "${evidence}/consecutive-after.sha256"
  cmp "${evidence}/consecutive-before.sha256" "${evidence}/consecutive-after.sha256" \
    || { echo "Consecutive negative case mutated live xl.meta!" >&2; diff -u "${evidence}/consecutive-before.sha256" "${evidence}/consecutive-after.sha256" >&2; exit 1; }
  echo "[PASS] HEAL-9892 subcase 3: consecutive overwrite refused uncommitted V3 resurrection"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi

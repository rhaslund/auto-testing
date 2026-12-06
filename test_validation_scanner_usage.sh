#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/rustfs-storage-test.sh"

MOCK_OBJECTS_FILE="${TEST_TMP}/mock-objects.jsonl"
MOCK_BUCKET=""
MOCK_BUCKET_DELETED=0
MOCK_DELETE_FAIL=0
: > "${MOCK_OBJECTS_FILE}"

aws_run() {
  local operation="${2:-}" key="" body="" previous="" argument
  AWS_CODE=0
  AWS_OUT='{}'
  case "${operation}" in
    create-bucket)
      MOCK_BUCKET="$4"
      ;;
    put-object)
      for argument in "$@"; do
        case "${previous}" in
          --key) key="${argument}" ;;
          --body) body="${argument}" ;;
        esac
        previous="${argument}"
      done
      jq -nc --arg key "${key}" --argjson size "$(wc -c < "${body}")" '{Key:$key,Size:$size}' >> "${MOCK_OBJECTS_FILE}"
      ;;
    list-objects-v2)
      AWS_OUT="$(jq -s '{Contents:.}' "${MOCK_OBJECTS_FILE}")"
      ;;
    delete-object) ;;
    delete-bucket)
      MOCK_BUCKET_DELETED=$((MOCK_BUCKET_DELETED + 1))
      if [ "${MOCK_DELETE_FAIL}" -eq 1 ]; then AWS_CODE=1; AWS_OUT='mock cleanup failure'; fi
      ;;
    *) printf 'unexpected AWS operation: %s\n' "${operation}" >&2; return 1 ;;
  esac
}

admin_api() {
  local path="$2" count
  printf '200' > "${ADMIN_API_CODE_FILE}"
  count="$(wc -l < "${MOCK_OBJECTS_FILE}" | tr -d ' ')"
  case "${path}" in
    /rustfs/admin/v3/scanner/status)
      jq -nc --argjson now "$(date -u +%s)" \
        '{enabled:true,freshness:{state:"fresh",last_cycle_end_unix_secs:$now},metrics:{last_cycle_result:"success",leader_lock_held_by_this_process:true},cycle_schedule:{execution_role:"leader"}}'
      ;;
    /rustfs/admin/v3/datausageinfo)
      if [ "${count}" -eq 0 ]; then
        printf '{"scanner_cycle":0,"usage_snapshot_complete":true,"buckets_usage":{}}\n'
      else
        jq -nc --arg bucket "${MOCK_BUCKET}" --argjson bytes "$(jq -s 'map(.Size) | add' "${MOCK_OBJECTS_FILE}")" \
          '{scanner_cycle:1,usage_snapshot_complete:true,usage_snapshot_converged:true,buckets_usage:{($bucket):{objects_count:20,size:$bytes}}}'
      fi
      ;;
    *) printf 'unexpected Admin path: %s\n' "${path}" >&2; return 1 ;;
  esac
}

test_validation_scanner_usage_convergence
[ "${VALIDATION_OBJECT_CLEANUP_STATUS}" = PASS ]
[ "${MOCK_BUCKET_DELETED}" -eq 1 ]
jq -e '.expected_count == 20 and .expected_size == 20690 and (.objects | length) == 20' \
  "${TEST_TMP}/validation-fixture.json" >/dev/null
validation_scanner_usage_matches "${TEST_TMP}/validation-scanner.json" "${TEST_TMP}/validation-usage.json" \
  "${MOCK_BUCKET}" 0 20690 0

jq '.metrics.last_cycle_result = "partial"' "${TEST_TMP}/validation-scanner.json" > "${TEST_TMP}/bad-scanner.json"
if validation_scanner_usage_matches "${TEST_TMP}/bad-scanner.json" "${TEST_TMP}/validation-usage.json" "${MOCK_BUCKET}" 0 20690 0; then
  printf 'partial scanner cycle passed\n' >&2; exit 1
fi
jq '.scanner_cycle = 0' "${TEST_TMP}/validation-usage.json" > "${TEST_TMP}/bad-usage.json"
if validation_scanner_usage_matches "${TEST_TMP}/validation-scanner.json" "${TEST_TMP}/bad-usage.json" "${MOCK_BUCKET}" 0 20690 0; then
  printf 'stale usage snapshot passed\n' >&2; exit 1
fi
jq '.buckets_usage[].size = 1' "${TEST_TMP}/validation-usage.json" > "${TEST_TMP}/bad-usage.json"
if validation_scanner_usage_matches "${TEST_TMP}/validation-scanner.json" "${TEST_TMP}/bad-usage.json" "${MOCK_BUCKET}" 0 20690 0; then
  printf 'wrong fixture size passed\n' >&2; exit 1
fi
jq '.buckets_usage[].objects_count = 19' "${TEST_TMP}/validation-usage.json" > "${TEST_TMP}/bad-usage.json"
if validation_scanner_usage_matches "${TEST_TMP}/validation-scanner.json" "${TEST_TMP}/bad-usage.json" "${MOCK_BUCKET}" 0 20690 0; then
  printf 'wrong object count passed\n' >&2; exit 1
fi
jq '.usage_snapshot_complete = false' "${TEST_TMP}/validation-usage.json" > "${TEST_TMP}/bad-usage.json"
if validation_scanner_usage_matches "${TEST_TMP}/validation-scanner.json" "${TEST_TMP}/bad-usage.json" "${MOCK_BUCKET}" 0 20690 0; then
  printf 'incomplete usage snapshot passed\n' >&2; exit 1
fi

MOCK_DELETE_FAIL=1
: > "${MOCK_OBJECTS_FILE}"
if test_validation_scanner_usage_convergence; then
  printf 'failed cleanup passed\n' >&2; exit 1
fi
[ "${VALIDATION_OBJECT_CLEANUP_STATUS}" = FAIL ]

"${SCRIPT_DIR}/rustfs-storage-test.sh" --validation-case scanner.usage-convergence \
  --dry-run --yes --package-url https://example.invalid/rustfs.deb \
  > "${TEST_TMP}/validation-dry-run.log"
grep -q '\[DRY-RUN\] scanner.usage-convergence UsageConvergence' "${TEST_TMP}/validation-dry-run.log"
grep -q 'RUSTFS_SCANNER_CYCLE=5' "${TEST_TMP}/validation-dry-run.log"
if grep -q '\[DRY-RUN\] STOR-' "${TEST_TMP}/validation-dry-run.log"; then
  printf 'validation mode scheduled legacy storage cases\n' >&2; exit 1
fi

"${SCRIPT_DIR}/rustfs-storage-test.sh" --validation-case scanner.status-readiness \
  --dry-run --yes --package-url https://example.invalid/rustfs.deb \
  > "${TEST_TMP}/validation-status-dry-run.log"
grep -q '\[DRY-RUN\] scanner.status-readiness StatusReadiness' "${TEST_TMP}/validation-status-dry-run.log"
grep -q 'RUSTFS_VOLUMES="http://rustfs-node{1...2}:9000/data/rustfs{1...4}/mnmd"' "${TEST_TMP}/validation-status-dry-run.log"
[ "$(grep -c 'RUSTFS_SCANNER_CYCLE=5' "${TEST_TMP}/validation-status-dry-run.log")" -eq 2 ]

jq -nc --argjson now "$(date -u +%s)" '{enabled:true,
  runtime_config:{cycle_interval_seconds:{value:5,source:"env"},start_delay_seconds:{value:0,source:"env"}},
  metrics:{leader_lock_held_by_this_process:true,leader_lock_state:"acquired",last_cycle_result:"success",last_cycle_end_unix_secs:$now},
  freshness:{state:"fresh"},cycle_schedule:{execution_role:"leader"}}' > "${TEST_TMP}/ready-leader.json"
jq -n '{enabled:true,
  runtime_config:{cycle_interval_seconds:{value:5,source:"env"},start_delay_seconds:{value:0,source:"env"}},
  metrics:{leader_lock_held_by_this_process:false},freshness:{state:"fresh"},cycle_schedule:{execution_role:"follower"}}' \
  > "${TEST_TMP}/ready-follower.json"
validation_scanner_status_ready "${TEST_TMP}/ready-leader.json" "${TEST_TMP}/ready-follower.json" 0
jq '.runtime_config.cycle_interval_seconds.value = 60' "${TEST_TMP}/ready-follower.json" > "${TEST_TMP}/wrong-config.json"
if validation_scanner_status_ready "${TEST_TMP}/ready-leader.json" "${TEST_TMP}/wrong-config.json" 0; then
  printf 'wrong scanner configuration passed\n' >&2; exit 1
fi
if validation_scanner_status_ready "${TEST_TMP}/ready-leader.json" "${TEST_TMP}/ready-leader.json" 0; then
  printf 'two scanner leaders passed\n' >&2; exit 1
fi

cat > "${TEST_TMP}/otlp-projection.json" <<'JSON'
{
  "last_update": {"secs_since_epoch": 410, "nanos_since_epoch": 0},
  "scanner_cycle": 8,
  "scanner_epoch": 2,
  "usage_snapshot_complete": false,
  "usage_snapshot_converged": false,
  "usage_snapshot_admin_projection": true,
  "usage_snapshot_pending_bucket_count": 1,
  "buckets_count": 1,
  "objects_total_count": 3,
  "buckets_usage": {"usage-fixture": {"objects_count": 3, "size": 42, "versions_count": 5, "delete_markers_count": 2}}
}
JSON
cat > "${TEST_TMP}/otlp-projection.prom" <<'PROM'
rustfs_cluster_buckets_total{collection_scope="cluster"} 1
rustfs_cluster_objects_total{collection_scope="cluster"} 3
rustfs_cluster_usage_objects_snapshot_converged 0
rustfs_bucket_usage_objects_total{bucket="usage-fixture",job="RustFS"} 3
rustfs_bucket_usage_usage_bytes{job="RustFS",bucket="usage-fixture"} 42 410001
rustfs_cluster_usage_buckets_versions_count{bucket="usage-fixture"} 5
rustfs_cluster_usage_buckets_delete_markers_count{bucket="usage-fixture"} 2
PROM
otlp_runner="${SCRIPT_DIR}/rustfs-scanner-usage-test.sh"
projected="${TEST_TMP}/otlp-projection.json"
"${otlp_runner}" --verify-otlp-projection "${projected}" "${TEST_TMP}/otlp-projection.prom" "${projected}"

sed '/^rustfs_cluster_objects_total/d' "${TEST_TMP}/otlp-projection.prom" > "${TEST_TMP}/otlp-missing.prom"
if "${otlp_runner}" --verify-otlp-projection "${projected}" "${TEST_TMP}/otlp-missing.prom" "${projected}"; then
  printf 'missing cluster object gauge passed\n' >&2; exit 1
fi

jq '.scanner_cycle += 1' "${projected}" > "${TEST_TMP}/otlp-changed.json"
if "${otlp_runner}" --verify-otlp-projection "${projected}" "${TEST_TMP}/otlp-projection.prom" "${TEST_TMP}/otlp-changed.json"; then
  printf 'changing admin snapshot passed\n' >&2; exit 1
fi

printf 'rustfs_bucket_usage_quota_bytes{bucket="unknown-fixture"} 0\n' > "${TEST_TMP}/otlp-unknown.prom"
"${otlp_runner}" --verify-otlp-projection "${projected}" "${TEST_TMP}/otlp-unknown.prom" "${projected}" unknown-fixture
printf 'rustfs_bucket_usage_usage_bytes{bucket="unknown-fixture"} 0\n' >> "${TEST_TMP}/otlp-unknown.prom"
if "${otlp_runner}" --verify-otlp-projection "${projected}" "${TEST_TMP}/otlp-unknown.prom" "${projected}" unknown-fixture; then
  printf 'fabricated zero for unmeasured bucket passed\n' >&2; exit 1
fi

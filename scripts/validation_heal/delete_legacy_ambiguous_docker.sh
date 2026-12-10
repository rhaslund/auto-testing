#!/usr/bin/env bash
# HEAL-9669: Live 3-node x 3-drive EC:3 Docker regression for finished delete
# plus unjournaled legacy xl.meta.bkp residue (rustfs/rustfs#9669).
#
# Verifies on real RustFS peers, drives, S3/Admin v4 endpoints, and JSON logs:
#   1. Seeded unjournaled TxB xl.meta.bkp residue coexisting with deleted object
#      (0/9 live xl.meta, S3 HEAD 404) is preserved byte-for-byte across heal.
#   2. Durable MRF partial-write responsibility parks in
#      status="blocked_delete_legacy_ambiguous" with heldCount >= 1,
#      bucket/object/versionId/poolIndex/setIndex/bucketIncarnationId/heldSinceMs,
#      and stops re-dispatching (activeResponsibilityCount == 0).
#   3. Admin v4 acceptUnverifiedRisk is rejected (cluster-routed state="error",
#      code="invalid_action", and parked status remains unchanged).
#   4. Repeated Admin v3 object heals emit keyed heal_storage_repair_op
#      (result="failed") and scheduler heal_scheduler_state
#      (state="blocked_delete_legacy_ambiguous") once within the 15-min window.
#   5. After operator removes TxB residue and invokes recheck, MRF converges
#      cleanly (heldCount == 0, responsibility retired, S3 HEAD stays 404).
set -euo pipefail

if [[ $# != 1 ]]; then
  echo "Usage: $0 <locally available RustFS Docker image>" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd -P)"

image="$1"
evidence="$(mktemp -d "${TMPDIR:-/tmp}/heal-9669.XXXXXXXX")"
network="heal-9669-${evidence##*.}"
bucket="heal-9669-legacy-ambiguous"
key="nested/deleted-with-legacy-bkp.bin"
newer_src="newer-backup-source"
access="heal9669-fixture"
secret="$(openssl rand -hex 24)"
network_id=""
containers=()
endpoints=()

cleanup() {
  local node
  for node in "${containers[@]}"; do
    docker logs "$node" > "$evidence/$node.log" 2>&1 || true
    docker rm -f -v "$node" >/dev/null || true
  done
  if [[ -n "$network_id" ]]; then
    docker network rm "$network_id" >/dev/null || true
  fi
}
trap cleanup EXIT
echo "Evidence directory: $evidence"

signed() {
  curl --noproxy '*' -sS --max-time 30 \
    --aws-sigv4 'aws:amz:us-east-1:s3' --user "$access:$secret" "$@"
}

expect_status() {
  local expected="$1" actual
  shift
  actual="$(signed -o "$evidence/last-response" -w '%{http_code}' "$@")"
  if [[ "$actual" != "$expected" ]]; then
    echo "Expected HTTP $expected, got $actual for ${*: -1}" >&2
    cat "$evidence/last-response" >&2
    return 1
  fi
}

endpoint_for() {
  printf 'http://%s\n' "$(docker port "$1" 9000/tcp)"
}

all_ready() {
  local url
  for url in "${endpoints[@]}"; do
    curl --noproxy '*' -fsS --max-time 2 "$url/health/ready" >/dev/null 2>&1 || return 1
  done
}

wait_for() {
  local description="$1" deadline=$((SECONDS + $2))
  shift 2
  until "$@"; do
    if (( SECONDS >= deadline )); then
      echo "Timed out waiting for $description" >&2
      return 1
    fi
    sleep 2
  done
}

summary_matches() {
  signed -f "$endpoint/rustfs/admin/v4/heal/mrf/cluster" > "$evidence/$1-mrf.json" &&
    jq -e "$2" "$evidence/$1-mrf.json" >/dev/null
}

docker image inspect "$image" --format '{{.Id}}' > "$evidence/image"
network_id="$(docker network create "$network")"
for index in 1 2 3; do
  node="$network-node$index"
  docker run --pull never -d --name "$node" --hostname "node$index" \
    --network "$network" --network-alias "node$index" -p 127.0.0.1::9000 \
    -v /data/disk1 -v /data/disk2 -v /data/disk3 \
    -e 'NO_PROXY=*' -e 'no_proxy=*' -e HTTP_PROXY= -e HTTPS_PROXY= -e ALL_PROXY= \
    -e http_proxy= -e https_proxy= -e all_proxy= \
    -e RUSTFS_ADDRESS=0.0.0.0:9000 -e RUSTFS_CONSOLE_ENABLE=false \
    -e RUSTFS_OBS_LOG_STDOUT_ENABLED=true -e RUSTFS_OBS_USE_STDOUT=true \
    -e RUSTFS_OBS_LOGGER_LEVEL='info,rustfs::heal::manager=debug,rustfs::heal::task=debug,rustfs::heal::storage=debug,rustfs::heal::mrf=debug' \
    -e RUST_LOG='info,rustfs::heal::manager=debug,rustfs::heal::task=debug,rustfs::heal::storage=debug,rustfs::heal::mrf=debug' \
    -e RUSTFS_ACCESS_KEY="$access" -e RUSTFS_SECRET_KEY="$secret" \
    -e RUSTFS_STORAGE_CLASS_STANDARD=EC:3 -e RUSTFS_UNSAFE_BYPASS_DISK_CHECK=true \
    -e RUSTFS_HEAL_ENABLED=true -e RUSTFS_HEAL_MRF_ENABLE=true -e RUSTFS_SCANNER_ENABLED=false \
    -e RUSTFS_SHARD_INTEGRITY_WRITE=false -e RUSTFS_PUT_RENAME_EARLY_ACK_ENABLE=false \
    "$image" 'http://node{1...3}:9000/data/disk{1...3}' >/dev/null
  containers+=("$node")
  endpoints+=("$(endpoint_for "$node")")
done
endpoint="${endpoints[0]}"
wait_for 'all three peers to become ready' 180 all_ready

dd if=/dev/zero of="$evidence/payload" bs=4096 count=1 2>/dev/null
printf 'newer-generation-9669\n' > "$evidence/newer-payload"
expect_status 200 -X PUT "$endpoint/$bucket"

# Stop peer 3 so PUT records a durable MRF partial-write responsibility on node1.
docker stop --timeout 1 "${containers[2]}" >/dev/null
expect_status 200 -T "$evidence/payload" "$endpoint/$bucket/$key"
wait_for 'durable partial-write responsibility to commit' 45 summary_matches active \
  'any(.nodes[]; .reply.summary.activeResponsibilityCount == 1)'

# Wait >1s so newer-backup-source has a strictly newer timestamp than deleted generation A.
sleep 2
expect_status 200 -T "$evidence/newer-payload" "$endpoint/$bucket/$newer_src"
docker exec "${containers[0]}" cat "/data/disk1/$bucket/$newer_src/xl.meta" > "$evidence/txb-xl.meta.bkp"
txb_sha="$(openssl dgst -sha256 "$evidence/txb-xl.meta.bkp" | awk '{print $NF}')"
expect_status 204 -X DELETE "$endpoint/$bucket/$newer_src"

# Delete the target object while peer 3 is down (0/9 live xl.meta), then seed unjournaled TxB xl.meta.bkp on disk1.
expect_status 204 -X DELETE "$endpoint/$bucket/$key"
txb_uuid="$(python3 -c 'import uuid; print(uuid.uuid4())')"
docker exec -i "${containers[0]}" sh -ec '
  mkdir -p "/data/disk1/$1/$2/$3"
  cat > "/data/disk1/$1/$2/$3/xl.meta.bkp"
' sh "$bucket" "$key" "$txb_uuid" < "$evidence/txb-xl.meta.bkp"

# Verify 0/9 live xl.meta before peer 3 rejoins.
for node in "${containers[@]:0:2}"; do
  docker exec "$node" sh -ec '
    for d in /data/disk1 /data/disk2 /data/disk3; do
      test ! -e "$d/$1/$2/xl.meta"
    done
  ' sh "$bucket" "$key"
done

rejoin_since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
docker start "${containers[2]}" >/dev/null
endpoints[2]="$(endpoint_for "${containers[2]}")"
wait_for 'all three peers after rejoin' 120 all_ready

# Wait for MRF to park the responsibility in blocked_delete_legacy_ambiguous.
parked_ready() {
  signed -f "$endpoint/rustfs/admin/v4/heal/mrf/cluster/responsibilities" > "$evidence/responsibilities-parked.json" &&
    jq -e --arg bucket "$bucket" --arg key "$key" '
      .pageComplete == true and ([.nodes[].reply.snapshot.responsibilities[]? |
        select(.bucket == $bucket and .object == $key and .status == "blocked_delete_legacy_ambiguous")] | length == 1)
    ' "$evidence/responsibilities-parked.json" >/dev/null
}
wait_for 'MRF responsibility to park in blocked_delete_legacy_ambiguous' 120 parked_ready

# Quiescence check across 12s: no active re-dispatch and TxB backup stays byte-exact.
for _ in 1 2 3; do
  summary_matches quiesce '.pageComplete and all(.nodes[]; .reply.summary.activeResponsibilityCount == 0)'
  actual_sha="$(docker exec "${containers[0]}" openssl dgst -sha256 "/data/disk1/$bucket/$key/$txb_uuid/xl.meta.bkp" | awk '{print $NF}')"
  if [[ "$actual_sha" != "$txb_sha" ]]; then
    echo "TxB xl.meta.bkp mutated during quiescence: $actual_sha != $txb_sha" >&2
    exit 1
  fi
  sleep 4
done

# Extract parked responsibility fields (including owning nodeId) and reject acceptUnverifiedRisk.
read -r owner_node_id rid incarnation < <(jq -r --arg bucket "$bucket" --arg key "$key" '
  .nodes[] as $node |
  $node.reply.snapshot.responsibilities[]? |
  select(.bucket == $bucket and .object == $key and .status == "blocked_delete_legacy_ambiguous") |
  "\($node.nodeId) \(.responsibilityId) \(.bucketIncarnationId)"
' "$evidence/responsibilities-parked.json")
req_id="$(python3 -c 'import uuid; print(uuid.uuid4())')"
risk_body="$(jq -nc --arg node "$owner_node_id" --arg rid "$rid" --arg inc "$incarnation" --arg req "$req_id" '{
  nodeId: $node,
  request: {
    action: "acceptUnverifiedRisk",
    responsibilityId: $rid,
    expectedBucketIncarnationId: $inc,
    acknowledgeUnverifiedDataRisk: true,
    acknowledgeUnknownSourceIncarnation: false,
    acknowledgeBucketIncarnationMismatch: false,
    reason: "9669 must reject risk acceptance",
    reference: "ISSUE-9669",
    requestId: $req
  }
}')"
risk_hash="$(printf '%s' "$risk_body" | openssl dgst -sha256 | awk '{print $NF}')"
expect_status 200 -X POST -H 'Content-Type: application/json' -H "x-amz-content-sha256: $risk_hash" \
  --data-binary "$risk_body" "$endpoint/rustfs/admin/v4/heal/mrf/cluster/responsibilities/actions"
jq -e --arg node "$owner_node_id" '
  .nodes | length == 1 and
  .[0].nodeId == $node and
  .[0].state == "error" and
  .[0].reply.result == "error" and
  .[0].reply.code == "invalid_action"
' "$evidence/last-response" >/dev/null

# Re-verify responsibility remains blocked_delete_legacy_ambiguous with accepted == null after invalid_action.
signed -f "$endpoint/rustfs/admin/v4/heal/mrf/cluster/responsibilities" > "$evidence/responsibilities-after-risk.json"
jq -e --arg node "$owner_node_id" --arg rid "$rid" --arg bucket "$bucket" --arg key "$key" '
  .pageComplete == true and
  any(.nodes[]; .nodeId == $node and (.reply.snapshot.heldCount >= 1) and
    any(.reply.snapshot.responsibilities[]?;
      .responsibilityId == $rid and
      .bucket == $bucket and
      .object == $key and
      .status == "blocked_delete_legacy_ambiguous" and
      .accepted == null))
' "$evidence/responsibilities-after-risk.json" >/dev/null

# Trigger explicit Admin v3 object heal twice within the 15-min suppression window.
heal_body='{"recursive":false,"dryRun":false,"remove":false,"recreate":false,"scanMode":0}'
heal_hash="$(printf '%s' "$heal_body" | openssl dgst -sha256 | awk '{print $NF}')"
for attempt in 1 2; do
  expect_status 200 -X POST -H 'Content-Type: application/json' -H "x-amz-content-sha256: $heal_hash" \
    --data-binary "$heal_body" "$endpoint/rustfs/admin/v3/heal/$bucket/$key"
  token="$(jq -er '.clientToken' "$evidence/last-response")"
  wait_for "admin heal attempt $attempt completion" 45 sh -c '
    curl --noproxy "*" -sS --max-time 15 --aws-sigv4 "aws:amz:us-east-1:s3" --user "'"$access:$secret"'" \
      -X POST "'"$endpoint/rustfs/admin/v3/heal/$bucket/$key?clientToken=$token"'" > "'"$evidence/heal-$attempt.json"'" &&
      jq -e ".summary == \"finished\" or .summary == \"stopped\"" "'"$evidence/heal-$attempt.json"'" >/dev/null
  '
done

# Collect real node logs since rejoin and validate with Python contract helpers.
: > "$evidence/cluster-since-rejoin.log"
for node in "${containers[@]}"; do
  docker logs --since "$rejoin_since" "$node" >> "$evidence/cluster-since-rejoin.log" 2>&1
done
python3 - "$REPO_ROOT" "$evidence/cluster-since-rejoin.log" "$evidence/responsibilities-parked.json" "$bucket" "$key" <<'PY'
import json, sys
from pathlib import Path
repo_root, log_path, resp_path, bucket, key = sys.argv[1:]
sys.path.insert(0, repo_root)
from scripts.validation_heal.delete_legacy_ambiguous_9669 import (
    parse_rustfs_log_events,
    validate_heal_storage_repair_op_logs,
    validate_mrf_parked_listing_and_quiescence,
    validate_scheduler_blocked_event,
)

events = parse_rustfs_log_events(Path(log_path))
validate_heal_storage_repair_op_logs(
    events,
    bucket=bucket,
    obj=key,
    version_id=None,
    operation="heal_mrf_object_at_incarnation",
    expected_attempts=1,
)
validate_heal_storage_repair_op_logs(
    events,
    bucket=bucket,
    obj=key,
    version_id=None,
    operation="recover_delete_transactions",
    expected_attempts=2,
)
validate_scheduler_blocked_event(events, bucket=bucket, obj=key, version_id=None)

cluster_resp = json.loads(Path(resp_path).read_text())
owner_snapshot = next(
    node["reply"]["snapshot"]
    for node in cluster_resp["nodes"]
    if any(r.get("bucket") == bucket and r.get("object") == key for r in node["reply"]["snapshot"].get("responsibilities", []))
)
validate_mrf_parked_listing_and_quiescence(
    owner_snapshot,
    [{"queue_length": 0, "active_tasks": 0, "failed_tasks": 1}],
    bucket=bucket,
    obj=key,
    version_id=None,
    pool_index=0,
    set_index=0,
    incarnation_id=next(r["bucketIncarnationId"] for r in owner_snapshot["responsibilities"] if r["object"] == key),
)
PY

# Verify TxB xl.meta.bkp byte preservation, 0/9 live xl.meta, and 404 HEAD AFTER both Admin v3 heals and BEFORE cleanup.
post_heal_sha="$(docker exec "${containers[0]}" openssl dgst -sha256 "/data/disk1/$bucket/$key/$txb_uuid/xl.meta.bkp" | awk '{print $NF}')"
if [[ "$post_heal_sha" != "$txb_sha" ]]; then
  echo "TxB xl.meta.bkp mutated after Admin v3 heals: $post_heal_sha != $txb_sha" >&2
  exit 1
fi
for node in "${containers[@]}"; do
  docker exec "$node" sh -ec '
    for d in /data/disk1 /data/disk2 /data/disk3; do
      test ! -e "$d/$1/$2/xl.meta"
    done
  ' sh "$bucket" "$key"
done
for url in "${endpoints[@]}"; do
  expect_status 404 -I "$url/$bucket/$key"
done

# Operator resolves TxB residue and calls recheck; MRF converges cleanly while S3 HEAD stays 404.
docker exec "${containers[0]}" rm -rf "/data/disk1/$bucket/$key/$txb_uuid"
recheck_body="$(jq -nc --arg node "$owner_node_id" --arg rid "$rid" --arg inc "$incarnation" '{
  nodeId: $node,
  request: {
    action: "recheck",
    responsibilityId: $rid,
    expectedBucketIncarnationId: $inc
  }
}')"
recheck_hash="$(printf '%s' "$recheck_body" | openssl dgst -sha256 | awk '{print $NF}')"
expect_status 200 -X POST -H 'Content-Type: application/json' -H "x-amz-content-sha256: $recheck_hash" \
  --data-binary "$recheck_body" "$endpoint/rustfs/admin/v4/heal/mrf/cluster/responsibilities/actions"
jq -e --arg node "$owner_node_id" '
  .nodes | length == 1 and
  .[0].nodeId == $node and
  .[0].state == "ok" and
  .[0].reply.result == "action" and
  .[0].reply.action.state == "active"
' "$evidence/last-response" >/dev/null

wait_for 'MRF responsibility to retire after recheck' 60 sh -c '
  curl --noproxy "*" -fsS --max-time 15 --aws-sigv4 "aws:amz:us-east-1:s3" --user "'"$access:$secret"'" \
    "'"$endpoint/rustfs/admin/v4/heal/mrf/cluster/responsibilities"'" > "'"$evidence/responsibilities-after.json"'" &&
    jq -e --arg bucket "'"$bucket"'" --arg key "'"$key"'" "
      .pageComplete == true and
      all(.nodes[]; (.reply.snapshot.heldCount == 0) and
        (all(.reply.snapshot.responsibilities[]?; .bucket != \$bucket or .object != \$key)))
    " "'"$evidence/responsibilities-after.json"'" >/dev/null
'
for url in "${endpoints[@]}"; do
  expect_status 404 -I "$url/$bucket/$key"
done
echo "PASS: HEAL-9669 preserved TxB residue, parked MRF, rejected risk acceptance, emitted keyed logs, and converged on recheck."

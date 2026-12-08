#!/usr/bin/env bash
# Exercise a committed MRF hold after deleting its unversioned S3 object.
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 || ! ${2:-3} =~ ^[34]$ ]]; then
  echo "Usage: $0 <locally available RustFS Docker image> [3|4]" >&2
  exit 2
fi

image=$1
drives_per_node=${2:-3}
volumes="http://node{1...3}:9000/data/disk{1...$drives_per_node}"
mounts=()
disk_paths=()
for (( drive=1; drive<=drives_per_node; drive++ )); do
  disk_paths+=("/data/disk$drive")
  mounts+=(-v "/data/disk$drive")
done
evidence=$(mktemp -d "${TMPDIR:-/tmp}/mrf-held.XXXXXXXX")
network="mrf-held-${evidence##*.}"
bucket=mrf-held-deletion
key=churn/held-then-deleted
control=churn/held-and-live
route=/rustfs/admin/v4/heal/mrf/cluster
access=mrf-fixture
secret=$(openssl rand -hex 24)
network_id=
containers=()
endpoints=()

cleanup() {
  local node
  for node in "${containers[@]}"; do
    docker logs "$node" > "$evidence/$node.log" 2>&1 || true
    docker rm -f -v "$node" >/dev/null || true
  done
  if [[ -n $network_id ]]; then
    docker network rm "$network_id" >/dev/null || true
  fi
}
trap cleanup EXIT
echo "Evidence directory: $evidence"

signed() {
  curl --noproxy '*' --silent --show-error --max-time 30 \
    --aws-sigv4 'aws:amz:us-east-1:s3' --user "$access:$secret" "$@"
}

expect_status() {
  local expected=$1 actual
  shift
  actual=$(signed -o "$evidence/last-response" -w '%{http_code}' "$@")
  if [[ $actual != "$expected" ]]; then
    echo "Expected HTTP $expected, got $actual for ${*: -1}" >&2
    return 1
  fi
}

endpoint_for() {
  local address
  address=$(docker port "$1" 9000/tcp)
  printf 'http://%s\n' "$address"
}

all_ready() {
  local endpoint
  for endpoint in "${endpoints[@]}"; do
    curl --noproxy '*' -fsS --max-time 2 "$endpoint/health/ready" >/dev/null 2>&1 || return 1
  done
}

wait_for() {
  local description=$1 seconds=$2
  shift 2
  local deadline=$((SECONDS + seconds))
  until "$@"; do
    if (( SECONDS >= deadline )); then
      echo "Timed out waiting for $description" >&2
      return 1
    fi
    sleep 2
  done
}

summary_matches() {
  signed -f "$coordinator$route" > "$evidence/summary.json" &&
    jq -e "$1" "$evidence/summary.json" > /dev/null
}

docker image inspect "$image" --format '{{.Id}}' > "$evidence/image"
network_id=$(docker network create "$network")
for index in 1 2 3; do
  node="$network-node$index"
  docker run --pull never -d --name "$node" --hostname "node$index" \
    --network "$network" --network-alias "node$index" -p 127.0.0.1::9000 \
    "${mounts[@]}" \
    -e 'NO_PROXY=*' -e 'no_proxy=*' -e HTTP_PROXY= -e HTTPS_PROXY= -e ALL_PROXY= \
    -e http_proxy= -e https_proxy= -e all_proxy= \
    -e RUSTFS_VOLUMES="$volumes" \
    -e RUSTFS_ADDRESS=0.0.0.0:9000 -e RUSTFS_CONSOLE_ENABLE=false \
    -e RUSTFS_ACCESS_KEY="$access" -e RUSTFS_SECRET_KEY="$secret" \
    -e RUSTFS_STORAGE_CLASS_STANDARD="EC:$drives_per_node" -e RUSTFS_UNSAFE_BYPASS_DISK_CHECK=true \
    -e RUSTFS_HEAL_MRF_ENABLE=true -e RUSTFS_SHARD_INTEGRITY_WRITE=false \
    "$image" "$volumes" >/dev/null
  containers+=("$node")
  endpoints+=("$(endpoint_for "$node")")
done
coordinator=${endpoints[0]}
wait_for 'all three nodes to become ready' 180 all_ready
expect_status 200 -X PUT "$coordinator/$bucket"
dd if=/dev/zero of="$evidence/payload" bs=1048576 count=2 2>/dev/null
printf 'held-and-live\n' > "$evidence/control-payload"
cat "$evidence/payload" >> "$evidence/control-payload"

docker stop -t 1 "${containers[2]}" >/dev/null
expect_status 200 -T "$evidence/payload" "$coordinator/$bucket/$key"
expect_status 200 -T "$evidence/control-payload" "$coordinator/$bucket/$control"
wait_for 'two committed active responsibilities' 45 summary_matches \
  'any(.nodes[]; .reply.summary.activeResponsibilityCount == 2 and .reply.summary.checkpointSequence > 0)'
cp "$evidence/summary.json" "$evidence/active-before-rejoin.json"
docker start "${containers[2]}" >/dev/null
endpoints[2]=$(endpoint_for "${containers[2]}")
wait_for 'all three nodes after rejoin' 120 all_ready
wait_for 'two held responsibilities' 120 summary_matches \
  '.pageComplete and ([.nodes[].reply.summary.heldCount] | add == 2) and all(.nodes[]; .reply.summary.activeResponsibilityCount == 0)'

capture_held() {
  signed -f "$coordinator$route/responsibilities" |
    jq -e --arg bucket "$bucket" --arg key "$key" --arg control "$control" '
      select(.pageComplete and .nextCursor == null and (.nodes | length) == 3 and all(.nodes[]; .state == "ok")) |
      [.nodes[] | .nodeId as $node |
      .reply.snapshot.responsibilities[]? |
      select(.bucket == $bucket and (.object == $key or .object == $control) and .status == "held_unverified_legacy"
        and .versionId == null and .poolIndex == 0 and .setIndex == 0
        and .bucketIncarnationId != null and .bucketIncarnationId == .sourceBucketIncarnationId) |
      {nodeId:$node,object,responsibilityId,bucketIncarnationId}] | sort_by(.object)'
}
capture_held > "$evidence/held-before-delete.json"
jq -e --arg key "$key" --arg control "$control" '
  length == 2 and ([.[].object] | sort) == ([$key, $control] | sort)
  and (map(.nodeId) | unique | length) == 1 and (map(.responsibilityId) | unique | length) == 2
' "$evidence/held-before-delete.json" >/dev/null
jq -e --arg control "$control" '[.[] | select(.object == $control)]' \
  "$evidence/held-before-delete.json" > "$evidence/expected-held.json"
expect_status 204 -X DELETE "${endpoints[1]}/$bucket/$key"
for endpoint in "${endpoints[@]}"; do
  expect_status 404 -I "$endpoint/$bucket/$key"
done
for node in "${containers[@]}"; do
  docker exec "$node" sh -ec '
    bucket=$1 key=$2
    shift 2
    for disk do
      test -d "$disk/$bucket"
      test ! -e "$disk/$bucket/$key"
    done
  ' sh "$bucket" "$key" "${disk_paths[@]}"
done
discharged='.pageComplete and (.nodes|length) == 3 and all(.nodes[];
  .state == "ok" and .reply.summary.checkpointReadable == true and
  .reply.summary.activeResponsibilityCount == 0)'
only_control_held() {
  summary_matches "$discharged" &&
    capture_held > "$evidence/current-held.json" &&
    cmp -s "$evidence/expected-held.json" "$evidence/current-held.json"
}
wait_for 'only the exact deleted responsibility to drain automatically' 120 only_control_held
cp "$evidence/summary.json" "$evidence/after-automatic-discharge.json"

docker restart -t 3 "${containers[0]}" >/dev/null
endpoints[0]=$(endpoint_for "${containers[0]}")
coordinator=${endpoints[0]}
wait_for 'the restarted coordinator to become ready' 120 all_ready
wait_for 'the same live responsibility to remain held after restart' 45 only_control_held
for endpoint in "${endpoints[@]}"; do
  expect_status 404 -I "$endpoint/$bucket/$key"
  expect_status 200 "$endpoint/$bucket/$control"
  cmp "$evidence/control-payload" "$evidence/last-response"
done
echo "PASS: EC:$drives_per_node retired the deleted responsibility and retained the same live control across restart."

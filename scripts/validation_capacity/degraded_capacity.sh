#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
# Check capacity provenance after a peer's inventory expires at write quorum.
set -euo pipefail

if [[ $# != 1 ]]; then
  echo "Usage: $0 <locally available Linux RustFS candidate image>" >&2
  exit 2
fi

image=$(docker image inspect "$1" --format '{{.Id}}')
lab=$(mktemp -d "${TMPDIR:-/tmp}/degraded-capacity.XXXXXXXX")
project="rfs10270-$(printf '%s' "${lab##*.}" | tr '[:upper:]' '[:lower:]')"
compose="$lab/compose.yml"
access=capacity-fixture
secret=$(openssl rand -hex 24)
bucket="degraded-capacity"
source_node=node1
fault_node=node2
storage_path=/rustfs/admin/v3/storageinfo
usage_path=/rustfs/admin/v3/datausageinfo
nodes=(node1 node2 node3 node4)
drives=(/data/rustfs{0..3})
printf 'Evidence directory: %s\n' "$lab"
printf '%s\n' "$image" > "$lab/image"

printf 'services:\n' > "$compose"
for node in "${nodes[@]}"; do
  cat >> "$compose" <<YAML
  $node:
    image: "$image"
    hostname: $node
    environment:
      RUSTFS_VOLUMES: "http://node{1...4}:9000/data/rustfs{0...3}"
      RUSTFS_ADDRESS: ":9000"
      RUSTFS_CONSOLE_ENABLE: "false"
      RUSTFS_STARTUP_TOPOLOGY_WAIT_MODE: "orchestrated"
      RUSTFS_STORAGE_CLASS_STANDARD: "EC:4"
      RUSTFS_UNSAFE_BYPASS_DISK_CHECK: "true"
      RUSTFS_SCANNER_ENABLED: "false"
      RUSTFS_ACCESS_KEY: "$access"
      RUSTFS_SECRET_KEY: "$secret"
      NO_PROXY: "*"
      HTTP_PROXY: ""
      HTTPS_PROXY: ""
      ALL_PROXY: ""
      no_proxy: "*"
      http_proxy: ""
      https_proxy: ""
      all_proxy: ""
    ports:
      - "127.0.0.1::9000"
    volumes:
YAML
  for drive in "${drives[@]}"; do
    printf '      - %s_%s:%s\n' "$node" "${drive##*/}" "$drive" >> "$compose"
  done
done
printf 'volumes:\n' >> "$compose"
for node in "${nodes[@]}"; do
  for drive in "${drives[@]}"; do
    printf '  %s_%s: {}\n' "$node" "${drive##*/}" >> "$compose"
  done
done

dc() { docker compose --project-name "$project" --file "$compose" "$@"; }

cleanup() {
  local status=$?
  dc logs --no-color > "$lab/cluster.log" 2>&1 || true
  if ! dc down --volumes --timeout 5 > "$lab/cleanup.log" 2>&1; then
    echo "Docker cleanup failed. See $lab/cleanup.log" >&2
    status=1
  fi
  # The generated Compose file contains the fixture credentials.
  rm -f "$compose"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() {
  echo "$*" >&2
  exit 1
}

wait_for() {
  local description=$1 timeout=$2 deadline
  shift 2
  deadline=$((SECONDS + timeout))
  until "$@"; do
    (( SECONDS < deadline )) || fail "Timed out waiting for $description"
    sleep 2
  done
}

signed() {
  curl --noproxy '*' --silent --show-error --fail --max-time 12 \
    --aws-sigv4 aws:amz:us-east-1:s3 --user "$access:$secret" "$@"
}

ready() {
  curl --noproxy '*' --fail --silent --max-time 2 "$1/health/ready" >/dev/null
}

inventory_matches() {
  local phase=$1
  signed "$endpoint$storage_path" -o "$lab/$phase-storage.json" &&
    jq -e --arg peer "$fault_node:9000" --arg phase "$phase" '
      def live: .capacityObservationSource == "live_probe" and .totalspace > 0;
      def faulted: .endpoint | contains($peer);
      .info.disks |
      length == 16 and
      (if $phase == "degraded" then
        ([.[] | select(faulted and .capacityObservationSource == "missing" and .totalspace == 0)] | length) == 4 and
        ([.[] | select(live)] | length) == 12
      else
        all(.[]; live) and any(.[]; faulted and .disk_index >= 0 and .disk_index < 12)
      end)
    ' "$lab/$phase-storage.json" >/dev/null
}

dc create --pull never
for node in "${nodes[@]}"; do
  dc run -T --rm --no-deps --user 0 --entrypoint chown "$node" 10001:10001 "${drives[@]}"
done
dc start
for node in "${nodes[@]}"; do
  wait_for "$node readiness" 120 ready "http://$(dc port "$node" 9000)"
done

endpoint="http://$(dc port "$source_node" 9000)"
signed -X PUT "$endpoint/$bucket" -o /dev/null
wait_for 'all 16 live drive observations' 60 inventory_matches healthy
signed "$endpoint$usage_path" -o "$lab/healthy-usage.json"
baseline=$(jq -er '.total_capacity | numbers | select(. > 0)' "$lab/healthy-usage.json") ||
  fail "Healthy data usage response did not report a positive usable total"

dc stop --timeout 5 "$fault_node"
wait_for "expired $fault_node capacity observations with 12 live drives" 115 \
  inventory_matches degraded

printf 'A write acknowledged at EC 12+4 write quorum.\n' > "$lab/payload"
status=$(signed -T "$lab/payload" -o /dev/null -w '%{http_code}' "$endpoint/$bucket/object")
[[ "$status" == 200 ]] || fail "Degraded PutObject returned HTTP $status"
signed "$endpoint/$bucket/object" -o "$lab/degraded-readback"
cmp "$lab/payload" "$lab/degraded-readback"
signed "$endpoint$usage_path" -o "$lab/degraded-usage.json"

# Compare totals first so an unfixed server fails on the symptom itself.
degraded=$(jq -er '.total_capacity | numbers' "$lab/degraded-usage.json")
[[ "$degraded" == "$baseline" ]] ||
  fail "Usable capacity changed from $baseline to $degraded after peer inventory expired"
jq -e '.total_capacity_status == "live" and .used_free_capacity_status == "live"' \
  "$lab/healthy-usage.json" >/dev/null || fail "Healthy usage lacked live capacity provenance"
jq -e '.total_capacity_status == "cached" and .used_free_capacity_status == "partial"' \
  "$lab/degraded-usage.json" >/dev/null || fail "Degraded usage lacked cached total and partial used/free provenance"

dc start "$fault_node"
rejoined_endpoint="http://$(dc port "$fault_node" 9000)"
wait_for "$fault_node readiness after restart" 120 ready "$rejoined_endpoint"
wait_for 'all 16 live drive observations after restart' 60 inventory_matches rejoined
signed "$endpoint$usage_path" -o "$lab/rejoined-usage.json"
jq -e --argjson total "$baseline" '
  .total_capacity == $total and
  .total_capacity_status == "live" and .used_free_capacity_status == "live"
' "$lab/rejoined-usage.json" >/dev/null || fail "Capacity did not return to its live baseline after restart"
signed "$rejoined_endpoint/$bucket/object" -o "$lab/rejoined-readback"
cmp "$lab/payload" "$lab/rejoined-readback"
echo "PASS admin.degraded-capacity"

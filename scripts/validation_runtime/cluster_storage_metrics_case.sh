#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
# Verify a cluster below the 256-drive reporter threshold keeps publishing
# cluster-scope storage metrics from every node, including after the first
# sorted node is stopped (rustfs/rustfs#10580).
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <RustFS Docker image>" >&2
  exit 64
fi
command -v docker >/dev/null || { echo "Missing dependency: docker" >&2; exit 1; }
command -v curl >/dev/null || { echo "Missing dependency: curl" >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "Missing dependency: docker compose" >&2; exit 1; }
image=$(docker image inspect "$1" --format '{{.Id}}')

lab=$(mktemp -d "${TMPDIR:-/tmp}/cluster-storage-metrics.XXXXXXXX")
project="rfs10580-$(printf '%s' "${lab##*.}" | tr '[:upper:]' '[:lower:]')"
printf 'Evidence directory: %s\n' "$lab"
printf '%s\n' "$image" > "$lab/image"

compose="$lab/compose.yml"
access=metrics-test-user
secret=disposable-metrics-test-secret
metric=rustfs_cluster_capacity_raw_total_bytes
nodes=(node1 node2 node3)
printf 'services:\n' > "$compose"
for node in "${nodes[@]}"; do
  cat >> "$compose" <<YAML
  $node:
    image: "$image"
    hostname: $node
    environment:
      RUSTFS_VOLUMES: "http://node{1...3}:9000/data/rustfs{0...1}"
      RUSTFS_ADDRESS: ":9000"
      RUSTFS_CONSOLE_ENABLE: "false"
      RUSTFS_ACCESS_KEY: "$access"
      RUSTFS_SECRET_KEY: "$secret"
      RUSTFS_STORAGE_CLASS_STANDARD: "EC:2"
      RUSTFS_UNSAFE_BYPASS_DISK_CHECK: "true"
      RUSTFS_SCANNER_ENABLED: "false"
      RUSTFS_OBS_LOGGER_LEVEL: "warn"
      RUSTFS_OBS_METRIC_ENDPOINT: "http://127.0.0.1:4318/v1/metrics"
      RUSTFS_OBS_METRICS_EXPORT_ENABLED: "true"
      RUSTFS_OBS_LOGS_EXPORT_ENABLED: "false"
      RUSTFS_OBS_TRACES_EXPORT_ENABLED: "false"
      RUSTFS_OBS_USE_STDOUT: "true"
      RUSTFS_OBS_METER_INTERVAL: "2"
      RUSTFS_METRICS_CLUSTER_INTERVAL_SEC: "5"
    ports:
      - "127.0.0.1::9000"
    volumes:
      - ${node}_drive0:/data/rustfs0
      - ${node}_drive1:/data/rustfs1
YAML
done
printf 'volumes:\n' >> "$compose"
for node in "${nodes[@]}"; do
  for drive in 0 1; do
    printf '  %s_drive%s: {}\n' "$node" "$drive" >> "$compose"
  done
done

dc() { docker compose --project-name "$project" --file "$compose" "$@"; }
metric_count() {
  local node=$1
  { dc logs --no-color --no-log-prefix "$node" 2>&1 || true; } |
    grep -Ec "^[[:space:]]*Name[[:space:]]*: ${metric}\$" || true
}
cleanup() {
  local outcome=$? node
  for node in "${nodes[@]}"; do
    dc logs --no-color --no-log-prefix "$node" > "$lab/$node.log" 2>&1 || true
  done
  if ! dc down --volumes --timeout 4 > "$lab/cleanup.log" 2>&1; then
    printf 'Docker cleanup failed. See %s/cleanup.log\n' "$lab" >&2
    outcome=1
  fi
  exit "$outcome"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

wait_for_ready() {
  local endpoint=$1 deadline=$2 status
  while (( SECONDS < deadline )); do
    if status=$(curl --noproxy '*' -s --max-time 2 -o /dev/null -w '%{http_code}' "$endpoint/health/ready") &&
      [[ "$status" == 200 ]]; then
      return 0
    fi
    sleep 0.2
  done
  printf 'Readiness deadline exceeded for %s (last HTTP status %s)\n' "$endpoint" "${status:-000}" >&2
  return 1
}

dc create --pull never
for node in "${nodes[@]}"; do
  dc run -T --rm --no-deps --user 0 --entrypoint chown "$node" 10001:10001 /data/rustfs0 /data/rustfs1
done
dc start

ready_deadline=$((SECONDS + 120))
for node in "${nodes[@]}"; do
  wait_for_ready "http://$(dc port "$node" 9000)" "$ready_deadline"
done

baseline_deadline=$((SECONDS + 120))
missing=true
while (( SECONDS < baseline_deadline )); do
  missing=false
  for node in "${nodes[@]}"; do
    if (( $(metric_count "$node") == 0 )); then
      missing=true
    fi
  done
  if [[ "$missing" == false ]]; then
    break
  fi
  sleep 2
done
if [[ "$missing" != false ]]; then
  for node in "${nodes[@]}"; do
    printf '%s exported %s lines of %s\n' "$node" "$(metric_count "$node")" "$metric" >&2
  done
  echo "Every node must export cluster-scope storage metrics below the reporter threshold" >&2
  exit 1
fi

counts_before=()
for node in "${nodes[@]}"; do
  counts_before+=("$(metric_count "$node")")
done
dc stop --timeout 4 node1 >/dev/null

stop_deadline=$((SECONDS + 60))
for index in 1 2; do
  node=${nodes[$index]}
  before=${counts_before[$index]}
  while (( $(metric_count "$node") <= before )); do
    if (( SECONDS >= stop_deadline )); then
      echo "$node stopped exporting cluster-scope storage metrics after node1 stopped" >&2
      exit 1
    fi
    sleep 1
  done
done
printf 'PASS metrics.cluster-storage-small-cluster (observers after first node stop: %s, %s)\n' "${nodes[1]}" "${nodes[2]}"

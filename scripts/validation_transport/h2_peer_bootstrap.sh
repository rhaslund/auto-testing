#!/usr/bin/env bash
# Exercise peer bootstrap and full-restart readiness on a DNS-backed Docker cluster.
set -euo pipefail

if [[ $# != 1 ]]; then
  echo "Usage: $0 <locally available RustFS Docker image>" >&2
  exit 2
fi
window=${RUSTFS_H2_BOOTSTRAP_TEST_SECONDS:-60}
if [[ ! "$window" =~ ^[1-9][0-9]{0,2}$ ]]; then
  echo 'RUSTFS_H2_BOOTSTRAP_TEST_SECONDS must be between 1 and 999' >&2
  exit 2
fi
image=$(docker image inspect "$1" --format '{{.Id}}')
lab=$(mktemp -d "${TMPDIR:-/tmp}/h2-peer-bootstrap.XXXXXXXX")
project="rfs9811-$(printf '%s' "${lab##*.}" | tr '[:upper:]' '[:lower:]')"
printf 'Evidence directory: %s\n' "$lab"
printf '%s\n' "$image" > "$lab/image"

compose="$lab/compose.yml"
access=bootstrap-test-user
secret=disposable-bootstrap-test-secret
bucket=peer-bootstrap-test
nodes=(node1 node2 node3)
drives=(0 1 2 3)
printf 'services:\n' > "$compose"
for node in "${nodes[@]}"; do
  cat >> "$compose" <<YAML
  $node:
    image: "$image"
    hostname: $node
    environment:
      RUSTFS_VOLUMES: "http://node{1...3}:9000/data/rustfs{0...3}"
      RUSTFS_ADDRESS: ":9000"
      RUSTFS_CONSOLE_ENABLE: "false"
      RUSTFS_OBS_LOGGER_LEVEL: "info"
      RUSTFS_OBS_LOG_STDOUT_ENABLED: "true"
      RUSTFS_OBS_USE_STDOUT: "true"
      RUSTFS_STARTUP_TOPOLOGY_WAIT_MODE: "orchestrated"
      RUSTFS_STORAGE_CLASS_STANDARD: "EC:4"
      RUSTFS_UNSAFE_BYPASS_DISK_CHECK: "true"
      RUSTFS_ACCESS_KEY: "$access"
      RUSTFS_SECRET_KEY: "$secret"
    ports:
      - "127.0.0.1::9000"
    volumes:
YAML
  for drive in "${drives[@]}"; do
    printf '      - %s_drive%s:/data/rustfs%s\n' "$node" "$drive" "$drive" >> "$compose"
  done
done
printf 'volumes:\n' >> "$compose"
for node in "${nodes[@]}"; do
  for drive in "${drives[@]}"; do
    printf '  %s_drive%s: {}\n' "$node" "$drive" >> "$compose"
  done
done

dc() { docker compose --project-name "$project" --file "$compose" "$@"; }
cleanup() {
  local outcome=$? node log
  for node in "${nodes[@]}"; do
    log="$lab/$node.log"
    if ! dc logs --no-color --no-log-prefix "$node" > "$log" 2>&1; then
      printf "Could not collect startup logs for %s\n" "$node" >&2
      outcome=1
    elif grep -n ENHANCE_YOUR_CALM "$log"; then
      printf "Unexpected HTTP/2 GOAWAY on %s during startup workload\n" "$node" >&2
      outcome=1
    elif (( outcome == 0 )) && ! grep -q '"event":"server_ready"' "$log"; then
      printf "Missing startup log evidence for %s\n" "$node" >&2
      outcome=1
    fi
  done
  if ! dc down --volumes --timeout 4 > "$lab/cleanup.log" 2>&1; then
    printf "Docker cleanup failed. See %s/cleanup.log\n" "$lab" >&2
    outcome=1
  fi
  if (( outcome == 0 )); then
    printf "PASS s3.http2-peer-bootstrap\n"
  fi
  exit "$outcome"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

s3() {
  curl --noproxy '*' --http1.1 -fsS --max-time 10 \
    --aws-sigv4 'aws:amz:us-east-1:s3' --user "$access:$secret" "$@"
}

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

first_restart_list() {
  local node=$1 endpoint=$2 started_at=$3 status
  local body="$lab/$node-restart-list.xml"
  wait_for_ready "$endpoint" "$((started_at + 120))" || return 1
  if ! status=$(s3 --no-fail --retry 0 -D "$lab/$node-restart-list.headers" -o "$body" -w '%{http_code}' \
    "$endpoint/$bucket?list-type=2&prefix=restart-marker"); then
    printf '%s first signed ListObjectsV2 after readiness failed (HTTP %s)\n' "$node" "${status:-000}" >&2
    return 1
  fi
  if [[ "$status" != 200 ]] || ! grep -Fq '<Key>restart-marker</Key>' "$body"; then
    printf '%s first signed ListObjectsV2 after readiness returned HTTP %s or missed the seeded key\n' "$node" "$status" >&2
    return 1
  fi
  printf '%s first signed ListObjectsV2 succeeded %ss after restart\n' "$node" "$((SECONDS - started_at))"
}

# These are regular S3 clients. A successful PUT must appear in LIST from another coordinator.
worker() {
  local writer=$1 reader=$2 key=$3 deadline=$4 cycles=0 page
  local body="$lab/$key.payload"
  printf '%s\n' "$key" > "$body"
  dd if=/dev/zero bs=65536 count=4 2>/dev/null >> "$body"
  while (( SECONDS < deadline || cycles == 0 )); do
    s3 -T "$body" "$writer/$bucket/$key"
    page=$(s3 "$reader/$bucket?list-type=2&prefix=$key")
    if [[ "$page" != *"<Key>$key</Key>"* ]]; then
      printf 'ListObjectsV2 missed acknowledged key %s\n' "$key" >&2
      return 1
    fi
    cycles=$((cycles + 1))
    sleep 0.2
  done
  s3 "$reader/$bucket/$key" -o "$lab/$key.readback"
  cmp "$body" "$lab/$key.readback"
  printf '%s PUT/LIST cycles completed for %s\n' "$cycles" "$key"
}

dc create --pull never
for node in "${nodes[@]}"; do
  dc run -T --rm --no-deps --user 0 --entrypoint chown "$node" \
    10001:10001 /data/rustfs0 /data/rustfs1 /data/rustfs2 /data/rustfs3
done
dc start
endpoints=()
for node in "${nodes[@]}"; do
  address=$(dc port "$node" 9000)
  endpoints+=("http://$address")
done

ready_deadline=$((SECONDS + 120))
for endpoint in "${endpoints[@]}"; do
  wait_for_ready "$endpoint" "$ready_deadline"
done
s3 -X PUT "${endpoints[0]}/$bucket"

deadline=$((SECONDS + window))
workers=()
for index in 0 1 2; do
  for slot in 0 1; do
    key="worker-$index-$slot"
    worker "${endpoints[index]}" "${endpoints[(index + 1) % 3]}" "$key" "$deadline" > "$lab/$key.log" 2>&1 &
    workers+=("$!")
  done
done
failed=0
for pid in "${workers[@]}"; do
  wait "$pid" || failed=1
done
cat "$lab"/worker-*.log
if (( failed )); then
  exit 1
fi

printf 'restart marker\n' > "$lab/restart-marker.payload"
s3 -T "$lab/restart-marker.payload" "${endpoints[0]}/$bucket/restart-marker"

# Stop every process before starting any, preserving the acknowledged object on disk.
dc stop --timeout 4
restart_started_at=$SECONDS
dc start
restart_checks=()
for node in "${nodes[@]}"; do
  address=$(dc port "$node" 9000)
  first_restart_list "$node" "http://$address" "$restart_started_at" > "$lab/$node-restart-list.log" 2>&1 &
  restart_checks+=("$!")
done
failed=0
for pid in "${restart_checks[@]}"; do
  wait "$pid" || failed=1
done
for node in "${nodes[@]}"; do
  cat "$lab/$node-restart-list.log"
done
if (( failed )); then
  exit 1
fi

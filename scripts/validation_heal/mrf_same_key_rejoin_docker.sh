#!/usr/bin/env bash
# Check a degraded same-key overwrite through different S3 coordinators.
set -euo pipefail

if [[ $# != 1 ]]; then
  echo "Usage: $0 <locally available RustFS Docker image>" >&2
  exit 2
fi
image_id=$(docker image inspect "$1" --format '{{.Id}}')

lab_root=$(mktemp -d "${TMPDIR:-/tmp}/mrf-same-key-rejoin.XXXXXXXX")
printf 'Evidence directory: %s\n' "$lab_root"
printf '%s\n' "$image_id" > "$lab_root/image"
project="rfs9933s3-$(printf %s "${lab_root##*.}" | tr "[:upper:]" "[:lower:]")"
compose="$lab_root/compose.yml"
printf 'services:\n' > "$compose"
for node in 1 2 3 4; do
  cat >> "$compose" <<YAML
  node$node:
    image: "$image_id"
    hostname: node$node
    environment:
      RUSTFS_VOLUMES: "http://node{1...4}:9000/data/rustfs{0...3}"
      RUSTFS_ADDRESS: ":9000"
      RUSTFS_CONSOLE_ENABLE: "false"
      RUSTFS_OBS_LOG_STDOUT_ENABLED: "true"
      RUSTFS_OBS_USE_STDOUT: "true"
      RUSTFS_STARTUP_TOPOLOGY_WAIT_MODE: "orchestrated"
      RUSTFS_ACCESS_KEY: "regressionuser"
      RUSTFS_SECRET_KEY: "local-test-only-secret"
      RUSTFS_STORAGE_CLASS_STANDARD: "EC:4"
      RUSTFS_UNSAFE_BYPASS_DISK_CHECK: "true"
    ports:
      - "127.0.0.1::9000"
    volumes:
YAML
  for disk in 0 1 2 3; do
    printf '      - drive%s_%s:/data/rustfs%s\n' "$node" "$disk" "$disk" >> "$compose"
  done
done
printf 'volumes:\n' >> "$compose"
for node in 1 2 3 4; do
  for disk in 0 1 2 3; do
    printf '  drive%s_%s: {}\n' "$node" "$disk" >> "$compose"
  done
done

dc() { docker compose --project-name "$project" --file "$compose" "$@"; }
cleanup() {
  dc logs --no-color > "$lab_root/cluster.log" 2>&1 || true
  dc down --volumes --timeout 4 > "$lab_root/cleanup.log" 2>&1 || true
}
trap cleanup EXIT

wait_ready() {
  local address=$1
  for ((attempt = 0; attempt < 60; attempt++)); do
    if curl --noproxy '*' --http1.1 -fsS --max-time 2 "$address/health/ready" >/dev/null 2>&1; then return; fi
    if curl --noproxy '*' --http1.1 -fsS --max-time 2 "$address/rustfs/health/ready" >/dev/null 2>&1; then return; fi
    sleep 2
  done
  return 1
}
s3() {
  curl --noproxy '*' --http1.1 --silent --show-error --fail-with-body --max-time 30 \
    --aws-sigv4 'aws:amz:us-east-1:s3' --user 'regressionuser:local-test-only-secret' "$@"
}
put_body() {
  local destination=$1 status
  status=$(s3 -T "$lab_root/body" -o /dev/null -w '%{http_code}' "$destination")
  [[ "$status" == 200 ]]
}

dc create --pull never
for node in 1 2 3 4; do
  dc run -T --rm --no-deps --user 0 --entrypoint chown "node$node" 10001:10001 /data/rustfs0 /data/rustfs1 /data/rustfs2 /data/rustfs3
done
dc start
node1="http://$(dc port node1 9000)"
node2="http://$(dc port node2 9000)"
node3="http://$(dc port node3 9000)"
node4="http://$(dc port node4 9000)"
for address in "$node1" "$node2" "$node3" "$node4"; do wait_ready "$address"; done
bucket="regression-bucket"
s3 -X PUT "$node1/$bucket" > "$lab_root/bucket.xml"
printf '%s\n' 'initial' > "$lab_root/body"
put_body "$node1/$bucket/key"
dc stop --timeout 4 node4
printf '%s\n' 'degraded first' > "$lab_root/body"
put_body "$node1/$bucket/key"
printf '%s\n' 'degraded second' > "$lab_root/body"
put_body "$node2/$bucket/key"
s3 "$node3/$bucket/key" -o "$lab_root/before-rejoin.payload"
cmp -s "$lab_root/body" "$lab_root/before-rejoin.payload"
dc start node4
node4="http://$(dc port node4 9000)"
wait_ready "$node4"
printf 'returning node passed readiness\n'
index=0
for address in "$node1" "$node2" "$node3" "$node4"; do
  index=$((index + 1))
  response="$lab_root/rejoined-$index.payload"
  s3 "$address/$bucket/key" -o "$response"
  cmp -s "$lab_root/body" "$response"
done
printf 'same-key overwrite survived rejoin on all four endpoints\n'

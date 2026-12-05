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
      RUSTFS_HEAL_MRF_ENABLE: "true"
      RUSTFS_SCANNER_ENABLED: "false"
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

write_body() {
  # Exceed the inline threshold on a data shard in an EC12+4 set.
  printf '%s\n' "$1" > "$lab_root/body"
  dd if=/dev/zero bs=1048576 count=2 2>/dev/null >> "$lab_root/body"
}

data_directories() {
  dc exec -T node2 find "/data/rustfs0/$bucket/key" -mindepth 2 -maxdepth 2 \
    -type f -name part.1 -print | sed -e 's|/part[.]1$||' -e 's|.*/||' | LC_ALL=C sort -u
}

rejoined_shards_present() {
  dc exec -T node4 sh -ec '
    for disk in 0 1 2 3; do
      test -s "/data/rustfs$disk/$1/key/$2/part.1"
    done
  ' sh "$bucket" "$generation"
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
write_body 'initial'
put_body "$node1/$bucket/key"
dc stop --timeout 4 node4
write_body 'degraded first'
put_body "$node1/$bucket/key"
data_directories > "$lab_root/previous-generations"
write_body 'degraded second'
put_body "$node2/$bucket/key"
data_directories > "$lab_root/committed-generations"
generation=$(LC_ALL=C comm -13 "$lab_root/previous-generations" "$lab_root/committed-generations")
[[ "$generation" =~ ^[[:xdigit:]]{8}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{12}$ ]]
printf '%s\n' "$generation" > "$lab_root/expected-data-directory"
s3 "$node3/$bucket/key" -o "$lab_root/before-rejoin.payload"
cmp -s "$lab_root/body" "$lab_root/before-rejoin.payload"
dc start node4
node4="http://$(dc port node4 9000)"
wait_ready "$node4"
deadline=$((SECONDS + 120))
until rejoined_shards_present; do
  if (( SECONDS >= deadline )); then
    echo "The four returning drives did not receive the last committed generation" >&2
    exit 1
  fi
  sleep 2
done
printf 'last committed generation present on all four returning drives\n'
dc stop --timeout 4 node1

index=0
for address in "$node2" "$node3" "$node4"; do
  index=$((index + 1))
  response="$lab_root/reduced-quorum-$index.payload"
  s3 "$address/$bucket/key" -o "$response"
  cmp -s "$lab_root/body" "$response"
done
printf 'same-key overwrite readable with the returned node required for quorum\n'

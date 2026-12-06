#!/usr/bin/env bash
# Exercise durable MRF heal beside a stale overwrite backup (rustfs#8608).
set -euo pipefail

if [[ $# != 1 ]]; then
  echo "Usage: $0 <locally available RustFS Docker image>" >&2
  exit 2
fi

image=$1
evidence=$(mktemp -d)
network="protected-backup-${evidence##*.}"
key=parent
access=backup-fixture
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
  curl --noproxy '*' -sS --max-time 30 \
    --aws-sigv4 'aws:amz:us-east-1:s3' --user "$access:$secret" "$@"
}

expect_status() {
  local expected=$1 actual
  shift
  actual=$(signed -o "$evidence/last-response" -w '%{http_code}' "$@")
  if [[ $actual != "$expected" ]]; then
    echo "Expected HTTP $expected, got $actual for ${*: -1}" >&2
    cat "$evidence/last-response" >&2
    return 1
  fi
}

xml_put() {
  local path=$1 document=$2 digest
  digest=$(printf '%s' "$document" | openssl dgst -md5 -binary | openssl base64 -A)
  expect_status 200 -X PUT -H 'Content-Type: application/xml' -H "Content-MD5: $digest" \
    --data-binary "$document" "$endpoint/$path"
}

# All physical mutations are limited to the selected disposable peer.
backup_state() {
  docker exec "$3" sh -ec '
    for disk in /data/disk[1-3]; do
      root="$disk/$2/$3"
      previous="/tmp/${disk##*/}-$2-$3"
      if [ "$1" = save ]; then
        set -- "$1" "$2" "$3" "$root"/*/part.1
        test "$#" -eq 4
        test -f "$4"
        shard_dir=${4%/*}
        mkdir "$previous"
        printf "%s\n" "${shard_dir##*/}" > "$previous/data-dir"
        cp "$root/xl.meta" "$shard_dir"/part.* "$previous/"
        continue
      fi
      directory="$root/$(cat "$previous/data-dir")"
      backup="$directory/xl.meta.bkp"
      case "$1" in
        block)
          mv "$root" "$disk/.fixture-$2-$3"
          touch "$root"
          ;;
        unblock)
          test -f "$root"
          rm "$root"
          mv "$disk/.fixture-$2-$3" "$root"
          ;;
        seed)
          test -f "$root/xl.meta"
          if cmp -s "$root/xl.meta" "$previous/xl.meta"; then
            echo "Overwrite did not change metadata on $disk" >&2
            exit 1
          fi
          test ! -e "$backup"
          mkdir -p "$directory"
          cp "$previous"/part.* "$directory/"
          cp "$previous/xl.meta" "$backup"
          cmp "$previous/xl.meta" "$backup"
          ;;
        retain)
          cmp "$previous/xl.meta" "$backup" || { echo "Protected backup changed on $disk" >&2; exit 1; }
          ;;
        discard)
          test ! -e "$backup" || { echo "Ordinary backup survived on $disk" >&2; exit 1; }
          ;;
      esac
    done
  ' sh "$1" "$2" "$key"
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
  local description=$1 deadline=$((SECONDS + $2))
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

ordinary_backups_removed() {
  backup_state discard ordinary-backup "${containers[0]}" 2>/dev/null &&
    backup_state discard ordinary-backup "${containers[1]}" 2>/dev/null
}

docker image inspect "$image" --format '{{.Id}}' > "$evidence/image"
network_id=$(docker network create "$network")
for index in 1 2 3; do
  node="$network-node$index"
  docker run --pull never -d --name "$node" --hostname "node$index" \
    --network "$network" --network-alias "node$index" -p 127.0.0.1::9000 \
    -v /data/disk1 -v /data/disk2 -v /data/disk3 \
    -e 'NO_PROXY=*' -e 'no_proxy=*' -e HTTP_PROXY= -e HTTPS_PROXY= -e ALL_PROXY= \
    -e http_proxy= -e https_proxy= -e all_proxy= \
    -e RUSTFS_ADDRESS=0.0.0.0:9000 -e RUSTFS_CONSOLE_ENABLE=false \
    -e RUSTFS_ACCESS_KEY="$access" -e RUSTFS_SECRET_KEY="$secret" \
    -e RUSTFS_STORAGE_CLASS_STANDARD=EC:3 -e RUSTFS_UNSAFE_BYPASS_DISK_CHECK=true \
    -e RUSTFS_HEAL_ENABLED=true -e RUSTFS_HEAL_MRF_ENABLE=true -e RUSTFS_SCANNER_ENABLED=false \
    -e RUSTFS_SHARD_INTEGRITY_WRITE=false -e RUSTFS_PUT_RENAME_EARLY_ACK_ENABLE=false \
    "$image" 'http://node{1...3}:9000/data/disk{1...3}' >/dev/null
  containers+=("$node")
  endpoints+=("$(endpoint_for "$node")")
done
endpoint=${endpoints[0]}
wait_for 'all three peers to become ready' 180 all_ready

dd if=/dev/zero of="$evidence/previous" bs=1048576 count=1 2>/dev/null
cp "$evidence/previous" "$evidence/successor"
printf '%s' 'committed successor payload' >> "$evidence/successor"
printf '%s' 'child under the parent key' > "$evidence/child"
for bucket in ordinary-backup protected-backup; do
  expect_status 200 -X PUT "$endpoint/$bucket"
  expect_status 200 -T "$evidence/previous" "$endpoint/$bucket/$key"
  expect_status 200 -T "$evidence/child" "$endpoint/$bucket/$key/child"
  for node in "${containers[@]}"; do
    backup_state save "$bucket" "$node"
  done
done

ns='http://s3.amazonaws.com/doc/2006-03-01/'
hold_url="protected-backup/$key?legal-hold&versionId=null"

for bucket in ordinary-backup protected-backup; do
  if [[ $bucket == ordinary-backup ]]; then
    docker stop --timeout 1 "${containers[2]}" >/dev/null
  else
    # Keep the peer reachable for the bucket metadata refresh after enabling Object Lock.
    backup_state block "$bucket" "${containers[2]}"
  fi
  expect_status 200 -T "$evidence/successor" "$endpoint/$bucket/$key"
  wait_for "an active durable responsibility for $bucket" 30 summary_matches "$bucket" \
    'any(.nodes[]; .reply.summary.activeResponsibilityCount > 0)'
  if [[ $bucket == protected-backup ]]; then
    xml_put 'protected-backup?versioning' "<VersioningConfiguration xmlns=\"$ns\"><Status>Enabled</Status></VersioningConfiguration>"
    xml_put 'protected-backup?object-lock' "<ObjectLockConfiguration xmlns=\"$ns\"><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>"
    xml_put "$hold_url" "<LegalHold xmlns=\"$ns\"><Status>ON</Status></LegalHold>"
    expect_status 200 "$endpoint/$hold_url"
    grep -q '<Status>ON</Status>' "$evidence/last-response"
  fi
  for node in "${containers[@]:0:2}"; do
    backup_state seed "$bucket" "$node"
  done
  resume_since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  if [[ $bucket == ordinary-backup ]]; then
    docker start "${containers[2]}" >/dev/null
    endpoints[2]=$(endpoint_for "${containers[2]}")
    wait_for 'the returned peer' 120 all_ready
  else
    backup_state unblock "$bucket" "${containers[2]}"
  fi

  if [[ $bucket == ordinary-backup ]]; then
    wait_for 'MRF to reclaim the ordinary backups' 120 ordinary_backups_removed
    wait_for 'ordinary responsibility to leave active dispatch' 90 summary_matches ordinary-after \
      '.pageComplete and all(.nodes[]; .reply.summary.activeResponsibilityCount == 0)'
    echo 'MRF reclaimed the ordinary backups'
  else
    deadline=$((SECONDS + 120))
    while :; do
      for node in "${containers[@]:0:2}"; do
        backup_state retain "$bucket" "$node"
      done
      docker logs --since "$resume_since" "${containers[0]}" > "$evidence/protected-heal.log" 2>&1
      if jq -Rse 'split("\n") | any(.[] | fromjson?; .state == "task_failed" and (.error // "" | contains("ambiguous legacy residue")))' \
        "$evidence/protected-heal.log" >/dev/null; then
        break
      fi
      if (( SECONDS >= deadline )); then
        echo 'Did not observe protected backup rejection after restoring the object paths' >&2
        exit 1
      fi
      sleep 2
    done
  fi
  for url in "${endpoints[@]}"; do
    expect_status 200 "$url/$bucket/$key"
    cmp "$evidence/successor" "$evidence/last-response"
    expect_status 200 "$url/$bucket/$key/child"
    cmp "$evidence/child" "$evidence/last-response"
  done
done
expect_status 200 "$endpoint/$hold_url"
grep -q '<Status>ON</Status>' "$evidence/last-response"
echo 'The ordinary backup was removed and the protected backup and both child objects were preserved'

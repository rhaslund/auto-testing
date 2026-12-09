#!/usr/bin/env bash
# Verify acknowledged transactional deletes across abrupt Docker restarts.
set -euo pipefail

if [[ $# != 1 ]]; then
  echo "Usage: $0 <locally available Linux RustFS candidate image>" >&2
  exit 2
fi

image=$(docker image inspect "$1" --format '{{.Id}}')
evidence=$(mktemp -d "${TMPDIR:-/tmp}/rustfs-delete-log.XXXXXXXX")
volume="delete-log-${evidence##*.}"
bucket=delete-log-restart
single='deleted-by-single-request'
batch_first='deleted-by-multi-first'
batch_second='deleted-by-multi-second'
replaced='deleted-then-replaced'
survivor=untouched-after-put
versioned_bucket=delete-log-versioned
versioned_keys=(versioned-first versioned-second)
access=delete-log-fixture
secret=$(openssl rand -hex 24)
containers=()
volume_id=

cleanup() {
  local name
  for name in "${containers[@]}"; do
    docker logs "$name" > "$evidence/$name.log" 2>&1 || true
    docker rm -f "$name" >/dev/null || true
  done
  if [[ -n $volume_id ]]; then
    docker volume rm "$volume_id" >/dev/null || true
  fi
}
trap cleanup EXIT

fail() {
  echo "$*" >&2
  exit 1
}

inconclusive() {
  echo "INCONCLUSIVE: S3 restart checks passed, but $*." >&2
  exit 3
}

start() {
  local enabled=$1 phase=$2 deadline
  container="$volume-$phase"
  docker run --pull never --detach --name "$container" \
    -p 127.0.0.1::9000 --mount "type=volume,src=$volume_id,dst=/data" \
    -e 'NO_PROXY=*' -e 'no_proxy=*' -e HTTP_PROXY= -e HTTPS_PROXY= -e ALL_PROXY= \
    -e http_proxy= -e https_proxy= -e all_proxy= \
    -e RUSTFS_ACCESS_KEY="$access" -e RUSTFS_SECRET_KEY="$secret" \
    -e RUSTFS_ADDRESS=0.0.0.0:9000 -e RUSTFS_CONSOLE_ENABLE=false \
    -e RUSTFS_DURABILITY_MODE=strict -e RUSTFS_NEW_BUCKET_DURABILITY_MODE=strict -e RUSTFS_VOLUMES=/data \
    -e RUSTFS_DELETE_LOG_ENABLE="$enabled" -e RUSTFS_DELETE_LOG_SEGMENT_MIB=1 \
    "$image" /data >/dev/null
  containers+=("$container")
  endpoint="http://$(docker port "$container" 9000/tcp)"
  deadline=$((SECONDS + 90))
  until curl --noproxy '*' -fsS --max-time 2 "$endpoint/health/ready" >/dev/null 2>&1; do
    [[ $(docker inspect -f '{{.State.Running}}' "$container") == true ]] || fail "$phase exited before readiness"
    (( SECONDS < deadline )) || fail "$phase did not become ready"
    sleep 1
  done
}

signed() {
  curl --noproxy '*' --silent --show-error --max-time 30 \
    --aws-sigv4 'aws:amz:us-east-1:s3' --user "$access:$secret" "$@"
}

expect_status() {
  local expected=$1 status
  shift
  status=$(signed -o "$evidence/response" -w '%{http_code}' "$@") || fail "Request failed for ${*: -1}"
  [[ $status == "$expected" ]] || fail "Expected HTTP $expected, got $status for ${*: -1}"
}

expect_xml() {
  local expected=$1 expression=$2 actual
  actual=$(xmllint --nonet --xpath "$expression" "$evidence/response") || fail "Could not evaluate S3 response XML"
  [[ $actual == "$expected" ]] || fail "Expected XML assertion to produce $expected, got $actual"
}

delete_objects() {
  local bucket_name=$1 request=$2 md5
  md5=$(openssl dgst -md5 -binary "$request" | openssl base64 -A)
  expect_status 200 -X POST -H 'Content-Type: application/xml' -H "Content-MD5: $md5" \
    --data-binary "@$request" "$endpoint/$bucket_name?delete"
}

expect_deleted_keys() {
  local key deleted="/*[local-name()='DeleteResult']/*[local-name()='Deleted']/*[local-name()='Key']"
  expect_xml 0 "count(/*[local-name()='DeleteResult']/*[local-name()='Error'])"
  expect_xml "$#" "count($deleted)"
  for key; do
    expect_xml 1 "count(${deleted}[text()='$key'])"
  done
}

crash() {
  docker kill --signal KILL "$container" >/dev/null
  [[ $(docker wait "$container") == 137 ]] || fail "Expected SIGKILL exit for $container"
}

verify_objects() {
  local key
  for key in "$single" "$batch_first" "$batch_second"; do
    expect_status 404 --head "$endpoint/$bucket/$key"
  done
  for key in "$replaced" "$survivor"; do
    expect_status 200 "$endpoint/$bucket/$key"
    cmp "$evidence/$key" "$evidence/response" || fail "Payload mismatch for $key"
  done

  expect_listed_keys "$bucket" "$replaced" "$survivor"
}

expect_listed_keys() {
  local bucket_name=$1 key contents
  shift
  expect_status 200 "$endpoint/$bucket_name?list-type=2"
  contents="/*[local-name()='ListBucketResult']/*[local-name()='Contents']/*[local-name()='Key']"
  expect_xml false "string(/*[local-name()='ListBucketResult']/*[local-name()='IsTruncated'])"
  expect_xml "$#" "count($contents)"
  for key; do
    expect_xml 1 "count(${contents}[text()='$key'])"
  done
}

write_object_version() {
  local key=$1 generation=$2 file="$evidence/$1-$2" version
  printf '%s-%s-payload\n' "$key" "$generation" > "$file"
  expect_status 200 -D "$evidence/version-headers" -T "$file" "$endpoint/$versioned_bucket/$key"
  version=$(awk 'tolower($1) == "x-amz-version-id:" {gsub("\r", "", $2); print $2}' "$evidence/version-headers")
  [[ $version =~ ^[A-Za-z0-9._-]+$ ]] || fail "Missing or invalid $generation version ID for $key"
  printf '%s\n' "$version" > "$file.version-id"
}

verify_prior_versions() {
  local key old new object
  for key in "${versioned_keys[@]}"; do
    object="$endpoint/$versioned_bucket/$key"
    old=$(cat "$evidence/$key-old.version-id")
    new=$(cat "$evidence/$key-new.version-id")
    expect_status 200 "$object"
    cmp "$evidence/$key-old" "$evidence/response" || fail "Current payload mismatch for $key"
    expect_status 200 "$object?versionId=$old"
    cmp "$evidence/$key-old" "$evidence/response" || fail "Prior version payload mismatch for $key"
    expect_status 404 --head "$object?versionId=$new"
  done
  expect_listed_keys "$versioned_bucket" "${versioned_keys[@]}"
}

echo "Evidence directory: $evidence"
printf '%s\n' "$image" > "$evidence/image-id"
volume_id=$(docker volume create "$volume")
start true writer

expect_status 200 -X PUT "$endpoint/$versioned_bucket"
expect_status 200 -X PUT -H 'Content-Type: application/xml' \
  --data-binary '<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>' "$endpoint/$versioned_bucket?versioning"
{
  printf '<Delete>\n'
  for key in "${versioned_keys[@]}"; do
    write_object_version "$key" old
    write_object_version "$key" new
    printf '<Object><Key>%s</Key><VersionId>%s</VersionId></Object>\n' "$key" "$(cat "$evidence/$key-new.version-id")"
  done
  printf '</Delete>\n'
} > "$evidence/delete-versions.xml"
for attempt in initial retry; do
  delete_objects "$versioned_bucket" "$evidence/delete-versions.xml"
  cp "$evidence/response" "$evidence/delete-versions-$attempt.xml"
  expect_deleted_keys "${versioned_keys[@]}"
done

expect_status 200 -X PUT "$endpoint/$bucket"
printf 'original-generation\n' > "$evidence/original"
printf 'replacement-generation\n' > "$evidence/$replaced"
printf 'untouched-control\n' > "$evidence/$survivor"
for key in "$single" "$batch_first" "$batch_second" "$replaced"; do
  expect_status 200 -T "$evidence/original" "$endpoint/$bucket/$key"
done
expect_status 200 -T "$evidence/$survivor" "$endpoint/$bucket/$survivor"

expect_status 204 -X DELETE "$endpoint/$bucket/$replaced"
expect_status 200 -T "$evidence/$replaced" "$endpoint/$bucket/$replaced"
expect_status 204 -X DELETE "$endpoint/$bucket/$single"
printf '<Delete><Object><Key>%s</Key></Object><Object><Key>%s</Key></Object></Delete>\n' \
  "$batch_first" "$batch_second" > "$evidence/delete.xml"
delete_objects "$bucket" "$evidence/delete.xml"
# Stop the process before inspecting the acknowledgement or reading the bucket.
crash
cp "$evidence/response" "$evidence/delete-result.xml"
expect_deleted_keys "$batch_first" "$batch_second"

# Capture the log before the first restart can replay it.
copy_status=0
docker cp "$container:/data/.rustfs.sys/delete-log" "$evidence/delete-log" > "$evidence/log-copy" 2>&1 || copy_status=$?

start false replay
verify_objects
verify_prior_versions
crash
start false replay-again
verify_objects
verify_prior_versions

# Require positive evidence of log use. Checkpointing can retire every matching
# segment before SIGKILL, so a missing record cannot disprove activation.
if (( copy_status != 0 )); then
  cat "$evidence/log-copy" >&2
  inconclusive "no delete-log snapshot was captured"
fi
LC_ALL=C grep -aqrF RFSDLOG "$evidence/delete-log" || inconclusive "no delete-log segment was retained"
for key in "$single" "$batch_first" "$batch_second" "$replaced" "${versioned_keys[@]}"; do
  LC_ALL=C grep -aqrF -- "$key" "$evidence/delete-log" || inconclusive "no log record for $key was retained"
done

echo "PASS: both versioned batch attempts succeeded, deleted objects and versions stayed absent, and surviving payloads matched."

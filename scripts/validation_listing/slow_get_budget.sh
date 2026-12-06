#!/usr/bin/env bash
# Single-drive admin and S3 regression for rustfs/rustfs#9854.
set -euo pipefail

image=${1:?Usage: slow_get_budget.sh RUSTFS_CANDIDATE_IMAGE}
for command in docker curl jq; do
  command -v "$command" >/dev/null || { echo "Missing dependency: $command" >&2; exit 1; }
done

scratch=$(mktemp -d)
container=
download_pid=
cleanup() {
  if [[ -n "$download_pid" ]]; then
    kill "$download_pid" 2>/dev/null || true
    wait "$download_pid" 2>/dev/null || true
  fi
  if [[ -n "$container" ]]; then
    docker rm -fv "$container" >/dev/null || true
  fi
  rm -rf -- "$scratch"
}
trap cleanup EXIT

# Credentials only exist inside this disposable localhost fixture.
container=$(docker run --detach --publish 127.0.0.1::9000 \
  --env RUSTFS_ACCESS_KEY=listingbudget \
  --env RUSTFS_SECRET_KEY=listingbudget-local-fixture \
  --env RUSTFS_CONSOLE_ENABLE=false \
  --env RUSTFS_OBJECT_MAX_CONCURRENT_DISK_READS=1 \
  "$image")
endpoint="http://$(docker port "$container" 9000/tcp)"
curl_options=(--noproxy '*' --fail --silent --show-error)
auth_options=(--aws-sigv4 aws:amz:us-east-1:s3 --user listingbudget:listingbudget-local-fixture)
s3() {
  curl "${curl_options[@]}" "${auth_options[@]}" --max-time 10 "$@"
}
snapshot() {
  s3 "$endpoint/rustfs/admin/v4/cluster/snapshot"
}
get_state() {
  jq -e --arg state "$1" \
    'any(.snapshot.workload_admission[]; .class == "foreground_read" and .state == $state)' >/dev/null
}
listed_fixture() {
  local page
  page=$(s3 "$1" "$endpoint/listing-budget?list-type=2")
  [[ "$page" == *'<Key>large</Key>'* ]]
}

ready=false
for _ in {1..90}; do
  if curl "${curl_options[@]}" --max-time 2 "$endpoint/health/ready" >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 0.25
done
if [[ "$ready" != true ]]; then
  echo 'RustFS candidate did not become ready' >&2
  exit 1
fi

dd if=/dev/zero of="$scratch/object" bs=1048576 count=24 2>/dev/null
s3 -X PUT "$endpoint/listing-budget"
s3 --upload-file "$scratch/object" "$endpoint/listing-budget/large"

for protocol in --http1.1 --http2-prior-knowledge; do
  # A completed walk initializes the lazily-created local LIST budget.
  listed_fixture "$protocol"
  curl "${curl_options[@]}" "${auth_options[@]}" "$protocol" --limit-rate 16k \
    --max-time 10 --output /dev/null --write-out '%{http_version} %{http_code}\n' \
    "$endpoint/listing-budget/large" >"$scratch/response" 2>"$scratch/download-error" &
  download_pid=$!

  observed=$(snapshot)
  for _ in {1..30}; do
    if get_state saturated <<< "$observed"; then break; fi
    sleep 0.2
    observed=$(snapshot)
  done

  if ! jq -e '
    .snapshot
    | any(.workload_admission[]; .class == "foreground_read" and .state == "saturated" and .active == 1 and .limit == 1)
      and .components.listing.source == "local_listing_budget+internode_metrics"
      and .components.listing.status.state == "supported"
  ' <<< "$observed" >/dev/null; then
    echo "Expected saturated GET admission and available LIST budget ($protocol)" >&2
    jq '.snapshot | {listing: .components.listing, foreground: [.workload_admission[] | select(.class == "foreground_read")]}' \
      <<< "$observed" >&2
    exit 1
  fi
  listed_fixture "$protocol"
  # Verify the GET was still occupying its slot while LIST completed.
  snapshot | get_state saturated

  download_status=0
  wait "$download_pid" || download_status=$?
  download_pid=
  case "$protocol" in
    --http1.1) expected_response='1.1 200' ;;
    --http2-prior-knowledge) expected_response='2 200' ;;
  esac
  if [[ "$download_status" != 28 || $(<"$scratch/response") != "$expected_response" ]]; then
    echo "Expected an in-progress $protocol GET to reach the client deadline" >&2
    cat "$scratch/response" "$scratch/download-error" >&2
    exit 1
  fi

  observed=$(snapshot)
  for _ in {1..30}; do
    if get_state open <<< "$observed"; then break; fi
    sleep 0.2
    observed=$(snapshot)
  done
  get_state open <<< "$observed"
  printf 'PASS s3.listing-budget.slow-get (%s)\n' "$protocol"
done

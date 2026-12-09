#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 || (${2-} != "" && ${2-} != --expect-lowercase) ]]; then
  echo "Usage: $0 RUSTFS_CANDIDATE_IMAGE [--expect-lowercase]" >&2
  exit 64
fi
image=$1
header_name=ETag
if [[ ${2-} == --expect-lowercase ]]; then
  header_name=etag
fi
for command in docker curl jq; do
  command -v "$command" >/dev/null || { echo "Missing dependency: $command" >&2; exit 1; }
done

scratch=$(mktemp -d)
container=
cleanup() {
  if [[ -n "$container" ]]; then
    docker rm -fv "$container" >/dev/null || true
  fi
  rm -rf -- "$scratch"
}
trap cleanup EXIT

# These credentials only exist inside this disposable localhost fixture.
access_key=multipartetag
secret_key=multipartetag-local-fixture
container=$(docker run --detach --publish 127.0.0.1::9000 --volume /data \
  --env RUSTFS_ACCESS_KEY="$access_key" --env RUSTFS_SECRET_KEY="$secret_key" \
  --env RUSTFS_CONSOLE_ENABLE=false "$image")
endpoint="http://$(docker port "$container" 9000/tcp)"

s3() {
  curl --noproxy '*' --silent --show-error --max-time 30 \
    --aws-sigv4 aws:amz:us-east-1:s3 --user "$access_key:$secret_key" "$@"
}

ready=false
for _ in {1..90}; do
  if curl --noproxy '*' --fail --silent --max-time 2 "$endpoint/health/ready" >/dev/null; then
    ready=true
    break
  fi
  sleep 0.25
done
if [[ "$ready" != true ]]; then
  echo 'RustFS candidate did not become ready' >&2
  exit 1
fi

bucket="$endpoint/multipart-etag-case"
status=$(s3 --request PUT --output "$scratch/response" --write-out '%{http_code}' "$bucket")
[[ "$status" == 200 ]] || { echo "CreateBucket: expected HTTP 200, got $status" >&2; exit 1; }

dd if=/dev/zero of="$scratch/first" bs=1048576 count=5 2>/dev/null
printf 'Final multipart part\n' >"$scratch/last"
cat "$scratch/first" "$scratch/last" >"$scratch/expected"

upload_part() {
  local version=$1 upload_url=$2 number=$3 file=$4 status etag
  s3 "--http$version" --header 'Expect:' --upload-file "$file" \
    --dump-header "$scratch/headers" --output "$scratch/response" "$upload_url&partNumber=$number" || return 1
  status=$(awk 'NR == 1 { print $1, $2 }' "$scratch/headers")
  if [[ "$status" != "HTTP/$version 200" ]]; then
    echo "UploadPart $number: expected HTTP/$version 200, got $status" >&2
    return 1
  fi
  if ! etag=$(awk -v expected="$header_name" '
    tolower($0) ~ /^etag:/ {
      count++
      if (index($0, expected ":") == 1) {
        value = substr($0, length(expected) + 2)
        sub(/^[[:blank:]]+/, "", value)
        sub(/[[:blank:]\r]+$/, "", value)
      }
    }
    END {
      if (count != 1 || length(value) != 34 || value !~ /^"[a-f0-9]+"$/) exit 1
      print value
    }
  ' "$scratch/headers"); then
    echo "UploadPart $number: expected exactly one quoted $header_name header over HTTP/$version" >&2
    return 1
  fi
  printf '%s\n' "$etag"
}

complete_multipart() {
  local upload_url=$1 first_etag=$2 last_etag=$3
  printf '<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part><Part><PartNumber>2</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>\n' \
    "$first_etag" "$last_etag" >"$scratch/complete.xml"
  s3 --header 'Content-Type: application/xml' --data-binary @"$scratch/complete.xml" \
    --output "$scratch/response" --write-out '%{http_code}' "$upload_url"
}

for version in 1.0 1.1; do
  object="$bucket/http-$version"
  status=$(s3 --data '' --output "$scratch/response" --write-out '%{http_code}' "$object?uploads=")
  if [[ "$status" != 200 ]]; then
    echo "CreateMultipartUpload: expected HTTP 200, got $status" >&2
    exit 1
  fi
  upload_id=$(sed -n 's/.*<UploadId>\([^<]*\)<\/UploadId>.*/\1/p' "$scratch/response")
  [[ -n "$upload_id" ]] || { echo 'CreateMultipartUpload omitted UploadId' >&2; exit 1; }
  upload_url="$object?uploadId=$(jq -rn --arg id "$upload_id" '$id | @uri')"
  first_etag=$(upload_part "$version" "$upload_url" 1 "$scratch/first")
  last_etag=$(upload_part "$version" "$upload_url" 2 "$scratch/last")

  status=$(complete_multipart "$upload_url" "$first_etag" '"00000000000000000000000000000000"')
  if [[ "$status" != 400 ]] || ! grep -Fq '<Code>InvalidPart</Code>' "$scratch/response"; then
    echo "CompleteMultipartUpload: expected HTTP 400 InvalidPart with a mismatched tag, got $status" >&2
    exit 1
  fi
  status=$(s3 --head --output /dev/null --write-out '%{http_code}' "$object")
  [[ "$status" == 404 ]] || { echo "Rejected completion published an object (HTTP $status)" >&2; exit 1; }

  status=$(complete_multipart "$upload_url" "$first_etag" "$last_etag")
  if [[ "$status" != 200 ]] || ! grep -Fq '<CompleteMultipartUploadResult' "$scratch/response"; then
    echo "CompleteMultipartUpload: expected a successful HTTP 200 result with both wire ETags, got $status" >&2
    exit 1
  fi
  s3 --fail --output "$scratch/object" "$object"
  cmp "$scratch/expected" "$scratch/object"
  printf 'PASS s3.multipart-upload-part-etag-case (HTTP/%s, %s)\n' "$version" "$header_name"
done

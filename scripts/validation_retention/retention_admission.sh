#!/usr/bin/env bash
# Single-drive retention admission and cross-bucket PUT regression.
set -euo pipefail

image=${1:?Usage: retention_admission.sh RUSTFS_CANDIDATE_IMAGE}
for command in docker curl openssl; do
  command -v "$command" >/dev/null || { echo "Missing dependency: $command" >&2; exit 1; }
done

scratch=$(mktemp -d)
container=
cleanup() {
  if [[ -n "$container" ]]; then docker rm -fv "$container" >/dev/null || true; fi
  rm -rf -- "$scratch"
}
trap cleanup EXIT

container=$(docker run --detach --publish 127.0.0.1::9000 \
  --env RUSTFS_ACCESS_KEY=retentionfixture \
  --env RUSTFS_SECRET_KEY=retentionfixturelocalonly \
  --env RUSTFS_CONSOLE_ENABLE=false \
  --env RUSTFS_OBJECT_RETENTION_MAX_IN_FLIGHT=1 "$image")
endpoint="http://$(docker port "$container" 9000/tcp)"
curl_options=(--noproxy '*' --silent --show-error --max-time 15)
auth=(--aws-sigv4 aws:amz:us-east-1:s3 --user retentionfixture:retentionfixturelocalonly)
s3() { curl "${curl_options[@]}" "${auth[@]}" --fail "$@"; }

ready=false
for _ in {1..90}; do
  if curl "${curl_options[@]}" --max-time 2 --fail "$endpoint/health/ready" >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 0.25
done
if [[ "$ready" != true ]]; then
  echo 'RustFS candidate did not become ready' >&2
  exit 1
fi

locked="$endpoint/retention-admission-immutable"
ordinary="$endpoint/retention-admission-ordinary"
s3 -X PUT -H 'x-amz-bucket-object-lock-enabled: true' "$locked"
s3 -X PUT "$ordinary"
printf 'retention fixture\n' >"$scratch/object"
printf '<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>GOVERNANCE</Mode><RetainUntilDate>2099-01-01T00:00:00Z</RetainUntilDate></Retention>\n' >"$scratch/retention.xml"
digest=$(openssl dgst -md5 -binary "$scratch/retention.xml" | openssl base64 -A)
retention=(-H "Content-MD5: $digest" --upload-file "$scratch/retention.xml")

for i in {1..64}; do
  s3 --upload-file "$scratch/object" "$locked/object-$i"
done
pids=()
for i in {1..64}; do
  curl "${curl_options[@]}" "${auth[@]}" "${retention[@]}" \
    --dump-header "$scratch/$i.headers" --output "$scratch/$i.xml" --write-out '%{http_code}' \
    "$locked/object-$i?retention=" >"$scratch/$i.status" &
  pids+=("$!")
done
s3 --upload-file "$scratch/object" "$ordinary/canary"
for pid in "${pids[@]}"; do wait "$pid"; done
s3 "$ordinary/canary" | cmp "$scratch/object" -

accepted=
blocked=
for i in {1..64}; do
  code=$(<"$scratch/$i.status")
  case "$code" in
    200) accepted=$i ;;
    503)
      headers=$(tr -d '\r' <"$scratch/$i.headers")
      if ! grep -qi '^Retry-After: 1$' <<<"$headers" ||
         ! grep -qi '^x-rustfs-503-subcause: object_retention_admission$' <<<"$headers" ||
         ! grep -q '<Code>SlowDown</Code>' "$scratch/$i.xml"; then
        echo "Unexpected 503 for retention request $i" >&2
        cat "$scratch/$i.xml" >&2
        exit 1
      fi
      blocked=$i
      ;;
    *)
      echo "Unexpected status $code for retention request $i" >&2
      cat "$scratch/$i.xml" >&2
      exit 1
      ;;
  esac
done
if [[ -z "$accepted" || -z "$blocked" ]]; then
  echo 'Expected both accepted and admission-limited retention updates' >&2
  exit 1
fi

check_retention() {
  local body
  body=$(s3 "$locked/object-$1?retention=")
  [[ "$body" == *'<Mode>GOVERNANCE</Mode>'* && "$body" == *'<RetainUntilDate>2099-01-01T00:00:00'* ]]
}
check_retention "$accepted"
code=$(curl "${curl_options[@]}" "${auth[@]}" --output "$scratch/rejected.xml" --write-out '%{http_code}' "$locked/object-$blocked?retention=")
if [[ "$code" != 404 ]] || ! grep -q '<Code>NoSuchObjectLockConfiguration</Code>' "$scratch/rejected.xml"; then
  echo 'Rejected retention request changed the object' >&2
  exit 1
fi
s3 "${retention[@]}" "$locked/object-$blocked?retention="
check_retention "$blocked"
echo 'PASS s3.retention-admission.cross-bucket-put'

#!/usr/bin/env bash
# Reproduce the Linux minor-fault cost from rustfs/rustfs#10059.
set -euo pipefail

usage='Usage: warm_range_purge.sh RUSTFS_IMAGE [--assert-fault-reduction]'
if [[ ${1:-} == --help ]]; then
  echo "$usage"
  exit 0
fi
image=${1:-}
assert_reduction=${2:-}
if [[ -z "$image" || "$image" == -* || $# -gt 2 || ( -n "$assert_reduction" && "$assert_reduction" != --assert-fault-reduction ) ]]; then
  echo "$usage" >&2
  exit 2
fi
for command in docker curl; do
  command -v "$command" >/dev/null || { echo "Missing dependency: $command" >&2; exit 2; }
done
if [[ $(curl --help all) != *--aws-sigv4* ]]; then
  echo 'curl must support AWS SigV4' >&2
  exit 2
fi

if ! image_id=$(docker image inspect --format '{{.Id}}' "$image" 2>/dev/null); then
  docker image pull "$image" >&2
  image_id=$(docker image inspect --format '{{.Id}}' "$image")
fi
image_environment=$(docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$image_id")
if grep -q '^MIMALLOC_PURGE_DELAY=' <<<"$image_environment"; then
  echo 'The image must leave MIMALLOC_PURGE_DELAY unset to test the allocator default' >&2
  exit 2
fi

scratch=$(mktemp -d)
container=
cleanup() {
  if [[ -n "$container" ]]; then docker rm -fv "$container" >/dev/null; fi
  rm -rf -- "$scratch"
}
trap cleanup EXIT

curl_options=(--noproxy '*' --http1.1 --silent --show-error --fail --max-time 30)
auth=(--aws-sigv4 aws:amz:us-east-1:s3 --user rangefixture:rangefixturelocalonly \
  -H 'x-amz-content-sha256: UNSIGNED-PAYLOAD')
s3() { curl "${curl_options[@]}" "${auth[@]}" "$@"; }

snapshot() {
  docker exec -i "$container" sh -se <<'SH'
test "$(cat /proc/1/comm)" = rustfs || { echo 'RustFS must run as PID 1' >&2; exit 1; }
test -f /sys/fs/cgroup/cgroup.controllers || { echo 'cgroup v2 is required' >&2; exit 1; }
awk '
  FILENAME == "/proc/1/stat" { faults = $10; started = $22 }
  FILENAME ~ /\/io\.stat$/ {
    for (i = 2; i <= NF; i++) {
      split($i, field, "=")
      if (field[1] == "rbytes") read_bytes += field[2]
    }
  }
  NF == 2 { counters[$1] = $2 }
  END {
    if (!("system_usec" in counters && "user_usec" in counters && "nr_throttled" in counters &&
          "anon" in counters && "oom_kill" in counters && started != "")) exit 1
    printf "%.0f %.0f %.0f %.0f %.0f %.0f %.0f %.0f\n", started, faults,
      counters["system_usec"], counters["user_usec"], counters["nr_throttled"],
      read_bytes, counters["anon"], counters["oom_kill"]
  }
' /proc/1/stat /sys/fs/cgroup/cpu.stat /sys/fs/cgroup/io.stat /sys/fs/cgroup/memory.stat /sys/fs/cgroup/memory.events
SH
}

mib=1048576
object_size=$((128 * mib))
range_size=$((4 * mib))
requests=30
dd if=/dev/urandom of="$scratch/fixture" bs="$mib" count=128 2>/dev/null
declare -a immediate_faults=() default_faults=()
warm=true

run_round() {
  local round=$1 mode=$2
  local -a env_options=() get_options=()
  if [[ "$mode" == immediate ]]; then env_options=(--env MIMALLOC_PURGE_DELAY=0); fi
  container=$(docker run --detach --cpus 2 --memory 2g --publish 127.0.0.1::9000 \
    --mount type=volume,destination=/data --env RUSTFS_VOLUMES=/data \
    --env RUSTFS_ACCESS_KEY=rangefixture --env RUSTFS_SECRET_KEY=rangefixturelocalonly \
    --env RUSTFS_CONSOLE_ENABLE=false --env RUSTFS_SCANNER_ENABLED=false \
    "${env_options[@]+"${env_options[@]}"}" "$image_id")
  local endpoint
  endpoint="http://$(docker port "$container" 9000/tcp)"
  local ready=false
  for _ in {1..60}; do
    if curl "${curl_options[@]}" --max-time 1 "$endpoint/health/ready" >/dev/null 2>&1; then
      ready=true
      break
    fi
    sleep 1
  done
  if [[ "$ready" != true ]]; then
    docker logs "$container" >&2
    echo "RustFS did not become ready in round $round" >&2
    exit 1
  fi

  local bucket="$endpoint/warm-range" object="$endpoint/warm-range/object"
  s3 -X PUT --output /dev/null "$bucket"
  s3 --max-time 180 --upload-file "$scratch/fixture" --output /dev/null "$object"

  local i start end
  for ((i = 0; i < requests; i++)); do
    start=$((i * range_size))
    end=$((start + range_size - 1))
    if ((i > 0)); then get_options+=(--next); fi
    get_options+=("${curl_options[@]}" "${auth[@]}" --range "$start-$end"
      --dump-header "$scratch/$i.headers" --output "$scratch/$i.body"
      --write-out '%{http_version} %{http_code} %{size_download} %{num_connects} %{time_starttransfer} %{time_total}\n'
      "$object")
  done

  local before after
  # A full GET can use a different read path. Warm exactly the ranges we measure.
  curl --fail-early "${get_options[@]}" >/dev/null
  before=$(snapshot)
  curl --fail-early "${get_options[@]}" >"$scratch/requests"
  after=$(snapshot)

  if ! awk -v bytes="$range_size" -v expected="$requests" '
    $1 != "1.1" || $2 != "206" || $3 != bytes || $4 != (NR == 1 ? 1 : 0) { bad = 1 }
    END { exit (bad || NR != expected) }
  ' "$scratch/requests"; then
    echo "Round $round must return $requests complete HTTP/1.1 206 responses on one connection" >&2
    cat "$scratch/requests" >&2
    exit 1
  fi
  for ((i = 0; i < requests; i++)); do
    start=$((i * range_size))
    end=$((start + range_size - 1))
    if ! awk -v expected_range="$start-$end/$object_size" -v bytes="$range_size" '
      { sub(/\r$/, "") }
      tolower($1) == "content-range:" { range_count++; if (NF != 3 || $2 != "bytes" || $3 != expected_range) bad = 1 }
      tolower($1) == "content-length:" { length_count++; if (NF != 2 || $2 != bytes) bad = 1 }
      END { exit (bad || range_count != 1 || length_count != 1) }
    ' "$scratch/$i.headers" ||
      ! dd if="$scratch/fixture" bs="$mib" skip="$((i * 4))" count=4 2>/dev/null | cmp -s - "$scratch/$i.body"; then
      echo "Round $round: incorrect headers or payload for bytes=$start-$end" >&2
      exit 1
    fi
  done

  local pid_start faults sys user throttled reads anon oom
  local pid_end end_faults end_sys end_user end_throttled end_reads end_anon end_oom
  read -r pid_start faults sys user throttled reads anon oom <<<"$before"
  read -r pid_end end_faults end_sys end_user end_throttled end_reads end_anon end_oom <<<"$after"
  if ((pid_start != pid_end || end_oom != oom || end_faults < faults || end_reads < reads ||
       end_sys < sys || end_user < user || end_throttled < throttled)); then
    echo "Round $round: process or sample counters changed unexpectedly" >&2
    exit 1
  fi
  if ((end_reads != reads)); then warm=false; fi
  local measured_faults=$((end_faults - faults)) ttfb_p50
  ttfb_p50=$(awk '{print $5}' "$scratch/requests" | LC_ALL=C sort -n | awk -v midpoint="$((requests / 2))" '
    NR == midpoint { lower = $1 }
    NR == midpoint + 1 { printf "%.3f", 500 * (lower + $1) }
  ')
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$round" "$mode" "$measured_faults" \
    "$((end_sys - sys))" "$((end_user - user))" "$((end_throttled - throttled))" \
    "$((end_reads - reads))" "$anon" "$end_anon" "$ttfb_p50"
  if [[ "$mode" == immediate ]]; then
    immediate_faults+=("$measured_faults")
  else
    default_faults+=("$measured_faults")
  fi
  docker rm -fv "$container" >/dev/null
  container=
}

printf 'image\t%s\n' "$image_id"
printf 'round\tmode\tminor_faults\tkernel_us\tuser_us\tthrottled_periods\tread_bytes\tanon_before\tanon_after\tp50_ttfb_ms\n'
run_round A1 immediate
run_round B1 default
run_round B2 default
run_round A2 immediate

echo 'PASS s3.warm-range-purge: exact 206 responses and HTTP/1.1 connection reuse'
if [[ "$warm" != true ]] || ((immediate_faults[0] < requests * 128 || immediate_faults[1] < requests * 128)); then
  echo 'INCONCLUSIVE allocator comparison: physical reads or fewer than 128 minor faults per request in a control round'
elif ((2 * default_faults[0] <= immediate_faults[0] && 2 * default_faults[0] <= immediate_faults[1] &&
       2 * default_faults[1] <= immediate_faults[0] && 2 * default_faults[1] <= immediate_faults[1])); then
  echo 'PASS allocator comparison: both image-default rounds cut minor faults by at least half'
  exit 0
elif [[ -n "$assert_reduction" ]]; then
  echo 'FAIL allocator comparison: the image default did not halve minor faults in both rounds' >&2
else
  echo 'The image-default rounds did not both halve minor faults'
fi
[[ -z "$assert_reduction" ]]

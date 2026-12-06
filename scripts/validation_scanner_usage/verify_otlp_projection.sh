#!/usr/bin/env bash
set -Eeuo pipefail

if [[ $# != 3 && $# != 4 ]]; then
  printf 'Usage: %s ADMIN_BEFORE_JSON COLLECTOR_METRICS ADMIN_AFTER_JSON [UNMEASURED_BUCKET]\n' "${0##*/}" >&2
  exit 2
fi

snapshot() {
  jq -ceS '
    select(.last_update != null and .usage_snapshot_complete == false
      and .usage_snapshot_converged == false and .usage_snapshot_admin_projection == true
      and .usage_snapshot_pending_bucket_count > 0
      and .buckets_count > 0 and .buckets_count == (.buckets_usage | length))
    | {last_update, scanner_cycle, scanner_epoch, buckets_count, objects_total_count, buckets_usage}
  ' "$1"
}

if ! before="$(snapshot "$1")" || ! after="$(snapshot "$3")" || [[ "$before" != "$after" ]]; then
  printf 'USAGE-18 OTLP requires the same published nonconverged admin projection before and after the scrape.\n' >&2
  exit 2
fi

expected="$(jq -er --arg unmeasured "${4-}" '
  if $unmeasured == "" then
    [
      ["rustfs_cluster_objects_total", "-", .objects_total_count],
      ["rustfs_cluster_buckets_total", "-", .buckets_count],
      ["rustfs_cluster_usage_objects_snapshot_converged", "-", 0],
      (.buckets_usage | to_entries[] | .key as $bucket |
        ["rustfs_bucket_usage_objects_total", $bucket, .value.objects_count],
        ["rustfs_bucket_usage_usage_bytes", $bucket, .value.size],
        ["rustfs_cluster_usage_buckets_versions_count", $bucket, .value.versions_count],
        ["rustfs_cluster_usage_buckets_delete_markers_count", $bucket, .value.delete_markers_count])
    ]
  else
    if (.buckets_usage | has($unmeasured)) then
      error("Unmeasured bucket already has an admin usage value")
    else
      [
        ["rustfs_bucket_usage_quota_bytes", $unmeasured, "present"],
        ["rustfs_bucket_usage_objects_total", $unmeasured, "absent"],
        ["rustfs_bucket_usage_usage_bytes", $unmeasured, "absent"],
        ["rustfs_cluster_objects_total", "-", "absent"],
        ["rustfs_cluster_buckets_total", "-", "absent"]
      ]
    end
  end |
  .[] | if .[2] == null then error("Missing scanner measurement") else @tsv end
' <<< "$after")"

printf '%s\n' "$expected" | awk '
  NR == FNR {
    split($0, fields, "\t")
    expected[fields[1] SUBSEP fields[2]] = fields[3]
    next
  }
  match($0, /^[a-zA-Z_][a-zA-Z0-9_]*(\{.*\})?[[:space:]]+/) {
    value = substr($0, RLENGTH + 1)
    split(value, sample, /[[:space:]]+/)
    match($0, /^[a-zA-Z_][a-zA-Z0-9_]*/)
    name = substr($0, 1, RLENGTH)
    bucket = "-"
    if (match($0, /[{,]bucket="[^"]*"/)) {
      bucket = substr($0, RSTART + 9, RLENGTH - 10)
    }
    key = name SUBSEP bucket
    if (key in expected) {
      seen[key]++
      actual[key] = sample[1]
    }
  }
  END {
    for (key in expected) {
      if ((expected[key] == "absent" && !seen[key]) ||
          (seen[key] == 1 && expected[key] != "absent" &&
            (expected[key] == "present" || actual[key] == expected[key]))) {
        continue
      }
      split(key, series, SUBSEP)
      printf "USAGE-18 OTLP: %s bucket=%s expected %s, saw %d sample(s) [%s]\n",
        series[1], series[2], expected[key], seen[key], actual[key] > "/dev/stderr"
      failed = 1
    }
    exit failed
  }
' - "$2"
printf 'USAGE-18 OTLP assertions passed.\n'

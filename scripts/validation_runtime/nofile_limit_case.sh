#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
# Verify startup raises the soft RLIMIT_NOFILE limit to the inherited hard limit
# and enables the fd cache on rustfs/rustfs#10576.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <RustFS Docker image>" >&2
  exit 64
fi
image=$1
command -v docker >/dev/null || { echo "Missing dependency: docker" >&2; exit 1; }
command -v curl >/dev/null || { echo "Missing dependency: curl" >&2; exit 1; }

scratch=$(mktemp -d "${TMPDIR:-/tmp}/rustfs-nofile-case.XXXXXXXX")
container=
cleanup() {
  local outcome=$?
  if [[ -n "$container" ]]; then
    docker logs "$container" > "$scratch/container.log" 2>&1 || true
    docker rm -fv "$container" >/dev/null 2>&1 || true
  fi
  if (( outcome != 0 )); then
    echo "Evidence directory: $scratch" >&2
  else
    rm -rf -- "$scratch"
  fi
  exit "$outcome"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

soft_limit=1024
hard_limit=524288
container=$(docker run --detach --publish 127.0.0.1::9000 --volume /data \
  --ulimit "nofile=$soft_limit:$hard_limit" \
  --env RUSTFS_ACCESS_KEY=nofiletest --env RUSTFS_SECRET_KEY=nofiletest-local-fixture \
  --env RUSTFS_CONSOLE_ENABLE=false --env RUSTFS_OBS_LOGGER_LEVEL=info \
  --env RUSTFS_OBS_LOG_STDOUT_ENABLED=true --env RUSTFS_OBS_USE_STDOUT=true \
  "$image")
endpoint="http://$(docker port "$container" 9000/tcp)"

ready=false
for _ in {1..90}; do
  if curl --noproxy '*' --fail --silent --max-time 2 "$endpoint/health/ready" >/dev/null; then
    ready=true
    break
  fi
  sleep 0.25
done
if [[ "$ready" != true ]]; then
  echo "RustFS candidate did not become ready with RLIMIT_NOFILE $soft_limit:$hard_limit" >&2
  exit 1
fi

limits=$(docker exec "$container" cat /proc/1/limits)
limits_line=$(printf '%s\n' "$limits" | awk '/^Max open files/ { print $4, $5; exit }')
actual_soft=${limits_line%% *}
actual_hard=${limits_line#* }
if [[ "$actual_soft" != "$hard_limit" || "$actual_hard" != "$hard_limit" ]]; then
  echo "RLIMIT_NOFILE soft limit was not raised to the hard limit: soft=${actual_soft:-missing} hard=${actual_hard:-missing} (expected $hard_limit:$hard_limit)" >&2
  exit 1
fi

log_ready=false
for _ in {1..40}; do
  docker logs "$container" > "$scratch/container.log" 2>&1 || true
  if grep -Fq '"event":"nofile_limit"' "$scratch/container.log"; then
    log_ready=true
    break
  fi
  sleep 0.25
done
if [[ "$log_ready" != true ]]; then
  echo "Missing nofile_limit startup log event" >&2
  exit 1
fi

for expected in '"result":"raised"' '"soft_before":"1024"' '"soft_after":"524288"' '"hard":"524288"'; do
  if ! grep -Fq "$expected" "$scratch/container.log"; then
    echo "nofile_limit startup log is missing $expected" >&2
    exit 1
  fi
done
if grep -Fq 'fd cache disabled' "$scratch/container.log"; then
  echo "fd cache was disabled despite the raised RLIMIT_NOFILE soft limit" >&2
  exit 1
fi

printf 'PASS runtime.nofile-soft-limit-raise (soft=%s hard=%s)\n' "$actual_soft" "$actual_hard"

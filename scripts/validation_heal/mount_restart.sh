#!/usr/bin/env bash
# Exercise mount-protected restart and recovery for rustfs/rustfs#10047.
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "Usage: $0 <locally available RustFS image> [unmounted|missing]" >&2
  exit 2
fi

case "${2:-unmounted}" in
  unmounted) faults=(unmounted missing) ;;
  missing) faults=(missing unmounted) ;;
  *) echo "The optional first fault must be unmounted or missing." >&2; exit 2 ;;
esac

image=$(docker image inspect "$1" --format '{{.Id}}')
evidence=$(mktemp -d "${TMPDIR:-/tmp}/rustfs-mount-restart.XXXXXXXX")
printf '%s\n' "$image" > "$evidence/image-id"
echo "Evidence directory: $evidence"
prefix=${evidence##*/}
keeper=$prefix-keeper
node=$prefix-node
volumes=()
mount_args=()
drives=()
mount_roots=
phase=setup

save_logs() {
  docker logs "$node" > "$evidence/$phase.log" 2>&1
}

cleanup() {
  local rc=$?
  trap - EXIT
  if docker container inspect "$node" >/dev/null 2>&1; then
    save_logs || true
    docker rm -f -v "$node" >/dev/null || rc=1
  fi
  if docker container inspect "$keeper" >/dev/null 2>&1; then
    docker rm -f -v "$keeper" >/dev/null || rc=1
  fi
  if [[ ${#volumes[@]} -gt 0 ]]; then
    docker volume rm "${volumes[@]}" >/dev/null || rc=1
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() {
  echo "FAIL storage.mount-restart ($phase): $*" >&2
  exit 1
}

for disk in 1 2 3 4; do
  volume=$prefix-drive$disk
  root=/drives/disk$disk
  docker volume create --driver local --opt type=tmpfs --opt device=tmpfs \
    --opt o=size=1g,mode=1777 "$volume" >/dev/null
  volumes+=("$volume")
  mount_args+=(--mount "type=volume,source=$volume,target=$root")
  drives+=("$root/store")
  mount_roots="${mount_roots:+$mount_roots:}$root"
done

# Keep the tmpfs instances alive when a service container is removed.
docker run --detach --pull never --name "$keeper" --user 0 \
  "${mount_args[@]}" --entrypoint /bin/sh "$image" -c 'exec sleep 86400' >/dev/null

start_node() {
  phase=$1
  local mount_count=8 expect_fourth=true
  case "$phase" in
    unmounted | missing)
      mount_count=6
      expect_fourth=false
      ;;
  esac
  docker run --detach --pull never --name "$node" --user 0 \
    --publish 127.0.0.1::9000 \
    -e RUSTFS_ACCESS_KEY=mount-test-user -e RUSTFS_SECRET_KEY=mount-test-secret \
    -e RUSTFS_CONSOLE_ENABLE=false -e RUSTFS_UNSAFE_BYPASS_DISK_CHECK=true \
    -e RUSTFS_OBS_LOGGER_LEVEL=info \
    -e "RUSTFS_HEAL_REPLACEMENT_MOUNT_ROOTS=$mount_roots" \
    "${mount_args[@]:0:mount_count}" --entrypoint /bin/sh "$image" -ec '
      phase=$1
      shift
      for drive do
        if [ "$phase" != missing ] || [ "$drive" != /drives/disk4/store ]; then
          mkdir -p "$drive"
        fi
      done
      exec rustfs --address :9000 "$@"
    ' mount-restart "$phase" "${drives[@]}" >/dev/null

  endpoint="http://$(docker port "$node" 9000/tcp)"
  local deadline=$((SECONDS + 60))
  until curl --noproxy '*' --fail --silent --max-time 2 "$endpoint/health/ready" > "$evidence/$phase.ready"; do
    [[ $(docker inspect --format '{{.State.Running}}' "$node") == true ]] || fail "RustFS exited during startup"
    ((SECONDS < deadline)) || fail "RustFS did not reach /health/ready"
    sleep 1
  done

  docker exec "$node" cat /proc/self/mountinfo > "$evidence/$phase.mountinfo"
  awk -v fourth="$expect_fourth" '
    $5 ~ /^\/drives\/disk[1-4]$/ {
      if (seen[$3]++) duplicates=1
      mounts[$5]=1
    }
    END {
      exit (duplicates || !mounts["/drives/disk1"] || !mounts["/drives/disk2"] ||
            !mounts["/drives/disk3"] || (fourth == "true") != ("/drives/disk4" in mounts))
    }
  ' "$evidence/$phase.mountinfo" || fail "unexpected drive mounts"
}

stop_node() {
  docker stop --time 10 "$node" >/dev/null
  save_logs
  docker rm -v "$node" >/dev/null
}

s3() {
  curl --noproxy '*' --fail --silent --show-error --max-time 10 \
    --aws-sigv4 'aws:amz:us-east-1:s3' --user 'mount-test-user:mount-test-secret' "$@"
}

get_object() {
  local key=$1
  s3 "$endpoint/mount-restart/$key" > "$evidence/$phase.$key.got"
  cmp "$evidence/$key.expected" "$evidence/$phase.$key.got" || fail "$key changed"
}

check_quorum() {
  local expected_slots=$1
  jq -e --argjson slots "$expected_slots" '
    .ready and (.details.storage |
      .readQuorum and .writeQuorum and
      ([ (.missingDrives + .unavailableDrives)[] | [.poolIndex, .setIndex, .diskIndex] ] == $slots))
  ' "$evidence/$phase.ready" >/dev/null || fail "unexpected startup quorum or offline slots"
}

printf 'object acknowledged before the restart\n' > "$evidence/before.expected"
printf 'object acknowledged with a drive offline\n' > "$evidence/degraded.expected"

start_node healthy
check_quorum '[]'
docker exec "$node" sh -ec 'for path do test -s "$path/.rustfs.sys/format.json"; done' sh "${drives[@]}"
docker exec "$node" cat "${drives[3]}/.rustfs.sys/format.json" > "$evidence/drive4.format"
s3 -X PUT "$endpoint/mount-restart"
s3 --upload-file "$evidence/before.expected" "$endpoint/mount-restart/before"
get_object before
stop_node

for fault in "${faults[@]}"; do
  start_node "$fault"
  get_object before
  s3 --upload-file "$evidence/degraded.expected" "$endpoint/mount-restart/degraded"
  get_object degraded
  case "$fault" in
    unmounted)
      docker exec "$node" ls -A "${drives[3]}" > "$evidence/unmounted.directory"
      [[ ! -s "$evidence/unmounted.directory" ]] || fail "RustFS wrote to the unmounted fallback"
      ;;
    missing)
      docker exec "$node" test ! -e /drives/disk4 || fail "RustFS created a missing drive path"
      ;;
  esac
  check_quorum '[[0,0,3]]'
  stop_node
done

start_node restored
check_quorum '[]'
docker exec "$node" cat "${drives[3]}/.rustfs.sys/format.json" > "$evidence/drive4.restored-format"
cmp "$evidence/drive4.format" "$evidence/drive4.restored-format" || fail "restored drive format changed"
get_object before
get_object degraded
echo "PASS storage.mount-restart"

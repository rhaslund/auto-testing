#!/usr/bin/env bash
# Run the E05 offline-PUT admission and recovery tests in a Linux container.
set -euo pipefail

if [[ $# != 2 ]]; then
  echo "Usage: $0 <clean RustFS checkout> <locally available Rust builder image>" >&2
  exit 2
fi

source=$(cd "$1" && pwd -P)
builder=$2
revision=$(git -C "$source" rev-parse --verify HEAD)
if [[ -n $(git -C "$source" status --porcelain) ]]; then
  echo "The RustFS checkout must be clean to bind the evidence to $revision." >&2
  exit 2
fi
builder_id=$(docker image inspect "$builder" --format '{{.Id}}')
evidence=$(mktemp -d "${TMPDIR:-/tmp}/mrf-put-admission.XXXXXXXX")
printf '%s\n' "$revision" > "$evidence/source-revision"
printf '%s\n' "$builder_id" > "$evidence/builder-image"
echo "Evidence directory: $evidence"

mounts=(
  --mount "type=bind,source=$source,target=/workspace,readonly"
  --mount "type=bind,source=$evidence,target=/evidence"
)
if [[ -n ${VALIDATION_HEAL_CARGO_CACHE:-} ]]; then
  mounts+=(--mount "type=volume,source=$VALIDATION_HEAL_CARGO_CACHE,target=/usr/local/cargo")
fi
if [[ -n ${VALIDATION_HEAL_TARGET_CACHE:-} ]]; then
  mounts+=(--mount "type=volume,source=$VALIDATION_HEAL_TARGET_CACHE,target=/build-target")
fi

docker run --rm --pull never -i "${mounts[@]}" -w /workspace \
  -e CARGO_TARGET_DIR=/build-target -e CARGO_PROFILE_TEST_DEBUG=0 -e RUST_MIN_STACK=8388608 \
  "$builder_id" bash -s <<'BASH'
set -euo pipefail
rustc --version > /evidence/rustc
run_exact() {
  local test_name=$1
  shift
  local log="/evidence/${test_name##*::}.log"
  cargo test --locked "$@" "$test_name" -- --exact --nocapture 2>&1 | tee "$log"
  if ! grep -Fxq "test $test_name ... ok" "$log"; then
    echo "Expected the exact test $test_name to run and pass." >&2
    exit 1
  fi
}

for test_name in degraded_put_releases_same_key_while_repair_admission_is_stalled \
    partial_write_ec12_4_ack_rejoin_repairs_versions_and_delete_marker \
    partial_write_sigkill_replay_rearms_and_repairs; do
  run_exact "$test_name" -p rustfs-heal --test mrf_partial_write_test
done

run_exact heal_channel::tests::best_effort_heal_queue_bounds_work_even_after_cancellation -p rustfs-heal-contracts --lib
run_exact heal::channel::tests::best_effort_processor_admits_cleanup_and_replies_to_fallback -p rustfs-heal --lib
BASH

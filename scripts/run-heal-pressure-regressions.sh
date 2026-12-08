#!/usr/bin/env bash
# Run deterministic native regressions for the heal pressure cases on a RustFS source checkout.
set -euo pipefail

if [[ $# != 3 || ! "$2" =~ ^[0-9a-f]{40}$ ]]; then
    echo "Usage: $0 RUSTFS_CHECKOUT CANDIDATE_SHA {quorum-cooldown|raw-discovery-admission}" >&2
    exit 2
fi

cd -- "$1"
if [[ "$(git rev-parse HEAD)" != "$2" || -n "$(git status --porcelain)" ]]; then
    echo "Use a clean RustFS checkout at the exact candidate commit." >&2
    exit 2
fi
export RUST_MIN_STACK=33554432

run_case() {
    local summary
    summary="$(mktemp)"
    if ! cargo test --locked -p "$1" --lib "$2" -- --exact | tee "$summary" ||
        ! grep -Fxq "test $2 ... ok" "$summary"; then
        rm -f -- "$summary"
        return 1
    fi
    rm -f -- "$summary"
}

case "$3" in
    quorum-cooldown)
        run_case rustfs-heal heal::manager::scheduler::heal_quorum_cooldown_preserves_healthy_sets_and_expires
        run_case rustfs-heal heal::manager::tests::heal_quorum_cooldown_dispatches_healthy_work_and_resumes_failed_set
        run_case rustfs-heal heal::mrf_queue::partial_write::tests::partial_write_retention_preserves_batch_capacity_for_healthy_sets
        run_case rustfs-heal heal::mrf_queue::partial_write::tests::partial_write_retention_retries_rotate_past_a_failing_prefix
        ;;
    raw-discovery-admission)
        run_case rustfs-ecstore disk::disk_store::tests::raw_delete_recovery_page_obeys_background_disk_admission
        ;;
    *)
        echo "Unknown heal pressure case: $3" >&2
        exit 2
        ;;
esac

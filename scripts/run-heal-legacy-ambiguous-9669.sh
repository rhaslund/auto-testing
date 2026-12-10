#!/usr/bin/env bash
# Run deterministic native RustFS regressions for rustfs/rustfs#9669 on a RustFS source checkout.
set -euo pipefail

usage() {
  echo "Usage: $0 [RUSTFS_CHECKOUT [CANDIDATE_SHA]]" >&2
  exit 2
}

repo="${1:-${RUSTFS_REPO:-}}"
if [[ -z "$repo" ]]; then
  default_repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../rustfs" 2>/dev/null && pwd -P || true)"
  if [[ -n "$default_repo" && -d "$default_repo/.git" ]]; then
    repo="$default_repo"
  else
    usage
  fi
fi

if [[ $# -gt 2 ]]; then
  usage
fi

expected_sha="${2:-}"
if [[ -n "$expected_sha" && ! "$expected_sha" =~ ^[0-9a-f]{40}$ ]]; then
  usage
fi

cd -- "$repo"
if [[ -n "$expected_sha" ]]; then
  if [[ "$(git rev-parse HEAD)" != "$expected_sha" || -n "$(git status --porcelain)" ]]; then
    echo "Use a clean RustFS checkout at the exact candidate commit $expected_sha." >&2
    exit 2
  fi
fi

export RUST_MIN_STACK=33554432

run_exact() {
  local pkg="$1" target_kind="$2" target_name="$3" test_name="$4"
  local summary
  summary="$(mktemp)"
  local -a cmd=(cargo test --locked -p "$pkg")
  case "$target_kind" in
    lib)
      cmd+=(--lib)
      ;;
    test)
      cmd+=(--test "$target_name")
      ;;
    *)
      echo "Unsupported cargo test target kind: $target_kind" >&2
      rm -f -- "$summary"
      return 2
      ;;
  esac
  cmd+=("$test_name" -- --exact --nocapture)

  echo "[9669-native] Running: ${cmd[*]}"
  if ! "${cmd[@]}" 2>&1 | tee "$summary" ||
     ! grep -Fxq "running 1 test" "$summary" ||
     ! grep -Fxq "test $test_name ... ok" "$summary" ||
     ! grep -Eq '^test result: ok\. 1 passed; 0 failed; 0 ignored;' "$summary"; then
    rm -f -- "$summary"
    return 1
  fi
  rm -f -- "$summary"
}

# 1. End-to-end 12-drive EC:4 MRF parking, keyed storage log + 15-min suppression,
#    backup/TxA receipt preservation, and recheck convergence (#9669).
run_exact rustfs-heal test mrf_partial_write_test \
  issue_9669_finished_delete_and_separate_legacy_backup_parks_mrf_and_emits_keyed_storage_event

# 2. Task-level and storage-adapter keyed heal_storage_repair_op logging + suppression.
run_exact rustfs-heal lib "" \
  heal::task::tests::legacy_ambiguity_logging::legacy_ambiguity_execution_logs_once_but_each_new_task_remains_failed
run_exact rustfs-heal lib "" \
  heal::storage::tests::legacy_ambiguity_storage_adapter_suppresses_repeated_errors_without_erasing_them
run_exact rustfs-heal lib "" \
  heal::storage::tests::legacy_ambiguity_receipt_adapter_logs_ordinary_and_dry_run_object_heals

# 3. Durable MRF partial-write parking, risk-acceptance rejection, and replay recheck.
run_exact rustfs-heal lib "" \
  heal::mrf_queue::partial_write::tests::delete_legacy_ambiguous_stops_dispatch_and_rechecks_the_same_responsibility_on_replay

# 4. Exact delete-recovery runtime backoff & non-blocking isolation for legacy ambiguity.
run_exact rustfs-ecstore lib "" \
  store::delete_recovery_runtime::tests::delete_recovery_legacy_ambiguous_backs_off_without_delaying_other_keys_and_preserves_evidence
run_exact rustfs-ecstore lib "" \
  store::delete_recovery_runtime::tests::delete_recovery_blocked_legacy_key_backs_off_without_delaying_other_keys

# 5. Log-analyzer rule match for scheduler blocked_delete_legacy_ambiguous events.
run_exact rustfs-log-analyzer lib "" \
  rules::seed::tests::heal_scheduler_states_match_their_failure_rules

echo "PASS: all #9669 native RustFS regressions passed."

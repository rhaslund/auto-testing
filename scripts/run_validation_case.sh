#!/usr/bin/env bash
set -Eeuo pipefail

if [ "$#" -ne 4 ]; then
  printf 'usage: %s CASE_ID CANDIDATE_MANIFEST TESTING_COMMIT ARTIFACTS_DIR\n' "$0" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CASE_ID="$1"
CANDIDATE_MANIFEST="$2"
TESTING_COMMIT="$3"
ARTIFACTS_DIR="$4"

case "${CASE_ID}" in
  scanner.usage-[0-9][0-9]-*)
    SUITE=scripts/validation_scanner_usage/run_case.sh; EXTRA_ARGS=() ;;
  scanner.all-in-one.*)
    SUITE=scripts/validation_scanner_all_in_one/run_case.sh; EXTRA_ARGS=() ;;
  perf.scanner-*)
    SUITE=scripts/perf_gate/run_case.sh; EXTRA_ARGS=() ;;
  pool.*)
    SUITE=scripts/validation_pool/run_case.sh; EXTRA_ARGS=() ;;
  bucket-replication.*|site-replication.*)
    SUITE=scripts/validation_replication/run_case.sh; EXTRA_ARGS=() ;;
  s3.basic-object-round-trip)
    SUITE=rustfs-s3-compat-test.sh; EXTRA_ARGS=() ;;
  s3.compatibility.*)
    SUITE=rustfs-s3-compat-test.sh; EXTRA_ARGS=() ;;
  source-procedure.security.*)
    SUITE=rustfs-security-test.sh; EXTRA_ARGS=() ;;
  source-procedure.tier.*)
    SUITE=rustfs-tier-test.sh; EXTRA_ARGS=(--topology single-single) ;;
  source-procedure.storage.*)
    SUITE=rustfs-storage-test.sh; EXTRA_ARGS=() ;;
  source-procedure.kms.*)
    SUITE=rustfs-kms-test.sh; EXTRA_ARGS=() ;;
  source-procedure.table.*)
    SUITE=rustfs-table-test.sh; EXTRA_ARGS=() ;;
  source-procedure.upgrade.*)
    SUITE=rustfs-upgrade-test.sh; EXTRA_ARGS=(--topology single-multi --backends local) ;;
  scanner.usage-convergence|scanner.status-readiness|ilm.*)
    SUITE=rustfs-storage-test.sh; EXTRA_ARGS=() ;;
  kms.sse-kms-round-trip)
    SUITE=rustfs-kms-test.sh; EXTRA_ARGS=() ;;
  tiering.transition-and-restore|events.delivery|audit.request-correlation)
    SUITE=rustfs-tier-test.sh; EXTRA_ARGS=(--topology single-single) ;;
  iam.policy-enforcement)
    SUITE=rustfs-security-test.sh; EXTRA_ARGS=() ;;
  oidc.login-and-session)
    SUITE=scripts/validation_oidc/run_case.sh; EXTRA_ARGS=() ;;
  heal.lock-timeout-and-caller-abort|heal.outcome-counters-and-error-truth|heal.checkpoint-and-mrf-corruption|heal.bucket-incarnation-recreation|heal.admin-healthy-noop|heal.admin-invalid-request|heal.admin-authorization|heal.admin-nolock-safety|heal.race-unversioned-overwrite|heal.race-versioned-put|heal.race-version-delete|heal.race-markers-and-batch-delete|heal.race-multipart-complete-abort|heal.race-copy-and-metadata-update|heal.mixed-version-upgrade-rollback|heal.dedicated-host-forced-restart|heal.race-ilm-expiry-and-transition|heal.race-replication-resync|heal.with-expansion-rebalance|heal.with-rebalance-stop-resume|heal.with-decommission|heal.with-decommission-cancel-clear|heal.after-retired-pool-removal|heal.ec84-multi-set-restart|heal.slow-io-and-eio|heal.kms-and-tier-outage|heal.long-soak|heal.admin-token-cross-node-status|heal.admin-dry-run|heal.missing-part-file|heal.data-shard-bitrot|heal.parity-shard-bitrot|heal.truncated-and-zeroed-shard|heal.completed-multipart-object|heal.range-head-and-conditions|heal.manual-normal-attribution|heal.manual-deep-attribution|heal.historical-versions|heal.repeat-idempotency|heal.versioning-suspended-null|heal.below-read-quorum|heal.missing-or-corrupt-xlmeta|heal.object-metadata-and-tags|heal.multiple-shard-loss|heal.special-keys-and-pagination|heal.object-size-boundaries|heal.node-outage-rejoin|heal.object-lock-retention|heal.metadata-payload-mismatch|heal.read-repair-attribution|heal.disk-readonly-and-permission|heal.scanner-cold-object-repair|heal.delete-marker-semantics|heal.status-partial-disabled-unknown|heal.incremental-cursor-and-truncation|heal.admin-stop-and-stale-token|heal.cancelled-task-restart|heal.admin-overlap-and-force-start|heal.root-graceful-coordinator-restart|heal.below-write-quorum|heal.read-quorum-boundary|heal.stale-version-rejoin|heal.disk-loss-and-repair|heal.disk-replacement-formatted|heal.full-cluster-restart|heal.replacement-auto-rebuild|heal.target-graceful-restart|heal.target-process-crash|heal.mrf-offline-write-replay|heal.disk-replacement-unformatted|heal.performance-abba|heal.admin-scope-isolation|heal.bucket-metadata-integrity|heal.foreign-format-and-unknown-schema|heal.encrypted-objects|heal.coordinator-process-crash|heal.disk-and-node-flapping|heal.enospc-inodes-and-quota|heal.network-partition-and-lock-quorum|heal.multi-pool-target-isolation|heal.conflicting-subquorum-authority|heal.dangling-and-orphan-safety|heal.admin-option-contract|heal.queue-pressure-and-admission)
    SUITE=scripts/validation_heal/run_case.sh; EXTRA_ARGS=() ;;
  *)
    printf 'validation executor is not migrated: %s\n' "${CASE_ID}" >&2
    exit 2 ;;
esac

if [[ "${CASE_ID}" == pool.* || "${CASE_ID}" == bucket-replication.* || "${CASE_ID}" == site-replication.* || "${CASE_ID}" == scanner.usage-[0-9][0-9]-* || "${CASE_ID}" == scanner.all-in-one.* || "${CASE_ID}" == perf.scanner-* || "${CASE_ID}" == ilm.* || "${CASE_ID}" == s3.compatibility.* || "${CASE_ID}" == source-procedure.* ]]; then
  python3 -B -c 'import json,sys; catalog=json.load(open(sys.argv[1])); valid={case["id"] for module in catalog["modules"]+catalog.get("local_modules",[]) for case in module["cases"]}; sys.exit(0 if sys.argv[2] in valid else 2)' \
    "${SCRIPT_DIR}/validation-cases.json" "${CASE_ID}" || {
      printf 'unknown canonical validation case: %s\n' "${CASE_ID}" >&2
      exit 2
    }
fi

if [ "${SUITE}" = rustfs-tier-test.sh ]; then
  EXTRA_ARGS+=(--log-file "${ARTIFACTS_DIR}/logs/${CASE_ID}.log")
fi

[ -f "${CANDIDATE_MANIFEST}" ] || { printf 'candidate manifest missing\n' >&2; exit 2; }
[[ "${TESTING_COMMIT}" =~ ^[0-9a-f]{40}$ ]] || { printf 'invalid testing commit\n' >&2; exit 2; }
[ "${TESTING_COMMIT}" = "$(git -C "${SCRIPT_DIR}" rev-parse HEAD)" ] || {
  printf 'testing commit does not match checkout\n' >&2; exit 2;
}
[ ! -e "${ARTIFACTS_DIR}" ] || { printf 'artifacts directory already exists\n' >&2; exit 2; }

mkdir -p -- "${ARTIFACTS_DIR}"
case_dir="${ARTIFACTS_DIR}/${CASE_ID}"
suite_rc=0
bash "${SCRIPT_DIR}/${SUITE}" --validation-case "${CASE_ID}" "${EXTRA_ARGS[@]}" \
  --candidate-manifest "${CANDIDATE_MANIFEST}" \
  --testing-commit "${TESTING_COMMIT}" \
  --validation-artifacts-dir "${case_dir}" -y \
  || suite_rc=$?

report_rc=0
python3 "${SCRIPT_DIR}/scripts/validation_report.py" \
  --catalog "${SCRIPT_DIR}/validation-cases.json" \
  --results-dir "${case_dir}/cases" \
  --output "${ARTIFACTS_DIR}/report.md" \
  --gate-case "${CASE_ID}" || report_rc=$?

if [ "${suite_rc}" -ne 0 ]; then exit "${suite_rc}"; fi
exit "${report_rc}"

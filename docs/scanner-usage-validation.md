# Scanner usage regression suite

This suite registers the twenty USAGE acceptance contracts from backlog issue #3178, the local-drive retirement regression from rustfs/rustfs#9469, the Helm checkpoint restore regression from rustfs/rustfs#9672, the remote-progress local-epoch regression, the local checkpoint retry-bucket recovery regression from rustfs/rustfs#9934, and the usage-state reset recovery regression from rustfs/rustfs#10611. Native assertions require an executable candidate binding. USAGE-22 runs in its own Kubernetes namespace.

The public S3 probes run against **explicitly configured endpoints**. They leave the deployment, scanner settings, nodes, VM locks and system metadata alone, except that USAGE-25 invokes the supported `POST /rustfs/admin/v3/scanner/usage-state/reset` full-rebuild reset explicitly. They create random `usage-<run-id>-*` buckets and delete only buckets that this invocation successfully created. `owned-buckets.json`
retains the exact names and create intents if cleanup fails. A separate
`acknowledged-requests.jsonl` appends each acknowledged PUT and DELETE without
rewriting previous requests. An unacknowledged create remains in `unconfirmed_creates` and forces
`cleanup_status=FAIL`, even when the create may have committed remotely.
Ownership is unconfirmed, so the runner does not delete that bucket
automatically; the environment owner must inspect
the retained request and deployment before any scoped manual recovery.

The existing `scanner.usage-convergence` 20-object smoke test is unchanged.
The new cases are a `local_modules` extension in `validation-cases.json`; the
158-case upstream source snapshot and its hash retain their original meaning.
They are available through explicit case/module selection and the canonical
runner, but do not enter a scheduled fleet rotation without endpoint admission.

## Run the public API cases

Requirements: Python 3.10+, AWS CLI, `rc` for the shared report's client
provenance, and credentials allowed to create/delete test buckets and read the
Admin data-usage API. Credentials are read from the environment and are not
written into reports. TLS verification is enabled and requests do not use an
ambient proxy. No endpoint is inferred from an old lab inventory.

The candidate manifest must contain `package_url`, `package_sha256`,
`source_sha`, and `binary_sha256`. The operator must verify that this manifest
describes the running deployment before execution. This endpoint-only runner
does not attest a remote executable's identity; that limitation is recorded in
the result provenance. Preserve the VM deployment's binary hashes, topology,
features, configuration and base/candidate identities beside this report.

```bash
export RUSTFS_ACCESS_KEY='your-test-access-key'
export RUSTFS_SECRET_KEY='your-test-secret-key'
bash rustfs-scanner-usage-test.sh \
  --endpoint http://test-node:9000 \
  --admin-endpoint http://test-node:9000 \
  --candidate-manifest /path/to/deployed-candidate.json \
  --artifacts-dir /path/to/new-usage-results \
  --cases blackbox
```

`blackbox` runs USAGE-01 and USAGE-20. These have complete public API assertions.
Object, prefix, historical version and marker accounting uses acknowledged
requests plus an independent, explicitly paginated S3 listing; payload readback
uses SHA-256. The version case counts keys with retained historical versions
even when their latest version is a delete marker. Marker-only keys are not
covered by this initial fixture. Missing counters remain unknown, and neither
pending nor observed values can pass an exact-convergence assertion.

Use `--cases USAGE-03,USAGE-05,USAGE-07,USAGE-08,USAGE-09,USAGE-11,USAGE-18`
to execute additional public probes. Supply multiple `--endpoint` and
`--admin-endpoint` options for USAGE-07. These cases also require internal
assertions; successful public probes alone leave their overall verdict
`BLOCKED`, with the successful assertions and the missing evidence listed
separately. Endpoint count is never treated as physical set/source count.

The C1 metadata adapter recognizes the existing
`GET /rustfs/admin/v3/datausageinfo` endpoint and these optional bucket fields:

- `usage_value_state`: `certified`, `carried`, or `observed`.
- `usage_certification`: null or `{epoch, cycle, certified_at}`;
  `certified_at` uses `{secs_since_epoch, nanos_since_epoch}`.
- Top-level pending, partial, observational and admin-projection flags veto a
  false convergence claim. Unknown future state values remain unknown.

Candidates without these optional fields can still run the legacy-compatible
static/version accounting probes. Metadata-specific probes return
`UNSUPPORTED`; a missing carried/observed sampling window is `BLOCKED`.
The adapter never derives a certificate from `last_update` or collection time.

Every public Admin sample records its scanner-cycle observation. An explicitly incomplete view with no bucket values, update time or scan identity can be observed while waiting for publication. It carries no cycle, leaves the last observed cycle and epoch intact, and cannot satisfy convergence. Other views must include a non-negative integer `scanner_cycle`, and any supplied `scanner_epoch` must be a non-negative integer. Cycle regression, epoch changes and malformed identities fail immediately. An unpublished view that persists past the existing convergence deadline also fails the probe.

Default request timeout is 30 seconds, convergence timeout 600 seconds, and
poll interval 5 seconds. `--objects` defaults to 32 and is bounded at 100000.
These are test deadlines and fixture controls, not RustFS runtime changes.
Timeout, malformed JSON, missing evidence and cleanup failure cannot pass.
An S3 service error is retained with its error code; Admin evidence includes
the observed HTTP status and request ID. AWS CLI stderr does not always expose
an HTTP status or request ID, so a `ServiceUnavailable` code is not relabelled
as a directly observed HTTP 503.

USAGE-17 is disabled unless `--load-seconds` is at least 3600. Its public probe
performs bounded sequential PUT/GET/DELETE operations and retains each command's
duration and error. That duration includes AWS CLI startup. It is **not** a
saturation benchmark or a matched A/B throughput claim; its comparison/native
assertion remains blocked without the corresponding evidence.

## Helm checkpoint restore (USAGE-22)

Run this case with Helm, kubectl, `rc`, a packaged RustFS chart and an explicitly selected disposable Kubernetes context. The chart's image must match the candidate manifest. The runner checks the SHA-256 of the running binary.

```bash
bash rustfs-scanner-usage-test.sh \
  --cases USAGE-22 --helm-chart ./rustfs-1.0.7.tgz --kube-context kind-usage \
  --candidate-manifest ./candidate.json --artifacts-dir ./usage-22-results
```

For the four-argument canonical runner, select `scanner.usage-22-helm-checkpoint-restore` and export `RUSTFS_USAGE_HELM_CHART` and `RUSTFS_USAGE_KUBE_CONTEXT`.

The case starts the standalone chart's pod spec in a new namespace. An init container seeds its data volume with a 2,085,052-byte paged checkpoint and one 16-byte object. The checkpoint describes 4,096 old entries and the disk has no published usage snapshot. The RustFS process runs as non-root with a read-only root and the chart's own temporary mounts. The case passes when the Admin API publishes a complete, converged snapshot with exactly one object and 16 bytes at both bucket and cluster level. The runner deletes the test namespace on exit.

The [seed archive](../testdata/scanner-usage/paged-checkpoint-1.0.7.tgz) was written by RustFS 1.0.7. To rebuild it, append the [fixture generator](../testdata/scanner-usage/generate_checkpoint.rs) to `crates/scanner/src/scanner/tests/paged_checkpoint.rs` in a scratch checkout of that tag. Set `USAGE_22_OUTPUT` to a new directory and run `cargo test --locked -p rustfs-scanner --lib -- scanner::tests::paged_checkpoint::seed_helm_checkpoint_restore --exact --nocapture`. From `$USAGE_22_OUTPUT/pool0/disk0`, archive only `.rustfs.sys/format.json`, `.rustfs.sys/pool.bin`, `.rustfs.sys/pool.bin.identity`, `.rustfs.sys/buckets/bucket` and `bucket/item`. Each new fixture has its own disk and bucket identities. When replacing the archive, update its SHA-256 in `scripts/validation_scanner_usage/helm_checkpoint.py` and rerun both charts.

## Usage reset recovery (USAGE-25)

USAGE-25 combines a public reset recovery probe with a candidate-native assertion. The public probe creates and seeds its own bucket, waits for exact certified usage, then needs Admin credentials allowed to `POST /rustfs/admin/v3/scanner/usage-state/reset` with `{"mode":"full-rebuild"}`. It requires the reset response to report `status=reset`, `mode=full-rebuild`, `usage_state=bootstrap-pending`, a `leader_epoch` above the previously published scanner epoch, a `next_cycle` above the previously published cycle, and only scanner usage-state reset paths including the primary `buckets/.usage.v2.json` slot. It then waits for the scanner to publish converged usage with `scanner_epoch >= leader_epoch` and `scanner_cycle >= next_cycle`, matching the independent S3 inventory. Because the reset applies to the whole deployment's scanner usage state, schedule this public probe only on an isolated validation deployment.

The native assertion binds `USAGE-25-A02` to the exact libtest symbol `scanner::tests::scanner_usage_state_reset_supersedes_bootstrap_marker_below_a_persisted_backup` in `rustfs-scanner`. That test seeds a stale bootstrap-pending primary marker at epoch E with a persisted backup at epoch >= E, calls the full-rebuild reset, and requires a fenced epoch above the backup, a `bootstrap-pending` primary marker at that epoch, removal of the backup slot, and a clean bootstrap-pending startup load. Its `usage_assertion` evidence carries the per-epoch reset results and must declare `USAGE-25-A02` in the native manifest.

## Native capability adapter

Public APIs cannot prove a scanned frontier, a budget-stop reason, an epoch
fence, source membership, an ACK race, producer-watch coverage or quota/cache
projection isolation. Those assertions call a candidate-native runner.
No native manifest means `BLOCKED`; a missing case/test capability is
`UNSUPPORTED`. An exact test that passes without the required assertion
milestones is `INFRA_ERROR`, not PASS. A failed test is FAIL.

Provide `--native-manifest /path/to/native-manifest.json`, or set
`RUSTFS_USAGE_NATIVE_MANIFEST`. To run native tests without endpoint requests,
use `--execution native`. The resulting profile is `native-test`, not a VM run.
This adapter does not compile RustFS or modify its checkout. Obtain reviewed
test binaries from the candidate build, retaining their build provenance.

```json
{
  "schema_version": 1,
  "source_commit": "the_same_40_hex_commit_as_the_candidate_manifest",
  "cases": {
    "USAGE-13": {
      "tests": [
        {
          "binary": "/absolute/path/to/candidate-scanner-test-binary",
          "binary_sha256": "the_actual_64_hex_binary_sha256",
          "test": "scanner::tests::exact_reviewed_regression_name",
          "assertions": ["USAGE-13-A01"]
        }
      ]
    }
  }
}
```

The manifest is an explicit integration contract, **not a bundled claim that
these hooks already exist**. The suite ships no fabricated native pass fixture.
The adapter verifies the binary hash, matching candidate source identity fields, exact libtest
inventory, exactly one executed and non-ignored test, every declared assertion,
and fixture cleanup. Multiple exact tests may contribute to one case, but all
required assertion IDs must be covered. The case shares one native timeout;
inventory and individual tests cannot reset it.
Each assertion ID has exactly one complete test owner; duplicate claims across
tests are rejected instead of treating one subcondition as complete coverage.
Each exact test belongs to one case. A milestone for a different case rejects
the execution; separate case wrappers are required for shared fixture logic.
If only some native assertions have reviewed hooks, their real PASS evidence
is retained and the uncovered assertions remain UNSUPPORTED; the case cannot pass.

### Preparing and using the manifest

1. Build the reviewed native tests from the candidate's committed checkout. Retain the source SHA, clean checkout status, lockfile digest, toolchain, features and build command beside the executables. A dirty working tree is development evidence and must not be labelled as a build of its unchanged HEAD.
2. Obtain executable paths from the build's structured output, enumerate each binding with `BINARY EXACT_TEST --exact --list`, and calculate its SHA-256. Review each test's assertions against `contracts.py`; similar names or related unit tests do not establish complete coverage.
3. Write the manifest using those exact paths, hashes, source SHA and reviewed assertion IDs. Include only available bindings. The adapter compares provenance fields but cannot reconstruct or attest the compilation, so the build receipt remains part of the acceptance evidence.
4. Run `--execution native --cases all` to produce the full capability report. Keep partial PASS assertions, BLOCKED/UNSUPPORTED rows and cleanup failures in the report. This profile proves candidate-local regressions only; it does not establish S3 endpoint or distributed VM acceptance.
5. After the environment owner verifies deployment identity and admits the shared environment, run the relevant public and combined cases with that same candidate identity. Preserve the native report and VM report as separate results. Rebuild and regenerate hashes whenever the candidate source or test binaries change.

Native-only execution still requires the candidate manifest and `rc` for the shared report's client provenance. It does not require endpoints, AWS credentials or a deployment. Without a native manifest, all native-profile rows remain BLOCKED and no public fixture is created. A partial manifest never supplies missing capabilities by implication.

After the real assertions and durable fences have been checked, the native
test emits one line for each claimed assertion and one cleanup line:

```text
usage_assertion: {"case_id":"USAGE-13","assertion_id":"USAGE-13-A01","status":"PASS","evidence":{"observed_budget_reason":"objects","measured_drain_ms":30}}
usage_cleanup: {"case_id":"USAGE-13","status":"PASS"}
```

Evidence values must come from that test execution. A test name or a process
exit code does not demonstrate the broader assertion by itself. Keep native
test scopes aligned with the exact assertion texts in `contracts.py`.
If a test proves only one subcondition, do not use it to mark a broader row
complete. Missing producer, mutation or remote hooks remain visible gaps.
USAGE-13 separates the count-stop drain, remote parent limits, drain completion,
lease/epoch loss, root CAS failure, companion failure, sealed-candidate
immutability and durable-root ACK into eight assertion IDs. The example above
covers only A01; A02 through A08 still need their own reviewed tests and markers.

## Acceptance mapping

The public-probe column identifies executable probes in this repository. USAGE-01 and USAGE-20 have complete endpoint probes. USAGE-22 uses a disposable Kubernetes context. The other cases need candidate-native bindings for their native assertions. A missing binding leaves the case BLOCKED or UNSUPPORTED.

| Design case | Public probe | Additional native or controlled-fleet evidence |
| --- | --- | --- |
| USAGE-01 | Create/write/delete/empty and absent values | None for the stated public contract |
| USAGE-02 | None | Three-cycle long sweep plus unrelated remote writes and watch proof |
| USAGE-03 | Insert/overwrite/delete after a measured baseline | Already-scanned mutation boundary, mixed non-certification and ACK |
| USAGE-04 | Nested/prefix-shaped keys and final exactness | Continuous hot prefix, cold durable frontier and no prefix ACK |
| USAGE-05 | Hot writes plus three cold buckets | Actual shared budget, quantum cancellation and durable fairness |
| USAGE-06 | None | 100000-entry wide/deep directories and bounded checkpoints |
| USAGE-07 | Writes/readback/admin reads through multiple endpoints | Actual pools/sets beyond concurrency limit and all-source coverage |
| USAGE-08 | Unique absent bucket and eventual exactness | Cold cluster, no LKG, legacy primary/quota isolation |
| USAGE-09 | Carried/observed metadata sampling | Multi-round timestamps, source mixing and certificate provenance |
| USAGE-10 | None | Crash before/after EOF CAS and successor fencing |
| USAGE-11 | Same-name owned bucket recreation and exact successor | Old-incarnation carry/overlay/ACK rejection |
| USAGE-12 | None | Watch gaps, install race, expiry, restart, overflow and ABA |
| USAGE-13 | None | Lease/CAS/companion failure and budget/terminal/drain races |
| USAGE-14 | None | Lost/reordered/duplicate ACK and post-walk mutation |
| USAGE-15 | None | Movement, topology and tier-generation guardrails |
| USAGE-16 | None | Old readers/peers, independent capabilities and rollback |
| USAGE-17 | Explicit 60-minute sequential workload and exact convergence | Same-condition base/candidate metrics and workload comparison |
| USAGE-18 | Per-bucket metadata with separate collection timestamps | Metrics failures and admin/quota/cache/writer separation |
| USAGE-19 | None | Quota v1/v2 and legacy fallback decisions |
| USAGE-20 | Object/prefix collision, versions, markers and payloads | Marker-only keys remain an explicit follow-up fixture |
| USAGE-21 | None | Local wrapper identity at distributed startup, recovery after retirement and exact durable totals |
| USAGE-22 | Read the first converged usage after a large checkpoint restore | Standalone Helm pod, read-only root and a seeded data volume |
| USAGE-23 | None | Signed remote scanner progress across worker and leader local publication epochs |
| USAGE-24 | None | Requeue and converge a bucket classified as RetryBucket during local worker checkpoint recovery |

Run USAGE-23 with `--execution native --cases USAGE-23`. Bind `USAGE-23-A01` to the exact candidate scanner test `remote_scanner::stream::tests::durable_progress::durable_progress_requires_negotiation_exact_scope_mac_and_eof`. The test feeds signed receipts through the production receiver and checks that valid partial progress is accepted with and without a companion observation. It also checks that a companion observation with a different epoch than the receipt is rejected. The receiver fixture uses in-memory streams.

Run USAGE-24 with `--execution native --cases USAGE-24`. Bind `USAGE-24-A01` to the exact `rustfs-scanner` test `scanner_io::tests::checkpoint_owner::local_worker_checkpoint_retry_bucket_requeues_and_converges`. The test exercises local worker checkpoint recovery when a bucket enters `RetryBucket`, verifies that the bucket is requeued and completed across rounds with `snapshot_complete=true`, `hard_failures=0`, and `bucket_completed=true`, and emits the assertion and cleanup milestones.

Bind `USAGE-21-A01` to `scanner_io::tests::local_drive_recovery::issue_9469_recovers_retired_wrapper_before_first_object` in the candidate's `rustfs-scanner` test binary. The test replaces the retired wrapper with one that has the same persisted format identity. It requires two total attempts, reloads a completed bucket cache with three objects and 21 logical bytes, and emits the cleanup milestone after removing its temporary data.

Bind `USAGE-21-A02` to `core::sets::tests::distributed_set_retires_only_displaced_local_disk_wrappers` in the same candidate's `rustfs-ecstore` test binary. Distributed set startup must keep the registered wrappers active and retire the distinct wrapper it replaces. The test reports the active slot count and confirms cleanup of its formatted test disks.

Select this case with `--execution native --cases USAGE-21` and the candidate and native manifests described above.

USAGE-02 remains open until C5 and VM acceptance. Default-disabled quantum is
not completion. Independent prefix certification/replace/ACK is deferred.
No test in this suite promises ten-minute convergence for arbitrary data size.

### USAGE-18 OTLP projection regression

Run the candidate on a disposable single-node Docker volume, with one OpenTelemetry Collector receiving OTLP/HTTP and exporting Prometheus samples. Seed a quiet bucket and a versioning-suspended bucket with keys across several prefixes. Keep writing and deleting keys in the suspended bucket until `GET /rustfs/admin/v3/datausageinfo` returns a projected snapshot with measurements for both buckets, at least one pending bucket, and convergence false. Stop the workload once the scanner has published a complete bucket observation. Restart RustFS on the same volume with a startup delay such as `RUSTFS_SCANNER_START_DELAY_SECS=90` to clear request-path memory accounting and keep the published view stable. Collect two copies of the Admin response around a fresh Collector scrape before the next scan replaces the projection.

```bash
./rustfs-scanner-usage-test.sh --verify-otlp-projection admin-before.json collector.prom admin-after.json
```

The check compares the four original bucket and cluster gauges to the unchanged Admin snapshot. It also requires convergence 0 and the per-bucket versions and delete marker gauges. An ambiguous or changed snapshot exits with status 2.

For the unknown state, create a new bucket with no scanner measurement while the previous projected snapshot is still available. Capture the same Admin-bracketed scrape once the new bucket's quota gauge is exported and old aggregate samples have expired. Pass the new bucket name as the fourth argument. Its quota gauge must be present, its usage gauges must be absent, and the cluster object and bucket totals must be absent while the current namespace is missing a measurement.

## Reports and canonical execution

Each run writes `run-configuration.json`, `summary.json`, `report.md`, a result
under `cases/` for each selected row, and evidence under `evidence/<case-id>/`.
Each assertion has its own verdict and concrete artifact paths. Native output,
S3 acknowledgements, independent inventories, raw Admin samples, collection
times, exact commands/exit codes, cleanup and ownership journals are retained.
Every non-PASS case makes the runner exit nonzero. Reports never convert a
capability gap or a successful public subset into a complete PASS.

The canonical four-argument runner supports these IDs:

```bash
export RUSTFS_USAGE_ENDPOINT=http://test-node:9000
export RUSTFS_USAGE_ADMIN_ENDPOINT=http://test-node:9000
bash scripts/run_validation_case.sh \
  scanner.usage-01-static-accounting \
  /path/to/deployed-candidate.json \
  "$(git rev-parse HEAD)" \
  /path/to/new-canonical-artifacts
```

The existing host/shared-lock procedure must be applied by the environment
owner before using this endpoint-only adapter on a shared VM lab. The adapter
does not take ownership of deployments or other users' buckets.

Tool-only verification, with no endpoint or RustFS binary:

```bash
python3 -B -m unittest -v test_validation_scanner_usage.py
python3 -B -m unittest -v test_validation_migration.py
python3 -B scripts/validation_catalog.py check
bash test_validation_scanner_usage.sh
```

The local test doubles verify error handling and assertion gates; their PASS
results are not product or VM acceptance results.

## First-batch ILM branch coverage

The accelerated ILM harness keeps one canonical case per lifecycle behavior
and records the exact version inventory for versioned cases. The first batch
now enforces these additional boundaries:

- Configuration round-trip requires exactly the requested rules, including
  status, prefix, and expiration days. Unknown or silently rewritten rules
  fail the case.
- Invalid configuration covers negative days, invalid status, missing status,
  and duplicate rule identifiers. Each request must be rejected before any
  configuration is persisted.
- Tag filtering derives an independent due window for both the matching and
  control objects. Early deletion fails, and the control object must remain
  readable after the matching object expires.
- Versioned current expiration requires one latest delete marker and exactly
  one retained data version. Noncurrent expiration checks the exact retained
  IDs, the absence of extra markers, and the retained payload bytes.
- Newer-noncurrent retention checks all retained payloads. Delete-all-versions
  and delete-marker expiration require an empty version and marker inventory.
- Incomplete multipart expiration requires the upload to disappear, its parts
  to be inaccessible, and no visible object to remain.

Pure inventory checks live in `scripts/validation_ilm/oracles.py` and are
covered by `test_validation_ilm.py`. The live harness writes each inventory
and timing observation as evidence under the selected case directory.

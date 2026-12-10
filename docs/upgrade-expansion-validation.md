# Upgrade and expansion validation

Run **RustFS Upgrade and Expansion** in GitHub Actions with `from_version` and `to_version`. Use release tags such as `1.0.0-beta.11` or `1.0.7`. Use `nightly` for the latest successful scheduled main build, `nightly:<run>:<attempt>` for a specific attempt, or `nightly@<40-character-commit>` for an exact main build. The workflow resolves the pair and publishes it as `resolved-upgrade`. Reuse that artifact for the separate Aliyun run so both environments verify the same package bytes. The full matrix is the default.

To test a staged fix before it lands on main, set `to_version` to `validation:<run>:<attempt>` from a successful upstream validation-package build. The resolver verifies build provenance and writes the immutable package URL, package SHA-256, and exact source commit into the shared plan. Use a pinned main nightly for final upgrade acceptance.

Set the optional `case_name` input to rerun one case with the same version selectors and fixture runtime. Keep the original workflow and the focused rerun together when reporting results.

For a staged package that requires a newer Linux userspace, select `fixture_runtime: ubuntu-26.04`. The resolved plan pins the official Ubuntu amd64 image digest and uses it for both environments. Release and nightly runs use Ubuntu 24.04 and retain the corresponding Linux compatibility check.

The GitHub-hosted auto-testing job provisions independent loop-backed ext4 drives. For an Aliyun run, the existing controller provisions a separate ECS Spot machine and runs the same multi-node fixture there. Each run exercises distributed RustFS processes and independent drive filesystems on a single Linux host. Cross-machine failure domains need separate fleet coverage.

## Case coverage

| Cases | Exercise |
| --- | --- |
| `upgrade-only`, `rolling-upgrade` | Original media, full-stop upgrade, and mixed-version reads, writes and DELETE. Record protocol-version refusals during mixed operation, verify the object is still readable, and retry the deletion after every node is upgraded. |
| `hot-no-rebalance`, `hot-rebalance`, `cold-no-rebalance`, `cold-rebalance` | The four independent expansion branches, persisted boot topology, new-pool placement and historical placement or actual migration. |
| `hot-reject-and-retry` | Reject mismatched geometry, cancel maintenance, verify data and retry a valid hot expansion. |
| `fresh-target-control` | Expansion and Rebalance on the target binary with a fresh dataset. |
| `legacy-heal-hot`, `legacy-heal-cold-rebalance`, `heal-hot-rebalance`, `heal-cold` | A real write while a node is down, verified missing shards, upgrade- or expansion-side recovery and target shard evidence. |
| `scanner-hot-rebalance`, `scanner-cold` | Kill the Scanner owner after observing an active cycle, then require a new publication and readable objects. |
| `rebalance-restart`, `rebalance-concurrent-versions` | Restart the owner after observing non-zero active movement, or overwrite, remove a specific version and create a delete marker during movement. Require exact post-move inventory and contents. |
| `rebalance-multipart-fence` | Read both source-created uploads by ID and through the paginated upload listing on every node during actual movement. Require retryable fencing for UploadPart, UploadPartCopy, Complete and Abort. After movement, abort one upload and complete the other with a full readback. |
| `legacy-admin-admission` | On original disks, verify read-only requests preserve bucket identities. Complete the first administrator Heal and Integrity migration, read the original and migrated data, and verify identity and job state after restart. Select this companion using `coverage: legacy-admin-admission` for target binaries that provide the Integrity API. |
| `legacy-decommission` | On independent original disks, cold-expand without Rebalance and drain the original pool. Require positive durable movement, inspect the old and destination disks, and verify bucket identities, version lists, and full bodies after restarting with the retired pool removed. |
| `ilm-hot-*`, `tier-hot-*`, `replication-cold-*`, `all-features-hot-rebalance` | Lifecycle expiry with a surviving control, transition and restore using an independent tier, and bucket replication with an independent peer and outage backlog. The separate feature cases exercise both Rebalance choices. |

Each case seeds its own source-version data. Checkpoints cover the source, each upgrade step, each appended pool, fault and recovery stages, background convergence, full restart and completion of the multipart upload started on the source. Every active node must return the exact paginated current object and version inventories. The oracle checks delete markers, HEAD, full streaming SHA-256, range responses, metadata and tags. Older releases can list the S3 null version as the nil UUID. Receipts record that wire alias and require a complete read through both selectors. Success requires all selected cases and their evidence. Only the explicitly expiring fixture key may disappear during its active ILM window.

## Continue downstream checks after a failure

The `original` context upgrades the source media in place. A Rebalance failure is recorded after a full readback, and the independent background, restart and multipart checks continue on the same fixture. Scanner window failures allow expansion to continue while the report retains the missing fault injection. Replica tag and metadata differences are recorded per object and version as failures. The test continues comparing exact version sets, delete markers, and both full and ranged reads through replica outage and recovery.

Fixture creation waits for node readiness, the write-quorum probe, and a signed ListBuckets on each node. ListBuckets checks that S3 admission is ready even if the health probes already return HTTP 200 during startup finalization. The report records the first and last probe results on each node and identifies older binaries that do not expose the write probe. A CreateBucket 503 retains its node, time, request ID, error, readiness header, retry hint, content type, and a subsequent HEAD result. A bounded retry can recover the setup. Version mutations update the expected ledger after each successful request. A version delete refused during a replica outage remains a failure. After the peer returns, the runner reads the queued version independently of the full inventory comparison and retries the remaining deletes. For short Rebalance runs, a source fixture key observed on a joining drive can confirm movement while the administrative operation is active and before its periodic progress checkpoint. The restart case records object readback and pending-upload checks during the interruption, then checks the same operation ID after the process returns.

The concurrent-version case records each DELETE response, including the request ID and any HTTP 503. After the same Rebalance finishes with positive movement, the runner checks the full ledger before replay and verifies the exact affected key before each bounded retry. An unexpected inventory change prevents replay of a delete-marker request. The retried mutations must pass the same post-Rebalance and restart integrity checks.

The multipart fence case uses two independent uploaded parts. It records mutation status codes and request IDs during verified movement, checks the exact parts at the subsequent integrity checkpoints, and verifies the aborted upload and its untouched object key after restart. The other upload finishes with a full readback. If movement stops before a mutation can be exercised, the report keeps that coverage gap and continues the final checks.

An integrity checkpoint continues across the remaining known objects, versions, and healthy nodes after a read or listing failure. Its node receipt includes the successful read count and each failed check, with the bucket, key or version and the S3 operation, status, and request ID when available. A failed checkpoint remains a failure even when later readbacks succeed.

The pinned Linux amd64 rc.5 source release accepts the nil UUID for an exact null-version `GetObjectTagging` lookup. Its explicit `versionId=null` tag request returns HTTP 400. Source node receipts record the nil UUID selector, including while old nodes remain in a rolling upgrade. Each checkpoint still checks the literal null version's full GET, Range GET, and HEAD. Upgraded nodes use `versionId=null` for the tag check as well.

Replication reports source-local reads, proxy-eligible client reads, and target convergence as independent phases. Source-local and target reads suppress the read proxy using the signed RustFS request header. The runner checks current delete-marker visibility, validates marker headers and explicit-marker HEAD/GET for the delete accepted after upgrading, and checks HEAD, GET and GetObjectTagging by each acknowledged permanently deleted version ID. It records full SHA-256 and tags for unexpectedly returned versions. Target convergence requires the exact version and marker inventory and full and ranged reads of the surviving versions. If convergence times out, per-version target readbacks are still recorded, along with the separate queued-object readback.

After an original attempt fails, applicable diagnostic contexts run on newly provisioned, independent drives. `scanner-after-upgrade` seeds on the source with its Scanner disabled and enables it on the upgraded media. `tier-after-upgrade` seeds the original object versions before upgrading and configures the tier on the target. `bucket-metadata-after-upgrade` uses a supported bucket tagging operation to exercise target metadata initialization and retains the tags in the integrity ledger. `fresh-target` seeds directly on the target and exercises the same downstream operations. Each attempt has its own provenance, phase results and integrity receipts. Continuations that upgrade source media retain the source-created object versions, and the fresh target control has its own version IDs and baseline.

Set `"contexts": ["original"]` to run the original path alone or select a diagnostic context for cases it supports. Original case verdicts stay under `cases` and contribute to `originalPass`. For diagnosis-only plans, read the selected results under `cases.<case>.continuations` and the qualification status under `candidateQualification`. A release report can carry forward an earlier result when its version pair, topology, relevant fixture and assertions still match. Keep its environment and evidence reference attached.

Select `"contexts": ["replication-restart-without-scanner"]` with `replication-cold-no-rebalance` to test durable replay independently. The source acknowledges the version purge and the delete-marker creation while the target is stopped. It then restarts every source node with Scanner disabled, verifies the original versions and queued object by full SHA-256 across the healthy nodes, and starts the target. The recovery check requires the original marker and the exact version removal to converge without resending either delete. This context must be selected explicitly.

Select `"contexts": ["replication-marker-only"]` with `replication-cold-no-rebalance` to exercise an older rule that replicates delete markers while regular version deletion is disabled. Preserve the rule through the upgrade and keep Scanner disabled. After the target receives the exact source marker, explicitly remove that version on the source and require the legacy watcher to remove the target marker. Verify the surviving version's full SHA-256 on every healthy node before the marker, with the marker visible, and after the source purge.
### Frozen Tier history and mutation recovery

Selecting an original Tier case also runs `legacy-tier-history` once per artifact pair. It uses a one-process four-drive source and an independent warm server, both running the pinned source artifact. The frozen source creates two versions of one key and completes both transitions before any candidate starts. The candidate replaces only the source process on the same drives. The warm process and its media stay in place. Source, candidate, candidate restart, and restore checkpoints compare the exact source version inventory, full SHA-256, range reads, metadata and tags. The source and warm objects are associated by distinct full-body SHA-256 and size, and the remote key and optional version ID must stay the same. A Restore by the original noncurrent version ID must complete and survive a candidate restart. Read this result under `tierQualification.historicalTransition`; the original distributed cases keep their own seeding and verdicts.

The optional TierAdd recovery lane consumes two **stopped disposable lab captures** of the selected source artifact. The `prepared` capture must contain both Prepared records with the original `config/tier-config.bin` generation. The `committed` capture must contain both Committed records and the newly persisted config while the initiating client has no acknowledgement. The capture and replay commands run separately so each artifact has an explicit role.

On a dedicated Linux Docker host with pidfd support, prepare and build the local read-only tools before starting the capture. The capture runner needs host `/proc` visibility and checks each PID against its exact Docker container cgroup before sending any signal. Supply a clean RustFS codec checkout and its full commit SHA. Preparation creates a disposable checkout at that exact commit, adds the reader as an `ecstore` example, and records the source and lockfile digests. Build from the disposable checkout so both tools use the original workspace's dependency patches, Cargo configuration, toolchain and lockfile. Build the tools sequentially. The source and candidate server artifacts remain the pinned artifacts in the upgrade plan.

```sh
python3 -m scripts.validation_pool.prepare_tier_intent_reader \
  --rustfs "$RUSTFS_CODEC_CHECKOUT" --commit "$RUSTFS_CODEC_SHA" --output /lab/tier-intent-reader
(
  set -e
  cd /lab/tier-intent-reader
  cargo build --locked --release -p rustfs-ecstore --example tier-intent-payload
  cargo build --locked --release -p rustfs-filemeta --example dump_fileinfo
)
```

Retain `/lab/tier-intent-reader/source.json` with the capture report. It identifies the exact codec commit, workspace manifest, lockfile, example source and locked build commands. `capture-report.json` records the SHA-256 of the two executables that were actually supplied to the runner.

Set `RUSTFS_TIER_FIXTURE_SECRET` to the same disposable fixture secret for capture and replay. Run the capture with a new private output directory outside any directory uploaded as test evidence. The capture command starts only the selected source binary, seeds both control versions and streams them from every source endpoint, and sends one signed TierAdd request per fresh attempt. Every source node can serve disk and lock requests until the fixture observes both required records on a quorum of drives. The runner then interrupts the source and rejects an attempt if any HTTP response bytes reached the client or if the client disconnected before the interruption. After the source processes have stopped, the reader verifies the shard checksums, reconstructs both exact intent payloads, and confirms that the stopped drives contain the expected config generation and both record ETags. The remaining fixture processes are cleaned up before another attempt.

```sh
python3 -m scripts.validation_pool.upgrade_tier_capture \
  --config resolved-upgrade/plan.json --output /lab/private-tier-capture \
  --inspector /lab/tier-intent-reader/target/release/examples/dump_fileinfo \
  --intent-reader /lab/tier-intent-reader/target/release/examples/tier-intent-payload \
  --source-lock-timeout-seconds 15 --window-seconds 60
```

Capture runs the Committed attempts first so the later Prepared capture has time to reach the candidate before expiration. The example uses a 15-second source lock timeout to let the frozen beta.11 peers serialize their intent writes. Omit that option to use the selected binary's defaults. For the original matrix and candidate replay, the respective upgrade fixture controls the server environment. Review `capture-report.json` and `attempts/` for states whose bounded attempts missed the window. A missing state requires a new capture. Each accepted state directory contains `capture.json`, `coordinator.json`, `peer.json`, `interruption.json`, and the full `nodeN/data/rustfsD/` trees. For a separate lab capture use the same topology, source-process SHA receipts and exact original control payloads. Include the original client observations before and after the source stopped and after the connection closed. Replay rejects media without that receipt. Keep the capture media and credentials private.

```sh
python3 -m scripts.validation_pool.upgrade_expansion \
  --config resolved-upgrade/plan.json --evidence-dir upgrade-evidence \
  --tier-transaction-bundle /lab/private-tier-capture \
  --tier-transaction-inspector /lab/tier-intent-reader/target/release/examples/dump_fileinfo
```

Replay copies the old drive trees onto fresh isolated ext4 filesystems and checks the captured config and intent ETags against a source-set majority before boot. Only the candidate runs on the copied source media. Prepared recovery checks both records while unexpired, then restart after expiration must preserve the old config and clear the abandoned coordinator. A capture already expired at candidate observation time still exercises expired recovery, with the unexpired part reported as `not-verified`. Committed recovery must publish the already-persisted generation on every source node, clear the coordinator, and retain the matching terminal peer record until its retention expires. On another restart, the config generation, terminal state, physical drive identities and complete control-object reads must remain correct. `tierQualification.transactionRecovery` carries a separate result for each capture. `tierQualification.candidateCompatibility` requires the historical transition and both recovery results when Tier cases are selected. A missing capture leaves that qualification `not-verified` and the suite exit nonzero. The original distributed case keeps its actual verdict and source error in `cases`.

`candidateQualification` can accept the pinned beta.11 package's known TierAdd prepare-lock timeout or commit-replay precondition failure. The original case must have no other failed phase, the independently seeded `tier-after-upgrade` continuation must pass, and the historical transition and both transaction checks must pass. The result retains the original failed response and identifies the accepted frozen source limitation. Other source artifacts and other TierAdd errors retain their original failure verdict.

The version-only GitHub Actions `full` workflow runs with the resolved plan. Its Tier cases record transaction recovery as `not-verified` and exit nonzero. Use the capture and replay commands above on a dedicated test host to complete the recovery checks for the selected artifact pair.

## Run an exact pair on a dedicated Linux test host

Use Docker, Python with boto3, curl, dpkg-deb, ext4 tooling and noninteractive sudo for loop devices. Fetch public release metadata and Actions artifacts with authenticated `gh`. The checked-in example pins one beta.11-to-nightly pair for deterministic manual execution.

```sh
python3 -B -m scripts.resolve_upgrade_expansion \
  --from-version 1.0.0-beta.11 --to-version nightly --output-dir resolved-upgrade

python3 -B -m scripts.validation_pool.upgrade_expansion \
  --config resolved-upgrade/plan.json --plan

python3 -B -m scripts.validation_pool.upgrade_expansion \
  --config resolved-upgrade/plan.json --evidence-dir upgrade-evidence
```

Repeat `--case` to select individual cases. A custom JSON plan can use a verified local `path` or an immutable HTTPS `url` for either version. Supported formats are `zip`, `tar.gz`, `deb`, and `binary`. Supply the SHA-256 and release version or full source commit. `pools` contains the ordered existing and appended layouts, and `existing_pools` specifies where expansion begins. Set `objects`, `object_bytes`, and `timeout_seconds` for the fixture and recovery window. Cases requiring an active Rebalance window use `movement_objects`, which defaults to 128. Use a larger data fixture when movement finishes before the required fault or mutation window.

To resolve the two independent management cases, add `--coverage legacy-admin-admission` to the resolver command. The source writes its ordinary format. Only the isolated Heal and migration fixture enables Integrity writes. The Decommission fixture enables the required pool metadata V2 write and fleet-confirmation gates on the cold-upgraded fleet and completes its seeded upload before moving objects. It restarts with the source pool still attached when movement or verification fails. The artifacts include physical sidecars, admin responses and per-node full-object receipts.

## Run Aliyun on demand

On a control host with Alibaba Cloud CLI, Session Manager, and a dedicated RAM profile, download and unpack `resolved-upgrade` from the auto-testing run. If starting from version selectors, run the resolver above once and reuse its output across both environments.

Set explicit hourly and per-run budgets, ECS auto-release deadline, and `run.artifact_transport: public-download` in the Spot config. Allow enough bootstrap time to fetch packages, Docker and the fixture image. The controller checks the estimate, runs ECS DryRun before provisioning, uses temporary outbound access for bootstrap, and removes it before tests. On the disposable host it stops timed package updates after cloud-init so the fixture services survive until their planned fault windows. It retains its cleanup journal and verifies resource release including after a failing test.

```sh
rustfs-spot run --suite upgrade-expansion --topology 1x4 \
  --config /path/to/spot-run.yaml --upgrade-plan resolved-upgrade/plan.json \
  --testing-repo "$PWD" --results-dir aliyun-evidence
```

Download `upgrade-auto-testing` from Actions and inspect the separate Aliyun results directory. The report and phase receipts identify the actual binaries, object populations and failure stage. The ECS controller copies `upgrade-report.json` first and then fetches the compressed phase receipts and logs in `upgrade-evidence.tar.gz`. Check `run-state.json` for resource release. An absent or failing result in either environment leaves the pair unqualified.

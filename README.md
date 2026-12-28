# auto-testing
Auto testing scripts

## Portable execution environments

The suite defaults and CI topology remain unchanged. Local fleets can run the
read-only compatibility preflight before any mutation:

```bash
python3 scripts/check_execution_environment.py \
  --command aws --command curl --command jq --command openssl --command ssh \
  --minimum-bash-major 4 \
  --check-aws-list-objects \
  --data-root /data/rustfs --drive-count 4 \
  --minimum-free-gib 40 --require-distinct-devices \
  --require-port 18080
```

The command prints JSON and exits `2` when a requirement is blocked. It does
not create files, install packages, or change test behavior. A local VM that
maps separate data disks to `/data/rustfs1` through `/data/rustfs4` can remove
the root-filesystem disk-check bypass used by ad hoc single-disk deployments.

The tier webhook receiver is configurable with `RUSTFS_RECEIVER_PORT`; choose a
port that does not conflict with the local package server or another service.
All top-level suite entrypoints are directly executable; `bash <script>` also
works when a local checkout or transport drops executable modes.

## Performance benchmark lifecycle

`rustfs_performance_testing.sh` needs Warp, GNU `timeout`, Python 3 and boto3
(`python3 -m pip install 'boto3>=1.35,<2'`). It creates a different bucket for
every selected round; `WARP_BUCKET` is now a name prefix. Warp runs with
`--noclear`, and the harness owns preparation and cleanup. Credentials are
passed through environment variables instead of Warp command-line arguments.

`WARP_ROUND_TIMEOUT` (default 900 seconds) bounds Warp's fixture preparation
and measured workload. `WARP_CLEANUP_TIMEOUT` (default 180 seconds) reserves a
separate cleanup budget; `WARP_CLEANUP_ATTEMPTS` (default 3) bounds retries of
retryable delete failures. The deployment wrapper exposes these as
`RUSTFS_WARP_CLEANUP_TIMEOUT` and `RUSTFS_WARP_CLEANUP_ATTEMPTS`. Ordinary
Warp failures and timeouts still run cleanup. An interrupted shell makes a
best-effort cleanup attempt on exit; SIGKILL cannot run that handler. Keep
the receipt if recovery is interrupted or incomplete.

Each round retains its original `.txt`, native `.benchdata*`, `.prepare.log`,
`.cleanup.log`, `.s3.json` receipt and `.s3-events.jsonl`. The events record
HTTP status, request id, SDK retry count, RustFS error cause when supplied,
and per-key delete errors. HTTP 200 with `DeleteResult/Errors` is a failure
even though the HTTP request succeeded. `cleanup_http_503_attempts` counts
HTTP 503 responses; `cleanup_error_entries` counts affected key failure
entries across attempts, including keys affected by a failed request. These
are different quantities. The event's `error_origin` distinguishes server
per-key responses from request/protocol failures. The helper disables SDK
retries; Warp's native measured-operation results do not prove that its SDK
never retried an HTTP attempt.

The round stays FAIL if cleanup retries encountered any error, even when
cleanup ultimately succeeds with zero residue. Incomplete cleanup stops the
matrix and marks later rounds NOT_RUN. `summary.tsv` contains only certified
rounds, while `rounds.tsv` and `summary.md` include every selected round and
its cleanup verdict. Delete error counters are saved after every attempt,
before backoff or the next request. The sticky `cleanup_had_errors` field
also retains deadline, malformed-response and interrupted-cleanup failures;
successful recovery cannot clear it or certify the original round. Cleanup
receipts carry `cleanup_in_progress` so recovery detects a process killed
before its final checkpoint. Older receipts with a historical error code
remain failed even if their final cleanup status is PASS.
A new execution refuses to overwrite an existing
`master.log`. `--parse-only` writes separate `.reparsed.*` reports; old outputs
without a lifecycle marker remain readable, with unknown cleanup status.

```bash
python3 -B -m unittest -v test_rustfs_performance_testing.py test_performance_s3.py
```

These tests validate harness behavior, including real boto3 parsing against
a local HTTP stub. They do not claim live RustFS coverage.

For a separate bulk-delete investigation, `scripts/performance_delete_probe.py`
compares batches of 1, 32, 128, 500 and 1000 objects at idle and under 32 GET
workers. Supply each endpoint with `--endpoint http://node:9000` and a fresh
`--result-dir`. It uses the same environment credentials as Warp and records
each one-shot delete verdict before any recovery retry, UTC timestamps,
per-key failures, request ids, GET results and residue before/after cleanup.
Cleanup runs in `finally`; an incomplete cleanup aborts the remaining cases.
The caller must hold the environment's test lock throughout this probe.

Set `WARP_BUDGET_FILE` to compare measured throughput and p99 latency against
limits approved for a candidate workload. Supply an entry for each selected
`method/size`. Each entry requires `min_obj_per_s` and the relevant
`max_get_p99_ms` or `max_put_p99_ms`. Mixed rounds require both p99 limits.
Mixed output includes separate GET and PUT p50, p90 and p99. A missing or
exceeded budget fails the affected run. The runner retains the supplied budget
with its artifacts and reuses it for `--parse-only`. An invocation without a
budget reports execution and captures metrics. Run the fleet wrapper
`rustfs_performance_test.sh` with `RUSTFS_WARP_BUDGET_FILE` and a package
SHA-256 to verify the direct Warp targets and running services before and
after measurement. When a dispatch input or chain manifest supplies the package
SHA-256, the performance workflow applies the `RUSTFS_WARP_BUDGET_JSON`
repository variable and retains both candidate receipts. Runs without a
package SHA-256 report metrics only.

### In-place upgrade observation

`rustfs-upgrade-test.sh` records sampled baseline reads and write/readbacks
during package installation and service restart in `upgrade-observations.tsv`.
Use `--require-upgrade-availability --sha256-to <digest>` to require successful
samples and compare the binary of each running service with its verified
candidate package. The strict check requires at least two complete samples. Set
`RUSTFS_UPGRADE_PROBE_TIMEOUT_SECONDS` to adjust the per-request deadline
(default 15 seconds).
A pass covers sampled I/O during this installation. Mixed-version compatibility,
uninterrupted availability between samples and rollback need dedicated runs.

Use the [upgrade and expansion matrix](docs/upgrade-expansion-validation.md) to run a version pair through hot and cold pool expansion, with and without Rebalance, on auto-testing and a separate Aliyun ECS host.

## Codec streaming GET padding

Run `scripts/codec_streaming_padding.sh /path/to/rustfs` with Bash, OpenSSL and curl 7.75+ on a disposable local test host. The script creates 16 temporary drive directories (EC 12+4), writes a 4 MiB + 127 byte object, then compares full GET bodies before and after enabling codec streaming on restart. It checks the legacy duplex debug marker to catch fallback and removes its temporary data on exit. Covers rustfs/rustfs#10777.

## UploadPart client-read timeout

Run the `upload-part-client-read-timeout` case with `python3 scripts/s3_upload_part_timeout.py --rustfs-bin /absolute/path/to/rustfs` with Python 3 and `boto3>=1.36,<2`. The runner starts one RustFS process on loopback with a temporary volume and a two-second request-body idle timeout. A signed UploadPart sends a prefix and keeps the connection open until the server answers HTTP 400 with S3 code `RequestTimeout`. A complete HTTP request carrying fewer S3 bytes than declared must return HTTP 400 with `IncompleteBody`. ListParts checks that the timeout left the slot empty and the short overwrite preserved the retry's ETag and size. Completing the upload and reading the object verifies the retry bytes.

Run `python3 -m unittest test_s3_upload_part_timeout.py` to check the client's wire framing and response assertions.

## Delete recovery discovery of non-bucket directories

Run `python3 scripts/s3_delete_recovery_discovery.py --rustfs-bin /absolute/path/to/rustfs` with Python 3 and `boto3>=1.36,<2`. The `delete-recovery-discovery-non-bucket-dirs` case starts one RustFS process on loopback with a disposable single-drive volume and creates `.rustfs/events` and `.rustfs/audit` in the volume root, as the image does. It creates a control bucket, stops the server, truncates the logs, and restarts on the same volume with info logging. It then requires a delete-recovery `discovery_complete` event with `deferred_sources=0`, `pending_keys=0` and `completed_scans>0`, and verifies the control object is unchanged after the sweep. A positive `deferred_sources` count, a completion without a scanned source, or a missing completion fails the case.

For the scoped heal path in [rustfs/rustfs#9853](https://github.com/rustfs/rustfs/issues/9853), run `scripts/run-heal-pressure-regressions.sh RUSTFS_CHECKOUT CANDIDATE_SHA raw-discovery-admission`. This native case occupies the disk's background slot, asserts raw discovery waits, cancels that blocked request, and checks a fresh page can proceed after the slot is released. It records native disk admission evidence. A fleet run is needed to measure the effect of a cancelled bucket heal on active peer RPCs and foreground latency.

Run `python3 -B -m unittest test_s3_delete_recovery_discovery.py` to check the log oracle without a RustFS process.

## Versioned PUT recovery

Run `scripts/s3_versioned_put_recovery.sh <local-linux-rustfs-candidate-image>` with Docker, OpenSSL and SigV4-capable curl for [rustfs/rustfs#10820](https://github.com/rustfs/rustfs/issues/10820). The probe truncates a single-drive object’s `xl.meta` in a disposable bind mount, checks that GET fails, then requires PUT to return a fresh version ID. Both latest and version-specific GET must return the replacement bytes. This checks recovery of the key and makes no claim about recovery of earlier versions.

## Delete-log restart durability

Run `scripts/s3_delete_log_restart.sh <local-linux-rustfs-candidate-image>` with Docker, curl with SigV4 support, OpenSSL, and `xmllint`. The `delete-log-restart` case pins the image ID, creates a disposable single-drive volume, and uses `strict` durability with the delete log enabled. It checks acknowledgements for `DeleteObject` and individual `DeleteObjects` results, replaces one deleted key, and sends SIGKILL. The same candidate then starts twice with the log disabled on the same volume. On each startup, HEAD and LIST must agree on absence of the deleted keys, and GET must return the exact bytes of both the replacement and an untouched control. See [rustfs/rustfs#10197](https://github.com/rustfs/rustfs/issues/10197).

Run the same command with `--heal-repair` and `jq` to add a four-drive recovery case. After the first replay, the runner removes one metadata replica of the replacement. A signed, recursive Admin Heal dry run on the unversioned bucket must leave the replica absent, and a second Heal must restore it. Both terminal responses must cover the replacement and the untouched key. The runner repeats the exact-byte and absence assertions immediately after Heal and again after the second restart.

The versioned probe sends the same explicit-version batch twice to a separate bucket. Both attempts must succeed for each key. After each restart, HEAD must return 404 for the deleted versions, and GET must return the surviving versions' exact bytes with and without an explicit version ID.

A pass requires a pre-restart snapshot containing delete-log segments and the fixture keys. The four-drive case requires this evidence on every drive. The runner reports `INCONCLUSIVE` (exit 3) if the functional assertions pass and the snapshot lacks proof of log use. Checkpointing may already have retired those records. An older image without delete logging can serve as a negative control for the activation check if it passes the other assertions. An S3 or Heal assertion failure exits 1. This case exercises process loss, and filesystem power-loss testing requires a separate fault device or VM.

## Veeam SOSAPI capacity

Run `python3 scripts/s3_veeam_sosapi_capacity.py --rustfs-bin /absolute/path/to/rustfs` with Python 3.10+ and `boto3>=1.36,<2`. The `s3.veeam-sosapi-capacity` case starts the supplied binary on loopback with the scanner disabled, writes a known payload, and requires the first signed `capacity.xml` GET to return 200 with numeric cluster capacity and free space and `Used=-1`. It then restarts the same disposable volume with scanning enabled and waits for the exact payload size and a new ETag. Both representations must have a body-derived ETag and Last-Modified. The runner emits one JSON result and cleans up both processes and their volume.

Run `python3 -B -m unittest test_s3_veeam_sosapi_capacity.py` to check the response assertions without a RustFS process.

## Capacity after peer inventory expires

Run `scripts/validation_capacity/degraded_capacity.sh <locally available Linux RustFS candidate image>` with Docker Compose, Bash, curl with SigV4 support, OpenSSL, and jq. The `admin.degraded-capacity` case starts a disposable four-node EC 12+4 cluster, captures the healthy usable total, stops one peer, and waits for its four inventory records to report missing capacity. A degraded S3 PUT must still succeed and return the exact bytes on GET. The admin API must continue reporting the same usable total with cached provenance and mark used/free capacity partial. After the peer rejoins, both capacity values must report live provenance and the returning node must serve the acknowledged payload. The runner retains response evidence and removes its cluster. [Reported capacity drop](https://github.com/rustfs/rustfs/issues/10270).

## S3 compatibility checks

Leave `RUSTFS_S3_STRICT_CHECKS` unset for the standard compatibility run. Set a comma-separated subset of `region,payload-sha256,catalog-service,paths` for a strict run. The S3 and table launchers pass the selection to their test nodes. When targeting an existing endpoint, use the same selection as the server.

S3C-1409 checks a custom region and empty regions in signed headers, presigned URLs and browser forms. S3C-1411 checks ambiguous keys, operation hints and multi-delete. Run it directly and through the client-facing proxy to catch proxies that normalize repeated slashes on reads or writes. S3C-1412 distinguishes payload digests from checksums. Rejected mutations must preserve the original bytes.

TBL-103 submits an Iceberg namespace write with a Base64 payload digest on both catalog prefixes. It reads the namespace back with `catalog-service` alone and verifies that a rejected write leaves it absent with `payload-sha256` enabled. TBL-106 checks the signing service and temporary credentials separately.

The RustFS launcher also checks that clients can still write and read back data with empty signing regions and Base64 payload declarations while the corresponding checks are off. To request these RustFS-specific assertions against a running server, use `python3 scripts/s3_compat_regressions.py --case S3C-1409,S3C-1411,S3C-1412 --verify-rustfs-defaults` with the endpoint and credentials configured. Omit the flag for other S3 implementations. Both RustFS modes verify that copying the literal key `a%2Fb` and rejecting a write to `a//b` leave `a/b` intact.

## S3 request ID parity

Run `python3 scripts/s3_request_id_parity.py --rustfs-bin /absolute/path/to/rustfs` with Python 3.10+ and boto3. The case checks the two request ID headers on a successful GET and a missing object, the ID in the error XML, and the matching HTTP completion event for each request.

The S3 script tests run the same live case when `RUSTFS_BIN` points to a candidate binary. Without a binary, CI runs the completion matching and error response tests.

## Mixed site and bucket replication

Run `python3 scripts/s3_mixed_replication_delete.py --rustfs-bin /absolute/path/to/rustfs` to start three disposable local sites. The source replicates to one site peer and a separate bucket target. The case checks that both receive the original version and the delete marker returned by the source.

## Site replication warp dual-write network partition

Case `site-replication.warp-dual-write-partition` (`scripts/site_replication_warp_partition.py`) pairs two independent RustFS sites (for example, two single-node 4-disk hosts) in bidirectional site replication, runs `warp put` (`1KiB` objects, `--noclear`) continuously against site 1 for 10 minutes, severs inter-site connectivity after 1 minute while starting a 5-minute `warp put` against site 2, restores connectivity after 5 minutes, waits for both `warp` runs to finish, and polls until both sites converge with identical full `(key, size, ETag)` manifests and SHA-256 digests:

```bash
python3 scripts/site_replication_warp_partition.py \
  --site1-endpoint http://10.128.16.1:9000 \
  --site2-endpoint http://10.128.16.2:9000 \
  --site1-ssh rdma1 --site2-ssh rdma2 \
  --configure-site-replication \
  --partition-cmd "ssh rdma2 'iptables -I INPUT -s 10.128.16.1 -j DROP && iptables -I OUTPUT -d 10.128.16.1 -j DROP'" \
  --restore-cmd "ssh rdma2 'iptables -D INPUT -s 10.128.16.1 -j DROP && iptables -D OUTPUT -d 10.128.16.1 -j DROP'"
```

## LIST admission during a slow GET

Case `s3.listing-budget.slow-get` runs a candidate image on a disposable single-drive Docker server. During a rate-limited GET, it checks that the primary GET slot is full, ListObjectsV2 returns the seeded key, and the cluster snapshot reports capacity in the independent LIST budget. It runs over HTTP/1.1 and HTTP/2 and checks that the GET slot reopens after disconnect.

```bash
scripts/validation_listing/slow_get_budget.sh <rustfs-candidate-image>
```

Run it with Docker, jq, and an HTTP/2-enabled curl that supports AWS SigV4. The PR Smoke Gate also runs the case when dispatched with a candidate image.

## Warm single-drive Range GET

Case `s3.warm-range-purge` runs the same candidate image in four fresh single-drive containers, comparing the explicit immediate purge setting (`MIMALLOC_PURGE_DELAY=0`) and the image default in ABBA order. Each round warms one nonzero-offset 4 MiB range from a 128 MiB object, then checks that thirty signed reads of this interval share one HTTP/1.1 connection and return 206 with exact `Content-Range`, `Content-Length`, and payload bytes. The runner reports process minor faults, cgroup CPU, anonymous memory, physical read bytes, throttling and median time to first byte. The PR Smoke Gate runs the wire assertions and reports the allocator comparison when dispatched with a candidate image.

```bash
scripts/validation_range/warm_range_purge.sh <rustfs-candidate-image> --assert-fault-reduction
```

The strict allocator comparison requires zero measured physical reads, at least 128 minor faults per request in each immediate-purge control, and at least a 50% reduction in each image-default round compared with both controls. Run it on a quiet Linux Docker engine with cgroup v2 and curl with AWS SigV4 support. Latency and CPU time are recorded for diagnosis without pass thresholds. [Reported workload and baseline](https://github.com/rustfs/rustfs/issues/10059).

## Retention admission under concurrent updates

Case `s3.retention-admission.cross-bucket-put` enables a one-request retention budget on a disposable single-drive candidate. A burst of retention updates must include successes and `503 SlowDown` rejections with `Retry-After: 1`. A normal PUT to another bucket must succeed and preserve its bytes. The case reads back an accepted retention, verifies that a rejected request published no retention, then retries it after the burst and reads it back.

```bash
scripts/validation_retention/retention_admission.sh <rustfs-candidate-image>
```

The case requires Docker, OpenSSL, and a curl version with AWS SigV4 support. The PR Smoke Gate runs it when dispatched with a candidate image.

## Inter-node HTTP/2 during distributed startup

Case `s3.http2-peer-bootstrap` starts three RustFS containers with four fresh volumes each and configures peer endpoints using Docker DNS. As soon as all nodes are ready, six concurrent workers issue signed S3 PUTs and ListObjectsV2 requests on different coordinators. The case checks that another node lists each acknowledged key and returns the original bytes. It also checks the fresh startup logs from all nodes for `ENHANCE_YOUR_CALM`.

```bash
scripts/validation_transport/h2_peer_bootstrap.sh <locally available RustFS candidate image>
```

Run with Docker Compose and curl with AWS SigV4 support. The default workload lasts 60 seconds. Set `RUSTFS_H2_BOOTSTRAP_TEST_SECONDS=480` to cover the observation window reported in [#9811](https://github.com/rustfs/rustfs/issues/9811). The runner prints the evidence directory and removes the containers, network, and volumes it created. This case covers normal concurrent S3 traffic during a DNS-backed startup. Delayed DNS and per-connection profile selection are exercised by the transport tests.

## Multipart UploadPart ETag spelling over HTTP/1

Case `s3.multipart-upload-part-etag-case` starts a disposable single-drive candidate in Docker. It reads the original response headers from UploadPart over HTTP/1.0 and HTTP/1.1, requires one quoted `ETag` header per part, uses those values to complete each upload, and compares the downloaded bytes with the two parts. A mismatched part tag must return `400 InvalidPart` and leave the object absent.

    scripts/validation_transport/upload_part_etag_case.sh <rustfs-candidate-image>

Run it with Docker, jq, and curl with AWS SigV4 support, or dispatch the PR Smoke Gate with a candidate image and `http1_etag_case` enabled. Add `--expect-lowercase` for a historical baseline known to emit `etag`.

## Multipart cancellation after a member rejoins

The multipart rejoin cases run on three processes with one drive each (EC:1) and four processes with four drives each (EC:4). With one member offline, Abort must return 204 for uploads created before and during the outage. With a second member offline, Abort must return 503 and leave that upload active. After both members return, every coordinator must see that upload, and it must abort successfully. Every coordinator then checks that all three upload IDs return `NoSuchUpload` and that the existing object still contains its original bytes.

```bash
RUSTFS_BINARY=/absolute/path/to/rustfs cargo test --locked --manifest-path tools/rustfs-stress/Cargo.toml \
  --lib mpu_abort_after_member_rejoin -- --ignored
```

## Conditional writes with an offline preferred voter

Case `offline_preferred_voter_serializes_conditional_writes` stops the first configured voter on a four-node, sixteen-drive cluster. Once each survivor reports four unavailable drives and write quorum, twelve concurrent writes target one existing object with the same original `If-Match` ETag. It requires exactly one success, eleven precondition failures, and the winning bytes from every survivor while the voter remains offline.

```bash
RUSTFS_BINARY=/absolute/path/to/rustfs cargo test --locked --manifest-path tools/rustfs-stress/Cargo.toml \
  --lib offline_preferred_voter_serializes_conditional_writes -- --ignored
```

## MRF long-root refresh compatibility

Run `python3 scripts/mrf_long_root_refresh.py --rustfs-bin /absolute/path/to/rustfs` with Python 3.10+ and boto3. The `admin.mrf-long-root-refresh` case starts a four-disk instance with a 257-byte root access key, seeds a committed unbound MRF snapshot, verifies that `POST /rustfs/admin/v4/heal/mrf/responsibilities/actions` `refresh` returns 200 `refreshed`, and checks that `acceptUnverifiedRisk` still caps persisted operator identities at 256 bytes.

## Admin heal timeout follow-up admission

Run `python3 scripts/heal_timeout_followup.py --rustfs-bin /absolute/path/to/rustfs` with Python 3.10+ (stdlib only). The `admin.heal-timeout-followup` case starts a four-disk instance with `RUSTFS_HEAL_TASK_TIMEOUT_SECS=0`, confirms a non-`forceStart` cluster heal terminates as `stopped` (`aborted`/`deadline`) and retires its pending `root-heal-<token>.json` into a durable `Timeout` terminal receipt, checks that a follow-up non-`forceStart` admin heal returns HTTP 200 instead of HTTP 409 `already_running`, and then restarts the same volume with `RUSTFS_HEAL_TASK_TIMEOUT_SECS=60` to verify the timed-out receipt survives restart while a fresh non-`forceStart` heal finishes cleanly. Run `python3 -B -m unittest test_heal_timeout_followup.py` to check the SigV4 query signing, response verifiers, and journal checks without a RustFS binary.

## Delete-residue checks after upgrading beta.7 buckets

Run `python3 -B scripts/heal_delete_residue_upgrade.py --beta7-bin /path/to/rustfs-beta7 --rustfs-bin /path/to/candidate` with Python 3.10+ and the standard library. The candidate runs with `RUSTFS_SCANNER_ENABLED=false` so the startup scanner cannot initialize the bucket before its first admin request. Case `admin.delete-residue-legacy-upgrade` covers [rustfs/rustfs#10307](https://github.com/rustfs/rustfs/issues/10307). It creates four buckets on a temporary single drive with RustFS 1.0.0-beta.7. Both plain and versioned buckets receive independent list-first and inspect-first requests after upgrade. The first request must persist a non-nil incarnation, both operations must return the same UUID across restart, and discard without a matching fingerprint must return HTTP 412. The case checks the original bytes, version IDs and versioning configuration after the refused discard and after restart. Run `python3 -B -m unittest test_heal_delete_residue_upgrade.py` to test these checks without binaries.

## Isolated storage regressions

These checks use fresh local data and Python 3.10+ with the standard library. Run them from the repository root with a candidate you built. They supplement the endpoint and fleet checks. A local pass only covers the named fixtures.

On macOS, run `python3 -B scripts/macos_overwrite_restart.py --rustfs-bin /path/to/rustfs` or set `S3C_1305_MACOS_RUSTFS_BIN` when running S3C-1305. The companion overwrites keys whose backup paths are 1,017 and 1,036 bytes, checks the data before and after a server restart, and rejects leftover backups.

For native fixtures, build the library test executable in the candidate RustFS checkout with `cargo test -p rustfs-ecstore --features test-util --lib --no-run --locked` or `cargo test -p rustfs-scanner --lib --no-run --locked`. Pass the executable printed by Cargo to `python3 -B scripts/storage_cleanup_regressions.py --case CASE --test-bin /path/to/test-executable`. The runner lists and runs each exact test, rejects missing or ignored tests, and checks that the executable did not change.

| CASE | Library | Additional checks |
|---|---|---|
| `USAGE-04` | scanner on macOS | Count one object and its exact bytes next to a legacy rollback directory, then resume from the directory checkpoint. |
| `admin.delete-residue-legacy-upgrade` | ecstore | Preserve the shard, child and recovery records in a shared directory. Reclaim a dedicated reservation. Also available via `--ecstore-test-bin` on the upgrade script. |
| `storage.overwrite-cleanup-restart` | ecstore | Retry current PUT and multipart receipts, ignore stale receipts, read the replacement and a child named after the old shard directory after reopening. |
| `S3C-1206` | ecstore | Keep a newer restore or PUT intact, retire only a matching local copy, and read the original bytes from the mock tier after reopening. Set `S3C_1206_ECSTORE_TEST_BIN` to include it with the compatibility case. |

## Scanner prefix usage cache invalidation

Run `python3 scripts/scanner_prefix_usage_invalidation.py --rustfs-bin /absolute/path/to/rustfs` with Python 3.10+ (stdlib only). The `scanner.prefix-usage-invalidation` case starts a four-disk scanner-enabled instance, warms the 30-second prefix usage cache on `GET /rustfs/admin/v3/usage/{bucket}?prefix=alpha/`, mutates `alpha/` with PUT and DELETE, waits on `/rustfs/admin/v3/datausageinfo` for each certified scanner cycle without touching the prefix cache, checks that concurrent readers converge well within the 30-second cache TTL without regressing to stale cached values, and verifies unrelated sibling prefixes stay exact. Run `python3 -B -m unittest test_scanner_prefix_usage_invalidation.py` to check the response and monotonicity verifiers without a RustFS binary.

## Strict SSE contract cases

`ENC-201` to `ENC-210` in `rustfs-s3-compat-test.sh` and `KMS-601` to `KMS-609` in `rustfs-kms-test.sh` state what a client must observe from server-side encryption, exactly: a response carries the SSE headers of its scheme and no other SSE header, a refusal has the expected HTTP status and S3 error code, and a HEAD after a refused write answers 404. The older `S3C-90x`, `ENC-1xx` and `KMS-3xx` cases mostly accept a successful command with matching bytes and match a refusal against a loose pattern; they stay as they are.

Both suites run the cases through `scripts/sse_contract_cases.py`, which needs Python 3.8 or newer and no third-party package, talks only to the suite's endpoint, and deploys nothing. The `ENC-2xx` cases rely on the S3 compatibility suite's server having `RUSTFS_SSE_S3_MASTER_KEY` and no KMS; the `KMS-6xx` cases rely on the KMS suite's default key and create the keys `sse-contract-key-1` and `sse-contract-key-2` through the admin API. The helper can also be pointed at any existing endpoint:

```bash
RUSTFS_ACCESS_KEY=... RUSTFS_SECRET_KEY=... \
  python3 scripts/sse_contract_cases.py --endpoint http://node:9000 --case ENC-204
```

It exits 0 when the case holds and 1 when it does not, an unreachable endpoint included; a wrong command line exits 64, never 2, which the suites read as UNSUPPORTED. See [the case contracts](docs/sse-contract-cases.md) ([中文](docs/sse-contract-cases.zh-CN.md)).

`python3 -B -m unittest -v test_sse_contract_cases.py` runs every case against an in-memory S3 that behaves as required, then again with one behavior wrong at a time and requires the matching case to fail. This validates the oracles and the suite wiring, not RustFS.

## Encrypted versions, cold tiers and OIDC rotation

`KMS-204` in `rustfs-kms-test.sh` checks a versioned object across rotation of its KMS key. `TIER-108` in `rustfs-tier-test.sh` checks the encrypted noncurrent version after transition and the current version on the hot tier. Both cases retain the version IDs returned by PUT and check the exact payload and byte range read back for each version.

The standalone OIDC regression runs three RustFS processes with a local Keycloak issuer. It checks STS at every node during a provider outage and after signing-key rotation, then uses the issued credentials for S3 operations. [Run the OIDC regression](docs/oidc-jwks-rotation.md).

## Bulk-delete regressions

The complete S3 topology suite includes bulk-delete regressions `S3C-213`, `S3C-214`, `S3C-1306` and `S3C-1307`. They cover batch boundaries, duplicate keys, immutable GET load and finite same-key PUT contention in off/on/suspended versioning modes. Python boto3 is required. Each subcase retains JSON, phase/request timing, HTTP 503 and per-object error counts, version/marker cleanup receipts and a Chinese Markdown summary under `--bulk-delete-results-dir`. The standalone runner accepts existing endpoints and does not deploy nodes; its caller must hold the environment lock. S3C-213 and S3C-1306 distinguish per-key S3 results from the historical ten-second client timeout and can compare short and long keys at controlled depths. See [the case contracts and usage](docs/s3-bulk-delete-regressions.zh-CN.md).

## Release validation migration

`validation-cases.json` snapshots all 158 canonical cases from
`rustfs-release-validation/scenarios/catalog.yaml` (66 implemented, 84
procedure-ready, 8 planned). The source status is historical context. A run
result carries `migration_status: verified` only after its assertions, topology,
and live evidence are checked in this repository. `reuse_candidates` names
existing suites to inspect and never grants coverage by itself.

```bash
python3 scripts/validation_catalog.py check
python3 scripts/validation_catalog.py summary
python3 -B -m unittest -v test_validation_migration.py
```

To refresh after an intentional source catalog change:

```bash
python3 scripts/validation_catalog.py sync \
  --source /absolute/path/to/rustfs-release-validation/scenarios/catalog.yaml
```

`scripts/validation_report.py` accepts one JSON result per canonical case ID.
Results must separately report source status, migration status, verdict,
cleanup, candidate/rc provenance, and evidence for each source assertion.
Pass `--gate-status implemented` only after the 66 migrated executors are
ready; missing or unverified cases fail that gate. Without a gate status, the
report shows migration progress and still rejects malformed or false PASS
results.

The executable canonical cases currently include `s3.basic-object-round-trip`,
`scanner.usage-convergence`, `kms.sse-kms-round-trip`,
`tiering.transition-and-restore`, `events.delivery`,
`audit.request-correlation`, `iam.policy-enforcement`, and
`scanner.status-readiness`. The S3, KMS, and IAM
cases use single-disk
deployment. The scanner case uses the storage suite's single-node four-disk
deployment, waits for a post-upload successful scanner cycle, and requires a
complete usage snapshot with exactly 20 objects and 20,690 logical bytes.
The `scanner-usage-regressions` module includes endpoint probes, native scanner tests and USAGE-22, which checks Helm checkpoint recovery in a disposable Kubernetes namespace. Select a case with `rustfs-scanner-usage-test.sh`. [Scanner usage cases and prerequisites](docs/scanner-usage-validation.md).
Public observations cannot prove internal ACK ordering or cross-cycle races,
so missing candidate-native hooks remain BLOCKED or UNSUPPORTED.
The endpoint-only usage runner records operator-supplied candidate and binary
identities; it does not independently attest the remote installed binary.

Select the extra ILM cases through the validation workflow's `ilm-regressions` module or by case ID. `ilm.worm-expiration` follows current and historical versions through legal hold, expiry of unlocked controls, and expiration after release. `ilm.immediate-transition-and-restore` restarts the empty source with both scanners disabled to clear the rule-installation walk. The case verifies that a matching PUT reaches the dedicated remote tier, then waits for restore completion and reads back the original payload.

The canonical S3, KMS, IAM, and scanner smoke deployment cases above require a
candidate manifest with `source_sha`, `package_url`, and `package_sha256`.
Those deployment cases measure the installed binary SHA-256 on the test node
and include it in result provenance:

```bash
./rustfs-s3-compat-test.sh \
  --validation-case s3.basic-object-round-trip \
  --candidate-manifest /absolute/path/candidate.json \
  --testing-commit "$(git rev-parse HEAD)" \
  --validation-artifacts-dir /absolute/path/new-artifacts-dir \
  --yes

./rustfs-storage-test.sh \
  --validation-case scanner.usage-convergence \
  --candidate-manifest /absolute/path/candidate.json \
  --testing-commit "$(git rev-parse HEAD)" \
  --validation-artifacts-dir /absolute/path/another-new-artifacts-dir \
  --yes

./rustfs-kms-test.sh \
  --validation-case kms.sse-kms-round-trip \
  --candidate-manifest /absolute/path/candidate.json \
  --testing-commit "$(git rev-parse HEAD)" \
  --validation-artifacts-dir /absolute/path/kms-new-artifacts-dir \
  --yes

python3 scripts/validation_report.py \
  --results-dir /absolute/path/new-artifacts-dir/cases \
  --output /absolute/path/new-artifacts-dir/report.md
```

The legacy S3 topology suite also checks historical regressions: fresh bucket creation timestamps (`S3C-103`), preservation of object bytes after rejected bucket deletion (`S3C-104`), multipart completion Location and ETag agreement with HEAD/GET (`S3C-301`), and V1/V2 listing, ordering and downloads of ordinary user keys, including `xl.meta.txt` and `nested/xl.meta.txt` (`S3C-401`). Exact storage-sidecar path segments are reserved for new writes: `S3C-212` checks `InvalidArgument` with the reserved-filename reason for PUT, COPY destinations and multipart initiation, including nested and case-insensitive names, and verifies that rejected writes leave no objects or uploads and preserve the COPY source. Testing previously stored legacy keys named exactly `xl.meta` requires a separate fixture created by an older version; new PUTs cannot seed that fixture. `S3C-1407` rejects deletion of buckets containing only historical versions or only a delete marker, verifies historical bytes, and explicitly removes its versions during cleanup. These cases run through the existing topology suite; `--validation-case` does not select legacy case IDs.

Run `python3 -m unittest test_rustfs_s3_regressions.py` to exercise the assertions
with mutated responses without a cluster. This validates the test oracles and
cleanup logic, not live RustFS behavior.

`S3C-306` signs 5 MiB UploadPart requests against an upload that declares SHA256. It checks the exact client errors for missing, different, and incorrect checksums, verifies an empty ListParts after the rejections, and checks the checksum echoed by a successful retry. The validation catalog selects it as `s3.compatibility.s3c-306`.

## Deep WORM / Object Lock

A bucket-default retention write is not WORM coverage. The campaign
full-feature line `[PASS] WORM/object-lock retention set` only created an
`at-worm-*` lock bucket and set GOVERNANCE for one day. Its objects were
written before that default was in effect, so the check never proved that a
version could not be deleted or overwritten, and it never ran COMPLIANCE or
legal hold.

Deep coverage is `S3C-602` through `S3C-605` in `rustfs-s3-compat-test.sh`:

| Case | Proves |
| --- | --- |
| `S3C-602` DefaultRetention | GOVERNANCE default is configured before the object is written. That version keeps its bytes across a same-key PUT, and version delete is `AccessDenied`. |
| `S3C-603` GovernanceProtection | Per-version GOVERNANCE blocks version delete. Bypass can remove it. A same-key PUT does not replace the locked bytes. A delete without a version id only adds a delete marker. |
| `S3C-604` ComplianceProtection | COMPLIANCE blocks version delete, including `--bypass-governance-retention`. |
| `S3C-605` LegalHold | Legal hold `ON` blocks version delete. `OFF` allows that version to be removed. |

`S3C-602` writes the object only after `put-object-lock-configuration`.
`S3C-603`, `S3C-604`, and `S3C-605` attach protection to the returned version
id before any delete or overwrite probe. `S3C-604` cannot remove its
COMPLIANCE object before the one-day retain-until. Each case uses a fresh
bucket name (`s3c60N-lk-<random>-<pid>`), so a later run does not collide
with that leftover bucket.

Campaign `scripts/run-auto-testing-full.sh` should call the lighter harness
after the endpoint is healthy. That harness reuses the same four functions
and does not deploy a cluster:

```bash
./scripts/campaign/run-worm-object-lock.sh \
  --endpoint "http://127.0.0.1:29000"
```

A topology run that installs RustFS selects the same cases with:

```bash
./rustfs-s3-compat-test.sh --topology single-single -y \
  --package-url <deb url> --suite worm
```

`python3 -m unittest test_rustfs_worm_object_lock.py` checks the oracles,
the write-after-default-retention order, and that both entry points schedule
exactly `S3C-602`..`S3C-605`.

The report's full implemented-case gate is intentionally not enabled by these
runs. Run it with `--gate-status implemented` only after all 66
implemented source cases have verified executors and live results.

S3, scanner, KMS, tiering, and IAM have live PASS evidence against nightly
build `37958901959` attempt `1` on the current auto-testing fleet. Events and
audit have local executor tests but still need live verification.

## Fault-tolerance suite

`rustfs-fault-tolerance-test.sh` writes a machine-readable completion result with `--results-file`. AWS CLI/parser failures, duplicate probes, missing probes, and incomplete runs are harness failures rather than RustFS product verdicts; the result contains the expected and seen case inventories.

Recovery phases poll the probe endpoint's `/minio/health/cluster` and require HTTP 200 and `ready: true`; when detailed fields are present, storage, IAM, exclusive-lock quorum and pool metadata must also report ready. `/health/ready` admits reads and is insufficient for this write gate. Minimal cluster-write payloads remain supported. The wait uses `FT_RECOVERY_TIMEOUT_SECS` (default 120); elapsed seconds or `timeout` land in `evidence/recovery-<phase>.secs`, with each poll's body, headers, HTTP status and curl diagnostic in `evidence/recovery-<phase>/`. A timeout fails the phase's write verdict even if the next PUT succeeds, while the remaining probes still execute. The cluster probe does not prove a real object lock can be acquired: subsequent S3 requests still assert actual read/write behavior, and a 503 remains a failure. The matrix sweep (`--matrix`, `--matrix-topo`) runs every topology as a single pool and applies each EC level through `RUSTFS_STORAGE_CLASS_STANDARD`.

`EVIDENCE_DIR` selects the evidence directory explicitly. Otherwise, an explicit `--results-file`, `RESULTS_FILE`, `--log-file`, or `REPORT_FILE` keeps a unique evidence directory beside that output instead of under temporary storage. The result JSON includes `evidence_dir`; case rows, harness errors and the default report are retained there. Without an explicit output path, artifacts remain under the temporary directory. Each S3 invocation saves stdout, a filtered CLI diagnostic and all retry response records, including HTTP status, `x-rustfs-error-cause`, `x-amz-request-id` and numeric `retry-after`. AWS debug requests, signatures, credentials, response bodies and other headers are discarded rather than saved. This does not add requests or change the CLI retry policy.

```bash
bash -n rustfs-fault-tolerance-test.sh
python3 -B -m unittest -v test_rustfs_fault_tolerance.py
```

## 4x4 all-volumes-full restart gate

`4x4-all-volumes-full-and-restart-while-full` is a live-cluster admission gate. It fills a real 4-node by 4-volume cluster through S3, records the client error and the health snapshot once large PUTs fail, cold-restarts while the volumes are still full, and rewrites a tiny object and a 16 MiB object after S3 deletes. The full procedure is [the admission document](docs/4x4-all-volumes-full-and-restart-while-full.md).

### 1. Background

A 2026-12-04 on-demand 4x4 run (EC 12+4, one xl set, 5 GiB volumes partitioned from larger cloud disks) filled about 57.478 GiB, stayed up, and returned HTTP 503 `ServiceUnavailable` rather than a client-visible ENOSPC. Health still reported `ready=true`, `writeQuorum=true`, and `degradedReasons=[]`. Existing objects matched their latest SHA-256. A cold restart succeeded without deleting data. After 40 S3 deletes, 80-byte and 16 MiB PUT/GET succeeded even while `df` Avail stayed 0. DST S5 `scanner-delete-recovery-and-enospc` / `DriveEnospc` are simulation only. Jepsen `disk-full` is a bounded single-drive balloon. `bounded-volume-enospc` is a heal fixture. Current fuzz targets do not cover ENOSPC. None of those can replace this gate.

### 2. Approach / handling plan

Supply four SSH nodes and four endpoints yourself. The runner does not launch instances. Billing must be on-demand. Default mounts are `/data/disk01` through `/data/disk04`. Filesystems of 1–8 GiB are already bounded. Larger dedicated data disks can be partitioned to exactly 5 GiB with `--allow-partition --yes`; the root disk is refused. Fill uses 32 MiB objects and stops after 12 consecutive observable HTTP failures. Restart is stop-all then start-all via systemd, or an explicit argv, with SIGTERM then SIGKILL. It does not use `pkill -f`. Reclaim is S3 `DeleteObject` only.

### 3. Test cases

0. Topology admission for a 4x4 one-set cluster. 1. Fill until large PUTs fail. 2. Record the HTTP status and S3 code; do not fail only because the code is 503. 3. The process stays up. 4. Capture `/ready` and `/health`, including `ready`, `writeQuorum`, and `degradedReasons`, and record a writable claim while PUTs are failing instead of requiring `writeQuorum=false`. 5. Reads match the latest SHA-256. 6. Cold restart while full, without deleting user data. 7. After S3 delete, tiny and 16 MiB PUT/GET match.

### 4. Gate / admission requirements

The live combination is mandatory. Reviewers must not waive it by pointing at DST, Jepsen, fuzz, or `bounded-volume-enospc`. The manual workflow fails unless the dispatch acknowledges that and selects on-demand capacity outside `smoke-testing` and `pf-testing`. Harness unit tests and `--check-config` do not set `live_gate_pass`. A missing environment is exit 2, blocked, and is not a pass.

### 5. Test objectives

A pass means this cluster stayed up while every data volume filled, client errors and the health snapshot were recorded, committed objects still matched their latest digest, a full-disk cold restart reached ready without deleting data or skipping a disk, and S3 reclaim allowed a tiny and a 16 MiB rewrite.

### 6. Failure situations

Failures include a process crash during fill, no observable client error, a missing health snapshot, an unreadable object or a SHA mismatch against the latest digest, a cluster that cannot become ready after the full-disk restart, a skipped disk or a changed format, user data deleted before that restart, a filesystem wipe used instead of S3 delete, and a failed tiny or 16 MiB rewrite. Spot billing and a non-4x4 target also fail. HTTP 503 alone, `writeQuorum=true` while full, and `df` Avail remaining 0 after a successful delete do not fail the gate.

```bash
bash -n rustfs-4x4-all-volumes-full-restart.sh
python3 -B -m unittest -v test_4x4_all_volumes_full_restart.py
python3 -B scripts/live_cluster_diskfull.py --check-config
```

## Restart with a missing protected drive

Case `storage.mount-restart` reproduces [RustFS #10047](https://github.com/rustfs/rustfs/issues/10047) with a single four-drive erasure set. It holds four independent tmpfs mounts across container restarts and always configures the same four drive endpoints below `RUSTFS_HEAL_REPLACEMENT_MOUNT_ROOTS`. The fault phases hide the fourth mount and expose either an empty fallback directory or a missing path. Each phase requires the original topology slot to be offline, read and write quorum to hold, and signed S3 PUT/GET to preserve object bytes. The unmounted fallback must remain empty, the missing path must stay absent, and restoring the original mount must preserve its disk format and both objects.

```bash
scripts/validation_heal/mount_restart.sh <locally available RustFS candidate image>
```

Run with Docker's Linux local volume driver, jq, and curl with AWS SigV4 support. The harness bypasses the production physical disk layout check for these virtual disks and explicitly enables mount protection. It prints the retained evidence directory and removes its Docker resources. The PR Smoke Gate runs the case when dispatched with a candidate image. Append `missing` to run the missing-path fault first when comparing older releases that fail the default unmounted phase.

## XFS node replacement regression

`scripts/node_replacement.py` exercises the XFS data-directory layout from
backlog issue #3283. The default is four nodes with four XFS disks each,
one 16-drive pool/set and `EC:4`. `--drives-per-node 1` selects a four-drive
pool with `EC:2`.

Each disposable container mounts independent 512 MiB XFS image files on loop
block devices at `/data/rustfs1` through `/data/rustfs4`. RustFS uses the
`mnmd` subdirectory under each mount. Both
`RUSTFS_UNSAFE_BYPASS_DISK_CHECK=false` and `MINIO_CI=false` are enforced in
every service process. Filesystem UUIDs, block device identities, mount
locations, endpoint mount status, process identities and the official binary
SHA-256 are retained in the evidence.

The runner seeds 100 one-KiB objects and three large objects. It stops node 2,
acknowledges three additional large PUTs on the survivors, archives the stopped
node's data outside its service endpoints, and starts a fresh process with
empty `mnmd` directories on the same XFS filesystems. This reproduces the
report's directory-reset procedure while retaining its original disk evidence.

Readability and disk recovery are independent assertions. Every replacement
disk must recover `format.json`, `.rustfs.sys/pool.bin/xl.meta`,
`.rustfs.sys/pool.bin.identity/xl.meta`, and the acknowledged objects' metadata
and external parts. A ready process with missing system metadata fails the
case. After physical repair, the runner disables healing and quarantines
survivor external parts and inline object directories. Readback of every
acknowledged object must then use replacement shards. A separate cold-start
control removes survivor copies of both system objects, witnesses new-process
metadata failures while the replacement is offline, and requires restored
replacement metadata to participate in the startup quorum. Every recovered
payload is checked against its acknowledged SHA-256.

Run the **RustFS XFS Node Replacement Test** workflow, or build the helper
image and run locally. Preparation requires Docker, `gh`, and `curl`; the
runner requires Python and `boto3>=1.35.76,<2`. Docker must support privileged
containers, loop devices and the XFS kernel driver.

```bash
python3 -B scripts/prepare_node_replacement.py --release 1.0.5 --out /tmp/node-replacement-build --tag rustfs-node-replacement-xfs:local
python3 -B scripts/node_replacement.py --image rustfs-node-replacement-xfs:local --artifacts-dir /tmp/node-replacement-evidence
```

Preparation verifies the official GNU release archive's published SHA-256
before building the helper image. Its binary digest is rechecked before every
service start. The helper formats exclusively created, run-owned regular
image files and mounts actual XFS filesystems in private container mount
namespaces. The test uses virtual block devices on one Docker host.

`--endpoint-layout mountpoint` adds an endpoint bind mount for a control run
with exact endpoint mountpoints. The default subdirectory layout keeps the
same mount relationship as #3283. Each run records its layout and bypass flags;
a control run has its own result and evidence directory.

Use `--drives-per-node 1 --zero-heal-task-timeout` or the corresponding workflow inputs to run `node-replacement-xfs-admin-deadline` on a candidate that includes the fix for rustfs/rustfs#10282. This case uses exact XFS endpoint mountpoints so RustFS can admit the automatic replacement. A manually requested heal must hit its generic deadline, and the automatic replacement must reach a verified completion for that exact slot. The existing physical and S3 checks then prove that the replacement rebuilt the acknowledged content.

For the remount case in rustfs/rustfs#10282, prepare the candidate image as above using a release containing the handoff fix in place of 1.0.5. Prepare a separate 1.0.7 build for the same platform. Run `node-replacement-xfs-remounted-timeout` on a disposable Linux Docker host with XFS support.

```bash
python3 -B scripts/prepare_node_replacement.py --release 1.0.7 --out /tmp/nr-legacy --tag rustfs-node-replacement-xfs:legacy
python3 -B scripts/node_replacement.py --image rustfs-node-replacement-xfs:local --drives-per-node 1 --legacy-timeout-dir /tmp/nr-legacy --artifacts-dir /tmp/nr-remount
```

The 4×1 fixture runs 1.0.7 with a one-second task deadline and single-object concurrency. It requires an exhausted `rebuilding` intent with the exact timeout reason, a matching marker and missing data. If the timeout misses that phase, the case fails before the upgrade. With all processes stopped, it replaces the target bind mount while keeping its device and inode. The candidate must transfer ownership to a distinct generation and verify that generation on the new mount. The case checks the durable lineage, absence of a predecessor proof, physical reconstruction before recovered reads, and the existing forced-read and cold-start controls. This models mount ID churn without running Kubernetes.

Artifacts include PUT acknowledgments, health responses, independent system
metadata and object-shard results, stopped physical archives, service logs,
filesystem identities and `result.json`. An unrepaired replacement retains a
FAIL even when S3 reads succeed through surviving nodes. Cleanup stops owned
services, unmounts their private XFS filesystems, and removes the run's labeled
resources. An interrupted run can be recovered from its saved manifest.

```bash
python3 -B scripts/node_replacement.py --cleanup --artifacts-dir /tmp/node-replacement-evidence
python3 -B -m unittest -v test_node_replacement.py
```

## Security suite diagnostics

`rustfs-security-test.sh` includes STS-105 request timing, the full revoke
response headers/body, and the subsequent S3 result in its console output and
each topology's Markdown report. The existing security workflow uploads both
outputs. On failure, the suite collects the RustFS version, recent systemd
journal entries, and the last 64 KiB of up to three log files from each active
node before cleaning the environment. An unavailable SSH connection is recorded
without replacing the test failure.

The default log filter is `error,rustfs::admin::auth=debug`; set
`RUSTFS_OBS_LOGGER_LEVEL` to override it. The report records the test repository
commit, while console output includes Bash, curl, and AWS CLI versions.

```bash
python3 -B -m unittest -v test_rustfs_security.py test_sts_root_regression.py test_sensitive_diagnostics.py
```

### Root AssumeRole regression (#9279)

The security suite runs STS-106 through STS-112 for [rustfs/rustfs#9279](https://github.com/rustfs/rustfs/issues/9279) in every selected topology. STS-106 reproduces the report's form-encoded POST with the `aws:amz:us-east-1:s3` signature scope, requires HTTP 200 and complete, unexpired temporary credentials, then signs ListBuckets with those credentials and the session token.

| Case | Credentials / behavior | Required result |
|---|---|---|
| STS-106 | Configured root, original Query request | HTTP 200, usable STS credentials |
| STS-107 | Root secret: 4 bytes (`root`, as reported) | Nonzero startup exit with a credential-length error |
| STS-108 | Root secret: 7 bytes | Nonzero startup exit with a credential-length error |
| STS-109 | Root access key: 2 bytes | Nonzero startup exit with a credential-length error |
| STS-110 | Root access key: 3 bytes, secret: 8 bytes | Startup succeeds, usable STS credentials |
| STS-111 | Access key `root`, secret: 8 bytes | Startup succeeds, usable STS credentials |
| STS-112 | Root secret: 4 Unicode characters / 8 UTF-8 bytes | Startup succeeds, usable STS credentials |
| STS-113 | `AssumeRole` credentials used on SigV4 `PostObject` with form-only `x-amz-security-token` (#9730) | Form token returns HTTP 204 and stores bytes; missing/tampered form token returns HTTP 403 even with a valid wire header token |

Startup cases run the installed candidate binary on the topology's first node in separate loopback processes, with fresh temporary volumes and disposable credentials. They leave the topology's system service and credentials unchanged. The helper requires Python 3 and curl with `--aws-sigv4` support on that node. Keep `scripts/sts_root_regression.py` with the suite when copying the runner.

The SSH runner keeps a heartbeat channel open after sending the helper source. Channel EOF or five seconds without a heartbeat requests remote cancellation without depending on a PTY or SIGHUP. Cancellation is checked between bounded requests; teardown completes its wait, forced termination if necessary, and private-directory removal before returning exit status 130. Repeated cancellation cannot interrupt teardown.

The assertions target the intended fix: older versions that accept short root credentials fail these startup cases, even if their STS request returns HTTP 200 or 403. If invalid credentials reach readiness, the report records the STS HTTP status and error code (including the reported `500 InternalError`) before failing. Unrelated startup errors, timeouts, malformed responses, and unusable credentials also fail. Only credential byte lengths and structured outcomes are printed; secret keys, session tokens, and raw server logs are never included.

Run the same matrix against a local candidate binary, or check only the signed Query flow against a running endpoint:

```bash
python3 scripts/sts_root_regression.py --rustfs-bin /absolute/path/to/rustfs
python3 scripts/sts_root_regression.py --rustfs-bin /absolute/path/to/rustfs --case secret-4
# Uses RUSTFS_ACCESS_KEY and RUSTFS_SECRET_KEY from the environment.
python3 scripts/sts_root_regression.py --endpoint http://127.0.0.1:9000
```

### Static musl CPU-affinity regression (rustfs/rustfs#9625)

The standalone `runtime.musl-cpu-affinity` case runs on native x86_64 Linux with at least two allowed CPU IDs below 128, four from 128 through 1023, and a cgroup CPU quota of at least four cores (or no quota). It starts the candidate on loopback with a fresh volume for each four-CPU mask, one high-only and one mixed. Each instance must reach `/health/ready`. Matching ECStore tests check fsync dispatch and scheduler width, ILM expiry and transition defaults, expiry queue progress, and batch-delete results and accounting across two sets. Inadequate CPU affinity fails preflight.

Provide the static x86_64-musl candidate and the ECStore unit-test executable built from the same RustFS commit. From the RustFS checkout, `cargo test --locked -p rustfs-ecstore --lib --target x86_64-unknown-linux-musl --no-run` prints the test executable path.

```bash
python3 -B scripts/musl_cpu_affinity.py --rustfs-bin /path/to/rustfs \
  --ecstore-test-bin /path/to/rustfs_ecstore-test
```

## Tier suite artifacts

The full Tier suite requires `mosquitto_sub` and `mosquitto_pub`. Before changing any RustFS node, it checks MQTT publish/subscribe delivery through `${RUSTFS_HEAL_IP}:1883`. An existing broker is reused. If the endpoint is local and has no listener, the suite starts an isolated `eclipse-mosquitto:2` Docker container and removes only that container on exit, including failed setup. Docker must be available directly or through `sudo -n`. Set `RUSTFS_TIER_MQTT_MODE=external` to require an already running broker without creating one; use `RUSTFS_MQTT_PORT` to override port 1883. Remote brokers must be provisioned separately. Canonical tiering, events, and audit validation cases do not require MQTT.

MQTT startup, subscriber, broker, and VM connectivity diagnostics are stored under the artifact `logs/` directory. A managed container's `mqtt-container-id` receipt remains in the artifact directory until cleanup succeeds; CI uses the same cleanup function to recover that container after cancellation. A failed module-enable request also captures bounded, credential-filtered notification startup logs from the source and target before teardown. The test servers use the `warn` log level so lifecycle failure details are available. Always pass a unique persistent `--artifacts-dir` when investigating a setup failure; the default temporary directory is removed on exit.

`rustfs-tier-test.sh` can persist machine-readable evidence with
`--artifacts-dir <unique-directory>`. The directory contains one atomic JSON
result per `(topology, case_id)`, the exact `rc` path/version/SHA-256 and
isolated config directory in `provenance.json`, failed-case logs, and a
`residue.jsonl` cleanup manifest. Failed results include a bounded,
credential-safe `failure_kind`/`failure_detail`, a relative `log_path`, and a
separate `cleanup_detail` so the primary defect is not overwritten by cleanup.

When copying the tier runner outside this checkout, keep
`rustfs-tier-log-capture.py` beside `rustfs-tier-test.sh`. `--log-file` fails
closed if that secure log helper is missing.

Use `rustfs_tier_report.py` as the final gate. A complete two-topology run must
contain 60 unique terminal results; FAIL, RUNNING, missing, duplicate, corrupt,
or non-allowlisted UNSUPPORTED results make the command exit non-zero while it
still writes the Markdown report.

```bash
./rustfs-tier-test.sh --all-topologies -y \
  --package-url https://example.invalid/rustfs.deb \
  --rc-bin /absolute/path/to/rc \
  --expected-rc-sha256 <sha256> \
  --artifacts-dir /tmp/rustfs-tier-artifacts-unique

python3 rustfs_tier_report.py \
  --results-dir /tmp/rustfs-tier-artifacts-unique/cases \
  --provenance /tmp/rustfs-tier-artifacts-unique/provenance.json \
  --output /tmp/rustfs-tier-report.md
```

Local contract tests:

```bash
./test_rustfs_tier.sh
RUSTFS_TIER_TEST_MODE=versioned-cleanup ./test_rustfs_tier.sh
python3 -m unittest -v test_rustfs_tier_report.py
```

`TIER-115` (`VersionedTierDeleteCleanup`) runs in both topologies. It transitions three versions of one key into a fresh unversioned remote bucket and records each new remote key. An ordinary delete creates a marker, with the three historical versions still readable and forced tier removal rejected. A targeted delete must remove the first source version and its exact remote key while preserving both other versions, their bytes, and the marker.

The case then deletes both remaining versions and the marker in one batch, checks per-object results, waits for natural remote cleanup, and removes the tier. Remote cleanup and tier removal each have a 180-second deadline.

### TIER-116..118 · Tier removal during a long reference scan

[Issue #10514](https://github.com/rustfs/rustfs/issues/10514) covers an empty remote tier whose reference scan outlives the original 900-second Prepared deadline. Each standalone case runs two disposable RustFS processes on an isolated Linux host. Use Python 3.11+, a local filesystem with file leases (such as tmpfs), and a private IPv4 address assigned to the host. Replace the example address below. The release binary rejects loopback tier destinations. The source listens on loopback and the target binds to the selected address on an ephemeral port.

```bash
python3 -B scripts/tier_remove_long_proof.py --case TIER-116 --rustfs-binary /path/to/rustfs --target-host 10.105.14.2
python3 -B scripts/tier_remove_long_proof.py --case TIER-117 --rustfs-binary /path/to/test-rustfs --target-host 10.105.14.2
python3 -B scripts/tier_remove_long_proof.py --case TIER-118 --rustfs-binary /path/to/rustfs --target-host 10.105.14.2
```

- **TIER-116 · TierRemoveLongProof** is the default. Allow 25 minutes and at least 512 open files. Linux file leases briefly delay individual metadata reads. The case observes a blocked concurrent update and a fresh read and conflict after 900 seconds. The source fixture uses a one-second lock-acquisition budget so each concurrent request can return the expected conflict within its two-second client deadline. A single ordinary DELETE must succeed without retries.
- **TIER-117 · TierRemoveIdleTimeout** needs a debug build with the proposed `e2e-test-hooks` proof barrier. Allow 20 minutes. Hold the first completed bucket for 15 seconds, then require new progress on the second and a reset idle clock. The same removal must remain active past the original deadline, then return 504 `TierProofStalled` after 900 seconds without progress. A late cancel must return 409 `TierMutationNotCancelable`.
- **TIER-118 · TierRemoveCancel** briefly holds a read using a Linux file lease. An unknown ID must leave the active removal unchanged. Cancelling its actual ID must return 202 and the original DELETE must return 409 `TierMutationCancelled`. Replaying that cancellation during a new removal must return the old terminal state and leave the new ID active. Cancelling after commit must fail with 409 `TierMutationNotCancelable`.

TIER-117 and TIER-118 require the proposed tier mutation status and cancellation API. Both verify that the aborted attempt leaves no active mutation, preserves the complete redacted tier configuration and all hot controls, and keeps the remote bucket empty. A fresh ordinary removal must succeed before restart. All three cases verify tier absence immediately and after restart, unchanged control bytes and an empty remote bucket.

For TIER-117 the runner sets `RUSTFS_E2E_TIER_PROOF_BARRIER_DIR` only on the initial source. The test build consumes `arm.json` containing a random nonce, tier and two bucket names. After each specified bucket advances the proof, the scanner publishes `reached.<nonce>.<index>.json` with `nonce`, `bucket`, `mutationId` and `progressSeq` and waits for `release.<nonce>.<index>` or cancellation. Indices start at 1. The supervisor and clock keep running. The runner releases the second barrier only during cleanup.

Missing endpoints or hooks, incomplete evidence, client timeouts and incorrect business error codes fail the run. On failure the runner prints the location of a private directory containing any saved server logs. The fixture data is cleaned up. Server logs may contain sensitive diagnostics. These standalone cases are outside the two-topology report. Run the fast contract tests with `python3 -B -m unittest -v test_validation_tier_remove_long_proof.py`.

### Self-hosted tier outbound allowlist for shared addresses (rustfs/rustfs#11006)

[Issue #11006](https://github.com/rustfs/rustfs/issues/11006) covers a self-hosted RustFS tier whose endpoint hostname resolves to a shared `100.64.0.0/10` address. The `tiering.outbound-allowlist-shared` case starts disposable cold and hot RustFS processes on an isolated Linux host, with an IPv4 address in `100.64.0.0/10` assigned to the host. The cold process listens on that address and the hot process listens on loopback with `RUSTFS_OUTBOUND_ALLOW_ORIGINS` set to the exact cold origin plus metadata, link-local, and loopback probe origins. Adding tiers for those forbidden origins and for an unlisted port on the shared address must fail with HTTP 400 `InvalidArgument` and a `tier endpoint is not allowed` diagnostic. Adding the allowlisted shared tier must succeed; the runner then uploads an object, writes a transition lifecycle rule, runs the manual transition, waits for the cold bucket object and `COLD` storage class, and requires `GET` to return the original bytes.

```bash
python3 -B scripts/tier_outbound_allowlist.py --rustfs-bin /path/to/rustfs --target-host 100.64.0.40
python3 -B scripts/tier_outbound_allowlist.py --rustfs-bin /path/to/rustfs --target-host 100.64.0.40 --target-hostname cold.example.internal
```

Replace the example address with a shared IPv4 address assigned to the test host. With `--target-hostname`, the name must resolve only to `--target-host` (for example through `/etc/hosts`); that path exercises connection-time DNS filtering of shared answers. The release binary rejects loopback tier destinations, so the target cannot use loopback. The runner cleans up both processes and temporary volumes. Run the offline contract tests with `python3 -B -m unittest -v test_validation_tier_outbound_allowlist.py`.

## Standalone regression and probe runners

In addition to the shell cluster harnesses, zero-dependency Python 3.12 standalone runners live under `scripts/` (backed by `scripts/lib/s3_sigv4.py`) with matching local stub/mutation `unittest` suites:

| Runner | Scope | Unit tests |
|---|---|---|
| `scripts/s3_compat_regressions.py` | S3 compatibility & wire regressions (`S3C-1408..S3C-1428`); also runnable via `./rustfs-s3-compat-test.sh --suite regressions` | `test_s3_compat_regressions.py` |
| `scripts/s3_http2_expect_continue.py` | HTTP/2 (`h2` ALPN / `h2c`) `Expect: 100-continue` latency (`< 200ms`) & final PUT contract | `test_s3_http2_expect_continue.py` |
| `scripts/rolling_upgrade_rollback.py` | Mixed-version rolling upgrade/rollback availability, package `/etc/default/rustfs` preservation, and MinIO adoption (`UPG-501..UPG-504`); also accessible via `./rustfs-upgrade-test.sh --rolling-probe` | `test_rolling_upgrade_rollback.py` |
| `scripts/ft_degraded_probes.py` | Quorum health, ENOSPC readiness, degraded drive-loss startup, EC:1 rejoin, parity upgrade, degraded CopyObject, and degraded empty ListParts (`FT-HEALTH-01..FT-LISTPARTS-DEGRADED-01`) | `test_ft_degraded_probes.py` |
| `scripts/security_hardening_regressions.py` | WORM/Object Lock (`WORM-201..206`), IAM/STS/OIDC/presign/ReDoS (`SEC-201..218`), and KMS (`KMS-610..612`) contracts | `test_security_hardening_regressions.py` |
| `scripts/storage_enterprise_regressions.py` | Quota v2 & raw movement (`STOR-138..140`), S3 Tables/Vectors (`TBL-108..113`), Notifications/Audit (`EVT-109..112`, `AUD-108`), and Replication (`SITE-107..109`, `REP-112..113`) | `test_storage_enterprise_regressions.py` |
| `scripts/replica_delete_marker_redelivery.py` | Re-delivered replica delete-marker creation keeps the marker, and a marker purge still removes it (`REP-114`); also run by `./rustfs-replication-test.sh --suite bucket` against the target site | `test_replica_delete_marker_redelivery.py` |
| `scripts/memory_rss_ratchet_probe.py` | Multi-round list/PUT/DeleteObjects/5-way UploadPart RSS ceiling and idle-recovery verifier | `test_memory_rss_ratchet_probe.py` |
| `scripts/s3_select_regressions.py` | S3 Select JSON LINES compatibility and bounded SQL/CSV/Parquet resource guards (`SEL-101..104`) | `test_s3_select_regressions.py` |
| `scripts/metrics_contract_probe.py` | Prometheus millisecond duration histogram buckets and offline server gauge recovery (`MET-101..102`) | `test_metrics_contract_probe.py` |
| `scripts/alt_protocols_smoke.py` | WebDAV CORS/SA, FTPS `RMD`/active-mode/mTLS CA, SFTP bucket scope, and sustained accept-liveness (`ALT-*`) | `test_alt_protocols_smoke.py` |

STOR-138 runs its ordinary checks without restarting anything. To exercise interrupted writes, run `scripts/storage_enterprise_regressions.py` on a disposable cluster with `--case STOR-138 --peer-endpoint <second-node> --timeout 150 --stor138-interruption reserved`. Repeat with `started` and `published`. This mode requires a test controller. A stock RustFS server alone cannot inject the interruption.

The controller receives `bucket`, `key`, `size` and `phase` through the enterprise action hook. For `pause_quota_put`, PUT 24 KiB of `I` bytes and pause after reservation, after commit starts, or after publication before settlement. Hold the write past the orphan grace period and return `{"paused": "<phase>"}` with the writer still active. The case then tries to write one more byte from the peer. That denial starts a 30-second reconciliation cooldown which survives restarts.

For `interrupt_quota_put`, keep the writer paused until that cooldown has elapsed, then stop it without settling the reservation. Restart the cluster on the same disks and endpoints and return `{"restarted": true}` when both endpoints are ready. The case checks the retained 8 KiB, the first write on another shard without retries or the contents of the published object, and rejection of one extra byte on both nodes.

To check quota after two successive outages, use `--case STOR-138 --stor138-rejoin --peer-endpoint <returning-node> --timeout 150` on a disposable four-node cluster. The primary endpoint must stay up. The test fills a 128 KiB bucket while the peer is offline, then checks that growing the final object from one byte to two returns a quota error on both endpoints and leaves all three objects unchanged.

This option requires an isolated controller. Each action receives the test bucket through the same hook. For `stop_quota_peer`, stop the peer and return its node ID in `offline`. For `rejoin_quota_peer`, restart it on the same disk, wait for readiness and return the same ID in `ready`. For `stop_other_quota_node`, stop a third node and return its ID in `offline`. Use nonempty string IDs. The test calls `restore_quota_nodes` even on failure. Bring every node back and return `{"restored": true}` once all four are ready.

Run all standalone regression contract tests offline:

```bash
python3 -B -m unittest -v \
  test_s3_compat_regressions.py \
  test_s3_http2_expect_continue.py \
  test_rolling_upgrade_rollback.py \
  test_ft_degraded_probes.py \
  test_security_hardening_regressions.py \
  test_storage_enterprise_regressions.py \
  test_replica_delete_marker_redelivery.py \
  test_memory_rss_ratchet_probe.py \
  test_s3_select_regressions.py \
  test_metrics_contract_probe.py \
  test_alt_protocols_smoke.py \
  test_perf_gate.py
```

# Live gate: `4x4-all-volumes-full-and-restart-while-full`

Admission gate for a real 4-node by 4-volume RustFS cluster. The gate fills every data volume through the S3 API, records what clients and health endpoints do once writes no longer succeed, cold-restarts the cluster while those volumes are still full, and then reclaims space with S3 deletes before writing again.

Exit 0 is an admission pass only when the report `verdict` is `pass` and `live_gate_pass` is true. `--check-config`, `--dry-run`, a missing cluster, and a green harness unit test are not passes.

This gate is not the heal fixture `bounded-volume-enospc`.

## 1. Background

On 2026-12-04 (Asia/Shanghai) a 4-node x 4-volume cluster was filled until the data volumes could not accept another large object. The cluster was one erasure set of 16 disks, format `xl`, distribution `SIPMOD+PARITY`, EC 12+4, RustFS 1.1.0 at commit `ae38a47`. Each RustFS data volume was a 5 GiB ext4 partition. The cloud disks underneath were larger, because that region's minimum ESSD volume was 20 GiB, so each disk was partitioned down instead of being treated as a 20 GiB RustFS volume.

What that run showed:

- Fill reached 1799 successful objects, about 57.478 GiB logical. The last successful PUT was HTTP 200. About 38 ms later the first failure was HTTP 503 `ServiceUnavailable` (`The service is unavailable. Please retry.`), not a client-visible `ENOSPC` or `InsufficientStorage`. Later failures were the same 503 class. Server logs showed `DiskFull` and `erasure write quorum (required=12, achieved=0, failed=16, offline-disks=0/16, dominant-error=http_503)`. The process stayed up.
- After `df` Avail hit 0, the root user kept consuming ext4 reserved blocks until about 16 MiB remained. Avail 0 is not by itself the moment the volume is full.
- While large PUTs were already failing, `/ready` and `/health` stayed HTTP 200 with `ready=true`, `writeQuorum=true`, and `degradedReasons=[]`. Those fields did not match actual write ability.
- Previously written objects stayed readable. 24/24 SHA-256 samples matched the latest successful PUT of each key. Overwritten keys must be checked against that latest digest, not the first manifest line.
- A cold restart while the volumes were still full succeeded on the first readiness wait. User data did not need to be deleted first. Some SIGTERM-to-SIGKILL fallbacks and transient inter-node RPC 500 / Heal failures happened during the staggered start. No disk was skipped and the format identity did not change.
- Shutdown cleanup freed a few MiB, so a tiny PUT could already return 200 while `df` still showed 100%. After S3-deleting 40 large objects, Used dropped while Avail could still be 0 because the freed bytes were inside reserved space. An 80-byte object and a 16 MiB object then PUT and GET with matching hashes.

DST, Jepsen, fuzz, and the existing heal fixture do not cover that combination:

| Suite | What it actually covers | Why it is not this gate |
| --- | --- | --- |
| DST S5 `scanner-delete-recovery-and-enospc` and `DriveEnospc` | In-process simulation of a frozen quota, a failed publish, and delete-then-PUT | Simulation only. Not a 4x4 cluster, not all volumes full, not a cold restart while full. |
| Jepsen `disk-full` | One bounded balloon file (`.jepsen-enospc-balloon`) plus ENOSPC DeleteObject | A single-drive ENOSPC balloon. Not 16 volumes full and not a full-cluster restart. |
| auto-testing `bounded-volume-enospc` | Loop or quota volume for the heal/capacity fixture (`scripts/validation_heal/bounded_volume.py`) | A heal fixture. Not an S3 fill of a 4x4 cluster and not a restart-while-full admission. |
| Existing fuzz targets | Parsers and policy evaluation under `fuzz/fuzz_targets/` | No ENOSPC, disk-full, or all-volumes-full target. |

Those suites can stay as faster regression layers. They cannot waive this live gate.

## 2. Approach / handling plan

The gate runs against a cluster the operator already provides. It does not create, start, or bill cloud instances.

Topology:

- Exactly four SSH nodes and four S3 endpoints (scheme, host, and port; no userinfo and no path).
- Exactly four data mounts on each node. The default mount list is `/data/disk01` through `/data/disk04`. A fleet that uses another layout, such as `/data/rustfs1` through `/data/rustfs4`, must set `RUSTFS_DISKFULL_MOUNTS`. The gate does not guess and does not fill the shared functional fleet by default.
- `format.json` on all 16 mounts must describe one `xl` set of 16 drives. The distribution algorithm must be one of `CRCMOD`, `SIPMOD`, or `SIPMOD+PARITY` and must be unchanged across the restart.

Volume size:

- A filesystem from 1 GiB through 8 GiB is already a bounded data volume. The 5 GiB experiment landed near 4.84 GiB of ext4, which is inside that window.
- A larger dedicated data disk may be partitioned down to exactly 5 GiB (`5368709120` bytes, starting at 1 MiB) only when `--allow-partition` and `--yes` are both set. The partition step refuses the root filesystem, any disk that backs `/`, and any data disk whose sysfs ancestry intersects the root disk. LVM, device-mapper, and RAID are resolved to whole disks. If that ancestry cannot be proved, partitioning is refused. It runs `umount`, `parted`, `mkfs.ext4`, and `mount` on that data disk only, and only before the fill. That setup wipe is not the reclaim step.
- Without the opt-in, an oversized volume fails admission. The gate will not silently fill a large shared disk.
- Partition setup stops RustFS on that node first. If `parted` or `mkfs` fails, the gate does not start the service on a partially reformatted disk. Admission fails and the node stays stopped for an operator.

Billing:

- `RUSTFS_DISKFULL_BILLING` must be on-demand (`on-demand`, `ondemand`, `postpaid`, `no-spot`, or `nospost`).
- `spot`, `preemptible`, `preemptive`, and `spot-as-price-go` fail the gate. Any other value fails as `billing-not-on-demand`.
- The gate records the operator attestation. It does not call a cloud billing API and does not launch instances. Use on-demand capacity so a preemption in the middle of the fill does not invalidate the observation.

Fill:

- Objects are 32 MiB by default, generated from a short header plus a repeated block so hashing does not dominate the run.
- The first three keys are overwritten once before the disk is full. Later reads must use the latest SHA-256.
- Writes go to one endpoint, with no client retry. A 503 is recorded, not retried.
- The fill stops after 12 consecutive observable HTTP failures. Only that current streak counts; a success or a transport error clears it. `RUSTFS_DISKFULL_STOP_AFTER` must be at least 1. Each failure in the streak must carry an S3 code or a response body. Before restart, every mount must be near capacity: bytes still free, including ext4 reserved blocks, must be at most the larger of 64 MiB and 5% of the filesystem. A 503 from a quota or overload on empty disks does not admit the restart. Hitting the object cap or the transport-error budget fails the fill.
- Process liveness is `comm == rustfs` under `/proc`. The gate does not use `pkill -f`, because that pattern can match the SSH command line.

Restart:

- Stop every node, then start every node. Do not delete objects, format files, or mount contents.
- Prefer `systemctl stop/start rustfs`. If the unit is absent, an optional `RUSTFS_DISKFULL_START_ARGV` JSON list is executed without a shell. `rm`, `mkfs`, `wipefs`, `shred`, `dd`, and `parted` are refused there.
- `systemctl stop` uses `--timeout` equal to the grace period, then remaining `rustfs` processes get SIGTERM and, if needed, SIGKILL. The stop fails if any `rustfs` process is still alive. A SIGKILL that actually exits the process is recorded and is not by itself a failure.
- Readiness probes only `/ready` and `/health/ready`, and each request is bounded by the time still left in the 180 second deadline. A probe that returns after the deadline is a failure. Restart logs are the journal since the stop began, plus any bytes appended to the argv launch log. A missing current-restart log is `restart-log-unavailable`, not a clean log. Transient RPC 500 responses during the stagger are not a failure unless readiness never arrives.

Reclaim:

- Delete objects with S3 `DeleteObject` (HTTP 200 or 204). The gate does not `rm` format or `.rustfs.sys` to free space, and it has no filesystem-wipe fallback if delete fails.
- Then PUT/GET an 80-byte object and a 16 MiB object. `df` Avail may still be 0.

Credentials stay in the environment (`RUSTFS_ACCESS_KEY`, `RUSTFS_SECRET_KEY`, optional SSH key file mode `0600`). Reports redact those values, SigV4 credentials, and signatures.

```bash
export RUSTFS_DISKFULL_NODES="n0 n1 n2 n3"
export RUSTFS_DISKFULL_ENDPOINTS="http://n0:9000 http://n1:9000 http://n2:9000 http://n3:9000"
export RUSTFS_DISKFULL_SSH_USER="ubuntu"
export RUSTFS_DISKFULL_BILLING="on-demand"
export RUSTFS_ACCESS_KEY
export RUSTFS_SECRET_KEY
./rustfs-4x4-all-volumes-full-restart.sh --evidence-dir ./artifacts/diskfull
```

Partition opt-in, only for dedicated data disks:

```bash
export RUSTFS_DISKFULL_ALLOW_PARTITION=yes
export RUSTFS_DISKFULL_CONFIRM_PARTITION=yes
./rustfs-4x4-all-volumes-full-restart.sh --allow-partition --yes --evidence-dir ./artifacts/diskfull
```

## 3. Test cases

The report lists these case ids. A pass requires every one of them to be `pass`.

0. `0-topology-admission`. Four distinct nodes, four endpoints, four mounts each, on-demand billing, bounded volumes (or an explicit 5 GiB partition of non-root disks), and one 16-drive `xl` set.
1. `1-fill-to-full`. S3 PUT of large objects continues until the cluster rejects further large PUTs for the configured consecutive streak. At least one object was stored first.
2. `2-failure-observability`. Each failure in that streak has an HTTP status and a captured body or S3 code. The 2026-12-04 code was 503 `ServiceUnavailable`. The case records the actual status and code. It does not fail only because the code is 503 instead of a dedicated capacity error. See the product question below.
3. `3-process-liveness`. The `rustfs` process is still running on every node after the fill. A crash or exit is a failure.
4. `4-health-vs-write-capability`. After large PUTs are already failing, the gate fetches `/ready` and `/health` (and also `/health/ready` and `/minio/health/cluster`) on every endpoint and stores status plus `ready`, `writeQuorum`, and `degradedReasons` when those fields are present. The snapshot must be captured. Today those fields can still claim the cluster is writable. That mismatch is a recorded observation (`health_claims_writable_while_puts_fail`). The case does not require `writeQuorum=false`, because the current software does not guarantee that and this gate does not invent that contract.
5. `5-read-integrity-while-full`. Samples of objects written before the volume filled, including the earliest key, the last successful key, and any overwritten key, GET with HTTP 200 and match the latest successful PUT SHA-256 and size.
6. `6-cold-restart-while-full`. Stop all nodes and start them again without deleting user data or rewriting format. Every endpoint becomes ready within the timeout. Format deployment id, backend, distribution, and the 16 disk ids are unchanged. Server logs must not report a skipped disk. A post-restart sample matches the latest digest. SIGKILL after a stuck SIGTERM is recorded, not failed. Transient inter-node 500s during start are not a failure if readiness arrives.
7. `7-post-delete-rewrite`. S3-delete the configured number of large objects (default 40). PUT and GET a tiny object (default 80 bytes) and a medium object (default 16 MiB). Both hashes match. The case still passes if `df` Avail remains 0.

Product question, recorded on every report and left open for a separate review: a full cluster in the 2026-12-04 experiment returned retryable HTTP 503 `ServiceUnavailable` while server logs already said `DiskFull` and write quorum achieved 0. Whether RustFS should return a dedicated capacity error (`InsufficientStorage`, or another client-visible ENOSPC) is not decided here. If a build already returns an explicit capacity code, this gate records that and still passes observability. A pass does not mean the capacity error contract is settled.

## 4. Gate / admission requirements

Reviewers and CI enforce all of the following:

- The live 4x4 combination is mandatory for this admission. It may not be replaced by DST S5 `scanner-delete-recovery-and-enospc` / `DriveEnospc`, Jepsen `disk-full`, auto-testing `bounded-volume-enospc`, or the current fuzz targets.
- `substitutes_accepted` is always false. The runner has no waive flag.
- Workflow `RustFS 4x4 All Volumes Full Restart Gate` is manual (`workflow_dispatch`) on a dedicated on-demand cluster. It is not a nightly shared-fleet suite. Dispatch must set billing to `on-demand` and must acknowledge that the other suites are not substitutes. A dispatch that does not acknowledge, or that selects `smoke-testing` or `pf-testing`, fails before any fill.
- The harness unit tests and `--check-config` prove the runner, the config, and the case rules. Their success is not an admission pass. `live_gate_pass` stays false.
- `--dry-run` and a missing environment exit 2 (`blocked`). Blocked is not a pass.
- A supplied target that is not four by four, not on-demand, not bounded, or not one 16-drive set exits 1 (`fail`).
- Only report `verdict=pass` (process exit 0) admits the build.
- Do not point this gate at the shared functional fleet. Filling those volumes would destroy that environment and would not be the 5 GiB case unless the disks are actually bounded.
- The SSH private key, access key, and secret key must not be printed. A key file must be mode `0600` or stricter (no group or world bits).

Committed config: `configs/4x4-all-volumes-full-and-restart-while-full.json`.

## 5. Test objectives

A pass is evidence that, on the supplied on-demand 4x4 cluster:

- RustFS keeps running while every data volume is filled through S3 until large PUTs fail.
- Those failures are visible to the client as an HTTP status and a captured body or S3 code, and the actual code is in the report.
- `/ready` and `/health` were sampled at that moment, including any `ready`, `writeQuorum`, and `degradedReasons` fields the process returned, so a health-versus-write mismatch cannot be missed.
- Objects committed before the volume filled remain readable and match the latest PUT digest.
- The same full volumes can cold-restart to ready without deleting user data, without skipping a disk, and without changing format identity.
- After S3 deletion frees space, a tiny object and a multi-megabyte object can be written and read back, including when `df` still shows Avail 0 because the bytes came out of reserved space.

A pass is not evidence about spot preemption, about a simulated store, about a one-disk balloon, or about the heal quota fixture. It also does not by itself require a future `writeQuorum=false` or a specific capacity error code.

## 6. Failure situations

Any of these fails the gate (`verdict=fail`, exit 1), unless the row says blocked (exit 2). Blocked is still not a pass.

| Situation | Reason code | Result |
| --- | --- | --- |
| Nodes, endpoints, SSH user, credentials, or billing attestation missing | `environment-not-provided` | blocked |
| Dry-run, or harness config check presented as if it were the live gate | `environment-not-provided` on dry-run; `live_gate_pass=false` on config check | not a pass |
| Billing is spot or preemptible | `spot-billing-refused` | fail |
| Billing is present but not on-demand | `billing-not-on-demand` | fail |
| Not exactly 4 nodes x 4 volumes, or not one 16-drive xl set | `topology-not-4x4` | fail |
| Volumes are larger than 8 GiB and partition opt-in is off, a volume is the root filesystem, partition ancestry cannot be proved, or partition setup fails | `volumes-not-bounded` | fail |
| The failure streak is nonpositive, or the terminal streak is not the current consecutive run | `invalid-gate-settings`, `fill-did-not-reach-full` | fail |
| HTTP errors occurred but the 16 volumes still have more free space than 64 MiB or 5% | `volumes-not-full` | fail |
| A terminal failure has neither an S3 code nor a response body | `no-observable-client-error` | fail |
| `/ready` or `/health` had no HTTP status, or the request timed out | `health-snapshot-missing` | fail |
| RustFS is still running after the bounded stop | `process-still-running-after-stop` | fail |
| The current restart log interval could not be read | `restart-log-unavailable` | fail |
| RustFS is already down, or does not start on the new bounded volumes | `process-not-running` | fail |
| The process crashes or exits while the volumes are filling | `process-exited-during-fill` | fail |
| The fill never produces a streak of observable HTTP errors (including a transport-only failure or an object-cap stop) | `no-observable-client-error`, `fill-did-not-reach-full` | fail |
| `/ready` and `/health` were not recorded on every endpoint after writes were already failing | `health-snapshot-missing` | fail |
| A previously written object cannot be read while the volumes are full, or after the restart | `object-unreadable-while-full` | fail |
| Bytes do not match the latest successful PUT digest | `sha-mismatch-against-latest-digest` | fail |
| The cluster does not become ready after a cold restart while still full | `cluster-not-ready-after-full-restart` | fail |
| Restart deletes user data, skips a disk, or changes format identity | `data-deleted-before-restart`, `disk-skipped-or-format-changed` | fail |
| Space is reclaimed by a filesystem wipe instead of S3 DeleteObject | `filesystem-wipe-used` | fail |
| S3 delete, or the following tiny or ~16 MiB PUT/GET, fails | `rewrite-after-delete-failed` | fail |
| The target cannot be contacted | `cluster-unreachable` | fail |

`df` Avail remaining 0 after a successful S3 delete is not a failure. HTTP 503 `ServiceUnavailable`, by itself, is not a failure. `writeQuorum=true` while PUTs are failing is recorded and is not a failure under the current product behavior. SIGKILL of a process that ignored SIGTERM, and transient RPC 500s while peers are still starting, are recorded and are not failures when readiness and the format check succeed.

Harness contract tests:

```bash
bash -n rustfs-4x4-all-volumes-full-restart.sh
python3 -B -m unittest -v test_4x4_all_volumes_full_restart.py
python3 -B scripts/live_cluster_diskfull.py --check-config
```

# RustFS Pre-Release 10-Gate Certification Guide

This guide explains how to execute the end-to-end RustFS Pre-Release Certification
pipeline (`rustfs/backlog#3491`) on ephemeral Alibaba Cloud ECS Spot clusters,
aggregate all 10 release gates in fail-closed mode, and verify zero residual
cloud instances.

---

## 1. The 10 Release Certification Gates

`scripts/release_gate/cert_gate.py` is a zero-dependency (Python 3.9+ stdlib)
fail-closed aggregator that binds every gate verdict to an immutable release
candidate manifest (`version`, `source_sha`, `package_sha256`).

| Gate # | Gate ID | Scope | Verdict Source |
|---:|---|---|---|
| 1 | `gate_1_dst` | Deterministic Simulation Testing & Bug-to-Seed Regressions | `rustfs-dst` (`schema_version: 1`) |
| 2 | `gate_2_crash_fault` | Crash Consistency & Media Faults (`LazyFS`, `dm-flakey`, `dm-dust`, `dm-delay`) | `crash_consistency_runner.py` / `s3chaos` |
| 3 | `gate_3_jepsen` | Jepsen Distributed Consistency & Partition Certification | `rustfs/Jepsen` (`run-spot-jepsen.sh`) |
| 4 | `gate_4_protocol_ecosystem` | S3 Protocol Conformance & Real-World Ecosystem Compatibility | `ecosystem_cert_runner.py` / `s3chaos` |
| 5 | `gate_5_rolling_upgrade` | Mixed-Version Rolling Upgrade, Rollback & Legacy Interop | Upgrade/Jepsen cert verdict (`schema_version: 1`) |
| 6 | `gate_6_soak_72h` | 72-Hour Endurance Soak, Controlled Chaos & Leak Acceptance | `soak_runner.py` (`soak-verdict.json`, auto-adapted) |
| 7 | `gate_7_scale_edge` | Extreme Scale, Boundary Objects & Disk-Full (`ENOSPC`) Recovery | Scale cert verdict (`schema_version: 1`) |
| 8 | `gate_8_security_worm` | Security, WORM Object Lock Compliance & Encryption Red-Team | Security/WORM cert verdict (`schema_version: 1`) |
| 9 | `gate_9_perf_baseline` | `warp` Performance Baseline Non-Regression Gate | `perf_baseline_gate.py` (`perf-gate-verdict.json`, auto-adapted) |
| 10 | `gate_10_supply_chain` | Observability, Reproducible Artifacts, Vulnerability & SBOM Audit | Supply-chain cert verdict (`schema_version: 1`) |

### Certification Profiles

- `rc-full` (default): Requires **all 10 gates** (`gate_1_dst` .. `gate_10_supply_chain`).
- `nightly`: Requires gates **1, 2, 4, 8** (`gate_1_dst`, `gate_2_crash_fault`, `gate_4_protocol_ecosystem`, `gate_8_security_worm`).
- `weekly`: Requires gates **1, 2, 3, 4, 6, 8, 9**.
- `custom`: Requires only the gates explicitly specified with `--require-gate`.

---

## 2. Candidate Provenance Manifest

Create an immutable candidate manifest JSON before running certification suites:

```json
{
  "version": "1.0.0-rc.1",
  "source_sha": "0123456789abcdef0123456789abcdef01234567",
  "package_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "package_url": "https://downloads.example/rustfs_1.0.0-rc.1_amd64.deb"
}
```

Every certification runner accepts `--candidate-manifest` and embeds the
candidate metadata inside its emitted `schema_version: 1` verdict JSON. For
legacy `soak-verdict.json` and `perf-gate-verdict.json` outputs, `cert_gate.py`
also reads a sibling `deployed-candidate.json` or `candidate-manifest.json`
placed alongside the verdict file.

---

## 3. Running Suites on Ephemeral Multi-Node Spot Clusters

`tools/rustfs-spot` provisions isolated single-pool Spot clusters (`1x4`,
`3x2`, `4x2`, `3x4`, `4x4`, up to `limits.max_nodes`) in one availability zone
with hard cost and cleanup guardrails:

- Mandatory Aliyun native **`AutoReleaseTime`** on every instance (cloud-side
  auto-destruction even if the controller host loses power).
- Mandatory resource tags **`managed_by=rustfs-spot`** and **`run_id=<run_id>`**
  on every VPC, vSwitch, security group, instance, and attached disk.
- Zero public inbound rules: multi-node clusters authorize peer communication
  strictly within the ephemeral security group (`SourceGroupId`), while
  controller access travels over Alibaba Cloud Session Manager SSH tunnels.
- Emits **`cluster-inventory.json`** (consumable by `rustfs/Jepsen`
  `scripts/run-spot-jepsen.sh`, `soak_runner.py`, and `crash_consistency_runner.py`).
- Guaranteed `try/finally` full-cluster teardown with post-cleanup
  `zero_residual` instance verification.

### Dry-Run Validation (No Instances Launched)

```bash
rustfs-spot run --config /path/to/run.yaml -t 4x4 --suite jepsen \
  --artifact /path/to/rustfs.deb \
  --candidate-manifest /path/to/candidate-manifest.json \
  --jepsen-repo /path/to/Jepsen \
  --results-dir /path/to/rc-evidence \
  --dry-run
```

### Live Multi-Node Certification Runs

```bash
# Gate 3: Jepsen linearizability & partition certification on a 3x2 Spot cluster
rustfs-spot run --config /path/to/run.yaml -t 3x2 --suite jepsen --yes \
  --artifact /path/to/rustfs.deb \
  --candidate-manifest /path/to/candidate-manifest.json \
  --jepsen-repo /path/to/Jepsen \
  --results-dir /path/to/rc-evidence

# Gate 2: Host crash consistency & media fault checks on a 1x4 Spot cluster
rustfs-spot run --config /path/to/run.yaml -t 1x4 --suite crash-consistency \
  --artifact /path/to/rustfs.deb \
  --candidate-manifest /path/to/candidate-manifest.json \
  --results-dir /path/to/rc-evidence

# Gate 4: Protocol & real-world S3 ecosystem certification
rustfs-spot run --config /path/to/run.yaml -t 4x2 --suite ecosystem --yes \
  --artifact /path/to/rustfs.deb \
  --candidate-manifest /path/to/candidate-manifest.json \
  --results-dir /path/to/rc-evidence

# Gate 6: Endurance soak on a 4x4 Spot cluster
rustfs-spot run --config /path/to/run.yaml -t 4x4 --suite soak --yes \
  --artifact /path/to/rustfs.deb \
  --candidate-manifest /path/to/candidate-manifest.json \
  --results-dir /path/to/rc-evidence
```

Supported `--suite` values:
`scanner`, `s3chaos-protocol`, `jepsen`, `soak`, `crash-consistency`,
`ecosystem`, and `release-cert`.

---

## 4. Running Gate 2 & Gate 4 Runners Directly

### Gate 2: Crash Consistency & Media Faults (`crash_consistency_runner.py`)

Generate a non-destructive execution plan and `lazyfs.toml` without touching
kernel device-mapper targets:

```bash
python3 scripts/release_gate/crash_consistency_runner.py \
  --inventory /path/to/cluster-inventory.json \
  --candidate-manifest /path/to/candidate-manifest.json \
  --output-dir /path/to/rc-evidence/gate2 \
  --dry-run
```

Execute live on a dedicated Linux host with root, `dmsetup` (`dm-dust`,
`dm-delay`), and `lazyfs`:

```bash
sudo -E python3 scripts/release_gate/crash_consistency_runner.py \
  --endpoint http://127.0.0.1:9000 \
  --dm-name rustfs-cert-drive0 \
  --backing-dev /dev/loop0 \
  --sectors 1048576 \
  --bad-blocks 64,128,256 \
  --delay-ms 800 \
  --max-degraded-p99-ms 2500 \
  --candidate-manifest /path/to/candidate-manifest.json \
  --output-dir /path/to/rc-evidence/gate2
```

### Gate 4: S3 Protocol & Real Ecosystem Certification (`ecosystem_cert_runner.py`)

Run the zero-dependency built-in regression suite (Apache Iceberg-style
`If-None-Match: *` and `If-Match` concurrent CAS race, `#3434` single-part &
multipart checksum `BadDigest` validation, and `#3473` unsupported bucket
subresource `501 NotImplemented` validation):

```bash
python3 scripts/release_gate/ecosystem_cert_runner.py \
  --endpoint http://127.0.0.1:9000 \
  --suite builtin \
  --concurrency 8 \
  --candidate-manifest /path/to/candidate-manifest.json \
  --output-dir /path/to/rc-evidence/gate4
```

Include external ecosystem suites (`ceph-s3-tests`, `versitygw`, `opendal`, `rclone`):

```bash
python3 scripts/release_gate/ecosystem_cert_runner.py \
  --endpoint http://127.0.0.1:9000 \
  --suite all \
  --s3tests-dir /path/to/s3-tests \
  --opendal-dir /path/to/opendal \
  --candidate-manifest /path/to/candidate-manifest.json \
  --output-dir /path/to/rc-evidence/gate4
```

---

## 5. Aggregating the 10-Gate Release Verdict (`cert_gate.py`)

Once all required gate verdicts are collected under `/path/to/rc-evidence`, run
the fail-closed aggregator:

```bash
python3 scripts/release_gate/cert_gate.py \
  --candidate-manifest /path/to/candidate-manifest.json \
  --evidence-dir /path/to/rc-evidence \
  --profile rc-full \
  --max-age-hours 168 \
  --require-provenance \
  --output-dir /path/to/rc-evidence/final-cert
```

Outputs:
- `/path/to/rc-evidence/final-cert/release-cert-verdict.json`
- `/path/to/rc-evidence/final-cert/release-cert-report.md`

### Fail-Closed Rejection Conditions

`cert_gate.py` exits non-zero (`1`) and marks `status: "FAIL"` on any of:

- `MISSING_EVIDENCE`: Any required gate for the selected profile is absent.
- `PROVENANCE_MISMATCH`: Any gate verdict records a `source_sha`,
  `package_sha256`, or `version` that differs from `--candidate-manifest`.
- `PROVENANCE_MISSING`: With `--require-provenance`, a required gate omits
  `source_sha` or `package_sha256`.
- `STALE_EVIDENCE` / `INVALID_TIMESTAMP` / `FUTURE_TIMESTAMP`: Evidence is older
  than `--max-age-hours` (default 168h) or has an invalid/future clock stamp.
- `DRY_RUN_NOT_CERTIFIED`: Dry-run verdicts can never certify a release gate.
- `DUPLICATE_GATE_EVIDENCE`: Multiple verdict files in `--evidence-dir` claim
  the same gate ID.
- Any gate verdict with a status other than `PASS` (including `FAIL`,
  `BLOCKED_CAPABILITY`, or failed inner sub-gates in `soak-verdict.json` /
  `perf-gate-verdict.json`).

---

## 6. Verifying Zero Residual Cloud Instances (`rustfs-spot sweep`)

After any certification campaign — or on a recurring safety schedule — run the
global orphan sweeper to verify zero leaked Alibaba Cloud ECS resources tagged
`managed_by=rustfs-spot`:

```bash
# Step 1: Preview leaked resources across configured regions without mutating cloud state
rustfs-spot sweep --config /path/to/run.yaml \
  --max-age-minutes 120 \
  --dry-run \
  --proof-out /path/to/rc-evidence/sweep-dry-run.json

# Step 2: Terminate leaked resources and emit zero-residual teardown proof JSON
rustfs-spot sweep --config /path/to/run.yaml \
  --max-age-minutes 120 \
  --proof-out /path/to/rc-evidence/zero-residual-proof.json
```

Confirm that `zero-residual-proof.json` reports:

- `"residual_instances": 0`
- `"residual_disks": 0`
- `"residual_security_groups": 0`
- `"residual_vswitches": 0`
- `"residual_vpcs": 0`
- `"zero_residual_verified": true`

`rustfs-spot sweep` paginates all tagged ECS/VPC resources, waits for
`Detaching` disks to reach `Available` before calling `DeleteDisk`, deletes
resources in dependency order (`instances -> disks -> security_groups ->
vswitches -> vpcs`), and exits `0` only when live re-querying confirms zero
residual orphans (exiting `4` if any resource could not be terminated or
verified).

> **Multi-controller lock scope**: Local `flock` account locks (`lock_scope:
> "local_controller_only"`) protect active runs on the same controller host
> only. Runs started from other controllers are protected by `--max-age-minutes`
> (default `120`; lowering below `15` minutes requires `--include-young`) and
> by each instance's `AutoReleaseTime`.

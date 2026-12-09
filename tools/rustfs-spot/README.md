# RustFS Spot testing

This tool parses RustFS cluster layouts and queries Alibaba Cloud Spot inventory
and hourly prices using an existing local `aliyun` CLI profile. The `run`
command deploys an isolated ephemeral single- or multi-pool Spot cluster
(`1x4`, `3x2`, `4x2`, `3x4`, `4x4`, `3x2+3x2`, `4x4+4x4`, `4x4+4x8+8x8`, up to
`limits.max_nodes`), optionally performs staged pool expansion with bit-exact
SHA-256 dataset verification (`--staged-expansion` / `--suite pool-expansion`),
runs validation or release certification suites, and verifies zero-residual
resource release. The `sweep` command audits and cleans up leaked
`managed_by=rustfs-spot` cloud resources and emits a machine-readable
zero-residual proof JSON. The planning commands use read-only cloud operations.

## Install and run

Run these commands from the `auto-testing` checkout with Python 3.10 or newer.
Use an existing Alibaba Cloud CLI profile backed by a dedicated RAM user or
role. The example names the local profile `rustfs-spot`.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e tools/rustfs-spot

rustfs-spot parse -t '16x24+8x4'
rustfs-spot plan --offline -t '32x16'
rustfs-spot inventory --config tools/rustfs-spot/config.example.yaml -t '1x4' --region ap-northeast-1
rustfs-spot price --config tools/rustfs-spot/config.example.yaml -t '1x4' > plan.json
```

`price` is an alias for `plan`. Both return JSON. Pass `--region` more than once
to narrow the configured candidate regions. Without `--config`, the CLI uses
`~/.config/rustfs-spot/config.yaml` when present. Set `cloud.expected_account_id`
if the profile must be restricted to a specific account.

## Topology and scope

- `NxM` and `NnMd` specify N nodes and M data disks per node.
- `A+B` specifies multiple pools in one cluster. `K*(A+B)` requests K independent
  copies of that cluster. `4*100n` leaves the data disk count unspecified unless
  `topology.default_disks_per_node` is set. Presets expand to these expressions.
- Inventory reports categorical sale status for the configured instance types.
  A closed listing stays in the evidence and is excluded from pricing. An
  available listing does not establish capacity for the requested number of
  nodes or the account's quotas.
- A quote keeps all requested pools in one availability zone and selects the
  least expensive eligible quoted instance type for each pool there. It checks
  image architecture, instance disk limits, and system and data disk categories
  and capacities. It quotes the instance with up to 16 data disks attached and
  quotes any additional data disks at the standalone hourly rate.
- Quotes include ECS compute, image, system disk and data disks with zero
  public bandwidth. Public networking, cross-zone traffic and external services
  are outside this estimate. Currency, timestamp and request IDs are recorded.
- The example's regions, instance types, image, disk sizes, and Spot protection
  period are quote inputs. Copy it to a private settings file and set the
  approved currency, hourly and per-run budgets, lifetime and topology limits
  for your run. A quote with unfilled budget limits has `budget_status` set to
  `unconfirmed`.

Exit status `0` means the operation returned usable output. Status `2` indicates
an input or API error. Status `3` indicates blocked local checks, unavailable
inventory or pricing, or a quote exceeding the configured budget limits. The
JSON `issues` array records unavailable or failed candidates so a partial
result can be reviewed.

## Run ephemeral Spot validation, multi-pool expansion, and certification suites

`run` supports single-cluster single-pool (`1x4`, `3x2`, `4x2`, `3x4`, `4x4`)
and multi-pool (`3x2+3x2`, `4x4+4x4`, `4x4+4x8`, `4x4+4x8+8x8`, up to
`limits.max_nodes` and 16 data disks per node) topologies in one availability
zone with mandatory Aliyun `AutoReleaseTime`, mandatory `managed_by=rustfs-spot`,
`run_id`, and `pool_index` tags, per-pool `InstanceType` and disk sizing, and
`cluster-inventory.json` output (including per-pool metadata) consumable by
`rustfs/Jepsen` (`scripts/run-spot-jepsen.sh`) and `soak_runner.py`.

Supported `--suite` choices: `scanner`, `s3chaos-protocol`, `jepsen`, `soak`,
`crash-consistency`, `ecosystem`, `release-cert`, and `pool-expansion`.

### Multi-pool presets and uniform erasure stripe-width contract

`config.example.yaml` includes ready-to-use multi-pool presets:

- `multipool-3x2` (`3x2+3x2`): 6 nodes, 12 data disks, uniform stripe width `W=6` (2 pools x 1 set of 6).
- `multipool-4x4` (`4x4+4x4`): 8 nodes, 32 data disks, uniform stripe width `W=16` (2 pools x 1 set of 16).
- `multipool-hetero` (`4x4+4x8+8x8`): 16 nodes, 112 data disks across 3 pools, uniform stripe width `W=16` (`16` = 1x16, `32` = 2x16, `64` = 4x16).

When `len(pools) > 1`, `rustfs-spot run` enforces RustFS's uniform erasure
stripe-width expansion contract by default and fails closed on mixed-width
layouts (such as `2x4+1x4` or `1x1+1x4`) unless `--allow-mixed-stripe-width` is
explicitly passed. For heterogeneous pools that require different instance
disk limits (for example `ecs.c7.large` for 4-disk nodes and `ecs.g7.xlarge`
for 8-disk nodes), list every candidate instance type in
`deployment.instance_types` and set its bid under
`cloud.spot.price_limit_per_type`.

### Staged pool expansion (`--staged-expansion`)

Use `--staged-expansion` (or `--suite pool-expansion`) with any multi-pool
topology to verify live pool expansion stage by stage:

```bash
rustfs-spot run --config /path/to/multipool-run.yaml \
  -t 4x4+4x8+8x8 \
  --suite pool-expansion \
  --staged-expansion \
  --artifact /path/to/rustfs.deb \
  --candidate-manifest /path/to/candidate.json \
  --results-dir /path/to/test-results \
  --yes
```

1. **Stage 0 (Pool 0)**: Deploys Pool 0 (`p0n1..p0n4`), waits for `/health/ready`,
   and writes and SHA-256 verifies a deterministic pre-expansion dataset.
2. **Stage `k` (Pools `1..P-1`)**: Brings Pool `k` online with newly formatted
   disks, reconfigures Pools `0..k-1` without reformatting their drives using
   the expanded multi-pool `RUSTFS_VOLUMES` expression (for example
   `http://p0n{1...4}:9000/mnt/rustfs-spot/disk{1...4} http://p1n{1...4}:9000/mnt/rustfs-spot/disk{1...8} http://p2n{1...8}:9000/mnt/rustfs-spot/disk{1...8}`),
   verifies `/health/ready` across all active nodes, verifies zero loss and
   bit-exact SHA-256 integrity of every object written in all prior stages,
   writes and verifies a new batch across the expanded cluster, and records
   structured evidence under `pool-expansion/stage-{k}.json`,
   `pool-expansion/expansion-evidence.json`, and `cluster-inventory.json`.
3. Passing `--staged-expansion` together with another suite (such as
   `--suite jepsen` or `--suite soak`) runs that suite against the fully
   expanded cluster once all stages pass.

Install AWS CLI **v2** (for `scanner`), the RustFS `rc` CLI, Alibaba Cloud CLI, and the official
`ali-instance-cli` Session Manager client on the control machine. Supply an
immutable x86_64 RustFS `.deb` and its candidate JSON containing `source_sha`,
`package_url`, and `package_sha256`. The controller verifies the package and
calculates the RustFS binary SHA-256 before contacting ECS. Use an Ubuntu or
Debian image with cloud-init and the Cloud Assistant agent.

Copy [run.example.yaml](run.example.yaml) to your private configuration. It uses
the example Hong Kong `cn-hongkong-b` setup. Confirm the region, zone, Spot bid,
hourly and per-run budget, auto-release time, and network settings before running.
If a local AWS CLI v1 shadows v2, set `run.aws_bin` to the absolute v2 path.
Set `run.session_cli` to an absolute path if Session Manager is outside `PATH`.
Use `--testing-repo` if the command runs outside the `auto-testing` checkout.

```bash
rustfs-spot run --config /path/to/run.yaml -t 1x4 \
  --artifact /path/to/rustfs.deb \
  --candidate-manifest /path/to/candidate.json \
  --results-dir /path/to/test-results
```

A run creates a tagged temporary VPC, vSwitch and security group, then submits
ECS `DryRun=true` with the exact launch parameters. It launches only after ECS
returns `DryRunOperation`. Add `--dry-run` for validation only. This still needs
the temporary network for ECS preflight and releases it afterward. It creates
no ECS instance or disks and leaves Cloud Assistant unchanged.

- `run.manage_cloud_assistant: true` permits a temporary **account-wide**
  Session Manager change when the service is disabled. The controller records
  the original setting, waits for the launch region and configured readback
  regions to agree, and restores the original state during cleanup. Use `false`
  with a pre-enabled account. A local account lock prevents runs on the same
  control machine from racing to change this setting.
- `run.artifact_transport: public-download` permits temporary pay-by-traffic ECS
  bandwidth at 1 Mbps outbound for retrieving the verified package over HTTPS.
  The temporary security group has no public inbound allow rules. The tool
  verifies zero public bandwidth and no public IP again before testing. Select
  `ssh-upload` to transfer the local package through Session Manager with zero
  public bandwidth throughout the run. The configured download timeout also
  bounds that upload. Deployment commands, file transfers and the scanner
  endpoint share one SSH connection through Session Manager.
- The admission estimate uses the Spot bid, disk pricing, and the planned
  temporary outbound traffic. The instance has an absolute cloud auto-release
  deadline and its data disks are created with `DeleteWithInstance=true`.
  The local test deadline reserves time for evidence collection and cleanup.
- Each run writes `plan.json`, `preflight.json`, `run-state.json`, deployment
  logs, and `scanner/summary.json` under its evidence directory. The command
  exits `0` after a passing workload or validation-only run with verified
  cleanup. It exits `1` for an unsuccessful run with verified cleanup, `2` for
  invalid input or preflight failure, `3` for a topology outside the configured
  limits, and `4` if release or Cloud Assistant restoration still needs
  verification.

Use the saved evidence directory for idempotent recovery after an interruption
or an unverified release. Use the same account and RAM identity.

```bash
rustfs-spot destroy --run-dir /path/to/test-results/rustfs-spot-...
```

The recovery command reconciles outstanding creation intents, checks the
recorded instance and disk IDs, releases owned network resources, and restores
Cloud Assistant. Review `cleanup` and `cleanup_verified` in the journal before
starting another run.

## Global orphan sweeper (`sweep`)

Audit or terminate leaked Alibaba Cloud ECS/VPC resources (instances, detached
disks, security groups, vSwitches, and VPCs) tagged `managed_by=rustfs-spot`
exceeding their age or `AutoReleaseTime` window (while protecting actively
locked local runs):

```bash
rustfs-spot sweep --config /path/to/run.yaml --max-age-minutes 120 --dry-run
rustfs-spot sweep --config /path/to/run.yaml --max-age-minutes 120 \
  --proof-out /path/to/zero-residual-proof.json
```

> **Multi-controller lock scope**: Local `flock` account locks (`lock_scope:
> "local_controller_only"`) only protect runs executing on the same controller
> host. Active runs on remote controllers are protected by `--max-age-minutes`
> (default `120`; sweeping resources younger than `15` minutes requires an
> explicit `--include-young` opt-in) and by each instance's `AutoReleaseTime`.

The sweeper paginates all tagged resources, waits for `Detaching` disks to reach
`Available` before deleting, cleans up instances, disks, security groups,
vSwitches, and VPCs in dependency order, re-queries Alibaba Cloud, and exits `0`
only when all residual counts are `0` and `zero_residual_verified` is `true`
(exiting `4` if any residual resource remains).

## Run the native s3chaos Protocol smoke

Build the `s3chaos` CLI from the `rustfs/s3chaos` checkout with
`cargo build --locked --bin s3chaos`. The packaged suite selects only
`compat-bucket-list-create-delete` and `compat-object-put-get-delete`. Its
suite timeout is two minutes, and both cases and their cleanup must pass.

For local verification, start an isolated RustFS process with a fresh test
volume, a loopback listener, and temporary administrator credentials. Export
the same credentials as `RUSTFS_ACCESS_KEY` and `RUSTFS_SECRET_KEY` and use a new
evidence directory:

```bash
rustfs-spot protocol-local --dedicated --endpoint http://127.0.0.1:9000 \
  --s3chaos-bin /path/to/s3chaos --results-dir /path/to/new-protocol-results
```

For an approved ECS launch, use the same `run` command as scanner and append
`--suite s3chaos-protocol`. Set `run.s3chaos_bin` if the binary is outside
`PATH`. The controller checks the packaged suite before contacting ECS, then
uses the private SSH forward and the RustFS credentials generated for the run.
The Protocol target config and reports stay in the evidence directory. Live
`run` and `run --dry-run` both create temporary cloud network resources.

## Tests

```bash
python -m unittest discover -s tools/rustfs-spot/tests -v
```

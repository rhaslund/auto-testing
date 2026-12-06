"""Topology models and fleet lease integration for the all-in-one scanner suite."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import os
from pathlib import Path
import re
import secrets
import sys
from typing import Any, Callable, Mapping

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from scripts.validation_scanner_usage.client import endpoint_url

DEFAULT_NODES: tuple[str, ...] = ("vm000", "vm001", "vm002", "vm003")
NON_INLINE_OBJECT_BYTES = 4 * 1024 * 1024

# Full six-responsibility production configuration. Every scanner responsibility
# (usage, lifecycle, bucket replication, site replication, bitrot, heal/MRF) is
# explicitly enabled simultaneously so cross-feature races cannot be masked.
DEFAULT_ALL_IN_ONE_ENV: dict[str, str] = {
    "RUSTFS_SCANNER_ENABLED": "true",
    "RUSTFS_SHARD_INTEGRITY_WRITE": "true",
    "RUSTFS_SHARD_INTEGRITY_FLEET_CONFIRMED": "true",
    "RUSTFS_HEAL_ENABLED": "true",
    "RUSTFS_HEAL_AUTO_HEAL_ENABLE": "true",
    "RUSTFS_HEAL_MRF_ENABLE": "true",
    "RUSTFS_SCANNER_CYCLE": "5",
    "RUSTFS_SCANNER_BITROT_CYCLE_SECS": "0",
    # Exercise the young-object normal path and revisit the same fixture in deep mode within the next cycles.
    "RUSTFS_HEAL_OBJECT_SELECT_PROB": "1",
    "RUSTFS_SCANNER_DEEP_VERIFY_COOLDOWN_SECS": "3",
    "RUSTFS_OBS_LOGGER_LEVEL": "info,rustfs::scanner::folder=debug,rustfs::heal::channel=debug,rustfs::heal::manager=debug,rustfs::heal::task=debug",
    "RUSTFS_ILM_DEBUG_DAY_SECS": "10",
    "RUSTFS_SCANNER_SPEED": "default",
    "RUSTFS_OBS_LOG_STDOUT_ENABLED": "true",
}

REQUIRED_TRUE_FLAGS: tuple[str, ...] = (
    "RUSTFS_SCANNER_ENABLED",
    "RUSTFS_SHARD_INTEGRITY_WRITE",
    "RUSTFS_SHARD_INTEGRITY_FLEET_CONFIRMED",
    "RUSTFS_HEAL_ENABLED",
    "RUSTFS_HEAL_AUTO_HEAL_ENABLE",
    "RUSTFS_HEAL_MRF_ENABLE",
)

# A wide bucket must checkpoint mid-sweep before a rolling restart can exercise resumption.
RESTART_CHECKPOINT_ENV = {
    "RUSTFS_SCANNER_BUCKET_QUANTUM_OBJECTS": "8",
    "RUSTFS_OBS_LOGGER_LEVEL": DEFAULT_ALL_IN_ONE_ENV["RUSTFS_OBS_LOGGER_LEVEL"] + ",rustfs::scanner::data_usage=debug",
}

PROFILE_ALIASES: dict[str, str] = {
    "full": "all-in-one-4x4-rep2-tier",
    "4x4": "all-in-one-4x4-rep2-tier",
    "all-in-one-4x4-rep2-tier": "all-in-one-4x4-rep2-tier",
    "smoke": "smoke-single-4disk",
    "smoke-single-4disk": "smoke-single-4disk",
    "configured-endpoint": "configured-endpoint",
}

NODE_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")


@dataclass(frozen=True)
class SiteEndpointSpec:
    """Description of one RustFS deployment participating in the topology."""

    role: str
    nodes: tuple[str, ...]
    disks_per_node: int
    port: int
    endpoints: tuple[str, ...]
    admin_endpoints: tuple[str, ...]
    volume_template: str
    env: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class BucketWorkloadPlan:
    """Suite-owned buckets exercising all six scanner responsibilities."""

    prefix: str
    usage_ilm_bucket: str
    bucket_repl_source: str
    bucket_repl_target: str
    site_repl_bucket: str
    bitrot_heal_bucket: str
    foreground_bucket: str
    warm_tier_bucket: str
    wide_bucket: str

    def owned_site_a_buckets(self) -> tuple[str, ...]:
        return (
            self.usage_ilm_bucket,
            self.bucket_repl_source,
            self.site_repl_bucket,
            self.bitrot_heal_bucket,
            self.foreground_bucket,
            self.wide_bucket,
        )

    def owned_site_b_buckets(self) -> tuple[str, ...]:
        return (
            self.bucket_repl_target,
            self.site_repl_bucket,
        )

    def owned_tier_buckets(self) -> tuple[str, ...]:
        return (self.warm_tier_bucket,)


@dataclass(frozen=True)
class TopologySpec:
    """Complete multi-site + warm-tier topology for all-in-one scanner tests."""

    profile: str
    site_a: SiteEndpointSpec
    site_b: SiteEndpointSpec
    warm_tier: SiteEndpointSpec
    buckets: BucketWorkloadPlan
    ssh_user: str
    seed_objects: int
    parity_shards: int
    non_inline_bytes: int
    use_fleet_lease: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def normalize_profile(profile: str) -> str:
    key = (profile or "").strip().lower()
    if key not in PROFILE_ALIASES:
        raise ValueError(
            f"unsupported all-in-one topology profile: {profile!r}; "
            f"expected one of {', '.join(sorted(set(PROFILE_ALIASES.values())))}"
        )
    return PROFILE_ALIASES[key]


def build_bucket_plan(run_prefix: str | None = None) -> BucketWorkloadPlan:
    prefix = (run_prefix or f"aio-{secrets.token_hex(6)}").lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{2,32}", prefix):
        raise ValueError(f"invalid bucket run prefix: {prefix!r}")
    return BucketWorkloadPlan(
        prefix=prefix,
        usage_ilm_bucket=f"{prefix}-usage-ilm",
        bucket_repl_source=f"{prefix}-brepl-src",
        bucket_repl_target=f"{prefix}-brepl-dst",
        site_repl_bucket=f"{prefix}-site-repl",
        bitrot_heal_bucket=f"{prefix}-bitrot-heal",
        foreground_bucket=f"{prefix}-fg-traffic",
        warm_tier_bucket=f"{prefix}-warm-tier",
        wide_bucket=f"{prefix}-wide-quantum",
    )


def build_topology(
    profile: str = "all-in-one-4x4-rep2-tier",
    *,
    nodes: list[str] | tuple[str, ...] | None = None,
    site_a_endpoints: list[str] | tuple[str, ...] | None = None,
    site_a_admin_endpoints: list[str] | tuple[str, ...] | None = None,
    site_b_endpoint: str | None = None,
    warm_tier_endpoint: str | None = None,
    ssh_user: str = "azureuser",
    run_prefix: str | None = None,
    extra_env: Mapping[str, str] | None = None,
    seed_objects: int | None = None,
) -> TopologySpec:
    """Build and validate an all-in-one 6-responsibility scanner topology."""

    canonical = normalize_profile(profile)
    env = dict(DEFAULT_ALL_IN_ONE_ENV)
    if extra_env:
        for key, value in extra_env.items():
            env[str(key)] = str(value)

    buckets = build_bucket_plan(run_prefix)

    if canonical == "smoke-single-4disk":
        smoke_nodes = tuple(nodes) if nodes else ("127.0.0.1",)
        a_urls = tuple(
            endpoint_url(u)
            for u in (site_a_endpoints or [f"http://{smoke_nodes[0]}:9000"])
        )
        a_admin = tuple(endpoint_url(u) for u in (site_a_admin_endpoints or a_urls))
        b_url = endpoint_url(site_b_endpoint or f"http://{smoke_nodes[0]}:19000")
        tier_url = endpoint_url(warm_tier_endpoint or f"http://{smoke_nodes[0]}:19001")
        site_a = SiteEndpointSpec(
            role="site-a-primary",
            nodes=smoke_nodes,
            disks_per_node=4,
            port=9000,
            endpoints=a_urls,
            admin_endpoints=a_admin,
            volume_template="/tmp/rustfs-smoke/site-a/disk{1...4}",
            env=env,
        )
        site_b = SiteEndpointSpec(
            role="site-b-rep2",
            nodes=smoke_nodes,
            disks_per_node=2,
            port=19000,
            endpoints=(b_url,),
            admin_endpoints=(b_url,),
            volume_template="/tmp/rustfs-smoke/site-b/disk{1...2}",
            env={
                "RUSTFS_SCANNER_ENABLED": "true",
                "RUSTFS_SCANNER_CYCLE": env["RUSTFS_SCANNER_CYCLE"],
                "RUSTFS_HEAL_ENABLED": "true",
            },
        )
        warm_tier = SiteEndpointSpec(
            role="warm-tier-target",
            nodes=smoke_nodes,
            disks_per_node=1,
            port=19001,
            endpoints=(tier_url,),
            admin_endpoints=(tier_url,),
            volume_template="/tmp/rustfs-smoke/warm-tier/disk1",
            env={"RUSTFS_SCANNER_ENABLED": "false"},
        )
        spec = TopologySpec(
            profile=canonical,
            site_a=site_a,
            site_b=site_b,
            warm_tier=warm_tier,
            buckets=buckets,
            ssh_user=ssh_user,
            seed_objects=200 if seed_objects is None else seed_objects,
            parity_shards=2,
            non_inline_bytes=NON_INLINE_OBJECT_BYTES,
            use_fleet_lease=False,
        )
    elif canonical == "configured-endpoint":
        a_urls = tuple(
            endpoint_url(u)
            for u in (site_a_endpoints or ["http://127.0.0.1:9000"])
        )
        a_admin = tuple(endpoint_url(u) for u in (site_a_admin_endpoints or a_urls))
        b_url = endpoint_url(site_b_endpoint or "http://127.0.0.1:19000")
        tier_url = endpoint_url(warm_tier_endpoint or "http://127.0.0.1:19001")
        configured_nodes = tuple(nodes) if nodes else tuple(
            f"node{i}" for i in range(1, max(1, len(a_urls)) + 1)
        )
        site_a = SiteEndpointSpec(
            role="site-a-primary",
            nodes=configured_nodes,
            disks_per_node=4,
            port=9000,
            endpoints=a_urls,
            admin_endpoints=a_admin,
            volume_template="configured-endpoint",
            env=env,
        )
        site_b = SiteEndpointSpec(
            role="site-b-rep2",
            nodes=(configured_nodes[0],),
            disks_per_node=2,
            port=19000,
            endpoints=(b_url,),
            admin_endpoints=(b_url,),
            volume_template="configured-endpoint",
            env={"RUSTFS_SCANNER_ENABLED": "true"},
        )
        warm_tier = SiteEndpointSpec(
            role="warm-tier-target",
            nodes=(configured_nodes[-1],),
            disks_per_node=1,
            port=19001,
            endpoints=(tier_url,),
            admin_endpoints=(tier_url,),
            volume_template="configured-endpoint",
            env={"RUSTFS_SCANNER_ENABLED": "false"},
        )
        spec = TopologySpec(
            profile=canonical,
            site_a=site_a,
            site_b=site_b,
            warm_tier=warm_tier,
            buckets=buckets,
            ssh_user=ssh_user,
            seed_objects=200 if seed_objects is None else seed_objects,
            parity_shards=2,
            non_inline_bytes=NON_INLINE_OBJECT_BYTES,
            use_fleet_lease=False,
        )
    else:
        cluster_nodes = tuple(nodes) if nodes else DEFAULT_NODES
        if len(cluster_nodes) < 4:
            raise ValueError(
                f"all-in-one-4x4-rep2-tier requires at least 4 nodes; got {len(cluster_nodes)}"
            )
        a_nodes = cluster_nodes[:4]
        a_urls = tuple(
            endpoint_url(u)
            for u in (site_a_endpoints or [f"http://{node}:9000" for node in a_nodes])
        )
        a_admin = tuple(endpoint_url(u) for u in (site_a_admin_endpoints or a_urls))
        rep2_host = a_nodes[0]
        tier_host = a_nodes[2]
        b_url = endpoint_url(site_b_endpoint or f"http://{rep2_host}:19000")
        tier_url = endpoint_url(warm_tier_endpoint or f"http://{tier_host}:19001")
        site_a = SiteEndpointSpec(
            role="site-a-primary",
            nodes=a_nodes,
            disks_per_node=4,
            port=9000,
            endpoints=a_urls,
            admin_endpoints=a_admin,
            volume_template=f"http://{a_nodes[0]}...{a_nodes[-1]}:9000/data/rustfs{{1...4}}",
            env=env,
        )
        site_b = SiteEndpointSpec(
            role="site-b-rep2",
            nodes=(rep2_host,),
            disks_per_node=4,
            port=19000,
            endpoints=(b_url,),
            admin_endpoints=(b_url,),
            volume_template="/data/rustfs-rep2/disk{1...4}",
            env={
                "RUSTFS_SCANNER_ENABLED": "true",
                "RUSTFS_HEAL_ENABLED": "true",
                "RUSTFS_HEAL_AUTO_HEAL_ENABLE": "true",
                "RUSTFS_SCANNER_CYCLE": env["RUSTFS_SCANNER_CYCLE"],
                "RUSTFS_ILM_DEBUG_DAY_SECS": env["RUSTFS_ILM_DEBUG_DAY_SECS"],
            },
        )
        warm_tier = SiteEndpointSpec(
            role="warm-tier-target",
            nodes=(tier_host,),
            disks_per_node=1,
            port=19001,
            endpoints=(tier_url,),
            admin_endpoints=(tier_url,),
            volume_template="/data/rustfs-warm-tier/disk1",
            env={"RUSTFS_SCANNER_ENABLED": "false"},
        )
        spec = TopologySpec(
            profile=canonical,
            site_a=site_a,
            site_b=site_b,
            warm_tier=warm_tier,
            buckets=buckets,
            ssh_user=ssh_user,
            seed_objects=1000 if seed_objects is None else seed_objects,
            parity_shards=4,
            non_inline_bytes=NON_INLINE_OBJECT_BYTES,
            use_fleet_lease=True,
        )

    validate_topology_spec(spec)
    return spec


def validate_topology_spec(spec: TopologySpec) -> None:
    """Fail closed if any required scanner responsibility flag or topology invariant is broken."""

    if not spec.site_a.nodes or len(spec.site_a.nodes) != len(set(spec.site_a.nodes)):
        raise ValueError("site_a nodes must be non-empty and unique")
    for site in (spec.site_a, spec.site_b, spec.warm_tier):
        for node in site.nodes:
            if not NODE_PATTERN.fullmatch(node):
                raise ValueError(f"invalid node name in {site.role}: {node!r}")
        if not site.endpoints:
            raise ValueError(f"{site.role} must declare at least one endpoint")
        if site.disks_per_node <= 0:
            raise ValueError(f"{site.role} must have positive disks_per_node")

    # Distinct service endpoints are required so Site A, Site B, and Warm Tier
    # never alias each other.
    endpoint_sets = [
        ("site_a", set(spec.site_a.endpoints)),
        ("site_b", set(spec.site_b.endpoints)),
        ("warm_tier", set(spec.warm_tier.endpoints)),
    ]
    for idx, (left_name, left_urls) in enumerate(endpoint_sets):
        for right_name, right_urls in endpoint_sets[idx + 1 :]:
            overlap = left_urls & right_urls
            if overlap:
                raise ValueError(
                    f"endpoint collision between {left_name} and {right_name}: {sorted(overlap)}"
                )

    for flag in REQUIRED_TRUE_FLAGS:
        if spec.site_a.env.get(flag, "").strip().lower() != "true":
            raise ValueError(
                f"all-in-one topology requires {flag}=true on Site A; "
                f"got {spec.site_a.env.get(flag)!r}"
            )

    if spec.seed_objects <= 0:
        raise ValueError("seed_objects must be positive")
    if spec.parity_shards <= 0:
        raise ValueError("parity_shards must be positive")
    data_shards = max(1, len(spec.site_a.nodes) * spec.site_a.disks_per_node - spec.parity_shards)
    # Versioned data is inlined according to the size of each erasure shard.
    if spec.non_inline_bytes <= data_shards * (16 * 1024):
        raise ValueError("non_inline_bytes must exceed the versioned inline threshold per data shard")


def render_systemd_env(env: Mapping[str, str]) -> str:
    """Render deterministic Environment= directives for a systemd drop-in."""

    lines = ["[Service]"]
    for key in sorted(env):
        key_str = str(key)
        raw_val = str(env[key])
        if "\n" in key_str or "\r" in key_str or "\n" in raw_val or "\r" in raw_val:
            raise ValueError("systemd environment keys and values must not contain CR or LF")
        if not key_str or "=" in key_str:
            raise ValueError(f"invalid systemd environment key: {key_str!r}")
        value = raw_val.replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'Environment="{key_str}={value}"')
    return "\n".join(lines) + "\n"


class FleetLease:
    """Integrate all-in-one runs cleanly with scripts/functional_environment.py leases."""

    def __init__(
        self,
        spec: TopologySpec,
        *,
        suite: str = "scanner-all-in-one",
        env: Mapping[str, str] | None = None,
        receipt_path: Path | None = None,
        execute: Callable[..., Any] | None = None,
    ) -> None:
        self.spec = spec
        self.suite = suite
        self.receipt_path = receipt_path
        self.execute = execute
        self.env = dict(os.environ if env is None else env)
        self.env.setdefault("RUSTFS_NODES", " ".join(spec.site_a.nodes))
        self.env.setdefault("RUSTFS_SSH_USER", spec.ssh_user)
        if receipt_path is not None:
            self.env["FUNCTIONAL_ENVIRONMENT_RECEIPT"] = str(receipt_path)
        self.entered = False
        self.last_receipt: dict[str, Any] | None = None

    def _run_transition(self, mode: str, cleanup_outcome: str = "") -> dict[str, Any]:
        import functional_environment  # type: ignore[import-not-found]

        kwargs: dict[str, Any] = {}
        if self.execute is not None:
            kwargs["execute"] = self.execute
        receipt = functional_environment.transition(
            mode, self.suite, self.env, cleanup_outcome=cleanup_outcome, **kwargs
        )
        self.last_receipt = receipt
        return receipt

    def check(self) -> dict[str, Any]:
        if not self.spec.use_fleet_lease:
            return {"mode": "check", "state": "clean", "skipped": True, "profile": self.spec.profile}
        return self._run_transition("check")

    def enter(self) -> dict[str, Any]:
        if not self.spec.use_fleet_lease:
            self.entered = True
            return {"mode": "enter", "state": "owned", "skipped": True, "profile": self.spec.profile}
        receipt = self._run_transition("enter")
        self.entered = True
        return receipt

    def finish(self, cleanup_outcome: str) -> dict[str, Any]:
        if not self.spec.use_fleet_lease:
            self.entered = False
            return {
                "mode": "finish",
                "state": "clean" if cleanup_outcome == "success" else "quarantined",
                "cleanup_outcome": cleanup_outcome,
                "skipped": True,
                "profile": self.spec.profile,
            }
        receipt = self._run_transition("finish", cleanup_outcome=cleanup_outcome)
        self.entered = False
        return receipt

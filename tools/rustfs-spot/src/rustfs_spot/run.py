"""Run ephemeral single- and multi-pool Spot cluster validations and recover interrupted runs."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
import shutil
import signal
import sys
import time
from uuid import uuid4

from .aliyun import CloudError, LifecycleAPI
from .config import Limits, Search, section
from .deployment import DeploymentRunner, user_data
from .journal import Journal, account_lock, write_json
from .lifecycle import Lifecycle, POOL_INDEX_TAG_KEY, ram_identity
from .plan import CREATION_DATA_DISKS, Deployment, entries, inventory, now, price_response, zone_plans
from .run_config import RunSettings, check_programs, checked_candidate
from .topology import (
    Topology,
    format_multipool_rustfs_volumes,
    validate_multipool_stripe_contract,
)


@contextmanager
def signals(handler):
    previous = {number: signal.signal(number, handler) for number in (signal.SIGINT, signal.SIGTERM)}
    try:
        yield
    finally:
        for number, old in previous.items():
            signal.signal(number, old)


def interrupted(_number, _frame):
    raise KeyboardInterrupt()


def _bid_for_instance_type(settings, instance_type: str | None) -> Decimal:
    bid_for = getattr(settings, "bid_for", None)
    if callable(bid_for):
        value = bid_for(instance_type)
        if value is not None:
            return value
    price_limits = getattr(settings, "price_limits", None)
    if isinstance(price_limits, dict) and instance_type and instance_type in price_limits:
        return price_limits[instance_type]
    bid = getattr(settings, "bid", None)
    if bid is None:
        raise ValueError(f"Missing Spot bid for instance type {instance_type!r}.")
    return bid


def validate_run_topology(
    topology: Topology,
    limits: Limits | None = None,
    *,
    allow_mixed_stripe_width: bool = False,
) -> tuple[int, int]:
    """Validate that a topology is an eligible single-cluster single- or multi-pool Spot layout."""
    if topology.clusters != 1 or len(topology.pools) < 1:
        raise ValueError(
            "Ephemeral Spot runs support a single-cluster topology with one or more pools "
            "(e.g. 1x4, 3x2, 4x4, 3x2+3x2, 4x4+4x4, 4x4+4x8+8x8)."
        )
    max_disks = 0
    for pool_index, pool in enumerate(topology.pools):
        if pool.nodes < 1:
            raise ValueError(f"Pool {pool_index} must request at least 1 node.")
        if pool.disks_per_node is None or pool.disks_per_node < 1:
            raise ValueError(f"Pool {pool_index} must specify at least 1 data disk per node.")
        if pool.disks_per_node > CREATION_DATA_DISKS:
            raise ValueError(
                f"Ephemeral Spot cluster creation supports up to {CREATION_DATA_DISKS} data disks per node; "
                f"pool {pool_index} requested {pool.disks_per_node}."
            )
        max_disks = max(max_disks, pool.disks_per_node)
    total_nodes = topology.nodes
    if limits is not None:
        if limits.max_nodes is not None and total_nodes > limits.max_nodes:
            raise ValueError(f"Topology exceeds the configured limit of {limits.max_nodes} nodes.")
        if limits.max_disks_per_node is not None and max_disks > limits.max_disks_per_node:
            raise ValueError(f"Topology exceeds the configured limit of {limits.max_disks_per_node} data disks per node.")
    if len(topology.pools) > 1:
        validate_multipool_stripe_contract(
            topology,
            allow_mixed_stripe_width=allow_mixed_stripe_width,
        )
    return total_nodes, max_disks


def approved_quote(api, settings, deployment, search, topology):
    offers, issues = inventory(api, search, topology)
    options = zone_plans(
        api,
        search,
        deployment,
        topology,
        [item for item in offers if item.zone == settings.zone],
        settings.budget,
        issues,
    )
    compatible = [
        item for item in options if item["zone"] == settings.zone and item["currency"] == settings.budget.currency
    ]
    if not compatible:
        detail = ", ".join(str(row.get("error_code") or row.get("message")) for row in issues[:3])
        raise ValueError(f"No eligible quote for {settings.zone}. {detail}".rstrip())
    selected = compatible[0]
    selected_pools = selected.get("pools") or []
    if not selected_pools:
        raise ValueError(f"Selected quote for {settings.zone} contains no pools.")

    traffic_per_node = Decimal(0)
    traffic_request = None
    if settings.public_window:
        response = api.query(
            "ecs",
            "DescribePrice",
            settings.region,
            ZoneId=settings.zone,
            ResourceType="bandwidth",
            InternetChargeType="PayByTraffic",
            InternetMaxBandwidthOut=1,
            PriceUnit="Hour",
            Period=1,
        )
        currency, unit, _ = price_response(response)
        if currency != selected["currency"]:
            raise ValueError("The traffic quote currency differs from the instance quote.")
        traffic_per_node = unit * settings.public_window / 8000
        traffic_request = response.get("RequestId")

    total_nodes = 0
    total_cap_hourly = Decimal(0)
    total_disk_reserve = Decimal(0)
    pool_envelopes: list[dict] = []
    for pool_index, pool in enumerate(selected_pools):
        if pool.get("nodes_per_cluster") is not None:
            pool_nodes = int(pool["nodes_per_cluster"])
        elif topology is not None and pool_index < len(topology.pools):
            pool_nodes = topology.pools[pool_index].nodes
        else:
            pool_nodes = 1
        instance_type = pool.get("instance_type")
        pool_bid = _bid_for_instance_type(settings, instance_type)
        compute = pool["per_node_hourly_breakdown"]["instanceType"]
        if compute > pool_bid:
            raise ValueError(
                f"The quoted compute price ({compute}) for pool {pool_index} "
                f"({instance_type or 'selected'}) exceeds the configured Spot bid ({pool_bid})."
            )
        other = pool["per_node_hourly_cost"] - compute
        cap = pool_bid + other
        # Allow a full minimum-billing increment on one cloud-disk billing boundary per node.
        disk_rate = sum(
            (
                pool["per_node_hourly_breakdown"].get(name, Decimal(0))
                for name in ("systemDisk", "dataDisk", "separatelyAttachedDataDisk")
            ),
            Decimal(0),
        )
        vcpus = pool.get("vcpus") or 1
        minimum_minutes = 10 if vcpus == 1 else 5 if vcpus == 2 else 2
        disk_reserve_per_node = disk_rate * minimum_minutes / 60
        pool_hourly_cap = cap * pool_nodes
        pool_disk_reserve = disk_reserve_per_node * pool_nodes

        total_nodes += pool_nodes
        total_cap_hourly += pool_hourly_cap
        total_disk_reserve += pool_disk_reserve
        pool_envelopes.append(
            {
                "pool_index": pool_index,
                "nodes": pool_nodes,
                "data_disks_per_node": pool.get("data_disks_per_node"),
                "instance_type": instance_type,
                "bid": pool_bid,
                "per_node_hourly_cap": cap,
                "pool_hourly_cap": pool_hourly_cap,
                "pool_disk_reserve": pool_disk_reserve,
            }
        )

    traffic = traffic_per_node * total_nodes
    hourly = total_cap_hourly + traffic + total_disk_reserve
    run_total = total_cap_hourly * settings.budget.lifetime_minutes / 60 + traffic + total_disk_reserve
    if (
        selected["budget_status"] != "within_limits"
        or hourly > settings.budget.hourly
        or run_total > settings.budget.run
    ):
        raise ValueError(
            f"Spot bid, storage and bootstrap estimate exceed the configured budgets. "
            f"Hourly envelope {hourly:.6f}, run envelope {run_total:.6f} {selected['currency']}."
        )
    return {
        "quote": selected,
        "bid": settings.bid,
        "bids_by_type": {
            entry["instance_type"]: entry["bid"]
            for entry in pool_envelopes
            if entry.get("instance_type")
        },
        "node_count": total_nodes,
        "pool_count": len(selected_pools),
        "pool_envelopes": pool_envelopes,
        "hourly_envelope": hourly,
        "run_envelope": run_total,
        "temporary_traffic": traffic,
        "traffic_request_id": traffic_request,
        "cloud_disk_reserve": total_disk_reserve,
    }


def build_pool_instance_parameters(
    life,
    settings,
    search,
    deployment,
    pool_quote: dict,
    network: dict,
    release: str,
    key_data: str,
    *,
    pool_index: int = 0,
    node_count: int | None = None,
    disks_per_node: int | None = None,
    multi_pool: bool = False,
) -> dict:
    """Build ECS RunInstances parameters for one pool with exact InstanceType, disks, tags, and AutoReleaseTime."""
    if not isinstance(release, str) or not release.endswith("Z"):
        raise ValueError("Mandatory AutoReleaseTime must be a UTC ISO-8601 timestamp ending in Z.")
    if type(pool_index) is not int or pool_index < 0:
        raise ValueError("pool_index must be a non-negative integer.")
    nodes = (
        int(node_count)
        if node_count is not None
        else int(pool_quote.get("nodes_per_cluster") or max(1, int(getattr(life, "node_count", 1))))
    )
    disks = (
        int(disks_per_node)
        if disks_per_node is not None
        else int(pool_quote.get("data_disks_per_node") or max(1, int(getattr(life, "disks_per_node", 4))))
    )
    if nodes < 1:
        raise ValueError(f"Pool {pool_index} must launch at least 1 node.")
    if disks < 1 or disks > CREATION_DATA_DISKS:
        raise ValueError(
            f"Pool {pool_index} must attach between 1 and {CREATION_DATA_DISKS} data disks per node; got {disks}."
        )
    max_supported = pool_quote.get("max_data_disks")
    if isinstance(max_supported, int) and disks > max_supported:
        raise ValueError(
            f"Instance type {pool_quote.get('instance_type')!r} supports at most {max_supported} data disks, "
            f"but pool {pool_index} requires {disks}."
        )
    instance_type = pool_quote["instance_type"]
    pool_bid = _bid_for_instance_type(settings, instance_type)
    if multi_pool:
        disk_names = life.disk_names(pool_index=pool_index, disks_per_node=disks)
        instance_name = f"{life.run_id}-p{pool_index}n" if nodes > 1 else f"{life.run_id}-p{pool_index}n1"
        host_name = f"p{pool_index}n" if nodes > 1 else f"p{pool_index}n1"
    else:
        disk_names = life.disk_names(disks_per_node=disks)
        instance_name = life.run_id
        host_name = None

    pool_tags_fn = getattr(life, "pool_tags", None)
    tags = (
        pool_tags_fn(pool_index)
        if callable(pool_tags_fn)
        else {**life.tags, "Tag.5.Key": POOL_INDEX_TAG_KEY, "Tag.5.Value": str(pool_index)}
    )
    result = {
        **network,
        **tags,
        "ZoneId": settings.zone,
        "Amount": nodes,
        "MinAmount": nodes,
        "ImageId": pool_quote["image_id"],
        "InstanceType": instance_type,
        "InstanceChargeType": "PostPaid",
        "SpotStrategy": search.strategy,
        "SpotPriceLimit": pool_bid,
        "SpotDuration": search.protection_hours,
        "SpotInterruptionBehavior": "Terminate",
        "InternetMaxBandwidthOut": 0,
        "InternetChargeType": "PayByTraffic",
        "AutoReleaseTime": release,
        "DeletionProtection": "false",
        "InstanceName": instance_name,
        "UserData": key_data,
        "ClientToken": uuid4().hex,
        **deployment.system_disk.price_parameters("SystemDisk"),
        "SystemDisk.DiskName": disk_names[0],
    }
    if host_name is not None:
        result["HostName"] = host_name
    if nodes > 1:
        result["UniqueSuffix"] = "true"
    for index, name in enumerate(disk_names[1:], 1):
        prefix = f"DataDisk.{index}"
        result.update(deployment.data_disk.price_parameters(prefix))
        result.update({f"{prefix}.DiskName": name, f"{prefix}.DeleteWithInstance": "true"})
    return result


def instance_parameters(
    life,
    settings,
    search,
    deployment,
    quote,
    network,
    release,
    key_data,
    *,
    pool_index: int = 0,
):
    pools = quote["quote"]["pools"]
    if not (0 <= pool_index < len(pools)):
        raise ValueError(f"pool_index {pool_index} is out of range for {len(pools)} pool(s).")
    multi_pool = len(pools) > 1
    return build_pool_instance_parameters(
        life,
        settings,
        search,
        deployment,
        pools[pool_index],
        network,
        release,
        key_data,
        pool_index=pool_index,
        multi_pool=multi_pool,
    )


def clear_private(journal):
    private = journal.directory / ".private"
    if private.is_dir() and not private.is_symlink():
        shutil.rmtree(private)


def progress(message):
    print(f"rustfs-spot: {message}", file=sys.stderr, flush=True)


def finalize(life, pending) -> bool:
    status = False
    with signals(signal.SIG_IGN):
        progress("Releasing and verifying run resources.")
        try:
            status = life.cleanup()
        except Exception as error:
            life.state["cleanup_error"] = str(error)
        finally:
            if status:
                life.state.pop("cleanup_error", None)
            life.state.update(cleanup_verified=status, completed_at=now())
            life.journal.save()
            clear_private(life.journal)
            if status:
                pending.unlink(missing_ok=True)
    return status


def execute_run(config, args, topology) -> tuple[int, dict]:
    limits = Limits.load(config)
    run_cfg = section(config, "run")
    allow_mixed = bool(getattr(args, "allow_mixed_stripe_width", False) or run_cfg.get("allow_mixed_stripe_width", False))
    node_count, disks_per_node = validate_run_topology(
        topology,
        limits,
        allow_mixed_stripe_width=allow_mixed,
    )
    search = Search.load(config, args.region, args.profile)
    if search.architecture != "x86_64":
        raise ValueError("The verified deployment uses an x86_64 Debian package on a Linux ECS image.")
    settings = RunSettings.load(config, search, args)
    if settings.suite == "upgrade-expansion" and (node_count != 1 or settings.staged_expansion):
        raise ValueError("The upgrade-expansion suite runs the plan on one ECS host; use --topology 1x4.")
    if settings.staged_expansion and len(topology.pools) < 2:
        raise ValueError(
            "Staged pool expansion (--staged-expansion / --suite pool-expansion) requires a multi-pool "
            "topology with at least 2 pools (e.g. 3x2+3x2, 4x4+4x4, or 4x4+4x8+8x8)."
        )
    stripe_contract = validate_multipool_stripe_contract(
        topology,
        allow_mixed_stripe_width=settings.allow_mixed_stripe_width,
    )
    deployment = Deployment.load(config, search)
    preflight = check_programs(settings, search.profile)
    candidate = None if settings.suite == "upgrade-expansion" else checked_candidate(settings, search.architecture)
    api = LifecycleAPI(search.profile)
    identity = ram_identity(api, section(config, "cloud").get("expected_account_id"))
    quote = approved_quote(api, settings, deployment, search, topology)
    checked_images: set[str] = set()
    for pool_quote in quote["quote"]["pools"]:
        image = pool_quote["image_id"]
        if image in checked_images:
            continue
        images = entries(api.query("ecs", "DescribeImages", settings.region, ImageId=image), "Images", "Image")
        if not any(row.get("ImageId") == image and row.get("Platform") in ("Ubuntu", "Debian") for row in images):
            raise ValueError("Run requires a Debian or Ubuntu image with cloud-init and Cloud Assistant.")
        checked_images.add(image)
    run_id = f"rustfs-spot-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{uuid4().hex[:10]}"
    settings.results.mkdir(exist_ok=True, parents=True, mode=0o700)
    directory = settings.results / run_id
    directory.mkdir(mode=0o700)
    pool_specs = [
        {
            "pool_index": idx,
            "nodes": pool.nodes,
            "disks_per_node": pool.disks_per_node,
            "total_drives": pool.nodes * pool.disks_per_node,
            "stripe_width": stripe_contract["pools"][idx]["stripe_width"],
            "erasure_sets": stripe_contract["pools"][idx]["erasure_sets"],
            "instance_type": quote["quote"]["pools"][idx].get("instance_type"),
            "image_id": quote["quote"]["pools"][idx].get("image_id"),
        }
        for idx, pool in enumerate(topology.pools)
    ]
    topology_label = topology.expression
    state = {
        "schema": 1,
        "run_id": run_id,
        "identity": identity,
        "profile": search.profile,
        "region": settings.region,
        "zone": settings.zone,
        "topology": topology_label,
        "node_count": node_count,
        "disks_per_node": disks_per_node,
        "pool_count": len(topology.pools),
        "pools": pool_specs,
        "stripe_contract": stripe_contract,
        "staged_expansion": settings.staged_expansion,
        "suite": settings.suite,
        "test": "not_started",
        "resources": {},
        "creation": {},
        "cleanup": {},
        "started_at": now(),
        "dry_run_only": args.dry_run,
    }
    journal = Journal(directory, state)
    journal.save()
    write_json(directory / "plan.json", quote)
    write_json(directory / "preflight.json", preflight)
    life = Lifecycle(api, journal)
    failed = False
    with signals(interrupted), account_lock(identity["account"], directory) as pending:
        try:
            progress(f"Run evidence at {directory}")
            private = directory / ".private"
            private.mkdir(mode=0o700)
            key_data = user_data(private / "ssh-key")
            network = life.network()
            launch_time = datetime.now(timezone.utc)
            release = launch_time + timedelta(minutes=settings.budget.lifetime_minutes)
            deadline = time.monotonic() + 60 * (settings.budget.lifetime_minutes - settings.cleanup_minutes)
            state["automatic_release_utc"] = release.strftime("%Y-%m-%dT%H:%M:%SZ")
            if len(topology.pools) == 1:
                parameters = instance_parameters(
                    life,
                    settings,
                    search,
                    deployment,
                    quote,
                    network,
                    state["automatic_release_utc"],
                    key_data,
                )
                state["ecs_dry_run"] = api.dry_run("ecs", "RunInstances", settings.region, parameters)
                journal.save()
                progress(f"ECS DryRun passed for {topology_label} in {settings.zone}.")
                if not args.dry_run:
                    life.ensure_session(settings.assistant_regions, settings.manage_assistant)
                    life.check_identity()
                    if time.monotonic() >= deadline:
                        raise TimeoutError("The active deadline expired before launch.")
                    instances = life.create_instances(parameters, expected_count=node_count)
                    progress(
                        f"Launched {len(instances)} node(s) ({', '.join(instances)}). "
                        f"Deploying the candidate and running {settings.suite}."
                    )
                    DeploymentRunner(life, settings, deployment.data_disk, private, candidate, preflight, deadline).run()
            else:
                pool_requests: list[dict] = []
                dry_runs: list[dict] = []
                for idx, pool in enumerate(topology.pools):
                    params = build_pool_instance_parameters(
                        life,
                        settings,
                        search,
                        deployment,
                        quote["quote"]["pools"][idx],
                        network,
                        state["automatic_release_utc"],
                        key_data,
                        pool_index=idx,
                        node_count=pool.nodes,
                        disks_per_node=pool.disks_per_node,
                        multi_pool=True,
                    )
                    receipt = api.dry_run("ecs", "RunInstances", settings.region, params)
                    dry_runs.append({"pool_index": idx, **receipt})
                    pool_requests.append(
                        {
                            "pool_index": idx,
                            "expected_count": pool.nodes,
                            "disks_per_node": pool.disks_per_node,
                            "parameters": params,
                        }
                    )
                state["ecs_dry_run"] = dry_runs[0]
                state["ecs_dry_runs"] = dry_runs
                journal.save()
                progress(
                    f"ECS DryRun passed for {topology_label} ({len(topology.pools)} pools, "
                    f"{node_count} nodes) in {settings.zone}."
                )
                if not args.dry_run:
                    life.ensure_session(settings.assistant_regions, settings.manage_assistant)
                    life.check_identity()
                    if time.monotonic() >= deadline:
                        raise TimeoutError("The active deadline expired before launch.")
                    by_pool = life.create_pool_instances(pool_requests)
                    instances = life.instance_ids()
                    progress(
                        f"Launched {len(instances)} node(s) across {len(by_pool)} pool(s) "
                        f"({', '.join(instances)}). Deploying the candidate and running {settings.suite}."
                    )
                    DeploymentRunner(life, settings, deployment.data_disk, private, candidate, preflight, deadline).run()
        except (Exception, KeyboardInterrupt) as error:
            state["error"] = str(error) or "Interrupted."
            if state["test"] == "running":
                state["test"] = "failed"
            failed = True
        finally:
            verified = finalize(life, pending)
    return (4 if not verified else 1 if failed else 0), {**state, "run_directory": str(directory)}


def destroy(directory: Path, profile: str | None) -> tuple[int, dict]:
    journal = Journal.read(directory)
    with account_lock(journal.data["identity"]["account"], journal.directory) as pending:
        journal = Journal.read(directory)
        if journal.data.get("cleanup_verified") is True:
            clear_private(journal)
            pending.unlink(missing_ok=True)
            verified = True
        else:
            life = Lifecycle(LifecycleAPI(profile or journal.data["profile"]), journal)
            verified = finalize(life, pending)
    return (0 if verified else 4), {**journal.data, "run_directory": str(journal.directory)}

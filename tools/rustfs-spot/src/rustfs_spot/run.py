"""Run ephemeral single-pool Spot cluster validations and recover interrupted runs."""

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
from .lifecycle import Lifecycle, ram_identity
from .plan import CREATION_DATA_DISKS, Deployment, entries, inventory, now, price_response, zone_plans
from .run_config import RunSettings, check_programs, checked_candidate
from .topology import Topology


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


def validate_run_topology(topology: Topology, limits: Limits | None = None) -> tuple[int, int]:
    """Validate that a topology is an eligible single-pool Spot cluster layout."""
    if topology.clusters != 1 or len(topology.pools) != 1:
        raise ValueError("Ephemeral Spot runs currently support a single-cluster, single-pool topology (e.g. 1x4, 3x2, 4x2, 3x4, 4x4).")
    pool = topology.pools[0]
    if pool.nodes < 1:
        raise ValueError("Topology must request at least 1 node.")
    if pool.disks_per_node is None or pool.disks_per_node < 1:
        raise ValueError("Topology must specify at least 1 data disk per node.")
    if pool.disks_per_node > CREATION_DATA_DISKS:
        raise ValueError(
            f"Ephemeral Spot cluster creation supports up to {CREATION_DATA_DISKS} data disks per node; got {pool.disks_per_node}."
        )
    if limits is not None:
        if limits.max_nodes is not None and pool.nodes > limits.max_nodes:
            raise ValueError(f"Topology exceeds the configured limit of {limits.max_nodes} nodes.")
        if limits.max_disks_per_node is not None and pool.disks_per_node > limits.max_disks_per_node:
            raise ValueError(f"Topology exceeds the configured limit of {limits.max_disks_per_node} data disks per node.")
    return pool.nodes, pool.disks_per_node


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
    pool, = selected["pools"]
    node_count = int(pool.get("nodes_per_cluster") or (topology.nodes if topology is not None else 1))
    compute = pool["per_node_hourly_breakdown"]["instanceType"]
    if compute > settings.bid:
        raise ValueError("The quoted compute price exceeds the configured Spot bid.")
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
    other = pool["per_node_hourly_cost"] - compute
    cap = settings.bid + other
    # Allow a full minimum-billing increment on one cloud-disk billing boundary per node.
    disk_rate = sum(
        (pool["per_node_hourly_breakdown"].get(name, Decimal(0)) for name in ("systemDisk", "dataDisk")),
        Decimal(0),
    )
    vcpus = pool.get("vcpus") or 1
    minimum_minutes = 10 if vcpus == 1 else 5 if vcpus == 2 else 2
    disk_reserve_per_node = disk_rate * minimum_minutes / 60
    traffic = traffic_per_node * node_count
    disk_reserve = disk_reserve_per_node * node_count
    hourly = cap * node_count + traffic + disk_reserve
    run_total = (cap * node_count) * settings.budget.lifetime_minutes / 60 + traffic + disk_reserve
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
        "node_count": node_count,
        "hourly_envelope": hourly,
        "run_envelope": run_total,
        "temporary_traffic": traffic,
        "traffic_request_id": traffic_request,
        "cloud_disk_reserve": disk_reserve,
    }


def instance_parameters(life, settings, search, deployment, quote, network, release, key_data):
    if not isinstance(release, str) or not release.endswith("Z"):
        raise ValueError("Mandatory AutoReleaseTime must be a UTC ISO-8601 timestamp ending in Z.")
    pool, = quote["quote"]["pools"]
    node_count = max(1, int(getattr(life, "node_count", 1)))
    disk_names = life.disk_names()
    result = {
        **network,
        **life.tags,
        "ZoneId": settings.zone,
        "Amount": node_count,
        "MinAmount": node_count,
        "ImageId": pool["image_id"],
        "InstanceType": pool["instance_type"],
        "InstanceChargeType": "PostPaid",
        "SpotStrategy": search.strategy,
        "SpotPriceLimit": settings.bid,
        "SpotDuration": search.protection_hours,
        "SpotInterruptionBehavior": "Terminate",
        "InternetMaxBandwidthOut": 0,
        "InternetChargeType": "PayByTraffic",
        "AutoReleaseTime": release,
        "DeletionProtection": "false",
        "InstanceName": life.run_id,
        "UserData": key_data,
        "ClientToken": uuid4().hex,
        **deployment.system_disk.price_parameters("SystemDisk"),
        "SystemDisk.DiskName": disk_names[0],
    }
    if node_count > 1:
        result["UniqueSuffix"] = "true"
    for index, name in enumerate(disk_names[1:], 1):
        prefix = f"DataDisk.{index}"
        result.update(deployment.data_disk.price_parameters(prefix))
        result.update({f"{prefix}.DiskName": name, f"{prefix}.DeleteWithInstance": "true"})
    return result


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
    node_count, disks_per_node = validate_run_topology(topology, limits)
    search = Search.load(config, args.region, args.profile)
    if search.architecture != "x86_64":
        raise ValueError("The verified deployment uses an x86_64 Debian package on a Linux ECS image.")
    settings = RunSettings.load(config, search, args)
    deployment = Deployment.load(config, search)
    preflight = check_programs(settings, search.profile)
    candidate = checked_candidate(settings, search.architecture)
    api = LifecycleAPI(search.profile)
    identity = ram_identity(api, section(config, "cloud").get("expected_account_id"))
    quote = approved_quote(api, settings, deployment, search, topology)
    image = quote["quote"]["pools"][0]["image_id"]
    images = entries(api.query("ecs", "DescribeImages", settings.region, ImageId=image), "Images", "Image")
    if not any(row.get("ImageId") == image and row.get("Platform") in ("Ubuntu", "Debian") for row in images):
        raise ValueError("Run requires a Debian or Ubuntu image with cloud-init and Cloud Assistant.")
    run_id = f"rustfs-spot-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{uuid4().hex[:10]}"
    settings.results.mkdir(exist_ok=True, parents=True, mode=0o700)
    directory = settings.results / run_id
    directory.mkdir(mode=0o700)
    state = {
        "schema": 1,
        "run_id": run_id,
        "identity": identity,
        "profile": search.profile,
        "region": settings.region,
        "zone": settings.zone,
        "topology": f"{node_count}x{disks_per_node}",
        "node_count": node_count,
        "disks_per_node": disks_per_node,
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
            progress(f"ECS DryRun passed for {node_count}x{disks_per_node} in {settings.zone}.")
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

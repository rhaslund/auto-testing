"""Command line entry points for Spot planning, ephemeral cluster runs, and orphan sweeping."""

from __future__ import annotations

import argparse
from dataclasses import asdict
from decimal import Decimal
import json
import os
from pathlib import Path
import subprocess
import sys

from .aliyun import Aliyun, CloudError
from .config import Budget, ECS_MAX_DATA_DISKS, Limits, Search, load_config, positive_integer, section
from .plan import Deployment, inventory, now, verify_identity, zone_plans
from .run_config import SUPPORTED_SUITES
from .topology import Topology, parse_topology, validate_multipool_stripe_contract


def parser() -> argparse.ArgumentParser:
    command = argparse.ArgumentParser(prog="rustfs-spot", description=__doc__)
    command.add_argument(
        "--config",
        type=Path,
        help="YAML settings (defaults to ~/.config/rustfs-spot/config.yaml if present)",
    )
    subcommands = command.add_subparsers(dest="command", required=True)
    for name, description in (
        ("parse", "Parse a topology without contacting Alibaba Cloud"),
        ("inventory", "Query Spot instance type availability across candidate zones"),
        ("plan", "Quote available Spot layouts and check configured budget limits"),
    ):
        aliases = ["price"] if name == "plan" else []
        sub = subcommands.add_parser(name, aliases=aliases, help=description, description=description)
        sub.set_defaults(operation=name)
        sub.add_argument("--config", type=Path, default=argparse.SUPPRESS, help="YAML settings")
        sub.add_argument(
            "-t",
            "--topology",
            required=True,
            help="e.g. 1x4, 3x2, 4x4, 3x2+3x2, 4x4+4x4, 4x4+4x8+8x8, 16x24+8x4 or 4*100n",
        )
        if name != "parse":
            sub.add_argument("--profile", help="Override the configured Alibaba Cloud CLI profile")
            sub.add_argument("--region", action="append", help="Limit queries to a configured region (repeatable)")
        if name == "plan":
            sub.add_argument("--offline", action="store_true", help="Check topology and local limits without live queries")
            sub.add_argument(
                "--artifact",
                type=Path,
                help="Check that a 64-bit ELF artifact matches the configured CPU architecture",
            )

    run = subcommands.add_parser(
        "run",
        help="Dry run, deploy, expand, test and release an ephemeral single- or multi-pool Spot cluster "
        "(e.g. 1x4, 4x4, 3x2+3x2, 4x4+4x4, 4x4+4x8+8x8)",
    )
    run.set_defaults(operation="run")
    run.add_argument("--config", type=Path, default=argparse.SUPPRESS, help="YAML settings")
    run.add_argument("-t", "--topology", required=True)
    run.add_argument("--profile", help="Override the Alibaba Cloud CLI profile")
    run.add_argument("--region", action="append", help="Select one configured region")
    run.add_argument("--zone", help="Select an availability zone")
    run.add_argument("--artifact", type=Path, help="Local immutable RustFS Debian package")
    run.add_argument("--candidate-manifest", type=Path, help="Candidate provenance JSON")
    run.add_argument("--testing-repo", type=Path, help="Checkout containing auto-testing runners")
    run.add_argument("--jepsen-repo", type=Path, help="Checkout containing rustfs/Jepsen Spot runner")
    run.add_argument("--suite", choices=SUPPORTED_SUITES, default="scanner")
    run.add_argument("--upgrade-plan", type=Path, help="Pinned version plan for the upgrade-expansion suite")
    run.add_argument("--results-dir", type=Path, help="Parent directory for per-run journals and evidence")
    run.add_argument(
        "--staged-expansion",
        action="store_true",
        help="Deploy pool 0 first, verify SHA-256 dataset, then expand subsequent pools stage by stage",
    )
    run.add_argument(
        "--allow-mixed-stripe-width",
        action="store_true",
        help="Explicitly override RustFS's uniform erasure stripe-width check for multi-pool topologies",
    )
    run.add_argument("--dry-run", action="store_true", help="Verify ECS parameters without creating instances")
    run.add_argument("--yes", action="store_true", help="Acknowledge the configured node confirmation threshold")

    recover = subcommands.add_parser("destroy", help="Recover and verify cleanup using a saved run journal")
    recover.set_defaults(operation="destroy")
    recover.add_argument("--run-dir", type=Path, required=True, help="Directory containing run-state.json")
    recover.add_argument("--profile", help="Override the profile with the same recorded RAM identity")

    sweep_cmd = subcommands.add_parser(
        "sweep",
        help="Scan and terminate leaked Aliyun ECS/VPC resources tagged managed_by=rustfs-spot",
        description=(
            "Scan and terminate leaked Aliyun ECS/VPC resources tagged managed_by=rustfs-spot. "
            "Note: local flock locks only protect runs on this controller host; remote-controller "
            "runs are protected by --max-age-minutes (default 120, safety floor 15 unless --include-young)."
        ),
    )
    sweep_cmd.set_defaults(operation="sweep")
    sweep_cmd.add_argument("--config", type=Path, default=argparse.SUPPRESS, help="YAML settings")
    sweep_cmd.add_argument("--profile", help="Override the configured Alibaba Cloud CLI profile")
    sweep_cmd.add_argument("--region", action="append", help="Target region(s) to sweep (repeatable)")
    sweep_cmd.add_argument(
        "--max-age-minutes",
        type=int,
        default=120,
        help="Maximum allowed age in minutes for unlocked tagged resources (default: 120; floor: 15 unless --include-young)",
    )
    sweep_cmd.add_argument(
        "--include-young",
        action="store_true",
        help="Allow sweeping resources younger than 15 minutes (use only when no remote controllers are active)",
    )
    sweep_cmd.add_argument("--dry-run", action="store_true", help="Report leaked resources without terminating them")
    sweep_cmd.add_argument(
        "--proof-out",
        type=Path,
        help="Write machine-readable zero-residual teardown proof JSON to this path",
    )

    protocol = subcommands.add_parser("protocol-local", help="Test an existing dedicated loopback RustFS endpoint")
    protocol.set_defaults(operation="protocol-local")
    protocol.add_argument("--endpoint", required=True)
    protocol.add_argument("--results-dir", type=Path, required=True, help="New directory for this test's evidence")
    protocol.add_argument("--s3chaos-bin", default="s3chaos")
    protocol.add_argument("--dedicated", required=True, action="store_true", help="Confirm an isolated test target")
    return command


def resolve_topology(config: dict, expression: str) -> Topology:
    settings = section(config, "topology")
    presets = section(settings, "presets")
    default = positive_integer(settings.get("default_disks_per_node"), "topology.default_disks_per_node")
    value = presets.get(expression, expression)
    if not isinstance(value, str):
        raise ValueError("The topology preset must contain a topology expression.")
    return parse_topology(value, default)


def check_topology(topology: Topology, limits: Limits) -> tuple[list[str], bool]:
    findings = []
    if topology.data_disks is None:
        findings.append("Specify disks per node in the topology or configure topology.default_disks_per_node.")
    if limits.max_nodes is not None and topology.nodes > limits.max_nodes:
        findings.append(f"Topology exceeds the configured limit of {limits.max_nodes} nodes.")
    disk_limit = min(limits.max_disks_per_node or ECS_MAX_DATA_DISKS, ECS_MAX_DATA_DISKS)
    if any(pool.disks_per_node is not None and pool.disks_per_node > disk_limit for pool in topology.pools):
        findings.append(f"Topology exceeds the limit of {disk_limit} ECS data disks per node.")
    confirmation = limits.confirm_above_nodes is not None and topology.nodes > limits.confirm_above_nodes
    return findings, confirmation


def check_artifact(path: Path, architecture: str) -> None:
    with path.open("rb") as handle:
        header = handle.read(20)
    if len(header) < 20 or header[:6] != b"\x7fELF\x02\x01" or header[7] not in (0, 3):
        raise ValueError("Artifact must be a 64-bit little-endian ELF executable with System V or Linux ABI.")
    expected = {"x86_64": 62, "aarch64": 183}[architecture]
    if int.from_bytes(header[18:20], "little") != expected:
        raise ValueError(f"Artifact ELF machine does not match {architecture}.")


def json_value(value: object) -> str:
    if isinstance(value, Decimal):
        return format(value, "f")
    raise TypeError(f"Cannot serialize type {type(value).__name__}.")


def emit(result: dict) -> None:
    print(json.dumps(result, indent=2, default=json_value))


def execute(args: argparse.Namespace) -> int:
    if args.operation == "protocol-local":
        from .protocol import check_protocol, run_protocol

        programs = check_protocol(args.s3chaos_bin)
        emit(
            run_protocol(
                programs["s3chaos"],
                args.endpoint,
                os.getenv("RUSTFS_ACCESS_KEY"),
                os.getenv("RUSTFS_SECRET_KEY"),
                args.results_dir.resolve(),
                lambda seconds: seconds,
            )
        )
        return 0
    if args.operation == "destroy":
        from .run import destroy

        code, output = destroy(args.run_dir, args.profile)
        emit(output)
        return code
    if args.operation == "sweep":
        from .sweep import execute_sweep

        config = load_config(args.config)
        code, output = execute_sweep(
            config,
            profile=args.profile,
            regions=args.region,
            max_age_minutes=args.max_age_minutes,
            include_young=args.include_young,
            dry_run=args.dry_run,
            proof_out=args.proof_out,
        )
        emit(output)
        return code

    config = load_config(args.config)
    topology = resolve_topology(config, args.topology)
    result = {"topology": topology.as_dict()}
    if topology.data_disks is not None:
        result["stripe_contract"] = validate_multipool_stripe_contract(
            topology, allow_mixed_stripe_width=True
        )
    if args.operation == "parse":
        emit(result)
        return 0

    limits = Limits.load(config)
    findings, confirmation = check_topology(topology, limits)
    result.update(limits=asdict(limits), requires_confirmation=confirmation)
    if findings or getattr(args, "offline", False):
        artifact = getattr(args, "artifact", None)
        if artifact and not findings:
            architecture = section(config, "deployment").get("architecture")
            if architecture not in ("x86_64", "aarch64"):
                raise ValueError("Set deployment.architecture before checking an artifact offline.")
            check_artifact(artifact, architecture)
        result.update(status="blocked" if findings else "offline", issues=findings)
        emit(result)
        return 3 if findings else 0

    if args.operation == "run":
        from .run import execute_run

        if confirmation and not args.yes and not args.dry_run:
            raise ValueError("This topology exceeds the confirmation threshold. Use --yes to acknowledge it.")
        code, output = execute_run(config, args, topology)
        emit(output)
        return code

    search = Search.load(config, args.region, args.profile)
    deployment = None
    if args.operation == "plan":
        budget = Budget.load(config)
        deployment = Deployment.load(config, search)
        if args.artifact:
            check_artifact(args.artifact, search.architecture)
    api = Aliyun(search.profile)
    identity = verify_identity(api, section(config, "cloud").get("expected_account_id"))
    offers, problems = inventory(api, search, topology)
    result.update(
        query_started_as=identity,
        profile=search.profile,
        architecture=search.architecture,
        candidate_regions=search.regions,
        spot_strategy=search.strategy,
        inventory_observed_at=now(),
        inventory=[offer.as_dict() for offer in offers],
        issues=problems,
        availability_semantics=(
            "ECS reports sale status per zone and instance type. "
            "Capacity and account quotas are unverified."
        ),
    )
    if deployment is None:
        required_disks = max(pool.disks_per_node for pool in topology.pools)
        available = any(offer.available and offer.max_data_disks >= required_disks for offer in offers)
        result.update(status="available" if available else "unavailable")
        emit(result)
        return 0 if available else 3

    options = zone_plans(api, search, deployment, topology, offers, budget, problems)
    if not options:
        status = "unavailable"
    elif all(option["budget_status"] == "outside_limits" for option in options):
        status = "outside_budget"
    else:
        status = "quoted"
    result.update(
        status=status,
        options=options,
        budget=asdict(budget),
        system_disk=asdict(deployment.system_disk),
        data_disk=asdict(deployment.data_disk),
        spot_protection_hours=search.protection_hours,
        public_bandwidth_mbps=0,
        cost_scope=(
            "ECS instance, image, system disk and data disks. "
            "External network and services are outside the quote."
        ),
    )
    emit(result)
    return 0 if status == "quoted" else 3


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return execute(args)
    except (CloudError, OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"rustfs-spot: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

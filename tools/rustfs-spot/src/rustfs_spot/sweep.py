"""Global orphan sweeper for Alibaba Cloud resources tagged managed_by=rustfs-spot."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path

from .aliyun import CloudError, LifecycleAPI
from .config import names, section
from .journal import active_locked_run_ids, write_json
from .lifecycle import (
    ABSENT,
    LEGACY_RUN_ID_TAG_KEY,
    MANAGED_BY_TAG_KEY,
    MANAGED_BY_TAG_VALUE,
    RUN_ID_TAG_KEY,
    ram_identity,
    row_tags,
    wait_for,
)
from .plan import entries, now


MIN_SAFE_SWEEP_AGE_MINUTES = 15
PAGE_SIZE = 100
MAX_PAGES = 1000

SWEEP_KINDS: tuple[str, ...] = ("instance", "disk", "security_group", "vswitch", "vpc")
KIND_TO_BUCKET: dict[str, str] = {
    "instance": "instances",
    "disk": "disks",
    "security_group": "security_groups",
    "vswitch": "vswitches",
    "vpc": "vpcs",
}


def parse_utc_timestamp(raw: object) -> datetime | None:
    """Parse Aliyun ISO-8601 UTC timestamps such as 2026-12-08T10:00Z or 2026-12-08T10:00:00Z."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _abandoned_local_run_ids(account: str, active_ids: set[str], lock_root: Path | None) -> set[str]:
    """Detect local pending run_id(s) whose controller process is no longer holding the flock."""
    root = lock_root or Path.home() / ".cache/rustfs-spot"
    pending_file = root / f"{account}.json"
    if not pending_file.exists():
        return set()
    try:
        owner = Path(json.loads(pending_file.read_text(encoding="utf-8"))["run_directory"])
        state = json.loads((owner / "run-state.json").read_text(encoding="utf-8"))
        run_id = state.get("run_id")
        if isinstance(run_id, str) and run_id and run_id not in active_ids:
            return {run_id}
    except (OSError, KeyError, json.JSONDecodeError, TypeError):
        return set()
    return set()


def _tag_filter_params() -> dict[str, str]:
    return {
        "Tag.1.Key": MANAGED_BY_TAG_KEY,
        "Tag.1.Value": MANAGED_BY_TAG_VALUE,
    }


def _describe_tagged(api: LifecycleAPI, region: str, kind: str) -> list[dict]:
    """Paginate through all Alibaba Cloud resources tagged managed_by=rustfs-spot."""
    query_map = {
        "instance": ("ecs", "DescribeInstances", "Instances", "Instance"),
        "disk": ("ecs", "DescribeDisks", "Disks", "Disk"),
        "security_group": ("ecs", "DescribeSecurityGroups", "SecurityGroups", "SecurityGroup"),
        "vswitch": ("vpc", "DescribeVSwitches", "VSwitches", "VSwitch"),
        "vpc": ("vpc", "DescribeVpcs", "Vpcs", "Vpc"),
    }
    service, operation, wrapper, label = query_map[kind]
    all_rows: list[dict] = []
    page_number = 1

    while page_number <= MAX_PAGES:
        try:
            response = api.query(
                service,
                operation,
                region,
                PageNumber=page_number,
                PageSize=PAGE_SIZE,
                **_tag_filter_params(),
            )
        except CloudError as error:
            if error.code in ABSENT:
                break
            raise
        page_rows = entries(response, wrapper, label)
        if not page_rows:
            break
        all_rows.extend(page_rows)
        total_count = response.get("TotalCount")
        if isinstance(total_count, int) and not isinstance(total_count, bool):
            if len(all_rows) >= total_count:
                break
        elif len(page_rows) < PAGE_SIZE:
            break
        page_number += 1

    filtered: list[dict] = []
    for row in all_rows:
        tags = row_tags(row)
        # Keep rows whose explicit tags confirm managed_by=rustfs-spot (or if mock API omitted Tags after tag filter).
        if not tags or tags.get(MANAGED_BY_TAG_KEY) == MANAGED_BY_TAG_VALUE:
            filtered.append(row)
    return filtered


def _classify_resource(
    kind: str,
    region: str,
    row: dict,
    *,
    now_utc: datetime,
    max_age_minutes: int,
    active_run_ids: set[str],
    abandoned_run_ids: set[str],
) -> dict:
    id_field = {
        "instance": "InstanceId",
        "disk": "DiskId",
        "security_group": "SecurityGroupId",
        "vswitch": "VSwitchId",
        "vpc": "VpcId",
    }[kind]
    name_field = {
        "instance": "InstanceName",
        "disk": "DiskName",
        "security_group": "SecurityGroupName",
        "vswitch": "VSwitchName",
        "vpc": "VpcName",
    }[kind]
    tags = row_tags(row)
    run_id = tags.get(RUN_ID_TAG_KEY) or tags.get(LEGACY_RUN_ID_TAG_KEY) or ""
    created_raw = row.get("CreationTime")
    created_dt = parse_utc_timestamp(created_raw)
    age_minutes = round((now_utc - created_dt).total_seconds() / 60.0, 2) if created_dt is not None else None

    release_raw = row.get("AutoReleaseTime") if kind == "instance" else None
    release_dt = parse_utc_timestamp(release_raw)
    release_expired = release_dt is not None and release_dt <= now_utc

    has_active_lock = bool(run_id and run_id in active_run_ids)
    is_abandoned = bool(run_id and run_id in abandoned_run_ids)

    reason = "within_grace_window"
    is_orphan = False
    if has_active_lock and not release_expired:
        reason = "active_lock_protected"
        is_orphan = False
    elif release_expired:
        reason = "auto_release_expired"
        is_orphan = True
    elif is_abandoned:
        reason = "abandoned_local_lock"
        is_orphan = True
    elif age_minutes is None:
        reason = "missing_creation_time_unlocked"
        is_orphan = True
    elif age_minutes >= max_age_minutes:
        reason = "age_exceeded"
        is_orphan = True

    return {
        "kind": kind,
        "region": region,
        "id": row.get(id_field),
        "name": row.get(name_field),
        "status": row.get("Status"),
        "run_id": run_id or None,
        "creation_time": created_raw,
        "auto_release_time": release_raw,
        "age_minutes": age_minutes,
        "has_active_lock": has_active_lock,
        "is_orphan": is_orphan,
        "reason": reason,
        "instance_id": row.get("InstanceId") if kind == "disk" else None,
    }


def _resolve_sweep_targets(
    config: dict,
    profile_override: str | None,
    region_overrides: list[str] | None,
) -> tuple[str, tuple[str, ...], object]:
    cloud = section(config, "cloud")
    profile_name = profile_override or cloud.get("profile")
    if not isinstance(profile_name, str) or not profile_name.strip():
        raise ValueError("Set cloud.profile or pass --profile for sweep.")
    configured_raw = cloud.get("regions")
    if region_overrides:
        regions = tuple(dict.fromkeys(region_overrides))
    elif configured_raw:
        regions = names(configured_raw, "cloud.regions", r"[a-z][a-z0-9-]+")
    else:
        raise ValueError("Provide at least one --region or configure cloud.regions for sweep.")
    return profile_name, regions, cloud.get("expected_account_id")


def _wait_disk_deletable(client: LifecycleAPI, region: str, disk_id: str) -> str:
    """Wait until an orphan disk disappears or reaches Status=='Available' with no InstanceId.

    Returns ``"gone"`` if already auto-deleted, or ``"available"`` when safe for DeleteDisk.
    Raises ``TimeoutError`` if the disk remains ``Detaching`` / ``In_use`` past the deadline.
    """
    def probe() -> str | None:
        live_rows = [row for row in _describe_tagged(client, region, "disk") if row.get("DiskId") == disk_id]
        if not live_rows:
            return "gone"
        row = live_rows[0]
        if row.get("Status") == "Available" and not row.get("InstanceId"):
            return "available"
        return None

    return wait_for(probe, 60, f"disk {disk_id} to finish detaching in {region}")


def execute_sweep(
    config: dict,
    *,
    profile: str | None = None,
    regions: list[str] | None = None,
    max_age_minutes: int = 120,
    include_young: bool = False,
    dry_run: bool = False,
    proof_out: Path | None = None,
    api: LifecycleAPI | None = None,
    now_utc: datetime | None = None,
    lock_root: Path | None = None,
) -> tuple[int, dict]:
    """Scan tagged Aliyun ECS/VPC resources, sweep leaked orphans, and emit zero-residual proof."""
    if max_age_minutes < 0:
        raise ValueError("--max-age-minutes must be >= 0.")
    if max_age_minutes < MIN_SAFE_SWEEP_AGE_MINUTES and not include_young:
        raise ValueError(
            f"--max-age-minutes={max_age_minutes} is below the {MIN_SAFE_SWEEP_AGE_MINUTES}-minute "
            "multi-controller safety floor (local flock locks only protect runs on this host). "
            "Pass --include-young to explicitly override."
        )
    profile_name, target_regions, expected_account = _resolve_sweep_targets(config, profile, regions)
    client = api or LifecycleAPI(profile_name)
    identity = ram_identity(client, expected_account)
    ref_now = now_utc or datetime.now(timezone.utc)
    active_run_ids = active_locked_run_ids(identity["account"], lock_root=lock_root)
    abandoned_run_ids = _abandoned_local_run_ids(identity["account"], active_run_ids, lock_root)

    def _empty_buckets() -> dict[str, list[dict]]:
        return {bucket: [] for bucket in KIND_TO_BUCKET.values()}

    discovered = _empty_buckets()
    orphans = _empty_buckets()
    terminated = _empty_buckets()
    errors: list[dict] = []

    # Phase 1: Discover and classify all managed_by=rustfs-spot resources across target regions.
    for region in target_regions:
        for kind in SWEEP_KINDS:
            bucket = KIND_TO_BUCKET[kind]
            rows = _describe_tagged(client, region, kind)
            for row in rows:
                item = _classify_resource(
                    kind,
                    region,
                    row,
                    now_utc=ref_now,
                    max_age_minutes=max_age_minutes,
                    active_run_ids=active_run_ids,
                    abandoned_run_ids=abandoned_run_ids,
                )
                discovered[bucket].append(item)
                if item["is_orphan"]:
                    orphans[bucket].append(item)

    # Phase 2: Terminate leaked resources in strict dependency order unless --dry-run:
    #   instances -> wait gone -> disks (wait Available) -> security_groups -> vswitches -> vpcs
    if not dry_run:
        for region in target_regions:
            # 2.1 Instances
            region_instances = [item for item in orphans["instances"] if item["region"] == region and item["id"]]
            if region_instances:
                ids = [item["id"] for item in region_instances]
                for start in range(0, len(ids), 100):
                    batch = ids[start : start + 100]
                    params = {f"InstanceId.{idx}": iid for idx, iid in enumerate(batch, 1)}
                    try:
                        client.query("ecs", "DeleteInstances", region, Force="true", **params)
                        for item in region_instances[start : start + 100]:
                            terminated["instances"].append(item)
                    except CloudError as error:
                        if error.code not in ABSENT:
                            errors.append({"region": region, "kind": "instance", "ids": batch, "error": str(error)})
                try:
                    wait_for(
                        lambda r=region, expected=set(ids): not any(
                            row.get("InstanceId") in expected for row in _describe_tagged(client, r, "instance")
                        ),
                        90,
                        f"orphan instance termination in {region}",
                    )
                except (TimeoutError, CloudError) as error:
                    errors.append({"region": region, "kind": "instance", "ids": ids, "error": str(error)})

            # 2.2 Disks (always wait until Available and detached before DeleteDisk)
            region_disks = [item for item in orphans["disks"] if item["region"] == region and item["id"]]
            for item in region_disks:
                disk_id = item["id"]
                status = item.get("status")
                needs_wait = status != "Available" or bool(item.get("instance_id"))
                if needs_wait:
                    try:
                        outcome = _wait_disk_deletable(client, region, disk_id)
                    except (TimeoutError, CloudError) as error:
                        errors.append({"region": region, "kind": "disk", "id": disk_id, "error": str(error)})
                        continue
                    if outcome == "gone":
                        terminated["disks"].append(item)
                        continue
                try:
                    client.query("ecs", "DeleteDisk", region, DiskId=disk_id)
                    terminated["disks"].append(item)
                except CloudError as error:
                    if error.code in ABSENT:
                        terminated["disks"].append(item)
                    else:
                        errors.append({"region": region, "kind": "disk", "id": disk_id, "error": str(error)})

            # 2.3 Security groups
            region_sgs = [item for item in orphans["security_groups"] if item["region"] == region and item["id"]]
            for item in region_sgs:
                sg_id = item["id"]
                try:
                    client.query("ecs", "DeleteSecurityGroup", region, SecurityGroupId=sg_id)
                    terminated["security_groups"].append(item)
                except CloudError as error:
                    if error.code in ABSENT:
                        terminated["security_groups"].append(item)
                    else:
                        errors.append({"region": region, "kind": "security_group", "id": sg_id, "error": str(error)})

            # 2.4 vSwitches (after instances & security groups release ENIs)
            region_vswitches = [item for item in orphans["vswitches"] if item["region"] == region and item["id"]]
            for item in region_vswitches:
                vsw_id = item["id"]
                try:
                    client.query("vpc", "DeleteVSwitch", region, VSwitchId=vsw_id)
                    terminated["vswitches"].append(item)
                except CloudError as error:
                    if error.code in ABSENT:
                        terminated["vswitches"].append(item)
                    else:
                        errors.append({"region": region, "kind": "vswitch", "id": vsw_id, "error": str(error)})
            if region_vswitches:
                vsw_ids = {item["id"] for item in region_vswitches}
                try:
                    wait_for(
                        lambda r=region, expected=vsw_ids: not any(
                            row.get("VSwitchId") in expected for row in _describe_tagged(client, r, "vswitch")
                        ),
                        45,
                        f"orphan vSwitch deletion in {region}",
                    )
                except (TimeoutError, CloudError) as error:
                    errors.append({"region": region, "kind": "vswitch", "ids": sorted(vsw_ids), "error": str(error)})

            # 2.5 VPCs (after all child vSwitches and security groups are gone)
            region_vpcs = [item for item in orphans["vpcs"] if item["region"] == region and item["id"]]
            for item in region_vpcs:
                vpc_id = item["id"]
                try:
                    client.query("vpc", "DeleteVpc", region, VpcId=vpc_id)
                    terminated["vpcs"].append(item)
                except CloudError as error:
                    if error.code in ABSENT:
                        terminated["vpcs"].append(item)
                    else:
                        errors.append({"region": region, "kind": "vpc", "id": vpc_id, "error": str(error)})

    # Phase 3: Re-query Aliyun ECS & VPC to verify zero-residual state.
    residual = _empty_buckets()
    total_tagged_after = {bucket: 0 for bucket in KIND_TO_BUCKET.values()}
    if dry_run:
        residual = {k: list(v) for k, v in orphans.items()}
        total_tagged_after = {k: len(v) for k, v in discovered.items()}
    else:
        for region in target_regions:
            for kind in SWEEP_KINDS:
                bucket = KIND_TO_BUCKET[kind]
                rows = _describe_tagged(client, region, kind)
                total_tagged_after[bucket] += len(rows)
                for row in rows:
                    item = _classify_resource(
                        kind,
                        region,
                        row,
                        now_utc=ref_now,
                        max_age_minutes=max_age_minutes,
                        active_run_ids=active_run_ids,
                        abandoned_run_ids=abandoned_run_ids,
                    )
                    if item["is_orphan"]:
                        residual[bucket].append(item)

    residual_instances = len(residual["instances"])
    residual_disks = len(residual["disks"])
    residual_sgs = len(residual["security_groups"])
    residual_vswitches = len(residual["vswitches"])
    residual_vpcs = len(residual["vpcs"])
    zero_residual_verified = (
        residual_instances == 0
        and residual_disks == 0
        and residual_sgs == 0
        and residual_vswitches == 0
        and residual_vpcs == 0
        and len(errors) == 0
    )

    proof = {
        "schema_version": 1,
        "command": "rustfs-spot sweep",
        "generated_at_utc": now(),
        "account": identity["account"],
        "identity": identity,
        "profile": profile_name,
        "regions": list(target_regions),
        "tag_filter": {MANAGED_BY_TAG_KEY: MANAGED_BY_TAG_VALUE},
        "max_age_minutes": max_age_minutes,
        "include_young": include_young,
        "dry_run": dry_run,
        "lock_scope": "local_controller_only",
        "lock_scope_note": (
            "Local flock locks only protect runs executing on this controller host. "
            "Remote-controller runs are protected by the max_age_minutes window and AutoReleaseTime."
        ),
        "active_locked_run_ids": sorted(active_run_ids),
        "discovered": discovered,
        "orphan_candidates": orphans,
        "terminated": terminated,
        "total_tagged_after": total_tagged_after,
        "residual_instances": residual_instances,
        "residual_disks": residual_disks,
        "residual_security_groups": residual_sgs,
        "residual_vswitches": residual_vswitches,
        "residual_vpcs": residual_vpcs,
        "residual_resources": residual,
        "errors": errors,
        "zero_residual_verified": zero_residual_verified,
    }

    if proof_out is not None:
        proof_path = proof_out.expanduser().resolve()
        proof_path.parent.mkdir(parents=True, exist_ok=True)
        write_json(proof_path, proof)

    if dry_run:
        return 0, proof
    return (0 if zero_residual_verified else 4), proof

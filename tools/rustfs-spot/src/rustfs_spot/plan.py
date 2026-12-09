"""Discover categorical Spot availability and quote same-zone cluster layouts."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from fnmatch import fnmatchcase
from itertools import chain

from .aliyun import Aliyun, CloudError
from .config import Budget, Disk, ECS_MAX_DATA_DISKS, Search, section
from .topology import Topology


SPEC_BATCH_SIZE = 10
CREATION_DATA_DISKS = 16
CPU_ARCHITECTURE = {"x86_64": "X86", "aarch64": "ARM"}


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def entries(payload: dict, wrapper: str, name: str) -> list[dict]:
    data = payload.get(wrapper, [])
    values = data.get(name, []) if isinstance(data, dict) else data
    if not isinstance(values, list) or any(not isinstance(item, dict) for item in values):
        raise ValueError(f"Unexpected ECS response for {wrapper}.{name}.")
    return values


def resources(zone: dict, kind: str) -> list[dict]:
    return list(chain.from_iterable(
        entries(group, "SupportedResources", "SupportedResource")
        for group in entries(zone, "AvailableResources", "AvailableResource") if group.get("Type") == kind
    ))


def verify_identity(api: Aliyun, expected_account: object) -> str:
    result = api.query("sts", "GetCallerIdentity")
    identity = result.get("IdentityType")
    if identity not in ("RAMUser", "AssumedRoleUser"):
        raise ValueError("Use a dedicated RAM user or role for live queries.")
    if expected_account is not None and str(expected_account) != str(result.get("AccountId")):
        raise ValueError("The CLI profile does not match cloud.expected_account_id.")
    return identity


@dataclass(frozen=True)
class Offer:
    region: str
    zone: str
    instance_type: str
    vcpus: int
    memory_gib: int | Decimal
    max_data_disks: int
    status: str | None
    status_category: str | None
    query_request_id: str | None

    @property
    def available(self) -> bool:
        return self.status == "Available" and self.status_category == "WithStock"

    def as_dict(self) -> dict:
        return {**asdict(self), "available": self.available}


def issue(region: str, error: CloudError | ValueError, **context) -> dict:
    detail = error.as_dict() if isinstance(error, CloudError) else {"message": str(error)}
    return {"region": region, **context, **detail}


def instance_specs(api: Aliyun, search: Search) -> dict:
    specs = {}
    for start in range(0, len(search.instance_types), SPEC_BATCH_SIZE):
        batch = search.instance_types[start : start + SPEC_BATCH_SIZE]
        params = {f"InstanceTypes.{index}": name for index, name in enumerate(batch, 1)}
        for region in search.regions:
            try:
                response = api.query("ecs", "DescribeInstanceTypes", region, **params)
            except CloudError:
                if region == search.regions[-1]:
                    raise
                continue
            by_id = {item.get("InstanceTypeId"): item for item in entries(response, "InstanceTypes", "InstanceType")}
            specs.update({name: by_id[name] for name in batch if name in by_id})
            break
    return specs


def inventory(api: Aliyun, search: Search, topology: Topology) -> tuple[list[Offer], list[dict]]:
    min_disks = min(pool.disks_per_node for pool in topology.pools)
    specs = instance_specs(api, search)
    offers = []
    problems = []
    for region in search.regions:
        for instance_type in search.instance_types:
            spec = specs.get(instance_type, {})
            try:
                if spec.get("CpuArchitecture") != CPU_ARCHITECTURE[search.architecture]:
                    raise ValueError("Instance type is missing or does not match the requested CPU architecture.")
                disks = spec.get("DiskQuantity")
                if type(disks) is not int or min(ECS_MAX_DATA_DISKS, disks - 1) < min_disks:
                    raise ValueError("Instance type cannot attach the required system and data disks.")
                max_disks = min(ECS_MAX_DATA_DISKS, disks - 1)
                response = api.query(
                    "ecs", "DescribeAvailableResource", region, DestinationResource="InstanceType",
                    ResourceType="instance", InstanceType=instance_type, InstanceChargeType="PostPaid",
                    SpotStrategy=search.strategy, NetworkCategory="vpc",
                )
                before = len(offers)
                for zone in entries(response, "AvailableZones", "AvailableZone"):
                    zone_id = zone.get("ZoneId")
                    for resource in resources(zone, "InstanceType"):
                        if zone_id and resource.get("Value") == instance_type:
                            offers.append(Offer(
                                region, zone_id, instance_type, spec.get("CpuCoreCount"), spec.get("MemorySize"),
                                max_disks, resource.get("Status"), resource.get("StatusCategory"), response.get("RequestId"),
                            ))
                if len(offers) == before:
                    raise ValueError("ECS returned no availability for this instance type.")
            except (CloudError, ValueError) as error:
                problems.append(issue(region, error, instance_type=instance_type))
    return offers, problems


@dataclass(frozen=True)
class Deployment:
    system_disk: Disk
    data_disk: Disk
    image_name: str | None
    image_by_region: dict

    @classmethod
    def load(cls, config: dict, search: Search) -> "Deployment":
        deployment = section(config, "deployment")
        image_name = deployment.get("image_name")
        overrides = section(deployment, "image_by_region")
        if image_name is not None and (not isinstance(image_name, str) or not image_name):
            raise ValueError("deployment.image_name must be a nonempty string.")
        if any(not isinstance(value, str) or not value for value in overrides.values()):
            raise ValueError("deployment.image_by_region must map regions to image IDs.")
        if not image_name and any(region not in overrides for region in search.regions):
            raise ValueError("Set deployment.image_name or provide an image ID for each candidate region.")
        if search.protection_hours is None:
            raise ValueError("Set cloud.spot.duration_hours before requesting a price.")
        return cls(Disk.load(deployment, "system_disk"), Disk.load(deployment, "data_disks"), image_name, overrides)


def region_image(api: Aliyun, search: Search, deployment: Deployment, region: str) -> str:
    image_id = deployment.image_by_region.get(region)
    response = api.query(
        "ecs", "DescribeImages", region, OSType="linux", Architecture=search.architecture,
        ImageId=image_id, ImageName=deployment.image_name if image_id is None else None,
        ImageOwnerAlias="system" if image_id is None else None, Status="Available", PageSize=100,
    )
    usable = []
    for image in entries(response, "Images", "Image"):
        name = image.get("ImageId")
        if not isinstance(name, str) or image.get("Architecture") != search.architecture:
            continue
        matches = name == image_id if image_id else fnmatchcase(image.get("ImageName") or "", deployment.image_name)
        size = image.get("Size")
        if matches and type(size) is int and 0 < size <= deployment.system_disk.size_gib:
            usable.append((image.get("CreationTime") or "", name))
    if not usable:
        raise ValueError("No configured Linux image matches the architecture and system disk size.")
    return max(usable)[1]


def check_disk(api: Aliyun, offer: Offer, disk: Disk, kind: str) -> str | None:
    response = api.query(
        "ecs", "DescribeAvailableResource", offer.region, ZoneId=offer.zone, DestinationResource=kind,
        ResourceType="instance" if kind == "SystemDisk" else "disk", InstanceType=offer.instance_type,
        InstanceChargeType="PostPaid",
    )
    for zone in entries(response, "AvailableZones", "AvailableZone"):
        if zone.get("ZoneId") != offer.zone:
            continue
        for row in resources(zone, kind):
            if row.get("Value") != disk.category or row.get("Status") != "Available":
                continue
            minimum, maximum = row.get("Min"), row.get("Max")
            if isinstance(minimum, int) and isinstance(maximum, int) and minimum <= disk.size_gib <= maximum:
                return response.get("RequestId")
    raise ValueError(f"{kind} {disk.category} at {disk.size_gib} GiB is unavailable for this offer.")


def price_value(raw: object) -> Decimal:
    try:
        value = Decimal(str(raw))
    except InvalidOperation as error:
        raise ValueError("ECS returned a missing or invalid trade price.") from error
    if not value.is_finite() or value < 0:
        raise ValueError("ECS returned an invalid trade price.")
    return value


def price_response(response: dict) -> tuple[str, Decimal, dict]:
    info = response.get("PriceInfo")
    detail = info.get("Price") if isinstance(info, dict) else None
    if not isinstance(detail, dict):
        raise ValueError("ECS returned no price details for this quote.")
    currency = detail.get("Currency")
    if not isinstance(currency, str) or len(currency) != 3 or not currency.isupper():
        raise ValueError("ECS did not identify the currency for the quote.")
    return currency, price_value(detail.get("TradePrice")), detail


def price_offer(api: Aliyun, search: Search, deployment: Deployment, offer: Offer,
                disk_count: int, image: str, disk_inventory_ids: list) -> dict:
    attached = min(disk_count, CREATION_DATA_DISKS)
    params = deployment.system_disk.price_parameters("SystemDisk")
    for index in range(1, attached + 1):
        params.update(deployment.data_disk.price_parameters(f"DataDisk.{index}"))
    response = api.query(
        "ecs", "DescribePrice", offer.region, ZoneId=offer.zone, ResourceType="instance", InstanceType=offer.instance_type,
        ImageId=image, SpotStrategy=search.strategy, SpotDuration=search.protection_hours, PriceUnit="Hour", Period=1,
        Amount=1, InternetMaxBandwidthOut=0, **params,
    )
    currency, total, price = price_response(response)
    components = defaultdict(Decimal)
    data_lines = 0
    for row in entries(price, "DetailInfos", "DetailInfo"):
        resource = row.get("Resource")
        if not isinstance(resource, str) or not resource:
            raise ValueError("ECS returned a price component without a resource kind.")
        components[resource] += price_value(row.get("TradePrice"))
        data_lines += resource == "dataDisk"
    if not {"instanceType", "systemDisk"}.issubset(components) or data_lines != attached:
        raise ValueError("ECS quote omitted the requested instance, system disk, or attached data disk detail.")
    if abs(sum(components.values(), Decimal(0)) - total) > Decimal("0.000001"):
        raise ValueError("The ECS trade price does not reconcile with its line items.")
    request_ids = [response.get("RequestId")]
    extra = disk_count - attached
    if extra:
        response = api.query(
            "ecs", "DescribePrice", offer.region, ZoneId=offer.zone, ResourceType="disk", PriceUnit="Hour", Period=1,
            **deployment.data_disk.price_parameters("DataDisk.1"),
        )
        extra_currency, disk_price, _ = price_response(response)
        if extra_currency != currency:
            raise ValueError("Separately attached data disks were quoted in a different currency.")
        components["separatelyAttachedDataDisk"] = extra * disk_price
        total += extra * disk_price
        request_ids.append(response.get("RequestId"))
    return {
        **offer.as_dict(), "image_id": image,
        "data_disks_per_node": disk_count, "disks_at_creation": attached, "disks_to_attach": extra,
        "currency": currency, "per_node_hourly_cost": total, "per_node_hourly_breakdown": dict(components),
        "price_request_ids": request_ids, "disk_inventory_request_ids": disk_inventory_ids, "quoted_at": now(),
    }


def budget_details(total: Decimal, currency: str, budget: Budget) -> dict:
    run_cost = None if budget.lifetime_minutes is None else total * budget.lifetime_minutes / 60
    checks = {
        "currency_matches": None if budget.currency is None else currency == budget.currency,
        "hourly_within_limit": None if budget.hourly is None else total <= budget.hourly,
        "run_within_limit": None if budget.run is None else run_cost <= budget.run,
    }
    if False in checks.values():
        status = "outside_limits"
    elif budget.hourly is None or budget.run is None:
        status = "unconfirmed"
    else:
        status = "within_limits"
    return {"estimated_run_cost": run_cost, "budget_status": status, "budget_checks": checks}


def zone_plans(api: Aliyun, search: Search, deployment: Deployment, topology: Topology,
               offers: list[Offer], budget: Budget, problems: list[dict]) -> list[dict]:
    by_zone = defaultdict(list)
    for offer in offers:
        if offer.available:
            by_zone[(offer.region, offer.zone)].append(offer)
    images = {}
    plans = []
    required = sorted({pool.disks_per_node for pool in topology.pools})
    for (region, zone), candidates in by_zone.items():
        if not any(offer.max_data_disks >= max(required) for offer in candidates):
            continue
        if region not in images:
            try:
                images[region] = region_image(api, search, deployment, region)
            except (CloudError, ValueError) as error:
                images[region] = None
                problems.append(issue(region, error))
        if images[region] is None:
            continue
        prices = defaultdict(list)
        for offer in candidates:
            try:
                disk_inventory_ids = [check_disk(api, offer, deployment.system_disk, "SystemDisk"),
                                      check_disk(api, offer, deployment.data_disk, "DataDisk")]
            except (CloudError, ValueError) as error:
                problems.append(issue(region, error, zone=zone, instance_type=offer.instance_type))
                continue
            for disks in required:
                if disks > offer.max_data_disks:
                    continue
                try:
                    quote = price_offer(api, search, deployment, offer, disks, images[region], disk_inventory_ids)
                    prices[(disks, quote["currency"])].append(quote)
                except (CloudError, ValueError) as error:
                    problems.append(issue(
                        region, error, zone=zone, instance_type=offer.instance_type, data_disks_per_node=disks,
                    ))
        for currency in sorted({key[1] for key in prices}):
            if any(not prices.get((disks, currency)) for disks in required):
                continue
            pools = []
            for pool_index, pool in enumerate(topology.pools):
                quote = min(
                    prices[(pool.disks_per_node, currency)],
                    key=lambda item: (item["per_node_hourly_cost"], item["instance_type"]),
                )
                pools.append({**quote, "pool_index": pool_index, "nodes_per_cluster": pool.nodes,
                              "all_clusters_hourly_cost": quote["per_node_hourly_cost"] * pool.nodes * topology.clusters})
            total = sum((pool["all_clusters_hourly_cost"] for pool in pools), Decimal(0))
            plans.append({"region": region, "zone": zone, "currency": currency, "pools": pools,
                          "hourly_cost": total, **budget_details(total, currency, budget)})
    return sorted(plans, key=lambda item: (item["currency"], item["hourly_cost"], item["zone"]))

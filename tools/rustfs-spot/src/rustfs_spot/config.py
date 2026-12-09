"""Read non-sensitive settings for inventory and price queries."""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
import re

import yaml


DEFAULT_CONFIG = Path.home() / ".config/rustfs-spot/config.yaml"
ECS_MAX_DATA_DISKS = 64


def section(mapping: dict, key: str) -> dict:
    value = mapping.get(key, {})
    if not isinstance(value, dict):
        raise ValueError(f"{key} must be a YAML mapping.")
    return value


def positive_integer(value: object, field: str) -> int | None:
    if value is None:
        return None
    if type(value) is not int or value < 1:
        raise ValueError(f"{field} must be a positive integer.")
    return value


def money(value: object, field: str) -> Decimal | None:
    if value is None:
        return None
    try:
        amount = Decimal(str(value))
    except InvalidOperation as error:
        raise ValueError(f"{field} must be a positive amount.") from error
    if not amount.is_finite() or amount <= 0:
        raise ValueError(f"{field} must be a positive amount.")
    return amount


def names(value: object, field: str, pattern: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise ValueError(f"{field} must be a nonempty YAML list.")
    if any(not isinstance(item, str) or not re.fullmatch(pattern, item) for item in value):
        raise ValueError(f"{field} contains an invalid name.")
    return tuple(dict.fromkeys(value))


def load_config(path: Path | None) -> dict:
    config_path = path.expanduser() if path else DEFAULT_CONFIG
    if path is None and not config_path.exists():
        return {}
    with config_path.open(encoding="utf-8") as handle:
        try:
            value = yaml.safe_load(handle)
        except yaml.YAMLError as error:
            mark = getattr(error, "problem_mark", None)
            location = f":{mark.line + 1}:{mark.column + 1}" if mark else ""
            raise ValueError(f"Invalid YAML in {config_path}{location}.") from error
    if not isinstance(value, dict):
        raise ValueError(f"{config_path} must contain a YAML mapping.")
    return value


@dataclass(frozen=True)
class Limits:
    max_nodes: int | None = None
    max_disks_per_node: int | None = None
    confirm_above_nodes: int | None = None

    @classmethod
    def load(cls, config: dict) -> "Limits":
        values = section(config, "limits")
        return cls(*(positive_integer(values.get(field), f"limits.{field}") for field in (
            "max_nodes", "max_disks_per_node", "require_confirm_above_nodes",
        )))


@dataclass(frozen=True)
class Budget:
    currency: str | None
    hourly: Decimal | None
    run: Decimal | None
    lifetime_minutes: int | None

    @classmethod
    def load(cls, config: dict) -> "Budget":
        budget = section(config, "budget")
        currency = budget.get("currency")
        if currency is not None and (not isinstance(currency, str) or not re.fullmatch(r"[A-Z]{3}", currency)):
            raise ValueError("budget.currency must be a three-letter uppercase currency code.")
        hourly = money(budget.get("max_estimated_hourly_cost"), "budget.max_estimated_hourly_cost")
        run = money(budget.get("max_estimated_run_cost"), "budget.max_estimated_run_cost")
        lifetime = positive_integer(budget.get("max_lifetime_minutes"), "budget.max_lifetime_minutes")
        if (hourly is not None or run is not None) and currency is None:
            raise ValueError("Set budget.currency when specifying a budget.")
        if run is not None and lifetime is None:
            raise ValueError("Set budget.max_lifetime_minutes when specifying a per-run budget.")
        return cls(currency, hourly, run, lifetime)


@dataclass(frozen=True)
class Disk:
    category: str
    size_gib: int
    performance_level: str | None

    @classmethod
    def load(cls, deployment: dict, field: str) -> "Disk":
        disk = section(deployment, field)
        category = disk.get("category")
        size = positive_integer(disk.get("size_gib"), f"deployment.{field}.size_gib")
        level = disk.get("performance_level")
        if not isinstance(category, str) or not re.fullmatch(r"[a-z][a-z0-9_]+", category) or size is None:
            raise ValueError(f"Set deployment.{field}.category and size_gib for pricing.")
        if level is not None and (not isinstance(level, str) or not re.fullmatch(r"PL[0-3]", level)):
            raise ValueError(f"Invalid performance level for deployment.{field}.")
        return cls(category, size, level)

    def price_parameters(self, prefix: str) -> dict:
        params = {f"{prefix}.Category": self.category, f"{prefix}.Size": self.size_gib}
        if self.performance_level is not None:
            params[f"{prefix}.PerformanceLevel"] = self.performance_level
        return params


@dataclass(frozen=True)
class Search:
    profile: str
    regions: tuple[str, ...]
    instance_types: tuple[str, ...]
    architecture: str
    strategy: str
    protection_hours: int | None

    @classmethod
    def load(cls, config: dict, regions: list[str] | None, profile: str | None) -> "Search":
        cloud = section(config, "cloud")
        spot = section(cloud, "spot")
        deployment = section(config, "deployment")
        profile_name = profile or cloud.get("profile")
        if not isinstance(profile_name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", profile_name):
            raise ValueError("Set cloud.profile or pass --profile for a live query.")
        configured = names(cloud.get("regions"), "cloud.regions", r"[a-z][a-z0-9-]+")
        selected = tuple(dict.fromkeys(regions)) if regions else configured
        if any(region not in configured for region in selected):
            raise ValueError("Each --region must appear in cloud.regions.")
        architecture = deployment.get("architecture")
        if architecture not in ("x86_64", "aarch64"):
            raise ValueError("Set deployment.architecture to x86_64 or aarch64.")
        strategy = spot.get("bid_strategy") or "SpotAsPriceGo"
        if strategy not in ("SpotAsPriceGo", "SpotWithPriceLimit"):
            raise ValueError("Invalid cloud.spot.bid_strategy for Spot queries.")
        protection = spot.get("duration_hours")
        if protection is not None and (type(protection) is not int or protection not in (0, 1)):
            raise ValueError("cloud.spot.duration_hours must be 0 or 1.")
        return cls(profile_name, selected, names(deployment.get("instance_types"), "deployment.instance_types",
                                                r"ecs\.[a-z0-9][a-z0-9.-]+"), architecture, strategy, protection)

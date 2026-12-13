#!/usr/bin/env python3
"""Validate RustFS cold and hot expansion against an exact Linux package or local binary."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Collection, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import dataclass
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import boto3
from botocore import httpsession
from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials
from botocore.exceptions import ClientError, EndpointConnectionError, ReadTimeoutError

from .expansion_console import (
    CONFIG_PERSIST_REJECTION,
    CONFIG_REJECTION,
    CONFLICT_REJECTION,
    DEPLOYMENT_ID_REJECTION,
    GEOMETRY_REJECTION,
    PARITY_REJECTION,
    PREFLIGHT_FATAL_REJECTION,
    PREFLIGHT_RETRYABLE_INIT,
    apply_via_console,
    diagnostic_messages,
    matches_diagnostic,
)
from .expansion_disk import capture_object, capture_pools
from .expansion_mounts import FixtureDrives
from .pool_status import (
    decommission_complete,
    rebalance_active,
    rebalance_complete,
    validate_pool_inventory,
)

ADMIN = "/rustfs/admin/v3"
CONFIG_PATH = "/etc/rustfs-gate/startup.env"
BUCKET = "expansion-fixtures"
VERSION_BUCKET = "expansion-versions"
PLACEMENT_PROBE_LIMIT = 64
BASE_IMAGE = "ubuntu:24.04"
READY_TIMEOUT = 120
REBALANCE_TIMEOUT = 240
DECOMMISSION_TIMEOUT = 240

# Bug #15 & #18: unversioned overwrite-then-delete recovery failure markers.
DELETE_RECOVERY_FAULT_RE = re.compile(
    r"blocked_delete_generation_conflict|DeleteRecoveryLegacyAmbiguous",
    re.IGNORECASE,
)
# Bug #19: post-hot-reload distributed lock client initialization failure marker.
NO_LOCK_CLIENTS_RE = re.compile(
    r"No lock clients available",
    re.IGNORECASE,
)
# Bug #21: periodic 30s decommission watchdog on pool leader nodes
# (pool_first_endpoint_is_local == true) calling blocking refresh_pool_status_meta()
# (data_movement_operation_gate().write_owned().await) can starve DeleteBucket usage
# cleanup (54s hang -> HTTP 503 on retry) and ScannerActivity RPCs
# (usage_persist_task_timed_out) while a 60s scanner_publication_lease read guard is held.
MOVEMENT_GATE_STARVATION_RE = re.compile(
    r"usage_persist_task_timed_out|"
    r"(?:ScannerActivity|scanner_publication_lease|data_movement_operation_gate|refresh_pool_status_meta)"
    r".{0,120}(?:timed?\s*out|timeout|starv(?:ed|ation)|ServiceUnavailable|\b503\b|stalled|hung|hang)|"
    r"(?:DeleteBucket|delete_bucket).{0,120}"
    r"(?:ServiceUnavailable|\b503\b|timed?\s*out|timeout|starv(?:ed|ation)|stalled|hung|hang)|"
    r"(?:ServiceUnavailable|\b503\b).{0,120}"
    r"(?:DeleteBucket|delete_bucket|ScannerActivity|usage\s+cleanup|data_movement_operation_gate)",
    re.IGNORECASE,
)
DEFAULT_DELETE_BUCKET_MAX_SECONDS = 10.0
# Bug #22 (A/B/C/D): delete-recovery runtime regressions fixed in rustfs/rustfs#9942 (04a97e686):
#   - 22A: stale delete_recovery_runtime hints for deleted/retired buckets spinning on BucketNotFound
#          instead of dropping cleanly (pending_keys leak / failed spin)
#   - 22B: returning partitioned remote peers failing to wake MissingQuorum waiters across sets
#          via zero-RPC runtime_state polling
#   - 22C: ordinary DeleteBucket immediately after deleting objects across a partition heal
#          spuriously returning 409 BucketNotEmpty on pending orphan_directory / stale xl.meta residue
#   - 22D: AdoptCommit looping on OutdatedXLMeta or failing to classify witness-only null conflicts
# Match non-zero failure/retry/requeue/leak markers without false-positiving on zero counters
# such as "failed=0", "failed: 0", "failed_count=0", "0 failed", or "retries=0".
_BUG22_NONZERO_FAIL = (
    r"(?<!\b0 )(?:\bfail(?:ed|ure|ures)?(?:_?count)?\s*[:=]\s*0*[1-9]\d*\b|"
    r"\bfail(?:ed|ure|ures)?\b(?!\s*[:=]\s*0+\b))"
)
_BUG22_NONZERO_RETRY = (
    r"(?<!\b0 )(?:\b(?:retry(?:ing|ies)?|requeue(?:d)?|leak(?:ed|ing|s)?)"
    r"(?:_?count)?\s*[:=]\s*0*[1-9]\d*\b|"
    r"\b(?:retry(?:ing|ies)?|requeue(?:d)?|leak(?:ed|ing|s)?)\b(?!\s*[:=]\s*0+\b))"
)
_BUG22_SPIN_FAULT = (
    rf"(?:{_BUG22_NONZERO_FAIL}|{_BUG22_NONZERO_RETRY}|"
    r"\b(?:spin(?:ning)?|stuck|loop(?:ing)?)\b)"
)
DELETE_RECOVERY_BUG22_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "22A-stale-bucket-spin",
        re.compile(
            rf"(?:delete_recovery(?:_runtime)?).{{0,140}}"
            rf"(?:BucketNotFound.{{0,80}}{_BUG22_SPIN_FAULT}|"
            rf"{_BUG22_SPIN_FAULT}.{{0,80}}BucketNotFound)|"
            rf"BucketNotFound.{{0,100}}(?:pending_keys\s*[:=]\s*0*[1-9]\d*\b|"
            rf"delete_recovery(?:_runtime)?.{{0,60}}{_BUG22_SPIN_FAULT})",
            re.IGNORECASE,
        ),
    ),
    (
        "22B-missing-quorum-stall",
        re.compile(
            r"MissingQuorum.{0,120}(?:stall(?:ed|ing)?|timed?\s*out|timeout|stuck|starv(?:ed|ation)|failed\s+to\s+wake|never\s+woke|spin(?:ning)?)|"
            r"(?:stall(?:ed|ing)?|timed?\s*out|timeout|stuck).{0,120}MissingQuorum",
            re.IGNORECASE,
        ),
    ),
    (
        "22C-delete-bucket-residue-409",
        re.compile(
            r"(?:DeleteBucket|delete_bucket).{0,120}BucketNotEmpty.{0,120}"
            r"(?:orphan_directory|delete_recovery|stale.{0,30}xl\.meta)|"
            r"(?:orphan_directory|stale.{0,30}xl\.meta).{0,120}BucketNotEmpty",
            re.IGNORECASE,
        ),
    ),
    (
        "22D-adopt-commit-outdated-xlmeta",
        re.compile(
            rf"AdoptCommit.{{0,120}}(?:OutdatedXLMeta|(?:witness.only|null\s+conflict).{{0,60}}"
            rf"(?:{_BUG22_NONZERO_FAIL}|{_BUG22_NONZERO_RETRY}|"
            r"\b(?:loop(?:ing)?|unresolved|ambiguous)\b|"
            r"\berror\b(?!\s*[:=]\s*(?:0+\b|none\b|null\b|false\b))))|"
            r"OutdatedXLMeta.{0,120}AdoptCommit",
            re.IGNORECASE,
        ),
    ),
)
DELETE_RECOVERY_STATUS_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("GET", "/scanner/status"),
    ("POST", "/background-heal/status"),
    ("GET", "/delete-recovery/status"),
    ("GET", "/info"),
)
DEFAULT_DELETE_RECOVERY_SETTLE_SECONDS = 15.0


admission_policy_commit = "7aac2a2c5b7c882e68c1ce017d8256be2feea27f"


def _zip_strict(left, right):
    left_items = list(left)
    right_items = list(right)
    if len(left_items) != len(right_items):
        raise ValueError(f"zip() length mismatch: {len(left_items)} != {len(right_items)}")
    return zip(left_items, right_items)


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def default_standard_parity(width: int) -> int:
    # STANDARD parity for one erasure set: none at width 1, one at widths 2-3,
    # two at widths 4-5, three at widths 6-7, and four thereafter.
    if width == 1:
        return 0
    if width <= 3:
        return 1
    if width <= 5:
        return 2
    if width <= 7:
        return 3
    return 4


def default_stripe_width(total_drives: int) -> int:
    if total_drives <= 16:
        return total_drives
    for width in range(16, 0, -1):
        if total_drives % width == 0:
            return width
    return 1


@dataclass(frozen=True)
class PoolSpec:
    nodes: int
    drives: int
    parity: int
    first_drive: int = 1
    set_count: int = 1

    def __post_init__(self):
        require(self.nodes >= 1, f"nodes must be >= 1, got {self.nodes}")
        require(self.drives >= 1, f"drives must be >= 1, got {self.drives}")
        require(self.set_count >= 1, f"set_count must be >= 1, got {self.set_count}")
        require(self.parity >= 0, f"parity must be >= 0, got {self.parity}")
        require(
            (self.nodes * self.drives) % self.set_count == 0,
            f"{self.nodes}x{self.drives} is not evenly divisible into {self.set_count} erasure sets",
        )

    @property
    def total_drives(self) -> int:
        return self.nodes * self.drives

    @property
    def drives_per_set(self) -> int:
        return self.total_drives // self.set_count

    @property
    def stripe_width(self) -> int:
        return self.drives_per_set

    @property
    def width(self) -> int:
        return self.stripe_width

    @property
    def name(self) -> str:
        suffix = "-zero-based" if self.first_drive == 0 else ""
        expected_sets = self.total_drives // default_stripe_width(self.total_drives)
        set_suffix = f"-s{self.set_count}" if self.set_count != expected_sets else ""
        return f"{self.nodes}x{self.drives}{set_suffix}-ec{self.parity}{suffix}"

    @property
    def drive_path(self) -> str:
        stop = self.first_drive + self.drives - 1
        if self.first_drive == stop:
            return f"/data/rustfs{stop}"
        return f"/data/rustfs{{{self.first_drive}...{stop}}}"

    def pool(self, index: int) -> str:
        return self.volumes(index * self.nodes + 1)

    def volumes(self, start: int) -> str:
        stop = start + self.nodes - 1
        host = f"node{start}" if start == stop else f"node{{{start}...{stop}}}"
        drive_stop = self.first_drive + self.drives - 1
        drive = (
            f"/data/rustfs{{{self.first_drive}...{drive_stop}}}"
            if (start == stop and self.first_drive == drive_stop)
            else self.drive_path
        )
        return f"http://{host}:9000{drive}"

    def startup(self) -> str:
        return self.drive_path if self.nodes == 1 else self.pool(0)

    def node_drives(self, start: int = 1) -> dict[int, tuple[int, ...]]:
        drives = tuple(range(self.first_drive, self.first_drive + self.drives))
        return {node: drives for node in range(start, start + self.nodes)}

    def tolerates_single_node_read_loss(self) -> bool:
        if self.nodes <= 1:
            return False
        # Drives lost per set when one node of this pool is stopped.
        drives_per_node_per_set = (self.drives + self.set_count - 1) // self.set_count
        return self.parity >= drives_per_node_per_set

    def tolerates_single_node_write_loss(self) -> bool:
        if self.nodes <= 1:
            return False
        # Erasure write quorum requires data_shards (or data_shards + 1 when data_shards == parity).
        data_shards = self.drives_per_set - self.parity
        write_quorum = data_shards + 1 if data_shards == self.parity else data_shards
        drives_per_node_per_set = (self.drives + self.set_count - 1) // self.set_count
        return (self.drives_per_set - drives_per_node_per_set) >= write_quorum


Profile = PoolSpec


@dataclass(frozen=True)
class ExpansionScenario:
    name: str
    display_name: str
    pools: tuple[PoolSpec, ...]
    modes: tuple[str, ...] = ("hot", "cold")
    required_matrix: bool = False

    def __post_init__(self):
        require(len(self.pools) >= 2, f"{self.name}: expansion scenario requires at least 2 pools")
        widths = {pool.stripe_width for pool in self.pools}
        parities = {pool.parity for pool in self.pools}
        require(
            len(widths) == 1,
            f"{self.name}: positive expansion requires uniform stripe width W, got {sorted(widths)}",
        )
        require(
            len(parities) == 1,
            f"{self.name}: positive expansion requires uniform effective EC parity M, got {sorted(parities)}",
        )

    @property
    def total_nodes(self) -> int:
        return sum(pool.nodes for pool in self.pools)

    def pool_allocations(self) -> tuple[tuple[int, PoolSpec], ...]:
        result = []
        cursor = 1
        for pool in self.pools:
            result.append((cursor, pool))
            cursor += pool.nodes
        return tuple(result)

    def node_drives(self) -> dict[int, tuple[int, ...]]:
        mapping: dict[int, tuple[int, ...]] = {}
        for start, pool in self.pool_allocations():
            mapping.update(pool.node_drives(start))
        return mapping


@dataclass(frozen=True)
class NegativeExpansion:
    name: str
    existing: PoolSpec
    joining: PoolSpec | None
    kind: str
    modes: tuple[str, ...] = ("hot", "cold")
    existing_width_override: int | None = None
    drift_parity: int | None = None
    drift_width: int | None = None

    @property
    def diagnostic(self):
        if self.kind == "geometry":
            return GEOMETRY_REJECTION
        if self.kind == "parity":
            return PARITY_REJECTION
        if self.kind == "mixed-width-ec4":
            return (GEOMETRY_REJECTION, PARITY_REJECTION)
        if self.kind == "stale-config":
            return CONFIG_REJECTION
        if self.kind == "readonly-config":
            return CONFIG_PERSIST_REJECTION
        if self.kind == "node-ec-drift":
            return (PARITY_REJECTION, CONFIG_REJECTION)
        if self.kind == "node-width-drift":
            return (GEOMETRY_REJECTION, CONFIG_REJECTION)
        raise ValueError(f"Unknown negative expansion kind: {self.kind!r}")

    @property
    def total_nodes(self) -> int:
        return self.existing.nodes + (self.joining.nodes if self.joining else 0)

    def node_drives(self) -> dict[int, tuple[int, ...]]:
        if self.joining is None:
            return {1: (1, 2, 3, 4)}
        mapping = self.existing.node_drives(1)
        mapping.update(self.joining.node_drives(self.existing.nodes + 1))
        return mapping

    @property
    def readonly_config_nodes(self) -> tuple[int, ...]:
        if self.kind == "readonly-config":
            return (self.existing.nodes,)
        return ()


PROFILES: tuple[PoolSpec, ...] = (
    PoolSpec(1, 1, 0),
    PoolSpec(1, 2, 1, first_drive=0),
    PoolSpec(1, 2, 1),
    PoolSpec(1, 3, 1),
    PoolSpec(1, 4, 0),
    PoolSpec(1, 4, 1),
    PoolSpec(1, 4, 2),
    PoolSpec(2, 1, 1),
    PoolSpec(2, 2, 2),
    PoolSpec(2, 4, 2),
    PoolSpec(3, 1, 1),
    PoolSpec(3, 2, 2),
    PoolSpec(3, 2, 3),
    PoolSpec(4, 2, 4),
    PoolSpec(4, 4, 4),
    PoolSpec(4, 8, 4, set_count=2),
)

SCENARIOS: tuple[ExpansionScenario, ...] = (
    # Authoritative 8 topologies x (hot + cold) = 16 required matrix scenarios
    ExpansionScenario(
        "4x4-to-4x4", "4x4->+4x4",
        (PoolSpec(4, 4, 4), PoolSpec(4, 4, 4)),
        modes=("hot", "cold"), required_matrix=True,
    ),
    ExpansionScenario(
        "4x4-to-4x4-to-4x4", "4x4->+4x4->+4x4",
        (PoolSpec(4, 4, 4), PoolSpec(4, 4, 4), PoolSpec(4, 4, 4)),
        modes=("hot", "cold"), required_matrix=True,
    ),
    ExpansionScenario(
        "4x2-to-4x2", "4x2->+4x2",
        (PoolSpec(4, 2, 4), PoolSpec(4, 2, 4)),
        modes=("hot", "cold"), required_matrix=True,
    ),
    ExpansionScenario(
        "4x2-to-4x2-to-4x2", "4x2->+4x2->+4x2",
        (PoolSpec(4, 2, 4), PoolSpec(4, 2, 4), PoolSpec(4, 2, 4)),
        modes=("hot", "cold"), required_matrix=True,
    ),
    ExpansionScenario(
        "3x2-to-3x2", "3x2->+3x2",
        (PoolSpec(3, 2, 3), PoolSpec(3, 2, 3)),
        modes=("hot", "cold"), required_matrix=True,
    ),
    ExpansionScenario(
        "3x2-to-3x2-to-3x2", "3x2->+3x2->+3x2",
        (PoolSpec(3, 2, 3), PoolSpec(3, 2, 3), PoolSpec(3, 2, 3)),
        modes=("hot", "cold"), required_matrix=True,
    ),
    ExpansionScenario(
        "3x2-to-3x2-to-3x2-to-3x2", "3x2->+3x2->+3x2->+3x2",
        (PoolSpec(3, 2, 3), PoolSpec(3, 2, 3), PoolSpec(3, 2, 3), PoolSpec(3, 2, 3)),
        modes=("hot", "cold"), required_matrix=True,
    ),
    ExpansionScenario(
        "4x4-to-4x8", "4x4->+4x8",
        (PoolSpec(4, 4, 4, set_count=1), PoolSpec(4, 8, 4, set_count=2)),
        modes=("hot", "hot-direct", "cold"), required_matrix=True,
    ),
    # Positive regression scenarios
    ExpansionScenario(
        "1x1-to-1x1", "1x1->+1x1",
        (PoolSpec(1, 1, 0), PoolSpec(1, 1, 0)),
        modes=("hot", "cold"),
    ),
    ExpansionScenario(
        "1x2-to-1x2", "1x2->+1x2",
        (PoolSpec(1, 2, 1), PoolSpec(1, 2, 1)),
        modes=("hot", "cold"),
    ),
    ExpansionScenario(
        "1x3-to-1x3", "1x3->+1x3",
        (PoolSpec(1, 3, 1), PoolSpec(1, 3, 1)),
        modes=("hot", "cold"),
    ),
    ExpansionScenario(
        "1x4-to-1x4", "1x4->+1x4",
        (PoolSpec(1, 4, 2), PoolSpec(1, 4, 2)),
        modes=("hot", "hot-direct", "hot-console", "cold"),
    ),
    ExpansionScenario(
        "1x4-to-2x2", "1x4->+2x2",
        (PoolSpec(1, 4, 2), PoolSpec(2, 2, 2)),
        modes=("hot", "hot-direct", "cold"),
    ),
    ExpansionScenario(
        "2x2-to-2x2", "2x2->+2x2",
        (PoolSpec(2, 2, 2), PoolSpec(2, 2, 2)),
        modes=("hot", "cold"),
    ),
)

# Extended large-scale regression scenarios selectable explicitly via --scenario
# (kept outside the default single-host CI runner full_selection to avoid
# exceeding single-runner container/loop-device budgets).
HETEROGENEOUS_3POOL_SCENARIO = ExpansionScenario(
    "4x4-to-8x8-to-12x4", "4x4->+8x8->+12x4",
    (
        PoolSpec(4, 4, 4, set_count=1),
        PoolSpec(8, 8, 4, set_count=4),
        PoolSpec(12, 4, 4, set_count=3),
    ),
    modes=("hot", "hot-direct", "cold"),
    required_matrix=False,
)
EXTENDED_SCENARIOS: tuple[ExpansionScenario, ...] = (
    HETEROGENEOUS_3POOL_SCENARIO,
)
ALL_SCENARIOS: tuple[ExpansionScenario, ...] = SCENARIOS + EXTENDED_SCENARIOS
SCENARIOS_BY_NAME: dict[str, ExpansionScenario] = {scenario.name: scenario for scenario in ALL_SCENARIOS}
REQUIRED_MATRIX_SCENARIOS: tuple[ExpansionScenario, ...] = tuple(
    scenario for scenario in SCENARIOS if scenario.required_matrix
)

INVALID_STARTUP_OVERRIDES = (
    ("invalid-width-one", "/data/rustfs{1...4}", 1, None, GEOMETRY_REJECTION),
    ("invalid-width-three-on-four-drives", "/data/rustfs{1...4}", 3, None, GEOMETRY_REJECTION),
    ("invalid-standard-ec3-on-width4", "/data/rustfs{1...4}", None, 3, PARITY_REJECTION),
)

NEGATIVE_EXPANSIONS: dict[str, NegativeExpansion] = {
    case.name: case
    for case in (
        NegativeExpansion(
            "mixed-stripe-width-ec2",
            PoolSpec(2, 4, 2), PoolSpec(1, 4, 2),
            kind="geometry", modes=("hot", "cold"),
        ),
        NegativeExpansion(
            "mixed-stripe-width-ec4",
            PoolSpec(2, 4, 4), PoolSpec(1, 4, 4),
            kind="mixed-width-ec4", modes=("hot", "cold"),
        ),
        NegativeExpansion(
            "peer-parity-mismatch-3x2",
            PoolSpec(3, 2, 2), PoolSpec(3, 2, 3),
            kind="parity", modes=("hot-staged", "hot-inline", "cold"),
        ),
        NegativeExpansion(
            "peer-parity-mismatch-1x4",
            PoolSpec(1, 4, 2), PoolSpec(1, 4, 1),
            kind="parity", modes=("hot-staged", "hot-inline", "cold"),
        ),
        NegativeExpansion(
            "standalone-to-erasure",
            PoolSpec(1, 1, 0), PoolSpec(1, 4, 2),
            kind="geometry", modes=("hot", "cold"),
        ),
        NegativeExpansion(
            "standalone-to-erasure-in-place",
            PoolSpec(1, 1, 0), None,
            kind="geometry", modes=("hot", "cold"),
        ),
        NegativeExpansion(
            "stale-config-file-staged",
            PoolSpec(2, 2, 2), PoolSpec(2, 2, 2),
            kind="stale-config", modes=("hot-staged",),
        ),
        NegativeExpansion(
            "readonly-config-direct-submit",
            PoolSpec(2, 2, 2), PoolSpec(2, 2, 2),
            kind="readonly-config", modes=("hot-inline",),
        ),
        NegativeExpansion(
            "node-ec-drift-same-volumes",
            PoolSpec(2, 2, 2), PoolSpec(2, 2, 2),
            kind="node-ec-drift", modes=("hot-staged", "hot-inline", "cold"),
            drift_parity=1,
        ),
        NegativeExpansion(
            "node-width-drift-same-volumes",
            PoolSpec(2, 4, 2), PoolSpec(2, 4, 2),
            kind="node-width-drift", modes=("hot-staged", "hot-inline", "cold"),
            existing_width_override=8, drift_width=4,
        ),
    )
}


@dataclass(frozen=True)
class GateSelection:
    invalid_overrides: tuple[tuple[str, str, int | None, int | None, object], ...]
    profiles: tuple[PoolSpec, ...]
    scenario_modes: tuple[tuple[ExpansionScenario, tuple[str, ...]], ...]
    negative_modes: tuple[tuple[NegativeExpansion, tuple[str, ...]], ...]

    @property
    def is_complete(self) -> bool:
        return (
            self.invalid_overrides == INVALID_STARTUP_OVERRIDES
            and self.profiles == PROFILES
            and self.scenario_modes == tuple((scenario, scenario.modes) for scenario in SCENARIOS)
            and self.negative_modes == tuple((case, case.modes) for case in NEGATIVE_EXPANSIONS.values())
        )


def full_selection() -> GateSelection:
    return GateSelection(
        invalid_overrides=INVALID_STARTUP_OVERRIDES,
        profiles=PROFILES,
        scenario_modes=tuple((scenario, scenario.modes) for scenario in SCENARIOS),
        negative_modes=tuple((case, case.modes) for case in NEGATIVE_EXPANSIONS.values()),
    )


def _normalize_selection(selection_or_profiles) -> GateSelection:
    if selection_or_profiles is None:
        return full_selection()
    if isinstance(selection_or_profiles, GateSelection):
        return selection_or_profiles
    selected_profiles = tuple(selection_or_profiles)
    if selected_profiles == PROFILES:
        return full_selection()
    selected_set = set(selected_profiles)
    return GateSelection(
        invalid_overrides=INVALID_STARTUP_OVERRIDES,
        profiles=selected_profiles,
        scenario_modes=tuple(
            (scenario, scenario.modes) for scenario in SCENARIOS if scenario.pools[0] in selected_set
        ),
        negative_modes=tuple((case, case.modes) for case in NEGATIVE_EXPANSIONS.values()),
    )


def resolve_selection(
    profile_names: Sequence[str] | None = None,
    scenario_names: Sequence[str] | None = None,
) -> GateSelection:
    if not profile_names and not scenario_names:
        return full_selection()

    chosen_invalid: list[tuple[str, str, int | None, int | None, object]] = []
    chosen_profiles: list[PoolSpec] = []
    chosen_scenarios: dict[str, list[str]] = {}
    chosen_negatives: dict[str, list[str]] = {}

    def add_scenario_mode(scenario: ExpansionScenario, mode: str) -> None:
        modes = chosen_scenarios.setdefault(scenario.name, [])
        if mode not in modes:
            modes.append(mode)

    def add_negative_mode(case: NegativeExpansion, mode: str) -> None:
        modes = chosen_negatives.setdefault(case.name, [])
        if mode not in modes:
            modes.append(mode)

    if profile_names:
        wanted = set(profile_names)
        for profile in PROFILES:
            if profile.name in wanted:
                chosen_profiles.append(profile)
        if not scenario_names:
            chosen_invalid.extend(INVALID_STARTUP_OVERRIDES)
            selected_set = set(chosen_profiles)
            for scenario in SCENARIOS:
                if scenario.pools[0] in selected_set:
                    for mode in scenario.modes:
                        add_scenario_mode(scenario, mode)
            for case in NEGATIVE_EXPANSIONS.values():
                for mode in case.modes:
                    add_negative_mode(case, mode)

    if scenario_names:
        invalid_by_label = {row[0]: row for row in INVALID_STARTUP_OVERRIDES}
        profile_by_name = {profile.name: profile for profile in PROFILES}
        scenario_aliases: dict[str, ExpansionScenario] = {}
        for scenario in ALL_SCENARIOS:
            scenario_aliases[scenario.name] = scenario
            scenario_aliases[scenario.display_name] = scenario

        for token in scenario_names:
            if token == "required-matrix":
                for scenario in REQUIRED_MATRIX_SCENARIOS:
                    for mode in scenario.modes:
                        add_scenario_mode(scenario, mode)
                continue
            if token in invalid_by_label:
                row = invalid_by_label[token]
                if row not in chosen_invalid:
                    chosen_invalid.append(row)
                continue
            profile_key = token.removesuffix("-startup")
            if profile_key in profile_by_name and (token.endswith("-startup") or token not in scenario_aliases):
                profile = profile_by_name[profile_key]
                if profile not in chosen_profiles:
                    chosen_profiles.append(profile)
                continue
            if token in scenario_aliases:
                scenario = scenario_aliases[token]
                for mode in scenario.modes:
                    add_scenario_mode(scenario, mode)
                continue
            matched_specific = False
            for alias, scenario in scenario_aliases.items():
                prefix = f"{alias}-"
                if token.startswith(prefix):
                    mode = token[len(prefix):]
                    if mode in scenario.modes:
                        add_scenario_mode(scenario, mode)
                        matched_specific = True
                        break
            if matched_specific:
                continue
            neg_key = token.removeprefix("reject-")
            if neg_key in NEGATIVE_EXPANSIONS:
                case = NEGATIVE_EXPANSIONS[neg_key]
                for mode in case.modes:
                    add_negative_mode(case, mode)
                continue
            for name, case in NEGATIVE_EXPANSIONS.items():
                for prefix in (f"reject-{name}-", f"{name}-"):
                    if token.startswith(prefix):
                        mode = token[len(prefix):]
                        if mode in case.modes:
                            add_negative_mode(case, mode)
                            matched_specific = True
                            break
                if matched_specific:
                    break
            if not matched_specific:
                raise ValueError(f"Unknown scenario selector: {token!r}")

    ordered_invalid = tuple(row for row in INVALID_STARTUP_OVERRIDES if row in chosen_invalid)
    ordered_profiles = tuple(profile for profile in PROFILES if profile in chosen_profiles)
    ordered_scenarios = tuple(
        (scenario, tuple(mode for mode in scenario.modes if mode in chosen_scenarios[scenario.name]))
        for scenario in ALL_SCENARIOS
        if scenario.name in chosen_scenarios
    )
    ordered_negatives = tuple(
        (case, tuple(mode for mode in case.modes if mode in chosen_negatives[case.name]))
        for case in NEGATIVE_EXPANSIONS.values()
        if case.name in chosen_negatives
    )
    return GateSelection(
        invalid_overrides=ordered_invalid,
        profiles=ordered_profiles,
        scenario_modes=ordered_scenarios,
        negative_modes=ordered_negatives,
    )


def expected_cases(selection_or_profiles=None) -> set[str]:
    selection = _normalize_selection(selection_or_profiles)
    cases: set[str] = set()
    cases.update(label for label, _, _, _, _ in selection.invalid_overrides)
    cases.update(f"{profile.name}-startup" for profile in selection.profiles)
    for scenario, modes in selection.scenario_modes:
        for mode in modes:
            cases.add(f"{scenario.name}-{mode}")
        if "cold" in modes and any(mode.startswith("hot") for mode in modes):
            cases.add(f"{scenario.name}-equivalence")
    for case, modes in selection.negative_modes:
        for mode in modes:
            cases.add(f"reject-{case.name}-{mode}")
    return cases


def gate_passes(cases: dict, selection_or_profiles=None) -> bool:
    return (
        cases.keys() == expected_cases(selection_or_profiles)
        and all(case.get("pass") is True for case in cases.values())
    )


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def run(*argv, **kwargs) -> str:
    try:
        return subprocess.run(argv, capture_output=True, text=True, check=True, **kwargs).stdout.strip()
    except subprocess.CalledProcessError as error:
        raise RuntimeError(f"{' '.join(argv[:2])} failed ({error.returncode}): {error.stderr.strip()}") from error


def write_json(path: Path, value) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def wait_for(label: str, condition, timeout: float = READY_TIMEOUT, poll_interval: float = 0.5):
    deadline = time.monotonic() + timeout
    while True:
        result = condition()
        if result:
            return result
        if time.monotonic() >= deadline:
            raise AssertionError(f"Timed out waiting for {label}")
        time.sleep(poll_interval)


class Fixture:
    def __init__(
        self,
        sandbox: Path,
        binary: Path,
        image: str,
        evidence: Path,
        nodes,
        console: bool,
        *,
        node_drives: dict[int, tuple[int, ...]] | None = None,
        readonly_config_nodes: Collection[int] = (),
        server_env: Mapping[str, str] | None = None,
        secret: str | None = None,
    ):
        self.sandbox = sandbox
        self.binary = binary
        self.image = image
        self.evidence = evidence
        self.nodes = tuple(nodes)
        self.console = console
        self.node_drives = (
            {node: tuple(node_drives[node]) for node in self.nodes}
            if node_drives is not None
            else {node: (1, 2, 3, 4) for node in self.nodes}
        )
        self.readonly_config_nodes = frozenset(readonly_config_nodes)
        self.server_env = dict(server_env or {})
        self.network = f"rustfs-expansion-{secrets.token_hex(5)}"
        self.started: list[int] = []
        self.network_created = False
        self.drives = FixtureDrives(sandbox)
        self.secret = secret if secret is not None else secrets.token_hex(24)
        self.credentials = Credentials("expansion-fixture", self.secret)
        self.http = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def name(self, node: int) -> str:
        return f"{self.network}-node{node}"

    def data(self, node: int) -> Path:
        return self.sandbox / f"node{node}" / "data"

    def config(self, node: int) -> Path:
        return self.sandbox / f"node{node}" / "config" / "startup.env"

    def provision(self) -> None:
        run("docker", "network", "create", self.network)
        self.network_created = True
        mounted = []
        for node in self.nodes:
            self.config(node).parent.mkdir(parents=True)
            for drive in self.node_drives[node]:
                mountpoint = self.data(node) / f"rustfs{drive}"
                mountpoint.mkdir(parents=True)
                mounted.append(self.drives.attach(mountpoint))
        write_json(self.evidence / "drives.json", mounted)

    def stage(self, nodes, volumes: str, width: int | None = None, parity: int | None = None) -> None:
        for node in nodes:
            contents = [f'RUSTFS_VOLUMES="{volumes}"']
            if width is not None:
                contents.append(f"RUSTFS_ERASURE_SET_DRIVE_COUNT={width}")
            if parity is not None:
                contents.append(f"RUSTFS_STORAGE_CLASS_STANDARD=EC:{parity}")
            config = self.config(node)
            temporary = config.with_suffix(".pending")
            temporary.write_text("\n".join(contents) + "\n", encoding="utf-8")
            temporary.replace(config)

    def config_state(self, nodes) -> dict[int, dict]:
        return {
            node: {
                "values": {
                    key: value.strip('"')
                    for line in self.config(node).read_text(encoding="utf-8").splitlines()
                    if "=" in line
                    for key, value in [line.partition("=")[::2]]
                    if key in {
                        "RUSTFS_VOLUMES", "RUSTFS_ERASURE_SET_DRIVE_COUNT",
                        "RUSTFS_STORAGE_CLASS_STANDARD",
                    }
                },
                "sha256": sha256(self.config(node)),
            }
            for node in nodes
        }

    def require_boot(self, nodes, volumes: str, profiles: Sequence[PoolSpec], explicit_parity: int | None = None):
        snapshot = self.config_state(nodes)
        widths = {profile.stripe_width for profile in profiles}
        parities = {profile.parity for profile in profiles}
        require(len(widths) == 1, f"committed pools must share a uniform stripe width W, got {sorted(widths)}")
        require(len(parities) == 1, f"committed pools must share a uniform standard EC parity, got {sorted(parities)}")
        uniform_width = str(next(iter(widths)))
        parity = f"EC:{next(iter(parities))}"
        for node, state in snapshot.items():
            values = state["values"]
            require(
                values.get("RUSTFS_VOLUMES") == volumes,
                f"node{node} durable boot volumes differ from committed topology: "
                f"{values.get('RUSTFS_VOLUMES')!r} != {volumes!r}",
            )
            require(
                values.get("RUSTFS_ERASURE_SET_DRIVE_COUNT") in (None, uniform_width),
                f"node{node} boot stripe override ({values.get('RUSTFS_ERASURE_SET_DRIVE_COUNT')!r}) "
                f"is incompatible with uniform stripe width W={uniform_width}",
            )
            permitted_parities = (parity,) if explicit_parity is not None else (None, parity)
            require(
                values.get("RUSTFS_STORAGE_CLASS_STANDARD") in permitted_parities,
                f"node{node} boot standard EC changed: {values.get('RUSTFS_STORAGE_CLASS_STANDARD')!r}",
            )
        return snapshot

    def start_new(self, nodes, *, binary: Path | None = None) -> None:
        # The minimal Ubuntu image has no CA bundle for the internode HTTP client.
        ca_bundle = Path(ssl.get_default_verify_paths().cafile or httpsession.get_cert_path(True)).resolve(strict=True)
        console_args = (
            ("--publish", "127.0.0.1::9001", "--env", "RUSTFS_CONSOLE_ADDRESS=0.0.0.0:9001",
             "--env", "RUSTFS_CONSOLE_ENABLE=true")
            if self.console else ("--env", "RUSTFS_CONSOLE_ENABLE=false")
        )
        for node in nodes:
            env = os.environ | self.server_env | {
                "RUSTFS_ACCESS_KEY": self.credentials.access_key,
                "RUSTFS_SECRET_KEY": self.secret,
                "RUSTFS_RPC_SECRET": self.secret,
            }
            config_mount = f"type=bind,source={self.config(node).parent},target=/etc/rustfs-gate"
            if node in self.readonly_config_nodes:
                config_mount += ",readonly"
            run(
                "docker", "run", "--detach", "--pull=never",
                "--ulimit", "nofile=65536:65536",
                "--name", self.name(node), "--hostname", f"node{node}",
                "--network", self.network, "--network-alias", f"node{node}",
                "--publish", "127.0.0.1::9000", "--user", f"{os.getuid()}:{os.getgid()}",
                "--tmpfs", "/tmp",
                "--mount", f"type=bind,source={ca_bundle},target=/etc/ssl/certs/ca-certificates.crt,readonly",
                "--mount", f"type=bind,source={binary or self.binary},target=/opt/rustfs,readonly",
                "--mount", f"type=bind,source={self.data(node)},target=/data",
                "--mount", config_mount,
                "--env", "RUSTFS_ACCESS_KEY", "--env", "RUSTFS_SECRET_KEY",
                "--env", "RUSTFS_RPC_SECRET", "--env", f"RUSTFS_CONFIG_FILE={CONFIG_PATH}",
                "--env", "RUSTFS_ADDRESS=:9000", *console_args,
                *(argument for name in self.server_env for argument in ("--env", name)),
                "--env", "RUSTFS_UNSAFE_BYPASS_DISK_CHECK=false",
                "--entrypoint", "/bin/sh", self.image, "-ec",
                f"set -a; . {CONFIG_PATH}; set +a; exec /opt/rustfs server",
                env=env,
            )
            self.started.append(node)

    def replace_binary(self, nodes: tuple[int, ...], binary: Path, label: str) -> None:
        """Restart the selected services on the same drives and boot config."""
        self.stop(nodes)
        for node, log in self.node_logs(nodes).items():
            (self.evidence / f"{label}-node{node}.log").write_text(log, encoding="utf-8")
        for node in nodes:
            run("docker", "rm", self.name(node))
            self.started.remove(node)
        self.start_new(nodes, binary=binary)

    def stop(self, nodes) -> None:
        run("docker", "stop", "--timeout", "15", *(self.name(node) for node in nodes))

    def start(self, nodes) -> None:
        run("docker", "start", *(self.name(node) for node in nodes))

    def state(self, node: int) -> dict:
        return json.loads(run("docker", "inspect", "--format", "{{json .State}}", self.name(node)))

    def processes(self, nodes) -> dict[int, tuple[int, str]]:
        processes = {}
        for node in nodes:
            state = self.state(node)
            require(state["Running"] and state["Pid"] > 0, f"node{node} process is stopped")
            processes[node] = (state["Pid"], state["StartedAt"])
        return processes

    def endpoint(self, node: int, port: int = 9000) -> str:
        return "http://" + run("docker", "port", self.name(node), f"{port}/tcp")

    def request(self, endpoint: str, method: str, path: str, payload=None):
        url = endpoint + path
        data = None if payload is None else json.dumps(payload).encode()
        headers = {"Content-Type": "application/json"} if data is not None else {}
        request = AWSRequest(method=method, url=url, data=data, headers=headers)
        if path.startswith(ADMIN):
            S3SigV4Auth(self.credentials, "s3", "us-east-1").add_auth(request)
        try:
            reply = self.http.open(
                urllib.request.Request(url, data, dict(request.headers), method=method),
                timeout=90 if path.startswith(ADMIN) else 2,
            )
        except urllib.error.HTTPError as error:
            reply = error
        with reply:
            return reply.code, reply.read().decode("utf-8", errors="replace")

    def ready(self, node: int) -> bool:
        if not self.state(node)["Running"]:
            return False
        try:
            endpoint = self.endpoint(node)
        except RuntimeError:
            if self.state(node)["Running"]:
                raise
            return False
        try:
            return self.request(endpoint, "GET", "/health/ready")[0] == 200
        except (urllib.error.URLError, ConnectionError, TimeoutError, http.client.HTTPException, OSError):
            return False

    def wait_ready(self, nodes) -> None:
        def all_ready():
            for node in nodes:
                state = self.state(node)
                require(state["Running"], f"node{node} exited with code {state['ExitCode']}")
            return all(self.ready(node) for node in nodes)

        wait_for(f"S3 readiness on nodes {nodes}", all_ready)

    def admin(self, node: int, method: str, path: str, body=None):
        code, raw = self.request(self.endpoint(node), method, ADMIN + path, body)
        try:
            document = json.loads(raw)
        except ValueError:
            document = raw
        return code, document

    def admin_ok(self, node: int, method: str, path: str, body=None):
        code, document = self.admin(node, method, path, body)
        require(code == 200 and isinstance(document, dict), f"node{node} {path}: HTTP {code}: {document}")
        return document

    def admin_json_ok(self, node: int, method: str, path: str, body=None):
        code, document = self.admin(node, method, path, body)
        require(code == 200 and isinstance(document, (dict, list)), f"node{node} {path}: HTTP {code}: {document}")
        return document

    def s3(self, node: int):
        client = boto3.client(
            "s3", endpoint_url=self.endpoint(node), region_name="us-east-1",
            aws_access_key_id=self.credentials.access_key, aws_secret_access_key=self.secret,
            config=Config(
                signature_version="s3v4", s3={"addressing_style": "path"},
                retries={"total_max_attempts": 1}, connect_timeout=4, read_timeout=6,
                proxies={},
            ),
        )
        return closing(client)

    def disk_roots(self, pools):
        return [
            [
                (f"node{node}:/data/rustfs{drive}", self.data(node) / f"rustfs{drive}")
                for node in range(start, start + profile.nodes)
                for drive in range(profile.first_drive, profile.first_drive + profile.drives)
            ]
            for start, profile in pools
        ]

    def node_logs(self, nodes: Sequence[int]) -> dict[int, str]:
        """Collect redacted container logs for the requested nodes."""
        captured: dict[int, str] = {}
        for node in nodes:
            result = subprocess.run(
                ["docker", "logs", self.name(node)], capture_output=True, text=True, check=False
            )
            captured[node] = (result.stdout + result.stderr).replace(self.secret, "[REDACTED]")
        return captured

    def cleanup(self) -> None:
        errors = []
        for node in self.started:
            log = self.node_logs((node,))[node]
            (self.evidence / f"node{node}.log").write_text(log, encoding="utf-8")
            try:
                run("docker", "rm", "--force", "--volumes", self.name(node))
            except RuntimeError as error:
                errors.append(str(error))
        if self.network_created:
            try:
                run("docker", "network", "rm", self.network)
            except RuntimeError as error:
                errors.append(str(error))
        try:
            self.drives.close()
        except RuntimeError as error:
            errors.append(str(error))
        require(not errors, "Fixture cleanup failed: " + "; ".join(errors))


@contextmanager
def fixture(
    binary: Path,
    image: str,
    out: Path,
    label: str,
    nodes,
    *,
    console: bool = False,
    node_drives: dict[int, tuple[int, ...]] | None = None,
    readonly_config_nodes: Collection[int] = (),
    server_env: Mapping[str, str] | None = None,
    scratch: Path | None = None,
    secret: str | None = None,
):
    evidence = out / label
    evidence.mkdir()
    with tempfile.TemporaryDirectory(prefix="rustfs-expansion-", dir=scratch) as work:
        instance = Fixture(
            Path(work), binary, image, evidence, nodes, console,
            node_drives=node_drives, readonly_config_nodes=readonly_config_nodes, server_env=server_env, secret=secret,
        )
        try:
            instance.provision()
            yield instance
        finally:
            instance.cleanup()


def startup_rejected(cluster, label: str, nodes, diagnostic=GEOMETRY_REJECTION) -> None:
    def excluded():
        require(not any(cluster.ready(node) for node in nodes), f"{label} reached S3 readiness")
        states = [cluster.state(node) for node in nodes]
        return states if all(not state["Running"] for state in states) else None

    states = wait_for(f"{label} to exit", excluded)
    matched_any = False
    for node, state in _zip_strict(nodes, states):
        require(state["ExitCode"] != 0, f"{label}: node{node} exited successfully")
        log = subprocess.run(["docker", "logs", cluster.name(node)], capture_output=True, text=True, check=True)
        if matches_diagnostic(log.stdout + log.stderr, diagnostic):
            matched_any = True
    require(matched_any, f"{label}: no node reported the expected rejection diagnostic")


def paginated(s3, operation: str, bucket: str, limit: int):
    pages = []
    for page in s3.get_paginator(operation).paginate(Bucket=bucket, MaxKeys=2):
        pages.append(page)
        require(len(pages) <= limit, f"{operation}: unexpected continuation cycle or extra page")
    require(len(pages) > 1, f"{operation}: fixture did not exercise pagination")
    return pages


def verify_objects(cluster, nodes, corpus: dict[str, str]) -> None:
    expected = sorted(corpus)
    for node in nodes:
        with cluster.s3(node) as s3:
            pages = paginated(s3, "list_objects_v2", BUCKET, len(corpus) + 1)
            actual = [item["Key"] for page in pages for item in page.get("Contents", [])]
            require(actual == expected, f"node{node} LIST pages differ: {actual!r} != {expected!r}")
            for key, digest in corpus.items():
                body = s3.get_object(Bucket=BUCKET, Key=key)["Body"]
                try:
                    require(
                        hashlib.sha256(body.read()).hexdigest() == digest,
                        f"node{node} returned corrupt bytes for {key}",
                    )
                finally:
                    body.close()


def probe_new_pool_placement(
    cluster,
    node: int,
    pools,
    target_pool: int,
    limit: int = PLACEMENT_PROBE_LIMIT,
    label: str = "placement-probe",
) -> None:
    """Write objects until one is stored on target_pool, then delete every probe.

    Pool selection is weighted, so a fixed series can all land on the original
    pool. Probe keys stay out of the durable corpus and the hot/cold comparison.
    """
    roots = cluster.disk_roots(pools)
    formats = capture_pools(roots)
    observations = []
    placed = False
    with cluster.s3(node) as client:
        try:
            for number in range(limit):
                key = f"placement/{number:03d}"
                payload = hashlib.shake_128(key.encode()).digest(4096)
                client.put_object(Bucket=BUCKET, Key=key, Body=payload)
                observations.append({"key": key, "poolIndex": None})
                located = capture_object(roots, BUCKET, key, formats=formats)
                pool_index = located["poolIndex"]
                observations[-1]["poolIndex"] = pool_index
                if pool_index == target_pool:
                    placed = True
                    break
        finally:
            for row in observations:
                client.delete_object(Bucket=BUCKET, Key=row["key"])
    write_json(cluster.evidence / f"{label}.json", {
        "targetPool": target_pool, "limit": limit, "placed": placed, "attempts": observations,
    })
    require(placed, f"No probed object landed on pool {target_pool} within {limit} attempts")


def put_fixtures(cluster, node: int, prefix: str, count: int) -> dict[str, str]:
    # Must exceed DEFAULT_INLINE_BLOCK (128 KiB) * max data_blocks (16) = 2 MiB
    # so even W=16 sets write external part.1 shards rather than inlining into xl.meta.
    fixture_bytes = 2 * 1024 * 1024 + 65536
    result = {}
    with cluster.s3(node) as s3:
        for number in range(count):
            key = f"{prefix}/{number:02d}"
            payload = hashlib.shake_128(key.encode()).digest(fixture_bytes)
            s3.put_object(Bucket=BUCKET, Key=key, Body=payload)
            result[key] = hashlib.sha256(payload).hexdigest()
    return result


def seed_history(cluster, node: int) -> dict[str, dict]:
    history = {}
    with cluster.s3(node) as s3:
        s3.create_bucket(Bucket=VERSION_BUCKET)
        s3.put_bucket_versioning(Bucket=VERSION_BUCKET, VersioningConfiguration={"Status": "Enabled"})
        for number in range(3):
            key = f"versions/{number}"
            versions = {}
            for generation in range(2):
                body = f"{key} generation {generation}".encode()
                reply = s3.put_object(Bucket=VERSION_BUCKET, Key=key, Body=body)
                version_id = reply.get("VersionId")
                require(
                    version_id and version_id != "null" and version_id not in versions,
                    f"{key}: PUT did not publish a distinct version ID",
                )
                versions[version_id] = hashlib.sha256(body).hexdigest()
            marker = None
            latest = version_id
            if number == 0:
                reply = s3.delete_object(Bucket=VERSION_BUCKET, Key=key)
                marker = reply.get("VersionId")
                require(
                    reply.get("DeleteMarker") is True and marker and marker not in versions,
                    f"{key}: DELETE did not publish a delete marker",
                )
                latest = marker
            history[key] = {"versions": versions, "marker": marker, "latest": latest}
    return history


def verify_history(cluster, nodes, history: dict[str, dict], label: str) -> None:
    expected = set()
    for key, entry in history.items():
        expected.update((key, version, version == entry["latest"], False) for version in entry["versions"])
        if entry["marker"]:
            expected.add((key, entry["marker"], True, True))
    for node in nodes:
        with cluster.s3(node) as s3:
            pages = paginated(s3, "list_object_versions", VERSION_BUCKET, len(expected) + 1)
            observed = [
                (item["Key"], item["VersionId"], item["IsLatest"], deleted)
                for page in pages
                for category, deleted in (("Versions", False), ("DeleteMarkers", True))
                for item in page.get(category, [])
            ]
            require(
                len(observed) == len(expected) and set(observed) == expected,
                f"node{node} {label}: version pages contain missing, phantom, repeated or reordered latest entries",
            )
            for key, entry in history.items():
                for version, digest in entry["versions"].items():
                    body = s3.get_object(Bucket=VERSION_BUCKET, Key=key, VersionId=version)["Body"]
                    try:
                        require(
                            hashlib.sha256(body.read()).hexdigest() == digest,
                            f"node{node} {label}: version {version} of {key} is corrupt",
                        )
                    finally:
                        body.close()
                if entry["marker"]:
                    try:
                        s3.head_object(Bucket=VERSION_BUCKET, Key=key)
                    except ClientError as error:
                        require(
                            error.response["ResponseMetadata"]["HTTPStatusCode"] == 404,
                            f"node{node} {label}: delete marker returned the wrong status",
                        )
                    else:
                        raise AssertionError(f"node{node} {label}: latest delete marker resurrected {key}")
    write_json(cluster.evidence / f"{label}-versions.json", history)


def storage_backend(document) -> dict:
    """Return erasure backend fields from an enveloped or bare storageinfo payload."""
    require(isinstance(document, dict), "storageinfo response is not an object")
    payload = document["info"] if isinstance(document.get("info"), dict) else document
    backend = payload.get("backend")
    require(isinstance(backend, dict), "storageinfo response has no backend")
    return backend


def geometry(cluster, nodes, profiles: Sequence[PoolSpec], label: str, volumes: str) -> dict[int, dict]:
    pool_count = len(profiles)
    observations = {}
    for node in nodes:
        document = cluster.admin_ok(node, "GET", "/pools/maintenance/status")
        observed = [
            (pool["setCount"], pool["drivesPerSet"], pool["parityDrives"], pool["endpointCount"])
            for pool in document["activePools"]
        ]
        expected = [
            (profile.set_count, profile.stripe_width, profile.parity, profile.total_drives)
            for profile in profiles
        ]
        require(
            document["activePoolCount"] == pool_count and observed == expected,
            f"node{node} {label} observed {observed!r}, expected {expected!r}",
        )
        require(
            document.get("activeVolumes") == volumes.split(),
            f"node{node} {label} active volume order does not match the candidate",
        )
        backend = storage_backend(cluster.admin_ok(node, "GET", "/storageinfo"))
        parities = backend.get("StandardSCParities")
        if parities is None:
            scalar = backend.get("StandardSCParity")
            if scalar is None and all(profile.stripe_width == 1 and profile.parity == 0 for profile in profiles):
                scalar = 0
            parities = [scalar] * pool_count
        require(
            backend.get("DrivesPerSet") == [profile.stripe_width for profile in profiles]
            and parities == [profile.parity for profile in profiles],
            f"node{node} {label} storageinfo disagrees with width or standard EC",
        )
        observations[node] = {"maintenance": document, "backend": backend}
    write_json(cluster.evidence / f"{label}-admin.json", observations)
    return {node: value["maintenance"] for node, value in observations.items()}


def cutover_covered(samples, begin: float, end: float) -> bool:
    """True when a successful call overlaps cutover or consecutive calls bracket it.

    A fast reload can finish between two calls. That gap is still coverage when
    both calls succeeded and the later call started after the window opened.
    """
    if not samples or begin > end:
        return False
    for low, high in samples:
        if low < end and high > begin:
            return True
    for (_, high), (next_low, _) in zip(samples, samples[1:]):
        if high <= end and next_low >= begin:
            return True
    return False


@contextmanager
def live_io(cluster, nodes, known_key: str, digest: str, label: str = "hot-traffic", *, write_options=None):
    stop = threading.Event()
    stop_at: list[float] = []
    ready = [threading.Event() for _ in nodes]
    write_options = write_options or {}

    def exercise(node: int, sampled: threading.Event):
        recorded = []
        fenced = []
        with cluster.s3(node) as s3:
            while True:
                begin = time.monotonic()
                body = s3.get_object(Bucket=BUCKET, Key=known_key)["Body"]
                try:
                    require(hashlib.sha256(body.read()).hexdigest() == digest, f"node{node} live GET corruption")
                finally:
                    body.close()
                key = f"live/node{node}"
                payload = f"node{node} live mutation".encode()
                try:
                    s3.put_object(Bucket=BUCKET, Key=key, Body=payload, **write_options)
                except ClientError as error:
                    err = error.response.get("Error", {})
                    is_cutover_fence = (
                        err.get("Code") == "ServiceUnavailable"
                        and "write traffic is fenced" in err.get("Message", "")
                    )
                    if not is_cutover_fence:
                        raise
                    now = time.monotonic()
                    fenced.append((begin, now))
                    if stop.is_set() and stop_at and now - stop_at[0] > 15.0:
                        raise
                    time.sleep(0.05)
                    continue
                recorded.append((begin, time.monotonic()))
                sampled.set()
                if stop.is_set():
                    break
        return recorded, fenced

    window: dict[str, float] = {}
    with ThreadPoolExecutor(max_workers=len(nodes)) as workers:
        tasks = {node: workers.submit(exercise, node, signal) for node, signal in _zip_strict(nodes, ready)}
        try:
            require(all(signal.wait(10) for signal in ready), "Live IO failed to establish before hot reload")
            yield window
        finally:
            stop_at.append(time.monotonic())
            stop.set()
            results = {node: task.result() for node, task in tasks.items()}
            observed = {node: samples for node, (samples, _) in results.items()}
            fenced_observed = {node: fenced for node, (_, fenced) in results.items()}
            write_json(
                cluster.evidence / f"{label}.json",
                {"cutover": window, "nodes": observed, "fencedWrites": fenced_observed},
            )
    require(
        "begin" in window and "end" in window and all(
            cutover_covered(samples, window["begin"], window["end"]) for samples in observed.values()
        ),
        "Hot cutover is outside the successful GET/PUT samples on at least one old node",
    )


def classify_preflight_response(code: int, report) -> str:
    """Classify a /pools/preflight response for Bug #17 mid-format-init retry handling.

    Returns one of:
    - "ready": preflight succeeded (`readyForHotReload` is True on HTTP 200)
    - "retryable": transient standby candidate pool mid-format-init / HTTP 503 / explicit retryable flag
    - "pending": HTTP 200 not-yet-ready without fatal rejection diagnostics
    - "fatal": non-retryable geometry, parity, persistence, deployment-ID, or terminal 4xx rejection
    """
    if code == 200 and isinstance(report, dict) and report.get("readyForHotReload") is True:
        return "ready"
    text = diagnostic_messages(report)
    if matches_diagnostic(text, PREFLIGHT_FATAL_REJECTION):
        return "fatal"
    if code == 503:
        return "retryable"
    if isinstance(report, dict) and report.get("retryable") is True:
        return "retryable"
    if code in (200, 409, 412, 503) and PREFLIGHT_RETRYABLE_INIT.search(text):
        return "retryable"
    if code == 200 and isinstance(report, dict):
        return "pending"
    return "fatal"


def wait_for_hot_preflight(
    cluster,
    coordinator: int,
    request: dict[str, object],
    *,
    artifact: str = "expand",
    timeout: float = READY_TIMEOUT,
    poll_interval: float = 0.5,
) -> dict[str, object]:
    """Poll /pools/preflight while retrying standby mid-format-init responses (Bug #17)
    and failing fast on fatal geometry/parity/persistence errors."""
    attempts: list[dict[str, object]] = []
    last_report: dict[str, object] = {}

    def poll():
        nonlocal last_report
        try:
            report = cluster.admin_ok(coordinator, "POST", "/pools/preflight", request)
            code = 200
        except AssertionError as error:
            message = str(error)
            match = re.search(r"\bHTTP\s+(\d{3})\b", message)
            code = int(match.group(1)) if match else 500
            classification = classify_preflight_response(code, message)
            attempts.append({"http": code, "classification": classification, "error": message})
            write_json(cluster.evidence / f"{artifact}-preflight-attempts.json", {"attempts": attempts})
            if classification == "retryable":
                return False
            raise
        except (urllib.error.URLError, ConnectionError, TimeoutError, http.client.HTTPException, OSError) as error:
            attempts.append({"http": 0, "classification": "retryable", "error": str(error)})
            write_json(cluster.evidence / f"{artifact}-preflight-attempts.json", {"attempts": attempts})
            return False

        classification = classify_preflight_response(code, report)
        last_report = report
        write_json(cluster.evidence / f"{artifact}-preflight.json", report)
        attempts.append({
            "http": code,
            "classification": classification,
            "readyForHotReload": report.get("readyForHotReload"),
            "retryable": report.get("retryable"),
            "errors": report.get("errors"),
        })
        write_json(cluster.evidence / f"{artifact}-preflight-attempts.json", {"attempts": attempts})
        if classification == "ready":
            return True
        if classification == "fatal":
            raise AssertionError(f"{artifact}: hot preflight rejected fatally: {report}")
        return False

    wait_for(f"{artifact} hot preflight", poll, timeout=timeout, poll_interval=poll_interval)
    return {
        "report": last_report,
        "attempts": attempts,
        "retryCount": len(attempts) - 1,
    }


def hot_apply(cluster, coordinator: int, mode: str, candidate: str | None, prepare, traffic=None, label: str | None = None):
    artifact = label or mode
    entered = cluster.admin_ok(coordinator, "POST", "/pools/maintenance/enter", {"mode": mode})
    require(
        entered.get("active") is True and entered.get("configLocked") is True,
        f"{artifact}: maintenance lease did not lock active config",
    )
    request: dict[str, object] = {"mode": mode}
    if candidate is not None:
        request["volumesSpec"] = candidate
    try:
        prepare()
        checked = cluster.admin_ok(coordinator, "POST", "/pools/config/check", request)
        write_json(cluster.evidence / f"{artifact}-config-check.json", checked)
        require(
            checked.get("valid") is True and checked.get("canExitMaintenance") is True,
            f"{artifact}: candidate config rejected: {checked}",
        )

        wait_for_hot_preflight(cluster, coordinator, request, artifact=artifact)
        if traffic is not None:
            traffic["begin"] = time.monotonic()
        result = cluster.admin_ok(coordinator, "POST", "/pools/maintenance/exit", {**request, "apply": True})
        if traffic is not None:
            traffic["end"] = time.monotonic()
        write_json(cluster.evidence / f"{artifact}-apply.json", result)
        require(
            result.get("reloaded") is True and result.get("zeroDowntime") is True
            and result["newGeneration"] > result["previousGeneration"],
            f"{artifact}: API did not report a fresh hot commit: {result}",
        )
        return result
    except Exception:
        cluster.admin(coordinator, "POST", "/pools/maintenance/exit", {"mode": mode, "apply": False})
        raise


def collect_disk_evidence(cluster, pools, corpus: dict[str, str], label: str, inspector):
    roots = cluster.disk_roots(pools)
    formats = capture_pools(roots)
    for info, (_, profile) in _zip_strict(formats, pools):
        require(
            info["setCount"] == profile.set_count
            and info["drivesPerSet"] == profile.stripe_width
            and len(info["disks"]) == profile.total_drives,
            f"{label}: physical format geometry ({info['setCount']}x{info['drivesPerSet']}, "
            f"{len(info['disks'])} disks) differs from release profile "
            f"({profile.set_count}x{profile.stripe_width}, {profile.total_drives} disks)",
        )
    parities = {profile.parity for _, profile in pools}
    require(len(parities) == 1, "A positive fixture must declare one compatible STANDARD parity")
    parity = next(iter(parities))
    objects = {
        key: capture_object(
            roots, BUCKET, key, formats=formats, require_external=True,
            inspector=inspector, parity=parity if inspector is not None else None,
        )
        for key in corpus if key.startswith(("before/", "after/", "post-offline/"))
    }
    write_json(cluster.evidence / f"{label}-disks.json", {"formats": formats, "objects": objects})
    return formats, objects


def topology_signature(formats):
    return [{field: info[field] for field in ("backend", "distributionAlgorithm", "sets")} for info in formats]


def live_corpus(nodes) -> dict[str, str]:
    return {
        f"live/node{node}": hashlib.sha256(f"node{node} live mutation".encode()).hexdigest()
        for node in nodes
    }


def _node_pool_map(allocations: Sequence[tuple[int, PoolSpec]]) -> dict[int, PoolSpec]:
    mapping = {}
    for start, profile in allocations:
        for node in range(start, start + profile.nodes):
            mapping[node] = profile
    return mapping


def rolling_restart_from_boot(
    cluster,
    nodes,
    profiles: Sequence[PoolSpec],
    allocations: Sequence[tuple[int, PoolSpec]],
    volumes: str,
    explicit_parity: int | None,
    before: dict[int, tuple[int, str]],
    corpus: dict[str, str],
    history: dict[str, dict],
    label: str,
) -> dict[int, tuple[int, str]]:
    """Restart each node sequentially using its persisted boot config, proving PID/StartedAt change
    and uninterrupted read availability while peers remain up."""
    snapshot = cluster.require_boot(nodes, volumes, profiles, explicit_parity)
    pool_by_node = _node_pool_map(allocations)
    rolled: dict[int, tuple[int, str]] = {}
    steps = []
    for index, node in enumerate(nodes):
        others = tuple(peer for peer in nodes if peer != node)
        remaining_unrolled = tuple(nodes[index + 1:])
        cluster.stop((node,))
        try:
            checked_availability = False
            if others and pool_by_node[node].tolerates_single_node_read_loss():
                verify_objects(cluster, (others[0],), corpus)
                checked_availability = True
        finally:
            cluster.start((node,))
        cluster.wait_ready(nodes)
        current = cluster.processes(nodes)
        require(
            current[node] != before[node],
            f"{label}: rolling restart did not replace process identity on node{node}",
        )
        for untouched in remaining_unrolled:
            require(
                current[untouched] == before[untouched],
                f"{label}: rolling restart unexpectedly restarted untouched node{untouched}",
            )
        rolled[node] = current[node]
        steps.append({
            "node": node,
            "before": list(before[node]),
            "after": list(current[node]),
            "checkedUninterruptedAvailability": checked_availability,
        })
    after = cluster.processes(nodes)
    require(
        all(before[node] != after[node] for node in nodes),
        f"{label}: rolling restart did not replace all processes",
    )
    require(cluster.config_state(nodes) == snapshot, f"{label}: boot configuration changed during rolling restart")
    geometry(cluster, nodes, profiles, f"{label}-rolling-restart", volumes)
    verify_objects(cluster, nodes, corpus)
    verify_history(cluster, nodes, history, f"{label}-rolling-restart")
    write_json(
        cluster.evidence / f"{label}-rolling-restart-processes.json",
        {"before": before, "after": after, "steps": steps},
    )
    return after


def restart_from_boot(cluster, nodes, profiles: Sequence[PoolSpec], volumes: str, explicit_parity: int | None, before):
    count = len(profiles)
    snapshot = cluster.require_boot(nodes, volumes, profiles, explicit_parity)
    cluster.stop(nodes)
    cluster.start(nodes)
    cluster.wait_ready(nodes)
    after = cluster.processes(nodes)
    require(all(before[node] != after[node] for node in nodes), "Restart did not replace all processes")
    require(cluster.config_state(nodes) == snapshot, "Boot configuration changed during restart")
    geometry(cluster, nodes, profiles, f"restart-{count}-pools", volumes)
    write_json(cluster.evidence / f"restart-{count}-processes.json", {"before": before, "after": after})
    return after


def verify_rebalance_conflict_during_maintenance(cluster, coordinator: int) -> None:
    """Verify rebalance/start is rejected with 409/4xx while expansion maintenance is active."""
    entered = cluster.admin_ok(coordinator, "POST", "/pools/maintenance/enter", {"mode": "expand"})
    require(
        entered.get("active") is True and entered.get("configLocked") is True,
        "conflict check: maintenance lease did not lock active config",
    )
    try:
        code, reply = cluster.admin(coordinator, "POST", "/rebalance/start")
        write_json(cluster.evidence / "rebalance-maintenance-conflict.json", {"http": code, "body": reply})
        require(
            code in (400, 409, 412),
            f"rebalance/start during active maintenance was not rejected cleanly: HTTP {code}: {reply}",
        )
        require(
            re.search(r"maintenance", diagnostic_messages(reply), re.I),
            f"rebalance/start conflict rejection lacked maintenance diagnostic: {reply}",
        )
    finally:
        cluster.admin(coordinator, "POST", "/pools/maintenance/exit", {"mode": "expand", "apply": False})
    status = cluster.admin_ok(coordinator, "GET", "/pools/maintenance/status")
    require(status.get("active") is False, "conflict check: maintenance did not exit cleanly")


def run_rebalance(
    cluster,
    coordinator: int,
    nodes,
    pools,
    corpus: dict[str, str],
    history: dict[str, dict],
    expanded_disk,
    inspector,
) -> dict:
    """Verify maintenance conflict guard, run real rebalance to completion, check expand-during-rebalance
    conflict guard, and verify objects, versions, and disk formats before decommission."""
    verify_rebalance_conflict_during_maintenance(cluster, coordinator)

    status, started = cluster.admin(coordinator, "POST", "/rebalance/start")
    write_json(cluster.evidence / "rebalance-start.json", {"status": status, "response": started})
    require(
        status in (200, 202) and isinstance(started, dict) and isinstance(started.get("id"), str) and started["id"],
        f"Starting rebalance failed: HTTP {status}: {started}",
    )
    operation_id = started["id"]

    # Probe conflict rejection: entering expand maintenance while rebalance is active.
    conflict_code, conflict_reply = cluster.admin(
        coordinator, "POST", "/pools/maintenance/enter", {"mode": "expand"}
    )
    if conflict_code in (400, 409, 412):
        require(
            matches_diagnostic(diagnostic_messages(conflict_reply), CONFLICT_REJECTION),
            f"expand-during-rebalance rejected without conflict diagnostic: {conflict_reply}",
        )
        conflict_evidence = {"rejected": True, "http": conflict_code, "body": conflict_reply}
    elif conflict_code == 200:
        snapshot = cluster.admin_ok(coordinator, "GET", "/rebalance/status")
        cluster.admin(coordinator, "POST", "/pools/maintenance/exit", {"mode": "expand", "apply": False})
        require(
            not rebalance_active(snapshot, operation_id, require_progress=False),
            f"maintenance/enter succeeded while rebalance {operation_id} was still active",
        )
        conflict_evidence = {"rejected": False, "completedBeforeProbe": True, "http": conflict_code}
    else:
        raise AssertionError(f"Unexpected HTTP {conflict_code} probing expand during rebalance: {conflict_reply}")
    write_json(cluster.evidence / "expand-during-rebalance-conflict.json", conflict_evidence)

    final_status = {}

    def completed():
        nonlocal final_status
        document = cluster.admin_ok(coordinator, "GET", "/rebalance/status")
        write_json(cluster.evidence / "rebalance-status.json", document)
        final_status = document
        return rebalance_complete(document, operation_id)

    wait_for("real rebalance to complete with positive movement", completed, REBALANCE_TIMEOUT)
    verify_objects(cluster, nodes, corpus)
    verify_history(cluster, nodes, history, "rebalanced")
    rebalanced_disk, _ = collect_disk_evidence(cluster, pools, corpus, "rebalanced", inspector)
    require(rebalanced_disk == expanded_disk, "Rebalance changed active pool format or disk identities")
    return final_status


def drain(cluster, coordinator: int) -> None:
    path = "/pools/decommission?pool=0&by-id=true"
    status, result = cluster.admin(coordinator, "POST", path)
    write_json(cluster.evidence / "decommission-start.json", {"status": status, "response": result})
    require(status in (200, 202), f"Opening decommission failed: HTTP {status}: {result}")

    # Probe conflict rejection: entering expand maintenance while decommission is active.
    conflict_code, conflict_reply = cluster.admin(
        coordinator, "POST", "/pools/maintenance/enter", {"mode": "expand"}
    )
    if conflict_code in (400, 409, 412):
        require(
            matches_diagnostic(diagnostic_messages(conflict_reply), CONFLICT_REJECTION),
            f"expand-during-decommission rejected without conflict diagnostic: {conflict_reply}",
        )
        conflict_evidence = {"rejected": True, "http": conflict_code, "body": conflict_reply}
    elif conflict_code == 200:
        snapshot = cluster.admin_json_ok(coordinator, "GET", "/decommission/status")
        cluster.admin(coordinator, "POST", "/pools/maintenance/exit", {"mode": "expand", "apply": False})
        require(
            decommission_complete(snapshot, 0),
            "maintenance/enter succeeded while decommission of pool 0 was still active",
        )
        conflict_evidence = {"rejected": False, "completedBeforeProbe": True, "http": conflict_code}
    else:
        raise AssertionError(f"Unexpected HTTP {conflict_code} probing expand during decommission: {conflict_reply}")
    write_json(cluster.evidence / "expand-during-decommission-conflict.json", conflict_evidence)

    def completed():
        document = cluster.admin_json_ok(coordinator, "GET", "/decommission/status")
        write_json(cluster.evidence / "decommission-status.json", document)
        return decommission_complete(document, 0)

    wait_for("real decommission to complete with positive movement", completed, DECOMMISSION_TIMEOUT)


def verify_post_offline(
    cluster,
    survivors,
    survivor_profiles: Sequence[PoolSpec],
    survivor_pools,
    corpus: dict[str, str],
    history: dict[str, dict],
    inspector,
):
    """Strengthened post-offline checks after decommission + pool 0 offline + survivor restart."""
    inventories = {}
    for node in survivors:
        document = cluster.admin_json_ok(node, "GET", "/pools/list")
        entries = validate_pool_inventory(document, len(survivor_profiles), require_active=True)
        inventories[node] = list(entries)
    write_json(cluster.evidence / "post-offline-pools-list.json", inventories)

    verify_objects(cluster, survivors, corpus)
    verify_history(cluster, survivors, history, "post-offline-before-write")

    # New S3 writes directly onto surviving pools while pool 0 is permanently offline.
    corpus.update(put_fixtures(cluster, survivors[0], "post-offline", 4))
    verify_objects(cluster, survivors, corpus)
    post_offline_disk, _ = collect_disk_evidence(cluster, survivor_pools, corpus, "post-offline", inspector)

    # New versioned writes + delete marker after pool 0 is offline, then cumulative verification.
    with cluster.s3(survivors[0]) as s3:
        key = "versions/post-offline"
        versions = {}
        for generation in range(2):
            body = f"{key} generation {generation}".encode()
            reply = s3.put_object(Bucket=VERSION_BUCKET, Key=key, Body=body)
            version_id = reply.get("VersionId")
            require(
                version_id and version_id != "null" and version_id not in versions,
                f"{key}: post-offline PUT did not publish a distinct version ID",
            )
            versions[version_id] = hashlib.sha256(body).hexdigest()
        del_reply = s3.delete_object(Bucket=VERSION_BUCKET, Key=key)
        marker = del_reply.get("VersionId")
        require(
            del_reply.get("DeleteMarker") is True and marker and marker not in versions,
            f"{key}: post-offline DELETE did not publish a delete marker",
        )
        history[key] = {"versions": versions, "marker": marker, "latest": marker}
    verify_history(cluster, survivors, history, "post-offline")

    # Fresh bucket create -> put -> get across all survivors -> delete object -> delete bucket round-trip.
    roundtrip_bucket = "post-offline-roundtrip"
    roundtrip_key = "probe/roundtrip.bin"
    roundtrip_payload = hashlib.shake_128(b"post-offline-roundtrip").digest(65536)
    roundtrip_digest = hashlib.sha256(roundtrip_payload).hexdigest()
    with cluster.s3(survivors[0]) as s3:
        s3.create_bucket(Bucket=roundtrip_bucket)
        s3.put_object(Bucket=roundtrip_bucket, Key=roundtrip_key, Body=roundtrip_payload)
    for node in survivors:
        with cluster.s3(node) as s3:
            body = s3.get_object(Bucket=roundtrip_bucket, Key=roundtrip_key)["Body"]
            try:
                require(
                    hashlib.sha256(body.read()).hexdigest() == roundtrip_digest,
                    f"node{node}: post-offline roundtrip object SHA-256 mismatch",
                )
            finally:
                body.close()
    with cluster.s3(survivors[0]) as s3:
        s3.delete_object(Bucket=roundtrip_bucket, Key=roundtrip_key)
        try:
            s3.head_object(Bucket=roundtrip_bucket, Key=roundtrip_key)
        except ClientError as error:
            require(
                error.response["ResponseMetadata"]["HTTPStatusCode"] == 404,
                "post-offline roundtrip object delete did not return 404",
            )
        else:
            raise AssertionError("post-offline roundtrip object still existed after delete")
        s3.delete_bucket(Bucket=roundtrip_bucket)
        try:
            s3.head_bucket(Bucket=roundtrip_bucket)
        except ClientError as error:
            require(
                error.response["ResponseMetadata"]["HTTPStatusCode"] == 404,
                "post-offline roundtrip bucket delete did not return 404",
            )
        else:
            raise AssertionError("post-offline roundtrip bucket still existed after delete")
    write_json(cluster.evidence / "post-offline-verification.json", {
        "poolIds": [entry["id"] for entry in inventories[survivors[0]]],
        "newObjects": sorted(key for key in corpus if key.startswith("post-offline/")),
        "roundtripBucket": roundtrip_bucket,
        "roundtripSha256": roundtrip_digest,
    })
    return post_offline_disk


def verify_2x2_quorum(cluster, initial, history) -> None:
    # This is the only active pool, so routing cannot substitute a healthy set.
    survivor, failed = initial
    key = "versions/1"
    version, digest = next(iter(history[key]["versions"].items()))
    rejected_key = "one-node-down/unacknowledged"
    cluster.stop((failed,))
    try:
        with cluster.s3(survivor) as s3:
            body = s3.get_object(Bucket=VERSION_BUCKET, Key=key, VersionId=version)["Body"]
            try:
                require(
                    hashlib.sha256(body.read()).hexdigest() == digest,
                    "2x2: committed version was corrupted when one node was down",
                )
            finally:
                body.close()
            try:
                s3.put_object(Bucket=BUCKET, Key=rejected_key, Body=b"below quorum")
            except ClientError as error:
                detail = error.response["Error"]
                require(
                    re.search(r"quorum|service.?unavailable", f"{detail['Code']} {detail.get('Message', '')}", re.I),
                    f"2x2: unexpected failure below write quorum: {detail}",
                )
                outcome = detail["Code"]
            except ReadTimeoutError:
                outcome = "client-timeout"
            else:
                raise AssertionError("2x2: PUT was acknowledged below write quorum")
    finally:
        cluster.start((failed,))
        cluster.wait_ready(initial)
    with cluster.s3(survivor) as s3:
        try:
            s3.head_object(Bucket=BUCKET, Key=rejected_key)
        except ClientError as error:
            require(
                error.response["ResponseMetadata"]["HTTPStatusCode"] == 404,
                "2x2: rejected PUT remained indeterminate after recovery",
            )
        else:
            raise AssertionError("2x2: rejected PUT became visible after recovery")
    write_json(cluster.evidence / "node-outage-quorum.json", {"read": "verified-version", "write": outcome})


# ---------------------------------------------------------------------------
# Ephemeral Spot RSI regression helpers (Bugs #15-#22)
# ---------------------------------------------------------------------------


def audit_delete_recovery_logs(logs_by_node: Mapping[int, str]) -> dict[str, object]:
    """Audit node logs for unversioned overwrite-then-delete recovery regressions (Bugs #15 & #18)."""
    findings: list[dict[str, object]] = []
    for node in sorted(logs_by_node):
        text = logs_by_node[node] or ""
        for line in text.splitlines():
            match = DELETE_RECOVERY_FAULT_RE.search(line)
            if match is not None:
                findings.append({
                    "node": node,
                    "token": match.group(0),
                    "line": line.strip()[:300],
                })
    return {
        "clean": len(findings) == 0,
        "checkedNodes": sorted(logs_by_node),
        "findings": findings,
    }


def verify_unversioned_overwrite_delete_bucket_cleanup(
    cluster,
    active_nodes: Sequence[int],
    fault_node: int,
    *,
    bucket: str = "regression-overwrite-delete",
    key_prefix: str = "fault/unversioned",
    label: str = "unversioned-overwrite-delete-cleanup",
    logs_provider: Callable[[Sequence[int]], Mapping[int, str]] | None = None,
) -> dict[str, object]:
    """Bug #15 & #18 regression gate: unversioned overwrite-then-delete under
    partition/lagging-disk fault followed by mandatory DeleteBucket cleanup.

    Exercises both delete-during-fault and delete-after-rejoin (lagging gen-1
    versus surviving gen-2 disks), then verifies zero zombie resurrection,
    clean DeleteBucket (detecting BucketNotEmpty), and zero log occurrences of
    blocked_delete_generation_conflict or DeleteRecoveryLegacyAmbiguous.
    """
    nodes = tuple(active_nodes)
    require(len(nodes) >= 2 and fault_node in nodes, f"{label}: need >=2 active nodes containing fault_node={fault_node}")
    coordinator = next(node for node in nodes if node != fault_node)

    key_during = f"{key_prefix}/delete-during-fault.bin"
    key_rejoin = f"{key_prefix}/delete-after-rejoin.bin"
    v1_during = hashlib.shake_128(b"bug15-18-during-gen1").digest(16384)
    v2_during = hashlib.shake_128(b"bug15-18-during-gen2").digest(24576)
    v1_rejoin = hashlib.shake_128(b"bug15-18-rejoin-gen1").digest(16384)
    v2_rejoin = hashlib.shake_128(b"bug15-18-rejoin-gen2").digest(24576)

    with cluster.s3(coordinator) as s3:
        s3.create_bucket(Bucket=bucket)
        s3.put_object(Bucket=bucket, Key=key_during, Body=v1_during)
        s3.put_object(Bucket=bucket, Key=key_rejoin, Body=v1_rejoin)

    # Inject lagging-disk/partition fault by stopping fault_node, overwrite both
    # unversioned keys to generation 2, and delete key_during while faulted.
    cluster.stop((fault_node,))
    try:
        with cluster.s3(coordinator) as s3:
            s3.put_object(Bucket=bucket, Key=key_during, Body=v2_during)
            s3.put_object(Bucket=bucket, Key=key_rejoin, Body=v2_rejoin)
            s3.delete_object(Bucket=bucket, Key=key_during)
    finally:
        cluster.start((fault_node,))
        cluster.wait_ready(nodes)

    # Now fault_node has rejoined with stale gen-1 while peers hold gen-2 for key_rejoin.
    with cluster.s3(coordinator) as s3:
        s3.delete_object(Bucket=bucket, Key=key_rejoin)

    # Assert zero zombie resurrection across every node via HEAD and LIST.
    for node in nodes:
        with cluster.s3(node) as s3:
            for key in (key_during, key_rejoin):
                try:
                    s3.head_object(Bucket=bucket, Key=key)
                except ClientError as error:
                    status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
                    require(
                        status == 404,
                        f"{label}: node{node} HEAD {bucket}/{key} returned HTTP {status} instead of 404",
                    )
                else:
                    raise AssertionError(
                        f"{label}: node{node} resurrected deleted unversioned object {bucket}/{key} (Bug #15/#18)"
                    )
            listed = s3.list_objects_v2(Bucket=bucket)
            leftover = [item["Key"] for item in listed.get("Contents", [])]
            require(
                not leftover,
                f"{label}: node{node} LIST still exposes zombie keys after unversioned delete: {leftover!r}",
            )

    # Mandatory DeleteBucket cleanup assertion (detects BucketNotEmpty caused by orphaned metadata).
    bucket_deleted = False
    delete_bucket_error = None
    with cluster.s3(coordinator) as s3:
        try:
            s3.delete_bucket(Bucket=bucket)
            bucket_deleted = True
        except ClientError as error:
            err = error.response.get("Error", {})
            delete_bucket_error = f"{err.get('Code', 'ClientError')}: {err.get('Message', '')}"
            if err.get("Code") == "BucketNotEmpty":
                raise AssertionError(
                    f"{label}: DeleteBucket failed with BucketNotEmpty after unversioned overwrite-then-delete "
                    f"(Bug #15/#18): {delete_bucket_error}"
                ) from error
            raise AssertionError(f"{label}: DeleteBucket failed unexpectedly: {delete_bucket_error}") from error
        try:
            s3.head_bucket(Bucket=bucket)
        except ClientError as error:
            status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            require(status == 404, f"{label}: HEAD deleted bucket returned HTTP {status} instead of 404")
        else:
            raise AssertionError(f"{label}: deleted bucket {bucket!r} still existed after DeleteBucket")

    logs = logs_provider(nodes) if logs_provider is not None else cluster.node_logs(nodes)
    log_audit = audit_delete_recovery_logs(logs)
    evidence = {
        "bucket": bucket,
        "coordinator": coordinator,
        "faultNode": fault_node,
        "keys": [key_during, key_rejoin],
        "bucketDeleted": bucket_deleted,
        "deleteBucketError": delete_bucket_error,
        "logAudit": log_audit,
    }
    write_json(cluster.evidence / f"{label}.json", evidence)
    require(
        log_audit["clean"],
        f"{label}: detected Bug #15/#18 delete recovery fault markers in node logs: {log_audit['findings']}",
    )
    return evidence


def validate_heterogeneous_pool_admission(
    existing_pools: Sequence[PoolSpec],
    candidate_pool: PoolSpec,
) -> dict[str, object]:
    """Bug #16 regression validator: verify uniform stripe width W and STANDARD EC parity M
    admission across heterogeneous multi-set pools (e.g. 4x4 1x16 -> +8x8 4x16 -> +12x4 3x16)."""
    require(len(existing_pools) >= 1, "existing_pools must contain at least one pool")
    widths = {pool.stripe_width for pool in existing_pools}
    parities = {pool.parity for pool in existing_pools}
    require(len(widths) == 1, f"existing pools lack uniform stripe width W: {sorted(widths)}")
    require(len(parities) == 1, f"existing pools lack uniform STANDARD parity M: {sorted(parities)}")

    expected_width = next(iter(widths))
    expected_parity = next(iter(parities))
    require(
        candidate_pool.stripe_width == expected_width,
        f"stripe width mismatch: candidate pool {candidate_pool.name} has drivesPerSet="
        f"{candidate_pool.stripe_width} != active W={expected_width}",
    )
    require(
        candidate_pool.parity == expected_parity,
        f"STANDARD parity mismatch: candidate pool {candidate_pool.name} has EC:{candidate_pool.parity} "
        f"!= active EC:{expected_parity}",
    )

    combined = tuple(existing_pools) + (candidate_pool,)
    return {
        "admitted": True,
        "uniformStripeWidth": expected_width,
        "uniformParity": expected_parity,
        "poolCount": len(combined),
        "totalNodes": sum(pool.nodes for pool in combined),
        "totalDrives": sum(pool.total_drives for pool in combined),
        "totalSets": sum(pool.set_count for pool in combined),
        "heterogeneous": len({(pool.nodes, pool.drives, pool.set_count) for pool in combined}) > 1,
        "poolGeometries": [
            {
                "nodes": pool.nodes,
                "drivesPerNode": pool.drives,
                "setCount": pool.set_count,
                "drivesPerSet": pool.stripe_width,
                "parity": pool.parity,
                "totalDrives": pool.total_drives,
            }
            for pool in combined
        ],
    }


def verify_multi_pool_placement(
    cluster,
    node: int,
    pools: Sequence[tuple[int, PoolSpec]],
    target_pools: Sequence[int],
    *,
    limit: int = PLACEMENT_PROBE_LIMIT,
    label: str = "multi-pool-placement",
) -> dict[str, object]:
    """Bug #16 helper: verify writes land on every target pool index (e.g. pools 1 and 2
    in a heterogeneous 3-pool expansion) and clean up every probe object."""
    required_targets = sorted(set(target_pools))
    require(len(required_targets) >= 1, f"{label}: target_pools must not be empty")
    roots = cluster.disk_roots(pools)
    formats = capture_pools(roots)
    observations: list[dict[str, object]] = []
    observed_pools: set[int] = set()
    with cluster.s3(node) as client:
        try:
            for number in range(limit):
                key = f"placement-multi/{number:03d}"
                payload = hashlib.shake_128(key.encode()).digest(4096)
                client.put_object(Bucket=BUCKET, Key=key, Body=payload)
                observations.append({"key": key, "poolIndex": None, "setIndex": None})
                located = capture_object(roots, BUCKET, key, formats=formats)
                pool_index = located["poolIndex"]
                observations[-1]["poolIndex"] = pool_index
                observations[-1]["setIndex"] = located.get("setIndex")
                observed_pools.add(pool_index)
                if all(target in observed_pools for target in required_targets):
                    break
        finally:
            for row in observations:
                client.delete_object(Bucket=BUCKET, Key=row["key"])
    missing = [target for target in required_targets if target not in observed_pools]
    evidence = {
        "targetPools": required_targets,
        "observedPools": sorted(observed_pools),
        "missingPools": missing,
        "limit": limit,
        "placedAll": not missing,
        "attempts": observations,
    }
    write_json(cluster.evidence / f"{label}.json", evidence)
    require(not missing, f"{label}: no probed object landed on pool(s) {missing} within {limit} attempts")
    return evidence


def classify_expansion_transition(
    initial_pools: Sequence[PoolSpec],
    expanded_pools: Sequence[PoolSpec],
) -> str:
    """Classify an expansion transition for Bug #19 scanner & lock-client auditing."""
    initial_nodes = sum(pool.nodes for pool in initial_pools)
    expanded_nodes = sum(pool.nodes for pool in expanded_pools)
    if initial_nodes == 1 and expanded_nodes > 1:
        return "Local->DistErasure"
    if initial_nodes > 1 and len(expanded_pools) > len(initial_pools):
        return "DistErasure->+Pool"
    return "Local->Local"


def audit_no_lock_clients_logs(logs_by_node: Mapping[int, str], *, transition: str) -> dict[str, object]:
    """Bug #19 log audit: assert zero 'No lock clients available' errors across all nodes."""
    findings: list[dict[str, object]] = []
    for node in sorted(logs_by_node):
        text = logs_by_node[node] or ""
        for line in text.splitlines():
            match = NO_LOCK_CLIENTS_RE.search(line)
            if match is not None:
                findings.append({
                    "node": node,
                    "match": match.group(0),
                    "line": line.strip()[:300],
                })
    return {
        "transition": transition,
        "clean": len(findings) == 0,
        "checkedNodes": sorted(logs_by_node),
        "findings": findings,
    }


def extract_scanner_progress(snapshot: Mapping[str, object]) -> dict[str, object]:
    """Extract monotonic scanner cycle, epoch, timestamp, and object count from /datausageinfo."""
    require(isinstance(snapshot, Mapping), "datausageinfo snapshot must be a JSON object")
    cycle = snapshot.get("scanner_cycle", snapshot.get("scannerCycle"))
    epoch = snapshot.get("scanner_epoch", snapshot.get("scannerEpoch"))
    last_update = snapshot.get("last_update", snapshot.get("lastUpdate"))
    objects_total = snapshot.get("objects_total_count", snapshot.get("objectsTotalCount"))
    buckets_usage = snapshot.get("buckets_usage")
    if objects_total is None and isinstance(buckets_usage, Mapping):
        counts = [
            entry.get("objects_count")
            for entry in buckets_usage.values()
            if isinstance(entry, Mapping) and isinstance(entry.get("objects_count"), int)
        ]
        objects_total = sum(counts) if counts else None
    return {
        "scanner_cycle": cycle if isinstance(cycle, int) and not isinstance(cycle, bool) else None,
        "scanner_epoch": epoch if isinstance(epoch, int) and not isinstance(epoch, bool) else None,
        "last_update": last_update if isinstance(last_update, str) else None,
        "objects_total_count": objects_total if isinstance(objects_total, int) and not isinstance(objects_total, bool) else None,
    }


def verify_post_hot_reload_scanner_and_locks(
    cluster,
    nodes: Sequence[int],
    *,
    baseline_snapshot: Mapping[str, object] | None = None,
    transition: str = "DistErasure->+Pool",
    label: str = "post-hot-reload-scanner",
    timeout: float = 60.0,
    poll_interval: float = 0.5,
    logs_provider: Callable[[Sequence[int]], Mapping[int, str]] | None = None,
) -> dict[str, object]:
    """Bug #19 regression gate: verify post-hot-reload scanner progression via /datausageinfo
    and zero 'No lock clients available' log errors across Local->DistErasure and DistErasure->+Pool."""
    node_list = tuple(nodes)
    require(len(node_list) >= 1, f"{label}: nodes must not be empty")
    coordinator = node_list[0]
    baseline_raw = (
        dict(baseline_snapshot)
        if baseline_snapshot is not None
        else cluster.admin_ok(coordinator, "GET", "/datausageinfo")
    )
    baseline = extract_scanner_progress(baseline_raw)
    latest = baseline

    def scanner_advanced() -> bool:
        nonlocal latest
        snapshot = cluster.admin_ok(coordinator, "GET", "/datausageinfo")
        current = extract_scanner_progress(snapshot)
        latest = current
        base_epoch, cur_epoch = baseline["scanner_epoch"], current["scanner_epoch"]
        if base_epoch is not None and cur_epoch is not None and cur_epoch < base_epoch:
            raise AssertionError(
                f"{label} ({transition}): scanner_epoch regressed from {base_epoch} to {cur_epoch}"
            )
        base_cycle, cur_cycle = baseline["scanner_cycle"], current["scanner_cycle"]
        if base_cycle is not None and cur_cycle is not None:
            if cur_cycle < base_cycle:
                raise AssertionError(
                    f"{label} ({transition}): scanner_cycle regressed from {base_cycle} to {cur_cycle}"
                )
            return cur_cycle > base_cycle
        if base_cycle is None and cur_cycle is not None and cur_cycle > 0:
            return True
        if current["last_update"] and current["last_update"] != baseline["last_update"]:
            return True
        return False

    wait_for(
        f"{label} ({transition}) scanner progression",
        scanner_advanced,
        timeout=timeout,
        poll_interval=poll_interval,
    )
    logs = logs_provider(node_list) if logs_provider is not None else cluster.node_logs(node_list)
    log_audit = audit_no_lock_clients_logs(logs, transition=transition)
    evidence = {
        "transition": transition,
        "nodes": list(node_list),
        "baseline": baseline,
        "after": latest,
        "logAudit": log_audit,
    }
    write_json(cluster.evidence / f"{label}.json", evidence)
    require(
        log_audit["clean"],
        f"{label} ({transition}): found 'No lock clients available' in node logs (Bug #19): "
        f"{log_audit['findings']}",
    )
    return evidence


def _recv_exact(sock: socket.socket, buf: bytearray, count: int) -> bytes:
    while len(buf) < count:
        chunk = sock.recv(max(4096, count - len(buf)))
        if not chunk:
            raise EOFError(f"Socket closed with {len(buf)}/{count} body bytes received")
        buf.extend(chunk)
    out = bytes(buf[:count])
    del buf[:count]
    return out


def _read_http11_final_response(
    sock: socket.socket,
    buf: bytearray | None = None,
) -> tuple[int, dict[str, str], bytes, list[int]]:
    """Read an HTTP/1.1 response from a raw TCP socket, consuming any 1xx interim responses."""
    if buf is None:
        buf = bytearray()
    interim_statuses: list[int] = []
    while True:
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise EOFError("Socket closed before HTTP/1.1 response headers completed")
            buf.extend(chunk)
        header_end = buf.index(b"\r\n\r\n")
        raw_head = bytes(buf[:header_end]).decode("latin-1")
        del buf[: header_end + 4]
        lines = raw_head.split("\r\n")
        status_parts = lines[0].split(" ", 2)
        require(len(status_parts) >= 2 and status_parts[0].startswith("HTTP/1."), f"Malformed HTTP/1.1 status line: {lines[0]!r}")
        status_code = int(status_parts[1])
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                name, _, value = line.partition(":")
                key = name.strip().lower()
                headers[key] = f"{headers[key]}, {value.strip()}" if key in headers else value.strip()
        if 100 <= status_code < 200:
            interim_statuses.append(status_code)
            continue
        body = b""
        if "content-length" in headers:
            length = int(headers["content-length"])
            if length > 0:
                body = _recv_exact(sock, buf, length)
        elif headers.get("transfer-encoding", "").lower() == "chunked":
            chunks: list[bytes] = []
            while True:
                while b"\r\n" not in buf:
                    chunk = sock.recv(4096)
                    if not chunk:
                        raise EOFError("Socket closed during chunked HTTP/1.1 body")
                    buf.extend(chunk)
                line_end = buf.index(b"\r\n")
                size_hex = bytes(buf[:line_end]).decode("ascii").split(";", 1)[0].strip()
                del buf[: line_end + 2]
                size = int(size_hex, 16)
                if size == 0:
                    _recv_exact(sock, buf, 2)
                    break
                chunks.append(_recv_exact(sock, buf, size))
                _recv_exact(sock, buf, 2)
            body = b"".join(chunks)
        return status_code, headers, body, interim_statuses


def _signed_http11_request_bytes(
    method: str,
    endpoint: str,
    path: str,
    credentials: Credentials,
    body: bytes = b"",
    *,
    extra_headers: Mapping[str, str] | None = None,
) -> bytes:
    url = endpoint.rstrip("/") + path
    headers = {
        "Content-Length": str(len(body)),
        "x-amz-content-sha256": hashlib.sha256(body).hexdigest(),
    }
    request = AWSRequest(method=method, url=url, data=body, headers=headers)
    S3SigV4Auth(credentials, "s3", "us-east-1").add_auth(request)
    parsed = urllib.parse.urlsplit(url)
    wire_headers = dict(request.headers)
    wire_headers.setdefault("Host", parsed.netloc)
    wire_headers["Content-Length"] = str(len(body))
    if extra_headers:
        wire_headers.update(extra_headers)
    head_lines = [f"{method} {parsed.path} HTTP/1.1"]
    head_lines.extend(f"{key}: {value}" for key, value in wire_headers.items())
    return ("\r\n".join(head_lines) + "\r\n\r\n").encode("latin-1") + body


def probe_http11_zero_byte_expect_continue(
    endpoint: str,
    credentials: Credentials,
    bucket: str,
    *,
    empty_key: str = "regression/expect-100-zero.bin",
    followup_key: str = "regression/expect-100-nonempty.bin",
    followup_payload: bytes = b"non-empty follow-up payload after 0-byte expect-100-continue",
    timeout: float = 5.0,
) -> dict[str, object]:
    """Bug #20 wire-level HTTP/1.1 regression probe:
    1. Send a 0-byte PutObject (Content-Length: 0) with Expect: 100-continue and Connection: keep-alive.
    2. Assert HTTP 200 AND Connection: close so keep-alive sockets cannot be poisoned.
    3. Immediately follow with a non-empty PutObject + GetObject SHA-256 verification and cleanup.
    """
    parsed = urllib.parse.urlsplit(endpoint)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    empty_path = f"/{bucket}/{empty_key}"
    followup_path = f"/{bucket}/{followup_key}"
    expected_sha256 = hashlib.sha256(followup_payload).hexdigest()

    # Step 1: raw HTTP/1.1 0-byte PUT with Expect: 100-continue.
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        raw_req = _signed_http11_request_bytes(
            "PUT", endpoint, empty_path, credentials, b"",
            extra_headers={"Expect": "100-continue", "Connection": "keep-alive"},
        )
        sock.sendall(raw_req)
        zero_status, zero_headers, _, zero_interim = _read_http11_final_response(sock)

    require(
        zero_status == 200,
        f"Bug #20: 0-byte Expect: 100-continue PUT returned HTTP {zero_status} (expected 200)",
    )
    connection_header = zero_headers.get("connection", "")
    connection_tokens = {token.strip().lower() for token in connection_header.split(",") if token.strip()}
    require(
        "close" in connection_tokens,
        f"Bug #20: 0-byte PUT with Expect: 100-continue omitted 'Connection: close' "
        f"(got Connection={connection_header!r}), risking HTTP/1.1 keep-alive poisoning",
    )

    # Step 2: immediate follow-up non-empty PUT + GET + DELETE over HTTP/1.1 keep-alive.
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        buf = bytearray()
        try:
            sock.sendall(_signed_http11_request_bytes(
                "PUT", endpoint, followup_path, credentials, followup_payload,
                extra_headers={"Connection": "keep-alive"},
            ))
            followup_status, _, _, _ = _read_http11_final_response(sock, buf)
            require(
                followup_status == 200,
                f"Bug #20: follow-up non-empty PUT returned HTTP {followup_status} (expected 200)",
            )
            sock.sendall(_signed_http11_request_bytes(
                "GET", endpoint, followup_path, credentials, b"",
                extra_headers={"Connection": "keep-alive"},
            ))
            get_status, _, get_body, _ = _read_http11_final_response(sock, buf)
            require(get_status == 200, f"Bug #20: follow-up GET returned HTTP {get_status}")
            require(
                hashlib.sha256(get_body).hexdigest() == expected_sha256,
                "Bug #20: follow-up non-empty object SHA-256 mismatch",
            )
        finally:
            for cleanup_path in (empty_path, followup_path):
                try:
                    with socket.create_connection((host, port), timeout=timeout) as cleanup_sock:
                        cleanup_sock.settimeout(timeout)
                        cleanup_sock.sendall(_signed_http11_request_bytes(
                            "DELETE", endpoint, cleanup_path, credentials, b"",
                            extra_headers={"Connection": "close"},
                        ))
                        _read_http11_final_response(cleanup_sock)
                except OSError:
                    pass

    return {
        "zeroByteStatus": zero_status,
        "zeroByteConnection": connection_header,
        "zeroByteInterimStatuses": zero_interim,
        "followupStatus": followup_status,
        "followupSha256": expected_sha256,
    }


def probe_boto3_zero_byte_expect_continue_keepalive(
    endpoint: str,
    credentials: Credentials,
    bucket: str,
    *,
    empty_key: str = "regression/expect-100-boto3-zero.bin",
    followup_key: str = "regression/expect-100-boto3-nonempty.bin",
    followup_payload: bytes = b"boto3 non-empty follow-up payload after 0-byte expect-100-continue",
    timeout: float = 5.0,
) -> dict[str, object]:
    """Bug #20 shared HTTP/1.1 keep-alive boto3 client probe (max_pool_connections=1).

    Forces Expect: 100-continue on a 0-byte PutObject (Content-Length: 0) and
    immediately issues a non-empty PutObject on the same pooled HTTP/1.1 client,
    failing cleanly on keep-alive poisoning or ReadTimeoutError.
    """
    expected_sha256 = hashlib.sha256(followup_payload).hexdigest()
    client = boto3.client(
        "s3",
        endpoint_url=endpoint,
        region_name="us-east-1",
        aws_access_key_id=credentials.access_key,
        aws_secret_access_key=credentials.secret_key,
        config=Config(
            signature_version="s3v4",
            s3={"addressing_style": "path"},
            retries={"total_max_attempts": 1},
            max_pool_connections=1,
            connect_timeout=timeout,
            read_timeout=timeout,
            proxies={},
        ),
    )

    def inject_expect_header(request, **_kwargs):
        content_length = request.headers.get("Content-Length")
        if content_length is not None:
            is_zero = str(content_length).strip() == "0"
        elif request.body is None:
            is_zero = True
        elif isinstance(request.body, (bytes, bytearray)):
            is_zero = len(request.body) == 0
        elif hasattr(request.body, "getbuffer"):
            is_zero = request.body.getbuffer().nbytes == 0
        else:
            is_zero = False
        if is_zero:
            request.headers["Expect"] = "100-continue"

    client.meta.events.register("before-send.s3.PutObject", inject_expect_header)
    try:
        with closing(client) as s3:
            try:
                zero_reply = s3.put_object(Bucket=bucket, Key=empty_key, Body=b"")
                followup_reply = s3.put_object(Bucket=bucket, Key=followup_key, Body=followup_payload)
                empty_body = s3.get_object(Bucket=bucket, Key=empty_key)["Body"]
                try:
                    require(empty_body.read() == b"", "Bug #20: 0-byte object did not read back empty")
                finally:
                    empty_body.close()
                nonempty_body = s3.get_object(Bucket=bucket, Key=followup_key)["Body"]
                try:
                    require(
                        hashlib.sha256(nonempty_body.read()).hexdigest() == expected_sha256,
                        "Bug #20: boto3 follow-up non-empty object SHA-256 mismatch",
                    )
                finally:
                    nonempty_body.close()
            except (ReadTimeoutError, EndpointConnectionError, http.client.HTTPException, OSError) as error:
                raise AssertionError(
                    f"Bug #20: HTTP/1.1 keep-alive poisoning or read timeout after 0-byte "
                    f"Expect: 100-continue PutObject: {error}"
                ) from error
            finally:
                for key in (empty_key, followup_key):
                    try:
                        s3.delete_object(Bucket=bucket, Key=key)
                    except Exception:
                        pass
    finally:
        client.meta.events.unregister("before-send.s3.PutObject", inject_expect_header)

    zero_meta = zero_reply.get("ResponseMetadata", {})
    followup_meta = followup_reply.get("ResponseMetadata", {})
    zero_conn = zero_meta.get("HTTPHeaders", {}).get("connection", "")
    return {
        "zeroByteHttpStatus": zero_meta.get("HTTPStatusCode"),
        "zeroByteConnection": zero_conn,
        "followupHttpStatus": followup_meta.get("HTTPStatusCode"),
        "followupSha256": expected_sha256,
    }


def verify_zero_byte_expect_continue_keepalive(
    cluster,
    node: int,
    *,
    bucket: str = BUCKET,
    prefix: str = "regression/expect-100",
    timeout: float = 5.0,
    label: str = "http11-expect-100-continue",
) -> dict[str, object]:
    """Bug #20 gate check combining wire-level Connection: close verification and shared
    boto3 HTTP/1.1 keep-alive client verification."""
    endpoint = cluster.endpoint(node)
    wire = probe_http11_zero_byte_expect_continue(
        endpoint,
        cluster.credentials,
        bucket,
        empty_key=f"{prefix}/wire-zero.bin",
        followup_key=f"{prefix}/wire-nonempty.bin",
        timeout=timeout,
    )
    boto_result = probe_boto3_zero_byte_expect_continue_keepalive(
        endpoint,
        cluster.credentials,
        bucket,
        empty_key=f"{prefix}/boto3-zero.bin",
        followup_key=f"{prefix}/boto3-nonempty.bin",
        timeout=timeout,
    )
    evidence = {
        "node": node,
        "bucket": bucket,
        "wire": wire,
        "boto3": boto_result,
    }
    write_json(cluster.evidence / f"{label}.json", evidence)
    return evidence


def pool_leader_nodes(allocations: Sequence[tuple[int, PoolSpec]]) -> tuple[int, ...]:
    """Return the pool leader node (pool_first_endpoint_is_local == true) for each pool."""
    return tuple(start for start, _ in allocations)


def audit_movement_gate_starvation_logs(
    logs_by_node: Mapping[int, str],
    *,
    leader_nodes: Collection[int] = (),
) -> dict[str, object]:
    """Bug #21 log audit: detect data_movement_operation_gate writer starvation
    (usage_persist_task_timed_out, ScannerActivity RPC timeouts, and DeleteBucket
    503/ServiceUnavailable lock-starvation stalls)."""
    leaders = frozenset(leader_nodes)
    findings: list[dict[str, object]] = []
    for node in sorted(logs_by_node):
        text = logs_by_node[node] or ""
        for line in text.splitlines():
            match = MOVEMENT_GATE_STARVATION_RE.search(line)
            if match is not None:
                findings.append({
                    "node": node,
                    "isLeader": node in leaders,
                    "token": match.group(0),
                    "line": line.strip()[:300],
                })
    return {
        "clean": len(findings) == 0,
        "checkedNodes": sorted(logs_by_node),
        "leaderNodes": sorted(leaders),
        "findings": findings,
    }


def verify_delete_bucket_under_concurrent_scanner_activity(
    cluster,
    active_nodes: Sequence[int],
    *,
    leader_nodes: Sequence[int] | None = None,
    bucket_prefix: str = "regression-bug21-delete",
    iterations: int = 3,
    concurrency: int = 2,
    max_delete_bucket_seconds: float = DEFAULT_DELETE_BUCKET_MAX_SECONDS,
    scanner_poll_interval: float = 0.25,
    label: str = "movement-gate-delete-bucket-latency",
    logs_provider: Callable[[Sequence[int]], Mapping[int, str]] | None = None,
    scanner_probe: Callable[[int], Mapping[str, object]] | None = None,
) -> dict[str, object]:
    """Bug #21 regression gate: verify bounded DeleteBucket latency and zero
    data_movement_operation_gate lock-starvation symptoms under concurrent
    scanner/data-usage and delete activity on pool leader nodes.

    Guards rustfs/rustfs commit 4791d5cbe (non-blocking try_refresh_pool_status_meta()
    in the 30s decommission watchdog on pool_first_endpoint_is_local nodes) by asserting:
      1. DeleteBucket completes within max_delete_bucket_seconds with HTTP 204 and
         never returns HTTP 503 ServiceUnavailable or times out during usage cleanup.
      2. Concurrent /datausageinfo scanner polling succeeds without stalls or errors.
      3. Node logs across all active nodes contain zero usage_persist_task_timed_out,
         ScannerActivity timeout, or DeleteBucket/movement-gate starvation markers.
    """
    nodes = tuple(active_nodes)
    require(len(nodes) >= 1, f"{label}: active_nodes must not be empty")
    leaders = tuple(leader_nodes) if leader_nodes is not None else (nodes[0],)
    require(
        len(leaders) >= 1 and all(node in nodes for node in leaders),
        f"{label}: leader_nodes {leaders!r} must be a non-empty subset of active_nodes {nodes!r}",
    )
    require(iterations >= 1, f"{label}: iterations must be >= 1, got {iterations}")
    require(concurrency >= 1, f"{label}: concurrency must be >= 1, got {concurrency}")
    require(
        max_delete_bucket_seconds > 0,
        f"{label}: max_delete_bucket_seconds must be > 0, got {max_delete_bucket_seconds}",
    )
    require(
        scanner_poll_interval > 0,
        f"{label}: scanner_poll_interval must be > 0, got {scanner_poll_interval}",
    )

    stop_scanner = threading.Event()
    scanner_started = threading.Event()
    scanner_lock = threading.Lock()
    scanner_polls: list[dict[str, object]] = []
    scanner_errors: list[dict[str, object]] = []

    def _run_scanner_probe(node: int) -> None:
        try:
            snapshot = (
                scanner_probe(node)
                if scanner_probe is not None
                else cluster.admin_ok(node, "GET", "/datausageinfo")
            )
            progress = extract_scanner_progress(snapshot) if isinstance(snapshot, Mapping) else {}
            with scanner_lock:
                scanner_polls.append({"node": node, "progress": progress})
        except Exception as error:
            with scanner_lock:
                scanner_errors.append({
                    "node": node,
                    "errorType": type(error).__name__,
                    "error": str(error),
                })

    def _scanner_loop() -> None:
        poll_idx = 0
        try:
            _run_scanner_probe(leaders[0])
            poll_idx += 1
        finally:
            scanner_started.set()
        while not stop_scanner.wait(scanner_poll_interval):
            _run_scanner_probe(leaders[poll_idx % len(leaders)])
            poll_idx += 1

    def _exercise_delete_bucket(iteration: int) -> dict[str, object]:
        node = leaders[iteration % len(leaders)]
        bucket = f"{bucket_prefix}-{iteration}"
        key = f"usage-probe/obj-{iteration:02d}.bin"
        payload = hashlib.shake_128(f"bug21-{bucket}-{key}".encode()).digest(8192)
        attempt: dict[str, object] = {
            "iteration": iteration,
            "node": node,
            "bucket": bucket,
            "phase": "setup",
            "elapsedSeconds": None,
            "maxAllowedSeconds": max_delete_bucket_seconds,
            "httpStatus": None,
            "errorCode": None,
            "error": None,
            "deleted": False,
            "stalled": False,
        }
        with cluster.s3(node) as s3:
            try:
                s3.create_bucket(Bucket=bucket)
                s3.put_object(Bucket=bucket, Key=key, Body=payload)
                s3.delete_object(Bucket=bucket, Key=key)
            except ClientError as error:
                err = error.response.get("Error", {})
                http_status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
                code = str(err.get("Code", "ClientError"))
                message = str(err.get("Message", ""))
                attempt["httpStatus"] = http_status
                attempt["errorCode"] = code
                attempt["error"] = f"{code}: {message}" if message else code
                if http_status == 503 or code.lower() == "serviceunavailable":
                    attempt["stalled"] = True
                return attempt
            except (ReadTimeoutError, EndpointConnectionError, TimeoutError, http.client.HTTPException, OSError) as error:
                attempt["errorCode"] = type(error).__name__
                attempt["error"] = str(error)
                attempt["stalled"] = True
                return attempt

            attempt["phase"] = "delete_bucket"
            started = time.monotonic()
            try:
                s3.delete_bucket(Bucket=bucket)
                elapsed = time.monotonic() - started
                attempt["elapsedSeconds"] = round(elapsed, 6)
                attempt["httpStatus"] = 204
                attempt["deleted"] = True
                if elapsed > max_delete_bucket_seconds:
                    attempt["stalled"] = True
                    attempt["errorCode"] = "DeleteBucketLatencyExceeded"
                    attempt["error"] = (
                        f"node{node} DeleteBucket({bucket!r}) took {elapsed:.3f}s, "
                        f"exceeding bound {max_delete_bucket_seconds:.3f}s"
                    )
            except ClientError as error:
                elapsed = time.monotonic() - started
                err = error.response.get("Error", {})
                http_status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
                code = str(err.get("Code", "ClientError"))
                message = str(err.get("Message", ""))
                attempt["elapsedSeconds"] = round(elapsed, 6)
                attempt["httpStatus"] = http_status
                attempt["errorCode"] = code
                attempt["error"] = f"{code}: {message}" if message else code
                if http_status == 503 or code.lower() == "serviceunavailable":
                    attempt["stalled"] = True
            except (ReadTimeoutError, EndpointConnectionError, TimeoutError, http.client.HTTPException, OSError) as error:
                elapsed = time.monotonic() - started
                attempt["elapsedSeconds"] = round(elapsed, 6)
                attempt["errorCode"] = type(error).__name__
                attempt["error"] = str(error)
                attempt["stalled"] = True

            if attempt["deleted"]:
                attempt["phase"] = "head_bucket"
                try:
                    s3.head_bucket(Bucket=bucket)
                except ClientError as error:
                    status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
                    if status == 404:
                        attempt["phase"] = "complete"
                    else:
                        attempt["deleted"] = False
                        attempt["httpStatus"] = status
                        attempt["errorCode"] = "UnexpectedHeadBucketStatus"
                        attempt["error"] = (
                            f"node{node} HEAD deleted bucket {bucket!r} returned HTTP {status} instead of 404"
                        )
                except (ReadTimeoutError, EndpointConnectionError, TimeoutError, http.client.HTTPException, OSError) as error:
                    attempt["deleted"] = False
                    attempt["errorCode"] = type(error).__name__
                    attempt["error"] = str(error)
                    attempt["stalled"] = True
                else:
                    attempt["deleted"] = False
                    attempt["errorCode"] = "BucketStillExists"
                    attempt["error"] = f"node{node} deleted bucket {bucket!r} still existed after DeleteBucket"
        return attempt

    worker_count = min(concurrency, iterations)
    scanner_thread = threading.Thread(target=_scanner_loop, name=f"{label}-scanner", daemon=True)
    scanner_thread.start()
    attempts: list[dict[str, object]] = []
    try:
        scanner_started.wait(timeout=max(5.0, max_delete_bucket_seconds))
        with ThreadPoolExecutor(max_workers=worker_count) as pool:
            futures = [pool.submit(_exercise_delete_bucket, idx) for idx in range(iterations)]
            attempts = [future.result() for future in futures]
    finally:
        stop_scanner.set()
        scanner_thread.join(timeout=5.0)

    attempts.sort(key=lambda row: int(row["iteration"]))
    logs = logs_provider(nodes) if logs_provider is not None else cluster.node_logs(nodes)
    log_audit = audit_movement_gate_starvation_logs(logs, leader_nodes=leaders)
    elapsed_values = [
        float(row["elapsedSeconds"])
        for row in attempts
        if isinstance(row["elapsedSeconds"], (int, float))
    ]
    with scanner_lock:
        polls_snapshot = list(scanner_polls)
        errors_snapshot = list(scanner_errors)

    evidence = {
        "nodes": list(nodes),
        "leaderNodes": list(leaders),
        "bucketPrefix": bucket_prefix,
        "iterations": iterations,
        "concurrency": worker_count,
        "maxDeleteBucketSeconds": max_delete_bucket_seconds,
        "maxObservedDeleteBucketSeconds": max(elapsed_values) if elapsed_values else None,
        "deleteAttempts": attempts,
        "scannerPollCount": len(polls_snapshot),
        "scannerPolls": polls_snapshot,
        "scannerErrors": errors_snapshot,
        "logAudit": log_audit,
    }
    write_json(cluster.evidence / f"{label}.json", evidence)

    service_unavailable = [
        row for row in attempts
        if row["httpStatus"] == 503
        or (isinstance(row["errorCode"], str) and row["errorCode"].lower() == "serviceunavailable")
    ]
    require(
        not service_unavailable,
        f"{label}: DeleteBucket returned HTTP 503 ServiceUnavailable under concurrent scanner/delete activity "
        f"(Bug #21 movement-gate lock starvation): {service_unavailable}",
    )
    timeouts = [
        row for row in attempts
        if row["stalled"] and not row["deleted"] and row not in service_unavailable
    ]
    require(
        not timeouts,
        f"{label}: DeleteBucket timed out under concurrent scanner/delete activity "
        f"(Bug #21 movement-gate lock starvation): {timeouts}",
    )
    latency_stalls = [row for row in attempts if row["stalled"] and row["deleted"]]
    require(
        not latency_stalls,
        f"{label}: DeleteBucket latency exceeded {max_delete_bucket_seconds:.3f}s bound under concurrent "
        f"scanner/delete activity (Bug #21 movement-gate lock starvation): {latency_stalls}",
    )
    other_errors = [row for row in attempts if not row["deleted"] or row["error"] is not None]
    require(
        not other_errors,
        f"{label}: DeleteBucket verification failed: {other_errors}",
    )
    require(
        not errors_snapshot,
        f"{label}: concurrent scanner/datausageinfo activity failed (Bug #21): {errors_snapshot}",
    )
    require(
        log_audit["clean"],
        f"{label}: detected Bug #21 movement-gate lock-starvation markers in node logs: "
        f"{log_audit['findings']}",
    )
    return evidence


def audit_delete_recovery_bug22_logs(logs_by_node: Mapping[int, str]) -> dict[str, object]:
    """Bug #22 (A/B/C/D) and Bug #15/#18 node log audit for delete-recovery runtime regressions."""
    findings: list[dict[str, object]] = []
    for node in sorted(logs_by_node):
        text = logs_by_node[node] or ""
        for line in text.splitlines():
            matched_categories: set[str] = set()
            for category, pattern in DELETE_RECOVERY_BUG22_PATTERNS:
                match = pattern.search(line)
                if match is not None and category not in matched_categories:
                    matched_categories.add(category)
                    findings.append({
                        "node": node,
                        "category": category,
                        "token": match.group(0),
                        "line": line.strip()[:300],
                    })
            legacy_match = DELETE_RECOVERY_FAULT_RE.search(line)
            if legacy_match is not None and "15-18-delete-recovery-fault" not in matched_categories:
                findings.append({
                    "node": node,
                    "category": "15-18-delete-recovery-fault",
                    "token": legacy_match.group(0),
                    "line": line.strip()[:300],
                })
    return {
        "clean": len(findings) == 0,
        "checkedNodes": sorted(logs_by_node),
        "categories": sorted({str(row["category"]) for row in findings}),
        "findings": findings,
    }


def _require_non_negative_int(value: object, field: str) -> int:
    require(
        isinstance(value, int) and not isinstance(value, bool) and value >= 0,
        f"delete_recovery_status field {field!r} must be a non-negative integer, got {value!r}",
    )
    return int(value)


def _find_delete_recovery_section(payload: Mapping[str, object]) -> Mapping[str, object] | None:
    nested_keys = ("delete_recovery_status", "deleteRecoveryStatus", "delete_recovery", "deleteRecovery")
    containers: list[Mapping[str, object]] = [payload]
    for envelope in ("metrics", "scanner", "healOperations", "heal_operations", "info", "background"):
        candidate = payload.get(envelope)
        if isinstance(candidate, Mapping):
            containers.append(candidate)
    for container in containers:
        for key in nested_keys:
            section = container.get(key)
            if isinstance(section, Mapping):
                return section
    has_pending = any(marker in payload for marker in ("pending_keys", "pendingKeys"))
    has_failed = any(marker in payload for marker in ("failed", "failed_count", "failedCount"))
    if has_pending and has_failed:
        return payload
    return None


def extract_delete_recovery_status(snapshot: Mapping[str, object]) -> dict[str, object]:
    """Normalize delete_recovery_status counters from top-level or nested Admin JSON snapshots."""
    require(isinstance(snapshot, Mapping), "delete_recovery_status snapshot must be a JSON object")
    section = _find_delete_recovery_section(snapshot)
    require(
        isinstance(section, Mapping),
        f"snapshot does not contain a delete_recovery_status section: {sorted(snapshot.keys())!r}",
    )

    def _first_present(aliases: tuple[str, ...]) -> tuple[bool, object]:
        for alias in aliases:
            if alias in section:
                return True, section[alias]
        return False, None

    has_pending, raw_pending = _first_present(("pending_keys", "pendingKeys"))
    require(has_pending, f"delete_recovery_status missing 'pending_keys' field: {sorted(section.keys())!r}")
    has_failed, raw_failed = _first_present(("failed", "failed_count", "failedCount"))
    require(has_failed, f"delete_recovery_status missing 'failed' field: {sorted(section.keys())!r}")

    normalized: dict[str, object] = {
        "pending_keys": _require_non_negative_int(raw_pending, "pending_keys"),
        "failed": _require_non_negative_int(raw_failed, "failed"),
    }
    optional_fields: tuple[tuple[str, tuple[str, ...]], ...] = (
        ("waiting_quorum", ("waiting_quorum", "waitingQuorum", "missing_quorum", "missingQuorum")),
        ("active", ("active", "active_keys", "activeKeys", "in_flight", "inFlight")),
        ("completed", ("completed", "recovered", "settled", "succeeded")),
        (
            "dropped_stale_bucket",
            ("dropped_stale_bucket", "droppedStaleBucket", "dropped_bucket_not_found", "dropped"),
        ),
        ("blocked", ("blocked", "blocked_keys", "blockedKeys")),
    )
    for canonical, aliases in optional_fields:
        present, raw_value = _first_present(aliases)
        normalized[canonical] = (
            _require_non_negative_int(raw_value, canonical)
            if present and raw_value is not None
            else None
        )
    return normalized


def probe_delete_recovery_status(
    cluster,
    node: int,
    *,
    status_probe: Callable[[int], Mapping[str, object]] | None = None,
    allow_unsupported: bool = False,
) -> dict[str, object] | None:
    """Query a node's delete_recovery_status via status_probe or Admin endpoints.

    When allow_unsupported=True and status_probe is None, returns None if at least one
    Admin endpoint responds HTTP 200 with a JSON object that omits delete_recovery_status
    (e.g. RustFS #9942 where delete_recovery_status is internal rather than an HTTP field).
    Always fails loudly if all Admin endpoints return HTTP errors (e.g. 503/500/401/403).
    """
    if status_probe is not None:
        return extract_delete_recovery_status(status_probe(node))

    admin_fn = getattr(cluster, "admin", None)
    if callable(admin_fn):
        attempts: list[dict[str, object]] = []
        healthy_without_section = False
        for method, path in DELETE_RECOVERY_STATUS_ENDPOINTS:
            code, document = admin_fn(node, method, path)
            if code == 200 and isinstance(document, Mapping):
                if _find_delete_recovery_section(document) is not None:
                    return extract_delete_recovery_status(document)
                healthy_without_section = True
            attempts.append({
                "method": method,
                "path": path,
                "httpStatus": code,
                "detail": (
                    "missing delete_recovery_status section"
                    if code == 200 and isinstance(document, Mapping)
                    else str(document)[:160]
                ),
            })
        if allow_unsupported and healthy_without_section:
            return None
        raise AssertionError(
            f"node{node}: unable to retrieve delete_recovery_status from admin endpoints: {attempts}"
        )

    return extract_delete_recovery_status(cluster.admin_ok(node, "POST", "/background-heal/status"))


def _assert_delete_recovery_settlement(report: Mapping[str, object], label: str) -> None:
    if report.get("statusAvailable") is False:
        return
    pending_leaks = report.get("pendingLeaks") or []
    quorum_stalls = report.get("quorumStalls") or []
    failed_leaks = report.get("failedLeaks") or []
    stability_regressions = report.get("stabilityRegressions") or []
    timeout_seconds = report.get("timeoutSeconds")

    require(
        not quorum_stalls,
        f"{label}: MissingQuorum delete-recovery waiters stalled after returning peer online "
        f"(Bug #22B): {quorum_stalls}",
    )
    require(
        not pending_leaks,
        f"{label}: delete_recovery_status.pending_keys failed to drain to 0 within {timeout_seconds}s "
        f"(Bug #22A/Bug #22B pending_keys leak): {pending_leaks}",
    )
    require(
        not failed_leaks,
        f"{label}: delete_recovery_status.failed incremented during/after bucket deletion or partition recovery "
        f"(Bug #22A BucketNotFound spin / Bug #22D AdoptCommit loop): {failed_leaks}",
    )
    require(
        not stability_regressions,
        f"{label}: delete_recovery_status regressed after settlement during stability re-check "
        f"(Bug #22A stale bucket spin): {stability_regressions}",
    )


def verify_delete_recovery_settled(
    cluster,
    nodes: Sequence[int],
    *,
    baseline: Mapping[int, Mapping[str, object]] | None = None,
    restarted_nodes: Collection[int] = (),
    timeout: float = DEFAULT_DELETE_RECOVERY_SETTLE_SECONDS,
    poll_interval: float = 0.25,
    stability_checks: int = 1,
    label: str = "delete-recovery-settled",
    status_probe: Callable[[int], Mapping[str, object]] | None = None,
    require_status_endpoint: bool = True,
    write_evidence: bool = True,
    raise_on_failure: bool = True,
) -> dict[str, object]:
    """Verify delete_recovery_status converges cleanly across all nodes (Bug #22A, #22B, #22D).

    Asserts:
      1. Every node drains pending_keys to 0 (and waiting_quorum to 0 when reported) within timeout.
      2. No node increments failed above its effective baseline (0 for restarted nodes whose in-memory
         counters reset on restart; baseline.failed for surviving nodes).
      3. Stability re-checks confirm zero post-settlement pending_keys or failed growth.

    When require_status_endpoint=False and status_probe is None, tolerates candidates (such as
    RustFS #9942) whose healthy HTTP 200 Admin endpoints omit delete_recovery_status by waiting
    the stability window and recording statusAvailable=False while still failing on Admin outages.
    """
    node_list = tuple(nodes)
    require(len(node_list) >= 1, f"{label}: nodes must not be empty")
    require(timeout > 0, f"{label}: timeout must be > 0, got {timeout}")
    require(poll_interval > 0, f"{label}: poll_interval must be > 0, got {poll_interval}")
    require(stability_checks >= 0, f"{label}: stability_checks must be >= 0, got {stability_checks}")

    restarted = frozenset(restarted_nodes)
    effective_baseline_failed: dict[int, int] = {}
    baseline_out: dict[str, dict[str, object]] = {}
    for node in node_list:
        if baseline is not None and node in baseline:
            norm = extract_delete_recovery_status(baseline[node])
            baseline_out[str(node)] = norm
            effective_baseline_failed[node] = 0 if node in restarted else int(norm["failed"])
        else:
            effective_baseline_failed[node] = 0

    allow_unsupported = (status_probe is None) and (not require_status_endpoint) and (baseline is None)
    started = time.monotonic()
    deadline = started + timeout
    poll_count = 0
    latest: dict[int, dict[str, object]] = {}
    settled = False

    while True:
        poll_count += 1
        probed = {
            node: probe_delete_recovery_status(
                cluster,
                node,
                status_probe=status_probe,
                allow_unsupported=allow_unsupported and poll_count == 1,
            )
            for node in node_list
        }
        if any(value is None for value in probed.values()):
            require(
                all(value is None for value in probed.values()),
                f"{label}: inconsistent delete_recovery_status availability across nodes: {probed}",
            )
            for _ in range(stability_checks):
                time.sleep(poll_interval)
            report: dict[str, object] = {
                "nodes": list(node_list),
                "restartedNodes": sorted(restarted),
                "statusAvailable": False,
                "statusNote": "HTTP delete_recovery_status telemetry not exposed by candidate admin endpoints",
                "settled": None,
                "elapsedSeconds": round(time.monotonic() - started, 6),
                "timeoutSeconds": timeout,
                "pollCount": poll_count,
                "baseline": baseline_out,
                "effectiveBaselineFailed": {},
                "after": {},
                "stabilitySamples": [],
                "quorumStalls": [],
                "pendingLeaks": [],
                "failedLeaks": [],
                "stabilityRegressions": [],
            }
            if write_evidence and hasattr(cluster, "evidence"):
                write_json(cluster.evidence / f"{label}.json", report)
            return report

        latest = {node: value for node, value in probed.items() if value is not None}
        all_drained = all(
            int(latest[node]["pending_keys"]) == 0
            and (latest[node]["waiting_quorum"] is None or int(latest[node]["waiting_quorum"]) == 0)
            for node in node_list
        )
        if all_drained:
            settled = True
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(poll_interval)

    elapsed = round(time.monotonic() - started, 6)

    stability_samples: list[dict[str, dict[str, object]]] = []
    stability_regressions: list[dict[str, object]] = []
    if settled and stability_checks > 0:
        reference = {node: dict(latest[node]) for node in node_list}
        for check_index in range(stability_checks):
            time.sleep(poll_interval)
            sample = {
                node: probe_delete_recovery_status(cluster, node, status_probe=status_probe)
                for node in node_list
            }
            stability_samples.append({str(node): sample[node] for node in node_list})
            for node in node_list:
                ref = reference[node]
                cur = sample[node]
                if (
                    int(cur["pending_keys"]) != 0
                    or (cur["waiting_quorum"] is not None and int(cur["waiting_quorum"]) != 0)
                    or int(cur["failed"]) > int(ref["failed"])
                ):
                    stability_regressions.append({
                        "checkIndex": check_index,
                        "node": node,
                        "reference": ref,
                        "observed": cur,
                    })
            latest = sample

    quorum_stalls = [
        {
            "node": node,
            "waitingQuorum": int(latest[node]["waiting_quorum"]),
            "pendingKeys": int(latest[node]["pending_keys"]),
        }
        for node in node_list
        if latest[node]["waiting_quorum"] is not None and int(latest[node]["waiting_quorum"]) > 0
    ]
    pending_leaks = [
        {"node": node, "pendingKeys": int(latest[node]["pending_keys"])}
        for node in node_list
        if int(latest[node]["pending_keys"]) > 0
    ]
    failed_leaks = [
        {
            "node": node,
            "baselineFailed": effective_baseline_failed[node],
            "observedFailed": int(latest[node]["failed"]),
            "delta": int(latest[node]["failed"]) - effective_baseline_failed[node],
            "restarted": node in restarted,
        }
        for node in node_list
        if int(latest[node]["failed"]) > effective_baseline_failed[node]
    ]

    report = {
        "nodes": list(node_list),
        "restartedNodes": sorted(restarted),
        "statusAvailable": True,
        "settled": settled and not quorum_stalls and not pending_leaks and not failed_leaks and not stability_regressions,
        "elapsedSeconds": elapsed,
        "timeoutSeconds": timeout,
        "pollCount": poll_count,
        "baseline": baseline_out,
        "effectiveBaselineFailed": {str(node): effective_baseline_failed[node] for node in node_list},
        "after": {str(node): latest[node] for node in node_list},
        "stabilitySamples": stability_samples,
        "quorumStalls": quorum_stalls,
        "pendingLeaks": pending_leaks,
        "failedLeaks": failed_leaks,
        "stabilityRegressions": stability_regressions,
    }
    if write_evidence and hasattr(cluster, "evidence"):
        write_json(cluster.evidence / f"{label}.json", report)
    if raise_on_failure:
        _assert_delete_recovery_settlement(report, label)
    return report


def verify_delete_bucket_preserves_raw_metadata_less_residue(
    cluster,
    node: int,
    bucket: str,
    *,
    residue_injector: Callable[[str], Mapping[str, object]],
    residue_verifier: Callable[[str, Mapping[str, object]], bool],
    cleanup: Callable[[str, Mapping[str, object]], None] | None = None,
    label: str = "bug22c-raw-residue-preservation",
    write_evidence: bool = True,
) -> dict[str, object]:
    """Bug #22C non-destructive contract: ordinary DeleteBucket must reject a bucket containing
    raw metadata-less residue with HTTP 409 BucketNotEmpty and leave the raw residue untouched."""
    require(bool(bucket), f"{label}: bucket name must not be empty")
    with cluster.s3(node) as s3:
        s3.create_bucket(Bucket=bucket)

    residue_info = dict(residue_injector(bucket))
    rejected_status: int | None = None
    rejected_code: str | None = None
    rejected_message: str | None = None
    bucket_deleted_destructively = False
    residue_preserved = False
    cleaned_up = False
    cleanup_delete_error: str | None = None

    with cluster.s3(node) as s3:
        try:
            s3.delete_bucket(Bucket=bucket)
            bucket_deleted_destructively = True
        except ClientError as error:
            err = error.response.get("Error", {})
            rejected_status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            rejected_code = str(err.get("Code", "ClientError"))
            rejected_message = str(err.get("Message", ""))

    residue_preserved = bool(residue_verifier(bucket, residue_info))

    if cleanup is not None and not bucket_deleted_destructively:
        cleanup(bucket, residue_info)
        with cluster.s3(node) as s3:
            try:
                s3.delete_bucket(Bucket=bucket)
                cleaned_up = True
            except ClientError as error:
                err = error.response.get("Error", {})
                cleanup_delete_error = f"{err.get('Code', 'ClientError')}: {err.get('Message', '')}"
            if cleaned_up:
                try:
                    s3.head_bucket(Bucket=bucket)
                except ClientError as error:
                    status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
                    if status != 404:
                        cleaned_up = False
                        cleanup_delete_error = f"HEAD deleted bucket returned HTTP {status} instead of 404"
                else:
                    cleaned_up = False
                    cleanup_delete_error = f"bucket {bucket!r} still existed after post-cleanup DeleteBucket"

    report: dict[str, object] = {
        "node": node,
        "bucket": bucket,
        "residue": residue_info,
        "rejectedHttpStatus": rejected_status,
        "rejectedErrorCode": rejected_code,
        "rejectedMessage": rejected_message,
        "bucketDeletedDestructively": bucket_deleted_destructively,
        "residuePreserved": residue_preserved,
        "cleanedUp": cleaned_up,
        "cleanupDeleteError": cleanup_delete_error,
    }
    if write_evidence and hasattr(cluster, "evidence"):
        write_json(cluster.evidence / f"{label}.json", report)

    require(
        not bucket_deleted_destructively,
        f"{label}: DeleteBucket destructively removed bucket {bucket!r} containing raw metadata-less residue "
        f"(Bug #22C non-destructive contract violation)",
    )
    require(
        rejected_status == 409 and rejected_code == "BucketNotEmpty",
        f"{label}: expected HTTP 409 BucketNotEmpty on raw metadata-less residue bucket {bucket!r}, "
        f"got HTTP {rejected_status} {rejected_code!r}: {rejected_message!r} (Bug #22C)",
    )
    require(
        residue_preserved,
        f"{label}: DeleteBucket mutated or removed raw metadata-less residue in bucket {bucket!r} "
        f"(Bug #22C non-destructive contract violation): {residue_info}",
    )
    if cleanup is not None:
        require(
            cleaned_up and cleanup_delete_error is None,
            f"{label}: DeleteBucket failed after removing raw metadata-less residue: {cleanup_delete_error}",
        )
    return report


def verify_burst_overwrite_delete_partition_recovery_cleanup(
    cluster,
    active_nodes: Sequence[int],
    fault_node: int | Sequence[int],
    *,
    storm_bucket: str = "regression-bug22-storm",
    nonempty_bucket: str = "regression-bug22-nonempty",
    raw_residue_bucket: str | None = None,
    object_count: int = 8,
    overwrite_rounds: int = 3,
    concurrency: int = 4,
    max_delete_bucket_seconds: float = DEFAULT_DELETE_BUCKET_MAX_SECONDS,
    max_recovery_settle_seconds: float = DEFAULT_DELETE_RECOVERY_SETTLE_SECONDS,
    poll_interval: float = 0.25,
    stability_checks: int = 1,
    label: str = "bug22-delete-recovery-partition-cleanup",
    status_probe: Callable[[int], Mapping[str, object]] | None = None,
    require_status_endpoint: bool = False,
    logs_provider: Callable[[Sequence[int]], Mapping[int, str]] | None = None,
    raw_residue_injector: Callable[[str], Mapping[str, object]] | None = None,
    raw_residue_verifier: Callable[[str, Mapping[str, object]], bool] | None = None,
    raw_residue_cleanup: Callable[[str, Mapping[str, object]], None] | None = None,
) -> dict[str, object]:
    """Bug #22 (A/B/C/D) live integration & contract gate guarding rustfs/rustfs#9942 (04a97e686).

    Exercises a concurrent burst overwrite+delete storm across a remote-peer partition and heal,
    immediately followed (with zero sleep and no manual heal) by ordinary DeleteBucket:
      - Bug #22A: stale delete_recovery_runtime hints for the deleted storm bucket drop cleanly on
        BucketNotFound instead of leaking pending_keys or spinning failed.
      - Bug #22B: returning partitioned remote peer(s) wake MissingQuorum waiters across sets via
        zero-RPC runtime_state polling within max_recovery_settle_seconds.
      - Bug #22C: immediate ordinary DeleteBucket settles pending delete-recovery residue
        (orphan_directory / stale peer xl.meta) non-destructively (HTTP 204, zero spurious 409
        BucketNotEmpty) while real non-empty buckets and raw metadata-less residue buckets still
        return HTTP 409 BucketNotEmpty and preserve their data untouched.
      - Bug #22D: multi-generation overwrite+delete across partition heal converges via per-copy
        receipt peer selection and clean witness-only null conflict classification with zero
        AdoptCommit OutdatedXLMeta retry loops and zero zombie resurrection.
    """
    nodes = tuple(active_nodes)
    if isinstance(fault_node, int) and not isinstance(fault_node, bool):
        fault_nodes: tuple[int, ...] = (fault_node,)
    else:
        fault_nodes = tuple(fault_node)
    require(
        len(fault_nodes) >= 1 and all(isinstance(n, int) and not isinstance(n, bool) and n in nodes for n in fault_nodes),
        f"{label}: fault_node {fault_node!r} must be a non-empty subset of active_nodes {nodes!r}",
    )
    surviving_nodes = tuple(node for node in nodes if node not in fault_nodes)
    require(len(surviving_nodes) >= 1, f"{label}: need at least one surviving node outside fault_nodes={fault_nodes!r}")
    coordinator = surviving_nodes[0]
    require(storm_bucket != nonempty_bucket, f"{label}: storm_bucket and nonempty_bucket must differ")
    require(object_count >= 2, f"{label}: object_count must be >= 2, got {object_count}")
    require(overwrite_rounds >= 2, f"{label}: overwrite_rounds must be >= 2, got {overwrite_rounds}")
    require(concurrency >= 1, f"{label}: concurrency must be >= 1, got {concurrency}")
    require(max_delete_bucket_seconds > 0, f"{label}: max_delete_bucket_seconds must be > 0")
    require(max_recovery_settle_seconds > 0, f"{label}: max_recovery_settle_seconds must be > 0")
    require(poll_interval > 0, f"{label}: poll_interval must be > 0")
    if raw_residue_bucket is not None:
        require(
            raw_residue_injector is not None and raw_residue_verifier is not None,
            f"{label}: raw_residue_bucket requires both raw_residue_injector and raw_residue_verifier",
        )

    allow_unsupported_status = (status_probe is None) and (not require_status_endpoint)
    raw_baseline_status = {
        node: probe_delete_recovery_status(
            cluster, node, status_probe=status_probe, allow_unsupported=allow_unsupported_status
        )
        for node in nodes
    }
    if any(value is None for value in raw_baseline_status.values()):
        require(
            all(value is None for value in raw_baseline_status.values()),
            f"{label}: inconsistent baseline delete_recovery_status availability across nodes: {raw_baseline_status}",
        )
        baseline_status: dict[int, dict[str, object]] | None = None
    else:
        baseline_status = {node: value for node, value in raw_baseline_status.items() if value is not None}

    keys = tuple(f"storm/obj-{idx:03d}.bin" for idx in range(object_count))
    split = object_count // 2
    during_fault_keys = keys[:split]
    after_rejoin_keys = keys[split:]

    preserved_key = "live/must-survive.bin"
    preserved_body = hashlib.shake_128(f"bug22-preserved-{nonempty_bucket}".encode()).digest(20480)
    preserved_sha256 = hashlib.sha256(preserved_body).hexdigest()
    transient_key = "transient/deleted-during-partition.bin"

    # Seed initial generation-0 corpus on all peers before partition injection.
    with cluster.s3(coordinator) as s3:
        s3.create_bucket(Bucket=storm_bucket)
        for key in keys:
            s3.put_object(
                Bucket=storm_bucket,
                Key=key,
                Body=hashlib.shake_128(f"bug22-{storm_bucket}-{key}-gen0".encode()).digest(12288),
            )
        s3.create_bucket(Bucket=nonempty_bucket)
        s3.put_object(Bucket=nonempty_bucket, Key=preserved_key, Body=preserved_body)
        s3.put_object(
            Bucket=nonempty_bucket,
            Key=transient_key,
            Body=hashlib.shake_128(b"bug22-transient-gen0").digest(8192),
        )

    worker_count = min(concurrency, max(len(keys), 1))

    def _burst_overwrite_key(key: str) -> None:
        with cluster.s3(coordinator) as client:
            for round_idx in range(1, overwrite_rounds + 1):
                body = hashlib.shake_128(
                    f"bug22-{storm_bucket}-{key}-gen{round_idx}".encode()
                ).digest(12288 + round_idx * 4096)
                client.put_object(Bucket=storm_bucket, Key=key, Body=body)

    def _delete_key(bucket_name: str, key: str) -> None:
        with cluster.s3(coordinator) as client:
            client.delete_object(Bucket=bucket_name, Key=key)

    # Inject remote peer partition/outage, run multi-generation overwrite+delete burst,
    # then immediately heal the partition.
    cluster.stop(fault_nodes)
    try:
        with ThreadPoolExecutor(max_workers=worker_count) as pool:
            for future in [pool.submit(_burst_overwrite_key, key) for key in keys]:
                future.result()
            for future in [pool.submit(_delete_key, storm_bucket, key) for key in during_fault_keys]:
                future.result()
        with cluster.s3(coordinator) as s3:
            s3.put_object(
                Bucket=nonempty_bucket,
                Key=transient_key,
                Body=hashlib.shake_128(b"bug22-transient-gen1").digest(16384),
            )
            s3.delete_object(Bucket=nonempty_bucket, Key=transient_key)
    finally:
        cluster.start(fault_nodes)
        cluster.wait_ready(nodes)

    # Immediately delete remaining keys post-rejoin (divergent gen-0 on returning peers vs
    # gen-N on surviving peers -> exercises Bug #22D AdoptCommit + Bug #22C residue settlement).
    with ThreadPoolExecutor(max_workers=min(concurrency, len(after_rejoin_keys))) as pool:
        for future in [pool.submit(_delete_key, storm_bucket, key) for key in after_rejoin_keys]:
            future.result()

    # Immediate ordinary DeleteBucket with ZERO sleep and NO manual heal (Bug #22C).
    storm_delete: dict[str, object] = {
        "bucket": storm_bucket,
        "deleted": False,
        "httpStatus": None,
        "errorCode": None,
        "error": None,
        "elapsedSeconds": None,
        "maxAllowedSeconds": max_delete_bucket_seconds,
        "headBucketStatuses": {},
    }
    delete_started = time.monotonic()
    with cluster.s3(coordinator) as s3:
        try:
            s3.delete_bucket(Bucket=storm_bucket)
            storm_delete["elapsedSeconds"] = round(time.monotonic() - delete_started, 6)
            storm_delete["httpStatus"] = 204
            storm_delete["deleted"] = True
        except ClientError as error:
            storm_delete["elapsedSeconds"] = round(time.monotonic() - delete_started, 6)
            err = error.response.get("Error", {})
            storm_delete["httpStatus"] = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            storm_delete["errorCode"] = str(err.get("Code", "ClientError"))
            storm_delete["error"] = f"{storm_delete['errorCode']}: {err.get('Message', '')}"
        except (ReadTimeoutError, EndpointConnectionError, TimeoutError, http.client.HTTPException, OSError) as error:
            storm_delete["elapsedSeconds"] = round(time.monotonic() - delete_started, 6)
            storm_delete["errorCode"] = type(error).__name__
            storm_delete["error"] = str(error)

    if storm_delete["deleted"]:
        head_statuses: dict[str, object] = {}
        for node in nodes:
            with cluster.s3(node) as s3:
                try:
                    s3.head_bucket(Bucket=storm_bucket)
                    head_statuses[str(node)] = 200
                except ClientError as error:
                    head_statuses[str(node)] = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
                except (ReadTimeoutError, EndpointConnectionError, TimeoutError, http.client.HTTPException, OSError) as error:
                    head_statuses[str(node)] = f"{type(error).__name__}: {error}"
        storm_delete["headBucketStatuses"] = head_statuses
    else:
        # Capture immediate diagnostic telemetry and logs before failing loudly on Bug #22C.
        diag_status: dict[str, object] = {}
        for node in nodes:
            try:
                probed = probe_delete_recovery_status(
                    cluster, node, status_probe=status_probe, allow_unsupported=allow_unsupported_status
                )
                diag_status[str(node)] = probed if probed is not None else {"statusAvailable": False}
            except Exception as exc:
                diag_status[str(node)] = {"error": str(exc)}
        logs = logs_provider(nodes) if logs_provider is not None else cluster.node_logs(nodes)
        log_audit = audit_delete_recovery_bug22_logs(logs)
        evidence = {
            "nodes": list(nodes),
            "coordinator": coordinator,
            "faultNodes": list(fault_nodes),
            "objectCount": object_count,
            "overwriteRounds": overwrite_rounds,
            "stormDelete": storm_delete,
            "diagnosticDeleteRecoveryStatus": diag_status,
            "logAudit": log_audit,
        }
        write_json(cluster.evidence / f"{label}.json", evidence)
        if storm_delete["errorCode"] == "BucketNotEmpty" or storm_delete["httpStatus"] == 409:
            raise AssertionError(
                f"{label}: immediate ordinary DeleteBucket({storm_bucket!r}) after burst overwrite+delete "
                f"storm and partition recovery spuriously returned HTTP {storm_delete['httpStatus']} "
                f"BucketNotEmpty (Bug #22C): {storm_delete['error']}; status={diag_status}"
            )
        raise AssertionError(
            f"{label}: immediate ordinary DeleteBucket({storm_bucket!r}) failed unexpectedly (Bug #22): "
            f"{storm_delete['error']}"
        )

    # Non-destructive contract on real non-empty bucket (Bug #22C): must reject with 409 BucketNotEmpty
    # while preserving the live object intact and keeping transient_key deleted across every peer.
    nonempty_report: dict[str, object] = {
        "bucket": nonempty_bucket,
        "preservedKey": preserved_key,
        "preservedSha256": preserved_sha256,
        "transientKey": transient_key,
        "rejectedHttpStatus": None,
        "rejectedErrorCode": None,
        "rejectedMessage": None,
        "deletedDestructively": False,
        "preservedVerifiedNodes": [],
        "resurrectionFindings": [],
        "cleanedUp": False,
        "cleanupError": None,
    }
    with cluster.s3(coordinator) as s3:
        try:
            s3.delete_bucket(Bucket=nonempty_bucket)
            nonempty_report["deletedDestructively"] = True
        except ClientError as error:
            err = error.response.get("Error", {})
            nonempty_report["rejectedHttpStatus"] = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            nonempty_report["rejectedErrorCode"] = str(err.get("Code", "ClientError"))
            nonempty_report["rejectedMessage"] = str(err.get("Message", ""))

    if not nonempty_report["deletedDestructively"]:
        for node in nodes:
            with cluster.s3(node) as s3:
                try:
                    obj = s3.get_object(Bucket=nonempty_bucket, Key=preserved_key)["Body"]
                    try:
                        actual_sha256 = hashlib.sha256(obj.read()).hexdigest()
                    finally:
                        obj.close()
                    if actual_sha256 == preserved_sha256:
                        nonempty_report["preservedVerifiedNodes"].append(node)
                    else:
                        nonempty_report["resurrectionFindings"].append({
                            "node": node,
                            "key": preserved_key,
                            "reason": f"preserved object SHA-256 mismatch: {actual_sha256} != {preserved_sha256}",
                        })
                except ClientError as error:
                    err = error.response.get("Error", {})
                    nonempty_report["resurrectionFindings"].append({
                        "node": node,
                        "key": preserved_key,
                        "reason": f"GET preserved object failed: {err.get('Code', 'ClientError')}: {err.get('Message', '')}",
                    })
                try:
                    s3.head_object(Bucket=nonempty_bucket, Key=transient_key)
                except ClientError as error:
                    status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
                    if status != 404:
                        nonempty_report["resurrectionFindings"].append({
                            "node": node,
                            "key": transient_key,
                            "reason": f"HEAD deleted transient key returned HTTP {status} instead of 404",
                        })
                else:
                    nonempty_report["resurrectionFindings"].append({
                        "node": node,
                        "key": transient_key,
                        "reason": "resurrected deleted transient key after partition rejoin (Bug #22D)",
                    })
                listed = [item["Key"] for item in s3.list_objects_v2(Bucket=nonempty_bucket).get("Contents", [])]
                if listed != [preserved_key]:
                    nonempty_report["resurrectionFindings"].append({
                        "node": node,
                        "key": transient_key,
                        "reason": f"LIST returned {listed!r} instead of {[preserved_key]!r}",
                    })

        # Now delete the live object and confirm ordinary DeleteBucket succeeds cleanly.
        with cluster.s3(coordinator) as s3:
            s3.delete_object(Bucket=nonempty_bucket, Key=preserved_key)
            try:
                s3.delete_bucket(Bucket=nonempty_bucket)
                nonempty_report["cleanedUp"] = True
            except ClientError as error:
                err = error.response.get("Error", {})
                nonempty_report["cleanupError"] = f"{err.get('Code', 'ClientError')}: {err.get('Message', '')}"
            if nonempty_report["cleanedUp"]:
                try:
                    s3.head_bucket(Bucket=nonempty_bucket)
                except ClientError as error:
                    status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
                    if status != 404:
                        nonempty_report["cleanedUp"] = False
                        nonempty_report["cleanupError"] = f"HEAD deleted nonempty_bucket returned HTTP {status}"
                else:
                    nonempty_report["cleanedUp"] = False
                    nonempty_report["cleanupError"] = f"{nonempty_bucket!r} still existed after DeleteBucket"

    raw_residue_report: dict[str, object] | None = None
    raw_residue_error: AssertionError | None = None
    if raw_residue_bucket is not None:
        try:
            raw_residue_report = verify_delete_bucket_preserves_raw_metadata_less_residue(
                cluster,
                coordinator,
                raw_residue_bucket,
                residue_injector=raw_residue_injector,
                residue_verifier=raw_residue_verifier,
                cleanup=raw_residue_cleanup,
                label=f"{label}-raw-residue",
                write_evidence=False,
            )
        except AssertionError as error:
            raw_residue_error = error
            raw_residue_report = {"bucket": raw_residue_bucket, "error": str(error)}

    recovery_settlement = verify_delete_recovery_settled(
        cluster,
        nodes,
        baseline=baseline_status,
        restarted_nodes=fault_nodes,
        timeout=max_recovery_settle_seconds,
        poll_interval=poll_interval,
        stability_checks=stability_checks,
        label=f"{label}-recovery-status",
        status_probe=status_probe,
        require_status_endpoint=require_status_endpoint or (baseline_status is not None),
        write_evidence=False,
        raise_on_failure=False,
    )
    logs = logs_provider(nodes) if logs_provider is not None else cluster.node_logs(nodes)
    log_audit = audit_delete_recovery_bug22_logs(logs)

    evidence = {
        "nodes": list(nodes),
        "coordinator": coordinator,
        "faultNodes": list(fault_nodes),
        "objectCount": object_count,
        "overwriteRounds": overwrite_rounds,
        "duringFaultKeys": list(during_fault_keys),
        "afterRejoinKeys": list(after_rejoin_keys),
        "stormDelete": storm_delete,
        "nonEmptyBucket": nonempty_report,
        "rawResidueBucket": raw_residue_report,
        "recoverySettlement": recovery_settlement,
        "logAudit": log_audit,
    }
    write_json(cluster.evidence / f"{label}.json", evidence)

    require(
        float(storm_delete["elapsedSeconds"]) <= max_delete_bucket_seconds,
        f"{label}: immediate DeleteBucket({storm_bucket!r}) took {storm_delete['elapsedSeconds']}s, "
        f"exceeding bound {max_delete_bucket_seconds:.3f}s (Bug #22B/Bug #22C/Bug #22D)",
    )
    lingering_storm_nodes = {
        node: status
        for node, status in storm_delete["headBucketStatuses"].items()
        if status != 404
    }
    require(
        not lingering_storm_nodes,
        f"{label}: deleted storm bucket {storm_bucket!r} still existed on node(s) {lingering_storm_nodes} (Bug #22C/Bug #22D)",
    )
    require(
        not nonempty_report["deletedDestructively"],
        f"{label}: DeleteBucket destructively deleted real non-empty bucket {nonempty_bucket!r} "
        f"(Bug #22C non-destructive contract violation)",
    )
    require(
        nonempty_report["rejectedHttpStatus"] == 409 and nonempty_report["rejectedErrorCode"] == "BucketNotEmpty",
        f"{label}: real non-empty bucket {nonempty_bucket!r} returned HTTP {nonempty_report['rejectedHttpStatus']} "
        f"{nonempty_report['rejectedErrorCode']!r} instead of 409 BucketNotEmpty (Bug #22C)",
    )
    require(
        not nonempty_report["resurrectionFindings"]
        and len(nonempty_report["preservedVerifiedNodes"]) == len(nodes),
        f"{label}: non-empty bucket preservation or anti-resurrection check failed (Bug #22C/Bug #22D): "
        f"{nonempty_report['resurrectionFindings']}",
    )
    require(
        nonempty_report["cleanedUp"] and nonempty_report["cleanupError"] is None,
        f"{label}: DeleteBucket({nonempty_bucket!r}) failed after deleting last live object (Bug #22C): "
        f"{nonempty_report['cleanupError']}",
    )
    if raw_residue_error is not None:
        raise raw_residue_error
    _assert_delete_recovery_settlement(recovery_settlement, label)
    require(
        log_audit["clean"],
        f"{label}: detected Bug #22 delete-recovery regression markers in node logs "
        f"({log_audit['categories']}): {log_audit['findings']}",
    )
    return evidence


def _fixture_raw_residue_hooks(
    cluster,
    allocations: Sequence[tuple[int, PoolSpec]],
    profiles: Sequence[PoolSpec],
):
    """Build raw metadata-less residue inject/verify/cleanup hooks on pool 0's first erasure set."""
    disk_roots_fn = getattr(cluster, "disk_roots", None)
    if not callable(disk_roots_fn):
        return None
    roots = disk_roots_fn(allocations[:1])
    if not roots or not roots[0]:
        return None
    stripe_width = profiles[0].stripe_width
    drive_roots = [
        drive_root
        for _, drive_root in roots[0][:stripe_width]
        if isinstance(drive_root, Path) and drive_root.is_dir()
    ]
    if not drive_roots:
        return None

    raw_payload = b"bug22c-raw-metadata-less-residue-must-remain-untouched"
    raw_sha256 = hashlib.sha256(raw_payload).hexdigest()

    def inject(bucket_name: str) -> dict[str, object]:
        paths: list[str] = []
        for drive_root in drive_roots:
            residue_dir = drive_root / bucket_name / "raw-residue-untracked"
            residue_dir.mkdir(parents=True, exist_ok=True)
            residue_file = residue_dir / "orphan.bin"
            residue_file.write_bytes(raw_payload)
            paths.append(str(residue_file))
        return {"paths": paths, "sha256": raw_sha256}

    def verify(_bucket_name: str, info: Mapping[str, object]) -> bool:
        paths = info.get("paths")
        if not isinstance(paths, list) or not paths:
            return False
        for raw_path in paths:
            target = Path(str(raw_path))
            if not target.is_file():
                return False
            if hashlib.sha256(target.read_bytes()).hexdigest() != info["sha256"]:
                return False
        return True

    def cleanup(_bucket_name: str, info: Mapping[str, object]) -> None:
        paths = info.get("paths")
        if not isinstance(paths, list):
            return
        for raw_path in paths:
            target = Path(str(raw_path))
            if target.exists():
                target.unlink()
            parent = target.parent
            if parent.is_dir():
                try:
                    parent.rmdir()
                except OSError:
                    pass

    return inject, verify, cleanup


def compute_degraded_set_quorums(profile: PoolSpec) -> dict[str, int]:
    """Compute read, write, and delete-recovery quorums for a PoolSpec erasure set (rustfs/rustfs#9991)."""
    stripe_width = profile.stripe_width
    parity_shards = profile.parity
    data_shards = stripe_width - parity_shards
    read_quorum = data_shards
    write_quorum = data_shards + (1 if data_shards == parity_shards else 0)
    return {
        "stripeWidth": stripe_width,
        "dataShards": data_shards,
        "parityShards": parity_shards,
        "readQuorum": read_quorum,
        "writeQuorum": write_quorum,
        "deleteRecoveryQuorum": write_quorum,
    }


def verify_degraded_set_delete_recovery_quorum(
    profile: PoolSpec,
    *,
    online_drives_per_set: int,
    ack_drives: int,
    heal_committed: bool,
    status_snapshot: Mapping[str, object] | None = None,
    label: str = "degraded-set-delete-recovery-quorum",
) -> dict[str, object]:
    """Enforce the rustfs/rustfs#9991 degraded-set heal delete-recovery write-quorum invariant.

    - Below write quorum (ack_drives < W, even when online_drives_per_set >= R): delete-recovery
      must never commit or silently clear pending_keys/waiting_quorum.
    - At or above write quorum (ack_drives >= W): degraded delete-recovery must be allowed to
      commit cleanly across the surviving write-quorum drives.
    """
    quorums = compute_degraded_set_quorums(profile)
    width = quorums["stripeWidth"]
    read_quorum = quorums["readQuorum"]
    write_quorum = quorums["writeQuorum"]
    require(
        0 <= online_drives_per_set <= width,
        f"{label}: online_drives_per_set={online_drives_per_set} outside [0, {width}]",
    )
    require(
        0 <= ack_drives <= online_drives_per_set,
        f"{label}: ack_drives={ack_drives} outside [0, {online_drives_per_set}]",
    )

    if ack_drives < write_quorum:
        require(
            not heal_committed,
            f"{label}: degraded-set delete-recovery falsely committed with {ack_drives} < W={write_quorum} "
            f"(R={read_quorum}, N={width}) drives (rustfs/rustfs#9991 quorum violation)",
        )
        if status_snapshot is not None:
            norm = extract_delete_recovery_status(status_snapshot)
            waiting = norm.get("waiting_quorum") or 0
            pending = int(norm["pending_keys"])
            require(
                pending > 0 or waiting > 0,
                f"{label}: sub-W degraded delete-recovery ({ack_drives} < W={write_quorum}) silently "
                f"cleared pending_keys and waiting_quorum without quorum",
            )
    else:
        require(
            heal_committed,
            f"{label}: degraded-set delete-recovery failed to commit despite {ack_drives} >= W={write_quorum} "
            f"(R={read_quorum}, N={width}) online drives",
        )

    return {
        **quorums,
        "onlineDrivesPerSet": online_drives_per_set,
        "ackDrives": ack_drives,
        "hasReadQuorum": online_drives_per_set >= read_quorum,
        "hasWriteQuorum": ack_drives >= write_quorum,
        "healCommitted": heal_committed,
    }


def probe_degraded_set_delete_recovery_quorum(
    cluster,
    active_nodes: Sequence[int],
    profile: PoolSpec,
    fault_nodes: Sequence[int],
    *,
    bucket: str = "regression-9991-degraded-dr-quorum",
    key: str = "degraded/quorum-target.bin",
    status_probe: Callable[[int], Mapping[str, object]] | None = None,
    require_status_endpoint: bool = True,
    max_recovery_settle_seconds: float = DEFAULT_DELETE_RECOVERY_SETTLE_SECONDS,
    poll_interval: float = 0.05,
    stability_checks: int = 1,
    label: str = "degraded-set-delete-recovery-quorum-probe",
) -> dict[str, object]:
    """Live-cluster probe for degraded-set delete-recovery quorum invariance (rustfs/rustfs#9991)."""
    nodes = tuple(active_nodes)
    faults = tuple(fault_nodes)
    require(len(faults) >= 1 and all(n in nodes for n in faults), f"{label}: invalid fault_nodes={faults!r}")
    surviving = tuple(n for n in nodes if n not in faults)
    require(len(surviving) >= 1, f"{label}: need at least one surviving node")
    coordinator = surviving[0]
    quorums = compute_degraded_set_quorums(profile)
    drives_per_node_per_set = (profile.drives + profile.set_count - 1) // profile.set_count
    online_drives = max(0, quorums["stripeWidth"] - len(faults) * drives_per_node_per_set)
    can_commit_degraded = online_drives >= quorums["writeQuorum"]

    payload_bytes = hashlib.shake_128(f"9991-degraded-{bucket}-{key}".encode()).digest(8192)
    with cluster.s3(coordinator) as s3:
        s3.create_bucket(Bucket=bucket)
        s3.put_object(Bucket=bucket, Key=key, Body=payload_bytes)

    cluster.stop(faults)
    degraded_error: str | None = None
    degraded_delete_accepted = False
    try:
        with cluster.s3(coordinator) as s3:
            try:
                s3.delete_object(Bucket=bucket, Key=key)
                degraded_delete_accepted = True
            except ClientError as exc:
                err = exc.response.get("Error", {})
                degraded_error = f"{err.get('Code', 'ClientError')}: {err.get('Message', '')}"
        degraded_status = {
            node: probe_delete_recovery_status(
                cluster, node, status_probe=status_probe, allow_unsupported=not require_status_endpoint
            )
            for node in surviving
        }
        if not can_commit_degraded:
            for node, snap in degraded_status.items():
                if snap is not None:
                    verify_degraded_set_delete_recovery_quorum(
                        profile,
                        online_drives_per_set=online_drives,
                        ack_drives=online_drives,
                        heal_committed=False,
                        status_snapshot=snap,
                        label=f"{label}-node{node}-sub-w",
                    )
        else:
            require(
                degraded_delete_accepted,
                f"{label}: degraded delete failed unexpectedly despite online={online_drives} >= W={quorums['writeQuorum']}: "
                f"{degraded_error}",
            )
    finally:
        cluster.start(faults)
        cluster.wait_ready(nodes)

    if not degraded_delete_accepted:
        with cluster.s3(coordinator) as s3:
            s3.delete_object(Bucket=bucket, Key=key)

    settlement = verify_delete_recovery_settled(
        cluster,
        nodes,
        restarted_nodes=faults,
        timeout=max_recovery_settle_seconds,
        poll_interval=poll_interval,
        stability_checks=stability_checks,
        label=f"{label}-settled",
        status_probe=status_probe,
        require_status_endpoint=require_status_endpoint,
        write_evidence=False,
    )

    for node in nodes:
        with cluster.s3(node) as s3:
            try:
                s3.head_object(Bucket=bucket, Key=key)
            except ClientError as exc:
                status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
                require(status == 404, f"{label}: node{node} HEAD deleted key returned HTTP {status} instead of 404")
            else:
                raise AssertionError(f"{label}: node{node} resurrected deleted key {key!r} after peer rejoin")

    with cluster.s3(coordinator) as s3:
        s3.delete_bucket(Bucket=bucket)

    report = {
        **quorums,
        "onlineDrivesPerSet": online_drives,
        "canCommitDegraded": can_commit_degraded,
        "degradedDeleteAccepted": degraded_delete_accepted,
        "degradedError": degraded_error,
        "settlement": settlement,
    }
    if hasattr(cluster, "evidence"):
        write_json(cluster.evidence / f"{label}.json", report)
    return report


def verify_post_expand_bulk_delete_lock_windowing(
    cluster,
    active_nodes: Sequence[int],
    pool_count: int,
    *,
    bucket: str = "regression-9991-bulk-delete",
    key_count: int = 128,
    writer_count: int = 4,
    writer_rounds: int = 4,
    label: str = "post-expand-9991-bulk-delete-lock-window",
) -> dict[str, object]:
    """Verify multi-pool bulk-delete proportional 32..96 key lock-windowing and zero HTTP 503 under
    concurrent PutObject writers post-expansion (rustfs/rustfs#9991).
    """
    from scripts.s3_bulk_delete_regressions import (
        MAX_LOCK_WINDOW_KEYS,
        MIN_LOCK_WINDOW_KEYS,
        partition_bulk_delete_lock_windows,
    )

    nodes = tuple(active_nodes)
    require(len(nodes) >= 1, f"{label}: active_nodes must not be empty")
    require(pool_count >= 1, f"{label}: pool_count must be >= 1")
    require(key_count >= MIN_LOCK_WINDOW_KEYS, f"{label}: key_count must be >= {MIN_LOCK_WINDOW_KEYS}")
    coordinator = nodes[-1]

    target_keys = [f"bulk/{idx:04d}.bin" for idx in range(key_count)]
    writer_keys = [f"writers/hot-{idx:02d}.bin" for idx in range(writer_count)]
    seed_payload = hashlib.shake_128(f"9991-bulk-seed-{bucket}".encode()).digest(4096)
    writer_payload = hashlib.shake_128(f"9991-writer-{bucket}".encode()).digest(4096)

    with cluster.s3(coordinator) as s3:
        s3.create_bucket(Bucket=bucket)
        for key in target_keys:
            s3.put_object(Bucket=bucket, Key=key, Body=seed_payload)
        for key in writer_keys:
            s3.put_object(Bucket=bucket, Key=key, Body=writer_payload)

    windows = partition_bulk_delete_lock_windows(
        [{"Key": key} for key in target_keys],
        pool_count=pool_count,
        writer_concurrency=writer_count,
    )
    window_sizes = [len(window) for window in windows]
    require(
        all(MIN_LOCK_WINDOW_KEYS <= size <= MAX_LOCK_WINDOW_KEYS for size in window_sizes),
        f"{label}: lock windows {window_sizes!r} violated [{MIN_LOCK_WINDOW_KEYS}, {MAX_LOCK_WINDOW_KEYS}] bounds",
    )

    http_503_errors: list[dict[str, object]] = []
    writer_failures: list[str] = []
    delete_entry_errors: list[dict[str, object]] = []
    writer_successes = 0
    lock = threading.Lock()
    stop_writers = threading.Event()
    writers_ready = threading.Event()
    active_writers = 0

    def _run_writer(worker_idx: int) -> None:
        nonlocal active_writers, writer_successes
        node = nodes[worker_idx % len(nodes)]
        key = writer_keys[worker_idx % len(writer_keys)]
        with cluster.s3(node) as s3:
            with lock:
                active_writers += 1
                if active_writers >= writer_count:
                    writers_ready.set()
            for round_idx in range(writer_rounds):
                if stop_writers.is_set() and round_idx > 0:
                    break
                try:
                    s3.put_object(Bucket=bucket, Key=key, Body=writer_payload)
                    with lock:
                        writer_successes += 1
                except ClientError as exc:
                    err = exc.response.get("Error", {})
                    status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
                    code = str(err.get("Code", "ClientError"))
                    with lock:
                        if status == 503 or code in {"ServiceUnavailable", "SlowDown"}:
                            http_503_errors.append({"phase": "writer", "node": node, "key": key, "status": status, "code": code})
                        writer_failures.append(f"writer-{worker_idx}(node{node}): HTTP {status} {code}")
                    break

    deleted_count = 0
    with ThreadPoolExecutor(max_workers=writer_count) as pool:
        futures = [pool.submit(_run_writer, idx) for idx in range(writer_count)]
        writers_ready.wait(timeout=2.0)
        with cluster.s3(coordinator) as s3:
            for window_idx, window in enumerate(windows):
                try:
                    resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": window, "Quiet": False})
                except ClientError as exc:
                    err = exc.response.get("Error", {})
                    status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
                    code = str(err.get("Code", "ClientError"))
                    if status == 503 or code in {"ServiceUnavailable", "SlowDown"}:
                        http_503_errors.append({"phase": "delete_objects", "windowIndex": window_idx, "status": status, "code": code})
                    raise AssertionError(
                        f"{label}: DeleteObjects window {window_idx} failed with HTTP {status} {code} (rustfs/rustfs#9991)"
                    ) from exc
                deleted_count += len(resp.get("Deleted", []))
                for entry_err in resp.get("Errors", []):
                    code = str(entry_err.get("Code", ""))
                    if code in {"ServiceUnavailable", "SlowDown"}:
                        http_503_errors.append({"phase": "delete_entry", "windowIndex": window_idx, "key": entry_err.get("Key"), "code": code})
                    delete_entry_errors.append(dict(entry_err))
        stop_writers.set()
        for future in futures:
            future.result()

    require(
        not http_503_errors,
        f"{label}: observed HTTP 503 / ServiceUnavailable under multi-pool bulk-delete + concurrent writers "
        f"(rustfs/rustfs#9991): {http_503_errors}",
    )
    require(not writer_failures, f"{label}: concurrent writer failures: {writer_failures}")
    require(not delete_entry_errors, f"{label}: DeleteObjects entry errors: {delete_entry_errors}")
    require(deleted_count == key_count, f"{label}: deleted {deleted_count} != expected {key_count}")

    with cluster.s3(coordinator) as s3:
        listed = [item["Key"] for item in s3.list_objects_v2(Bucket=bucket).get("Contents", [])]
        remaining_bulk = [key for key in listed if key.startswith("bulk/")]
        require(not remaining_bulk, f"{label}: bulk keys survived lock-windowed delete: {remaining_bulk[:5]}")
        s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": key} for key in writer_keys], "Quiet": False})
        s3.delete_bucket(Bucket=bucket)

    report = {
        "poolCount": pool_count,
        "keyCount": key_count,
        "windowSizes": window_sizes,
        "minWindowSize": min(window_sizes),
        "maxWindowSize": max(window_sizes),
        "deletedCount": deleted_count,
        "writerSuccesses": writer_successes,
        "http503Count": len(http_503_errors),
        "http503Errors": http_503_errors,
        "deleteEntryErrors": delete_entry_errors,
        "writerFailures": writer_failures,
    }
    if hasattr(cluster, "evidence"):
        write_json(cluster.evidence / f"{label}.json", report)
    return report


def run_post_expand_rsi_regressions(
    cluster,
    active_nodes: Sequence[int],
    active_profiles: Sequence[PoolSpec],
    active_allocs: Sequence[tuple[int, PoolSpec]],
    pool_nodes: Sequence[tuple[int, ...]],
    *,
    mode: str,
) -> dict[str, object]:
    """Run live RSI regression checks (Bugs #15-#22) on the expanded cluster before rebalance/drain."""
    results: dict[str, object] = {}

    # Bug #16: for 3+ pool expansions, confirm writes land on every added pool.
    if len(active_profiles) >= 3:
        results["multiPoolPlacement"] = verify_multi_pool_placement(
            cluster,
            active_nodes[-1],
            active_allocs,
            tuple(range(1, len(active_profiles))),
            label="post-expand-multi-pool-placement",
        )

    # Bug #19: post-hot-reload zero 'No lock clients available' log audit across all active nodes.
    if mode.startswith("hot") and len(active_nodes) > 1:
        transition = classify_expansion_transition(active_profiles[:1], active_profiles)
        lock_audit = audit_no_lock_clients_logs(cluster.node_logs(active_nodes), transition=transition)
        write_json(cluster.evidence / "post-expand-lock-clients-audit.json", lock_audit)
        require(
            lock_audit["clean"],
            f"post-expand ({transition}): found 'No lock clients available' in node logs (Bug #19): "
            f"{lock_audit['findings']}",
        )
        results["lockClientsAudit"] = lock_audit

    # Bug #20: wire-level Connection: close + shared boto3 keep-alive 0-byte Expect: 100-continue probe.
    results["expect100Continue"] = verify_zero_byte_expect_continue_keepalive(
        cluster,
        active_nodes[0],
        bucket=BUCKET,
        label="post-expand-http11-expect-100-continue",
    )

    # Bug #21: bounded DeleteBucket latency + zero movement-gate lock-starvation under concurrent scanner polls.
    results["movementGateDeleteBucket"] = verify_delete_bucket_under_concurrent_scanner_activity(
        cluster,
        active_nodes,
        leader_nodes=pool_leader_nodes(active_allocs),
        label="post-expand-bug21-movement-gate",
    )

    # Bugs #15/#18 & #22 (A/B/C/D): partition-fault overwrite+delete recovery & immediate DeleteBucket cleanup.
    # Runs whenever every expanded pool tolerates single-node write loss (write quorum preserved).
    if all(pool.tolerates_single_node_write_loss() for pool in active_profiles):
        fault_nodes = tuple(group[-1] for group in pool_nodes)
        results["bug15_18OverwriteDelete"] = verify_unversioned_overwrite_delete_bucket_cleanup(
            cluster,
            active_nodes,
            fault_node=fault_nodes[-1],
            label="post-expand-bug15-18-overwrite-delete",
        )
        raw_hooks = _fixture_raw_residue_hooks(cluster, active_allocs, active_profiles)
        raw_kwargs: dict[str, object] = {}
        if raw_hooks is not None:
            raw_inject, raw_verify, raw_cleanup = raw_hooks
            raw_kwargs = {
                "raw_residue_bucket": "regression-bug22-raw-residue",
                "raw_residue_injector": raw_inject,
                "raw_residue_verifier": raw_verify,
                "raw_residue_cleanup": raw_cleanup,
            }
        results["bug22DeleteRecovery"] = verify_burst_overwrite_delete_partition_recovery_cleanup(
            cluster,
            active_nodes,
            fault_nodes,
            require_status_endpoint=False,
            label="post-expand-bug22-delete-recovery",
            **raw_kwargs,
        )

    return results


def _invalid_mixed_width_candidate(source_volumes: str, stripe_width: int) -> str:
    mismatched_drives = 2 if stripe_width != 2 else 4
    # Use an RFC 5737 literal IPv4 so config/check hits stripe-width validation immediately without NXDOMAIN DNS retries.
    return f"{source_volumes} http://198.51.100.99:9000/data/rustfs{{1...{mismatched_drives}}}"


def positive_trial(cluster, scenario: ExpansionScenario, mode: str, inspector) -> dict:
    allocations = scenario.pool_allocations()
    pool_nodes = [tuple(range(start, start + pool.nodes)) for start, pool in allocations]
    pool_volumes = [pool.volumes(start) for start, pool in allocations]
    first_pool = scenario.pools[0]
    parity = first_pool.parity if first_pool.parity != default_standard_parity(first_pool.stripe_width) else None

    active_nodes = pool_nodes[0]
    active_profiles: tuple[PoolSpec, ...] = (first_pool,)
    active_allocs: tuple[tuple[int, PoolSpec], ...] = (allocations[0],)
    active_volumes = first_pool.startup() if first_pool.total_drives == 1 else pool_volumes[0]

    cluster.stage(active_nodes, active_volumes, parity=parity)
    cluster.start_new(active_nodes)
    cluster.wait_ready(active_nodes)
    with cluster.s3(1) as s3:
        s3.create_bucket(Bucket=BUCKET)
    corpus = put_fixtures(cluster, 1, "before", 8)
    history = seed_history(cluster, 1)
    verify_objects(cluster, active_nodes, corpus)
    verify_history(cluster, active_nodes, history, "initial")
    geometry(cluster, active_nodes, active_profiles, "initial", active_volumes)
    if first_pool == PoolSpec(2, 2, 2):
        verify_2x2_quorum(cluster, active_nodes, history)
    if first_pool == PoolSpec(3, 2, 3) and len(scenario.pools) == 2:
        cluster.stop(active_nodes[-1:])
        verify_objects(cluster, active_nodes[:-1], corpus)
        corpus.update(put_fixtures(cluster, 1, "one-node-down", 2))
        verify_objects(cluster, active_nodes[:-1], corpus)
        cluster.start(active_nodes[-1:])
        cluster.wait_ready(active_nodes)
    prev_disk, _ = collect_disk_evidence(cluster, active_allocs, corpus, "initial", inspector)
    write_json(
        cluster.evidence / "initial-boot.json",
        cluster.require_boot(active_nodes, active_volumes, active_profiles, parity),
    )

    after_procs = cluster.processes(active_nodes)
    for step_idx in range(1, len(scenario.pools)):
        joining_pool = scenario.pools[step_idx]
        validate_heterogeneous_pool_admission(active_profiles, joining_pool)
        joining = pool_nodes[step_idx]
        next_nodes = active_nodes + joining
        next_profiles = active_profiles + (joining_pool,)
        next_allocs = active_allocs + (allocations[step_idx],)
        target_volumes = " ".join(pool_volumes[:step_idx + 1])
        step_label = f"expand-p{step_idx + 1}"
        before_procs = cluster.processes(active_nodes)

        if mode.startswith("hot"):
            with live_io(
                cluster, active_nodes, "before/00", corpus["before/00"], label=f"{step_label}-hot-traffic"
            ) as traffic:
                if mode == "hot-console":
                    def prepare_console_joiners(
                        _joining=joining,
                        _target=target_volumes,
                        _new_alloc=allocations[step_idx],
                    ):
                        # Direct Console submit from OLD startup.env: NEVER pre-stage active_nodes!
                        cluster.stage(_joining, _target, parity=parity)
                        cluster.start_new(_joining)
                        wait_for(
                            "new pool disk formats before Console preflight",
                            lambda: all(
                                (root / ".rustfs.sys/format.json").is_file()
                                for _, root in cluster.disk_roots((_new_alloc,))[0]
                            ),
                        )

                    result = apply_via_console(
                        cluster.endpoint(1, 9001),
                        cluster.credentials.access_key,
                        cluster.secret,
                        target_volumes,
                        prepare_console_joiners,
                        initial_pools=tuple((p.set_count, p.stripe_width, p.parity) for p in active_profiles),
                        expanded_pools=tuple((p.set_count, p.stripe_width, p.parity) for p in next_profiles),
                        invalid_volumes=_invalid_mixed_width_candidate(active_volumes, first_pool.stripe_width),
                    )
                    traffic["begin"] = result["cutoverStartedMonotonic"]
                    traffic["end"] = result["cutoverFinishedMonotonic"]
                    write_json(cluster.evidence / f"{step_label}-console-apply.json", result)
                    require(
                        result.get("zeroDowntime") is True
                        and result["newGeneration"] > result["previousGeneration"],
                        "Console receipt did not prove a new zero-downtime generation",
                    )
                elif mode == "hot-direct":
                    def prepare_direct(_joining=joining, _target=target_volumes):
                        # Direct API submit from OLD startup.env: NEVER pre-stage active_nodes!
                        cluster.stage(_joining, _target, parity=parity)
                        cluster.start_new(_joining)

                    result = hot_apply(
                        cluster, 1, "expand", target_volumes, prepare_direct, traffic, label=step_label
                    )
                else:
                    def prepare_staged(_joining=joining, _active=active_nodes, _target=target_volumes):
                        cluster.stage(_joining, _target, parity=parity)
                        cluster.stage(_active, _target, parity=parity)
                        cluster.start_new(_joining)

                    result = hot_apply(cluster, 1, "expand", None, prepare_staged, traffic, label=step_label)
            require(
                result.get("previousPoolCount") == step_idx and result.get("newPoolCount") == step_idx + 1,
                f"{step_label}: hot expansion succeeded with an incorrect pool delta: {result}",
            )
            # Immediately after hot_apply / apply_via_console returns success (BEFORE restart!),
            # verify persistent startup config across ALL participating nodes.
            write_json(
                cluster.evidence / f"{step_label}-boot.json",
                cluster.require_boot(next_nodes, target_volumes, next_profiles, parity),
            )
        else:
            cluster.stop(active_nodes)
            cluster.stage(next_nodes, target_volumes, parity=parity)
            cluster.start(active_nodes)
            cluster.start_new(joining)
            with cluster.s3(1) as s3:
                cluster.wait_ready(next_nodes)
                for node in active_nodes:
                    s3.put_object(Bucket=BUCKET, Key=f"live/node{node}", Body=f"node{node} live mutation".encode())
            write_json(
                cluster.evidence / f"{step_label}-boot.json",
                cluster.require_boot(next_nodes, target_volumes, next_profiles, parity),
            )

        cluster.wait_ready(next_nodes)
        after_procs = cluster.processes(next_nodes)
        require(
            all((before_procs[node] == after_procs[node]) == mode.startswith("hot") for node in active_nodes),
            f"{step_label}: observed process identities do not prove {mode} expansion",
        )
        write_json(cluster.evidence / f"{step_label}-processes.json", {"before": before_procs, "after": after_procs})
        corpus.update(live_corpus(active_nodes))
        after_prefix = "after" if step_idx == 1 else f"after/p{step_idx + 1}"
        corpus.update(put_fixtures(cluster, joining[0], after_prefix, 4))
        verify_objects(cluster, next_nodes, corpus)
        verify_history(cluster, next_nodes, history, step_label)
        geometry(cluster, next_nodes, next_profiles, step_label, target_volumes)
        step_disk, _ = collect_disk_evidence(cluster, next_allocs, corpus, step_label, inspector)
        require(step_disk[:step_idx] == prev_disk, f"{step_label}: expansion changed existing pool format or disk IDs")
        probe_new_pool_placement(cluster, joining[0], next_allocs, step_idx, label=f"{step_label}-placement-probe")

        active_nodes = next_nodes
        active_profiles = next_profiles
        active_allocs = next_allocs
        active_volumes = target_volumes
        prev_disk = step_disk

    expanded_disk = prev_disk
    write_json(cluster.evidence / "expanded-boot.json", cluster.config_state(active_nodes))
    expansion_error = None
    try:
        after_rolling = rolling_restart_from_boot(
            cluster, active_nodes, active_profiles, active_allocs, active_volumes,
            parity, after_procs, corpus, history, f"expanded-{len(active_profiles)}-pools",
        )
        restart_from_boot(cluster, active_nodes, active_profiles, active_volumes, parity, after_rolling)
        verify_objects(cluster, active_nodes, corpus)
        verify_history(cluster, active_nodes, history, "expanded-restarted")
        reloaded, _ = collect_disk_evidence(cluster, active_allocs, corpus, "expanded-restarted", inspector)
        require(reloaded == expanded_disk, "Expanded on-disk format changed after restart")
    except AssertionError as error:
        expansion_error = str(error)
        write_json(cluster.evidence / "expanded-restart-failure.json", {"failure": expansion_error})
        require(
            all(cluster.ready(node) for node in active_nodes),
            f"{expansion_error}; expanded cluster is unavailable for rebalance/decommission",
        )

    # Live RSI regressions (Bugs #15-#22) on the expanded cluster before rebalance/decommission.
    run_post_expand_rsi_regressions(
        cluster, active_nodes, active_profiles, active_allocs, pool_nodes, mode=mode,
    )

    # Rebalance + conflict rejection + object/version/disk verification before decommission.
    run_rebalance(
        cluster, active_nodes[-1], active_nodes, active_allocs,
        corpus, history, expanded_disk, inspector,
    )

    pool0_nodes = pool_nodes[0]
    survivor_nodes = active_nodes[len(pool0_nodes):]
    survivor_profiles = active_profiles[1:]
    survivor_allocs = active_allocs[1:]
    survivor_volumes = " ".join(pool_volumes[1:])
    coordinator = survivor_nodes[0]

    drain(cluster, coordinator)
    verify_objects(cluster, survivor_nodes, corpus)
    verify_history(cluster, survivor_nodes, history, "drained")
    moved, moved_objects = collect_disk_evidence(cluster, active_allocs, corpus, "drained", inspector)
    require(moved == expanded_disk, "Drain changed active format or disk identities")
    require(all(row["poolIndex"] >= 1 for row in moved_objects.values()), "Drain left fixture data on pool 0")

    survivor_before = cluster.processes(survivor_nodes)
    if mode.startswith("hot"):
        if mode in ("hot-direct", "hot-console"):
            # Direct submit from OLD startup.env: do NOT pre-stage survivors!
            result = hot_apply(cluster, coordinator, "decommission", survivor_volumes, lambda: None)
        else:
            def stage_retirement():
                cluster.stage(survivor_nodes, survivor_volumes, parity=parity)

            result = hot_apply(cluster, coordinator, "decommission", None, stage_retirement)
        require(
            result.get("previousPoolCount") == len(active_profiles)
            and result.get("newPoolCount") == len(survivor_profiles),
            f"Hot retirement committed an incorrect pool delta: {result}",
        )
        require(cluster.processes(survivor_nodes) == survivor_before, "Hot retirement restarted a surviving node")
        # Verify persistent startup config on all surviving nodes IMMEDIATELY after cutover (BEFORE restart!).
        write_json(
            cluster.evidence / "retired-boot.json",
            cluster.require_boot(survivor_nodes, survivor_volumes, survivor_profiles, parity),
        )
        cluster.stop(pool0_nodes)
    else:
        cluster.stop(active_nodes)
        cluster.stage(survivor_nodes, survivor_volumes, parity=parity)
        cluster.start(survivor_nodes)
        write_json(
            cluster.evidence / "retired-boot.json",
            cluster.require_boot(survivor_nodes, survivor_volumes, survivor_profiles, parity),
        )

    cluster.wait_ready(survivor_nodes)
    geometry(cluster, survivor_nodes, survivor_profiles, "retired", survivor_volumes)
    verify_objects(cluster, survivor_nodes, corpus)
    verify_history(cluster, survivor_nodes, history, "retired")
    retired_disk, _ = collect_disk_evidence(cluster, survivor_allocs, corpus, "retired", inspector)
    for idx, (retired_pool, orig_pool) in enumerate(_zip_strict(retired_disk, expanded_disk[1:])):
        require(retired_pool == (orig_pool | {"poolIndex": idx}), "Retirement rewrote a surviving pool format")
    require(all(not cluster.state(node)["Running"] for node in pool0_nodes), "Removed pool 0 services are still running")

    restart_from_boot(
        cluster, survivor_nodes, survivor_profiles, survivor_volumes, parity, cluster.processes(survivor_nodes)
    )
    post_offline_disk = verify_post_offline(
        cluster, survivor_nodes, survivor_profiles, survivor_allocs, corpus, history, inspector
    )
    require(post_offline_disk == retired_disk, "Post-offline writes or restart changed surviving pool formats")
    require(expansion_error is None, expansion_error)
    return {
        "expanded": topology_signature(expanded_disk),
        "retired": topology_signature(retired_disk),
        "objects": corpus,
        "versionContents": {
            key: {
                "sha256": sorted(entry["versions"].values()),
                "hasDeleteMarker": entry["marker"] is not None,
            }
            for key, entry in history.items()
        },
    }


def begin_negative(cluster, mismatch: str, mode: str) -> None:
    case = NEGATIVE_EXPANSIONS[mismatch]
    profile, addition = case.existing, case.joining
    start = tuple(range(1, profile.nodes + 1))
    joining = cluster.nodes[profile.nodes:]
    initial_volumes = profile.startup() if (addition is None or profile.total_drives == 1) else profile.pool(0)
    original_parity = None if profile.stripe_width == 1 else profile.parity
    original_width = case.existing_width_override

    cluster.stage(start, initial_volumes, width=original_width, parity=original_parity)
    cluster.start_new(start)
    cluster.wait_ready(start)
    with cluster.s3(1) as s3:
        s3.create_bucket(Bucket=BUCKET)
    fixtures = put_fixtures(cluster, 1, "before", 4)
    verify_objects(cluster, start, fixtures)
    geometry(cluster, start, (profile,), "before-reject", initial_volumes)
    baseline = cluster.config_state(start)
    baseline_format = capture_pools(cluster.disk_roots(((1, profile),)))
    before = cluster.processes(start)

    if addition is None:
        candidate = "/data/rustfs{1...4}"
        new_parity = 2
    else:
        candidate = f"{profile.pool(0)} {addition.volumes(joining[0])}"
        new_parity = addition.parity
    write_json(cluster.evidence / "negative-candidate.json", {
        "name": case.name,
        "kind": case.kind,
        "mode": mode,
        "volumes": candidate,
        "existing": vars(profile),
        "joining": vars(addition) if addition else None,
        "driftParity": case.drift_parity,
        "driftWidth": case.drift_width,
    })
    diagnostic = case.diagnostic

    if mode == "cold":
        cluster.stop(start)
        if case.kind == "node-ec-drift":
            cluster.stage(start, candidate, width=original_width, parity=original_parity)
            cluster.stage(joining[:-1], candidate, width=original_width, parity=original_parity)
            cluster.stage(joining[-1:], candidate, width=original_width, parity=case.drift_parity)
        elif case.kind == "node-width-drift":
            cluster.stage(start, candidate, width=original_width, parity=original_parity)
            cluster.stage(joining[:-1], candidate, width=original_width, parity=original_parity)
            cluster.stage(joining[-1:], candidate, width=case.drift_width, parity=original_parity)
        else:
            cluster.stage(start, candidate, width=original_width, parity=new_parity if not joining else original_parity)
            if joining:
                cluster.stage(joining, candidate, parity=new_parity)
        cluster.start(start)
        if joining:
            cluster.start_new(joining)
        startup_rejected(cluster, f"cold {mismatch}", start + joining, diagnostic)
        require(
            capture_pools(cluster.disk_roots(((1, profile),))) == baseline_format,
            f"Rejected cold {mismatch} changed the original format",
        )
        cluster.stage(start, initial_volumes, width=original_width, parity=original_parity)
        cluster.start(start)
        cluster.wait_ready(start)
        require(
            cluster.config_state(start) == baseline,
            "Restoring the rejected config did not recover the original boot source",
        )
        verify_objects(cluster, start, fixtures)
        geometry(cluster, start, (profile,), "after-reject", initial_volumes)
        return

    is_staged = mode == "hot-staged"
    original_runtime = cluster.admin_ok(1, "GET", "/pools/maintenance/status")
    entered = cluster.admin_ok(1, "POST", "/pools/maintenance/enter", {"mode": "expand"})
    require(entered.get("active") is True and entered.get("configLocked") is True, "Missing maintenance lock")
    staged_existing_nodes: tuple[int, ...] = ()
    try:
        if case.kind == "stale-config":
            # Coordinator node has updated startup.env, peer existing node retains stale startup.env.
            cluster.stage(start[:1], candidate, width=original_width, parity=original_parity)
            staged_existing_nodes = start[:1]
            cluster.stage(joining, candidate, width=original_width, parity=original_parity)
            cluster.start_new(joining)
        elif case.kind == "readonly-config":
            # Existing nodes keep old startup.env; node2's /etc/rustfs-gate is mounted readonly.
            cluster.stage(joining, candidate, width=original_width, parity=original_parity)
            cluster.start_new(joining)
        elif case.kind == "node-ec-drift":
            if is_staged:
                cluster.stage(start, candidate, width=original_width, parity=original_parity)
                staged_existing_nodes = start
            cluster.stage(joining[:-1], candidate, width=original_width, parity=original_parity)
            cluster.stage(joining[-1:], candidate, width=original_width, parity=case.drift_parity)
            cluster.start_new(joining)
        elif case.kind == "node-width-drift":
            if is_staged:
                cluster.stage(start, candidate, width=original_width, parity=original_parity)
                staged_existing_nodes = start
            cluster.stage(joining[:-1], candidate, width=original_width, parity=original_parity)
            cluster.stage(joining[-1:], candidate, width=case.drift_width, parity=original_parity)
            cluster.start_new(joining)
        else:
            if is_staged:
                cluster.stage(
                    start, candidate, width=original_width,
                    parity=new_parity if not joining else original_parity,
                )
                staged_existing_nodes = start
            if joining:
                cluster.stage(joining, candidate, parity=new_parity)
                cluster.start_new(joining)

        request: dict[str, object] = {"mode": "expand"}
        if not is_staged:
            request["volumesSpec"] = candidate

        receipts: dict[str, dict] = {}
        needs_peer_observation = case.kind in {
            "parity", "stale-config", "readonly-config", "node-ec-drift", "node-width-drift",
        }
        already_diagnosed = False
        for name, path in (("configCheck", "/pools/config/check"), ("preflight", "/pools/preflight")):
            def observation(_name=name, _path=path):
                code, reply = cluster.admin(1, "POST", _path, request)
                receipts[_name] = {"http": code, "body": reply}
                matched = matches_diagnostic(diagnostic_messages(reply), diagnostic)
                return (
                    matched
                    or (isinstance(reply, dict) and reply.get("readyForHotReload") is True)
                    or _name == "configCheck"
                )

            if name == "preflight" and needs_peer_observation and not already_diagnosed:
                wait_for(f"{case.name} rejection observation", observation)
            else:
                observation()
            if matches_diagnostic(diagnostic_messages(receipts[name]["body"]), diagnostic):
                already_diagnosed = True

        code, reply = cluster.admin(1, "POST", "/pools/maintenance/exit", request | {"apply": True})
        receipts["apply"] = {"http": code, "body": reply}
        write_json(cluster.evidence / "negative-replies.json", receipts)
        if case.kind == "readonly-config":
            require(
                400 <= code < 600,
                f"Read-only config direct submit was unexpectedly accepted: {receipts['apply']}",
            )
        else:
            require(
                400 <= code < 500,
                f"Hot mismatch {mismatch} ({mode}) was accepted or failed ambiguously: {receipts['apply']}",
            )
        require(
            any(matches_diagnostic(diagnostic_messages(receipt["body"]), diagnostic) for receipt in receipts.values()),
            f"Hot {mismatch} ({mode}) lacks the expected rejection diagnostic: {receipts}",
        )
    finally:
        cluster.admin(1, "POST", "/pools/maintenance/exit", {"mode": "expand", "apply": False})

    require(cluster.processes(start) == before, "Rejected hot reload restarted an existing process")
    final_runtime = cluster.admin_ok(1, "GET", "/pools/maintenance/status")
    require(
        final_runtime["topologyGeneration"] == original_runtime["topologyGeneration"]
        and final_runtime["activeVolumes"] == original_runtime["activeVolumes"]
        and final_runtime["active"] is False
        and final_runtime.get("pendingCommit") is None,
        "Rejected hot reload advanced or left a pending runtime topology",
    )
    unstaged_nodes = tuple(node for node in start if node not in staged_existing_nodes)
    if unstaged_nodes:
        require(
            cluster.config_state(unstaged_nodes) == {node: baseline[node] for node in unstaged_nodes},
            "Rejected hot reload altered an unstaged existing node's boot config",
        )
    if staged_existing_nodes:
        cluster.stage(staged_existing_nodes, initial_volumes, width=original_width, parity=original_parity)
        require(cluster.config_state(start) == baseline, "Restoring staged boot config failed after rejection")
    require(
        capture_pools(cluster.disk_roots(((1, profile),))) == baseline_format,
        "Rejected hot reload changed the original format",
    )
    verify_objects(cluster, start, fixtures)
    geometry(cluster, start, (profile,), "after-reject", initial_volumes)


def startup_trial(cluster, profile: PoolSpec, inspector) -> dict:
    nodes = cluster.nodes
    parity = profile.parity if profile.parity != default_standard_parity(profile.stripe_width) else None
    volumes = profile.startup()
    cluster.stage(nodes, volumes, parity=parity)
    cluster.start_new(nodes)
    cluster.wait_ready(nodes)
    geometry(cluster, nodes, (profile,), "startup", volumes)
    with cluster.s3(nodes[0]) as s3:
        s3.create_bucket(Bucket=BUCKET)
    corpus = put_fixtures(cluster, nodes[0], "before", 4)
    verify_objects(cluster, nodes, corpus)
    formats, objects = collect_disk_evidence(cluster, ((1, profile),), corpus, "startup", inspector)
    require(len(objects) == len(corpus), "Startup fixture disk evidence is incomplete")
    return {"formats": topology_signature(formats), "objects": corpus}


def run_gate(binary: Path, image: str, evidence: Path, selection_or_profiles, inspector) -> dict:
    selection = _normalize_selection(selection_or_profiles)
    cases: dict[str, dict] = {}

    def record(label: str, action) -> None:
        try:
            cases[label] = {"pass": True, "evidence": action()}
        except Exception as error:
            cases[label] = {"pass": False, "error": str(error), "errorType": type(error).__name__}
        print(f"{label}: {'PASS' if cases[label]['pass'] else cases[label]['error']}", flush=True)

    for label, volumes, width, parity, diagnostic in selection.invalid_overrides:
        def configured_negative_start(
            _label=label, _volumes=volumes, _width=width, _parity=parity, _diag=diagnostic
        ):
            with fixture(binary, image, evidence, _label, (1,), node_drives={1: (1, 2, 3, 4)}) as cluster:
                cluster.stage((1,), _volumes, _width, _parity)
                cluster.start_new((1,))
                startup_rejected(cluster, _label, (1,), _diag)

        record(label, configured_negative_start)

    for profile in selection.profiles:
        label = f"{profile.name}-startup"

        def positive_start(_label=label, _profile=profile):
            with fixture(
                binary, image, evidence, _label,
                range(1, _profile.nodes + 1),
                node_drives=_profile.node_drives(1),
            ) as cluster:
                return startup_trial(cluster, _profile, inspector)

        record(label, positive_start)

    for scenario, modes in selection.scenario_modes:
        for mode in modes:
            label = f"{scenario.name}-{mode}"

            def expansion(_label=label, _scenario=scenario, _mode=mode):
                with fixture(
                    binary, image, evidence, _label,
                    range(1, _scenario.total_nodes + 1),
                    console=(_mode == "hot-console"),
                    node_drives=_scenario.node_drives(),
                ) as cluster:
                    return positive_trial(cluster, _scenario, _mode, inspector)

            record(label, expansion)

        if "cold" in modes and any(mode.startswith("hot") for mode in modes):
            cold = cases[f"{scenario.name}-cold"]
            hot = [cases[f"{scenario.name}-{mode}"] for mode in modes if mode.startswith("hot")]
            record(
                f"{scenario.name}-equivalence",
                lambda _cold=cold, _hot=hot: require(
                    _cold["pass"] and all(row["pass"] and row["evidence"] == _cold["evidence"] for row in _hot),
                    "Complete hot and cold observations differ or are unavailable",
                ),
            )

    for case, modes in selection.negative_modes:
        nodes = range(1, 1 + case.total_nodes)
        for mode in modes:
            label = f"reject-{case.name}-{mode}"

            def expansion_rejection(_label=label, _case=case, _mode=mode, _nodes=nodes):
                with fixture(
                    binary, image, evidence, _label, _nodes,
                    node_drives=_case.node_drives(),
                    readonly_config_nodes=_case.readonly_config_nodes,
                ) as cluster:
                    begin_negative(cluster, _case.name, _mode)

            record(label, expansion_rejection)

    return cases


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument("--candidate-manifest", type=Path)
    source_group.add_argument(
        "--binary",
        type=Path,
        help="Locally built Linux RustFS binary for diagnostic runs (never sets qualifiesCandidate=true)",
    )
    parser.add_argument("--evidence-dir", required=True, type=Path)
    parser.add_argument("--profile", action="append", choices=[profile.name for profile in PROFILES])
    parser.add_argument(
        "--scenario",
        action="append",
        help="Filter to named scenario(s), e.g. 4x4-to-4x8, 4x4->+4x8, 1x1-to-1x1, required-matrix, or negative names",
    )
    parser.add_argument("--inspector", type=Path, help="Candidate-built heal_meta_inspect executable")
    args = parser.parse_args()
    args.evidence_dir.mkdir(parents=True)
    evidence = args.evidence_dir.resolve()
    result = {
        "schema": 2,
        "pass": False,
        "qualifiesCandidate": False,
        "cases": {},
        "storage": "independent ext4 loop devices on one Linux host",
        "parityPolicyCommit": admission_policy_commit,
    }
    try:
        selection = resolve_selection(args.profile, args.scenario)
        result["harnessSha"] = run("git", "rev-parse", "HEAD", cwd=Path(__file__).resolve().parents[2])
        with tempfile.TemporaryDirectory(prefix="rustfs-package-") as directory:
            if args.candidate_manifest is not None:
                candidate = json.loads(args.candidate_manifest.read_text(encoding="utf-8"))
                digest, source = candidate["package_sha256"], candidate["source_sha"]
                require(re.fullmatch(r"[0-9a-f]{64}", digest), "Candidate package SHA-256 is invalid")
                require(re.fullmatch(r"[0-9a-f]{40}", source), "Candidate RustFS source SHA is invalid")
                result["candidate"] = {"packageSha256": digest, "sourceSha": source}
                root = Path(directory)
                package = root / "rustfs.deb"
                run(
                    "curl", "--fail", "--silent", "--show-error", "--location",
                    "--proto", "=https", "--proto-redir", "=https", "--max-time", "300",
                    "--output", str(package), "--", candidate["package_url"],
                )
                require(sha256(package) == digest, "Downloaded RustFS package SHA-256 does not match the candidate")
                run("dpkg-deb", "--extract", str(package), str(root / "package"))
                binary = root / "package/usr/bin/rustfs"
                require(
                    binary.is_file() and not binary.is_symlink() and os.access(binary, os.X_OK),
                    "Candidate package does not contain an executable RustFS binary",
                )
                result["candidate"]["binarySha256"] = sha256(binary)
            else:
                binary = args.binary
                require(
                    binary is not None and binary.is_file() and not binary.is_symlink() and os.access(binary, os.X_OK),
                    "Supplied local --binary is not an executable regular file",
                )
                binary = binary.resolve()
                source = None
                result["candidate"] = {"localBinary": str(binary), "binarySha256": sha256(binary)}

            run("docker", "pull", BASE_IMAGE)
            image = run("docker", "image", "inspect", "--format", "{{.Id}}", BASE_IMAGE)
            require(re.fullmatch(r"sha256:[0-9a-f]{64}", image), "Base image ID is invalid")
            result["image"] = image
            version = run(
                "docker", "run", "--rm", "--pull=never",
                "--mount", f"type=bind,source={binary},target=/opt/rustfs,readonly",
                "--entrypoint", "/opt/rustfs", image, "--version",
            )
            (evidence / "candidate-version.txt").write_text(version + "\n", encoding="utf-8")
            if source is not None:
                embedded = re.search(r"^git commit\s*:\s*([0-9a-f]{40})\s*$", version, re.MULTILINE)
                require(
                    embedded is not None and embedded[1] == source,
                    "RustFS executable embedded commit does not match the candidate source",
                )
            if args.inspector is not None:
                result["inspectorSha256"] = sha256(args.inspector)
            result["cases"] = run_gate(binary, image, evidence, selection, args.inspector)
            result["requiredCases"] = sorted(expected_cases(selection))
            result["completeMatrix"] = selection.is_complete
            result["pass"] = gate_passes(result["cases"], selection)
            result["qualifiesCandidate"] = (
                result["pass"]
                and result["completeMatrix"]
                and args.inspector is not None
                and args.candidate_manifest is not None
            )
    except Exception as error:
        result["error"] = str(error)
        print(error, flush=True)
    finally:
        write_json(evidence / "result.json", result)
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

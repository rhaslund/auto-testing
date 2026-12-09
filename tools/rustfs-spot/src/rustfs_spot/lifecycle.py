"""Own one run's tagged cloud resources and verify their release."""

from __future__ import annotations

import json
import re
import time
from uuid import uuid4

from .aliyun import CloudError, LifecycleAPI
from .journal import Journal
from .plan import entries, now


MANAGED_BY_TAG_KEY = "managed_by"
MANAGED_BY_TAG_VALUE = "rustfs-spot"
RUN_ID_TAG_KEY = "run_id"
LEGACY_HARNESS_TAG_KEY = "rustfs-spot-harness"
LEGACY_RUN_ID_TAG_KEY = "rustfs-spot-run-id"

RESOURCE = {
    "vpc": ("vpc", "Vpc", "Vpcs", "vpc-"),
    "vswitch": ("vpc", "VSwitch", "VSwitches", "vsw-"),
    "security_group": ("ecs", "SecurityGroup", "SecurityGroups", "sg-"),
    "instance": ("ecs", "Instance", "Instances", "i-"),
}
UNCERTAIN = {
    "CLITimeout",
    "InvalidJSONResponse",
    "InvalidObjectResponse",
    "UnknownError",
    "InternalError",
    "ServiceUnavailable",
    "Throttling",
    "Throttling.User",
    "Throttling.Api",
}
ABSENT = {
    "InvalidInstanceId.NotFound",
    "InvalidDiskId.NotFound",
    "InvalidVpcId.NotFound",
    "InvalidVSwitchId.NotFound",
    "InvalidSecurityGroupId.NotFound",
    "InvalidSecurityGroup.NotFound",
}


def wait_for(probe, seconds: int, description: str, *, interval: int = 3):
    until = time.monotonic() + seconds
    while True:
        value = probe()
        if value:
            return value
        if time.monotonic() >= until:
            raise TimeoutError(f"Timed out waiting for {description}.")
        time.sleep(min(interval, max(0, until - time.monotonic())))


def ram_identity(api: LifecycleAPI, expected=None) -> dict:
    response = api.query("sts", "GetCallerIdentity")
    account, arn = response.get("AccountId"), response.get("Arn")
    if (
        response.get("IdentityType") not in ("RAMUser", "AssumedRoleUser")
        or not isinstance(account, str)
        or not account.isdecimal()
        or not isinstance(arn, str)
        or not arn
    ):
        raise ValueError("Use a dedicated RAM user or role for the Spot lifecycle.")
    if expected is not None and account != str(expected):
        raise ValueError("The CLI profile does not match the expected Alibaba Cloud account.")
    return {"account": account, "arn": arn}


def row_tags(row: dict) -> dict[str, str]:
    """Extract TagKey -> TagValue mapping from an ECS/VPC resource payload."""
    tags_field = row.get("Tags")
    if not tags_field:
        return {}
    if isinstance(tags_field, dict):
        items = tags_field.get("Tag", [])
    elif isinstance(tags_field, list):
        items = tags_field
    else:
        return {}
    mapping: dict[str, str] = {}
    for item in items:
        if isinstance(item, dict):
            key = item.get("TagKey") or item.get("Key")
            val = item.get("TagValue") or item.get("Value")
            if isinstance(key, str) and isinstance(val, str):
                mapping[key] = val
    return mapping


class Lifecycle:
    def __init__(self, api: LifecycleAPI, journal: Journal):
        self.api = api
        self.journal = journal
        self.state = journal.data
        self.region = self.state["region"]
        self.run_id = self.state["run_id"]
        self.resources = self.state["resources"]
        self.intents = self.state["creation"]

    @property
    def node_count(self) -> int:
        return max(1, int(self.state.get("node_count", 1)))

    @property
    def disks_per_node(self) -> int:
        return max(1, int(self.state.get("disks_per_node", 4)))

    @property
    def tags(self) -> dict[str, str]:
        return {
            "Tag.1.Key": MANAGED_BY_TAG_KEY,
            "Tag.1.Value": MANAGED_BY_TAG_VALUE,
            "Tag.2.Key": RUN_ID_TAG_KEY,
            "Tag.2.Value": self.run_id,
            "Tag.3.Key": LEGACY_HARNESS_TAG_KEY,
            "Tag.3.Value": "true",
            "Tag.4.Key": LEGACY_RUN_ID_TAG_KEY,
            "Tag.4.Value": self.run_id,
        }

    def check_identity(self) -> None:
        if ram_identity(self.api, self.state["identity"]["account"]) != self.state["identity"]:
            raise ValueError("The current profile does not match this run's RAM identity.")

    def query(self, service, operation, **parameters):
        return self.api.query(service, operation, self.region, **parameters)

    def is_owned_instance_name(self, name: object) -> bool:
        if not isinstance(name, str) or not name:
            return False
        if name == self.run_id:
            return True
        return bool(re.fullmatch(re.escape(self.run_id) + r"(?:(?:-node|-n)?-?[0-9]+)", name))

    def is_owned_disk_name(self, name: object) -> bool:
        if not isinstance(name, str) or not name:
            return False
        if name in self.disk_names():
            return True
        return bool(
            re.fullmatch(
                re.escape(self.run_id) + r"-(?:n[0-9]{2}-)?(?:system|data[1-9][0-9]*)(?:[0-9]*)",
                name,
            )
        )

    def rows(self, kind: str, resource_id: str | None = None, *, resource_ids: list[str] | None = None) -> list[dict]:
        service, label, wrapper, prefix = RESOURCE[kind]
        if resource_ids is not None:
            if not resource_ids:
                return []
            for item_id in resource_ids:
                if not re.fullmatch(re.escape(prefix) + r"[a-z0-9]+", item_id):
                    raise ValueError(f"Invalid managed {kind} ID.")
            params = {"InstanceIds": json.dumps(resource_ids)} if kind == "instance" else {f"{label}Id": resource_ids[0]}
        elif resource_id:
            if not re.fullmatch(re.escape(prefix) + r"[a-z0-9]+", resource_id):
                raise ValueError(f"Invalid managed {kind} ID.")
            params = {"InstanceIds": json.dumps([resource_id])} if kind == "instance" else {f"{label}Id": resource_id}
        elif kind == "instance" and self.node_count > 1:
            params = {"Tag.1.Key": RUN_ID_TAG_KEY, "Tag.1.Value": self.run_id, "PageSize": 100}
        else:
            params = {f"{label}Name": self.run_id}
        try:
            response = self.query(service, f"Describe{wrapper}", **params)
        except CloudError as error:
            if error.code in ABSENT:
                return []
            raise
        items = entries(response, wrapper, label)
        if resource_ids is not None:
            wanted = set(resource_ids)
            return [row for row in items if row.get(f"{label}Id") in wanted]
        if resource_id:
            return [row for row in items if row.get(f"{label}Id") == resource_id]
        if kind == "instance":
            return [
                row
                for row in items
                if self.is_owned_instance_name(row.get("InstanceName"))
                or row_tags(row).get(RUN_ID_TAG_KEY) == self.run_id
                or row_tags(row).get(LEGACY_RUN_ID_TAG_KEY) == self.run_id
            ]
        return [row for row in items if row.get(f"{label}Name") == self.run_id]

    def owned(self, kind: str, row: dict) -> str:
        _, label, _, _ = RESOURCE[kind]
        name = row.get(f"{label}Name")
        tags = row_tags(row)
        tag_matches = tags.get(RUN_ID_TAG_KEY) == self.run_id or tags.get(LEGACY_RUN_ID_TAG_KEY) == self.run_id
        if kind == "instance":
            if not (self.is_owned_instance_name(name) or tag_matches):
                raise ValueError(f"Refusing to release a {kind} that does not match this run.")
        elif name != self.run_id:
            raise ValueError(f"Refusing to release a {kind} that does not match this run.")
        vpc = row.get("VpcId") or row.get("VpcAttributes", {}).get("VpcId")
        if vpc and kind != "vpc" and self.resources.get("vpc") and vpc != self.resources.get("vpc"):
            raise ValueError(f"The managed {kind} belongs to an unexpected VPC.")
        return row[f"{label}Id"]

    def discover(self, kind: str) -> str | None:
        items = self.rows(kind)
        if len(items) > 1:
            raise ValueError(f"More than one cloud {kind} matches the run journal.")
        return self.owned(kind, items[0]) if items else None

    def discover_instances(self) -> list[str]:
        items = self.rows("instance")
        return [self.owned("instance", row) for row in items]

    def instance_ids(self) -> list[str]:
        ids = self.resources.get("instances")
        if isinstance(ids, list) and ids:
            return list(ids)
        single = self.resources.get("instance")
        return [single] if isinstance(single, str) and single else []

    def create(self, kind: str, action: str, parameters: dict):
        if kind == "instance" and self.node_count > 1:
            ids = self.create_instances(parameters, expected_count=self.node_count)
            return ids[0]
        service, label, _, prefix = RESOURCE[kind]
        token = parameters.get("ClientToken") or uuid4().hex
        self.intents[kind] = {"client_token": token, "state": "pending"}
        self.journal.save()
        try:
            response = self.query(service, action, **{**parameters, "ClientToken": token})
        except CloudError as error:
            if error.code in UNCERTAIN or error.code.startswith("CLIExit"):
                value = wait_for(lambda: self.discover(kind), 45, f"reconciliation of {kind}")
            else:
                self.intents[kind]["state"] = "rejected"
                self.journal.save()
                raise
        else:
            value = response.get(f"{label}Id")
            if kind == "instance":
                nested = response.get("InstanceIdSets", {})
                ids = nested.get("InstanceIdSet", nested.get("InstanceId", [])) if isinstance(nested, dict) else nested
                value = ids[0] if isinstance(ids, list) and len(ids) == 1 else None
            if not isinstance(value, str) or not re.fullmatch(re.escape(prefix) + r"[a-z0-9]+", value):
                value = wait_for(lambda: self.discover(kind), 45, f"the managed {kind} ID")
        self.resources[kind] = value
        if kind == "instance":
            self.resources["instances"] = [value]
        self.intents[kind]["state"] = "identified"
        self.journal.save()
        return value

    def create_instances(self, parameters: dict, expected_count: int = 1) -> list[str]:
        """Atomically create 1..N Spot ECS instances in a single zone and persist their IDs."""
        if expected_count < 1:
            raise ValueError("expected_count must be >= 1.")
        if expected_count == 1:
            return [self.create("instance", "RunInstances", parameters)]
        token = parameters.get("ClientToken") or uuid4().hex
        self.intents["instance"] = {
            "client_token": token,
            "state": "pending",
            "expected_count": expected_count,
        }
        self.journal.save()

        def reconcile_expected(description: str, seed_ids: list[str] | None = None) -> list[str]:
            seen: list[str] = list(dict.fromkeys(seed_ids or []))

            def probe() -> list[str] | None:
                found = self.discover_instances()
                for iid in found:
                    if iid not in seen:
                        seen.append(iid)
                if len(seen) >= expected_count:
                    return list(seen)
                return None

            try:
                return wait_for(probe, 45, description)
            except TimeoutError:
                if seen:
                    self.resources["instances"] = list(seen)
                    self.resources["instance"] = seen[0]
                    self.journal.save()
                raise

        try:
            response = self.query("ecs", "RunInstances", **{**parameters, "ClientToken": token})
        except CloudError as error:
            if error.code in UNCERTAIN or error.code.startswith("CLIExit"):
                ids = reconcile_expected(f"reconciliation of {expected_count} instances")
            else:
                self.intents["instance"]["state"] = "rejected"
                self.journal.save()
                raise
        else:
            nested = response.get("InstanceIdSets", {})
            raw_ids = nested.get("InstanceIdSet", nested.get("InstanceId", [])) if isinstance(nested, dict) else nested
            ids = [
                item
                for item in (raw_ids if isinstance(raw_ids, list) else [])
                if isinstance(item, str) and re.fullmatch(r"i-[a-z0-9]+", item)
            ]
            if len(ids) != expected_count:
                ids = reconcile_expected(f"the managed {expected_count} instance IDs", seed_ids=ids)
        if len(ids) != expected_count:
            # Record every observed ID while keeping intent pending so cleanup reconciles all nodes.
            if ids:
                self.resources["instances"] = list(dict.fromkeys(ids))
                self.resources["instance"] = ids[0]
                self.journal.save()
            raise ValueError(f"Expected {expected_count} ECS instances, observed {len(ids)}.")
        self.resources["instances"] = ids
        self.resources["instance"] = ids[0]
        self.intents["instance"]["state"] = "identified"
        self.journal.save()
        return ids

    def network(self) -> dict[str, str]:
        vpc_params = {"VpcName": self.run_id, "CidrBlock": "172.30.0.0/24", **self.tags}
        self.state["vpc_dry_run"] = self.api.dry_run("vpc", "CreateVpc", self.region, vpc_params)
        self.journal.save()
        vpc = self.create("vpc", "CreateVpc", vpc_params)
        wait_for(lambda: any(row.get("Status") == "Available" for row in self.rows("vpc", vpc)), 90, "VPC readiness")
        switch = self.create(
            "vswitch",
            "CreateVSwitch",
            {
                "VpcId": vpc,
                "VSwitchName": self.run_id,
                "ZoneId": self.state["zone"],
                "CidrBlock": "172.30.0.0/26",
                **self.tags,
            },
        )
        wait_for(
            lambda: any(row.get("Status") == "Available" for row in self.rows("vswitch", switch)),
            90,
            "vSwitch readiness",
        )
        group = self.create(
            "security_group",
            "CreateSecurityGroup",
            {"VpcId": vpc, "SecurityGroupName": self.run_id, **self.tags},
        )
        if self.node_count > 1:
            # Allow strictly intra-security-group peer communication (no external CIDR ingress).
            for port_range in ("9000/9001", "22/22"):
                self.query(
                    "ecs",
                    "AuthorizeSecurityGroup",
                    SecurityGroupId=group,
                    IpProtocol="tcp",
                    PortRange=port_range,
                    SourceGroupId=group,
                    NicType="intranet",
                    Policy="accept",
                )
        return {"VSwitchId": switch, "SecurityGroupId": group}

    def session_settings(self, regions):
        values = {}
        for region in regions:
            reply = self.api.query(
                "ecs",
                "DescribeCloudAssistantSettings",
                region,
                **{"SettingType.1": "SessionManagerConfig"},
            )
            value = reply.get("SessionManagerConfig", {}).get("SessionManagerEnabled")
            if type(value) is not bool:
                raise ValueError(f"Missing Cloud Assistant session setting for {region}.")
            values[region] = value
        return values

    def set_session(self, expected):
        for _ in range(3):
            current = self.session_settings(expected)
            if current == expected:
                return
            for region, value in expected.items():
                if current[region] != value:
                    self.api.query(
                        "ecs",
                        "modify-cloud-assistant-settings",
                        region,
                        **{
                            "biz-region-id": region,
                            "setting-type": "SessionManagerConfig",
                            "session-manager-config": json.dumps(
                                {"SessionManagerEnabled": value}, separators=(",", ":")
                            ),
                        },
                    )
            try:
                wait_for(lambda: self.session_settings(expected) == expected, 12, "Cloud Assistant settings")
                return
            except TimeoutError:
                continue
        raise TimeoutError("Cloud Assistant session settings did not converge in the configured regions.")

    def ensure_session(self, regions, manage):
        originals = self.session_settings(regions)
        if all(originals.values()):
            return
        if any(originals.values()):
            raise ValueError(
                "Cloud Assistant readback differs between regions. Resolve its current state before creating ECS."
            )
        if not manage:
            raise ValueError(
                "Cloud Assistant is disabled. Enable it independently or authorize run.manage_cloud_assistant."
            )
        self.state["assistant_original"] = originals
        self.journal.save()
        self.set_session(dict.fromkeys(regions, True))

    def disks(self, **parameters) -> list[dict]:
        try:
            return entries(self.query("ecs", "DescribeDisks", **parameters), "Disks", "Disk")
        except CloudError as error:
            if error.code in ABSENT:
                return []
            raise

    def disk_names(self, node_index: int | None = None) -> list[str]:
        if node_index is not None:
            prefix = f"{self.run_id}-n{node_index:02d}"
            return [f"{prefix}-system", *(f"{prefix}-data{index}" for index in range(1, self.disks_per_node + 1))]
        return [f"{self.run_id}-system", *(f"{self.run_id}-data{index}" for index in range(1, self.disks_per_node + 1))]

    def record_disks(self, rows) -> None:
        existing = self.resources.setdefault("disks", {})
        for disk in rows:
            tags = row_tags(disk)
            tag_owned = tags.get(RUN_ID_TAG_KEY) == self.run_id or tags.get(LEGACY_RUN_ID_TAG_KEY) == self.run_id
            if not (self.is_owned_disk_name(disk.get("DiskName")) or tag_owned):
                continue
            disk_id = disk.get("DiskId", "")
            if not re.fullmatch(r"d-[a-z0-9]+", disk_id):
                raise ValueError("ECS returned an invalid disk ID.")
            existing[disk_id] = disk.get("Type")
        self.journal.save()

    def release_instance(self, instance: str) -> None:
        self.release_instances([instance])

    def release_instances(self, instances: list[str]) -> None:
        targets = list(dict.fromkeys(instances))
        if not targets:
            return

        def remove() -> bool:
            rows = self.rows("instance", resource_ids=targets) if len(targets) > 1 else self.rows("instance", targets[0])
            if not rows:
                return True
            present_ids: list[str] = []
            for row in rows:
                iid = self.owned("instance", row)
                present_ids.append(iid)
                self.record_disks(self.disks(InstanceId=iid))
            for start in range(0, len(present_ids), 100):
                batch = present_ids[start : start + 100]
                params = {f"InstanceId.{idx}": iid for idx, iid in enumerate(batch, 1)}
                try:
                    self.query("ecs", "DeleteInstances", Force="true", **params)
                except CloudError as error:
                    if error.code in ABSENT:
                        continue
                    if not error.code.startswith("IncorrectInstanceStatus"):
                        raise
            return False

        wait_for(remove, 120, "instance release")

    def release_disks(self) -> None:
        for name in self.disk_names():
            self.record_disks(disk for disk in self.disks(DiskName=name) if self.is_owned_disk_name(disk.get("DiskName")))
        if self.node_count > 1:
            self.record_disks(
                self.disks(**{"Tag.1.Key": RUN_ID_TAG_KEY, "Tag.1.Value": self.run_id, "PageSize": 100})
            )
        ids = list(self.resources.get("disks", {}))
        if not ids:
            return

        def remove() -> bool:
            rows = [disk for disk in self.disks(DiskIds=json.dumps(ids)) if disk.get("DiskId") in ids]
            for disk in rows:
                tags = row_tags(disk)
                tag_owned = tags.get(RUN_ID_TAG_KEY) == self.run_id or tags.get(LEGACY_RUN_ID_TAG_KEY) == self.run_id
                if not (self.is_owned_disk_name(disk.get("DiskName")) or tag_owned):
                    raise ValueError("A retained disk ID no longer matches this run's named disks.")
                if disk.get("Status") == "Available" and not disk.get("InstanceId"):
                    try:
                        self.query("ecs", "DeleteDisk", DiskId=disk["DiskId"])
                    except CloudError as error:
                        if error.code not in ABSENT:
                            raise
            return not rows

        wait_for(remove, 60, "system and data disk release")

    def release_network_resource(self, kind: str, resource_id: str) -> None:
        service, label, _, _ = RESOURCE[kind]
        items = self.rows(kind, resource_id)
        if items:
            self.owned(kind, items[0])
            try:
                self.query(service, f"Delete{label}", **{f"{label}Id": resource_id})
            except CloudError as error:
                if error.code not in ABSENT:
                    raise
        wait_for(lambda: not self.rows(kind, resource_id), 45, f"{kind} release")

    def verify_zero_residual(self) -> dict:
        """Re-query instances for this run_id and assert zero residual instances."""
        remaining_instances = [row.get("InstanceId") for row in self.rows("instance") if row.get("InstanceId")]
        proof = {
            "run_id": self.run_id,
            "region": self.region,
            "checked_at": now(),
            "residual_instances": len(remaining_instances),
            "residual_instance_ids": remaining_instances,
            "zero_residual_verified": len(remaining_instances) == 0,
        }
        self.state["cleanup_proof"] = proof
        self.journal.save()
        if remaining_instances:
            raise ValueError(
                f"Residual ECS instances remain after cleanup for {self.run_id}: {', '.join(remaining_instances)}"
            )
        return proof

    def cleanup(self) -> bool:
        outcomes = self.state["cleanup"]

        def verify(label: str, action) -> None:
            for delay in (0, 3, 8):
                try:
                    time.sleep(delay)
                    action()
                    outcomes[label] = {"status": "verified", "at": now()}
                    break
                except Exception as error:
                    outcomes[label] = {"status": "unverified", "reason": str(error), "at": now()}
                self.journal.save()
            self.journal.save()

        self.check_identity()
        try:
            for kind in ("vpc", "vswitch", "security_group"):
                has_resource = kind in self.resources
                if has_resource and f"reconcile_{kind}" in outcomes:
                    outcomes[f"reconcile_{kind}"] = {"status": "verified", "at": now()}
                if not has_resource and self.intents.get(kind, {}).get("state") == "pending":
                    def recover(kind=kind):
                        value = wait_for(
                            lambda: self.discover(kind),
                            20,
                            f"recovery of uncertain {kind} creation",
                        )
                        self.resources[kind] = value
                        self.journal.save()
                    verify(f"reconcile_{kind}", recover)

            instance_intent = self.intents.get("instance", {})
            expected_instances = max(
                self.node_count,
                int(instance_intent.get("expected_count", 1) or 1),
            )
            instance_created_or_uncertain = bool(instance_intent) and instance_intent.get("state") != "rejected"
            needs_instance_reconcile = instance_created_or_uncertain and (
                len(self.instance_ids()) < expected_instances
                or instance_intent.get("state") == "pending"
            )
            if not needs_instance_reconcile and self.instance_ids() and "reconcile_instance" in outcomes:
                outcomes["reconcile_instance"] = {"status": "verified", "at": now()}
            if needs_instance_reconcile:
                def recover_instances():
                    if expected_instances == 1 and not self.instance_ids():
                        value = wait_for(
                            lambda: self.discover("instance"),
                            20,
                            "recovery of uncertain instance creation",
                        )
                        self.resources["instance"] = value
                        self.resources["instances"] = [value]
                        self.journal.save()
                        return
                    discovered = self.discover_instances()
                    merged = list(dict.fromkeys([*self.instance_ids(), *discovered]))
                    if not merged and instance_intent.get("state") == "pending":
                        found = wait_for(
                            lambda: self.discover_instances() or None,
                            20,
                            "recovery of uncertain instance creation",
                        )
                        merged = list(dict.fromkeys(found))
                    if merged:
                        self.resources["instances"] = merged
                        self.resources["instance"] = merged[0]
                        self.journal.save()
                verify("reconcile_instance", recover_instances)

            instances = self.instance_ids()
            if instances:
                verify("instance", lambda: self.release_instances(instances))
            if instance_created_or_uncertain:
                # Re-query by run tag before disk/residual checks to catch any late-arriving stragglers.
                def release_stragglers():
                    current = self.instance_ids()
                    stragglers = [iid for iid in self.discover_instances() if iid not in current]
                    if stragglers:
                        merged_all = list(dict.fromkeys([*current, *stragglers]))
                        self.resources["instances"] = merged_all
                        self.resources["instance"] = merged_all[0]
                        self.journal.save()
                        self.release_instances(stragglers)
                verify("reconcile_stragglers", release_stragglers)
                verify("disks", self.release_disks)
                verify("zero_residual", self.verify_zero_residual)
            for kind in ("security_group", "vswitch", "vpc"):
                resource_id = self.resources.get(kind)
                if resource_id:
                    verify(
                        kind,
                        lambda kind=kind, resource_id=resource_id: self.release_network_resource(kind, resource_id),
                    )
        finally:
            originals = self.state.get("assistant_original")
            if originals:
                verify("assistant", lambda: self.set_session(originals))
        return all(outcome["status"] == "verified" for outcome in outcomes.values())

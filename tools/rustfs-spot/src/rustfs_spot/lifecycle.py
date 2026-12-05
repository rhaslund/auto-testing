"""Own one run's tagged cloud resources and verify their release."""

import json
import re
import time
from uuid import uuid4

from .aliyun import CloudError, LifecycleAPI
from .journal import Journal
from .plan import entries, now


RESOURCE = {
    "vpc": ("vpc", "Vpc", "Vpcs", "vpc-"),
    "vswitch": ("vpc", "VSwitch", "VSwitches", "vsw-"),
    "security_group": ("ecs", "SecurityGroup", "SecurityGroups", "sg-"),
    "instance": ("ecs", "Instance", "Instances", "i-"),
}
UNCERTAIN = {"CLITimeout", "InvalidJSONResponse", "InvalidObjectResponse", "UnknownError", "InternalError",
             "ServiceUnavailable", "Throttling", "Throttling.User", "Throttling.Api"}
ABSENT = {"InvalidInstanceId.NotFound", "InvalidDiskId.NotFound", "InvalidVpcId.NotFound",
          "InvalidVSwitchId.NotFound", "InvalidSecurityGroupId.NotFound", "InvalidSecurityGroup.NotFound"}


def wait_for(probe, seconds: int, description: str, *, interval: int = 3):
    until = time.monotonic() + seconds
    while True:
        if value := probe():
            return value
        if time.monotonic() >= until:
            raise TimeoutError(f"Timed out waiting for {description}.")
        time.sleep(min(interval, max(0, until - time.monotonic())))


def ram_identity(api: LifecycleAPI, expected=None) -> dict:
    response = api.query("sts", "GetCallerIdentity")
    account, arn = response.get("AccountId"), response.get("Arn")
    if (response.get("IdentityType") not in ("RAMUser", "AssumedRoleUser") or not isinstance(account, str)
            or not account.isdecimal() or not isinstance(arn, str) or not arn):
        raise ValueError("Use a dedicated RAM user or role for the Spot lifecycle.")
    if expected is not None and account != str(expected):
        raise ValueError("The CLI profile does not match the expected Alibaba Cloud account.")
    return {"account": account, "arn": arn}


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
    def tags(self) -> dict:
        return {"Tag.1.Key": "rustfs-spot-harness", "Tag.1.Value": "true",
                "Tag.2.Key": "rustfs-spot-run-id", "Tag.2.Value": self.run_id}

    def check_identity(self) -> None:
        if ram_identity(self.api, self.state["identity"]["account"]) != self.state["identity"]:
            raise ValueError("The current profile does not match this run's RAM identity.")

    def query(self, service, operation, **parameters):
        return self.api.query(service, operation, self.region, **parameters)

    def rows(self, kind, resource_id=None) -> list[dict]:
        service, label, wrapper, prefix = RESOURCE[kind]
        if resource_id:
            if not re.fullmatch(re.escape(prefix) + r"[a-z0-9]+", resource_id):
                raise ValueError(f"Invalid managed {kind} ID.")
            params = {"InstanceIds": json.dumps([resource_id])} if kind == "instance" else {f"{label}Id": resource_id}
        else:
            params = {f"{label}Name": self.run_id}
        try:
            response = self.query(service, f"Describe{wrapper}", **params)
        except CloudError as error:
            if error.code in ABSENT:
                return []
            raise
        rows = entries(response, wrapper, label)
        if resource_id:
            return [row for row in rows if row.get(f"{label}Id") == resource_id]
        return [row for row in rows if row.get(f"{label}Name") == self.run_id]

    def owned(self, kind, row):
        _, label, _, _ = RESOURCE[kind]
        if row.get(f"{label}Name") != self.run_id:
            raise ValueError(f"Refusing to release a {kind} that does not match this run.")
        vpc = row.get("VpcId") or row.get("VpcAttributes", {}).get("VpcId")
        if vpc and kind != "vpc" and vpc != self.resources.get("vpc"):
            raise ValueError(f"The managed {kind} belongs to an unexpected VPC.")
        return row[f"{label}Id"]

    def discover(self, kind):
        rows = self.rows(kind)
        if len(rows) > 1:
            raise ValueError(f"More than one cloud {kind} matches the run journal.")
        return self.owned(kind, rows[0]) if rows else None

    def create(self, kind, action, parameters):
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
        self.intents[kind]["state"] = "identified"
        self.journal.save()
        return value

    def network(self):
        vpc_params = {"VpcName": self.run_id, "CidrBlock": "172.30.0.0/24", **self.tags}
        self.state["vpc_dry_run"] = self.api.dry_run("vpc", "CreateVpc", self.region, vpc_params)
        self.journal.save()
        vpc = self.create("vpc", "CreateVpc", vpc_params)
        wait_for(lambda: any(row.get("Status") == "Available" for row in self.rows("vpc", vpc)), 90, "VPC readiness")
        switch = self.create("vswitch", "CreateVSwitch", {"VpcId": vpc, "VSwitchName": self.run_id,
                             "ZoneId": self.state["zone"], "CidrBlock": "172.30.0.0/26", **self.tags})
        wait_for(lambda: any(row.get("Status") == "Available" for row in self.rows("vswitch", switch)),
                 90, "vSwitch readiness")
        group = self.create("security_group", "CreateSecurityGroup", {"VpcId": vpc, "SecurityGroupName": self.run_id,
                                                                     **self.tags})
        return {"VSwitchId": switch, "SecurityGroupId": group}

    def session_settings(self, regions):
        values = {}
        for region in regions:
            reply = self.api.query("ecs", "DescribeCloudAssistantSettings", region,
                                   **{"SettingType.1": "SessionManagerConfig"})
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
                    self.api.query("ecs", "modify-cloud-assistant-settings", region, **{
                        "biz-region-id": region, "setting-type": "SessionManagerConfig",
                        "session-manager-config": json.dumps({"SessionManagerEnabled": value}, separators=(",", ":")),
                    })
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
            raise ValueError("Cloud Assistant readback differs between regions. Resolve its current state before creating ECS.")
        if not manage:
            raise ValueError("Cloud Assistant is disabled. Enable it independently or authorize run.manage_cloud_assistant.")
        self.state["assistant_original"] = originals
        self.journal.save()
        self.set_session(dict.fromkeys(regions, True))

    def disks(self, **parameters):
        try:
            return entries(self.query("ecs", "DescribeDisks", **parameters), "Disks", "Disk")
        except CloudError as error:
            if error.code in ABSENT:
                return []
            raise

    def disk_names(self):
        return [f"{self.run_id}-system", *(f"{self.run_id}-data{index}" for index in range(1, 5))]

    def record_disks(self, rows):
        existing = self.resources.setdefault("disks", {})
        for disk in rows:
            if disk.get("DiskName") not in self.disk_names():
                continue
            disk_id = disk.get("DiskId", "")
            if not re.fullmatch(r"d-[a-z0-9]+", disk_id):
                raise ValueError("ECS returned an invalid disk ID.")
            existing[disk_id] = disk.get("Type")
        self.journal.save()

    def release_instance(self, instance):
        def remove():
            rows = self.rows("instance", instance)
            if not rows:
                return True
            self.owned("instance", rows[0])
            self.record_disks(self.disks(InstanceId=instance))
            try:
                self.query("ecs", "DeleteInstances", Force="true", **{"InstanceId.1": instance})
            except CloudError as error:
                if error.code in ABSENT:
                    return True
                if not error.code.startswith("IncorrectInstanceStatus"):
                    raise
            return False
        wait_for(remove, 100, "instance release")

    def release_disks(self):
        for name in self.disk_names():
            self.record_disks(disk for disk in self.disks(DiskName=name) if disk.get("DiskName") == name)
        ids = list(self.resources.get("disks", {}))
        if not ids:
            return
        def remove():
            rows = [disk for disk in self.disks(DiskIds=json.dumps(ids)) if disk.get("DiskId") in ids]
            for disk in rows:
                if disk.get("DiskName") not in self.disk_names():
                    raise ValueError("A retained disk ID no longer matches this run's named disks.")
                if disk.get("Status") == "Available" and not disk.get("InstanceId"):
                    try:
                        self.query("ecs", "DeleteDisk", DiskId=disk["DiskId"])
                    except CloudError as error:
                        if error.code not in ABSENT:
                            raise
            return not rows
        wait_for(remove, 60, "system and data disk release")

    def release_network_resource(self, kind, resource_id):
        service, label, _, _ = RESOURCE[kind]
        if rows := self.rows(kind, resource_id):
            self.owned(kind, rows[0])
            try:
                self.query(service, f"Delete{label}", **{f"{label}Id": resource_id})
            except CloudError as error:
                if error.code not in ABSENT:
                    raise
        wait_for(lambda: not self.rows(kind, resource_id), 45, f"{kind} release")

    def cleanup(self) -> bool:
        outcomes = self.state["cleanup"]
        def verify(label, action):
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
            for kind in RESOURCE:
                if kind in self.resources and f"reconcile_{kind}" in outcomes:
                    outcomes[f"reconcile_{kind}"] = {"status": "verified", "at": now()}
                if kind not in self.resources and self.intents.get(kind, {}).get("state") == "pending":
                    def recover(kind=kind):
                        value = wait_for(lambda: self.discover(kind), 20, f"recovery of uncertain {kind} creation")
                        self.resources[kind] = value
                        self.journal.save()
                    verify(f"reconcile_{kind}", recover)
            if instance := self.resources.get("instance"):
                verify("instance", lambda: self.release_instance(instance))
            if "instance" in self.intents and self.intents["instance"]["state"] != "rejected":
                verify("disks", self.release_disks)
            for kind in ("security_group", "vswitch", "vpc"):
                if resource_id := self.resources.get(kind):
                    verify(kind, lambda kind=kind, resource_id=resource_id: self.release_network_resource(kind, resource_id))
        finally:
            if originals := self.state.get("assistant_original"):
                verify("assistant", lambda: self.set_session(originals))
        return all(outcome["status"] == "verified" for outcome in outcomes.values())

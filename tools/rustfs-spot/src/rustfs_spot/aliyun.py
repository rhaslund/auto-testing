"""Use an existing Alibaba Cloud CLI profile for ECS and VPC requests."""

from __future__ import annotations

from decimal import Decimal
import json
import subprocess
import time


OPERATIONS = frozenset({
    ("sts", "GetCallerIdentity"),
    ("ecs", "DescribeAvailableResource"),
    ("ecs", "DescribeImages"),
    ("ecs", "DescribeInstanceTypes"),
    ("ecs", "DescribePrice"),
})
RETRYABLE_CODES = {"Throttling", "Throttling.User", "Throttling.Api", "ServiceUnavailable", "InternalError"}


class CloudError(Exception):
    def __init__(self, operation: str, code: str, request_id: str | None = None):
        self.operation = operation
        self.code = code
        self.request_id = request_id
        message = f"{operation}: {code}"
        if request_id:
            message += f" (request {request_id})"
        super().__init__(message)

    def as_dict(self) -> dict:
        return {"operation": self.operation, "error_code": self.code, "request_id": self.request_id}


def error_result(result: subprocess.CompletedProcess, operation: str) -> CloudError:
    for output in (result.stderr, result.stdout):
        for line in output.splitlines():
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(data, dict):
                code = data.get("error_code") or data.get("Code")
                if not code and data.get("recovery", {}).get("action") in ("search_parameter", "search_api"):
                    code = "InvalidCLIArgument"
                code = code or f"CLIExit{result.returncode}"
                return CloudError(operation, code, data.get("request_id") or data.get("RequestId"))
    return CloudError(operation, f"CLIExit{result.returncode}")


class Aliyun:
    operations = OPERATIONS

    def __init__(self, profile: str):
        self.profile = profile

    def query(self, service: str, operation: str, region: str | None = None, **parameters) -> dict:
        if (service, operation) not in self.operations:
            raise ValueError(f"Operation {service}:{operation} is outside the client allowlist.")
        command = ["aliyun", service, operation, "--profile", self.profile]
        if region is not None:
            command.extend(("--region", region))
        for key, value in parameters.items():
            if value is not None:
                command.extend((f"--{key}", str(value)))

        for attempt in range(3):
            try:
                result = subprocess.run(command, capture_output=True, text=True, timeout=20)
            except FileNotFoundError as error:
                raise CloudError(operation, "AliyunCLINotFound") from error
            except subprocess.TimeoutExpired as error:
                raise CloudError(operation, "CLITimeout") from error
            if result.returncode == 0:
                try:
                    response = json.loads(result.stdout, parse_float=Decimal)
                except json.JSONDecodeError as error:
                    raise CloudError(operation, "InvalidJSONResponse") from error
                if not isinstance(response, dict):
                    raise CloudError(operation, "InvalidObjectResponse")
                return response
            failure = error_result(result, operation)
            if failure.code not in RETRYABLE_CODES or attempt == 2:
                raise failure
            time.sleep(0.5 * 2 ** attempt)
        raise AssertionError("Unreachable retry state")


class LifecycleAPI(Aliyun):
    operations = OPERATIONS | {
        ("ecs", action) for action in (
            "RunInstances", "DescribeInstances", "DeleteInstances", "DescribeDisks", "DeleteDisk",
            "CreateSecurityGroup", "AuthorizeSecurityGroup", "DescribeSecurityGroups", "DescribeSecurityGroupAttribute",
            "DeleteSecurityGroup", "DescribeCloudAssistantStatus", "DescribeCloudAssistantSettings",
            "modify-cloud-assistant-settings", "ModifyInstanceNetworkSpec",
        )
    } | {
        ("vpc", action) for action in (
            "CreateVpc", "DescribeVpcs", "DeleteVpc", "CreateVSwitch", "DescribeVSwitches", "DeleteVSwitch",
        )
    }

    def dry_run(self, service: str, operation: str, region: str, parameters: dict) -> dict:
        if (service, operation) not in {("ecs", "RunInstances"), ("vpc", "CreateVpc")}:
            raise ValueError(f"{operation} does not have a supported cloud DryRun.")
        try:
            self.query(service, operation, region, **{**parameters, "DryRun": "true"})
        except CloudError as error:
            if error.code == "DryRunOperation":
                return error.as_dict()
            raise
        raise CloudError(operation, "MissingDryRunOperation")

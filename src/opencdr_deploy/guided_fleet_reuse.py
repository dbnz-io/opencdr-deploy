"""Read-only verification of an installed Fleet for regional Core onboarding."""

from __future__ import annotations

from urllib.parse import urlsplit

import boto3
from botocore.exceptions import ClientError

from . import guided_install as guide
from .enrollment_discovery import READ_CONFIG
from .fleet_api import FleetAPI, FleetManagerError, endpoint

SCOPE = {"profile", "account_id", "region", "stage"}
FIELDS = SCOPE | {"source", "api_url", "stack_id", "principal_id", "read_roles", "role_ids"}
LOGICAL_ROLE = {
    "PollRoleArn": "PollIamRoleLambdaExecution",
    "DetectionPollRoleArn": "DetectionPollIamRoleLambdaExecution",
    "ManagementObserverRoleArn": "ManagementObserverIamRoleLambdaExecution",
}
ROLE_ID = r"AROA[A-Z0-9]{12,64}"
PRINCIPAL_ID = r"(?:AIDA|AROA)[A-Z0-9]{12,64}"
DENIAL_CODES = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"}


def stack_name(target):
    return "opencdr-fleet-manager-" + target["stage"]


class FleetRollbackError(FleetManagerError):
    """An exact Fleet stack rolled back an update and needs operator review."""


def rollback_message(target):
    return (
        f"Fleet Manager update rolled back (UPDATE_ROLLBACK_COMPLETE). "
        f"In AWS account {target['account_id']} · {target['region']}, open CloudFormation → "
        f"{stack_name(target)} → Events and review the first failed resource with your "
        "AWS administrator. Keep the plan and receipts. Resume the saved installation "
        "after an approved repair returns this same stack to UPDATE_COMPLETE. "
        "Do not create a replacement stack."
    )


def scope(target):
    for key, pattern in {
        "profile": guide.PROFILE,
        "account_id": r"[0-9]{12}",
        "region": guide.REGION,
        "stage": r"[a-z][a-z0-9-]{0,31}",
    }.items():
        guide.require(guide.matches(pattern, target.get(key)), f"Invalid existing Fleet {key}")
    guide.require(
        not target["region"].startswith("us-gov-"), "Use an existing Fleet in a commercial Region"
    )
    return {key: target[key] for key in SCOPE}


def valid_stack_id(value, target):
    return (
        isinstance(value, str)
        and value.startswith(guide.stack_prefix(target, stack_name(target)))
        and guide.matches(r"[A-Za-z0-9-]{1,128}", value.rsplit("/", 1)[-1])
    )


def normalize(target):
    guide.require(
        isinstance(target, dict) and set(target) == FIELDS and target["source"] == "existing",
        "Use the exact verified existing Fleet binding",
    )
    bound = scope(target)
    url = endpoint(target["api_url"], target["region"], target["stage"])
    roles, ids = target["read_roles"], target["role_ids"]
    guide.require(
        valid_stack_id(target["stack_id"], target)
        and guide.matches(PRINCIPAL_ID, target["principal_id"])
        and isinstance(roles, dict)
        and set(roles) == set(LOGICAL_ROLE)
        and all(
            guide.matches(guide.ROLE, value)
            and value.startswith(f"arn:aws:iam::{bound['account_id']}:role/")
            for value in roles.values()
        )
        and len(set(roles.values())) == len(LOGICAL_ROLE)
        and isinstance(ids, dict)
        and set(ids) == set(LOGICAL_ROLE)
        and all(guide.matches(ROLE_ID, item) for item in ids.values())
        and len(set(ids.values())) == len(LOGICAL_ROLE),
        "Invalid physical stack, principal, or native read role identity for existing Fleet",
    )
    return {**target, "api_url": url}


def caller(session, target):
    value = session.client("sts", config=READ_CONFIG).get_caller_identity()
    user_id = value.get("UserId")
    arn = value.get("Arn")
    account = target["account_id"]
    principal, separator, suffix = (
        user_id.partition(":") if isinstance(user_id, str) else ("", "", "")
    )
    parts = arn.split(":", 5) if isinstance(arn, str) else []
    guide.require(
        value.get("Account") == account
        and guide.matches(PRINCIPAL_ID, principal)
        and len(parts) == 6
        and parts[:2] == ["arn", "aws"]
        and parts[3:5] == ["", account]
        and (
            principal.startswith("AROA")
            and parts[2] == "sts"
            and parts[5].startswith("assumed-role/")
            and separator
            and parts[5].rsplit("/", 1)[-1] == suffix
            or principal.startswith("AIDA")
            and parts[2] == "iam"
            and parts[5].startswith("user/")
            and not separator
        ),
        "Use a named IAM role or user in the reviewed Fleet account",
    )
    return principal


def scoped_read(permission, operation, *args, **kwargs):
    try:
        return operation(*args, **kwargs)
    except ClientError as error:
        details = error.response.get("Error", {})
        if details.get("Code") not in DENIAL_CODES:
            raise
        message = str(details.get("Message", "")).casefold()
        policy = (
            " AWS reported a service control policy denial."
            if any(
                item in message
                for item in (
                    "explicit deny in a service control policy",
                    "no service control policy allows",
                )
            )
            else ""
        )
        raise FleetManagerError(
            f"AWS denied {permission} for the selected Fleet.{policy}"
        ) from None


def stack_resource(cfn, stack_id, logical_id, resource_type):
    detail = scoped_read(
        "cloudformation:DescribeStackResource",
        cfn.describe_stack_resource,
        StackName=stack_id,
        LogicalResourceId=logical_id,
    ).get("StackResourceDetail", {})
    guide.require(
        detail.get("StackId") == stack_id
        and detail.get("LogicalResourceId") == logical_id
        and detail.get("ResourceType") == resource_type
        and isinstance(detail.get("PhysicalResourceId"), str),
        f"The verified Fleet stack does not own {logical_id}",
    )
    return detail["PhysicalResourceId"]


def observe(target, requested_url, expected_stack_id=None, *, original=None):
    """Resolve exact physical AWS identities and prove read access at the administrator API."""
    validate = scope(target)
    session = boto3.Session(profile_name=validate["profile"], region_name=validate["region"])
    principal = caller(session, validate)
    guide.require(
        original is None or principal == original["principal_id"],
        "The AWS principal for the reviewed Fleet connection changed",
    )
    cfn = session.client("cloudformation", config=READ_CONFIG)
    remote = scoped_read(
        "cloudformation:DescribeStacks",
        guide.described_stack,
        cfn,
        expected_stack_id or stack_name(validate),
    )
    guide.require(
        remote is not None
        and valid_stack_id(remote.get("StackId"), validate)
        and remote.get("StackName") == stack_name(validate)
        and (expected_stack_id is None or remote["StackId"] == expected_stack_id),
        "The selected Fleet physical stack is unavailable or changed",
    )
    # A rollback state alone identifies neither the failed operation nor the restored trust.
    if remote.get("StackStatus") == "UPDATE_ROLLBACK_COMPLETE":
        raise FleetRollbackError(rollback_message(validate))
    guide.require(
        remote.get("StackStatus") in {"CREATE_COMPLETE", "UPDATE_COMPLETE"},
        "The selected Fleet physical stack is unavailable or changed",
    )
    pinned_stack_id = remote["StackId"]
    outputs = {}
    for row in remote.get("Outputs", []):
        key = row["OutputKey"]
        if key in {*LOGICAL_ROLE, "FleetManagerApiUrl"}:
            guide.require(key not in outputs, f"Duplicate Fleet stack output: {key}")
            outputs[key] = row.get("OutputValue")
    url = endpoint(outputs.get("FleetManagerApiUrl", ""), validate["region"], validate["stage"])
    if requested_url is not None:
        guide.require(
            url == endpoint(requested_url, validate["region"], validate["stage"]),
            "Named Fleet endpoint differs from the current CloudFormation output",
        )
    api_id = stack_resource(cfn, pinned_stack_id, "ApiGatewayRestApi", "AWS::ApiGateway::RestApi")
    guide.require(
        urlsplit(url).hostname.split(".", 1)[0] == api_id,
        "Fleet API endpoint is outside the selected physical stack",
    )
    iam = session.client("iam", config=READ_CONFIG)
    roles, ids = {}, {}
    for output, logical_id in LOGICAL_ROLE.items():
        arn = outputs.get(output)
        guide.require(
            guide.matches(guide.ROLE, arn)
            and arn.startswith(f"arn:aws:iam::{validate['account_id']}:role/"),
            f"The selected Fleet does not export a supported {output}",
        )
        name = arn.rsplit("/", 1)[-1]
        guide.require(
            stack_resource(cfn, pinned_stack_id, logical_id, "AWS::IAM::Role") == name,
            f"The selected Fleet stack does not own the exported {output}",
        )
        readback = scoped_read("iam:GetRole", iam.get_role, RoleName=name).get("Role", {})
        guide.require(
            readback.get("Arn") == arn and guide.matches(ROLE_ID, readback.get("RoleId")),
            f"Cannot verify the exact IAM identity for {output}",
        )
        roles[output], ids[output] = arn, readback["RoleId"]

    binding = normalize(
        {
            **validate,
            "source": "existing",
            "api_url": url,
            "stack_id": pinned_stack_id,
            "principal_id": principal,
            "read_roles": roles,
            "role_ids": ids,
        }
    )
    guide.require(
        original is None or binding == original, "The reviewed Fleet identity or read roles changed"
    )
    api = FleetAPI(
        {
            **validate,
            "api_url": url,
            "security_account_id": validate["account_id"],
            "access": "administrator",
        },
        session,
    )
    try:
        api.verify()
        code, value = api.request("GET", "/v1/agents?limit=1")
    except FleetManagerError as error:
        raise FleetManagerError(
            "Cannot verify the existing Fleet administrator API. "
            "Check execute-api:Invoke for GET /management/administrator/v1/status "
            "and GET /management/administrator/v1/agents."
        ) from error
    guide.require(
        code == 200 and isinstance(value, dict) and isinstance(value.get("items"), list),
        "Cannot read registrations. Check execute-api:Invoke for "
        "GET /management/administrator/v1/agents.",
    )
    return binding, cfn, remote, api


def verify(target):
    original = normalize(target)
    _, cfn, stack, api = observe(
        original, original["api_url"], original["stack_id"], original=original
    )
    return cfn, stack, api


def named(registry_path, name, profile):
    from .cli import load_registry
    from .fleet_manager import selected

    return resolve_target(selected(load_registry(registry_path), name), profile)


def resolve_target(saved, profile):
    guide.require(isinstance(saved, dict), "Use an existing Fleet connection")
    target = {
        "profile": profile,
        "account_id": saved.get("security_account_id"),
        "region": saved.get("region"),
        "stage": saved.get("stage"),
    }
    guide.require(
        isinstance(saved.get("api_url"), str) and bool(saved["api_url"]),
        "The selected name does not have a verified Fleet API endpoint",
    )
    original, _, _, _ = observe(target, saved["api_url"])
    return original

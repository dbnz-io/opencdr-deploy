"""Observe a later service-managed Core StackSet member using a separate scope pin.

The caller must obtain the scope digest through its independent review process.
This reader performs only AWS reads; its receipt grants no mutation authority.
"""

from __future__ import annotations

from datetime import UTC, datetime

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from . import stackset_deploy as deploy
from .deployment_template import digest
from .fleet_api import FleetManagerError
from .stackset_activation import STACK_ID as MEMBER_STACK_ID
from .stackset_activation import caller_identity

SCOPE_SCHEMA = "opencdr.future-stackset-evidence-scope/v1"
EVIDENCE_SCHEMA = "opencdr.future-stackset-member-evidence/v1"
ORGANIZATION = r"o-[a-z0-9]{10,32}"
ROOT = r"r-[a-z0-9]{4,32}"
OPERATION = r"[A-Za-z0-9][A-Za-z0-9-]{0,127}"
ISO_UTC = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z"
SCOPE_FIELDS = {
    "schema",
    "organization_id",
    "management_account_id",
    "organization_root_id",
    "target_ids",
    "regions",
    "reader_account_id",
    "call_as",
    "stack_set_arn",
    "initial_create_operation_id",
    "stage",
    "release_manifest_sha256",
    "template_sha256",
    "parameters_sha256",
    "effective_at",
    "expires_at",
}
SCOPE_PATTERNS = {
    "organization_id": ORGANIZATION,
    "management_account_id": deploy.ACCOUNT,
    "organization_root_id": ROOT,
    "reader_account_id": deploy.ACCOUNT,
    "stage": deploy.STAGE,
    "initial_create_operation_id": OPERATION,
    "release_manifest_sha256": deploy.HASH,
    "template_sha256": deploy.HASH,
    "parameters_sha256": deploy.HASH,
    "effective_at": ISO_UTC,
    "expires_at": ISO_UTC,
}


def _utc_now():
    return datetime.now(UTC)


def _read_scope(value, pin):
    deploy.require(
        isinstance(value, dict)
        and set(value) == SCOPE_FIELDS
        and value["schema"] == SCOPE_SCHEMA
        and all(deploy.matches(pattern, value[key]) for key, pattern in SCOPE_PATTERNS.items())
        and deploy.matches(deploy.HASH, pin),
        "Use the versioned future-member evidence scope and its independent digest",
    )
    targets = deploy.sorted_strings(value["target_ids"], f"(?:{deploy.OU}|{ROOT})", 1, 50)
    regions = deploy.sorted_strings(value["regions"], deploy.REGION, 1, 50)
    root = value["organization_root_id"]
    deploy.require(
        all(target == root or target.startswith(f"ou-{root[2:]}-") for target in targets),
        "Reviewed target IDs do not belong to the pinned organization root",
    )
    arn = value["stack_set_arn"]
    parts = arn.split(":", 5) if isinstance(arn, str) and len(arn) <= 300 else []
    deploy.require(
        len(parts) == 6
        and parts[0] == "arn"
        and parts[2] == "cloudformation"
        and deploy.matches(deploy.REGION, parts[3])
        and parts[1] == deploy.partition(parts[3])
        and parts[4] == value["management_account_id"]
        and parts[5].startswith("stackset/")
        and deploy.matches(deploy.STACK_ID, parts[5][9:])
        and all(deploy.partition(region) == parts[1] for region in regions),
        "Reviewed StackSet ARN and Regions must match the management account and partition",
    )
    deploy.require(
        value["call_as"] in ("SELF", "DELEGATED_ADMIN")
        and (value["call_as"] == "SELF")
        == (value["reader_account_id"] == value["management_account_id"]),
        "Reviewed StackSet reader account and CallAs do not match",
    )
    deploy.require(digest(value) == pin, "Future-member evidence scope digest mismatch")
    try:
        effective_at = datetime.fromisoformat(value["effective_at"])
        expires_at = datetime.fromisoformat(value["expires_at"])
    except ValueError:
        raise FleetManagerError("Invalid future-member evidence scope dates") from None
    deploy.require(
        effective_at <= _utc_now() < expires_at,
        "Future-member evidence scope is outside its reviewed time window",
    )
    return {**value, "target_ids": targets, "regions": regions}, parts, effective_at, expires_at


def _account_path(organizations, scope, account_id, partition):
    org = organizations.describe_organization()["Organization"]
    deploy.require(
        org.get("Id") == scope["organization_id"]
        and org.get("MasterAccountId") == scope["management_account_id"]
        and org.get("FeatureSet") == "ALL",
        "AWS Organizations identity does not match the reviewed scope",
    )
    roots = deploy.pages(organizations.list_roots, "Roots")
    root = scope["organization_root_id"]
    deploy.require(
        len(roots) == 1 and roots[0].get("Id") == root,
        "AWS Organizations root does not match the reviewed scope",
    )
    account = organizations.describe_account(AccountId=account_id)["Account"]
    expected_arn = (
        f"arn:{partition}:organizations::{scope['management_account_id']}:"
        f"account/{scope['organization_id']}/{account_id}"
    )
    deploy.require(
        account.get("Id") == account_id
        and account.get("Arn") == expected_arn
        and account.get("State", account.get("Status")) == "ACTIVE",
        "AWS account is not verified as active in the reviewed organization",
    )
    child, path = account_id, []
    for _ in range(12):
        parents = deploy.pages(organizations.list_parents, "Parents", ChildId=child)
        deploy.require(len(parents) == 1, "AWS account ancestry is incomplete or ambiguous")
        parent = parents[0]
        child = parent.get("Id")
        if child == root and parent.get("Type") == "ROOT":
            return [*path, root]
        deploy.require(
            parent.get("Type") == "ORGANIZATIONAL_UNIT"
            and deploy.matches(deploy.OU, child)
            and child.startswith(f"ou-{root[2:]}-")
            and child not in path,
            "AWS account ancestry is incomplete or ambiguous",
        )
        path.append(child)
    raise FleetManagerError("AWS account ancestry exceeded the read budget")


def _verify_stack_set(cfn, request, scope, partition):
    current = cfn.describe_stack_set(**request)["StackSet"]
    auto = current.get("AutoDeployment") or {}
    stack_set_id = request["StackSetName"]
    deploy.require(
        current.get("StackSetId") == stack_set_id
        and current.get("StackSetARN") == scope["stack_set_arn"]
        and current.get("StackSetName") == stack_set_id.split(":", 1)[0]
        and current.get("Status") == "ACTIVE"
        and current.get("PermissionModel") == "SERVICE_MANAGED"
        and auto.get("Enabled") is True
        and auto.get("RetainStacksOnAccountRemoval") is True
        and auto.get("DependsOn", []) == []
        and deploy.service_managed_roles_match(current, partition, scope["management_account_id"]),
        "Current StackSet identity or automatic retention settings differ from the reviewed scope",
    )
    deploy.require(
        sorted(current.get("OrganizationalUnitIds", [])) == scope["target_ids"]
        and sorted(current.get("Regions", [])) == scope["regions"],
        "Current StackSet target IDs or observed Regions differ from the reviewed scope",
    )
    template, parameters, tags = deploy.current_definition(current)
    deploy.require(
        digest(template) == scope["template_sha256"]
        and digest(parameters) == scope["parameters_sha256"]
        and parameters.get("Stage") == scope["stage"]
        and tags.get("opencdr:manager") == "opencdr-deploy-stacksets-v1"
        and tags.get("opencdr:created-by-plan") == scope["initial_create_operation_id"]
        and tags.get("opencdr:release-sha256") == scope["release_manifest_sha256"]
        and tags.get("opencdr:template-sha256") == scope["template_sha256"],
        "Current StackSet release, template, parameters or ownership differ from review",
    )
    return current.get("AdministrationRoleARN"), current.get("ExecutionRoleName")


def _read_create(cfn, request, operation_id):
    request = {**request, "OperationId": operation_id}
    operation = cfn.describe_stack_set_operation(**request)["StackSetOperation"]
    created, completed = operation.get("CreationTimestamp"), operation.get("EndTimestamp")
    deploy.require(
        operation.get("OperationId") == operation_id
        and operation.get("StackSetId") == request["StackSetName"]
        and operation.get("Action") == "CREATE"
        and operation.get("Status") == "SUCCEEDED"
        and all(
            isinstance(value, datetime) and value.utcoffset() is not None
            for value in (created, completed)
        )
        and created <= completed,
        "AWS did not report the exact completed StackSet CREATE operation",
    )
    return (
        operation,
        created,
        completed,
        deploy.pages(cfn.list_stack_set_operation_results, "Summaries", MaxResults=100, **request),
    )


def _member(cfn, request, account_id, region, partition, operation_id, target_id):
    instance = cfn.describe_stack_instance(
        **request, StackInstanceAccount=account_id, StackInstanceRegion=region
    )["StackInstance"]
    stack = instance.get("StackId")
    prefix = f"arn:{partition}:cloudformation:{region}:{account_id}:stack/"
    deploy.require(
        instance.get("StackSetId") == request["StackSetName"]
        and instance.get("Account") == account_id
        and instance.get("Region") == region
        and instance.get("OrganizationalUnitId") == target_id
        and instance.get("LastOperationId") == operation_id
        and instance.get("Status") == "CURRENT"
        and instance.get("StackInstanceStatus", {}).get("DetailedStatus") == "SUCCEEDED"
        and instance.get("ParameterOverrides", []) == []
        and isinstance(stack, str)
        and stack.startswith(prefix)
        and deploy.matches(MEMBER_STACK_ID, stack[len(prefix) :]),
        "Current StackSet instance does not match the completed later member operation",
    )
    return stack


def observe_future_stackset_member(
    *, scope, scope_sha256, profile, account_id, region, operation_id, session=None
):
    """Bind one later account/Region to fresh Organizations and StackSets records."""
    scope, arn, effective_at, expires_at = _read_scope(scope, scope_sha256)
    original_id = scope["initial_create_operation_id"]
    deploy.require(
        isinstance(profile, str)
        and bool(profile.strip())
        and deploy.matches(deploy.ACCOUNT, account_id)
        and account_id != scope["management_account_id"]
        and region in scope["regions"]
        and deploy.matches(OPERATION, operation_id)
        and operation_id != original_id,
        "Use an explicit reader and exact later operation for a reviewed account and Region",
    )
    partition, admin_region, stack_set_id = arn[1], arn[3], arn[5][9:]
    request = {"StackSetName": stack_set_id, "CallAs": scope["call_as"]}
    try:
        aws = session or boto3.Session(profile_name=profile, region_name=admin_region)
        identity = caller_identity(aws, scope["reader_account_id"], admin_region)
        org = aws.client("organizations", region_name=admin_region, config=deploy.CONFIG)
        cfn = aws.client("cloudformation", region_name=admin_region, config=deploy.CONFIG)
        path = _account_path(org, scope, account_id, partition)
        approved = [unit for unit in path if unit in scope["target_ids"]]
        deploy.require(approved, "AWS account ancestry is outside the reviewed targets")
        roles = _verify_stack_set(cfn, request, scope, partition)

        initial, _, initial_end, initial_rows = _read_create(cfn, request, original_id)
        deployed = initial.get("DeploymentTargets", {}).get("OrganizationalUnitIds", [])
        deploy.require(
            initial_end <= effective_at
            and sorted(deployed) == scope["target_ids"]
            and {row.get("Region") for row in initial_rows} == set(scope["regions"])
            and len({(row.get("Account"), row.get("Region")) for row in initial_rows})
            == len(initial_rows)
            and all(
                deploy.matches(deploy.ACCOUNT, row.get("Account"))
                and row["Account"] != account_id
                and row.get("Status") == "SUCCEEDED"
                for row in initial_rows
            ),
            "Original deployment scope is unverified or included this account",
        )
        _, later_start, later_end, later_rows = _read_create(cfn, request, operation_id)
        results = [
            row
            for row in later_rows
            if row.get("Account") == account_id and row.get("Region") == region
        ]
        deploy.require(
            len(results) == 1
            and results[0].get("Status") == "SUCCEEDED"
            and effective_at <= later_start <= later_end <= _utc_now(),
            "No successful result for this exact member in the reviewed time window",
        )
        target_id = results[0].get("OrganizationalUnitId")
        deploy.require(
            target_id in path[: path.index(approved[-1]) + 1],
            "The later operation's member target is outside the reviewed ancestry",
        )
        stack = _member(cfn, request, account_id, region, partition, operation_id, target_id)
        deploy.require(
            _verify_stack_set(cfn, request, scope, partition) == roles
            and _account_path(org, scope, account_id, partition) == path
            and caller_identity(aws, scope["reader_account_id"], admin_region)["Arn"]
            == identity["Arn"]
            and _member(cfn, request, account_id, region, partition, operation_id, target_id)
            == stack,
            "AWS member, scope or reader changed during observation",
        )
        observed_at = _utc_now()
        deploy.require(observed_at < expires_at, "The evidence scope expired during observation")
    except (
        BotoCoreError,
        ClientError,
        KeyError,
        TypeError,
        AttributeError,
        ValueError,
        RecursionError,
    ):
        raise FleetManagerError("AWS could not verify the reviewed later StackSet member") from None
    return {
        "schema": EVIDENCE_SCHEMA,
        "scope_sha256": scope_sha256,
        "observed_at": observed_at.isoformat(),
        "organization_id": scope["organization_id"],
        "account_id": account_id,
        "organizational_path": path,
        "matched_target_ids": approved,
        "operation_target_id": target_id,
        "region": region,
        "stage": scope["stage"],
        "stack_set_arn": scope["stack_set_arn"],
        "initial_create_operation_id": original_id,
        "operation_id": operation_id,
        "operation_completed_at": later_end.astimezone(UTC).isoformat(),
        "operation_origin": "unknown",
        "stack_arn": stack,
        "release_manifest_sha256": scope["release_manifest_sha256"],
        "template_sha256": scope["template_sha256"],
        "parameters_sha256": scope["parameters_sha256"],
        "atomic_snapshot": False,
        "stackset_deployment_verified": True,
        "runtime_verified": False,
        "core_activation_verified": False,
        "fleet_registration_verified": False,
    }

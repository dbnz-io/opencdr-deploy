"""Remove one reviewed, service-managed Core instance. Never delete the StackSet."""

from dataclasses import replace

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from . import guided_install as guide
from . import stackset_activation as activation
from . import stackset_deploy as deploy
from .fleet_api import FleetManagerError
from .stackset_upgrade import principal

_TOKEN = r"[A-Za-z0-9][A-Za-z0-9-]{0,127}"


def local_review(row, args, config, record):
    """Validate the member, native plan and deployment receipt without AWS calls."""
    guide.require(
        row.source == "stackset"
        and row.part == args.part == record.get("part") == "core"
        and row.path == args.plan
        and row.plan_sha256 == args.plan_sha256 == record.get("plan_sha256")
        and row.account_id == args.account_id
        and row.stack_id
        and config.get("mode") == "organization"
        and record.get("kind") == "stackset",
        "Select an original Core StackSet installation with a recorded physical stack ID.",
    )
    native = guide.native_args(args, config, record)
    plan = deploy.read_plan(native.plan, native.plan_sha256)
    original = plan["scope"]
    account, region = row.account_id, row.region
    prefix = f"arn:{deploy.partition(region)}:cloudformation:{region}:{account}:stack/"
    guide.require(
        account in original["target_account_id"]
        and region == original["region"]
        and row.stage == original["stage"]
        and row.stack_id.startswith(prefix)
        and deploy.matches(activation.STACK_ID, row.stack_id.removeprefix(prefix)),
        "The selected stack differs from the original account, Region or environment.",
    )
    path = guide.companion(args.plan, "core", "stackset-receipt.json")
    _, pin = guide.read_pinned_json(path, private=True)
    receipt = activation.read_receipt(path, pin)
    arn, op = receipt["stack_set_arn"], plan["plan_id"]
    guide.require(
        receipt["operation_id"] == op
        and receipt["targets"]
        == [
            {"account_id": member, "region": region, "state": "succeeded"}
            for member in original["target_account_id"]
        ]
        and isinstance(arn, str)
        and arn.startswith(deploy.set_arn_prefix(original))
        and deploy.known_set_id(arn.removeprefix(deploy.set_arn_prefix(original)), original),
        "The original StackSet deployment receipt does not match the reviewed scope.",
    )
    return native, plan, receipt, pin


def _context(row, args, config, record):
    native, plan, receipt, pin = local_review(row, args, config, record)
    original = plan["scope"]
    account, region = row.account_id, row.region
    arn, op = receipt["stack_set_arn"], plan["plan_id"]
    ou = plan["organizational_parents"][account]
    member = {
        **original,
        "stack_set_arn": arn,
        "organizational_unit_id": [ou],
        "target_account_id": [account],
    }
    admin = boto3.Session(profile_name=native.profile, region_name=region)
    identity = activation.caller_identity(admin, original["account_id"], region)
    scope = {
        "stack_set_arn": arn,
        "account_id": account,
        "region": region,
        "organizational_unit_id": ou,
        "stack_id": row.stack_id,
        "call_as": original["call_as"],
        "admin_account_id": original["account_id"],
        "admin_profile": native.profile,
        "admin_principal": principal(identity),
        "plan_sha256": args.plan_sha256,
        "native_plan_sha256": native.plan_sha256,
        "receipt_sha256": pin,
        "operation_id": op,
        "template_sha256": plan["artifact"]["template_sha256"],
    }
    deploy.verify_organization(admin.client("organizations", config=deploy.CONFIG), member)
    cfn = admin.client("cloudformation", config=deploy.CONFIG)
    current = deploy.describe_set(cfn, member)
    guide.require(current is not None, "The original StackSet is unavailable.")
    template, parameters, tags = deploy.current_definition(current)
    guide.require(
        tags == deploy.owned_tags(plan["artifact"], original, op, op)
        and deploy.digest(template) == scope["template_sha256"]
        and parameters == deploy.expected_parameters(template, plan["artifact"]),
        "The StackSet definition or ownership changed since installation.",
    )
    reviewed = activation.ReviewedStackSet(plan, receipt, admin, identity, current, frozenset({op}))
    return scope, reviewed, cfn, native, member


def _inspect(row, args, config, record, *, token=None):
    scope, reviewed, cfn, native, member = _context(row, args, config, record)
    guide.require(
        deploy.observe(native, reviewed.admin_session) == reviewed.receipt,
        "AWS no longer confirms the original StackSet creation and its member results.",
    )
    # Siblings may already have been removed. Never require deleting a whole cohort.
    operations = deploy.pages(
        cfn.list_stack_set_operations, "Summaries", **deploy.client_request(member), MaxResults=100
    )
    from .core_config_update import history, member_proof

    configured = history(cfn, reviewed.current, reviewed.plan, operations)
    if configured:
        reviewed = replace(reviewed, configured=configured)
    ids = set()
    for item in operations:
        key = item.get("OperationId")
        original = key == scope["operation_id"]
        guide.require(
            deploy.matches(_TOKEN, key)
            and key not in ids
            and key != token
            and item.get("Status") == "SUCCEEDED"
            and (
                item.get("Action") == "CREATE"
                if original
                else item.get("Action") in ("DELETE", "DETECT_DRIFT") or key in configured
            ),
            "A conflicting, incomplete or unrecognized StackSet operation blocks removal.",
        )
        ids.add(key)
    guide.require(scope["operation_id"] in ids, "The original StackSet operation is missing.")
    instances = deploy.pages(
        cfn.list_stack_instances,
        "Summaries",
        **deploy.client_request(member),
        StackInstanceAccount=row.account_id,
        StackInstanceRegion=row.region,
    )
    proof = member_proof(configured, row.account_id)
    last = instances[0].get("LastOperationId") if len(instances) == 1 else None
    guide.require(
        len(instances) == 1
        and instances[0].get("StackSetId") == reviewed.current["StackSetId"]
        and instances[0].get("Account") == row.account_id
        and instances[0].get("Region") == row.region
        and instances[0].get("StackId") == row.stack_id
        and instances[0].get("OrganizationalUnitId") == scope["organizational_unit_id"]
        and (configured.get(last) == proof if proof else last == scope["operation_id"])
        and instances[0].get("Status") == "CURRENT"
        and instances[0].get("DriftStatus", "NOT_CHECKED") in ("IN_SYNC", "NOT_CHECKED"),
        "StackSet inventory is ambiguous, drifted or inconsistent with the reviewed member.",
    )
    activation.verify_member_recovery(reviewed.admin_session, reviewed.scope, row.stack_id)
    # DeleteStackInstances cannot accept a physical StackId. Check it immediately before use.
    guide.require(
        reviewed.member_arn(row.account_id, row.region) == row.stack_id,
        "The selected member stack has been replaced since installation.",
    )
    return scope, cfn, member


def inspect_member(row, args, config, record):
    """Return only JSON-safe, exact-target review evidence."""
    return _inspect(row, args, config, record)[0]


def start_member(row, args, config, record, scope, token, *, before_submit):
    """Submit once using the caller's journaled ID. Never broaden the target on failure."""
    guide.require(deploy.matches(_TOKEN, token), "Invalid removal operation ID.")
    fresh, cfn, member = _inspect(row, args, config, record, token=token)
    guide.require(fresh == scope, "The StackSet member changed after review.")
    request = {
        **deploy.client_request(member),
        **deploy.deployment_targets(member),
        "RetainStacks": False,
        "OperationId": token,
    }
    # Preflight failures remain retryable. The caller must durably claim this operation
    # or raise here. Once claimed, lost acknowledgments are handled by readback only.
    before_submit()
    result = cfn.delete_stack_instances(**request)
    guide.require(
        result.get("OperationId") == token,
        "AWS did not confirm the original StackSet removal operation ID.",
    )


def member_status(row, args, config, record, scope, token):
    """Require the exact delete, sole successful result and a missing instance association."""
    try:
        fresh, reviewed, cfn, _, member = _context(row, args, config, record)
        if fresh != scope or not deploy.matches(_TOKEN, token) or token == fresh["operation_id"]:
            return "unknown"
        request = deploy.client_request(member)
        op = cfn.describe_stack_set_operation(**request, OperationId=token)["StackSetOperation"]
        if (
            op.get("OperationId") != token
            or op.get("StackSetId") != reviewed.current["StackSetId"]
            or op.get("Action") != "DELETE"
            or op.get("RetainStacks") is not False
            or op.get("DeploymentTargets") != deploy.deployment_targets(member)["DeploymentTargets"]
        ):
            return "unknown"
        if op.get("Status") in deploy.IN_PROGRESS:
            return "pending"
        if op.get("Status") in ("FAILED", "STOPPED"):
            return "failed"
        if op.get("Status") != "SUCCEEDED":
            return "unknown"
        rows = deploy.pages(
            cfn.list_stack_set_operation_results,
            "Summaries",
            **request,
            OperationId=token,
            MaxResults=100,
        )
        if (
            len(rows) != 1
            or rows[0].get("Account") != row.account_id
            or rows[0].get("Region") != row.region
            or rows[0].get("Status") != "SUCCEEDED"
            or rows[0].get("OrganizationalUnitId", fresh["organizational_unit_id"])
            != fresh["organizational_unit_id"]
        ):
            return "unknown"
        instance = dict(
            request, StackInstanceAccount=row.account_id, StackInstanceRegion=row.region
        )
        try:
            cfn.describe_stack_instance(**instance)
        except ClientError as exc:
            missing = ("StackInstanceNotFound", "StackInstanceNotFoundException")
            if deploy.error_code(exc) in missing and not deploy.pages(
                cfn.list_stack_instances, "Summaries", **instance
            ):
                return "complete"
        return "unknown"
    except (
        BotoCoreError,
        ClientError,
        FleetManagerError,
        OSError,
        KeyError,
        ValueError,
        AttributeError,
        TypeError,
    ):
        return "unknown"

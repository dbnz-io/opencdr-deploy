"""Read-only context for an original, unsuccessful guided StackSet creation.

Never convert operation history, resource counts or a candidate S3 policy into
authority to deploy, remove, adopt or activate a member.
"""

from botocore.exceptions import BotoCoreError, ClientError

from . import guided_install as guide
from . import stackset_deploy as deploy
from .fleet_api import FleetManagerError
from .stackset_activation import STACK_ID
from .stackset_runtime_access import require_runtime_readers

_UNAVAILABLE = (
    BotoCoreError,
    ClientError,
    FleetManagerError,
    OSError,
    KeyError,
    ValueError,
    TypeError,
)
_STORAGE = {
    "AWS::DynamoDB::Table": "TableName",
    "AWS::DynamoDB::GlobalTable": "TableName",
    "AWS::S3::Bucket": "BucketName",
}


def _zip_access(session, plan, current):
    scope = plan["scope"]
    role = current.get("ExecutionRoleName")
    if not role:
        return "unknown"
    try:
        policy = deploy.verify_bucket(session.client("s3", config=deploy.CONFIG), scope)
        roles = {
            a: f"arn:{deploy.partition(scope['region'])}:iam::{a}:role/{role}"
            for a in scope["target_account_id"]
            if a != scope["artifact_bucket_owner"]
        }
        if not roles:
            return "unknown"
        try:
            require_runtime_readers(policy, scope, plan["artifact"], execution_role=roles)
        except FleetManagerError:
            return "missing"
        return "candidate"
    except _UNAVAILABLE:
        return "unknown"


def _retained(cfn, stack, template):
    # DELETE_SKIPPED is a record of retention at rollback, not a current inventory.
    rows = deploy.pages(cfn.list_stack_resources, "StackResourceSummaries", StackName=stack)
    counts = {"retained_tables": 0, "retained_buckets": 0, "fixed_names": 0}
    seen = set()
    for row in rows:
        kind = row["ResourceType"]
        if kind not in _STORAGE:
            continue
        logical = row["LogicalResourceId"]
        resource = template["Resources"][logical]
        if resource["Type"] != kind or logical in seen:
            return {}
        seen.add(logical)
        if row["ResourceStatus"] == "DELETE_SKIPPED" and row.get("PhysicalResourceId"):
            counts["retained_buckets" if kind == "AWS::S3::Bucket" else "retained_tables"] += 1
            counts["fixed_names"] += int(_STORAGE[kind] in resource["Properties"])
    return counts


def _conflicts(cfn, stack):
    """Display only known resource types, never free-form AWS event text."""
    labels = {"ArchiveBucket": "AWS::S3::Bucket", "OpsDashboard": "AWS::CloudWatch::Dashboard"}
    found = set()
    for event in deploy.pages(cfn.describe_stack_events, "StackEvents", StackName=stack):
        logical = event.get("LogicalResourceId")
        if (
            event.get("StackId") == stack
            and logical in labels
            and event.get("ResourceType") == labels[logical]
            and event.get("ResourceStatus") == "CREATE_FAILED"
            and "HandlerErrorCode: AlreadyExists" in event.get("ResourceStatusReason", "")
        ):
            found.add(logical)
    for event in deploy.pages(cfn.describe_events, "OperationEvents", StackName=stack):
        logical = event.get("LogicalResourceId")
        if (
            event.get("StackId") == stack
            and logical in labels
            and event.get("ResourceType") == labels[logical]
            and event.get("OperationType") == "CREATE_STACK"
            and event.get("ValidationName") == "NAME_CONFLICT_VALIDATION"
            and event.get("ValidationStatus") == "FAILED"
        ):
            found.add(logical)
    return sorted(found)


def _member(args, plan, row, profile, template):
    scope = plan["scope"]
    account, region = row["Account"], scope["region"]
    result = {"instance": "unknown", "stack": "unknown"}
    try:
        status = row["Status"]
        if status not in {"CURRENT", "OUTDATED", "INOPERABLE"}:
            return result
        result["instance"] = status
        stack = row["StackId"]
        prefix = f"arn:{deploy.partition(region)}:cloudformation:{region}:{account}:stack/"
        if not (
            isinstance(stack, str)
            and stack.startswith(prefix)
            and deploy.matches(STACK_ID, stack.removeprefix(prefix))
        ):
            return result
        binding = guide.companion(args.plan, "member", f"{account}.profile.json")
        if guide.read_json(binding, private=True) != {
            "account_id": account,
            "plan_sha256": args.plan_sha256,
            "profile": profile,
        }:
            return result
        member = deploy.client_session(profile, scope | {"account_id": account}, None)
        cfn = member.client("cloudformation", config=deploy.CONFIG)
        observed = guide.described_stack(cfn, stack)
        if not observed or observed.get("StackId") != stack:
            return result
        state = observed.get("StackStatus")
        if state in {
            "CREATE_COMPLETE",
            "UPDATE_COMPLETE",
            "DELETE_COMPLETE",
            "CREATE_FAILED",
            "DELETE_FAILED",
            "ROLLBACK_COMPLETE",
            "ROLLBACK_FAILED",
            "UPDATE_ROLLBACK_COMPLETE",
        }:
            result["stack"] = state
        if state == "DELETE_COMPLETE":
            result.update(_retained(cfn, stack, template))
            if "ArchiveBucket" in template["Resources"] and (conflicts := _conflicts(cfn, stack)):
                result["name_conflicts"] = conflicts
    except _UNAVAILABLE:
        pass
    return result


def _inspect(args, config, members, observed):
    if (
        config["mode"] != "organization"
        or observed.get("state") not in {"failed", "stopped"}
        or getattr(args, "approved_member_profiles", None) != members
    ):
        return None
    claim = guide.read_json(guide.companion(args.plan, "core", "apply-started.json"), private=True)
    if claim.get("kind") != "stackset" or not guide.matches(guide.SHA, claim.get("review_sha256")):
        return None
    review = guide.read_review(args, "core", config, claim["review_sha256"])
    native = guide.native_args(args, config, review)
    plan = deploy.read_plan(native.plan, native.plan_sha256)
    scope, op, artifact = plan["scope"], plan["plan_id"], plan["artifact"]
    if op != observed.get("operation_id") or sorted(members) != scope["target_account_id"]:
        return None
    session = deploy.client_session(native.profile, scope, None)
    cfn = session.client("cloudformation", config=deploy.CONFIG)
    current = deploy.describe_set(cfn, scope)
    if not current or current["StackSetARN"] != observed.get("stack_set_arn"):
        return None
    template, parameters, tags = deploy.current_definition(current)
    if (
        deploy.digest(template) != artifact["template_sha256"]
        or parameters != deploy.expected_parameters(template, artifact)
        or tags != deploy.owned_tags(artifact, scope, op, op)
        or deploy.verify_organization(session.client("organizations", config=deploy.CONFIG), scope)
        != plan["organizational_parents"]
    ):
        return None
    operations, rows = deploy.stack_state(cfn, scope, current)
    if (
        operations != {op: observed["state"].upper()}
        or sorted(r["Account"] for r in rows) != scope["target_account_id"]
        or any(
            r["StackSetId"] != current["StackSetId"]
            or r["LastOperationId"] != op
            or r["Region"] != scope["region"]
            or r["OrganizationalUnitId"] != plan["organizational_parents"][r["Account"]]
            for r in rows
        )
    ):
        return None

    return {
        "operation_id": op,
        "legacy_review": "runtime_access" not in review,
        "zip_access": _zip_access(session, plan, current),
        "members": {
            r["Account"]: _member(args, plan, r, members[r["Account"]], template) for r in rows
        },
    }


def inspect(args, config, members, observed):
    """Leave the original failure visible if a live or local check is inconclusive."""
    try:
        return _inspect(args, config, members, observed)
    except _UNAVAILABLE:
        return None

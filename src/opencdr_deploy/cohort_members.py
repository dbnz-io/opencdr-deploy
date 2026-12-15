"""Read-only member checks for a fresh, independently named Core StackSet.

A StackSet name is not a Core namespace. Check the selected profiles in the
target Region, including existing generated stack names and retained storage.
Never use this greenfield check to classify a previously submitted operation.
"""

from botocore.exceptions import BotoCoreError, ClientError

from . import guided_install as guide
from . import recovery_storage
from . import stackset_deploy as deploy
from .fleet_api import FleetManagerError

_READ_ERRORS = (
    BotoCoreError,
    ClientError,
    FleetManagerError,
    KeyError,
    AttributeError,
    TypeError,
    ValueError,
    OSError,
)
_UNKNOWN = "Could not verify the member's Core stack inventory."
_INVALID = "Select exact AWS account IDs and a verified profile for each new Core member."


def _active_core(cfn, summary, stage):
    name, arn = summary["StackName"], summary["StackId"]
    if name == f"opencdr-{stage}":
        return True
    # Custom StackSet names are valid. Inspect each generated stack by its
    # immutable ARN, not just the default OpenCDR StackSet name or a stage prefix.
    response = cfn.describe_stacks(StackName=arn)
    (stack,) = response["Stacks"]
    deploy.require(
        response.get("NextToken") is None
        and stack["StackId"] == arn
        and stack["StackName"] == name
        and stack["StackStatus"] == summary["StackStatus"],
        _UNKNOWN,
    )
    params = stack.get("Parameters", [])
    values = {p["ParameterKey"]: p["ParameterValue"] for p in params}
    deploy.require(len(values) == len(params), _UNKNOWN)
    tags = recovery_storage._tag_map(stack.get("Tags", []))
    core = (
        name.lower().startswith("stackset-opencdr-")
        or tags.get("opencdr:manager") == "opencdr-deploy-stacksets-v1"
        or values.get("ArtifactKey", "").startswith(deploy.PREFIX + "opencdr/")
        or {"LegacyApiEnabled", "ManagementPrincipalArns", "PreserveRoleNames"} <= values.keys()
    )
    if not core:
        return False
    deploy.require(deploy.matches(deploy.STAGE, values.get("Stage")), _UNKNOWN)
    return values["Stage"] == stage


def _occupied(session, account, region, stage):
    cfn = session.client("cloudformation", config=deploy.CONFIG)
    seen = set()
    for summary in deploy.pages(cfn.list_stacks, "StackSummaries"):
        name, status = summary["StackName"], summary["StackStatus"]
        deploy.require(
            deploy.matches(deploy.STACK_NAME, name) and deploy.matches(r"[A-Z_]{1,64}", status),
            _UNKNOWN,
        )
        if status == "DELETE_COMPLETE":
            continue
        if name.startswith("StackSet-") or name == f"opencdr-{stage}":
            prefix = (
                f"arn:{deploy.partition(region)}:cloudformation:{region}:{account}:stack/{name}/"
            )
            arn = summary["StackId"]
            deploy.require(
                name not in seen
                and arn.startswith(prefix)
                and deploy.matches(recovery_storage._UUID, arn.removeprefix(prefix)),
                _UNKNOWN,
            )
            seen.add(name)
            if _active_core(cfn, summary, stage):
                return True
    return False


def _storage(session, account, region, stage, template, target):
    # Use the reviewed, already materialized release. Do not guess a list of
    # table names or substitute a newer archive naming scheme on older plans.
    try:
        resources = recovery_storage._storage(session, account, region, template, stage)
        clients = recovery_storage._clients(session, resources)
    except _READ_ERRORS:
        raise FleetManagerError(
            f"{target} · Cannot resolve storage from the reviewed Core template. "
            "Check the release and its retention and naming settings."
        ) from None
    for logical, (kind, name) in sorted(resources.items()):
        if name is None:
            continue
        try:
            result = recovery_storage._probe(clients[kind], kind, account, name)
        except _READ_ERRORS:
            action = (
                "dynamodb:DescribeTable"
                if kind == "AWS::DynamoDB::Table"
                else "s3:GetBucketTagging"
            )
            raise FleetManagerError(
                f"{target} · Cannot verify that {logical} is absent. "
                f"Check {action} access and resource ownership before installing."
            ) from None
        deploy.require(
            result is None,
            f"{target} · A resource already uses the reviewed name for {logical}. "
            "Check the existing Core installation or retained storage before continuing.",
        )


def check(profiles, region, stage, accounts, *, template=None):
    """Confirm no known collision in the exact selected members, or stop."""
    deploy.require(
        isinstance(profiles, dict)
        and isinstance(accounts, (list, tuple))
        and 0 < len(accounts) <= deploy.MAX_ACCOUNTS
        and deploy.matches(deploy.REGION, region)
        and len(region) <= 32
        and deploy.matches(deploy.STAGE, stage)
        and all(deploy.matches(deploy.ACCOUNT, a) for a in accounts)
        and len(set(accounts)) == len(accounts)
        and set(accounts) == profiles.keys()
        and all(deploy.matches(guide.PROFILE, p) for p in profiles.values()),
        _INVALID,
    )
    for account in sorted(accounts):
        target = f"{account} · {region} · {stage}"
        try:
            session = deploy.client_session(
                profiles[account], {"account_id": account, "region": region}, None
            )
            deploy.require(session.region_name == region, _INVALID)
        except _READ_ERRORS:
            raise FleetManagerError(
                f"{target} · Could not verify the member profile. Check AWS sign-in, "
                "account, Region and sts:GetCallerIdentity before installing."
            ) from None
        try:
            conflict = _occupied(session, account, region, stage)
        except _READ_ERRORS:
            raise FleetManagerError(
                f"{target} · {_UNKNOWN} Check cloudformation:ListStacks and "
                "cloudformation:DescribeStacks access and the stage of existing StackSet members."
            ) from None
        deploy.require(
            not conflict,
            f"{target} · A Core stack already exists for this stage. "
            "Resume the original installation or remove this account from the new selection.",
        )
        if template is not None:
            _storage(session, account, region, stage, template, target)
    return True

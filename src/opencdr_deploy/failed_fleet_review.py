"""Verify and clear one failed, never-executed Fleet CREATE during reviewed removal."""

import time
from argparse import Namespace
from pathlib import Path
from re import escape

from botocore.exceptions import BotoCoreError, ClientError

from . import fleet_preparation as preparation
from . import guided_install as guide
from .fleet_api import FleetManagerError

BLOCKED = (
    "Another Fleet stack or an unverified preparation occupies this environment. "
    "Check the original Fleet installation and CloudFormation before removing its data."
)
CHANGED = "The failed Fleet preparation changed. Stop and review the original operation."
UNCONFIRMED = (
    "AWS has not confirmed removal of the empty Fleet review. "
    "Check the original stack in CloudFormation before continuing."
)
CLAIM = ".fleet.prepare-started.json"
READ_ERRORS = (BotoCoreError, ClientError, OSError, KeyError, TypeError, AttributeError, ValueError)


def _stack(cfn, name):
    # Only this exact AWS diagnostic means the name is free. An empty or malformed
    # response (including Stacks=[None]) must not authorize subsequent data removal.
    try:
        page = cfn.describe_stacks(StackName=name)
    except ClientError as error:
        details = error.response["Error"]
        if (
            details.get("Code") == "ValidationError"
            and details.get("Message") == f"Stack with id {name} does not exist"
        ):
            return None
        raise
    rows = page["Stacks"]
    guide.require(
        isinstance(rows, list)
        and len(rows) == 1
        and isinstance(rows[0], dict)
        and rows[0].get("StackName") == name
        and "NextToken" not in page,
        BLOCKED,
    )
    return rows[0]


def _local_plan(directory, identity, change_name):
    candidates = []
    for claim in Path(directory).glob(f"*{CLAIM}"):
        record = guide.read_json(claim, private=True)
        if record.get("change_set_name") == change_name:
            candidates.append(claim)
    guide.require(len(candidates) == 1, BLOCKED)
    claim = candidates[0]
    plan = claim.with_name(claim.name.removesuffix(CLAIM))
    _, pin = guide.read_pinned_json(plan, private=True)
    args = Namespace(plan=plan, plan_sha256=pin)
    config = guide.read_plan(plan, pin)
    target, _, expected = preparation._saved_scope(args, config, claim)
    installation = guide.companion(plan, "fleet", "installation.json")
    guide.require(
        change_name == expected
        and guide.part_scope(target) == guide.part_scope(identity)
        and not (installation.exists() or installation.is_symlink()),
        BLOCKED,
    )
    return pin, target


def _check_change(change, identity, stack_id, name, change_name):
    guide.require(
        preparation._same_change(change, identity, name, change_name)
        and change["StackId"] == stack_id
        and change.get("Status") == "FAILED"
        and change.get("ExecutionStatus") == "UNAVAILABLE"
        and change.get("ChangeSetType", "CREATE") == "CREATE"
        and change.get("IncludeNestedStacks", False) is False
        and change.get("ImportExistingResources", False) is False
        and not {"ParentChangeSetId", "RootChangeSetId"}.intersection(change),
        BLOCKED,
    )


def _check_details(cfn, summary, target):
    arn = summary["ChangeSetId"]
    stack_id = summary["StackId"]
    params = {"ChangeSetName": arn, "StackName": stack_id}
    tokens = set()
    for _ in range(100):
        page = cfn.describe_change_set(**params)
        _check_change(page, target, stack_id, summary["StackName"], summary["ChangeSetName"])
        guide.require(
            page["ChangeSetId"] == arn
            and guide.matches(
                rf"Reviewed opencdr-fleet-manager [^ \r\n]+ {target['release_sha256']}",
                page.get("Description"),
            )
            and summary.get("Description", page["Description"]) == page["Description"]
            and isinstance(page["Changes"], list)
            and all(
                change.get("Type") == "Resource" and change["ResourceChange"]["Action"] == "Add"
                for change in page["Changes"]
            ),
            BLOCKED,
        )
        if "NextToken" not in page:
            return
        token = page["NextToken"]
        guide.require(
            isinstance(token, str) and 0 < len(token) <= 4096 and token not in tokens, BLOCKED
        )
        tokens.add(token)
        params["NextToken"] = token
    raise FleetManagerError(BLOCKED)


def _inspect(cfn, identity, directory):
    name = guide.stack_name({"fleet": identity}, "fleet")
    pattern = escape(guide.stack_prefix(identity, name)) + preparation.ARN_SUFFIX
    guide.require(
        identity["part"] == "fleet"
        and guide.matches(guide.STAGE, identity["stage"])
        and guide.matches(guide.REGION, identity["region"])
        and guide.matches(r"[0-9]{12}", identity["account_id"])
        and guide.matches(pattern, identity["stack_id"]),
        BLOCKED,
    )
    stack = _stack(cfn, name)
    if stack is None:
        return None
    stack_id = stack["StackId"]
    # CloudFormation does not normally return ChangeSetType. REVIEW_IN_PROGRESS
    # is the placeholder of an unexecuted new stack. The local guided preparation
    # only submits CREATE, and the physical stack must have no resources.
    guide.require(
        guide.matches(pattern, stack_id)
        and stack_id != identity["stack_id"]
        and stack.get("StackStatus") == "REVIEW_IN_PROGRESS"
        and stack.get("EnableTerminationProtection", False) is False
        and stack.get("Outputs", []) == []
        and not {"ParentId", "RootId", "DeletionTime"}.intersection(stack),
        BLOCKED,
    )
    page = cfn.list_change_sets(StackName=stack_id)
    rows = page["Summaries"]
    guide.require(isinstance(rows, list) and len(rows) == 1 and "NextToken" not in page, BLOCKED)
    summary = rows[0]
    change_name = summary["ChangeSetName"]
    guide.require(
        guide.matches(r"opencdr-[a-f0-9]{32}", change_name) and "NextToken" not in summary, BLOCKED
    )
    _check_change(summary, identity, stack_id, name, change_name)
    arn = summary["ChangeSetId"]
    guide.require(stack.get("ChangeSetId", arn) == arn, BLOCKED)
    pin, target = _local_plan(directory, identity, change_name)
    _check_details(cfn, summary, target)
    resources = cfn.list_stack_resources(StackName=stack_id)
    guide.require(
        resources["StackResourceSummaries"] == [] and "NextToken" not in resources, BLOCKED
    )
    # Inventory reads can span multiple pages. Check once more for a transition
    # before handing this identity to the caller or submitting the deletion.
    latest = _stack(cfn, name)
    guide.require(latest == stack, CHANGED)
    return {"stack_id": stack_id, "change_set_arn": arn, "plan_sha256": pin}


def inspect(session, identity, directory):
    """Read only. The caller supplies the original, account-verified removal session."""
    try:
        guide.require(session.region_name == identity["region"], BLOCKED)
        return _inspect(guide.aws_client(session, "cloudformation"), identity, directory)
    except READ_ERRORS:
        raise FleetManagerError(BLOCKED) from None


def _observe(cfn, name, stack_id):
    for attempt in range(16):
        if attempt:
            time.sleep(2)
        stack = _stack(cfn, name)
        if stack is None:
            return
        guide.require(
            stack["StackId"] == stack_id
            and stack["StackStatus"]
            in {"REVIEW_IN_PROGRESS", "DELETE_IN_PROGRESS", "DELETE_COMPLETE"},
            CHANGED,
        )
    raise FleetManagerError(UNCONFIRMED)


def clear(session, identity, directory, expected):
    """After explicit approval, clear only the fresh, exact empty review by physical ID."""
    fresh = inspect(session, identity, directory)
    guide.require(fresh == expected, CHANGED)
    if fresh is None:
        return
    name = guide.stack_name({"fleet": identity}, "fleet")
    token = "ocdr-failed-review-" + guide.artifacts.sha256(guide.encode(fresh))
    try:
        cfn = guide.aws_client(session, "cloudformation")
        # Deleting the change set alone can leave the stack name reserved and
        # remove our proof. A confirmed retry must use this same ARN and token.
        cfn.delete_stack(StackName=fresh["stack_id"], ClientRequestToken=token)
        _observe(cfn, name, fresh["stack_id"])
    except READ_ERRORS:
        raise FleetManagerError(UNCONFIRMED) from None

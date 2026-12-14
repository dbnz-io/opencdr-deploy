"""Inspect a Fleet preparation whose local review was never saved."""

from pathlib import Path
from re import escape

from botocore.exceptions import BotoCoreError, ClientError

from . import guided_install as guide
from .fleet_api import FleetManagerError

AWS_ERRORS = (BotoCoreError, ClientError, FleetManagerError, OSError)
ARN_SUFFIX = r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"
MAX_EVENT_PAGES = 16
MAX_TABLE_CONFLICTS = 32


def _result(state="preparation-unconfirmed", **details):
    return {"state": state, "deployment_verified": False, **details}


def _saved_scope(args, config, claim_path):
    expected_path = guide.companion(args.plan, "fleet", "prepare-started.json")
    guide.require(
        Path(claim_path) == expected_path and guide.matches(guide.SHA, args.plan_sha256),
        "Invalid Fleet preparation reference",
    )
    for suffix in ("review.json", "apply-started.json"):
        path = guide.companion(args.plan, "fleet", suffix)
        guide.require(not (path.exists() or path.is_symlink()), "Fleet preparation has advanced")
    guide.require(
        guide.read_plan(args.plan, args.plan_sha256) == config
        and not guide.is_reused_fleet(config),
        "Fleet preparation scope differs from the saved plan",
    )
    target = guide.selected_target(config, "fleet")
    stack_name = guide.stack_name(config, "fleet")
    change_name = guide.review_name(args.plan_sha256, "fleet")
    guide.require(
        guide.read_json(expected_path, private=True)
        == {
            "plan_sha256": args.plan_sha256,
            "part": "fleet",
            "stack": stack_name,
            "change_set_name": change_name,
        },
        "Fleet preparation reference differs from the saved plan",
    )
    return target, stack_name, change_name


def _same_change(change, target, stack_name, change_name):
    if not isinstance(change, dict):
        return False
    change_prefix = (
        f"arn:aws:cloudformation:{target['region']}:{target['account_id']}:changeSet/{change_name}/"
    )
    return (
        change.get("ChangeSetName") == change_name
        and change.get("StackName") == stack_name
        and guide.matches(escape(change_prefix) + ARN_SUFFIX, change.get("ChangeSetId"))
        and guide.matches(
            escape(guide.stack_prefix(target, stack_name)) + ARN_SUFFIX, change.get("StackId")
        )
    )


def _table_conflict(event, stack_id):
    if not isinstance(event, dict) or any(
        event.get(key) != value
        for key, value in (
            ("StackId", stack_id),
            ("OperationType", "CREATE_CHANGESET"),
            ("EventType", "VALIDATION_ERROR"),
            ("ValidationStatus", "FAILED"),
            ("ValidationName", "NAME_CONFLICT_VALIDATION"),
            ("ResourceType", "AWS::DynamoDB::Table"),
        )
    ):
        return None
    logical_id = event.get("LogicalResourceId")
    return logical_id if guide.matches(r"[A-Za-z][A-Za-z0-9]{0,254}", logical_id) else None


def _conflicting_tables(describe_events, change):
    params = {"ChangeSetName": change["ChangeSetId"], "Filters": {"FailedEvents": True}}
    conflicts, seen = set(), set()
    for _ in range(MAX_EVENT_PAGES):
        page = describe_events(**params)
        if not isinstance(page, dict) or not isinstance(page.get("OperationEvents", []), list):
            return None
        for event in page.get("OperationEvents", []):
            if logical_id := _table_conflict(event, change["StackId"]):
                conflicts.add(logical_id)
                if len(conflicts) > MAX_TABLE_CONFLICTS:
                    return None
        token = page.get("NextToken")
        if token is None:
            return sorted(conflicts)
        if not isinstance(token, str) or not 1 <= len(token) <= 1024 or token in seen:
            return None
        seen.add(token)
        params["NextToken"] = token
    return None


def _failed_preparation(cfn, change):
    result = _result("preparation-failed")
    describe_events = getattr(cfn, "describe_events", None)
    if describe_events is None:
        return {**result, "reason": "event-lookup-unavailable"}
    try:
        conflicts = _conflicting_tables(describe_events, change)
    except AWS_ERRORS:
        return {**result, "reason": "event-lookup-unavailable"}
    if conflicts is None:
        return {**result, "reason": "event-lookup-incomplete"}
    if conflicts:
        result["conflicting_tables"] = conflicts
    return result


def inspect(args, config, claim_path):
    """Read the original change set without authorizing a deploy or writing a receipt."""
    try:
        target, stack_name, change_name = _saved_scope(args, config, claim_path)
    except (FleetManagerError, OSError):
        return _result(reason="local-record-unverified")
    try:
        cfn = guide.aws_client(guide.own_session(target), "cloudformation")
    except AWS_ERRORS:
        return _result(reason="aws-identity-unverified")
    try:
        change = cfn.describe_change_set(StackName=stack_name, ChangeSetName=change_name)
    except ClientError as error:
        code = error.response.get("Error", {}).get("Code")
        reason = {
            "ChangeSetNotFound": "change-set-not-found",
            "ChangeSetNotFoundException": "change-set-not-found",
        }.get(code, "change-set-lookup-unavailable")
        return _result(reason=reason)
    except AWS_ERRORS:
        return _result(reason="change-set-lookup-unavailable")
    if not _same_change(change, target, stack_name, change_name):
        return _result(reason="change-set-identity-unverified")

    status, execution = change.get("Status"), change.get("ExecutionStatus")
    if status == "FAILED" and execution == "UNAVAILABLE":
        return _failed_preparation(cfn, change)
    if status in ("CREATE_PENDING", "CREATE_IN_PROGRESS") and execution == "UNAVAILABLE":
        return _result("preparation-pending")
    if status == "CREATE_COMPLETE" and execution == "AVAILABLE":
        return _result("preparation-review-missing")
    return _result(reason="change-set-state-unverified")

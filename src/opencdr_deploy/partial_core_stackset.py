"""Detach only failed, already rolled-back Core instances from a failed CREATE.

The caller approves and checks the failed members' resource safety. A separate
explicit review may remove ROLLBACK_COMPLETE stack shells. Only an all-failed
ArchiveBucket conflict can retire the empty StackSet after a separate check.
Neither path removes healthy associations or touches retained storage here.
"""

from __future__ import annotations

import os
import time
from copy import deepcopy
from pathlib import Path

from botocore.exceptions import BotoCoreError, ClientError

from . import guided_install as guide
from . import stackset_deploy as deploy
from .fleet_api import FleetManagerError
from .stackset_activation import STACK_ID, require

_SCOPE = "Check the original failed Core rollout, reviewed accounts and remaining stacks."
_HISTORY = "The failed-member removal history does not match the approved operation."
_PENDING = (
    "The failed-member removal is unconfirmed. Keep the review and check the original "
    "StackSet operation. A claimed operation will not be submitted again."
)
_EMPTY_PENDING = (
    "Empty StackSet removal is unconfirmed. Keep the original review and check "
    "that exact StackSet. A claimed deletion will not be submitted again."
)
_ERRORS = (BotoCoreError, ClientError, OSError, KeyError, ValueError, TypeError, AttributeError)


def _path(journal, phase, suffix):
    require(phase in ("failed", "empty"), _SCOPE)
    return Path(f"{journal}.{phase}.{suffix}.json")


def claimed(journal, phase="failed"):
    """Local existence only. A damaged claim must also prevent resubmission."""
    return os.path.lexists(_path(journal, phase, "submit"))


def completed(journal, phase="failed"):
    """Local existence only. Use verify() to validate the receipt and live state."""
    return os.path.lexists(_path(journal, phase, "done"))


def _pin(obj):
    return deploy.sha256(guide.encode(obj))


def operation_id(review):
    return "ocdr-remove-failed-" + _pin(review)[:32]


def _request(plan, arn, review):
    scope = deploy.scope_from(plan["scope"] | {"stack_set_arn": arn})
    original, failed = review["original_stacks"], review["failed"]
    parents = plan["organizational_parents"]
    archive = review.get("archive_reset", False)
    require(
        plan["operation"] == "create"
        and plan["scope"]["stack_set_arn"] is None
        and arn
        and arn == review["stack_set_arn"]
        and deploy.matches(r"[a-f0-9]{32}", plan["plan_id"])
        and plan["plan_id"] == review["original_operation_id"]
        and sorted(original) == scope["target_account_id"]
        and original.keys() == parents.keys()
        and set(parents.values()) == set(scope["organizational_unit_id"])
        and 0 < len(failed) <= 10
        and failed == sorted(set(failed))
        and review.get("rollback_stacks", []) in ([], failed)
        and type(archive) is bool
        and (
            (
                failed == scope["target_account_id"]
                and scope["artifact_bucket_owner"] in failed
                and not review.get("rollback_stacks")
            )
            if archive
            else (scope["artifact_bucket_owner"] not in failed and set(failed) < original.keys())
        ),
        _SCOPE,
    )
    region = scope["region"]
    for account, stack in original.items():
        prefix = f"arn:{deploy.partition(region)}:cloudformation:{region}:{account}:stack/"
        require(
            isinstance(stack, str)
            and stack.startswith(prefix)
            and deploy.matches(STACK_ID, stack.removeprefix(prefix)),
            _SCOPE,
        )
    selected = scope | {
        "target_account_id": list(failed),
        "organizational_unit_id": sorted({parents[a] for a in failed}),
    }
    return {
        **deploy.client_request(scope),
        **deploy.deployment_targets(selected),
        "RetainStacks": not review.get("rollback_stacks", []),
        "OperationId": operation_id(review),
    }


def _operation(cfn, request):
    query = {key: request[key] for key in ("StackSetName", "CallAs", "OperationId")}
    try:
        op = cfn.describe_stack_set_operation(**query)["StackSetOperation"]
    except ClientError as error:
        if deploy.error_code(error) in ("OperationNotFound", "OperationNotFoundException"):
            return None
        raise
    require(
        op.get("StackSetId") == request["StackSetName"]
        and op.get("OperationId") == request["OperationId"]
        and op.get("Action") == "DELETE",
        _HISTORY,
    )
    return op


def _succeeded(cfn, plan, request):
    op = _operation(cfn, request)
    require(op is not None, _PENDING)
    if op.get("Status") in ("RUNNING", "QUEUED"):
        return False
    if op.get("Status") != "SUCCEEDED":
        raise FleetManagerError("Inspect the failed-member removal operation before continuing.")
    targets = op["DeploymentTargets"]
    expected = request["DeploymentTargets"]
    require(
        op.get("RetainStacks") is request["RetainStacks"]
        and set(targets) == set(expected)
        and targets["AccountFilterType"] == "INTERSECTION"
        and sorted(targets["Accounts"]) == expected["Accounts"]
        and sorted(targets["OrganizationalUnitIds"]) == expected["OrganizationalUnitIds"],
        _HISTORY,
    )
    if "OperationPreferences" in op:
        actual = dict(op["OperationPreferences"])
        # CloudFormation may omit the default strict concurrency mode in readback.
        actual.setdefault("ConcurrencyMode", "STRICT_FAILURE_TOLERANCE")
        require(
            actual.pop("RegionOrder", None) in (None, [], request["Regions"])
            and type(actual.get("FailureToleranceCount")) is int
            and type(actual.get("MaxConcurrentCount")) is int
            and actual == request["OperationPreferences"],
            _HISTORY,
        )
    rows = deploy.pages(
        cfn.list_stack_set_operation_results,
        "Summaries",
        **{key: request[key] for key in ("StackSetName", "CallAs", "OperationId")},
        MaxResults=100,
    )
    accounts = {row["Account"] for row in rows}
    require(len(accounts) == len(rows) and accounts <= set(expected["Accounts"]), _HISTORY)
    for row in rows:
        ou = plan["organizational_parents"][row["Account"]]
        require(
            row["Region"] == plan["scope"]["region"]
            and row.get("OrganizationalUnitId", ou) == ou
            and row["Status"] in ("PENDING", "RUNNING", "SUCCEEDED"),
            _HISTORY,
        )
    # Result rows can trail an operation's terminal status.
    return sorted(accounts) == expected["Accounts"] and all(
        r["Status"] == "SUCCEEDED" for r in rows
    )


def verify_result(cfn, plan, arn, review):
    """Verify only the historical DELETE, including after an independently authorized retry."""
    try:
        require(_succeeded(cfn, plan, _request(plan, arn, review)), _PENDING)
        return True
    except _ERRORS:
        raise FleetManagerError(_HISTORY) from None


def _members(cfn, plan, review, rows, *, detached):
    scope, stacks, failed = plan["scope"], review["original_stacks"], review["failed"]
    request = deploy.client_request(scope, review["stack_set_arn"])
    expected = set(stacks) - (set(failed) if detached else set())
    listed = {row["Account"]: row for row in rows}
    require(len(listed) == len(rows) and set(listed) == expected, _SCOPE)
    for account, stack in stacks.items():
        try:
            member = cfn.describe_stack_instance(
                **request, StackInstanceAccount=account, StackInstanceRegion=scope["region"]
            )["StackInstance"]
        except ClientError as error:
            if account not in expected and deploy.error_code(error) in (
                "StackInstanceNotFound",
                "StackInstanceNotFoundException",
            ):
                continue
            raise
        require(account in expected, _SCOPE)
        stale = account in failed
        for item in (member, listed[account]):
            require(
                item.get("StackId") == stack
                and item.get("StackSetId") == request["StackSetName"]
                and item.get("Account") == account
                and item.get("Region") == scope["region"]
                and item.get("LastOperationId") == plan["plan_id"]
                and item.get("OrganizationalUnitId") == plan["organizational_parents"][account]
                and item.get("Status") == ("OUTDATED" if stale else "CURRENT")
                and item.get("StackInstanceStatus", {}).get("DetailedStatus")
                == ("FAILED" if stale else "SUCCEEDED")
                and item.get("ParameterOverrides", []) == []
                and item.get("DriftStatus", "NOT_CHECKED") in ("IN_SYNC", "NOT_CHECKED"),
                _SCOPE,
            )


def _original_results(cfn, plan, review):
    # Read every original result again on the same client that submits DELETE.
    # A changed account outcome cannot move an account into the removal set.
    rows = deploy.pages(
        cfn.list_stack_set_operation_results,
        "Summaries",
        **deploy.client_request(plan["scope"], review["stack_set_arn"]),
        OperationId=plan["plan_id"],
        MaxResults=100,
    )
    parents = plan["organizational_parents"]
    require(len(rows) == len(parents) and {r["Account"] for r in rows} == parents.keys(), _HISTORY)
    for row in rows:
        account = row["Account"]
        require(
            row["Region"] == plan["scope"]["region"]
            and row.get("OrganizationalUnitId", parents[account]) == parents[account]
            and row["Status"] == ("FAILED" if account in review["failed"] else "SUCCEEDED"),
            _HISTORY,
        )


def _live(agent, review, request, *, detached):
    # Recovery._live reopens the private native plan and claim, verifies profiles
    # and principals, then checks stackset_recovery.original and the Fleet binding.
    current = agent._live()
    plan = agent.plan
    require(
        review["failed"] == agent.failed
        and current["StackSetARN"] == agent.arn == review["stack_set_arn"]
        and current["StackSetId"] == request["StackSetName"]
        and current["ExecutionRoleName"] == review["role_name"]
        and agent.identities == review["identities"]
        and agent.native.plan_sha256 == review["native_plan_sha256"]
        and agent.child.plan_sha256 == review["plan_sha256"]
        and agent.claim["review_sha256"] == review["original_review_sha256"]
        and deploy.digest(agent.template) == plan["artifact"]["template_sha256"]
        and plan["scope"] == agent.scope
        and _request(plan, agent.arn, review) == request,
        _SCOPE,
    )
    if review.get("archive_reset"):
        # The controller rechecks archive collision and storage absence before each claim.
        require(
            deploy.operation_state(agent.cfn, agent.scope, current, plan, observing=True)
            == "FAILED",
            _HISTORY,
        )
    _original_results(agent.cfn, plan, review)
    agent._healthy(review["original_stacks"])
    deleting = not detached and not request["RetainStacks"]
    expected = "ROLLBACK_COMPLETE" if deleting else "DELETE_COMPLETE"
    for account in review["failed"]:
        stack_id = review["original_stacks"][account]
        member = agent.sessions[account]
        require(member.region_name == plan["scope"]["region"], _SCOPE)
        cfn = member.client("cloudformation", config=deploy.CONFIG)
        stack = guide.described_stack(cfn, stack_id)
        require(
            stack
            and stack["StackId"] == stack_id
            and stack["StackName"] == stack_id.split("/")[1]
            and stack.get("StackStatus") == expected
            and (
                not deleting
                or (not stack.get("RoleARN") and stack.get("EnableTerminationProtection") is False)
            )
            and not stack.get("ParentId")
            and not stack.get("RootId")
            and [p["ParameterValue"] for p in stack["Parameters"] if p["ParameterKey"] == "Stage"]
            == [plan["scope"]["stage"]],
            f"Verify the original failed member is {expected} with no conflicting protection. "
            "Leave live or uncertain stacks in place for a separate runtime review.",
        )
    history = {plan["plan_id"]: "FAILED"}
    if detached:
        verify_result(agent.cfn, plan, agent.arn, review)
        history[request["OperationId"]] = "SUCCEEDED"
    else:
        require(_operation(agent.cfn, request) is None, _HISTORY)
    operations, rows = deploy.stack_state(agent.cfn, agent.scope, current)
    require(operations == history, _HISTORY)
    _members(agent.cfn, plan, review, rows, detached=detached)


def _record(path, data):
    # Persist the exclusive directory entry as well as the file before dispatch.
    guide.private_write(path, data)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _require_file(path, record):
    require(guide.read_json(path, _pin(record), private=True) == record, _HISTORY)


def _records(agent, fixed):
    request = _request(agent.plan, agent.arn, fixed)
    marker = {
        "schema": "opencdr.partial-core-detach/v1",
        "review_sha256": _pin(fixed),
        "native_sha256": deploy.digest(agent.plan),
        "request": request,
    }
    receipt = {
        "stack_set_arn": agent.arn,
        "original_operation_id": agent.plan["plan_id"],
        "operations": {"failed": request["OperationId"]},
        "review_sha256": marker["review_sha256"],
        "detached": fixed["failed"],
        "remaining_stacks": {
            k: v for k, v in fixed["original_stacks"].items() if k not in fixed["failed"]
        },
    }
    return marker, receipt


def verify_journal(agent, review, *, journal):
    """Validate the original local evidence even after a reviewed new deployment."""
    try:
        marker, receipt = _records(agent, review)
        _require_file(_path(journal, "failed", "submit"), marker)
        _require_file(_path(journal, "failed", "done"), receipt)
        return receipt
    except _ERRORS:
        raise FleetManagerError(_HISTORY) from None


def _remove(agent, review, check, journal, poll, *, observing):
    require(type(poll) is int and 0 <= poll <= 60, _SCOPE)
    fixed = deepcopy(review)
    marker, receipt = _records(agent, fixed)
    request = marker["request"]
    submit, done = _path(journal, "failed", "submit"), _path(journal, "failed", "done")
    if observing or completed(journal):
        _require_file(submit, marker)
        _require_file(done, receipt)
    else:
        if claimed(journal):
            _require_file(submit, marker)
        else:
            _live(agent, fixed, request, detached=False)
            require(check("failed") is True and _pin(review) == marker["review_sha256"], _SCOPE)
            # The API accepts account/Region filters rather than physical stack IDs.
            # Repeat the complete roster check immediately before the exclusive claim.
            _live(agent, fixed, request, detached=False)
            require(
                deploy.digest(agent.plan) == marker["native_sha256"] and not completed(journal),
                _HISTORY,
            )
            _record(submit, marker)
            reply = agent.cfn.delete_stack_instances(**deepcopy(request))
            require(reply.get("OperationId") == request["OperationId"], _PENDING)
        for attempt in range(60):
            if _succeeded(agent.cfn, agent.plan, request):
                break
            require(attempt < 59, _PENDING)
            time.sleep(poll)
    _live(agent, fixed, request, detached=True)
    _require_file(submit, marker)
    if not observing and not completed(journal):
        _record(done, receipt)
    _require_file(done, receipt)
    return receipt


def run(agent, review, *, check, journal, poll=3):
    """Claim one failed-only detachment after explicit approval. Resume via reads only."""
    try:
        return _remove(agent, review, check, journal, poll, observing=False)
    except _ERRORS:
        raise FleetManagerError(_PENDING if claimed(journal) else _SCOPE) from None


def verify(agent, review, *, journal):
    """Confirm the historical operation and the exact remaining live roster without writes."""
    try:
        return _remove(agent, review, None, journal, 0, observing=True)
    except _ERRORS:
        raise FleetManagerError(_HISTORY) from None


def _retired(cfn, request, arn):
    # Query by the original unique ID only. Never fall back to a reusable name.
    try:
        current = cfn.describe_stack_set(**request)["StackSet"]
    except ClientError as exc:
        if deploy.error_code(exc) in deploy.STACK_SET_NOT_FOUND_CODES:
            return True
        raise
    require(
        current.get("StackSetId") == request["StackSetName"]
        and current.get("StackSetARN") == arn
        and current.get("StackSetName") == request["StackSetName"].split(":", 1)[0]
        and current.get("Status") in ("ACTIVE", "DELETED"),
        _HISTORY,
    )
    return current["Status"] == "DELETED"


def _empty(agent, review, check, journal, poll):
    fixed = deepcopy(review)
    require(fixed.get("archive_reset") is True and type(poll) is int and 0 <= poll <= 60, _SCOPE)
    detach = verify_journal(agent, fixed, journal=journal)
    require(not detach["remaining_stacks"], _HISTORY)
    request = deploy.client_request(agent.plan["scope"], agent.arn)
    submit, done = _path(journal, "empty", "submit"), _path(journal, "empty", "done")
    marker = {
        "schema": "opencdr.failed-core-empty-stackset/v1",
        "request": request,
        "native_sha256": deploy.digest(agent.plan),
        "review_sha256": _pin(fixed),
        "detach_sha256": _pin(detach),
    }
    receipt = {
        "stack_set_arn": agent.arn,
        "original_operation_id": agent.plan["plan_id"],
        "detach_operation_id": operation_id(fixed),
        "review_sha256": marker["review_sha256"],
        "empty_stack_set_removed": True,
    }
    # A NotFound response in a different account or Region cannot confirm removal.
    # The StackSet itself may already be gone when resuming a durable claim.
    require(
        agent.scope == agent.plan["scope"]
        and agent.cfn.meta.region_name == agent.scope["region"]
        and agent._principals() == agent.identities == fixed["identities"],
        _SCOPE,
    )
    if claimed(journal, "empty") or completed(journal, "empty"):
        _require_file(submit, marker)
        if completed(journal, "empty"):
            _require_file(done, receipt)
    else:
        # Check every original physical stack, operation and instance before
        # and after the caller's final approval and retained-resource check.
        require(verify(agent, fixed, journal=journal) == detach, _HISTORY)
        require(check("empty") is True and _pin(review) == marker["review_sha256"], _SCOPE)
        require(verify(agent, fixed, journal=journal) == detach, _HISTORY)
        require(
            deploy.digest(agent.plan) == marker["native_sha256"]
            and agent.cfn.meta.region_name == agent.scope["region"]
            and not completed(journal, "empty"),
            _HISTORY,
        )
        _record(submit, marker)
        agent.cfn.delete_stack_set(**request)
    for attempt in range(60):
        if _retired(agent.cfn, request, agent.arn):
            break
        require(attempt < 59 and not completed(journal, "empty"), _EMPTY_PENDING)
        time.sleep(poll)
    _require_file(submit, marker)
    require(verify_journal(agent, fixed, journal=journal) == detach, _HISTORY)
    if not completed(journal, "empty"):
        _record(done, receipt)
    _require_file(done, receipt)
    return receipt


def finish_empty(agent, review, *, check, journal, poll=3):
    """Retire only the reviewed all-failed ArchiveBucket StackSet. Never resubmit."""
    try:
        return _empty(agent, review, check, journal, poll)
    except _ERRORS:
        raise FleetManagerError(_EMPTY_PENDING if claimed(journal, "empty") else _SCOPE) from None

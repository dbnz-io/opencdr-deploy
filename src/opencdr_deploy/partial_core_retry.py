"""Create only the detached Core instances once, after the caller verifies a reset.

The controller owns authorization, cleanup and package access. A submission marker
permits observation of the original operation only, including after a lost response.
"""

import os
from copy import deepcopy
from pathlib import Path
from time import sleep
from types import SimpleNamespace

from botocore.exceptions import BotoCoreError, ClientError

from . import guided_install as guide
from . import partial_core_stackset as detach
from . import stackset_activation as activation
from . import stackset_deploy as deploy
from .detection_activation import template_body
from .fleet_api import FleetManagerError

_SCOPE = "The accounts, original stack IDs or reviewed Core package changed. Stop recovery."
_HISTORY = "The Core recovery operation history or membership could not be verified."
_PENDING = (
    "The original Core retry is unconfirmed. Resume the same review to check its status. "
    "A claimed operation will not be submitted twice."
)
_ERRORS = (BotoCoreError, ClientError, KeyError, TypeError, ValueError, AttributeError, OSError)


def operation_id(review):
    return "ocdr-retry-failed-" + deploy.sha256(guide.encode(review))[:32]


def _file(journal, phase):
    return Path(f"{journal}.retry.{phase}.json")


def claimed(journal):
    return os.path.lexists(_file(journal, "submit"))


def completed(journal):
    return os.path.lexists(_file(journal, "done"))


def _exact(path, expected):
    guide.read_json(path, deploy.sha256(guide.encode(expected)), private=True)


def _stack_id(scope, account, stack):
    region = scope["region"]
    prefix = f"arn:{deploy.partition(region)}:cloudformation:{region}:{account}:stack/"
    guide.require(
        isinstance(stack, str)
        and stack.startswith(prefix)
        and deploy.matches(activation.STACK_ID, stack.removeprefix(prefix)),
        _SCOPE,
    )


def _request(plan, arn, review):
    scope = deploy.scope_from(plan["scope"] | {"stack_set_arn": arn})
    original, parents = review["original_stacks"], plan["organizational_parents"]
    failed = deploy.sorted_strings(review["failed"], deploy.ACCOUNT, 1, 10)
    guide.require(
        plan["operation"] == "create"
        and plan["scope"]["stack_set_arn"] is None
        and deploy.matches(r"[0-9a-f]{32}", plan["plan_id"])
        and review["original_operation_id"] == plan["plan_id"]
        and arn
        and review["stack_set_arn"] == arn
        and isinstance(original, dict)
        and sorted(original) == scope["target_account_id"]
        and parents.keys() == original.keys()
        and set(parents.values()) == set(scope["organizational_unit_id"])
        and failed == review["failed"]
        and set(failed) < original.keys()
        and scope["artifact_bucket_owner"] not in failed,
        _SCOPE,
    )
    for account, stack in original.items():
        _stack_id(scope, account, stack)
    targets = scope | {
        "target_account_id": failed,
        "organizational_unit_id": sorted({parents[a] for a in failed}),
    }
    return (
        deploy.client_request(scope)
        | deploy.deployment_targets(targets)
        | {"OperationId": operation_id(review)}
    )


def _results(cfn, request, op, expected, parents, region, *, settling=False):
    rows = deploy.pages(
        cfn.list_stack_set_operation_results, "Summaries", **request, OperationId=op, MaxResults=100
    )
    accounts = {r["Account"] for r in rows}
    guide.require(len(accounts) == len(rows) and accounts <= expected.keys(), _HISTORY)
    settled = accounts == expected.keys()
    for row in rows:
        account = row["Account"]
        guide.require(
            row["Region"] == region
            and row.get("OrganizationalUnitId", parents[account]) == parents[account],
            _HISTORY,
        )

        if settling and row["Status"] in ("PENDING", "RUNNING"):
            settled = False
        else:
            guide.require(row["Status"] == expected[account], _HISTORY)
    guide.require(settling or settled, _HISTORY)
    return settled


def _status(cfn, request):
    operation = cfn.describe_stack_set_operation(
        StackSetName=request["StackSetName"],
        CallAs=request["CallAs"],
        OperationId=request["OperationId"],
    )["StackSetOperation"]
    guide.require(
        operation["StackSetId"] == request["StackSetName"]
        and operation["OperationId"] == request["OperationId"]
        and operation["Action"] == "CREATE",
        _HISTORY,
    )
    state = operation["Status"]
    if state in ("RUNNING", "QUEUED"):
        return state
    guide.require(
        state == "SUCCEEDED",
        f"Core retry {request['OperationId']} did not succeed. Check the original operation.",
    )
    targets = operation["DeploymentTargets"]
    prefs = operation["OperationPreferences"]
    expected = request["OperationPreferences"]
    if "ConcurrencyMode" not in prefs:
        expected = {k: v for k, v in expected.items() if k != "ConcurrencyMode"}
    guide.require(
        isinstance(targets, dict)
        and set(targets) == set(request["DeploymentTargets"])
        and targets["AccountFilterType"] == "INTERSECTION"
        and all(
            isinstance(targets[k], list) and sorted(targets[k]) == request["DeploymentTargets"][k]
            for k in ("Accounts", "OrganizationalUnitIds")
        )
        and operation.get("RetainStacks", False) is False
        and operation.get("StatusDetails", {}).get("FailedStackInstancesCount", 0) == 0
        and prefs.get("RegionOrder") in (None, [], request["Regions"])
        and type(prefs.get("FailureToleranceCount")) is int
        and type(prefs.get("MaxConcurrentCount")) is int
        and {k: v for k, v in prefs.items() if k != "RegionOrder"} == expected,
        _HISTORY,
    )
    return state


def _roster(cfn, request, plan, review, rows):
    scope, parents = plan["scope"], plan["organizational_parents"]
    original, failed = review["original_stacks"], review["failed"]
    guide.require(
        len(rows) == len(original) and {r["Account"] for r in rows} == original.keys(), _HISTORY
    )
    restored = {}
    for row in rows:
        account = row["Account"]
        stack = row["StackId"]
        _stack_id(scope, account, stack)
        if account in failed:
            guide.require(stack != original[account], _HISTORY)
            restored[account] = stack
        else:
            guide.require(stack == original[account], _HISTORY)
        detail = cfn.describe_stack_instance(
            **request, StackInstanceAccount=account, StackInstanceRegion=scope["region"]
        )["StackInstance"]
        op = operation_id(review) if account in failed else plan["plan_id"]
        for item in (row, detail):
            guide.require(
                item["Account"] == account
                and item["StackSetId"] == request["StackSetName"]
                and item["Region"] == scope["region"]
                and item["StackId"] == stack
                and item["OrganizationalUnitId"] == parents[account]
                and item["LastOperationId"] == op
                and item["Status"] == "CURRENT"
                and item["StackInstanceStatus"]["DetailedStatus"] == "SUCCEEDED"
                and item.get("ParameterOverrides", []) == []
                and item.get("DriftStatus", "NOT_CHECKED") in ("NOT_CHECKED", "IN_SYNC"),
                _HISTORY,
            )
    return {a: restored[a] for a in failed}


def verify_result(cfn, plan, arn, review):
    """Recheck the entire history and the unchanged original + fresh replacement roster."""
    try:
        submitted = _request(plan, arn, review)
        scope = plan["scope"] | {"stack_set_arn": arn}
        current = deploy.describe_set(cfn, scope)
        guide.require(current and current.get("ExecutionRoleName") == review["role_name"], _SCOPE)
        template, parameters, tags = deploy.current_definition(current)
        original, retry_id = plan["plan_id"], submitted["OperationId"]
        artifact = plan["artifact"]
        guide.require(
            deploy.digest(template) == artifact["template_sha256"]
            and parameters == deploy.expected_parameters(template, artifact)
            and tags == deploy.owned_tags(artifact, scope, original, original),
            _SCOPE,
        )
        history, rows = deploy.stack_state(cfn, scope, current)
        guide.require(
            history
            == {original: "FAILED", detach.operation_id(review): "SUCCEEDED", retry_id: "SUCCEEDED"}
            and deploy.operation_state(cfn, scope, current, plan, observing=True) == "FAILED"
            and _status(cfn, submitted) == "SUCCEEDED",
            _HISTORY,
        )
        guide.require(detach.verify_result(cfn, plan, arn, review) is True, _HISTORY)
        request = deploy.client_request(scope)
        failed = review["failed"]
        before = {a: "FAILED" if a in failed else "SUCCEEDED" for a in review["original_stacks"]}
        _results(cfn, request, original, before, plan["organizational_parents"], scope["region"])
        _results(
            cfn,
            request,
            retry_id,
            dict.fromkeys(failed, "SUCCEEDED"),
            plan["organizational_parents"],
            scope["region"],
        )
        return _roster(cfn, request, plan, review, rows)
    except _ERRORS:
        raise FleetManagerError(_HISTORY) from None


def _available(cfn, request):
    query = {k: request[k] for k in ("StackSetName", "CallAs", "OperationId")}
    try:
        cfn.describe_stack_set_operation(**query)
    except ClientError as error:
        if deploy.error_code(error) in ("OperationNotFound", "OperationNotFoundException"):
            return
        raise
    raise FleetManagerError(
        "An existing Core retry has no matching local claim. Stop and review it."
    )


def _wait(cfn, request, parents, poll):
    # AWS can report terminal success before all individual result rows appear.
    base = {k: request[k] for k in ("StackSetName", "CallAs")}
    expected = dict.fromkeys(request["DeploymentTargets"]["Accounts"], "SUCCEEDED")
    for attempt in range(120):
        if _status(cfn, request) == "SUCCEEDED" and _results(
            cfn,
            base,
            request["OperationId"],
            expected,
            parents,
            request["Regions"][0],
            settling=True,
        ):
            return
        guide.require(attempt < 119, _PENDING)
        sleep(poll)


def _members(agent, review, restored):
    # Validate the physical stacks as well as their account/OU associations. New
    # stacks are fresh CREATEs, not imported UPDATE_COMPLETE stacks.
    current = agent._live()
    guide.require(
        current["ExecutionRoleName"] == review["role_name"]
        and current["StackSetARN"] == agent.arn
        and agent.scope == agent.plan["scope"]
        and agent.failed == review["failed"]
        and agent.identities == review["identities"]
        and agent.native.plan_sha256 == review["native_plan_sha256"]
        and agent.child.plan_sha256 == review["plan_sha256"]
        and agent.claim["review_sha256"] == review["original_review_sha256"]
        and deploy.digest(agent.template) == agent.plan["artifact"]["template_sha256"],
        _SCOPE,
    )
    agent._healthy(review["original_stacks"])
    for account, stack in restored.items():
        session = agent.sessions[account]
        guide.require(session.region_name == agent.scope["region"], _SCOPE)
        cfn = session.client("cloudformation", config=deploy.CONFIG)
        live = guide.described_stack(cfn, stack)
        guide.require(live, _HISTORY)
        activation.MemberRuntime(
            stack,
            account,
            agent.scope["region"],
            session,
            "",
            agent.template,
            agent.plan["artifact"],
        ).verify_member_template(
            live, template_body(cfn, StackName=stack, TemplateStage="Original")
        )


def _marker(plan, arn, review):
    return {
        "schema": "opencdr.partial-core-retry/v1",
        "review_sha256": deploy.sha256(guide.encode(review)),
        "native_sha256": deploy.digest(plan),
        "stack_set_arn": arn,
        "request": _request(plan, arn, review),
    }


def verify_journal(plan, arn, review, *, journal, restored):
    """Verify both private claims and receipts without an AWS session or any writes."""
    try:
        marker = _marker(plan, arn, review)
        guide.require(isinstance(restored, dict) and sorted(restored) == review["failed"], _HISTORY)
        for account, stack in restored.items():
            _stack_id(plan["scope"], account, stack)
            guide.require(stack != review["original_stacks"][account], _HISTORY)
        detach.verify_journal(SimpleNamespace(plan=plan, arn=arn), review, journal=journal)
        _exact(_file(journal, "submit"), marker)
        _exact(_file(journal, "done"), marker | {"restored": restored})
        return True
    except _ERRORS:
        raise FleetManagerError(_HISTORY) from None


def _run(agent, review, journal, check, poll, *, observing):
    guide.require(type(poll) is int and 0 <= poll <= 60, _SCOPE)
    fixed = deepcopy(review)
    marker = _marker(agent.plan, agent.arn, fixed)
    request = marker["request"]
    submit, done = _file(journal, "submit"), _file(journal, "done")
    detach.verify_journal(agent, fixed, journal=journal)
    if observing or completed(journal) or claimed(journal):
        _exact(submit, marker)
        guide.require(not observing or completed(journal), _HISTORY)
    else:
        guide.require(check() is True and fixed == review, _SCOPE)
        # The controller checks the prior cleanup, current authority and ZIP grant.
        # Re-read the detached state before the exclusive, never-replayed dispatch.
        detach.verify(agent, fixed, journal=journal)
        _available(agent.cfn, request)
        guide.require(
            fixed == review
            and marker["native_sha256"] == deploy.digest(agent.plan)
            and request == _request(agent.plan, agent.arn, fixed)
            and not completed(journal),
            _SCOPE,
        )
        guide.private_write(submit, marker)
        reply = agent.cfn.create_stack_instances(**deepcopy(request))
        guide.require(reply.get("OperationId") == request["OperationId"], _PENDING)
    if not observing and not completed(journal):
        _wait(agent.cfn, request, agent.plan["organizational_parents"], poll)
    restored = verify_result(agent.cfn, agent.plan, agent.arn, fixed)
    _members(agent, fixed, restored)
    guide.require(fixed == review and marker["native_sha256"] == deploy.digest(agent.plan), _SCOPE)
    detach.verify_journal(agent, fixed, journal=journal)
    _exact(submit, marker)
    receipt = marker | {"restored": restored}
    if not observing and not completed(journal):
        guide.private_write(done, receipt)
    _exact(done, receipt)
    return restored


def retry(agent, review, *, check, journal, poll=3):
    """Claim one exact CREATE. Resume only by observing the same operation."""
    try:
        return _run(agent, review, journal, check, poll, observing=False)
    except _ERRORS:
        raise FleetManagerError(_PENDING if claimed(journal) else _SCOPE) from None


def verify(agent, review, *, journal):
    """Read the exact completed retry and revalidate every stack without writing."""
    try:
        return _run(agent, review, journal, None, 0, observing=True)
    except _ERRORS:
        raise FleetManagerError(_HISTORY) from None

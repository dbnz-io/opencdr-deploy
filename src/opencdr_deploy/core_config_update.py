"""Reviewed, parameter-only updates to existing Core stacks and exact StackSet members.

The saved stack ARN, original template, identities, and unchanged parameters are
revalidated before any live submission. A lost response leaves a local claim.
A later command only observes that operation until its effect is proven.
"""

from __future__ import annotations

import fcntl
import os
import re
import stat
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from botocore.exceptions import BotoCoreError, ClientError

from . import (
    cli,
    core_config,
    existing_core,
    regional_preflight,
    stackset_read,
    storage_quarantine,
    uninstall_stackset,
)
from . import guided_install as guide
from . import installation_inventory as inventory
from . import installation_uninstall as uninstall
from . import stackset_activation as activation
from . import stackset_deploy as deploy
from .deployment_template import digest
from .detection_activation import template_body
from .fleet_api import FleetManagerError
from .guided_install import require
from .stackset_upgrade import principal

_CHANGED = "This Core changed since review. Check the original installation and review again."
_SCOPE = "Use the original verified Core installation and AWS profile."
_OPERATION = "An unverified operation affects this StackSet. Check its original operation history."
_PENDING = "A configuration change is unconfirmed. Check the original request before retrying."
_BLOCKED = "This change needs a different release or would change resources outside configuration."
_INVALID = (KeyError, ValueError, TypeError, IndexError, AttributeError, OSError, RecursionError)
_PREFIX = "ocdr-config-"
_TOKEN = _PREFIX + deploy.HASH
# StackSets have no per-instance change set. Only support the reviewed non-replacing
# property set. Conditions which create or remove resources are deliberately excluded.
_MUTABLE = {
    "AWS::Lambda::Function": {"Environment", "TracingConfig"},
    "AWS::Lambda::EventSourceMapping": {"Enabled"},
    "AWS::Events::Rule": {"State", "EventPattern"},
    "AWS::ApiGateway::Deployment": {"StageDescription"},
    "AWS::ApiGateway::Stage": {"TracingEnabled", "MethodSettings"},
    "AWS::Logs::LogGroup": {"RetentionInDays"},
    "AWS::CloudWatch::Alarm": {"ActionsEnabled", "AlarmActions"},
    "AWS::Budgets::Budget": {"Budget", "NotificationsWithSubscribers"},
    "AWS::CloudWatch::Dashboard": {"DashboardBody"},
    "AWS::DynamoDB::Table": {"PointInTimeRecoverySpecification"},
}


class _Failed(FleetManagerError):
    """A terminal AWS state must not look like an update still in progress."""


def _home():
    return Path.home() / ".config" / "opencdr" / "core-config"


def _claim(stack_id):
    return _home() / f"pending-{digest(stack_id)}.json"


def _entry(token):
    require(deploy.matches(_TOKEN, token), _OPERATION)
    return _home() / f"{token}.json"


def _safe_folder(create=False):
    folder = _home()
    for parent in (folder.parent.parent, folder.parent, folder):
        if create:
            parent.mkdir(mode=0o700, exist_ok=True)
        try:
            meta = parent.lstat()
        except FileNotFoundError:
            return False
        require(
            stat.S_ISDIR(meta.st_mode)
            and meta.st_uid == os.geteuid()
            and not meta.st_mode & (0o077 if parent == folder else 0o022),
            "Use private, user-owned directories for Core configuration receipts.",
        )
    return True


@contextmanager
def _locked(row):
    _safe_folder(create=True)
    # Different aliases for one stack must share the same pending operation.
    key = digest(row.stack_id)
    fd = os.open(_home() / f"{key}.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "rb+"):
        meta = os.fstat(fd)
        require(
            stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid() and not meta.st_mode & 0o077,
            "Cannot verify the Core configuration lock file.",
        )
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise FleetManagerError("Another Core configuration check is in progress.") from None
        yield


def _sync():
    fd = os.open(_home(), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _read(path):
    if not _safe_folder():
        return None
    try:
        return inventory._read(path)[0]
    except FileNotFoundError:
        return None
    except _INVALID:
        raise FleetManagerError("Cannot verify the private Core configuration receipt.") from None


def _params(values):
    params = {v["ParameterKey"]: v["ParameterValue"] for v in values}
    require(
        len(params) == len(values)
        and all(isinstance(k, str) and isinstance(v, str) for k, v in params.items()),
        _CHANGED,
    )
    return params


def _updated(stack):
    stamp = stack.get("LastUpdatedTime") or stack["CreationTime"]
    return stamp.isoformat()


def _forwarding(row):
    # An adopted stack alone cannot prove absence of additional regional forwarders.
    if row.source == "registry":
        return True
    if not row.parent_path:
        return ".region." in row.path.name
    receipt, _ = inventory._read(row.path.with_suffix(".receipt.json"))
    require(receipt["sha256"] == row.plan_sha256, _SCOPE)
    parent, _ = inventory._read(row.parent_path, receipt["parent_sha256"])
    inventory.regional_install.validate(parent, row.path.parent)
    return any(r["account_id"] == row.account_id for r in parent["forwarding"])


def _local(row):
    require(
        row.part == "core"
        and row.source in {"guided", "stackset", "registry"}
        and row.stack_id
        and row.account_id
        and row.profile
        and row.plan_sha256
        and not uninstall.pending(row.path, row)
        and not uninstall._file(row.path, row, "done.json").exists(),
        _SCOPE,
    )
    inventory._physical_stack(
        "core", row.account_id, row.region, row.stage, row.stack_id, member=row.source == "stackset"
    )
    if row.source == "registry":
        saved = inventory._read(row.path, registry=True)[0]["deployments"][row.name]
        require(inventory._named(row.path, "core", row.name, saved) == row, _SCOPE)
        cli.validate_prebuilt_core(saved)
        require(saved["access"] == "administrator", "Choose a saved Core administrator profile.")
        return None, {}, saved["prebuilt"], saved["api_url"].rstrip("/")
    args, config, review = uninstall._source(row)
    return args, config, review, None


def saved_ou(row):
    """Resolve the original direct OU from local installation evidence, with no AWS calls."""
    require(row.source == "stackset", "Choose a Core installed by the reviewed StackSet.")
    with _checking(row):
        args, config, review, _ = _local(row)
        _, plan, receipt, _ = uninstall_stackset.local_review(row, args, config, review)
        ou = plan["organizational_parents"][row.account_id]
        require(
            plan["operation"] == "create"
            and "recovery" not in receipt
            and deploy.matches(deploy.OU, ou)
            and ou in plan["scope"]["organizational_unit_id"],
            "Cannot verify the original direct organizational unit for this Core.",
        )
        return ou


def _bound(row, claim):
    require(
        claim.get("stack_id") == row.stack_id
        and claim.get("account_id") == row.account_id
        and claim.get("region") == row.region
        and claim.get("stage") == row.stage
        and claim.get("profile") == row.profile
        and claim.get("plan_sha256") == row.plan_sha256,
        _PENDING,
    )


def _member_values(item):
    return _params(item.get("ParameterOverrides", []))


def _exact_operation(cfn, current, scope, claim, token):
    request = deploy.client_request(scope, current["StackSetARN"])
    op = cfn.describe_stack_set_operation(**request, OperationId=token)["StackSetOperation"]
    expected = {
        "Accounts": [claim["account_id"]],
        "OrganizationalUnitIds": [claim["ou"]],
        "AccountFilterType": "INTERSECTION",
    }
    require(
        op.get("OperationId") == token
        and op.get("StackSetId") == current["StackSetId"]
        and op.get("Action") == "UPDATE"
        and op.get("DeploymentTargets") == expected,
        _OPERATION,
    )
    if op.get("Status") in deploy.IN_PROGRESS:
        return False
    require(op.get("Status") == "SUCCEEDED", _OPERATION)
    items = deploy.pages(
        cfn.list_stack_set_operation_results,
        "Summaries",
        **request,
        OperationId=token,
        MaxResults=100,
    )
    require(
        len(items) == 1
        and items[0].get("Account") == claim["account_id"]
        and items[0].get("Region") == claim["region"]
        and items[0].get("Status") == "SUCCEEDED"
        and items[0].get("OrganizationalUnitId", claim["ou"]) == claim["ou"],
        _OPERATION,
    )
    return True


def _token(claim):
    return _PREFIX + digest(claim)


def history(cfn, current, plan, operations, *, pending=None):
    """Require each configuration operation to be backed by a local, AWS-bound receipt."""
    configured = {}
    for operation in operations:
        if operation.get("Action") != "UPDATE":
            continue
        token = operation["OperationId"]
        if token == plan["plan_id"] or not deploy.matches(_TOKEN, token):
            continue
        scope = plan["scope"]
        if pending and token == _token(pending):
            record = {"claim": pending}
        else:
            record = _read(_entry(token))
            require(record and record.get("updated_at"), _OPERATION)
        claim = record["claim"]
        account = claim["account_id"]
        require(
            token == _token(claim)
            and claim["stack_set_arn"] == current["StackSetARN"]
            and claim["region"] == scope["region"]
            and account in scope["target_account_id"]
            and claim["ou"] == plan["organizational_parents"][account]
            and claim["template_sha256"] == plan["artifact"]["template_sha256"]
            and claim["original"] == plan["plan_id"]
            and operation.get("Status") == "SUCCEEDED"
            and token not in configured,
            _OPERATION,
        )
        inventory._physical_stack(
            "core", account, scope["region"], scope["stage"], claim["stack_id"], member=True
        )
        template, base, _ = deploy.current_definition(current)
        core_config.validate_parameters(claim["overrides"], template, stackset=True)
        require(
            claim["parameters_after"] == digest(base | claim["overrides"])
            and _exact_operation(cfn, current, scope, claim, token),
            _OPERATION,
        )
        configured[token] = record
    return configured


def member_matches(record, instance):
    claim = record["claim"]
    return (
        instance.get("StackId") == claim["stack_id"]
        and instance.get("Account") == claim["account_id"]
        and instance.get("Region") == claim["region"]
        and instance.get("OrganizationalUnitId") == claim["ou"]
        and instance.get("LastOperationId") == _token(claim)
        and _member_values(instance) == claim["overrides"]
    )


def member_proof(configured, account):
    """Select the most recent verified update to this member, or the in-flight readback."""
    records = [
        item for item in (configured or {}).values() if item["claim"]["account_id"] == account
    ]
    return max(records, key=lambda item: item.get("updated_at", "~"), default=None)


def _member(row, source, pending):
    args, config, review, _ = source
    scope, reviewed, cfn, native, member = uninstall_stackset._context(row, args, config, review)
    require(
        "recovery" not in reviewed.receipt
        and deploy.observe(native, reviewed.admin_session) == reviewed.receipt,
        _SCOPE,
    )
    req = deploy.client_request(member)
    operations = deploy.pages(cfn.list_stack_set_operations, "Summaries", **req, MaxResults=100)
    if pending and any(
        op.get("OperationId") == _token(pending)
        and op.get("Action") == "UPDATE"
        and op.get("Status") in {"FAILED", "STOPPED"}
        for op in operations
    ):
        raise _Failed(
            f"Core update failed or stopped. Review StackSet operation {_token(pending)}."
        )
    require(
        len({op["OperationId"] for op in operations}) == len(operations)
        and any(op["OperationId"] == scope["operation_id"] for op in operations)
        and all(
            op.get("Status") == "SUCCEEDED"
            and (
                op.get("Action") == "CREATE"
                if op.get("OperationId") == scope["operation_id"]
                else op.get("Action") in {"DETECT_DRIFT", "DELETE", "UPDATE"}
            )
            for op in operations
        ),
        _OPERATION,
    )
    configured = history(cfn, reviewed.current, reviewed.plan, operations, pending=pending)
    instance = cfn.describe_stack_instance(
        **req, StackInstanceAccount=row.account_id, StackInstanceRegion=row.region
    )["StackInstance"]
    last = instance.get("LastOperationId")
    require(
        all(op["OperationId"] in configured for op in operations if op["Action"] == "UPDATE"),
        _OPERATION,
    )
    proof = member_proof(configured, row.account_id)
    require(
        instance.get("StackSetId") == reviewed.current["StackSetId"]
        and instance.get("StackId") == row.stack_id
        and instance.get("Account") == row.account_id
        and instance.get("Region") == row.region
        and instance.get("OrganizationalUnitId") == scope["organizational_unit_id"]
        and instance.get("Status") == "CURRENT"
        and instance.get("StackInstanceStatus", {}).get("DetailedStatus") == "SUCCEEDED"
        and instance.get("DriftStatus", "NOT_CHECKED") in ("IN_SYNC", "NOT_CHECKED")
        and (
            member_matches(proof, instance)
            if proof
            else last == scope["operation_id"] and not _member_values(instance)
        )
        and (not pending or last == _token(pending)),
        _OPERATION,
    )
    activation.verify_member_recovery(reviewed.admin_session, reviewed.scope, row.stack_id)
    _, base, _ = deploy.current_definition(reviewed.current)
    return (
        scope
        | {
            "last": last,
            "overrides": _member_values(instance),
            "updated_at": proof.get("updated_at") if proof else None,
            "base": base,
        },
        cfn,
        member,
    )


@contextmanager
def _checking(row):
    with stackset_read.checking(
        row.profile, uninstall._identity(row), "CloudFormation Core configuration"
    ):
        try:
            yield
        except (*_INVALID, cli.DeployError):
            raise FleetManagerError(_CHANGED) from None


def _state(row, pending=None):
    source = _local(row)
    member = {}
    admin = target = None
    if row.source == "stackset":
        operator = source[1]["core"]
        with stackset_read.checking(operator["profile"], operator, "StackSet configuration"):
            member, admin, target = _member(row, source, pending)
    session = deploy.open_session(profile_name=row.profile, region_name=row.region)
    actor = principal(activation.caller_identity(session, row.account_id, row.region))
    cfn = session.client("cloudformation", config=deploy.CONFIG)
    stack = existing_core._exact(cfn, row.account_id, row.region, row.stack_id)
    if (
        pending
        and not member
        and stack.get("StackStatus")
        in {"UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED"}
        and _single_event(cfn, pending) == stack["StackStatus"]
    ):
        raise _Failed(f"Core update failed. Review CloudFormation events for {_token(pending)}.")
    details = existing_core._describe(stack, row.account_id, row.region)
    template = template_body(cfn, StackName=row.stack_id, TemplateStage="Original")
    params = _params(stack["Parameters"])
    pin = (member or source[2])["template_sha256"]
    require(
        not stack.get("ParentId")
        and not stack.get("RootId")
        and stack.get("DriftInformation", {}).get("StackDriftStatus", "NOT_CHECKED")
        in {"NOT_CHECKED", "IN_SYNC"}
        and digest(template) == pin
        and template["Resources"]["DetectionFeedTable"]["Type"] == "AWS::DynamoDB::Table"
        and details["stage"] == params.get("Stage") == row.stage
        and source[3] in (None, details["api_url"])
        and set(params) == set(template["Parameters"]),
        _CHANGED,
    )
    if member:
        require(
            params == member["base"] | member["overrides"]
            and member["updated_at"] in (None, _updated(stack))
            and (
                member["last"] != member["operation_id"]
                or (
                    stack["StackStatus"] == "CREATE_COMPLETE"
                    and stack.get("LastUpdatedTime") in (None, stack["CreationTime"])
                )
            ),
            _CHANGED,
        )
    else:
        storage_quarantine.require_unlocked(session, stack)
    state = {
        "stack_id": row.stack_id,
        "account_id": row.account_id,
        "region": row.region,
        "stage": row.stage,
        "profile": row.profile,
        "endpoint": details["api_url"],
        "plan_sha256": row.plan_sha256,
        "template_sha256": pin,
        "principal": actor,
        "stack_set_arn": member.get("stack_set_arn"),
        "admin_principal": member.get("admin_principal"),
        "admin_profile": member.get("admin_profile"),
        "ou": member.get("organizational_unit_id"),
        "original": member.get("operation_id"),
        "updated_at": _updated(stack),
        "last": member.get("last"),
        "role": stack.get("RoleARN"),
        "overrides": member.get("overrides", {}),
        "forwarding": _forwarding(row),
        "parameters": params,
        "template": template,
        "configuration": core_config.current(template, params),
    }
    return state, cfn, admin, target


def inspect(row):
    """Read verified current values. The template and full parameters stay internal to ocdr."""
    with _checking(row):
        require(_read(_claim(row.stack_id)) is None, _PENDING)
        return _state(row)[0]


def _references(value, names):
    if isinstance(value, dict):
        return any(_references(item, names) for item in value.values())
    if isinstance(value, list):
        return any(_references(item, names) for item in value)
    return isinstance(value, str) and (
        value in names or bool(names.intersection(re.findall(r"\$\{(\w+)\}", value)))
    )


def _affected(template, changes):
    if not changes:
        return []
    require(not template.get("Transform"), _BLOCKED)
    resources = []
    names = set(changes)
    for _ in range(len(template.get("Conditions", {}))):
        more = {key for key, value in template["Conditions"].items() if _references(value, names)}
        if more <= names:
            break
        names.update(more)
    for key, resource in sorted(template["Resources"].items()):
        kind = resource["Type"]
        require(
            not _references({k: v for k, v in resource.items() if k != "Properties"}, names),
            _BLOCKED,
        )
        fields = {
            field
            for field, value in resource.get("Properties", {}).items()
            if _references(value, names)
        }
        if fields:
            require(
                re.fullmatch(r"[A-Za-z0-9]{1,255}", key) and fields <= _MUTABLE.get(kind, set()),
                _BLOCKED,
            )
            resources.append({"id": key, "type": kind})
    require(resources, "This release does not apply the selected configuration.")
    return resources


def _review(state, configuration):
    template, actual = state["template"], state["parameters"]
    stackset = bool(state["stack_set_arn"])
    requested = core_config.parameters(configuration, template, stackset=stackset)
    require(
        all(
            key in actual and str(template["Parameters"][key].get("NoEcho")).lower() != "true"
            for key in requested
        ),
        _BLOCKED,
    )
    changes = {
        key: {"before": actual[key], "after": value}
        for key, value in requested.items()
        if actual[key] != value
    }
    require(
        not state["forwarding"]
        or not {"CloudTrailEnabled", "GuardDutyFindingsEnabled"} & changes.keys(),
        "This Core has regional forwarding or its forwarding setup is unknown. "
        "Keep both event feeds unchanged. You can still filter individual services.",
    )
    require(
        changes.get("AdditionalPointInTimeRecoveryEnabled", {}).get("after") != "false",
        "Removing additional recovery protection requires separate review.",
    )
    require("OpsAlarmEmail" not in changes, "Set the operational alarm email during installation.")
    return {
        **{k: v for k, v in state.items() if k not in {"parameters", "template", "configuration"}},
        "configuration": configuration,
        "parameters_before": digest(actual),
        "parameters_after": digest(actual | requested),
        "changes": changes,
        "resources": _affected(template, changes),
    }


def review(row, configuration):
    """Read-only review, pinned to a live physical deployment and scoped AWS callers."""
    return _review(inspect(row), configuration)


def _prompt(approve, plan, action, token, resources=None):
    from copy import deepcopy

    keys = {
        "stack_id",
        "account_id",
        "region",
        "stage",
        "profile",
        "endpoint",
        "ou",
        "stack_set_arn",
        "admin_profile",
        "changes",
        "role",
    }
    return (
        approve(
            deepcopy(
                {
                    **{k: plan[k] for k in keys},
                    "action": action,
                    "token": token,
                    "resources": plan["resources"] if resources is None else resources,
                }
            )
        )
        is True
    )


def _fresh(row, plan):
    state, cfn, admin, target = _state(row)
    require(plan == _review(state, plan["configuration"]), _CHANGED)
    return state, cfn, admin, target


def _updates(plan):
    return {key: change["after"] for key, change in plan["changes"].items()}


def _single_params(plan, state):
    changes = _updates(plan)
    return [
        {"ParameterKey": key, "ParameterValue": changes[key]}
        if key in changes
        else {"ParameterKey": key, "UsePreviousValue": True}
        for key in sorted(state["parameters"])
    ]


def _changeset(cfn, name, state, plan):
    """Reuse a named prepared change set only after verifying the entire request."""
    stack = plan["stack_id"]
    request = {"StackName": stack, "ChangeSetName": name}
    result = cfn.describe_change_set(**request)
    arn = result["ChangeSetId"]
    require(
        deploy.matches(
            re.escape(stack.split(":stack/")[0]) + ":changeSet/" + name + r"/[a-zA-Z0-9-]+", arn
        )
        and result["StackId"] == stack
        and result["ChangeSetName"] == name
        and result["Status"] == "CREATE_COMPLETE"
        and result["ExecutionStatus"] == "AVAILABLE"
        and digest(template_body(cfn, ChangeSetName=arn, TemplateStage="Original"))
        == plan["template_sha256"],
        _CHANGED,
    )
    # CloudFormation may return either previous values or UsePreviousValue on unchanged keys.
    proposed = result["Parameters"]
    updates = _updates(plan)
    require(
        len(proposed) == len(state["parameters"])
        and {v["ParameterKey"] for v in proposed} == state["parameters"].keys(),
        _CHANGED,
    )
    for item in proposed:
        key = item["ParameterKey"]
        if key in updates:
            require(
                item.get("ParameterValue") == updates[key] and not item.get("UsePreviousValue"),
                _CHANGED,
            )
        else:
            require(
                item.get("ParameterValue") == state["parameters"][key]
                or (item.get("UsePreviousValue") and "ParameterValue" not in item),
                _CHANGED,
            )
    resources = []
    page, seen = result, set()
    while True:
        for item in page["Changes"]:
            change = item["ResourceChange"]
            resource = {"id": change["LogicalResourceId"], "type": change["ResourceType"]}
            require(
                item["Type"] == "Resource"
                and change["Action"] == "Modify"
                and change.get("Replacement") == "False"
                and resource in plan["resources"]
                and resource not in resources,
                "AWS proposed an unexpected change or replacement. Keep the original deployment.",
            )
            resources.append(resource)
        cursor = page.get("NextToken")
        if cursor is None:
            break
        require(cursor not in seen and len(seen) < 100, _BLOCKED)
        seen.add(cursor)
        page = cfn.describe_change_set(StackName=stack, ChangeSetName=arn, NextToken=cursor)
        require(page["StackId"] == stack and page["ChangeSetId"] == arn, _CHANGED)
    require(resources, _CHANGED)
    return arn, resources


def _prepare(cfn, name, state, plan):
    stack = plan["stack_id"]
    request = {"StackName": stack, "ChangeSetName": name}
    result = cfn.create_change_set(
        **request,
        ChangeSetType="UPDATE",
        UsePreviousTemplate=True,
        Parameters=_single_params(plan, state),
        Capabilities=["CAPABILITY_NAMED_IAM"],
        ClientToken=name,
    )
    require(result["StackId"] == stack, _CHANGED)
    cfn.get_waiter("change_set_create_complete").wait(
        **request, WaiterConfig={"Delay": 3, "MaxAttempts": 40}
    )
    arn, resources = _changeset(cfn, name, state, plan)
    require(arn == result["Id"], _CHANGED)
    return arn, resources


def _head(stack_id):
    return _home() / f"latest-{digest(stack_id)}.json"


def _standalone_basis(stack_id, pin, parameters, updated_at):
    """Only verified previous-template updates can retain earlier API deployment IDs."""
    latest = _read(_head(stack_id))
    if latest is None:
        return {}
    token = latest["token"]
    receipt = _read(_entry(token))
    require(receipt and receipt["updated_at"] == updated_at, _CHANGED)
    claim = receipt["claim"]
    require(
        token == _token(claim)
        and claim["stack_id"] == stack_id
        and claim["stack_set_arn"] is None
        and claim["template_sha256"] == pin
        and claim["parameters_after"] == digest(parameters),
        _CHANGED,
    )
    return claim["basis"]


def activation_basis(stack, template, parameters):
    """Recover only approved baseline settings; always compare the entire generated template."""
    if not stack.get("StackId") or not _read(_head(stack["StackId"])):
        return parameters
    live = _params(stack["Parameters"])
    basis = _standalone_basis(stack["StackId"], digest(template), live, _updated(stack))
    core_config.validate_parameters(basis, template, stackset=False)
    return parameters | basis


def _single_event(cfn, claim):
    stack = claim["stack_id"]
    # An unchanged or concurrent stack update is not evidence for this submission.
    # The latest completed stack event must be at the head of the reverse chronological log.
    for event in cfn.describe_stack_events(StackName=stack)["StackEvents"]:
        if event.get("ResourceType") == "AWS::CloudFormation::Stack" and (
            event.get("PhysicalResourceId") == stack
        ):
            if event.get("StackId") == stack and event.get("ClientRequestToken") == _token(claim):
                return event.get("ResourceStatus")
            break
    return None


def _finish(row, claim):
    token = _token(claim)
    _bound(row, claim)
    try:
        state, cfn, _, _ = _state(row, pending=claim)
        if not claim["stack_set_arn"] and _single_event(cfn, claim) != "UPDATE_COMPLETE":
            return "pending"
        require(
            state["updated_at"] != claim["updated_at"]
            and digest(state["parameters"]) == claim["parameters_after"]
            and all(
                state[key] == claim[key]
                for key in (
                    "role",
                    "endpoint",
                    "template_sha256",
                    "principal",
                    "admin_profile",
                    "admin_principal",
                    "stack_set_arn",
                    "ou",
                )
            ),
            _PENDING,
        )
        receipt = {"claim": claim, "updated_at": state["updated_at"]}
        path = _entry(token)
        if not path.exists():
            guide.private_write(path, receipt)
        require(_read(path) == receipt, _PENDING)
        if not claim["stack_set_arn"]:
            tmp = _home() / f"{uuid4().hex}.tmp"
            guide.private_write(tmp, {"token": token})
            os.replace(tmp, _head(row.stack_id))
        _sync()
        require(_read(_claim(row.stack_id)) == claim, _PENDING)
        _claim(row.stack_id).unlink()
        _sync()
        return "verified"
    except (_Failed, stackset_read.StackSetReadError):
        raise
    except (*_INVALID, FleetManagerError, cli.DeployError, BotoCoreError, ClientError):
        return "pending"


def reconcile(row):
    """Read the original submission only. Never issue another request on an unclear outcome."""
    with _checking(row):
        if _read(_claim(row.stack_id)) is None:
            return "none"
        with _locked(row):
            claim = _read(_claim(row.stack_id))
            return _finish(row, claim) if claim is not None else "none"


def _submit(row, plan, approve):
    state, cfn, admin, target = _fresh(row, plan)
    if not plan["changes"]:
        return "verified"
    claim = {k: v for k, v in plan.items() if k not in {"configuration", "resources"}}
    claim["nonce"] = uuid4().hex
    if row.source == "stackset":
        claim["overrides"] = plan["overrides"] | _updates(plan)
        core_config.validate_parameters(claim["overrides"], state["template"], stackset=True)
        token = _token(claim)
        if not _prompt(approve, plan, "update_member", token):
            return "cancelled"
        _, _, admin, target = _fresh(row, plan)
        request = {
            **deploy.client_request(target),
            **deploy.deployment_targets(target),
            "ParameterOverrides": [
                {"ParameterKey": k, "ParameterValue": v}
                for k, v in sorted(claim["overrides"].items())
            ],
            "OperationId": token,
        }
        submit = admin.update_stack_instances
    else:
        basis = _standalone_basis(
            row.stack_id, plan["template_sha256"], state["parameters"], plan["updated_at"]
        )
        claim["basis"] = {k: v["before"] for k, v in plan["changes"].items()} | basis
        core_config.validate_parameters(claim["basis"], state["template"], stackset=False)
        name = _PREFIX + claim["nonce"]
        if not _prompt(approve, plan, "prepare", name):
            return "cancelled"
        _, cfn, _, _ = _fresh(row, plan)
        try:
            arn, resources = _prepare(cfn, name, state, plan)
        except (BotoCoreError, ClientError):
            raise FleetManagerError(
                f"Check CloudFormation change set {name}. No execution was requested."
            ) from None
        claim["change_set"] = arn
        token = _token(claim)
        if not _prompt(approve, plan, "execute", token, resources):
            return "cancelled"
        _, cfn, _, _ = _fresh(row, plan)
        require(_changeset(cfn, name, state, plan) == (arn, resources), _CHANGED)
        request = {"StackName": row.stack_id, "ChangeSetName": arn, "ClientRequestToken": token}
        submit = cfn.execute_change_set

    guide.private_write(_claim(row.stack_id), claim)
    _sync()
    try:
        submitted = submit(**request)
        if row.source == "stackset" and submitted.get("OperationId") != token:
            return "pending"
    except ClientError as exc:
        # Release only an unequivocally rejected first request. A transport failure,
        # service error or lost acknowledgement must keep blocking a second submission.
        meta = exc.response.get("ResponseMetadata", {})
        code = exc.response.get("Error", {}).get("Code")
        if (
            meta.get("HTTPStatusCode") in (400, 401, 403)
            and meta.get("RetryAttempts") == 0
            and code in regional_preflight.DENIED_CODES
        ):
            require(_read(_claim(row.stack_id)) == claim, _PENDING)
            _claim(row.stack_id).rename(_home() / f"denied-{token}.json")
            _sync()
            action = "UpdateStackInstances" if row.source == "stackset" else "ExecuteChangeSet"
            raise FleetManagerError(
                f"AWS denied cloudformation:{action} ({code}). "
                "Check the deployment profile's permissions before reviewing a new change."
            ) from None
        return "pending"
    except (BotoCoreError, OSError):
        return "pending"
    return _finish(row, claim)


def apply(row, plan, approve):
    """Submit one reviewed request under a durable claim, then perform a read-only check."""
    from copy import deepcopy

    with _checking(row), _locked(row):
        require(_read(_claim(row.stack_id)) is None, _PENDING)
        return _submit(row, deepcopy(plan), approve)

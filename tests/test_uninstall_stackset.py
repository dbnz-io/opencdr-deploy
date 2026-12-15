"""Synthetic single-member StackSet removal. No provider clients or credentials."""

import json
from argparse import Namespace
from dataclasses import replace
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError
from botocore.session import Session as BotocoreSession
from botocore.validate import validate_parameters
from test_stackset_deploy import (
    ACCOUNT,
    ADMIN,
    BUCKET,
    NAME,
    ORG,
    OU,
    REGION,
    SET_ARN,
    SET_ID,
    Provider,
    cf_error,
    release,
)

from opencdr_deploy import guided_install as guide
from opencdr_deploy import stackset_deploy as deploy
from opencdr_deploy import uninstall_stackset as uninstall
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.installation_inventory import Installation

SIBLING = "444444444444"
DELEGATE = "555555555555"
STACK = (
    f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/"
    "StackSet-opencdr-reviewed/00000001-0002-0003-0004-000000000005"
)
TOKEN = "remove-47b86f19"
TARGET = {"Accounts": [ACCOUNT], "OrganizationalUnitIds": [OU], "AccountFilterType": "INTERSECTION"}


@pytest.fixture
def installed(tmp_path, monkeypatch, request):
    aws = Provider(readers=(ACCOUNT, SIBLING))
    session = Mock(return_value=aws.session)
    monkeypatch.setattr(uninstall.boto3, "Session", session)
    admin = getattr(request, "param", ADMIN)
    # The synthetic upload helper checks the artifact bucket against this owner.
    monkeypatch.setattr("test_stackset_deploy.ADMIN", admin)
    aws.sts.get_caller_identity.return_value = {
        "Account": admin,
        "Arn": f"arn:aws:sts::{admin}:assumed-role/test-admin/session",
        "UserId": "TESTADMIN:session",
    }
    aws.org.list_delegated_administrators.return_value = {
        "DelegatedAdministrators": [{"Id": DELEGATE, "State": "ACTIVE"}]
    }
    aws.org.describe_account.side_effect = lambda AccountId: {
        "Account": {"Id": AccountId, "State": "ACTIVE"}
    }
    directory, pin = release(tmp_path / "core")
    core = {
        "account_id": admin,
        "region": REGION,
        "profile": "test-admin",
        "stage": "pilot",
        "principal_arns": [],
        "artifact_bucket": BUCKET,
        "release_directory": str(directory),
        "release_sha256": pin,
    }
    org = {
        "management_account_id": ADMIN,
        "organization_id": ORG,
        "stack_set_name": NAME,
        "call_as": "self" if admin == ADMIN else "delegated-admin",
        "organizational_unit_ids": [OU],
        "target_account_ids": [ACCOUNT, SIBLING],
        "enrollment_mode": "review-first",
    }
    config = {"mode": "organization", "organization": org, "core": core, "fleet": core}
    roles = {key: f"arn:aws:iam::{ADMIN}:role/{key}" for key in guide.FLEET_READ_ROLES}
    path = guide.private_write(
        tmp_path / "child.json", {"schema": guide.PLAN_SCHEMA, "config": config}
    )
    args = Namespace(
        plan=path, plan_sha256=deploy.sha256(path.read_bytes()), part="core", account_id=ACCOUNT
    )
    native = Namespace(
        **guide.scope_arguments(config, roles.values()),
        directory=directory,
        sha256=pin,
        profile="test-admin",
        plan=guide.companion(path, "core", "stackset.json"),
    )
    plan = deploy.plan(native, aws.session)
    guide.private_write(native.plan, plan)
    native.plan_sha256 = deploy.sha256(native.plan.read_bytes())
    record = {
        "part": "core",
        "plan_sha256": args.plan_sha256,
        "kind": "stackset",
        "native_plan_sha256": native.plan_sha256,
        "fleet_core_read_roles": roles,
    }
    deploy.apply(native, aws.session)
    aws.mark_complete(plan["plan_id"])
    aws.results.append({"Account": SIBLING, "Region": REGION, "Status": "SUCCEEDED"})
    receipt = deploy.observe(native, aws.session)
    guide.private_write(guide.companion(path, "core", "stackset-receipt.json"), receipt)
    aws.instances[0].update(StackId=STACK, StackInstanceStatus={"DetailedStatus": "SUCCEEDED"})
    aws.cfn.describe_stack_instance.return_value = {"StackInstance": aws.instances[0]}
    aws.cfn.delete_stack_instances.return_value = {"OperationId": TOKEN}
    row = Installation(
        "core",
        "test",
        ACCOUNT,
        REGION,
        "member",
        "pilot",
        "stackset",
        "activation recorded",
        path,
        STACK,
        args.plan_sha256,
    )
    aws.cfn.reset_mock()
    return aws, (row, args, config, record)


@pytest.mark.parametrize("installed", [ADMIN, DELEGATE], indirect=True)
def test_only_one_exact_member_and_one_bound_operation(installed):
    aws, params = installed
    scope = uninstall.inspect_member(*params)
    assert json.loads(json.dumps(scope)) == scope
    assert scope["stack_id"] == STACK and scope["stack_set_arn"] == SET_ARN
    assert scope["template_sha256"] == deploy.digest(json.loads(aws.current["TemplateBody"]))
    aws.cfn.delete_stack_instances.assert_not_called()
    marker = Mock()
    aws.cfn.attach_mock(marker, "mark_submitted")
    assert uninstall.start_member(*params, scope, TOKEN, before_submit=marker) is None
    marker.assert_called_once_with()
    assert [call[0] for call in aws.cfn.mock_calls[-3:]] == [
        "describe_stack_instance",
        "mark_submitted",
        "delete_stack_instances",
    ]
    aws.cfn.delete_stack_instances.assert_called_once_with(
        StackSetName=SET_ID,
        CallAs="SELF" if scope["admin_account_id"] == ADMIN else "DELEGATED_ADMIN",
        DeploymentTargets=TARGET,
        Regions=[REGION],
        RetainStacks=False,
        OperationId=TOKEN,
        OperationPreferences=deploy.PREFERENCES,
    )
    model = BotocoreSession().get_service_model("cloudformation")
    validate_parameters(
        aws.cfn.delete_stack_instances.call_args.kwargs,
        model.operation_model("DeleteStackInstances").input_shape,
    )
    aws.cfn.delete_stack_set.assert_not_called()
    aws.cfn.delete_stack.assert_not_called()
    aws.cfn.update_stack_set.assert_not_called()


@pytest.mark.parametrize(
    "change",
    [
        "account",
        "parent",
        "set",
        "tag",
        "template",
        "automatic",
        "managed",
        "principal",
        "stack",
        "operation",
        "member",
        "override",
        "pending",
        "drift",
        "duplicate",
        "scope",
        "token",
        "lock",
    ],
)
def test_change_after_review_cannot_submit(installed, change):
    aws, params = installed
    scope = uninstall.inspect_member(*params)
    if change == "account":
        aws.sts.get_caller_identity.return_value["Account"] = SIBLING
    elif change == "parent":
        aws.org.list_parents.return_value["Parents"][0]["Id"] = "ou-next-12345678"
    elif change == "set":
        aws.current["StackSetARN"] = SET_ARN[:-1] + "a"
    elif change == "tag":
        aws.current["Tags"][0]["Value"] = "other"
    elif change == "template":
        aws.current["TemplateBody"] = "{}"
    elif change == "automatic":
        aws.current["AutoDeployment"]["Enabled"] = True
    elif change == "managed":
        aws.current["PermissionModel"] = "SELF_MANAGED"
    elif change == "principal":
        aws.sts.get_caller_identity.return_value["UserId"] = "OTHER:session"
    elif change == "stack":
        aws.instances[0]["StackId"] = STACK[:-1] + "9"
    elif change == "operation":
        aws.instances[0]["LastOperationId"] = "later"
    elif change == "member":
        aws.instances[0]["Account"] = SIBLING
    elif change == "override":
        aws.instances[0]["ParameterOverrides"] = [{"ParameterKey": "Env"}]
    elif change == "drift":
        aws.instances[0]["DriftStatus"] = "DRIFTED"
    elif change == "duplicate":
        aws.instances.append(dict(aws.instances[0]))
    elif change == "pending":
        aws.operations["busy"] = {"OperationId": "busy", "Action": "DELETE", "Status": "RUNNING"}
    elif change == "scope":
        scope["account_id"] = SIBLING
    elif change == "token":
        aws.operations[TOKEN] = {"OperationId": TOKEN, "Action": "DELETE", "Status": "SUCCEEDED"}
    elif change == "lock":
        aws.s3.get_object.side_effect = cf_error("AccessDenied")
    marker = Mock()
    with pytest.raises(FleetManagerError):
        uninstall.start_member(*params, scope, TOKEN, before_submit=marker)
    marker.assert_not_called()
    aws.cfn.delete_stack_instances.assert_not_called()


def test_missing_member_evidence_stops_before_aws(installed):
    aws, (row, *rest) = installed
    with pytest.raises(FleetManagerError):
        uninstall.inspect_member(replace(row, stack_id=None), *rest)
    aws.cfn.describe_stack_set.assert_not_called()


def test_lost_ack_readback_never_reissues_delete(installed):
    aws, params = installed
    scope = uninstall.inspect_member(*params)
    aws.cfn.delete_stack_instances.side_effect = cf_error("RequestTimeout")
    marker = Mock()
    with pytest.raises(ClientError):
        uninstall.start_member(*params, scope, TOKEN, before_submit=marker)
    marker.assert_called_once_with()

    def readback():
        return uninstall.member_status(*params, scope, TOKEN)

    assert readback() == "unknown"
    op = aws.operations[TOKEN] = {
        "StackSetId": SET_ID,
        "OperationId": TOKEN,
        "Action": "DELETE",
        "RetainStacks": False,
        "DeploymentTargets": TARGET,
        "Status": "RUNNING",
    }
    assert readback() == "pending"
    op["Status"] = "FAILED"
    assert readback() == "failed"
    op["Status"] = "SUCCEEDED"
    assert readback() == "unknown"  # Additional result for a different member.
    aws.results.pop()
    assert readback() == "unknown"  # The original association still exists.
    aws.cfn.describe_stack_instance.side_effect = cf_error("AccessDenied")
    assert readback() == "unknown"
    aws.cfn.describe_stack_instance.side_effect = cf_error("StackInstanceNotFound")
    assert readback() == "unknown"  # The filtered inventory still contains the instance.
    aws.instances.clear()
    assert readback() == "complete"
    aws.cfn.list_stack_instances.assert_called_with(
        StackSetName=SET_ID, CallAs="SELF", StackInstanceAccount=ACCOUNT, StackInstanceRegion=REGION
    )
    for key, value in {
        "StackSetId": NAME,
        "Action": "UPDATE",
        "RetainStacks": True,
        "OperationId": "other",
        "DeploymentTargets": {**TARGET, "Accounts": [SIBLING]},
    }.items():
        aws.operations[TOKEN] = {**op, key: value}
        assert readback() == "unknown"
    aws.operations[TOKEN] = op
    for key, value in {"Account": SIBLING, "Region": "us-west-1", "Status": "FAILED"}.items():
        aws.results = [{"Account": ACCOUNT, "Region": REGION, "Status": "SUCCEEDED", key: value}]
        assert readback() == "unknown"
    aws.cfn.delete_stack_instances.assert_called_once()


def test_wrong_ack_does_not_trigger_another_operation(installed):
    aws, params = installed
    scope = uninstall.inspect_member(*params)
    aws.cfn.delete_stack_instances.return_value = {"OperationId": "different"}
    marker = Mock()
    with pytest.raises(FleetManagerError, match="operation ID"):
        uninstall.start_member(*params, scope, TOKEN, before_submit=marker)
    marker.assert_called_once_with()
    aws.cfn.delete_stack_instances.assert_called_once()
    assert uninstall.member_status(*params, scope, TOKEN) == "unknown"
    aws.cfn.delete_stack_instances.assert_called_once()


def test_marker_failure_stops_before_any_further_aws_call(installed):
    aws, params = installed
    scope = uninstall.inspect_member(*params)
    clients = (aws.sts, aws.org, aws.cfn, aws.s3)

    def fail_claim():
        aws.cfn.delete_stack_instances.assert_not_called()
        assert aws.cfn.mock_calls[-1][0] == "describe_stack_instance"
        for client in clients:
            client.reset_mock()
        raise FileExistsError("already claimed")

    marker = Mock(side_effect=fail_claim)
    with pytest.raises(FileExistsError, match="already claimed"):
        uninstall.start_member(*params, scope, TOKEN, before_submit=marker)
    marker.assert_called_once_with()
    assert all(not client.mock_calls for client in clients)

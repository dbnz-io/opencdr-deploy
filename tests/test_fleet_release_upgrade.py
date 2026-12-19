"""Fleet release upgrades must keep the existing native workspace binding private."""

import json
from copy import deepcopy

import pytest
from botocore.exceptions import ClientError
from test_fleet_control_plane import native_template
from test_release_changes import bind_portable_polling
from test_release_changes import plan as plan

from opencdr_deploy import artifacts
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.fleet_polling import POLLING_PARAMETER

ROLE = "PlatformBootstrapRoleArn"
EXTERNAL = "PlatformExternalId"
ARN = "arn:aws:iam::111111111111:role/platform/bootstrap"
SECRET = "opencdr-v1-" + "f" * 64
PRODUCT = "opencdr-fleet-manager"
STACK = f"arn:aws:cloudformation:us-east-1:123456789012:stack/{PRODUCT}-prod/id"
CHANGE = "arn:aws:cloudformation:us-east-1:123456789012:changeSet/opencdr-release/id"


@pytest.fixture
def upgrade(plan, monkeypatch):
    args, session, cfn, s3, candidate = plan
    args.change_set_arn = CHANGE
    current = native_template()
    paired = current["Conditions"]["PlatformConnectionEnabled"]
    blank = {"Fn::And": [{"Fn::Equals": [{"Ref": key}, ""]} for key in (ROLE, EXTERNAL)]}
    current["Rules"] = {
        "PlatformConnectionInputPair": {"Assertions": [{"Assert": {"Fn::Or": [blank, paired]}}]}
    }
    bind_portable_polling(current)
    candidate.update(deepcopy(current))
    monkeypatch.setattr(
        artifacts, "load_release", lambda *_: ({"product": PRODUCT, "version": "0.3.0"}, candidate)
    )
    state = cfn.describe_stacks.return_value["Stacks"][0]
    state.update(
        StackName=PRODUCT + "-prod",
        StackId=STACK,
        StackStatus="UPDATE_COMPLETE",
        Parameters=[
            {"ParameterKey": ROLE, "ParameterValue": ARN},
            {"ParameterKey": EXTERNAL, "ParameterValue": "****"},
            {"ParameterKey": POLLING_PARAMETER, "ParameterValue": "true"},
        ],
    )
    cfn.get_template.side_effect = lambda **kw: {
        "TemplateBody": candidate if "ChangeSetName" in kw else current
    }
    cfn.describe_change_set.side_effect = None
    cfn.describe_change_set.return_value = {
        "Status": "CREATE_COMPLETE",
        "ExecutionStatus": "AVAILABLE",
        "StackName": state["StackName"],
        "StackId": STACK,
        "Changes": [],
        "Parameters": [
            {"ParameterKey": ROLE, "UsePreviousValue": True},
            {"ParameterKey": EXTERNAL, "UsePreviousValue": True, "ParameterValue": "****"},
            {"ParameterKey": POLLING_PARAMETER, "UsePreviousValue": True},
        ],
    }
    return args, session, cfn, s3, candidate, current, state


@pytest.mark.parametrize("role,external", [(ARN, "****"), ("", "****"), ("", ""), (ARN, SECRET)])
@pytest.mark.parametrize("detection_polling", ["true", "false"])
def test_update_preserves_both_parameters_without_resubmitting_values(
    upgrade, role, external, detection_polling
):
    args, session, cfn, s3, _, _, state = upgrade
    state["Parameters"][0]["ParameterValue"] = role
    state["Parameters"][1]["ParameterValue"] = external
    state["Parameters"][2]["ParameterValue"] = detection_polling
    result = artifacts.prepare_change(args, session)
    assert result["executed"] is False
    call = cfn.create_change_set.call_args.kwargs
    assert call["ChangeSetType"] == "UPDATE"
    params = {item["ParameterKey"]: item for item in call["Parameters"]}
    for key in (ROLE, EXTERNAL):
        assert params[key] == {"ParameterKey": key, "UsePreviousValue": True}
    assert params[POLLING_PARAMETER] == {
        "ParameterKey": POLLING_PARAMETER,
        "UsePreviousValue": True,
    }
    for private in (SECRET, "****", ARN):
        assert private not in json.dumps([result, call])
        assert private.encode() not in s3.put_object.call_args.kwargs["Body"]
    cfn.execute_change_set.assert_not_called()
    artifacts.execute_change(args, session)
    cfn.execute_change_set.assert_called_once_with(ChangeSetName=CHANGE)


@pytest.mark.parametrize("detection_polling", ["true", "false"])
def test_update_rejects_artifact_that_cannot_retain_detection_polling(upgrade, detection_polling):
    args, session, cfn, s3, candidate, _, state = upgrade
    state["Parameters"][2]["ParameterValue"] = detection_polling
    del candidate["Parameters"][POLLING_PARAMETER]
    with pytest.raises(FleetManagerError, match="preserve the Fleet detection polling"):
        artifacts.prepare_change(args, session)
    s3.put_object.assert_not_called()
    cfn.create_change_set.assert_not_called()
    with pytest.raises(FleetManagerError, match="preserve the Fleet detection polling"):
        artifacts.execute_change(args, session)
    cfn.execute_change_set.assert_not_called()


def source_polling_template(current, enabled):
    current["Parameters"].pop(POLLING_PARAMETER)
    current["Conditions"].pop(POLLING_PARAMETER)
    current["Resources"]["DetectionScheduleEventsRuleSchedule1"] = {
        "Type": "AWS::Events::Rule",
        "Properties": {"State": "ENABLED" if enabled else "DISABLED"},
    }
    for name in ("DetectionScheduleLambdaFunction", "DetectionPollLambdaFunction"):
        current["Resources"][name] = {
            "Type": "AWS::Lambda::Function",
            "Properties": {
                "Environment": {"Variables": {"DETECTION_POLLING_ENABLED": str(enabled).lower()}},
            },
        }


@pytest.mark.parametrize("enabled", [True, False])
def test_portable_upgrade_preserves_source_installed_fleet_polling(upgrade, enabled):
    args, session, cfn, _, _, current, state = upgrade
    state["Parameters"].pop()
    source_polling_template(current, enabled)
    artifacts.prepare_change(args, session)
    parameters = cfn.create_change_set.call_args.kwargs["Parameters"]
    planned = next(row for row in parameters if row["ParameterKey"] == POLLING_PARAMETER)
    assert planned == {"ParameterKey": POLLING_PARAMETER, "ParameterValue": str(enabled).lower()}
    cfn.describe_change_set.return_value["Parameters"][-1] = planned
    artifacts.execute_change(args, session)
    cfn.execute_change_set.assert_called_once_with(ChangeSetName=CHANGE)


def test_reject_stale_source_polling_change_set_at_execution(upgrade):
    args, session, cfn, _, _, current, state = upgrade
    state["Parameters"].pop()
    source_polling_template(current, False)
    cfn.describe_change_set.return_value["Parameters"][-1] = {
        "ParameterKey": POLLING_PARAMETER,
        "ParameterValue": "true",
    }
    with pytest.raises(FleetManagerError, match="does not preserve Fleet detection polling"):
        artifacts.execute_change(args, session)
    cfn.execute_change_set.assert_not_called()


def test_portable_upgrade_blocks_conflicting_source_polling_settings(upgrade):
    args, session, cfn, s3, _, current, state = upgrade
    state["Parameters"].pop()
    source_polling_template(current, False)
    current["Resources"]["DetectionPollLambdaFunction"]["Properties"]["Environment"]["Variables"][
        "DETECTION_POLLING_ENABLED"
    ] = "true"
    with pytest.raises(FleetManagerError, match="Cannot verify the existing Fleet detection"):
        artifacts.prepare_change(args, session)
    s3.put_object.assert_not_called()
    cfn.create_change_set.assert_not_called()


@pytest.mark.parametrize(
    "resource",
    ["condition", "schedule", "DetectionScheduleLambdaFunction", "DetectionPollLambdaFunction"],
)
def test_portable_release_rejects_a_polling_flag_that_does_not_control_runtime(upgrade, resource):
    args, session, cfn, s3, candidate, _, state = upgrade
    state["Parameters"][-1]["ParameterValue"] = "false"
    if resource == "condition":
        candidate["Conditions"][POLLING_PARAMETER] = {"Fn::Equals": ["true", "true"]}
    elif resource == "schedule":
        candidate["Resources"]["DetectionScheduleEventsRuleSchedule1"]["Properties"]["State"] = (
            "ENABLED"
        )
    else:
        candidate["Resources"][resource]["Properties"]["Environment"]["Variables"][
            "DETECTION_POLLING_ENABLED"
        ] = "true"
    with pytest.raises(FleetManagerError, match="matching schedule and worker bindings"):
        artifacts.prepare_change(args, session)
    s3.put_object.assert_not_called()
    cfn.create_change_set.assert_not_called()
    with pytest.raises(FleetManagerError, match="matching schedule and worker bindings"):
        artifacts.execute_change(args, session)
    cfn.execute_change_set.assert_not_called()


def test_portable_upgrade_does_not_trust_an_unbound_live_polling_parameter(upgrade):
    args, session, cfn, s3, _, current, _ = upgrade
    source_polling_template(current, False)
    # Historical misconfiguration: the stored true value does not control collection.
    current["Parameters"][POLLING_PARAMETER] = {"Type": "String", "Default": "true"}
    with pytest.raises(FleetManagerError, match="matching schedule and worker bindings"):
        artifacts.prepare_change(args, session)
    s3.put_object.assert_not_called()
    cfn.create_change_set.assert_not_called()
    with pytest.raises(FleetManagerError, match="matching schedule and worker bindings"):
        artifacts.execute_change(args, session)
    cfn.execute_change_set.assert_not_called()


def test_release_executes_an_explicit_polling_change(upgrade):
    args, session, cfn, *_ = upgrade
    args.detection_polling_enabled = False
    artifacts.prepare_change(args, session)
    call = cfn.create_change_set.call_args.kwargs
    planned = next(row for row in call["Parameters"] if row["ParameterKey"] == POLLING_PARAMETER)
    assert planned == {"ParameterKey": POLLING_PARAMETER, "ParameterValue": "false"}
    cfn.describe_change_set.return_value["Parameters"][-1] = planned
    cfn.describe_change_set.return_value["Description"] = call["Description"]
    artifacts.execute_change(args, session)
    cfn.execute_change_set.assert_called_once_with(ChangeSetName=CHANGE)


@pytest.mark.parametrize(
    "break_pair",
    [
        lambda old, new, rows: rows.pop(0),
        lambda old, new, rows: rows.pop(1),
        lambda old, new, rows: rows.append(dict(rows[1])),
        lambda old, new, rows: rows[0].update(ParameterValue="invalid-role"),
        lambda old, new, rows: rows[1].update(ParameterValue=""),
        lambda old, new, rows: old["Parameters"].pop(ROLE),
        lambda old, new, rows: old["Parameters"][EXTERNAL].pop("NoEcho"),
        lambda old, new, rows: new["Parameters"].pop(ROLE),
        lambda old, new, rows: new["Parameters"].pop(EXTERNAL),
        lambda old, new, rows: new["Parameters"][EXTERNAL].update(NoEcho=False),
        lambda old, new, rows: new["Parameters"][EXTERNAL].update(Type="Number"),
        lambda old, new, rows: new["Parameters"][ROLE].update(Default=ARN),
        lambda old, new, rows: new.pop("Rules"),
        lambda old, new, rows: new["Conditions"].pop("PlatformConnectionEnabled"),
        lambda old, new, rows: new["Resources"].pop("PlatformConnectionInvokeRole"),
        lambda old, new, rows: new["Outputs"].update(Leak={"Value": {"Ref": EXTERNAL}}),
    ],
)
def test_ambiguous_or_unprotected_pair_blocks_plan_and_execute(upgrade, break_pair):
    args, session, cfn, s3, candidate, current, state = upgrade
    break_pair(current, candidate, state["Parameters"])
    with pytest.raises(FleetManagerError):
        artifacts.prepare_change(args, session)
    s3.put_object.assert_not_called()
    cfn.create_change_set.assert_not_called()
    with pytest.raises(FleetManagerError):
        artifacts.execute_change(args, session)
    cfn.execute_change_set.assert_not_called()


@pytest.mark.parametrize("key", [ROLE, EXTERNAL])
def test_reject_change_set_that_replaces_either_value(upgrade, key):
    args, session, cfn, *_ = upgrade
    rows = cfn.describe_change_set.return_value["Parameters"]
    row = next(item for item in rows if item["ParameterKey"] == key)
    row.update(UsePreviousValue=False, ParameterValue="other")
    for action in (artifacts.prepare_change, artifacts.execute_change):
        with pytest.raises(FleetManagerError, match="does not retain"):
            action(args, session)
    cfn.execute_change_set.assert_not_called()


def test_older_fleet_does_not_claim_new_native_parameters(upgrade):
    args, session, cfn, _, candidate, current, state = upgrade
    current.clear()
    current.update(Resources={})
    state["Parameters"] = []
    candidate["Parameters"][POLLING_PARAMETER]["Default"] = "true"
    cfn.describe_change_set.return_value["Parameters"] = []
    artifacts.prepare_change(args, session)
    params = cfn.create_change_set.call_args.kwargs["Parameters"]
    assert {ROLE, EXTERNAL}.isdisjoint(item["ParameterKey"] for item in params)
    assert {"ParameterKey": POLLING_PARAMETER, "ParameterValue": "false"} in params
    cfn.execute_change_set.assert_not_called()


def test_older_fleet_cannot_adopt_workspace_from_release_defaults(upgrade):
    args, session, cfn, s3, candidate, current, state = upgrade
    current.clear()
    current.update(Resources={})
    state["Parameters"] = state["Parameters"][2:]
    candidate["Parameters"][ROLE]["Default"] = ARN
    candidate["Parameters"][EXTERNAL]["Default"] = SECRET
    with pytest.raises(FleetManagerError):
        artifacts.prepare_change(args, session)
    s3.put_object.assert_not_called()
    cfn.create_change_set.assert_not_called()


def test_create_uses_the_explicit_pair_only(upgrade):
    args, session, cfn, *_ = upgrade
    cfn.describe_stacks.side_effect = ClientError(
        {
            "Error": {
                "Code": "ValidationError",
                "Message": f"Stack with id {PRODUCT}-prod does not exist",
            }
        },
        "DescribeStacks",
    )
    artifacts.prepare_change(
        args,
        session,
        create_only=True,
        platform_connection={"bootstrap_role_arn": ARN, "external_id": SECRET},
    )
    call = cfn.create_change_set.call_args.kwargs
    assert call["ChangeSetType"] == "CREATE"
    params = {item["ParameterKey"]: item for item in call["Parameters"]}
    for key, value in ((ROLE, ARN), (EXTERNAL, SECRET)):
        assert params[key] == {"ParameterKey": key, "ParameterValue": value}

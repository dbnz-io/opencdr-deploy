"""Existing-Core configuration against synthetic CloudFormation and private local receipts."""

from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from botocore.session import Session as BotocoreSession
from botocore.validate import validate_parameters
from test_stackset_deploy import ACCOUNT, REGION, release
from test_uninstall_stackset import TARGET
from test_uninstall_stackset import installed as installed

from opencdr_deploy import core_config_update as update
from opencdr_deploy.fleet_api import FleetManagerError

ROOT = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:"
STACK = ROOT + "stack/opencdr-pilot/00000001-0002-0003-0004-000000000005"
ENDPOINT = f"https://abc1234567.execute-api.{REGION}.amazonaws.com/pilot"
REPLAY = "DetectionReplayDays"
RECOVERY = "AdditionalPointInTimeRecoveryEnabled"
START = datetime(2026, 1, 1, tzinfo=UTC)


def _fields(values):
    return [{"ParameterKey": k, "ParameterValue": v} for k, v in values.items()]


def _settings(template):
    template["Parameters"].update(
        {
            REPLAY: {"Type": "Number", "Default": 7, "MinValue": 7, "MaxValue": 30},
            RECOVERY: {"Type": "String", "Default": "false"},
            "CloudTrailEnabled": {"Type": "String", "Default": "true"},
            "DisabledCloudTrailSources": {"Type": "String", "Default": ""},
        }
    )
    template["Outputs"] = {"CoreConfigurationVersion": {"Value": "1"}}
    env = template["Resources"]["CoreLambda"]["Properties"].setdefault(
        "Environment", {"Variables": {}}
    )
    env["Variables"].update(
        {"DAYS": {"Ref": REPLAY}, "FILTER": {"Ref": "DisabledCloudTrailSources"}}
    )
    template["Resources"]["DetectionFeedTable"]["Properties"] = {
        "PointInTimeRecoverySpecification": {"PointInTimeRecoveryEnabled": {"Ref": RECOVERY}}
    }


def _client(monkeypatch, stack, template, values, *, account=ACCOUNT):
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    member = Mock()
    actor = {
        "Account": account,
        "UserId": "MEMBER:session",
        "Arn": f"arn:aws:sts::{account}:assumed-role/member/session",
    }
    sts = Mock()
    sts.get_caller_identity.return_value = actor
    session = Mock()
    session.client.side_effect = lambda service, **kw: {"sts": sts, "cloudformation": member}[
        service
    ]
    monkeypatch.setattr(update.deploy, "open_session", lambda **kwargs: session)
    outputs = {
        "CoreAccountId": account,
        "CoreHomeRegion": REGION,
        "CoreProduct": "OpenCDR Core",
        "ServiceEndpoint": ENDPOINT,
    }
    live = {
        "StackStatus": "CREATE_COMPLETE",
        "StackId": stack,
        "StackName": stack.split("/")[1],
        "CreationTime": START,
        "Parameters": _fields(values),
        "Outputs": [{"OutputKey": k, "OutputValue": v} for k, v in outputs.items()],
    }
    member.describe_stacks.return_value = {"Stacks": [live]}
    member.get_template.return_value = {"TemplateBody": template}
    return SimpleNamespace(session=session, cfn=member, actor=actor, live=live, template=template)


def _complete(client, params):
    live = client.live
    values = update._params(live["Parameters"])
    values.update({x["ParameterKey"]: x["ParameterValue"] for x in params if "ParameterValue" in x})
    live.update(
        StackStatus="UPDATE_COMPLETE",
        Parameters=_fields(values),
        LastUpdatedTime=live.get("LastUpdatedTime", START) + timedelta(minutes=1),
    )


def _validate(operation, call):
    shape = BotocoreSession().get_service_model("cloudformation").operation_model(operation)
    validate_parameters(call, shape.input_shape)


@pytest.fixture
def standalone(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    template = {
        "Parameters": {"Stage": {"Type": "String"}, "Other": {"Type": "String", "NoEcho": True}},
        "Resources": {
            "DetectionFeedTable": {"Type": "AWS::DynamoDB::Table"},
            "CoreLambda": {"Type": "AWS::Lambda::Function", "Properties": {}},
        },
    }
    _settings(template)
    values = {
        "Stage": "pilot",
        "Other": "****",
        REPLAY: "7",
        RECOVERY: "false",
        "CloudTrailEnabled": "true",
        "DisabledCloudTrailSources": "",
    }
    client = _client(monkeypatch, STACK, template, values)
    deployment = {
        "prebuilt": {
            "stack_id": STACK,
            "template_sha256": update.digest(template),
            "plan_sha256": "a" * 64,
            "release_sha256": "b" * 64,
        },
        "stage": "pilot",
        "expected_account_id": ACCOUNT,
        "region": REGION,
        "aws_profile": "member",
        "api_url": ENDPOINT,
        "auth_mode": "iam",
        "access": "administrator",
    }
    path = update.guide.private_write(
        tmp_path / "registry.json", {"version": 1, "deployments": {"demo": deployment}}
    )
    client.row = update.inventory._named(path, "core", "demo", deployment)
    change = {
        "Type": "Resource",
        "ResourceChange": {
            "Action": "Modify",
            "LogicalResourceId": "CoreLambda",
            "Replacement": "False",
            "ResourceType": "AWS::Lambda::Function",
        },
    }
    client.result = {
        "Changes": [change],
        "StackId": STACK,
        "Status": "CREATE_COMPLETE",
        "ExecutionStatus": "AVAILABLE",
    }
    client.cfn.describe_change_set.return_value = client.result

    def prepare(**kw):
        name = kw["ChangeSetName"]
        arn = ROOT + "changeSet/" + name + "/990b65fd"
        client.result.update(ChangeSetName=name, ChangeSetId=arn, Parameters=kw["Parameters"])
        return {"Id": arn, "StackId": STACK}

    def execute(**kw):
        _complete(client, client.result["Parameters"])
        client.cfn.describe_stack_events.return_value = {
            "StackEvents": [
                {
                    "StackId": STACK,
                    "ResourceType": "AWS::CloudFormation::Stack",
                    "PhysicalResourceId": STACK,
                    "ClientRequestToken": kw["ClientRequestToken"],
                    "ResourceStatus": "UPDATE_COMPLETE",
                }
            ]
        }

    client.cfn.create_change_set.side_effect = prepare
    client.cfn.execute_change_set.side_effect = execute
    return client


def test_adopted_stack_previous_template_and_verified_basis(standalone):
    row = standalone.row
    assert update.reconcile(row) == "none"
    state = update.inspect(row)
    assert state["configuration"]["replay_days"] == 7 and state["endpoint"] == ENDPOINT
    prompts = []
    for value in (14, 21):
        plan = update.review(row, {"replay_days": value})
        assert update.apply(row, plan, lambda review: prompts.append(review) is None) == "verified"
        params = update._params(standalone.live["Parameters"])
        assert params[REPLAY] == str(value)
        assert update.activation_basis(standalone.live, standalone.template, params)[REPLAY] == "7"
    assert [x["action"] for x in prompts] == ["prepare", "execute"] * 2
    assert "Other" not in repr(prompts) and "****" not in repr(prompts)
    assert prompts[0]["changes"] == {REPLAY: {"before": "7", "after": "14"}}
    request = standalone.cfn.create_change_set.call_args.kwargs
    assert request["StackName"] == STACK and request["UsePreviousTemplate"] is True
    assert {"ParameterKey": "Other", "UsePreviousValue": True} in request["Parameters"]
    _validate("CreateChangeSet", request)
    _validate("ExecuteChangeSet", standalone.cfn.execute_change_set.call_args.kwargs)
    for path in update._home().glob("*.json"):
        assert path.stat().st_mode & 0o077 == 0 and "****" not in path.read_text()
    standalone.live["Parameters"][-1]["ParameterValue"] = "changed"
    with pytest.raises(FleetManagerError):
        update.activation_basis(standalone.live, standalone.template, params)


@pytest.mark.parametrize("approval", ["prepare", "execute"])
def test_declining_never_executes(standalone, approval):
    row = standalone.row
    plan = update.review(row, {"replay_days": 14})
    assert update.apply(row, plan, lambda prompt: prompt["action"] != approval) == "cancelled"
    standalone.cfn.execute_change_set.assert_not_called()
    assert update.reconcile(row) == "none"


def test_no_effect_never_requests_approval(standalone):
    row = standalone.row
    assert (
        update.apply(row, update.review(row, {"replay_days": 7}), lambda _: pytest.fail())
        == "verified"
    )
    standalone.cfn.create_change_set.assert_not_called()


@pytest.mark.parametrize(
    "change",
    ["principal", "template", "parameter", "stack", "plan", "replacement", "addition", "late"],
)
def test_reject_unreviewed_changes(standalone, change):
    row = standalone.row
    plan = update.review(row, {"replay_days": 14})
    if change == "plan":
        plan["changes"][REPLAY]["after"] = "29"

    def approve(prompt):
        if prompt["action"] == "prepare":
            if change == "principal":
                standalone.actor["UserId"] = "OTHER:session"
            if change == "template":
                standalone.template["Metadata"] = {"different": True}
            if change == "parameter":
                standalone.live["Parameters"][1]["ParameterValue"] = "different"
            if change == "stack":
                standalone.live["StackId"] += "1"
            if change == "replacement":
                standalone.result["Changes"][0]["ResourceChange"]["Replacement"] = "Conditional"
            if change == "addition":
                standalone.result["Changes"][0]["ResourceChange"]["Action"] = "Add"
        elif change == "late":
            standalone.result["Changes"][0]["ResourceChange"]["Replacement"] = "True"
        return True

    with pytest.raises(FleetManagerError):
        update.apply(row, plan, approve)
    standalone.cfn.execute_change_set.assert_not_called()


def test_uncertain_submission_checks_original_no_retry(standalone):
    row = standalone.row
    plan = update.review(row, {"replay_days": 14})
    execute = standalone.cfn.execute_change_set.side_effect
    standalone.cfn.execute_change_set.side_effect = OSError("lost response")
    assert update.apply(row, plan, lambda _: True) == "pending"
    assert update.reconcile(row) == "pending"
    with pytest.raises(FleetManagerError, match="unconfirmed"):
        update.apply(row, plan, lambda _: True)
    attempt = standalone.cfn.execute_change_set.call_args.kwargs
    execute(**attempt)
    events = standalone.cfn.describe_stack_events.return_value["StackEvents"]
    token = events[0]["ClientRequestToken"]
    events[0]["ClientRequestToken"] = "other-operation"
    assert update.reconcile(row) == "pending"
    events[0]["ClientRequestToken"] = token
    assert update.reconcile(row) == "verified"
    standalone.cfn.execute_change_set.assert_called_once()


def test_forwarding_unknown_blocks_only_top_level_toggles(standalone):
    row = standalone.row
    assert update.inspect(row)["forwarding"]
    with pytest.raises(FleetManagerError, match="forwarding"):
        update.review(row, {"cloudtrail": False})
    assert update.review(row, {"disabled_sources": ["aws.s3"]})["changes"]


def test_unsafe_resource_mutation(standalone):
    template = standalone.template
    template["Conditions"] = {"Keep": {"Fn::Equals": [{"Ref": REPLAY}, 7]}}
    template["Resources"]["DetectionFeedTable"]["Condition"] = "Keep"
    with pytest.raises(FleetManagerError, match="outside configuration"):
        update._affected(template, {REPLAY})


@pytest.fixture
def managed(tmp_path, monkeypatch, request):
    # Build the real native review, pinned receipt and two-account AWS fixture.
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(
        "test_uninstall_stackset.release",
        lambda path: release(path, guarded=True, mutate=_settings),
    )
    aws, args = request.getfixturevalue("installed")
    row, native, config, record = args

    def source(chosen):
        args = deepcopy(native)
        args.account_id = chosen.account_id
        return args, config, record

    monkeypatch.setattr(update.uninstall, "_source", source)
    template, base, _ = update.deploy.current_definition(aws.current)
    for key, spec in template["Parameters"].items():
        base.setdefault(key, str(spec.get("Default", "")))
    aws.current["Parameters"] = _fields(base)
    client = _client(monkeypatch, row.stack_id, template, base)
    client.row = row
    client.admin = aws
    client.args = args
    client.original = next(iter(aws.operations))

    def results(OperationId, **kw):
        return {"Summaries": aws.results if OperationId == client.original else aws.results[:1]}

    aws.cfn.list_stack_set_operation_results.side_effect = results

    def submit(**kw):
        response = aws.submit("UPDATE", kw)
        operation = kw["OperationId"]
        aws.operations[operation].update(
            Status="SUCCEEDED", DeploymentTargets=kw["DeploymentTargets"]
        )
        aws.instances[0].update(
            LastOperationId=operation, ParameterOverrides=kw["ParameterOverrides"]
        )
        _complete(client, kw["ParameterOverrides"])
        return response

    aws.cfn.update_stack_instances.side_effect = submit
    return client


def test_stackset_one_reviewed_member_only_preserves_authorized_overrides(managed):
    row = managed.row
    admin = managed.admin
    prompts = []
    for settings in ({"replay_days": 14}, {"recovery": True}):
        plan = update.review(row, settings)
        assert update.apply(row, plan, lambda review: prompts.append(review) is None) == "verified"
    assert [p["action"] for p in prompts] == ["update_member"] * 2
    call = admin.cfn.update_stack_instances.call_args.kwargs
    _validate("UpdateStackInstances", call)
    assert call["DeploymentTargets"] == TARGET and call["Regions"] == [REGION]
    assert update._params(call["ParameterOverrides"]) == {REPLAY: "14", RECOVERY: "true"}
    assert call["OperationId"] == prompts[-1]["token"]
    assert update.inspect(row)["configuration"]["recovery"] is True
    admin.cfn.update_stack_set.assert_not_called()
    managed.cfn.execute_change_set.assert_not_called()
    # Existing removal code still recognizes the exact configured member.
    scope, _, _ = update.uninstall_stackset._inspect(*managed.args)
    assert scope["stack_id"] == row.stack_id
    admin.cfn.delete_stack_instances.assert_not_called()
    admin.instances[0]["ParameterOverrides"][0]["ParameterValue"] = "tampered"
    with pytest.raises(FleetManagerError):
        update.inspect(row)
    with pytest.raises(FleetManagerError):
        update.uninstall_stackset._inspect(*managed.args)


@pytest.mark.parametrize("change", ["target", "parameter", "unknown", "profile", "parent"])
def test_member_drift_blocks_submission(managed, change):
    row = managed.row
    aws = managed.admin
    plan = update.review(row, {"replay_days": 14})

    def approve(prompt):
        if change == "target":
            aws.instances[0]["StackId"] += "1"
        if change == "parameter":
            aws.instances[0]["ParameterOverrides"] = _fields({REPLAY: "18"})
        if change == "unknown":
            aws.operations["unexpected"] = {
                "OperationId": "unexpected",
                "Action": "UPDATE",
                "Status": "SUCCEEDED",
            }
        if change == "profile":
            aws.sts.get_caller_identity.return_value["UserId"] = "OTHER:role"
        if change == "parent":
            aws.instances[0]["OrganizationalUnitId"] = "ou-q7z5-12234567"
        return True

    with pytest.raises(FleetManagerError):
        update.apply(row, plan, approve)
    aws.cfn.update_stack_instances.assert_not_called()


def test_original_assignment_and_aws_results_must_match(managed):
    row = managed.row
    aws = managed.admin
    plan = update.review(row, {"replay_days": 14})
    aws.cfn.update_stack_instances.side_effect = OSError("response lost")
    assert update.apply(row, plan, lambda _: True) == "pending"
    assert update.reconcile(row) == "pending"
    with pytest.raises(FleetManagerError):
        update.reconcile(replace(row, profile="different"))
    aws.cfn.update_stack_instances.assert_called_once()


def test_receipt_and_scope_bound_to_aws_operation(managed):
    row = managed.row
    aws = managed.admin
    plan = update.review(row, {"replay_days": 14})
    assert update.apply(row, plan, lambda _: True) == "verified"
    operation = aws.instances[0]["LastOperationId"]
    targets = aws.operations[operation]["DeploymentTargets"]
    targets["Accounts"].append("786543219876")
    with pytest.raises(FleetManagerError):
        update.inspect(row)
    targets["Accounts"].pop()
    path = update._entry(operation)
    document = deepcopy(update._read(path))
    document["claim"]["overrides"][REPLAY] = "15"
    path.write_bytes(update.guide.encode(document))
    with pytest.raises(FleetManagerError):
        update.inspect(row)


def test_two_members_previewed_together_and_applied_sequentially(managed, monkeypatch):
    """An approved update of the first account must leave the second preview usable."""
    from test_uninstall_stackset import SIBLING

    aws = managed.admin
    alternate = replace(
        managed.row,
        account_id=SIBLING,
        profile="sibling",
        stack_id=managed.row.stack_id.replace(ACCOUNT, SIBLING),
    )
    base = update._params(managed.live["Parameters"])
    sibling = _client(monkeypatch, alternate.stack_id, managed.template, base, account=SIBLING)
    sessions = {managed.row.profile: managed.session, alternate.profile: sibling.session}
    monkeypatch.setattr(
        update.deploy, "open_session", lambda profile_name, **kw: sessions[profile_name]
    )
    clients = {ACCOUNT: managed, SIBLING: sibling}
    instances = {
        ACCOUNT: aws.instances[0],
        SIBLING: {
            **deepcopy(aws.instances[0]),
            "Account": SIBLING,
            "StackId": alternate.stack_id,
        },
    }
    aws.cfn.describe_stack_instance.side_effect = lambda StackInstanceAccount, **kw: {
        "StackInstance": instances[StackInstanceAccount]
    }

    def results(OperationId, **kw):
        if OperationId == managed.original:
            return {"Summaries": aws.results}
        accounts = aws.operations[OperationId]["DeploymentTargets"]["Accounts"]
        return {"Summaries": [r for r in aws.results if r["Account"] in accounts]}

    def submit(**kw):
        response = aws.submit("UPDATE", kw)
        operation = kw["OperationId"]
        [account] = kw["DeploymentTargets"]["Accounts"]
        aws.operations[operation].update(
            Status="SUCCEEDED", DeploymentTargets=kw["DeploymentTargets"]
        )
        instances[account].update(
            LastOperationId=operation, ParameterOverrides=kw["ParameterOverrides"]
        )
        _complete(clients[account], kw["ParameterOverrides"])
        return response

    aws.cfn.list_stack_set_operation_results.side_effect = results
    aws.cfn.update_stack_instances.side_effect = submit
    first = update.review(managed.row, {"replay_days": 14})
    second = update.review(alternate, {"replay_days": 21})
    assert update.apply(managed.row, first, lambda _: True) == "verified"
    assert update.inspect(alternate)["configuration"]["replay_days"] == 7
    assert update.apply(alternate, second, lambda _: True) == "verified"
    assert update.inspect(managed.row)["configuration"]["replay_days"] == 14
    assert update.inspect(alternate)["configuration"]["replay_days"] == 21


def test_activation_accepts_only_approved_template_values_and_timestamp(managed):
    row = managed.row
    aws = managed.admin
    plan = update.review(row, {"replay_days": 14})
    assert update.apply(row, plan, lambda _: True) == "verified"
    _, reviewed, *_ = update.uninstall_stackset._context(*managed.args)
    proofs = update.history(aws.cfn, reviewed.current, reviewed.plan, aws.operations.values())
    activation = update.activation.MemberActivation(
        row.stack_id,
        row.account_id,
        row.region,
        managed.session,
        managed.actor["Arn"],
        managed.template,
        reviewed.plan["artifact"],
        {},
        replace(reviewed, configured=proofs),
        "test-admin",
    )
    activation.verify_member_template(managed.live, managed.template)
    managed.live["LastUpdatedTime"] += timedelta(seconds=1)
    with pytest.raises(FleetManagerError):
        activation.verify_member_template(managed.live, managed.template)
    managed.live["LastUpdatedTime"] -= timedelta(seconds=1)
    aws.instances[0]["LastOperationId"] = managed.original
    with pytest.raises(FleetManagerError):
        activation.verify_member_template(managed.live, managed.template)


def test_saved_ou_uses_pinned_records_before_any_aws_calls(managed):
    aws = managed.admin
    aws.session.reset_mock()
    managed.session.reset_mock()
    assert update.saved_ou(managed.row) == TARGET["OrganizationalUnitIds"][0]
    with pytest.raises(FleetManagerError):
        update.saved_ou(replace(managed.row, source="registry"))
    with pytest.raises(FleetManagerError):
        update.saved_ou(replace(managed.row, plan_sha256="1" * 64))
    managed.args[-1]["native_plan_sha256"] = "1" * 64
    with pytest.raises(FleetManagerError):
        update.saved_ou(managed.row)
    managed.session.client.assert_not_called()
    aws.session.client.assert_not_called()


def test_read_only_adoption_is_not_update_authority(standalone):
    row = standalone.row
    data, _ = update.inventory._read(row.path)
    data["deployments"][row.name]["access"] = "observer"
    row.path.write_bytes(update.guide.encode(data))
    with pytest.raises(FleetManagerError, match="administrator"):
        update.inspect(row)
    standalone.session.client.assert_not_called()


@pytest.mark.parametrize("attempts", [0, 1])
def test_only_definitive_first_denial_permits_fresh_review(standalone, attempts):
    from botocore.exceptions import ClientError

    row = standalone.row
    plan = update.review(row, {"replay_days": 14})
    standalone.cfn.execute_change_set.side_effect = ClientError(
        {
            "Error": {"Code": "AccessDenied", "Message": "do-not-print"},
            "ResponseMetadata": {"HTTPStatusCode": 403, "RetryAttempts": attempts},
        },
        "ExecuteChangeSet",
    )
    if attempts:
        assert update.apply(row, plan, lambda _: True) == "pending"
        assert update.reconcile(row) == "pending"
    else:
        with pytest.raises(FleetManagerError, match="AWS denied") as error:
            update.apply(row, plan, lambda _: True)
        assert "do-not-print" not in str(error.value)
        assert update.reconcile(row) == "none"
        assert update.review(row, {"replay_days": 14}) == plan
    standalone.cfn.execute_change_set.assert_called_once()


def test_failed_operation_surfaced_without_resubmission(managed):
    row = managed.row
    aws = managed.admin
    plan = update.review(row, {"replay_days": 14})
    aws.cfn.update_stack_instances.side_effect = lambda **kw: aws.submit("UPDATE", kw)
    assert update.apply(row, plan, lambda _: True) == "pending"
    token = aws.cfn.update_stack_instances.call_args.kwargs["OperationId"]
    aws.operations[token]["Status"] = "FAILED"
    with pytest.raises(FleetManagerError, match=token):
        update.reconcile(row)
    with pytest.raises(FleetManagerError, match="unconfirmed"):
        update.apply(row, plan, lambda _: True)
    aws.cfn.update_stack_instances.assert_called_once()

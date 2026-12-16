"""Offline deployment checks for the same Core settings in one stack and StackSets."""

import io
import json
from argparse import Namespace
from copy import deepcopy
from datetime import UTC, datetime
from unittest.mock import Mock

import pytest
import test_stackset_deploy as stacksets
from botocore.exceptions import ClientError
from test_guided_install import ACCOUNT, REGION, organization, standalone

from opencdr_deploy import artifacts, guided_fleet_reuse, guided_review
from opencdr_deploy import guided_install as guide
from opencdr_deploy import stackset_deploy as deploy
from opencdr_deploy.fleet_api import FleetManagerError

CHOICE = {"replay_days": 14}


def configurable(template):
    template["Parameters"]["DetectionReplayDays"] = {
        "Type": "Number",
        "Default": 7,
        "MinValue": 7,
        "MaxValue": 30,
    }
    template["Resources"]["CoreLambda"]["Properties"]["Environment"] = {
        "Variables": {"DETECTION_FEED_RETENTION_DAYS": {"Ref": "DetectionReplayDays"}}
    }


def fleet():
    roles = {key: f"arn:aws:iam::{ACCOUNT}:role/{key}" for key in guide.FLEET_READ_ROLES}
    return {
        "source": "existing",
        "account_id": ACCOUNT,
        "region": REGION,
        "stage": "pilot",
        "profile": "fleet-admin",
        "api_url": f"https://abcdefghij.execute-api.{REGION}.amazonaws.com/pilot",
        "stack_id": f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/"
        "opencdr-fleet-manager-pilot/id",
        "principal_id": "AROAABCDEFGHIJKLMNOPQ",
        "read_roles": roles,
        "role_ids": {key: "AROAABCDEFGHIJKLMNOP" + str(n) for n, key in enumerate(roles)},
    }


def reviewed(tmp_path, *, linked=False, members=None, mutate=configurable, choice=None):
    path, sha = stacksets.release(tmp_path / "core", mutate=mutate)
    if members:
        config = organization(tmp_path)
        config["organization"].update(
            organizational_unit_ids=[stacksets.OU],
            target_account_ids=members,
            stack_set_name=stacksets.NAME,
        )
    else:
        config = standalone(tmp_path)
    if linked or members:
        config["fleet"] = fleet()
    config["core"].update(
        release_directory=str(path),
        release_sha256=sha,
        artifact_bucket=stacksets.BUCKET,
        configuration=dict(CHOICE) if choice is None else choice,
    )
    config = guide.validate_config(config, tmp_path)
    file = tmp_path / "plan.json"
    pin = guide.plan(config, file)["plan_sha256"]
    assert guide.read_plan(file, pin) == config
    return Namespace(part="core", plan=file, plan_sha256=pin, output=None), config


class SingleStack:
    """Exercise real artifact construction, change-set verification, execution and status."""

    def __init__(self, monkeypatch):
        self.session, self.cfn, self.s3, self.sts = (Mock() for _ in range(4))
        services = {"sts": self.sts, "cloudformation": self.cfn, "s3": self.s3}
        self.session.client.side_effect = lambda name, **_: services[name]
        self.sts.get_caller_identity.return_value = {"Account": ACCOUNT}
        self.cfn.describe_stacks.side_effect = self.stacks
        self.cfn.create_change_set.side_effect = self.create
        self.s3.get_object.side_effect = lambda Key, **_: {"Body": io.BytesIO(self.data[Key])}
        self.s3.put_object.side_effect = lambda Key, Body, **_: self.data.update({Key: Body})
        self.stack = None
        self.data = {}
        monkeypatch.setattr(guide, "open_session", lambda **_: self.session)

    def stacks(self, *, StackName):
        if self.stack is None:
            raise ClientError(
                {
                    "Error": {
                        "Code": "ValidationError",
                        "Message": f"Stack with id {StackName} does not exist",
                    }
                },
                "DescribeStacks",
            )
        return {"Stacks": [self.stack]}

    def create(self, *, ChangeSetName, StackName, Parameters, TemplateURL, **kwargs):
        assert kwargs["ChangeSetType"] == "CREATE"
        identity = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:"
        self.stack = {
            "StackId": identity + f"stack/{StackName}/uuid",
            "StackStatus": "REVIEW_IN_PROGRESS",
        }
        arn = identity + f"changeSet/{ChangeSetName}/uuid"
        body = self.data[TemplateURL.split(".amazonaws.com/")[1]]
        self.cfn.get_template.return_value = {"TemplateBody": json.loads(body)}
        self.review = {
            "StackId": self.stack["StackId"],
            "ChangeSetId": arn,
            "StackName": StackName,
            "Status": "CREATE_COMPLETE",
            "ExecutionStatus": "AVAILABLE",
            "Parameters": Parameters,
            "Changes": [
                {
                    "Type": "Resource",
                    "ResourceChange": {
                        "Action": "Add",
                        "LogicalResourceId": "Handler",
                        "ResourceType": "AWS::Lambda::Function",
                    },
                }
            ],
        }
        self.cfn.describe_change_set.return_value = self.review
        return {"Id": arn}


def values(rows):
    return {row["ParameterKey"]: row["ParameterValue"] for row in rows}


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def deny(*args, **kwargs):
        pytest.fail("No live AWS session in the Core configuration suite.")

    monkeypatch.setattr(guide.boto3, "Session", deny)
    monkeypatch.setattr(guided_fleet_reuse, "verify", lambda target: None)


@pytest.mark.parametrize("linked", [False, True])
def test_standalone_and_fleet_single_apply_original_configuration(
    tmp_path, monkeypatch, capsys, linked
):
    aws = SingleStack(monkeypatch)
    args, config = reviewed(tmp_path, linked=linked)
    args.review_sha256 = guide.prepare(args, config)["review_sha256"]
    record = guide.read_review(args, "core", config, args.review_sha256)
    assert record["configuration"] == CHOICE
    guided_review.summarize(record)
    assert "14" in capsys.readouterr().out
    submitted = values(aws.review["Parameters"])
    assert submitted["DetectionReplayDays"] == "14"
    principals = sorted(config["fleet"]["read_roles"].values()) if linked else []
    assert submitted["ManagementPrincipalArns"] == ",".join(principals)
    assert guide.apply(args, config)["status"] == "started"
    aws.cfn.execute_change_set.assert_called_once()
    aws.stack.update(StackStatus="CREATE_COMPLETE", Parameters=aws.review["Parameters"])
    assert guide.verify_stack(record, config["core"])[2]
    aws.stack["Parameters"] = []
    with pytest.raises(FleetManagerError, match="differ"):
        guide.verify_stack(record, config["core"])


@pytest.mark.parametrize("drift", ["missing", "changed", "duplicate"])
def test_changed_configuration_stops_before_execution(tmp_path, monkeypatch, drift):
    aws = SingleStack(monkeypatch)
    args, config = reviewed(tmp_path)
    args.review_sha256 = guide.prepare(args, config)["review_sha256"]
    params = aws.review["Parameters"]
    replay = next(row for row in params if row["ParameterKey"] == "DetectionReplayDays")
    if drift == "missing":
        params.remove(replay)
    elif drift == "changed":
        replay["ParameterValue"] = "7"
    else:
        params.append(replay)
    with pytest.raises(FleetManagerError, match="differ|Duplicate"):
        guide.apply(args, config)
    assert not guide.companion(args.plan, "core", "apply-started.json").exists()
    aws.cfn.execute_change_set.assert_not_called()


def test_unsupported_choice_never_creates_a_plan_or_contacts_aws(tmp_path):
    with pytest.raises(FleetManagerError):
        reviewed(tmp_path, mutate=None)
    assert not (tmp_path / "plan.json").exists()


def test_configuration_cannot_supply_iam_or_fleet_parameters(tmp_path):
    candidate = standalone(tmp_path)
    candidate["core"]["configuration"] = {"ManagementPrincipalArns": "unexpected"}
    with pytest.raises(FleetManagerError):
        guide.validate_config(candidate, tmp_path)
    candidate = organization(tmp_path)
    candidate["fleet"]["configuration"] = CHOICE
    with pytest.raises(FleetManagerError):
        guide.validate_config(candidate, tmp_path)


def test_fleet_stackset_binds_same_configuration_to_every_member(tmp_path, monkeypatch, capsys):
    aws = stacksets.Provider()
    members = stacksets._members(aws, 2)
    monkeypatch.setattr(deploy, "open_session", lambda **_: aws.session)
    args, config = reviewed(tmp_path, members=members)
    args.review_sha256 = guide.prepare(args, config)["review_sha256"]
    record = guide.read_review(args, "core", config, args.review_sha256)
    original = guide.native_args(args, config, record)
    native = deploy.read_plan(original.plan, original.plan_sha256)
    guided_review.summarize(record, native)
    assert "14" in capsys.readouterr().out
    assert native["artifact"]["configuration"] == CHOICE
    assert native["scope"]["target_account_id"] == members
    swapped = deepcopy(config)
    swapped["core"]["configuration"] = {"replay_days": 18}
    with pytest.raises(FleetManagerError, match="differs"):
        guide.native_args(args, swapped, record)
    guide.apply(args, config)
    params = values(aws.cfn.create_stack_set.call_args.kwargs["Parameters"])
    assert params["DetectionReplayDays"] == "14"
    assert params["ManagementPrincipalArns"] == ",".join(sorted(fleet()["read_roles"].values()))
    assert (
        aws.cfn.create_stack_instances.call_args.kwargs["DeploymentTargets"]["Accounts"] == members
    )
    aws.mark_complete(native["plan_id"])
    aws.results = [
        {"Account": account, "Region": REGION, "Status": "SUCCEEDED"} for account in members
    ]
    assert deploy.observe(original, aws.session)["deployment_verified"]
    for row in aws.current["Parameters"]:
        if row["ParameterKey"] == "DetectionReplayDays":
            row["ParameterValue"] = "7"
    assert not deploy.observe(original, aws.session)["deployment_verified"]


def test_runtime_only_upgrade_preserves_custom_stackset_parameters(tmp_path):
    aws = stacksets.Provider()
    original = stacksets.release(tmp_path / "one", mutate=configurable)
    native = deploy.plan(stacksets.args_for(original, core_configuration=CHOICE), aws.session)
    args = stacksets.reviewed_args(tmp_path / "create.json", native, original)
    deploy.apply(args, aws.session)
    aws.mark_complete(native["plan_id"])
    second = stacksets.release(tmp_path / "two", "1.2.4", mutate=configurable)
    change = stacksets.args_for(second, stack_set_arn=stacksets.SET_ARN)
    upgraded = deploy.plan(change, aws.session)
    assert upgraded["artifact"]["retained_parameters"] == {"DetectionReplayDays": "14"}
    update = stacksets.reviewed_args(tmp_path / "upgrade.json", upgraded, second)
    deploy.apply(update, aws.session)
    assert (
        values(aws.cfn.update_stack_set.call_args.kwargs["Parameters"])["DetectionReplayDays"]
        == "14"
    )


def modern(template):
    configurable(template)
    template["Outputs"] = {
        "CoreConfigurationVersion": {"Value": "1"},
        "CoreSecurityProfile": {"Value": "hardened"},
    }
    params = template["Parameters"]
    for name in (
        "CloudTrailEnabled",
        "GuardDutyFindingsEnabled",
        "XRayEnabled",
        "AdditionalPointInTimeRecoveryEnabled",
        "CustomMetricsEnabled",
        "OpsAlarmActionsEnabled",
        "ArchiveEnabled",
    ):
        params[name] = {"Type": "String", "Default": "true", "AllowedValues": ["true", "false"]}
    params["DisabledCloudTrailSources"] = {"Type": "String", "Default": ""}
    params["OpsAlarmEmail"] = {"Type": "String", "Default": ""}
    params["LogRetentionDays"] = {"Type": "Number", "Default": 14}
    params["MonthlyBudgetUsd"] = {"Type": "Number", "Default": 50}


@pytest.mark.parametrize("stackset", [False, True])
def test_release_declared_configuration_round_trip(tmp_path, monkeypatch, stackset):
    members = None
    if stackset:
        aws = stacksets.Provider()
        members = stacksets._members(aws, 2)
        monkeypatch.setattr(deploy, "open_session", lambda **_: aws.session)
    else:
        aws = SingleStack(monkeypatch)
    options = {
        "disabled_sources": ["aws.ssm", "aws.s3"],
        "xray": False,
        "recovery": True,
        "custom_metrics": False,
        "log_days": 30,
        "alarm_email": "ops@example.org",
        "budget_usd": 120,
        "require_hardened": True,
        "package": "aws-standard",
    }
    args, config = reviewed(tmp_path, members=members, mutate=modern, choice=options)
    args.review_sha256 = guide.prepare(args, config)["review_sha256"]
    guide.apply(args, config)
    if stackset:
        params = values(aws.cfn.create_stack_set.call_args.kwargs["Parameters"])
        assert "ParameterOverrides" not in aws.cfn.create_stack_instances.call_args.kwargs
    else:
        params = values(aws.review["Parameters"])
    assert params["DisabledCloudTrailSources"] == "aws.s3,aws.ssm"
    assert params["XRayEnabled"] == "false"
    assert params["AdditionalPointInTimeRecoveryEnabled"] == "true"
    assert params["CustomMetricsEnabled"] == "false"
    assert params["LogRetentionDays"] == "30"
    assert params["OpsAlarmEmail"] == "ops@example.org"
    assert params["MonthlyBudgetUsd"] == "120"
    assert params["DetectionReplayDays"] == "7"
    assert "package" not in params and "require_hardened" not in params


def test_untouched_defaults_cannot_change_between_plan_and_apply(tmp_path, monkeypatch):
    aws = SingleStack(monkeypatch)
    args, config = reviewed(tmp_path, mutate=modern)
    args.review_sha256 = guide.prepare(args, config)["review_sha256"]
    params = aws.review["Parameters"]
    untouched = next(row for row in params if row["ParameterKey"] == "CloudTrailEnabled")
    untouched["ParameterValue"] = "false"
    with pytest.raises(FleetManagerError, match="differ"):
        guide.apply(args, config)
    aws.cfn.execute_change_set.assert_not_called()


def test_package_only_choice_needs_no_cloudformation_overrides(tmp_path, monkeypatch):
    aws = SingleStack(monkeypatch)
    args, config = reviewed(tmp_path, mutate=None, choice={"package": "aws-essential"})
    args.review_sha256 = guide.prepare(args, config)["review_sha256"]
    guide.apply(args, config)
    assert set(values(aws.review["Parameters"])) == {
        "ArtifactBucket",
        "ArtifactKey",
        "Stage",
        "LegacyApiEnabled",
        "ManagementPrincipalArns",
        "PreserveRoleNames",
    }


def test_upgrade_requires_exact_prior_settings(tmp_path):
    aws = stacksets.Provider()
    original = stacksets.release(tmp_path / "one", mutate=configurable)
    native = deploy.plan(stacksets.args_for(original, core_configuration=CHOICE), aws.session)
    args = stacksets.reviewed_args(tmp_path / "create.json", native, original)
    deploy.apply(args, aws.session)
    aws.mark_complete(native["plan_id"])
    second = stacksets.release(tmp_path / "two", "1.2.4")
    with pytest.raises(FleetManagerError, match="release"):
        deploy.plan(stacksets.args_for(second, stack_set_arn=stacksets.SET_ARN), aws.session)
    aws.cfn.update_stack_set.assert_not_called()


def test_approved_parameter_update_requires_intact_stack_receipt(tmp_path, monkeypatch):
    from opencdr_deploy import core_config_update as update

    monkeypatch.setenv("HOME", str(tmp_path))
    aws = SingleStack(monkeypatch)
    args, config = reviewed(tmp_path)
    args.review_sha256 = guide.prepare(args, config)["review_sha256"]
    record = guide.read_review(args, "core", config, args.review_sha256)
    guide.apply(args, config)
    changed = deepcopy(aws.review["Parameters"])
    replay = next(row for row in changed if row["ParameterKey"] == "DetectionReplayDays")
    replay["ParameterValue"] = "21"
    updated = datetime(2026, 1, 2, tzinfo=UTC)
    aws.stack.update(StackStatus="UPDATE_COMPLETE", LastUpdatedTime=updated, Parameters=changed)
    with pytest.raises(FleetManagerError, match="differ"):
        guide.verify_stack(record, config["core"])
    claim = {
        "stack_id": record["stack_id"],
        "stack_set_arn": None,
        "template_sha256": record["template_sha256"],
        "parameters_after": deploy.digest(values(changed)),
        "basis": {"DetectionReplayDays": "14"},
    }
    update._safe_folder(create=True)
    token = update._token(claim)
    guide.private_write(update._entry(token), {"claim": claim, "updated_at": updated.isoformat()})
    guide.private_write(update._head(claim["stack_id"]), {"token": token})
    assert guide.verify_stack(record, config["core"])[2]
    replay["ParameterValue"] = "30"
    with pytest.raises(FleetManagerError):
        guide.verify_stack(record, config["core"])


@pytest.mark.parametrize("untrusted", ["legacy", "hidden", "unrecognized"])
def test_versioned_setting_requires_supported_declaration(tmp_path, untrusted):
    def mutate(template):
        modern(template)
        if untrusted == "legacy":
            del template["Outputs"]["CoreConfigurationVersion"]
        elif untrusted == "hidden":
            template["Parameters"]["XRayEnabled"]["NoEcho"] = True
        else:
            template["Outputs"]["CoreConfigurationVersion"]["Value"] = "2"

    with pytest.raises(FleetManagerError):
        reviewed(tmp_path, mutate=mutate, choice={"xray": True})
    assert not (tmp_path / "plan.json").exists()


def upgrade_template(separate):
    template = {
        "Parameters": {},
        "Resources": {"CoreLambda": {"Properties": {}, "Type": "AWS::Lambda::Function"}},
    }
    modern(template)
    template["Parameters"]["AdditionalPointInTimeRecoveryEnabled"]["Default"] = "false"
    props = {"RestApiId": {"Ref": "Gateway"}, "StageName": {"Ref": "Stage"}}
    if separate:
        template["Resources"]["ApiStage"] = {"Type": "AWS::ApiGateway::Stage", "Properties": props}
    else:
        template["Resources"]["ApiDeploymentA"] = {
            "Type": "AWS::ApiGateway::Deployment",
            "Properties": props,
        }
    return template


def migration(separate):
    target = upgrade_template(separate)
    previous = deepcopy(target)
    previous["Parameters"] = {"DetectionReplayDays": previous["Parameters"]["DetectionReplayDays"]}
    outputs = {"XRayEnabled": str(separate).lower(), "ArchiveEnabled": "false"}
    previous["Outputs"] = {key: {"Value": value} for key, value in outputs.items()}
    for i, state in enumerate(["ENABLED", "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"]):
        previous["Resources"][f"Rule{i}"] = {
            "Type": "AWS::Events::Rule",
            "Properties": {
                "State": state,
                "Targets": [{"Arn": {"Fn::GetAtt": ["ProcessorLambdaFunction", "Arn"]}}],
            },
        }
    previous["Resources"].update(
        {
            "ProcessorLogGroup": {
                "Type": "AWS::Logs::LogGroup",
                "Properties": {"RetentionInDays": 90},
            },
            "CostBudget": {
                "Type": "AWS::Budgets::Budget",
                "Properties": {"Budget": {"BudgetLimit": {"Amount": "80"}}},
            },
            "AlarmsEmailSubscription": {
                "Type": "AWS::SNS::Subscription",
                "Properties": {"Endpoint": "ops@example.org"},
            },
        }
    )
    state = {
        "StackStatus": "UPDATE_COMPLETE",
        "Outputs": [{"OutputKey": k, "OutputValue": v} for k, v in outputs.items()],
        "Parameters": [{"ParameterKey": "DetectionReplayDays", "ParameterValue": "14"}],
    }
    return state, previous, target


@pytest.mark.parametrize("separate", [False, True])
def test_pre_contract_upgrade_preserves_installed_values_and_stage_layout(separate):
    live, previous, target = migration(separate)
    if not separate:
        # Embedded deployments intentionally have a different content-derived logical ID.
        target["Resources"]["ApiDeploymentB"] = target["Resources"].pop("ApiDeploymentA")
    kept = artifacts._upgrade_settings(live, previous, target)
    assert kept["XRayEnabled"] == str(separate).lower()
    assert kept["ArchiveEnabled"] == "false"
    assert kept["LogRetentionDays"] == "90"
    assert kept["OpsAlarmEmail"] == "ops@example.org"
    assert kept["MonthlyBudgetUsd"] == "80"
    with pytest.raises(FleetManagerError, match="API Gateway stage"):
        artifacts._upgrade_settings(live, previous, upgrade_template(not separate))
    live["Outputs"].pop()
    with pytest.raises(FleetManagerError, match="configuration"):
        artifacts._upgrade_settings(live, previous, target)


def test_versioned_stage_move_or_renaming_is_blocked():
    original = upgrade_template(True)
    live = {
        "Parameters": [
            {"ParameterKey": k, "ParameterValue": str(v["Default"])}
            for k, v in original["Parameters"].items()
        ]
    }
    changed = deepcopy(original)
    changed["Parameters"]["XRayEnabled"]["Default"] = "false"
    assert artifacts._upgrade_settings(live, original, changed)["XRayEnabled"] == "true"
    changed["Resources"]["RenamedStage"] = changed["Resources"].pop("ApiStage")
    with pytest.raises(FleetManagerError, match="API Gateway stage"):
        artifacts._upgrade_settings(live, original, changed)
    with pytest.raises(FleetManagerError, match="preserves"):
        artifacts._upgrade_settings(live, original, {"Resources": {}})


@pytest.mark.parametrize("failure", ["replacement", "setting", "none"])
def test_execution_rechecks_standalone_upgrade_review(tmp_path, monkeypatch, failure):
    aws = SingleStack(monkeypatch)
    aws.stack, previous, target = migration(True)
    arn = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:changeSet/opencdr-upgrade/nonce"
    args = Namespace(account_id=ACCOUNT, region=REGION, change_set_arn=arn)
    aws.cfn.get_template.side_effect = lambda **kw: {
        "TemplateBody": target if "ChangeSetName" in kw else previous
    }
    expected = artifacts._upgrade_settings(aws.stack, previous, target)
    if failure == "setting":
        expected["XRayEnabled"] = "false"
    review = {
        "StackName": "opencdr-prod",
        "StackId": "stack",
        "Status": "CREATE_COMPLETE",
        "ExecutionStatus": "AVAILABLE",
        "NextToken": "more",
        "Changes": [],
        "Parameters": [{"ParameterKey": k, "ParameterValue": v} for k, v in expected.items()],
    }
    stage = {
        "ResourceType": "AWS::ApiGateway::Stage",
        "Action": "Modify",
        "Replacement": "Conditional" if failure == "replacement" else "False",
    }
    aws.cfn.describe_change_set.side_effect = [review, {"Changes": [{"ResourceChange": stage}]}]
    if failure == "none":
        artifacts.execute_change(args, aws.session)
        aws.cfn.execute_change_set.assert_called_once()
    else:
        with pytest.raises(FleetManagerError, match="API Gateway stage|configuration"):
            artifacts.execute_change(args, aws.session)
        aws.cfn.execute_change_set.assert_not_called()


def test_unrecognized_pre_contract_feeds_are_not_silently_enabled():
    live, previous, target = migration(False)
    previous["Resources"]["Rule0"]["Properties"]["State"] = "DISABLED"
    with pytest.raises(FleetManagerError, match="configuration"):
        artifacts._upgrade_settings(live, previous, target)


@pytest.mark.parametrize("different_layout", [False, True])
def test_upgrade_preparation_binds_settings_before_artifact_upload(
    tmp_path, monkeypatch, different_layout
):
    aws = SingleStack(monkeypatch)
    aws.stack, previous, _ = migration(False)
    aws.stack["Parameters"].append({"ParameterKey": "Stage", "ParameterValue": "prod"})
    aws.cfn.get_template.return_value = {"TemplateBody": previous}

    def release(template):
        fresh = upgrade_template(different_layout)
        template["Parameters"].update(fresh["Parameters"])
        template["Resources"] = fresh["Resources"]
        template["Outputs"] = fresh["Outputs"]

    directory, sha = stacksets.release(tmp_path / "runtime", mutate=release)
    args = Namespace(
        account_id=ACCOUNT,
        region=REGION,
        stage="prod",
        artifact_bucket=stacksets.BUCKET,
        directory=directory,
        sha256=sha,
        principal_arn=None,
        legacy_api=None,
    )
    if different_layout:
        with pytest.raises(FleetManagerError, match="API Gateway stage"):
            artifacts.prepare_change(args, aws.session)
        aws.s3.put_object.assert_not_called()
        aws.cfn.create_change_set.assert_not_called()
        return
    aws.cfn.create_change_set.side_effect = None
    aws.cfn.create_change_set.return_value = {"Id": "upgrade"}
    aws.cfn.describe_change_set.side_effect = lambda **_: {
        "Parameters": aws.cfn.create_change_set.call_args.kwargs["Parameters"]
    }
    artifacts.prepare_change(args, aws.session)
    submitted = values(aws.cfn.create_change_set.call_args.kwargs["Parameters"])
    assert submitted["DetectionReplayDays"] == "14"
    assert submitted["OpsAlarmEmail"] == "ops@example.org"
    assert submitted["XRayEnabled"] == "false"
    assert submitted["ArchiveEnabled"] == "false"
    assert submitted["LogRetentionDays"] == "90"
    assert submitted["MonthlyBudgetUsd"] == "80"
    assert submitted["Stage"] == "prod"

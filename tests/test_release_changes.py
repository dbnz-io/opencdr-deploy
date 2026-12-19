import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError

from opencdr_deploy import artifacts
from opencdr_deploy.cli import effective_parameters
from opencdr_deploy.fleet_api import FleetManagerError


def bind_portable_polling(template, default="false"):
    parameter = "DetectionPollingEnabled"
    reference = {"Ref": parameter}
    template["Parameters"][parameter] = {"Type": "String", "Default": default}
    template.setdefault("Conditions", {})[parameter] = {"Fn::Equals": [reference, "true"]}
    template["Resources"]["DetectionScheduleEventsRuleSchedule1"] = {
        "Type": "AWS::Events::Rule",
        "Properties": {"State": {"Fn::If": [parameter, "ENABLED", "DISABLED"]}},
    }
    for name in ("DetectionScheduleLambdaFunction", "DetectionPollLambdaFunction"):
        template["Resources"][name] = {
            "Type": "AWS::Lambda::Function",
            "Properties": {
                "Environment": {"Variables": {"DETECTION_POLLING_ENABLED": reference}},
            },
        }


@pytest.fixture
def plan(tmp_path, monkeypatch):
    for name in ("runtime.zip", "template.json", "release.json"):
        (tmp_path / name).write_bytes(b"reviewed fixture")
    keys = [
        "Stage",
        "ArtifactBucket",
        "ArtifactKey",
        "LegacyApiEnabled",
        "ManagementPrincipalArns",
        "PreserveRoleNames",
    ]
    template = {"Parameters": {key: {} for key in keys}, "Resources": {}}
    monkeypatch.setattr(
        artifacts,
        "load_release",
        lambda *a: (
            {"product": "opencdr", "version": "1.4.0"},
            template,
        ),
    )
    cfn, s3, sts, session = Mock(), Mock(), Mock(), Mock()
    session.client.side_effect = lambda service, **kwargs: {
        "cloudformation": cfn,
        "s3": s3,
        "sts": sts,
    }[service]
    sts.get_caller_identity.return_value = {"Account": "123456789012"}
    cfn.describe_stacks.return_value = {
        "Stacks": [
            {
                "Parameters": [
                    {"ParameterKey": "LegacyApiEnabled", "ParameterValue": "true"},
                    {"ParameterKey": "ManagementPrincipalArns", "ParameterValue": "existing-trust"},
                    {"ParameterKey": "PreserveRoleNames", "ParameterValue": "false"},
                ]
            }
        ]
    }
    cfn.get_template.return_value = {"TemplateBody": {"Resources": {}}}
    cfn.create_change_set.return_value = {"Id": "reviewed-change-set"}
    cfn.describe_change_set.side_effect = [
        {"Changes": [{"first": True}], "NextToken": "next"},
        {"Changes": [{"second": True}]},
    ]
    args = SimpleNamespace(
        directory=tmp_path,
        sha256="a" * 64,
        stage="prod",
        profile="test",
        account_id="123456789012",
        region="us-east-1",
        artifact_bucket="owned-bucket",
        principal_arn=None,
        legacy_api=None,
    )
    return args, session, cfn, s3, template


def test_upgrade_preserves_trust_and_auth_and_returns_every_review_page(plan):
    args, session, cfn, s3, _ = plan
    result = artifacts.prepare_change(args, session)
    assert result["changes"] == [{"first": True}, {"second": True}]
    parameters = {
        p["ParameterKey"]: p["ParameterValue"]
        for p in cfn.create_change_set.call_args.kwargs["Parameters"]
    }
    assert parameters["LegacyApiEnabled"] == "true"
    assert parameters["ManagementPrincipalArns"] == "existing-trust"
    assert parameters["PreserveRoleNames"] == "false"
    cfn.execute_change_set.assert_not_called()
    s3.head_bucket.assert_called_once_with(
        Bucket="owned-bucket", ExpectedBucketOwner="123456789012"
    )


def test_invalid_principal_never_contacts_aws(plan):
    args, session, *_ = plan
    args.principal_arn = ["arn:aws:iam::123456789012:root"]
    with pytest.raises(FleetManagerError, match="exact IAM role"):
        artifacts.prepare_change(args, session)
    session.client.assert_not_called()


@pytest.mark.parametrize("days", [0, 6, 31, True, "7"])
def test_invalid_detection_replay_never_contacts_aws(plan, days):
    args, session, _, _, template = plan
    template["Parameters"]["DetectionReplayDays"] = {"Default": 7}
    args.detection_replay_days = days
    with pytest.raises(FleetManagerError, match="replay"):
        artifacts.prepare_change(args, session)
    session.client.assert_not_called()


def test_detection_replay_is_explicit_and_survives_upgrade(plan):
    args, session, cfn, _, template = plan
    template["Parameters"]["DetectionReplayDays"] = {"Default": 7}
    args.detection_replay_days = 14
    artifacts.prepare_change(args, session)
    parameters = {
        p["ParameterKey"]: p["ParameterValue"]
        for p in cfn.create_change_set.call_args.kwargs["Parameters"]
    }
    assert parameters["DetectionReplayDays"] == "14"


def test_omitted_detection_replay_preserves_existing_value(plan):
    args, session, cfn, _, template = plan
    template["Parameters"]["DetectionReplayDays"] = {"Default": 7}
    cfn.describe_stacks.return_value["Stacks"][0]["Parameters"].append(
        {"ParameterKey": "DetectionReplayDays", "ParameterValue": "21"}
    )
    artifacts.prepare_change(args, session)
    parameters = {
        p["ParameterKey"]: p["ParameterValue"]
        for p in cfn.create_change_set.call_args.kwargs["Parameters"]
    }
    assert parameters["DetectionReplayDays"] == "21"


def test_retention_downgrade_fails_before_artifact_upload(plan):
    args, session, cfn, s3, template = plan
    protected = {
        "Type": "AWS::DynamoDB::Table",
        "DeletionPolicy": "Retain",
        "UpdateReplacePolicy": "Retain",
    }
    cfn.get_template.return_value = {"TemplateBody": {"Resources": {"Data": protected}}}
    template["Resources"]["Data"] = {**protected, "UpdateReplacePolicy": "Delete"}
    with pytest.raises(FleetManagerError, match="removes protection"):
        artifacts.prepare_change(args, session)
    s3.put_object.assert_not_called()
    cfn.create_change_set.assert_not_called()


@pytest.mark.parametrize("broken", [None, "old_release", "wrong_binding", "import_only"])
def test_fleet_release_preserves_recovered_bucket_or_fails_before_upload(plan, monkeypatch, broken):
    args, session, cfn, s3, template = plan
    monkeypatch.setattr(
        artifacts,
        "load_release",
        lambda *a: ({"product": "opencdr-fleet-manager", "version": "0.2.0"}, template),
    )
    bucket = "retained-fleet-evidence"
    live = {"Resources": {"DetectionBucket": {"Properties": {"BucketName": bucket}}}}
    from opencdr_deploy.fleet_recovery import IMPORT_DESCRIPTION

    if broken == "import_only":
        live["Description"] = IMPORT_DESCRIPTION
    cfn.get_template.return_value = {"TemplateBody": live}
    if broken != "old_release":
        template["Parameters"]["DetectionEvidenceBucketName"] = {"Default": ""}
        template["Resources"]["DetectionBucket"] = {
            "Properties": {
                "BucketName": "other-evidence"
                if broken == "wrong_binding"
                else {"Ref": "DetectionEvidenceBucketName"}
            }
        }
    if broken:
        with pytest.raises(FleetManagerError):
            artifacts.prepare_change(args, session)
        s3.put_object.assert_not_called()
        cfn.create_change_set.assert_not_called()
    else:
        artifacts.prepare_change(args, session)
        parameters = {
            p["ParameterKey"]: p["ParameterValue"]
            for p in cfn.create_change_set.call_args.kwargs["Parameters"]
        }
        assert parameters["DetectionEvidenceBucketName"] == bucket
        cfn.execute_change_set.assert_not_called()


def test_existing_legacy_installs_keep_access_and_new_iam_installs_disable_it():
    assert effective_parameters({})["legacyApiEnabled"] == "true"
    assert effective_parameters({"auth_mode": "iam"})["legacyApiEnabled"] == "false"
    assert (
        effective_parameters(
            {
                "auth_mode": "iam",
                "parameters": {"legacyApiEnabled": "true"},
            }
        )["legacyApiEnabled"]
        == "true"
    )


def test_management_script_uses_installed_cli_environment(tmp_path):
    from opencdr_deploy import cli

    core_python = tmp_path / ".venv" / "bin" / "python"
    core_python.parent.mkdir(parents=True)
    core_python.touch()
    script = tmp_path / "scripts" / "opencdr.py"
    assert cli.script_command(tmp_path, script) == [cli.sys.executable, str(script)]
    build_script = tmp_path / "scripts" / "build.py"
    assert cli.script_command(tmp_path, build_script) == [str(core_python), str(build_script)]


def test_upgrade_allows_retiring_a_published_lambda_version(plan):
    args, session, cfn, s3, _ = plan
    cfn.get_template.return_value = {
        "TemplateBody": {
            "Resources": {
                "OldRuntimeVersion": {"Type": "AWS::Lambda::Version", "DeletionPolicy": "Retain"}
            }
        }
    }
    result = artifacts.prepare_change(args, session)
    assert result["executed"] is False
    assert s3.put_object.call_count == 4


def test_bootstrap_reviews_private_retained_bucket_without_execution(plan):
    args, session, cfn, *_ = plan
    result = artifacts.prepare_bootstrap(args, session)
    call = cfn.create_change_set.call_args.kwargs
    template = json.loads(call["TemplateBody"])
    bucket = template["Resources"]["ArtifactBucket"]
    assert bucket["DeletionPolicy"] == bucket["UpdateReplacePolicy"] == "Retain"
    assert all(bucket["Properties"]["PublicAccessBlockConfiguration"].values())
    assert bucket["Properties"]["VersioningConfiguration"]["Status"] == "Enabled"
    assert bucket["Properties"]["BucketEncryption"]
    assert result["artifact_bucket"] == "opencdr-artifacts-123456789012-us-east-1"
    assert result["executed"] is False
    assert call["ChangeSetType"] == "CREATE"
    cfn.execute_change_set.assert_not_called()
    from opencdr_deploy.stackset_deploy import verify_bucket

    policy = template["Resources"]["ArtifactBucketPolicy"]["Properties"]["PolicyDocument"]
    bucket_arn = "arn:aws:s3:::" + result["artifact_bucket"]
    for statement in policy["Statement"][1:]:
        statement["Resource"] = statement["Resource"]["Fn::Sub"].replace(
            "${ArtifactBucket.Arn}", bucket_arn
        )
    s3 = Mock()
    s3.get_bucket_location.return_value = {"LocationConstraint": None}
    s3.get_bucket_versioning.return_value = bucket["Properties"]["VersioningConfiguration"]
    s3.get_bucket_policy.return_value = {"Policy": json.dumps(policy)}
    s3.get_bucket_lifecycle_configuration.return_value = {}
    verify_bucket(
        s3,
        {
            "artifact_bucket": result["artifact_bucket"],
            "artifact_bucket_owner": args.account_id,
            "region": args.region,
        },
    )


def test_bootstrap_upgrades_only_its_own_original_template(plan):
    args, session, cfn, s3, *_ = plan
    artifacts.prepare_bootstrap(args, session)
    protected = json.loads(cfn.create_change_set.call_args.kwargs["TemplateBody"])
    original = json.loads(json.dumps(protected))
    policy = original["Resources"]["ArtifactBucketPolicy"]["Properties"]["PolicyDocument"]
    policy["Statement"] = policy["Statement"][:1]
    args.upgrade_existing = True
    cfn.get_template.return_value = {"TemplateBody": json.dumps(original)}
    bucket_arn = f"arn:aws:s3:::opencdr-artifacts-{args.account_id}-{args.region}"
    original_live_policy = {
        "Version": "2012-10-17",
        "Statement": [policy["Statement"][0] | {"Resource": [bucket_arn, bucket_arn + "/*"]}],
    }
    s3.get_bucket_policy.return_value = {"Policy": json.dumps(original_live_policy)}
    artifacts.prepare_bootstrap(args, session)
    kwargs = cfn.create_change_set.call_args.kwargs
    assert kwargs["ChangeSetType"] == "UPDATE"
    assert json.loads(kwargs["TemplateBody"]) == protected

    cfn.create_change_set.reset_mock()
    s3.get_bucket_policy.return_value = {"Policy": "{}"}
    with pytest.raises(FleetManagerError, match="live bucket policy differs"):
        artifacts.prepare_bootstrap(args, session)
    cfn.create_change_set.assert_not_called()
    cfn.get_template.return_value = {"TemplateBody": protected}
    s3.get_bucket_location.return_value = {"LocationConstraint": None}
    s3.get_bucket_versioning.return_value = {"Status": "Enabled"}
    s3.get_bucket_lifecycle_configuration.return_value = {}
    protected_policy = protected["Resources"]["ArtifactBucketPolicy"]["Properties"][
        "PolicyDocument"
    ]
    s3.get_bucket_policy.return_value = {
        "Policy": json.dumps(
            {
                **original_live_policy,
                "Statement": original_live_policy["Statement"]
                + [
                    statement | {"Resource": f"{bucket_arn}/opencdr-stacksets/*"}
                    for statement in protected_policy["Statement"][1:]
                ],
            }
        )
    }
    assert artifacts.prepare_bootstrap(args, session)["state"] == "already-protected"
    protected["Resources"]["OtherResource"] = {"Type": "AWS::S3::Bucket"}
    with pytest.raises(FleetManagerError, match="original OpenCDR bootstrap"):
        artifacts.prepare_bootstrap(args, session)
    cfn.create_change_set.assert_not_called()


def test_bootstrap_wrong_account_fails_before_creating_resources(plan):
    args, session, cfn, *_ = plan
    args.account_id = "999999999999"
    with pytest.raises(FleetManagerError, match="account"):
        artifacts.prepare_bootstrap(args, session)
    cfn.create_change_set.assert_not_called()


def test_poll_override_rejects_core_before_contacting_aws(plan):
    args, session, *_ = plan
    args.poll_interval_minutes = 5
    with pytest.raises(FleetManagerError, match="compatible Fleet"):
        artifacts.prepare_change(args, session)
    session.client.assert_not_called()


def test_fleet_poll_overrides_preserve_unspecified_values_and_validate_combination(
    plan, monkeypatch
):
    args, session, cfn, s3, template = plan
    template["Parameters"].update(
        {"PollIntervalMinutes": {"Default": 1}, "FullRefreshMinutes": {"Default": 60}}
    )
    monkeypatch.setattr(
        artifacts,
        "load_release",
        lambda *a: ({"product": "opencdr-fleet-manager", "version": "0.2.0"}, template),
    )
    cfn.describe_stacks.return_value["Stacks"][0]["Parameters"].extend(
        [
            {"ParameterKey": "PollIntervalMinutes", "ParameterValue": "5"},
            {"ParameterKey": "FullRefreshMinutes", "ParameterValue": "120"},
        ]
    )
    args.poll_interval_minutes = 10
    artifacts.prepare_change(args, session)
    parameters = {
        p["ParameterKey"]: p["ParameterValue"]
        for p in cfn.create_change_set.call_args.kwargs["Parameters"]
    }
    assert parameters["PollIntervalMinutes"] == "10"
    assert parameters["FullRefreshMinutes"] == "120"
    s3.reset_mock()
    args.full_refresh_minutes = 2
    with pytest.raises(FleetManagerError, match="at least the poll"):
        artifacts.prepare_change(args, session)
    s3.put_object.assert_not_called()


def test_detection_polling_options_preserve_omitted_values(plan, monkeypatch):
    args, session, cfn, s3, template = plan
    template["Parameters"].update(
        {
            "DetectionPollIntervalMinutes": {"Default": 1},
            "DetectionRetentionDays": {"Default": 90},
            "DetectionPollConcurrency": {"Default": 2},
        }
    )
    bind_portable_polling(template, default="true")
    monkeypatch.setattr(
        artifacts,
        "load_release",
        lambda *a: ({"product": "opencdr-fleet-manager", "version": "0.2.0"}, template),
    )
    cfn.describe_stacks.return_value["Stacks"][0]["Parameters"].extend(
        [
            {"ParameterKey": "DetectionPollIntervalMinutes", "ParameterValue": "5"},
            {"ParameterKey": "DetectionRetentionDays", "ParameterValue": "180"},
        ]
    )
    args.detection_polling_enabled = False
    artifacts.prepare_change(args, session)
    values = {
        p["ParameterKey"]: p["ParameterValue"]
        for p in cfn.create_change_set.call_args.kwargs["Parameters"]
    }
    assert values["DetectionPollIntervalMinutes"] == "5"
    assert values["DetectionRetentionDays"] == "180"
    assert values["DetectionPollingEnabled"] == "false"
    s3.reset_mock()
    args.detection_retention_days = 1
    with pytest.raises(FleetManagerError, match="compatible Fleet"):
        artifacts.prepare_change(args, session)
    s3.put_object.assert_not_called()


@pytest.mark.parametrize("create_only", [False, True])
@pytest.mark.parametrize(("requested", "enabled"), [(None, True), (False, False)])
def test_new_fleet_defaults_to_polling_and_accepts_an_explicit_pause(
    plan, monkeypatch, create_only, requested, enabled
):
    args, session, cfn, _, template = plan
    bind_portable_polling(template)
    monkeypatch.setattr(
        artifacts,
        "load_release",
        lambda *a: ({"product": "opencdr-fleet-manager", "version": "0.2.0"}, template),
    )
    cfn.describe_stacks.side_effect = ClientError(
        {
            "Error": {
                "Code": "ValidationError",
                "Message": "Stack with id opencdr-fleet-manager-prod does not exist",
            }
        },
        "DescribeStacks",
    )
    args.detection_polling_enabled = requested
    result = artifacts.prepare_change(args, session, create_only=create_only)
    review = cfn.create_change_set.call_args.kwargs
    assert review["ChangeSetType"] == "CREATE"
    values = {row["ParameterKey"]: row["ParameterValue"] for row in review["Parameters"]}
    assert values["DetectionPollingEnabled"] == str(enabled).lower()
    assert result["detection_polling_enabled"] is enabled


@pytest.mark.parametrize(
    "value", ["*", "s3://owned-bucket/fleet/report.json", "owned-bucket/fleet/../report.json"]
)
def test_stackset_evidence_rejects_wildcards_and_non_object_inputs(plan, monkeypatch, value):
    args, session, _, _, template = plan
    template["Parameters"]["StackSetEvidenceObject"] = {"Default": ""}
    monkeypatch.setattr(
        artifacts,
        "load_release",
        lambda *a: ({"product": "opencdr-fleet-manager", "version": "0.2.0"}, template),
    )
    args.stackset_evidence_object = value
    with pytest.raises(FleetManagerError, match="compatible Fleet release"):
        artifacts.prepare_change(args, session)
    session.client.assert_not_called()


@pytest.mark.parametrize("requested", [None, "", "other-bucket/fleet/inventory.json"])
def test_fleet_stackset_report_binding_is_retained_or_explicitly_changed(
    plan, monkeypatch, requested
):
    args, session, cfn, _, template = plan
    template["Parameters"]["StackSetEvidenceObject"] = {"Default": ""}
    monkeypatch.setattr(
        artifacts,
        "load_release",
        lambda *a: ({"product": "opencdr-fleet-manager", "version": "0.2.0"}, template),
    )
    current = "owned-bucket/fleet/approved.json"
    cfn.describe_stacks.return_value["Stacks"][0]["Parameters"].append(
        {"ParameterKey": "StackSetEvidenceObject", "ParameterValue": current}
    )
    args.stackset_evidence_object = requested
    artifacts.prepare_change(args, session)
    parameters = {
        item["ParameterKey"]: item["ParameterValue"]
        for item in cfn.create_change_set.call_args.kwargs["Parameters"]
    }
    assert parameters["StackSetEvidenceObject"] == (current if requested is None else requested)


def test_old_fleet_artifact_cannot_remove_an_existing_report_binding(plan, monkeypatch):
    args, session, cfn, s3, template = plan
    monkeypatch.setattr(
        artifacts,
        "load_release",
        lambda *a: ({"product": "opencdr-fleet-manager", "version": "0.2.0"}, template),
    )
    cfn.describe_stacks.return_value["Stacks"][0]["Parameters"].append(
        {
            "ParameterKey": "StackSetEvidenceObject",
            "ParameterValue": "owned-bucket/fleet/approved.json",
        }
    )
    with pytest.raises(FleetManagerError, match="preserve the StackSet evidence"):
        artifacts.prepare_change(args, session)
    s3.put_object.assert_not_called()


@pytest.mark.parametrize(
    ("product", "marker"),
    [("opencdr", "HardenedProfile"), ("opencdr-fleet-manager", "Hardened")],
)
def test_upgrade_protects_hardened_profiles_before_upload(plan, monkeypatch, product, marker):
    args, session, cfn, s3, template = plan
    monkeypatch.setattr(
        artifacts, "load_release", lambda *_: ({"product": product, "version": "1.4.0"}, template)
    )
    cfn.get_template.return_value = {
        "TemplateBody": {
            "Resources": {},
            "Conditions": {marker: {"Fn::Equals": ["hardened", "hardened"]}},
        }
    }
    template["Conditions"] = {marker: {"Fn::Equals": ["standard", "hardened"]}}

    with pytest.raises(FleetManagerError, match="Use a hardened release"):
        artifacts.prepare_change(args, session)

    s3.put_object.assert_not_called()
    cfn.create_change_set.assert_not_called()


def test_upgrade_preserves_a_hardened_core_moving_to_the_native_condition_name(plan):
    args, session, cfn, _, template = plan
    hardened = {"Fn::Equals": ["hardened", "hardened"]}
    cfn.get_template.return_value = {
        "TemplateBody": {"Resources": {}, "Conditions": {"Hardened": hardened}}
    }
    template["Conditions"] = {"HardenedProfile": hardened}

    assert artifacts.prepare_change(args, session)["executed"] is False
    cfn.create_change_set.assert_called_once()


def test_hardened_core_downgrade_is_rejected_again_at_execution(plan):
    args, session, cfn, _, _ = plan
    args.change_set_arn = (
        "arn:aws:cloudformation:us-east-1:123456789012:changeSet/opencdr-release/id"
    )
    cfn.describe_change_set.side_effect = None
    cfn.describe_change_set.return_value = {
        "Status": "CREATE_COMPLETE",
        "ExecutionStatus": "AVAILABLE",
        "StackName": "opencdr-prod",
        "StackId": "arn:aws:cloudformation:us-east-1:123456789012:stack/opencdr-prod/id",
    }
    cfn.describe_stacks.return_value = {"Stacks": [{"StackStatus": "UPDATE_COMPLETE"}]}
    cfn.get_template.side_effect = [
        {"TemplateBody": {"Resources": {}, "Conditions": {}}},
        {
            "TemplateBody": {
                "Resources": {},
                "Conditions": {"HardenedProfile": {"Fn::Equals": ["hardened", "hardened"]}},
            }
        },
    ]

    with pytest.raises(FleetManagerError, match="Use a hardened release"):
        artifacts.execute_change(args, session)

    cfn.execute_change_set.assert_not_called()


def test_upgrade_keeps_dynamodb_deletion_protection_even_if_retention_is_unchanged(plan):
    args, session, cfn, s3, template = plan
    protected = {
        "Type": "AWS::DynamoDB::Table",
        "DeletionPolicy": "Retain",
        "UpdateReplacePolicy": "Retain",
        "Properties": {"DeletionProtectionEnabled": True},
    }
    cfn.get_template.return_value = {"TemplateBody": {"Resources": {"Data": protected}}}
    template["Resources"]["Data"] = {
        **protected,
        "Properties": {"DeletionProtectionEnabled": False},
    }

    with pytest.raises(FleetManagerError, match="removes DynamoDB deletion protection"):
        artifacts.prepare_change(args, session)

    s3.put_object.assert_not_called()
    cfn.create_change_set.assert_not_called()

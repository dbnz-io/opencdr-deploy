import json
from io import BytesIO
from unittest.mock import Mock
from urllib.parse import urlsplit
from zipfile import ZipFile

import pytest
from botocore.exceptions import ClientError
from test_guided_fleet_reuse import FLEET_ACCOUNT, FLEET_REGION, FLEET_STACK, FLEET_URL
from test_guided_fleet_reuse import fleet as fleet

from opencdr_deploy import (
    artifacts,
    cli,
    guided_wizard,
    official_releases,
    regional_preflight,
    regional_wizard,
)
from opencdr_deploy import guided_install as guide
from opencdr_deploy.wizard_draft import Draft

PROFILE = "fleet-admin"
BUCKET = f"opencdr-artifacts-{FLEET_ACCOUNT}-{FLEET_REGION}"
NAME = "opencdr-fleet-manager-pilot"
EXTERNAL_ID = "opencdr-v1-" + "c" * 64
SECRET_ARN = f"arn:aws:secretsmanager:{FLEET_REGION}:{FLEET_ACCOUNT}:secret:fixture"
BOOTSTRAP = {
    "bootstrap_role_arn": "arn:aws:iam::999999999999:role/fixture-bootstrap",
    "external_id": EXTERNAL_ID,
}
BUNDLE = {
    "version": 1,
    "endpoint": FLEET_URL,
    "accountId": FLEET_ACCOUNT,
    "region": FLEET_REGION,
    "stage": "pilot",
    "roleArn": f"arn:aws:iam::{FLEET_ACCOUNT}:role/fixture-observer",
    "externalId": EXTERNAL_ID,
}


def fleet_release(root):
    root.mkdir()
    template = {
        "Parameters": {
            key: {"Type": "String"}
            for key in (
                "Stage",
                "ArtifactBucket",
                "ArtifactKey",
                "LegacyApiEnabled",
                "ManagementPrincipalArns",
                "PreserveRoleNames",
                "PlatformBootstrapRoleArn",
                "PlatformExternalId",
                "DetectionPollingEnabled",
            )
        },
        "Resources": {"FleetFunction": {"Type": "AWS::Lambda::Function"}},
    }
    template["Parameters"]["PlatformExternalId"]["NoEcho"] = True
    (root / "template.json").write_bytes(guide.encode(template))
    with ZipFile(root / "runtime.zip", "w") as package:
        package.writestr("handler.py", "# Synthetic package")
    manifest = {
        "schema": "opencdr.deployment/1",
        "product": "opencdr-fleet-manager",
        "version": "1.2.3",
        "management_contract_major": 1,
        "files": {
            key: artifacts.sha256((root / key).read_bytes())
            for key in ("template.json", "runtime.zip")
        },
    }
    payload = guide.encode(manifest)
    (root / "release.json").write_bytes(payload)
    return artifacts.sha256(payload)


def fake_aws_deployment(monkeypatch, services, *, hosted):
    session_factory = guide.boto3.Session
    session = session_factory.return_value
    session.available_profiles = ["core-admin", PROFILE]
    session.region_name = FLEET_REGION

    def open_session(*, profile_name=None, region_name=None):
        assert profile_name in {None, PROFILE}
        assert region_name in {None, FLEET_REGION}
        return session

    session_factory.side_effect = open_session
    s3 = services["s3"] = Mock()
    secrets = services["secretsmanager"] = Mock()
    secrets.get_secret_value.return_value = {
        "ARN": SECRET_ARN,
        "SecretString": json.dumps(BUNDLE),
    }
    s3.head_bucket.return_value = {"BucketRegion": FLEET_REGION}
    objects = {}

    def upload(*, Bucket, Key, Body, ExpectedBucketOwner, ServerSideEncryption):
        assert (Bucket, ExpectedBucketOwner, ServerSideEncryption) == (
            BUCKET,
            FLEET_ACCOUNT,
            "AES256",
        )
        objects[Key] = Body

    def download(*, Bucket, Key, ExpectedBucketOwner):
        assert (Bucket, ExpectedBucketOwner) == (BUCKET, FLEET_ACCOUNT)
        return {"Body": BytesIO(objects[Key])}

    s3.put_object.side_effect = upload
    s3.get_object.side_effect = download
    cfn = services["cloudformation"]
    stack = cfn.describe_stacks.return_value["Stacks"][0]
    stack["StackStatus"] = "absent"
    if hosted:
        stack["Outputs"].append(
            {"OutputKey": "PlatformConnectionSecretArn", "OutputValue": SECRET_ARN}
        )
    change = {}
    template = {}

    def describe(*, StackName):
        assert StackName in (NAME, FLEET_STACK)
        if stack["StackStatus"] == "absent":
            raise ClientError(
                {
                    "Error": {
                        "Code": "ValidationError",
                        "Message": f"Stack with id {NAME} does not exist",
                    }
                },
                "DescribeStacks",
            )
        return {"Stacks": [stack]}

    def prepare(*, StackName, ChangeSetName, ChangeSetType, TemplateURL, Parameters, **_):
        assert (StackName, ChangeSetType, stack["StackStatus"]) == (NAME, "CREATE", "absent")
        change_arn = (
            f"arn:aws:cloudformation:{FLEET_REGION}:{FLEET_ACCOUNT}:"
            f"changeSet/{ChangeSetName}/fixture-review"
        )
        params = {row["ParameterKey"]: row["ParameterValue"] for row in Parameters}
        assert params.get("PlatformExternalId") == (EXTERNAL_ID if hosted else None)
        assert params["DetectionPollingEnabled"] == "false"
        template.update(json.loads(objects[urlsplit(TemplateURL).path.lstrip("/")]))
        change.update(
            ChangeSetId=change_arn,
            StackId=FLEET_STACK,
            StackName=NAME,
            Status="CREATE_COMPLETE",
            ExecutionStatus="AVAILABLE",
            Parameters=Parameters,
            Changes=[
                {
                    "Type": "Resource",
                    "ResourceChange": {
                        "Action": "Add",
                        "LogicalResourceId": "FleetFunction",
                        "ResourceType": "AWS::Lambda::Function",
                    },
                }
            ],
        )
        stack["StackStatus"] = "REVIEW_IN_PROGRESS"
        return {"Id": change_arn}

    def execute(*, ChangeSetName):
        assert ChangeSetName == change["ChangeSetId"]
        assert stack["StackStatus"] == "REVIEW_IN_PROGRESS"
        stack["StackStatus"] = "CREATE_IN_PROGRESS"

    def describe_change(*, ChangeSetName):
        assert ChangeSetName == change["ChangeSetId"]
        return change

    previous_resource = cfn.describe_stack_resource.side_effect

    def resource(*, StackName, LogicalResourceId):
        private_resources = {
            "PlatformConnectionInvokeRole": ("AWS::IAM::Role", "fixture-observer"),
            "PlatformConnectionSecret": ("AWS::SecretsManager::Secret", SECRET_ARN),
        }
        if LogicalResourceId not in private_resources:
            return previous_resource(StackName, LogicalResourceId)
        assert StackName == FLEET_STACK
        resource_type, physical = private_resources[LogicalResourceId]
        return {
            "StackResourceDetail": {"ResourceType": resource_type, "PhysicalResourceId": physical}
        }

    cfn.describe_stacks.side_effect = describe
    cfn.create_change_set.side_effect = prepare
    cfn.execute_change_set.side_effect = execute
    cfn.describe_change_set.side_effect = describe_change
    cfn.describe_stack_resource.side_effect = resource
    cfn.get_template.side_effect = lambda **_: {"TemplateBody": template}

    def discover(profile, account, seed):
        assert (profile, account, seed) == (PROFILE, FLEET_ACCOUNT, FLEET_REGION)
        return {"regions": [{"region": FLEET_REGION, "state": "enabled"}]}

    def check(profile, account, regions, *, kind, stage, artifact_buckets, **_):
        assert (profile, account, regions, kind, stage) == (
            PROFILE,
            FLEET_ACCOUNT,
            [FLEET_REGION],
            "fleet",
            "pilot",
        )
        assert artifact_buckets == {FLEET_REGION: BUCKET}
        return {"regions": [{"state": "available", "region": FLEET_REGION}]}

    monkeypatch.setattr(regional_preflight, "discover", discover)
    monkeypatch.setattr(regional_preflight, "check", check)
    return cfn, stack


@pytest.mark.parametrize(("hosted", "continue_now"), [(True, False), (True, True), (False, False)])
def test_fleet_finishes_from_its_original_plan_and_core_can_continue(
    tmp_path, monkeypatch, capsys, fleet, hosted, continue_now
):
    _, services, _, api_calls = fleet
    cfn, stack = fake_aws_deployment(monkeypatch, services, hosted=hosted)
    monkeypatch.setattr(guided_wizard, "terminal", lambda: None)
    monkeypatch.setattr(official_releases, "catalogue", dict)
    monkeypatch.setattr(guided_wizard.guided_releases, "reviewed_release", lambda *_: None)
    registry = tmp_path / "registry.json"
    release = tmp_path / "fleet"
    pin = fleet_release(release)
    bootstrap = guide.private_write(tmp_path / "workspace-bootstrap.json", BOOTSTRAP)

    def run(arguments, prompts):
        choices = iter(prompts)

        def answer(prompt):
            label, value = next(choices)
            assert prompt.startswith(label), prompt
            return value() if callable(value) else value

        monkeypatch.setattr("builtins.input", answer)
        assert cli.main(["--registry", str(registry), "install", *arguments]) == 0
        assert next(choices, None) is None
        output = capsys.readouterr()
        assert not output.err
        assert EXTERNAL_ID not in output.out
        return output.out

    first = run(
        ["fleet"],
        [
            ("Enter a profile", PROFILE),
            ("Allow AWS checks", "yes"),
            ("Fleet Manager deployment Region", ""),
            ("Stage name for the Fleet Manager", "pilot"),
            ("Existing, approved artifact bucket", ""),
            ("Fleet Manager release source", "Use a reviewed release directory"),
            ("Fleet Manager release directory", str(release)),
            ("Approved SHA-256", pin),
            ("Exact additional IAM role ARNs", ""),
            ("Path to the Fleet bootstrap JSON", str(bootstrap) if hosted else ""),
            ("Fleet deployment plan file", ""),
            ("Next Fleet step", "Save and exit"),
        ],
    )
    assert "Core runs detections" in " ".join(first.split())
    assert "Fleet progress is saved" in first
    reference = Draft.saved_plan(registry, fleet=True)
    assert reference is not None
    assert Draft.saved_plan(registry) is None
    plan = tmp_path / f"fleet-{FLEET_ACCOUNT}-{FLEET_REGION}-pilot.plan.json"
    assert reference["plan"] == str(plan)
    original = plan.read_bytes()
    assert artifacts.sha256(original) == reference["plan_sha256"]
    assert set(guide.read_plan(plan, reference["plan_sha256"])) == {"mode", "fleet"}
    cfn.create_change_set.assert_not_called()
    cfn.execute_change_set.assert_not_called()

    run(
        ["fleet"],
        [
            ("Fleet installation", "Continue saved Fleet installation"),
            ("Next Fleet step", "Prepare Fleet change set"),
            ("Confirm this exact action", "yes"),
            ("Next Fleet step", "Save and exit"),
        ],
    )
    cfn.create_change_set.assert_called_once()
    cfn.execute_change_set.assert_not_called()
    review = guide.companion(plan, "fleet", "review.json")
    assert guide.read_json(review, private=True)["plan_sha256"] == reference["plan_sha256"]
    resume = ["resume", "--plan", str(plan), "--plan-sha256", reference["plan_sha256"]]
    run(
        resume,
        [
            ("Next Fleet step", "Review and apply the prepared Fleet change set"),
            ("Confirm this exact action", "yes"),
            ("Next Fleet step", "Save and exit"),
        ],
    )
    cfn.execute_change_set.assert_called_once()
    assert plan.read_bytes() == original
    assert Draft.saved_plan(registry, fleet=True) == reference

    stack["StackStatus"] = "CREATE_COMPLETE"
    published = guide.companion(plan, "fleet", "connection.json")
    configuration = guide.companion(plan, "fleet", "installation.json")

    def choose_continuation():
        if hosted:
            assert guide.read_json(published, private=True) == BUNDLE
        else:
            assert not published.exists()
            services["secretsmanager"].get_secret_value.assert_not_called()
        assert guide.read_json(configuration, private=True)["fleet"]["stack_id"] == FLEET_STACK
        assert not api_calls
        return "Continue to Core installation" if continue_now else "Finish for now"

    core_prompts = [
        ("Installation scope", "One AWS account"),
        ("Fleet Manager", regional_wizard.RECENT_FLEET),
        ("Enter a profile", "/exit"),
    ]
    prompts = [("What next?", choose_continuation)]
    output = run(resume, prompts + core_prompts if continue_now else prompts)
    assert output.index("Fleet Manager installation complete") < output.index("Continue to Core")
    assert output.index(str(configuration)) < output.index("Continue to Core")
    if hosted:
        assert output.index(str(published)) < output.index("Continue to Core")
    cfn.create_change_set.assert_called_once()
    cfn.execute_change_set.assert_called_once()

    if not continue_now:
        output = run(["core"], core_prompts)
    assert regional_wizard.RECENT_FLEET in output
    assert f"Using verified Fleet Manager in {FLEET_ACCOUNT}" in output
    assert api_calls == [
        f"{FLEET_URL}/management/administrator/v1/status",
        f"{FLEET_URL}/management/administrator/v1/agents?limit=1",
    ]
    assert cfn.describe_stacks.call_args.kwargs == {"StackName": FLEET_STACK}
    assert Draft.saved_plan(registry, fleet=True) == reference
    assert Draft.saved_plan(registry) is None
    cfn.create_change_set.assert_called_once()
    cfn.execute_change_set.assert_called_once()

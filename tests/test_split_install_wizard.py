import json
from io import BytesIO
from unittest.mock import Mock
from urllib.parse import urlsplit
from zipfile import ZipFile

import pytest
from botocore.exceptions import ClientError
from test_guided_fleet_reuse import FLEET_ACCOUNT, FLEET_REGION, FLEET_STACK, FLEET_URL
from test_guided_fleet_reuse import fleet as fleet
from test_release_changes import bind_portable_polling

from opencdr_deploy import (
    artifacts,
    cli,
    fleet_wizard,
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
            )
        },
        "Resources": {"FleetFunction": {"Type": "AWS::Lambda::Function"}},
    }
    template["Parameters"]["PlatformExternalId"]["NoEcho"] = True
    bind_portable_polling(template)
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
        assert params["DetectionPollingEnabled"] == "true"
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


@pytest.mark.parametrize(
    ("hosted", "continue_now"), [(True, False), (True, True), (False, False), (False, True)]
)
def test_fleet_finishes_from_its_original_plan_and_core_can_continue(
    tmp_path, monkeypatch, capsys, fleet, hosted, continue_now
):
    _, services, _, api_calls = fleet
    cfn, stack = fake_aws_deployment(monkeypatch, services, hosted=hosted)
    monkeypatch.setattr(guided_wizard, "terminal", lambda: None)
    monkeypatch.setattr(official_releases, "catalogue", dict)
    monkeypatch.setattr(guided_wizard, "_nearby_repository", lambda *_: None)
    monkeypatch.setattr("opencdr_deploy.component_source.source_pin", lambda _: None)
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

    plan = tmp_path / f"fleet-{FLEET_ACCOUNT}-{FLEET_REGION}-pilot.plan.json"
    if hosted:
        # Old plans with a workspace bootstrap already pinned must still resume and export.
        config = guide.validate_config(
            {
                "mode": "fleet",
                "fleet": {
                    "account_id": FLEET_ACCOUNT,
                    "region": FLEET_REGION,
                    "stage": "pilot",
                    "profile": PROFILE,
                    "artifact_bucket": BUCKET,
                    "principal_arns": [],
                    "release_directory": str(release),
                    "release_sha256": pin,
                    "platform_connection_file": str(bootstrap),
                    "platform_connection_sha256": artifacts.sha256(bootstrap.read_bytes()),
                },
            },
            tmp_path,
        )
        created = guide.plan(config, plan)
        with Draft.open(registry, fleet=True) as draft:
            draft.set_plan(plan, created["plan_sha256"])
    else:
        first = run(
            ["fleet"],
            [
                ("Enter a profile", PROFILE),
                ("Allow AWS checks", "yes"),
                ("Fleet Manager deployment Region", "/stage"),
                ("Environment name", "pilot"),
                ("Fleet Manager deployment Region", ""),
                ("Fleet Manager release source", "Use a reviewed release directory"),
                ("Fleet Manager release directory", str(release)),
                ("Approved SHA-256", pin),
                ("Choose an action", "/exit"),
            ],
        )
        assert "Core runs detections" in " ".join(first.split())
        assert "Fleet progress is saved" in first
        assert "workspace" not in first.lower()
        assert "plan_sha256" not in first
    reference = Draft.saved_plan(registry, fleet=True)
    assert reference is not None
    assert Draft.saved_plan(registry) is None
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
            ("Choose an action", "yes"),
            ("Choose an action", "/exit"),
        ],
    )
    cfn.create_change_set.assert_called_once()
    cfn.execute_change_set.assert_not_called()
    review = guide.companion(plan, "fleet", "review.json")
    assert guide.read_json(review, private=True)["plan_sha256"] == reference["plan_sha256"]
    resume = ["resume", "--plan", str(plan), "--plan-sha256", reference["plan_sha256"]]

    def pause(seconds):
        assert seconds == 10
        raise KeyboardInterrupt

    monkeypatch.setattr(fleet_wizard.time, "sleep", pause)
    run(
        [],
        [("What would you like to do?", "Resume Fleet Manager"), ("Choose an action", "yes")],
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
        return "Install OpenCDR Core" if continue_now else "Finish for now"

    core_prompts = [
        ("Installation scope", "One AWS account"),
        ("Enter a profile", "/exit"),
    ]
    prompts = [("What next?", choose_continuation)]
    output = run(resume, prompts + core_prompts if continue_now else prompts)
    assert "Show Fleet configuration JSON" not in output
    assert "opencdr.fleet-installation/v1" not in output
    assert "Core setup only" in output
    if not hosted:
        assert output.index("Connect to Control Plane") < output.index("Install OpenCDR Core")
    assert output.index("Fleet Manager installation complete") < output.index(
        "Install OpenCDR Core"
    )
    assert output.index(str(configuration)) < output.index("Install OpenCDR Core")
    if hosted:
        assert output.index(str(published)) < output.index("Install OpenCDR Core")
    cfn.create_change_set.assert_called_once()
    cfn.execute_change_set.assert_called_once()

    if not continue_now:
        core_prompts.insert(1, ("Fleet Manager", regional_wizard.RECENT_FLEET))
        output = run(["core"], core_prompts)
        assert "Use saved Fleet" in output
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


def test_verified_package_minimal_fleet_and_automatic_monitor(tmp_path, monkeypatch, capsys, fleet):
    _, services, _, _ = fleet
    cfn, stack = fake_aws_deployment(monkeypatch, services, hosted=False)
    registry = tmp_path / "registry.json"
    release = tmp_path / "fleet"
    pin = fleet_release(release)
    monkeypatch.setattr(guided_wizard, "terminal", lambda: None)
    monkeypatch.setattr(official_releases, "catalogue", dict)
    monkeypatch.setattr(
        guided_wizard.guided_releases,
        "reviewed_release",
        lambda *_: (str(release), pin, "1.2.3"),
    )
    replies = iter(
        [
            ("Enter a profile", PROFILE),
            ("Allow AWS checks", "yes"),
            ("Fleet Manager deployment Region", "/stage"),
            ("Environment name", "pilot"),
            ("Fleet Manager deployment Region", ""),
            ("Choose an action", "/back"),
            ("Fleet Manager deployment Region", ""),
            ("Choose an action", "yes"),
            ("Choose an action", "yes"),
            ("What next?", "Finish for now"),
        ]
    )

    def ask(label):
        expected, reply = next(replies)
        assert label.startswith(expected), label
        if reply == "/back":
            cfn.create_change_set.assert_not_called()
        return reply

    waited = []

    def deployed(seconds):
        assert stack["StackStatus"] == "CREATE_IN_PROGRESS"
        waited.append(seconds)
        stack["StackStatus"] = "CREATE_COMPLETE"

    monkeypatch.setattr("builtins.input", ask)
    monkeypatch.setattr(fleet_wizard.time, "sleep", deployed)
    assert cli.main(["--registry", str(registry), "install", "fleet"]) == 0
    assert next(replies, None) is None
    assert waited == [10]
    cfn.create_change_set.assert_called_once()
    cfn.execute_change_set.assert_called_once()
    out = capsys.readouterr().out
    assert out.index("Verified Fleet Manager package") < out.index("Verified artifact bucket")
    assert out.index("Fleet Manager installation complete") < out.index("Connect to Control Plane")
    assert "Review SHA-256" not in out and "plan_sha256" not in out
    assert "Next Fleet step" not in out
    assert len(list(tmp_path.glob("*.plan.json"))) == 2


def test_install_connect_uses_only_saved_verified_fleet(tmp_path, monkeypatch, capsys):
    from opencdr_deploy import fleet_control_plane, fleet_installation

    monkeypatch.setattr(guided_wizard, "terminal", lambda: None)
    plan_path = tmp_path / "original.plan.json"
    registry = tmp_path / "registry.json"
    with Draft.open(registry, fleet=True) as draft:
        draft.set_plan(plan_path, "a" * 64)
        original = draft.plan
    invoked = []

    def connect(ref):
        invoked.append(ref)
        return {"control_plane": "connection-file-saved"}

    monkeypatch.setattr(fleet_control_plane, "connect", connect)
    argv = ["--registry", str(registry), "install", "connect"]
    assert cli.main(argv) != 0
    assert not invoked
    assert "ocdr install fleet" in capsys.readouterr().err
    guide.private_write(fleet_installation.local_path(fleet_wizard.plan_args(original)), {})
    assert cli.main(argv) == 0
    assert invoked == [original]


def test_fleet_finish_offers_delegation_and_command_resumes_same_fleet(tmp_path, monkeypatch):
    from opencdr_deploy import fleet_delegation, fleet_installation, mcp_setup

    registry = tmp_path / "registry.json"
    monkeypatch.setattr(guided_wizard, "terminal", lambda: None)
    original = {"plan": str(tmp_path / "fleet.plan.json"), "plan_sha256": "a" * 64}
    with Draft.open(registry, fleet=True) as draft:
        draft.set_plan(original["plan"], original["plan_sha256"])
    args = fleet_wizard.plan_args(original)
    guide.private_write(fleet_installation.local_path(args), {})
    states = iter(["pending", "ready"])
    calls = []
    offers = []
    monkeypatch.setattr(
        mcp_setup, "offer", lambda path, plan, *, fleet: offers.append((path, plan, fleet))
    )

    def delegate(ref, path):
        calls.append((ref, path))
        return {"state": next(states)}

    def choose(label, options):
        assert label == "What next?"
        assert list(options) == [
            "connect", "delegate", "core", "status", "notifications", "mcp", "exit"
        ]
        if not offers:
            return "mcp"
        return "exit" if calls else "delegate"

    monkeypatch.setattr(guided_wizard, "choose", choose)
    monkeypatch.setattr(fleet_delegation, "start", delegate)
    completed = {**original, "setup": "complete", "deployment_verified": True}
    assert guided_wizard.offer_core(registry, completed)["delegation"] == "pending"
    assert cli.main(["--registry", str(registry), "install", "delegate"]) == 0
    assert offers == [(registry, original, True)]
    assert calls == [(original, registry)] * 2

import io
import json
import zipfile
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import MagicMock
from urllib.parse import urlsplit

import pytest
from botocore import xform_name
from botocore.exceptions import ClientError
from botocore.session import Session as BotocoreSession
from botocore.validate import validate_parameters

from opencdr_deploy import guided_install as guide
from opencdr_deploy import stackset_deploy as deploy
from opencdr_deploy.fleet_api import FleetManagerError

ADMIN = "111111111111"
ACCOUNT = "333333333333"
REGION = "us-east-1"
OU = "ou-ab12-ab123456"
ORG = "o-abcdefghij"
BUCKET = "approved-immutable-artifact-source"
NAME = "opencdr-core-review"
SET_ID = f"{NAME}:3f3a3fbe-c937-4eb3-a87d-e36a0af3f663"
SET_ARN = f"arn:aws:cloudformation:{REGION}:{ADMIN}:stackset/{SET_ID}"


def cf_error(code):
    return ClientError({"Error": {"Code": code, "Message": "private aws details"}}, "Fake")


def release(path, version="1.2.3", *, guarded=False, mutate=None):
    path.mkdir()
    archive = path / "runtime.zip"
    with zipfile.ZipFile(archive, "w") as stream:
        stream.writestr("src/handler.py", f"# test runtime {version}")
    code = {"S3Bucket": {"Ref": "ArtifactBucket"}, "S3Key": {"Ref": "ArtifactKey"}}
    resources = {
        "Data": {
            "Type": "AWS::DynamoDB::Table",
            "DeletionPolicy": "Retain",
            "UpdateReplacePolicy": "Retain",
            "Properties": {"TableName": "test-data"},
        },
        "CoreLambda": {
            "Type": "AWS::Lambda::Function",
            "Properties": {"Handler": "src.handler.main", "Code": code},
        },
        "ApiGatewayDeploymentSource": {
            "Type": "AWS::ApiGateway::Deployment",
            "Properties": {"RestApiId": {"Ref": "Gateway"}},
        },
        "ApiStage": {
            "Type": "AWS::ApiGateway::Stage",
            "Properties": {"DeploymentId": {"Ref": "ApiGatewayDeploymentSource"}},
        },
    }
    if guarded:
        resources["DetectionFeedTable"] = deepcopy(resources["Data"])
        resources["CoreLambda"]["Properties"]["Environment"] = {
            "Variables": {
                "DETECTION_ACTIVATION_REQUIRED": "true",
                "DETECTION_RUNTIME_ID": deploy.sha256(archive.read_bytes()),
            }
        }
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
            )
        },
        "Resources": resources,
    }
    if mutate:
        mutate(template)
    template_path = path / "template.json"
    template_path.write_text(json.dumps(template))
    manifest = {
        "schema": "opencdr.deployment/1",
        "product": "opencdr",
        "version": version,
        "management_contract_major": 2,
        "files": {
            name: deploy.sha256((path / name).read_bytes())
            for name in ("runtime.zip", "template.json")
        },
    }
    raw = json.dumps(manifest).encode()
    (path / "release.json").write_bytes(raw)
    return path, deploy.sha256(raw)


class Provider:
    def __init__(self, *, missing_suffix="Exception", readers=(ACCOUNT,)):
        self.missing_suffix = missing_suffix
        self.session = MagicMock()
        self.sts, self.org, self.cfn, self.s3 = (MagicMock() for _ in range(4))
        self.session.client.side_effect = self.client
        self.sts.get_caller_identity.return_value = {
            "Account": ADMIN,
            "Arn": f"arn:aws:sts::{ADMIN}:assumed-role/test-reader/session",
        }
        self.org.describe_organization.return_value = {
            "Organization": {
                "Id": ORG,
                "FeatureSet": "ALL",
                "MasterAccountId": ADMIN,
            }
        }
        self.org.list_aws_service_access_for_organization.return_value = {
            "EnabledServicePrincipals": [
                {"ServicePrincipal": "member.org.stacksets.cloudformation.amazonaws.com"}
            ],
        }
        self.org.describe_account.return_value = {"Account": {"Id": ACCOUNT, "State": "ACTIVE"}}
        self.org.list_parents.return_value = {
            "Parents": [{"Type": "ORGANIZATIONAL_UNIT", "Id": OU}]
        }
        self.current = None
        self.operations = {}
        self.instances = []
        self.results = []
        self.uploaded = {}
        self.cfn.describe_stack_set.side_effect = self.describe
        self.cfn.describe_stack_set_operation.side_effect = self.operation
        self.cfn.list_stack_set_operations.side_effect = lambda **_: {
            "Summaries": list(self.operations.values()),
        }
        self.cfn.list_stack_set_operation_results.side_effect = lambda **_: {
            "Summaries": self.results
        }
        self.cfn.list_stack_instances.side_effect = lambda **_: {"Summaries": self.instances}
        self.cfn.create_stack_set.side_effect = self.create_set
        self.cfn.create_stack_instances.side_effect = lambda **kw: self.submit("CREATE", kw)
        self.cfn.update_stack_set.side_effect = self.update_set
        self.s3.get_bucket_location.return_value = {"LocationConstraint": None}
        self.s3.get_bucket_versioning.return_value = {"Status": "Enabled"}
        self.s3.get_bucket_lifecycle_configuration.side_effect = cf_error(
            "NoSuchLifecycleConfiguration"
        )
        guard = {
            "Effect": "Deny",
            "Principal": "*",
            "Resource": f"arn:aws:s3:::{BUCKET}/{deploy.PREFIX}*",
        }
        self.s3.get_bucket_policy.return_value = {
            "Policy": json.dumps(
                {
                    "Statement": [
                        guard
                        | {
                            "Action": "s3:PutObject",
                            "Condition": {"Null": {"s3:if-none-match": "true"}},
                        },
                        guard | {"Action": ["s3:DeleteObject", "s3:DeleteObjectVersion"]},
                        {
                            "Effect": "Allow",
                            "Action": "s3:GetObject",
                            "Resource": guard["Resource"] + "/runtime.zip",
                            "Principal": {
                                "AWS": [f"arn:aws:iam::{account}:root" for account in readers]
                            },
                        },
                    ]
                }
            )
        }
        self.s3.put_object.side_effect = self.put
        self.s3.head_object.side_effect = self.head
        self.s3.get_object.side_effect = cf_error("NoSuchKey")

    def client(self, service, *, config):
        assert config.ignore_configured_endpoint_urls is True
        return {
            "sts": self.sts,
            "organizations": self.org,
            "cloudformation": self.cfn,
            "s3": self.s3,
        }[service]

    def describe(self, **_):
        if self.current is None:
            raise cf_error("StackSetNotFound" + self.missing_suffix)
        return {"StackSet": deepcopy(self.current)}

    def operation(self, *, OperationId, **_):
        if OperationId not in self.operations:
            raise cf_error("OperationNotFound" + self.missing_suffix)
        return {"StackSetOperation": self.operations[OperationId]}

    def bind_template(self, options):
        _, object_key = urlsplit(options["TemplateURL"]).path.lstrip("/").split("/", 1)
        self.current.update(
            TemplateBody=self.uploaded[object_key]["Body"].decode(),
            Parameters=deepcopy(options["Parameters"]),
            Tags=deepcopy(options["Tags"]),
        )

    def create_set(self, **options):
        self.current = {
            "StackSetId": SET_ID,
            "StackSetName": NAME,
            "StackSetARN": SET_ARN,
            "Status": "ACTIVE",
            "PermissionModel": options["PermissionModel"],
            "AutoDeployment": options["AutoDeployment"],
            "ManagedExecution": options["ManagedExecution"],
        }
        self.bind_template(options)
        return {"StackSetId": SET_ID}

    def update_set(self, **options):
        self.bind_template(options)
        return self.submit("UPDATE", options)

    def submit(self, action, options):
        identifier = options["OperationId"]
        self.operations[identifier] = {
            "StackSetId": SET_ID,
            "OperationId": identifier,
            "Action": action,
            "Status": "RUNNING",
            "OperationPreferences": deepcopy(options["OperationPreferences"]),
        }
        return {"OperationId": identifier}

    def mark_complete(self, identifier):
        self.operations[identifier]["Status"] = "SUCCEEDED"
        self.results = [{"Account": ACCOUNT, "Region": REGION, "Status": "SUCCEEDED"}]
        stack_id = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/StackSet-opencdr/test-stack"
        self.instances = [
            {
                "Account": ACCOUNT,
                "Region": REGION,
                "StackSetId": SET_ID,
                "Status": "CURRENT",
                "OrganizationalUnitId": OU,
                "StackId": stack_id,
                "LastOperationId": identifier,
            }
        ]
        self.cfn.describe_stack_instance.return_value = {
            "StackInstance": {
                "StackId": stack_id,
                "StackSetId": SET_ID,
                "Status": "CURRENT",
                "ParameterOverrides": [],
            }
        }

    def put(self, **options):
        key = options["Key"]
        assert options["ExpectedBucketOwner"] == ADMIN and options["IfNoneMatch"] == "*"
        if key in self.uploaded:
            raise cf_error("PreconditionFailed")
        self.uploaded[key] = options
        return {"VersionId": "synthetic-version"}

    def head(self, *, Key, **_):
        item = self.uploaded[Key]
        return {
            "ChecksumSHA256": item["ChecksumSHA256"],
            "ContentLength": len(item["Body"]),
            "VersionId": "synthetic-version",
            "ServerSideEncryption": item["ServerSideEncryption"],
        }


def args_for(artifact, **extra):
    return SimpleNamespace(
        **(
            {
                "directory": artifact[0],
                "sha256": artifact[1],
                "profile": "synthetic",
                "account_id": ADMIN,
                "region": REGION,
                "organization_id": ORG,
                "management_account_id": ADMIN,
                "stack_set_name": NAME,
                "stack_set_arn": None,
                "stage": "staging",
                "artifact_bucket": BUCKET,
                "artifact_bucket_owner": ADMIN,
                "organizational_unit_id": [OU],
                "target_account_id": [ACCOUNT],
                "call_as": "self",
                "principal_arn": [],
            }
            | extra
        )
    )


def reviewed_args(path, plan, artifact):
    content = (json.dumps(plan, indent=2) + "\n").encode()
    path.write_bytes(content)
    return SimpleNamespace(
        plan=path, plan_sha256=deploy.sha256(content), directory=artifact[0], profile="synthetic"
    )


def install(tmp_path, provider, initial=None):
    initial = initial or release(tmp_path / "initial")
    plan = deploy.plan(args_for(initial), provider.session)
    args = reviewed_args(tmp_path / "create.json", plan, initial)
    deploy.apply(args, provider.session)
    provider.mark_complete(plan["plan_id"])
    return plan, args


@pytest.mark.parametrize("suffix", ["", "Exception"])
def test_readonly_plan_create_replay_observe(tmp_path, suffix):
    provider = Provider(missing_suffix=suffix)
    built = release(tmp_path / "initial", guarded=True)
    plan = deploy.plan(args_for(built), provider.session)
    assert plan["operation"] == "create" and plan["baseline"] is None
    assert plan["organizational_parents"] == {ACCOUNT: OU}
    assert plan["artifact"]["manifest_sha256"] == built[1]
    provider.cfn.create_stack_set.assert_not_called()
    provider.s3.put_object.assert_not_called()
    args = reviewed_args(tmp_path / "approved.json", plan, built)
    receipt = deploy.apply(args, provider.session)
    assert receipt == {
        "stack_set_arn": SET_ARN,
        "operation_id": plan["plan_id"],
        "state": "submitted",
    }
    create = provider.cfn.create_stack_set.call_args.kwargs
    assert create["PermissionModel"] == "SERVICE_MANAGED"
    assert create["AutoDeployment"] == {"Enabled": False}
    assert create["ClientRequestToken"] == plan["plan_id"]
    instances = provider.cfn.create_stack_instances.call_args.kwargs
    assert instances["Regions"] == [REGION]
    assert instances["DeploymentTargets"] == {
        "Accounts": [ACCOUNT],
        "OrganizationalUnitIds": [OU],
        "AccountFilterType": "INTERSECTION",
    }
    assert set(provider.uploaded) == {
        plan["artifact"]["template_key"],
        plan["artifact"]["runtime_key"],
    }
    deployed = json.loads(provider.current["TemplateBody"])
    assert deployed["Resources"]["ApiStage"]["Properties"]["DeploymentId"]["Ref"].startswith(
        "OpencdrApiDeployment"
    )
    assert deploy.apply(args, provider.session) == receipt
    provider.cfn.create_stack_set.assert_called_once()
    provider.cfn.create_stack_instances.assert_called_once()
    provider.mark_complete(plan["plan_id"])
    observed = deploy.observe(args, provider.session)
    assert observed["deployment_verified"] is True and observed["runtime_verified"] is False
    assert observed["targets"] == [{"account_id": ACCOUNT, "region": REGION, "state": "succeeded"}]


def _members(provider, count):
    provider.org.describe_account.side_effect = lambda AccountId: {
        "Account": {"Id": AccountId, "State": "ACTIVE"}
    }
    members = [str(int(ACCOUNT) + index) for index in range(count)]
    policy = json.loads(provider.s3.get_bucket_policy.return_value["Policy"])
    grant = next(item for item in policy["Statement"] if item["Effect"] == "Allow")
    grant["Principal"]["AWS"] = [f"arn:aws:iam::{a}:root" for a in members]
    provider.s3.get_bucket_policy.return_value = {"Policy": json.dumps(policy)}
    return members


@pytest.mark.parametrize("count", [1, 2, deploy.MAX_ACCOUNTS])
def test_guided_stackset_concurrency_is_reviewed_and_bounded(tmp_path, monkeypatch, count):
    aws = Provider()
    members = _members(aws, count)
    built = release(tmp_path / "core")
    core = {
        "profile": "test-admin",
        "account_id": ADMIN,
        "stage": "pilot",
        "region": REGION,
        "artifact_bucket": BUCKET,
        "principal_arns": [],
        "release_directory": str(built[0]),
        "release_sha256": built[1],
    }
    config = {
        "mode": "organization",
        "core": core,
        "fleet": core,
        "organization": {
            "target_account_ids": members,
            "organizational_unit_ids": [OU],
            "stack_set_name": NAME,
            "call_as": "self",
            "organization_id": ORG,
            "management_account_id": ADMIN,
        },
    }
    roles = {key: f"arn:aws:iam::{ADMIN}:role/{key}" for key in guide.FLEET_READ_ROLES}
    monkeypatch.setattr(guide, "fleet_verified", lambda *_: roles)
    monkeypatch.setattr("boto3.Session", lambda **_: aws.session)
    args = SimpleNamespace(part="core", plan=tmp_path / "plan.json", plan_sha256="a" * 64)
    result = guide.prepare(args, config)
    args.review_sha256 = result["review_sha256"]
    record = guide.read_review(args, "core", config, args.review_sha256)
    native = deploy.read_plan(result["native_review"], record["native_plan_sha256"])
    expected = {
        "FailureToleranceCount": 0,
        "MaxConcurrentCount": count,
        "RegionConcurrencyType": "SEQUENTIAL",
        "ConcurrencyMode": "SOFT_FAILURE_TOLERANCE" if count > 1 else "STRICT_FAILURE_TOLERANCE",
    }
    assert native.get("operation_preferences") == (expected if count > 1 else None)
    aws.cfn.create_stack_instances.assert_not_called()
    original = aws.s3.get_bucket_policy.return_value
    policy = json.loads(original["Policy"])
    policy["Statement"] = [s for s in policy["Statement"] if s["Effect"] == "Deny"]
    aws.s3.get_bucket_policy.return_value = {"Policy": json.dumps(policy)}
    with pytest.raises(FleetManagerError, match="s3:GetObject"):
        guide.apply(args, config)
    assert not guide.companion(args.plan, "core", "apply-started.json").exists()
    with pytest.raises(FleetManagerError, match="s3:GetObject"):
        deploy.apply(guide.native_args(args, config, record), aws.session)
    aws.s3.put_object.assert_not_called()
    aws.cfn.create_stack_set.assert_not_called()
    aws.s3.get_bucket_policy.return_value = original
    receipt = guide.apply(args, config)
    assert receipt["operation_id"] == native["plan_id"]
    kwargs = aws.cfn.create_stack_instances.call_args.kwargs
    assert kwargs["OperationPreferences"] == expected
    assert kwargs["DeploymentTargets"] == {
        "Accounts": members,
        "OrganizationalUnitIds": [OU],
        "AccountFilterType": "INTERSECTION",
    }
    assert kwargs["Regions"] == [REGION]
    model = BotocoreSession().get_service_model("cloudformation")
    validate_parameters(kwargs, model.operation_model("CreateStackInstances").input_shape)
    assert guide.apply(args, config) == receipt
    aws.cfn.create_stack_instances.assert_called_once()
    aws.operations[native["plan_id"]]["Status"] = "SUCCEEDED"
    aws.results = [{"Account": a, "Region": REGION, "Status": "SUCCEEDED"} for a in members]
    observed = deploy.observe(guide.native_args(args, config, record), aws.session)
    assert observed["deployment_verified"] is True
    assert [row["account_id"] for row in observed["targets"]] == members


def test_existing_multi_account_native_plan_remains_serial(tmp_path):
    aws = Provider()
    built = release(tmp_path / "initial")
    members = _members(aws, 3)
    native = deploy.plan(args_for(built, target_account_id=members), aws.session)
    assert "operation_preferences" not in native
    args = reviewed_args(tmp_path / "serial.json", native, built)
    deploy.apply(args, aws.session)
    prefs = aws.cfn.create_stack_instances.call_args.kwargs["OperationPreferences"]
    assert prefs["MaxConcurrentCount"] == 1
    assert prefs["ConcurrencyMode"] == "STRICT_FAILURE_TOLERANCE"


@pytest.mark.parametrize(
    "change",
    [
        {"MaxConcurrentCount": 3},
        {"MaxConcurrentCount": 2.0},
        {"FailureToleranceCount": 1},
        {"FailureToleranceCount": False},
        {"ConcurrencyMode": "STRICT_FAILURE_TOLERANCE"},
        {"MaxConcurrentPercentage": 100},
        {"RegionConcurrencyType": "PARALLEL"},
    ],
)
def test_malformed_parallel_contract_blocks_before_writes(tmp_path, change):
    aws = Provider()
    built = release(tmp_path / "initial")
    native = deploy.plan(
        args_for(built, target_account_id=_members(aws, 2), parallel_create=True), aws.session
    )
    native["operation_preferences"].update(change)
    args = reviewed_args(tmp_path / "invalid.json", native, built)
    with pytest.raises(FleetManagerError, match="concurrency"):
        deploy.apply(args, aws.session)
    aws.s3.put_object.assert_not_called()
    aws.cfn.create_stack_set.assert_not_called()


def test_parallel_partial_failure_stays_unverified_and_cannot_restart(tmp_path):
    aws = Provider()
    built = release(tmp_path / "initial")
    members = _members(aws, 3)
    native = deploy.plan(
        args_for(built, target_account_id=members, parallel_create=True), aws.session
    )
    args = reviewed_args(tmp_path / "parallel.json", native, built)
    receipt = deploy.apply(args, aws.session)
    op = aws.operations[native["plan_id"]]
    op["Status"] = "FAILED"
    aws.results = [
        {"Account": members[0], "Region": REGION, "Status": "FAILED"},
        {"Account": members[1], "Region": REGION, "Status": "SUCCEEDED"},
    ]
    result = deploy.observe(args, aws.session)
    assert result["state"] == "failed" and result["deployment_verified"] is False
    assert [t["state"] for t in result["targets"]] == ["failed", "succeeded", "unknown"]
    assert deploy.apply(args, aws.session) == receipt
    aws.cfn.create_stack_instances.assert_called_once()
    op["OperationPreferences"]["FailureToleranceCount"] = 1
    with pytest.raises(FleetManagerError, match="concurrency"):
        deploy.observe(args, aws.session)
    with pytest.raises(FleetManagerError, match="concurrency"):
        deploy.apply(args, aws.session)
    aws.cfn.create_stack_instances.assert_called_once()


def test_failed_operation_without_mode_diagnoses_denied_zip_without_exposing_aws(tmp_path):
    aws = Provider()
    members = _members(aws, 3)
    built = release(tmp_path / "initial")
    native = deploy.plan(
        args_for(built, target_account_id=members, parallel_create=True), aws.session
    )
    args = reviewed_args(tmp_path / "parallel.json", native, built)
    deploy.apply(args, aws.session)
    op = aws.operations[native["plan_id"]]
    op["Status"] = "FAILED"
    op["OperationPreferences"].pop("ConcurrencyMode")
    op["OperationPreferences"]["RegionOrder"] = []
    aws.results = [
        {"Account": members[0], "Region": REGION, "Status": "SUCCEEDED"},
        {
            "Account": members[1],
            "Region": REGION,
            "Status": "FAILED",
            "StatusReason": "S3 denied GetObject. S3 Error Code: AccessDenied. private detail",
        },
        {
            "Account": members[2],
            "Region": REGION,
            "Status": "FAILED",
            "StatusReason": "Other private detail",
        },
    ]
    result = deploy.observe(args, aws.session)
    assert not result["deployment_verified"] and "private detail" not in json.dumps(result)
    assert [row.get("failure") for row in result["targets"]] == [None, "s3-get-object-denied", None]
    with pytest.raises(FleetManagerError, match="concurrency"):
        deploy.apply(args, aws.session)
    aws.cfn.create_stack_instances.assert_called_once()
    op["OperationPreferences"]["MaxConcurrentCount"] = 4
    with pytest.raises(FleetManagerError, match="concurrency"):
        deploy.observe(args, aws.session)
    op["OperationPreferences"]["MaxConcurrentCount"] = 3
    op["Status"] = "SUCCEEDED"
    assert not deploy.observe(args, aws.session)["deployment_verified"]


@pytest.fixture
def parallel_success(tmp_path):
    aws = Provider()
    members = _members(aws, 3)
    built = release(tmp_path / "initial")
    native = deploy.plan(
        args_for(built, target_account_id=members, parallel_create=True), aws.session
    )
    args = reviewed_args(tmp_path / "parallel.json", native, built)
    deploy.apply(args, aws.session)
    op = aws.operations[native["plan_id"]]
    op["Status"] = "SUCCEEDED"
    aws.results = [{"Account": a, "Region": REGION, "Status": "SUCCEEDED"} for a in members]
    return aws, args, op


def test_success_without_mode_requires_complete_evidence_and_rejects_replay(parallel_success):
    aws, args, op = parallel_success
    expected = deploy.observe(args, aws.session)
    assert expected["deployment_verified"] and not expected["runtime_verified"]

    prefs = op["OperationPreferences"]
    prefs.pop("ConcurrencyMode")
    assert deploy.observe(args, aws.session) == expected
    for order in ([], [REGION]):
        prefs["RegionOrder"] = order
        assert deploy.observe(args, aws.session) == expected
    with pytest.raises(FleetManagerError, match="concurrency"):
        deploy.apply(args, aws.session)
    aws.cfn.create_stack_instances.assert_called_once()

    last = aws.results.pop()
    assert not deploy.observe(args, aws.session)["deployment_verified"]
    aws.results.append(last)
    op["OperationId"] = "wrong-id"
    with pytest.raises(FleetManagerError, match="operation identity"):
        deploy.observe(args, aws.session)
    op["OperationId"] = expected["operation_id"]
    aws.current["TemplateBody"] = "{}"
    assert not deploy.observe(args, aws.session)["deployment_verified"]


@pytest.mark.parametrize(
    "change",
    [
        {"ConcurrencyMode": "STRICT_FAILURE_TOLERANCE"},
        {"ConcurrencyMode": None},
        {"FailureToleranceCount": 1},
        {"FailureToleranceCount": False},
        {"MaxConcurrentCount": 3.0},
        None,
        {"RegionOrder": ["us-west-2"]},
        {"RegionConcurrencyType": "PARALLEL"},
        {"MaxConcurrentPercentage": 100},
    ],
)
def test_success_rejects_conflicting_or_incomplete_preferences(parallel_success, change):
    aws, args, op = parallel_success
    prefs = op["OperationPreferences"]
    prefs.pop("ConcurrencyMode")
    if change is None:
        prefs.pop("MaxConcurrentCount")
    else:
        prefs.update(change)
    with pytest.raises(FleetManagerError, match="concurrency"):
        deploy.observe(args, aws.session)
    with pytest.raises(FleetManagerError, match="concurrency"):
        deploy.apply(args, aws.session)
    aws.cfn.create_stack_instances.assert_called_once()


def test_status_only_observes_explicit_auto_deployment_setting(tmp_path):
    provider = Provider()
    _, args = install(tmp_path, provider)
    initial = deploy.observe(args, provider.session, include_auto_deploy=True)
    assert initial["stackset_auto_deploy"] is False
    assert initial["stackset_auto_deploy_observed_at"].endswith("+00:00")

    provider.current["AutoDeployment"] = {"Enabled": True, "RetainStacksOnAccountRemoval": True}
    observed = deploy.observe(args, provider.session, include_auto_deploy=True)
    assert observed["stackset_auto_deploy"] is True
    assert observed["deployment_verified"] is True
    with pytest.raises(FleetManagerError, match="execution preferences"):
        deploy.observe(args, provider.session)
    with pytest.raises(FleetManagerError, match="execution preferences"):
        deploy.apply(args, provider.session)

    provider.current.pop("AutoDeployment")
    assert "stackset_auto_deploy" not in deploy.observe(
        args, provider.session, include_auto_deploy=True
    )
    provider.current["AutoDeployment"] = {"Enabled": True}
    provider.current["Parameters"][0]["ParameterValue"] = "drifted"
    assert "stackset_auto_deploy" not in deploy.observe(
        args, provider.session, include_auto_deploy=True
    )


def test_missing_stackset_cannot_verify_or_recreate_a_pinned_upgrade(tmp_path):
    provider = Provider()
    _, original = install(tmp_path, provider)
    changed = release(tmp_path / "second", "1.2.4")
    plan = deploy.plan(args_for(changed, stack_set_arn=SET_ARN), provider.session)
    args = reviewed_args(tmp_path / "update.json", plan, changed)
    provider.current = None
    provider.s3.put_object.reset_mock()
    with pytest.raises(FleetManagerError, match="not yet available"):
        deploy.observe(original, provider.session)
    with pytest.raises(FleetManagerError, match="no longer available"):
        deploy.apply(args, provider.session)
    provider.s3.put_object.assert_not_called()
    provider.cfn.create_stack_set.assert_called_once()
    provider.cfn.update_stack_set.assert_not_called()


@pytest.mark.parametrize("code", ["AccessDenied", "ValidationError", "StackSetNotFoundException"])
def test_operation_lookup_requires_an_exact_missing_operation(tmp_path, code):
    provider = Provider()
    built = release(tmp_path / "initial")
    plan = deploy.plan(args_for(built), provider.session)
    args = reviewed_args(tmp_path / "create.json", plan, built)
    provider.cfn.describe_stack_set_operation.side_effect = cf_error(code)
    with pytest.raises(FleetManagerError, match="observe this same plan"):
        deploy.apply(args, provider.session)
    provider.cfn.create_stack_instances.assert_not_called()


def test_safe_runtime_only_update(tmp_path):
    provider = Provider()
    install(tmp_path, provider)
    changed = release(tmp_path / "second", "1.2.4")
    plan = deploy.plan(args_for(changed, stack_set_arn=SET_ARN), provider.session)
    assert plan["operation"] == "update" and len(plan["baseline"]) == 64
    args = reviewed_args(tmp_path / "update.json", plan, changed)
    assert deploy.apply(args, provider.session)["operation_id"] == plan["plan_id"]
    update = provider.cfn.update_stack_set.call_args.kwargs
    assert update["DeploymentTargets"]["Accounts"] == [ACCOUNT]
    assert "AutoDeployment" not in update
    assert deploy.apply(args, provider.session)["operation_id"] == plan["plan_id"]
    provider.cfn.update_stack_set.assert_called_once()
    for service, client in (
        ("sts", provider.sts),
        ("organizations", provider.org),
        ("cloudformation", provider.cfn),
        ("s3", provider.s3),
    ):
        model = BotocoreSession().get_service_model(service)
        operations = {xform_name(name): name for name in model.operation_names}
        for invocation in client.method_calls:
            shape = model.operation_model(operations[invocation[0]]).input_shape
            if shape is not None:
                validate_parameters(invocation.kwargs, shape)


def test_recognized_generated_artifact_bucket_is_retained_without_touching_release(tmp_path):
    def serverless(template):
        template["Resources"].update(
            ServerlessDeploymentBucket={
                "Type": "AWS::S3::Bucket",
                "Properties": {
                    "BucketEncryption": {
                        "ServerSideEncryptionConfiguration": [
                            {"ServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
                        ]
                    }
                },
            },
            ServerlessDeploymentBucketPolicy={
                "Type": "AWS::S3::BucketPolicy",
                "Properties": {"Bucket": {"Ref": "ServerlessDeploymentBucket"}},
            },
        )
        template["Outputs"] = {
            "ServerlessDeploymentBucketName": {"Value": {"Ref": "ServerlessDeploymentBucket"}},
        }

    provider = Provider()
    build = release(tmp_path / "initial", mutate=serverless)
    before = (build[0] / "template.json").read_bytes()
    install(tmp_path, provider, build)
    deployed = json.loads(provider.current["TemplateBody"])
    assert deployed["Resources"]["ServerlessDeploymentBucket"]["DeletionPolicy"] == "Retain"
    assert deployed["Resources"]["ServerlessDeploymentBucket"]["UpdateReplacePolicy"] == "Retain"
    assert (build[0] / "template.json").read_bytes() == before

    def altered(template):
        serverless(template)
        template["Resources"]["ServerlessDeploymentBucket"]["Properties"]["BucketName"] = "other"

    unmatched = release(tmp_path / "unrecognized", mutate=altered)
    with pytest.raises(FleetManagerError, match="retention"):
        deploy.plan(args_for(unmatched), Provider().session)


@pytest.mark.parametrize("boundary", ["identity", "scope", "trusted_access", "policy", "retention"])
def test_rejects_unproven_preflight_without_any_write(tmp_path, boundary):
    provider = Provider()
    if boundary == "identity":
        provider.sts.get_caller_identity.return_value["Account"] = "999999999999"
    if boundary == "scope":
        provider.org.list_parents.return_value["Parents"][0]["Id"] = "ou-ffff-00000000"
    if boundary == "policy":
        provider.s3.get_bucket_policy.return_value = {"Policy": "{}"}
    if boundary == "trusted_access":
        provider.org.list_aws_service_access_for_organization.return_value = {
            "EnabledServicePrincipals": []
        }

    def remove_retention(template):
        template["Resources"]["Data"].pop("UpdateReplacePolicy")

    build = release(
        tmp_path / "initial", mutate=remove_retention if boundary == "retention" else None
    )
    with pytest.raises(FleetManagerError):
        deploy.plan(args_for(build), provider.session)
    provider.s3.put_object.assert_not_called()
    provider.cfn.create_stack_set.assert_not_called()


def test_delegated_plan_verifies_member_integration_and_active_caller(tmp_path):
    provider = Provider()
    management = "222222222222"
    provider.org.describe_organization.return_value["Organization"]["MasterAccountId"] = management
    members = _members(provider, 3)
    args = args_for(
        release(tmp_path / "initial"),
        management_account_id=management,
        call_as="delegated-admin",
        target_account_id=members,
        parallel_create=True,
    )
    delegate = {"Id": ADMIN, "State": "ACTIVE"}
    provider.org.list_delegated_administrators.return_value = {
        "DelegatedAdministrators": [delegate]
    }
    plan = deploy.plan(args, provider.session)
    assert plan["operation"] == "create"
    assert plan["organizational_parents"] == dict.fromkeys(members, OU)
    provider.cfn.describe_stack_set.assert_called_once_with(
        StackSetName=NAME, CallAs="DELEGATED_ADMIN"
    )
    provider.org.list_delegated_administrators.assert_called_once_with(
        ServicePrincipal="member.org.stacksets.cloudformation.amazonaws.com"
    )
    delegate["State"] = "SUSPENDED"
    with pytest.raises(FleetManagerError, match="active StackSets delegated administrator"):
        deploy.plan(args, provider.session)
    provider.s3.put_object.assert_not_called()
    provider.cfn.create_stack_set.assert_not_called()


def test_admin_role_principal_alone_does_not_prove_stacksets_trust(tmp_path):
    provider = Provider()
    provider.org.list_aws_service_access_for_organization.return_value = {
        "EnabledServicePrincipals": [{"ServicePrincipal": "stacksets.cloudformation.amazonaws.com"}]
    }
    with pytest.raises(FleetManagerError, match="trusted access"):
        deploy.plan(args_for(release(tmp_path / "initial")), provider.session)
    provider.s3.put_object.assert_not_called()
    provider.cfn.create_stack_set.assert_not_called()


def test_recheck_pinned_plan_and_organization_before_mutation(tmp_path):
    provider = Provider()
    built = release(tmp_path / "initial")
    plan = deploy.plan(args_for(built), provider.session)
    args = reviewed_args(tmp_path / "create.json", plan, built)
    original = args.plan.read_bytes()
    args.plan.write_bytes(original + b" ")
    prior = provider.session.mock_calls[:]
    with pytest.raises(FleetManagerError, match="digest mismatch"):
        deploy.apply(args, provider.session)
    assert provider.session.mock_calls == prior
    args.plan.write_bytes(original)
    provider.org.list_parents.return_value = {"Parents": [{"Type": "ROOT", "Id": "r-ab12"}]}
    with pytest.raises(FleetManagerError, match="outside"):
        deploy.apply(args, provider.session)
    provider.s3.put_object.assert_not_called()
    provider.cfn.create_stack_set.assert_not_called()


def test_refuses_guarded_feed_and_stateful_template_upgrades(tmp_path):
    provider = Provider()
    old = release(tmp_path / "initial", guarded=True)
    install(tmp_path, provider, old)
    guarded = release(tmp_path / "new", "1.2.4", guarded=True)
    with pytest.raises(FleetManagerError, match="pause and activation barrier"):
        deploy.plan(args_for(guarded, stack_set_arn=SET_ARN), provider.session)
    provider.cfn.update_stack_set.assert_not_called()

    provider = Provider()
    other = tmp_path / "other"
    other.mkdir()
    install(other, provider)
    changed = release(
        other / "new",
        "1.2.4",
        mutate=lambda t: t["Resources"]["Data"]["Properties"].update(TableName="different-data"),
    )
    with pytest.raises(FleetManagerError, match="runtime-only"):
        deploy.plan(args_for(changed, stack_set_arn=SET_ARN), provider.session)
    provider.cfn.update_stack_set.assert_not_called()


def test_upgrade_rechecks_the_shared_recovery_lock_for_a_cross_account_member(tmp_path):
    provider = Provider()
    install(tmp_path, provider)
    build = release(tmp_path / "next", "1.2.4")
    plan = deploy.plan(args_for(build, stack_set_arn=SET_ARN), provider.session)
    member_id = provider.instances[0]["StackId"]
    provider.s3.get_object.assert_called_once_with(
        Bucket=BUCKET,
        ExpectedBucketOwner=ADMIN,
        Key=f"opencdr-recovery/locks/{deploy.sha256(member_id.encode())}.json",
    )
    provider.s3.put_object.reset_mock()
    provider.s3.get_object.side_effect = None
    provider.s3.get_object.return_value = {"Body": io.BytesIO(b'{"active":true}')}
    with pytest.raises(FleetManagerError, match="storage recovery owns this stack"):
        deploy.apply(reviewed_args(tmp_path / "upgrade.json", plan, build), provider.session)
    provider.s3.put_object.assert_not_called()
    provider.cfn.update_stack_set.assert_not_called()


def test_keeps_original_receipt_after_lost_submission_ack(tmp_path):
    provider = Provider()
    built = release(tmp_path / "initial")
    plan = deploy.plan(args_for(built), provider.session)
    args = reviewed_args(tmp_path / "create.json", plan, built)

    def lost_ack(**options):
        provider.submit("CREATE", options)
        raise cf_error("ServiceUnavailable")

    provider.cfn.create_stack_instances.side_effect = lost_ack
    with pytest.raises(FleetManagerError, match="observe this same plan"):
        deploy.apply(args, provider.session)
    observed = deploy.observe(args, provider.session)
    assert observed["state"] == "running" and observed["deployment_verified"] is False
    assert deploy.apply(args, provider.session)["operation_id"] == plan["plan_id"]
    provider.cfn.create_stack_instances.assert_called_once()


@pytest.mark.parametrize("code", ["AccessDenied", "ValidationError", "OperationNotFoundException"])
def test_refuses_factory_same_name_and_unknown_aws_denial(tmp_path, code):
    provider = Provider()
    install(tmp_path, provider)
    built = release(tmp_path / "second", "1.2.4")
    with pytest.raises(FleetManagerError, match="automatic adoption"):
        deploy.plan(args_for(built), provider.session)
    provider.cfn.describe_stack_set.side_effect = cf_error(code)
    with pytest.raises(FleetManagerError, match="could not verify") as failure:
        deploy.plan(args_for(built), provider.session)
    assert "private aws details" not in str(failure.value)

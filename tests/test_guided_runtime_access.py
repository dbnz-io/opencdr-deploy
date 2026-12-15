"""Exercise the actual guided bucket update against synthetic AWS responses."""

import json
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError
from botocore.session import Session
from botocore.validate import validate_parameters
from test_stackset_deploy import (
    ACCOUNT,
    ADMIN,
    REGION,
    Provider,
    _members,
    args_for,
    release,
    reviewed_args,
)

from opencdr_deploy import artifacts
from opencdr_deploy import guided_runtime_access as access
from opencdr_deploy import stackset_deploy as deploy
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.stackset_runtime_access import guided_runtime_policy

BUCKET = f"opencdr-artifacts-{ADMIN}-{REGION}"
STACK = f"opencdr-artifacts-{REGION}"
PREFIX = f"arn:aws:cloudformation:{REGION}:{ADMIN}"
UUID = "3f3a3fbe-c937-4eb3-a87d-e36a0af3f663"
STACK_ID = f"{PREFIX}:stack/{STACK}/{UUID}"
MODEL = Session().get_service_model("cloudformation")


class Storage(Provider):
    def __init__(self):
        super().__init__()
        self.members = _members(self, 2)
        self.template = artifacts.artifact_bucket_template(ADMIN, REGION)
        self.stack = {
            "StackName": STACK,
            "StackId": STACK_ID,
            "StackStatus": "CREATE_COMPLETE",
            "Outputs": [{"OutputKey": "ArtifactBucketName", "OutputValue": BUCKET}],
        }
        self.resource = {
            "StackId": STACK_ID,
            "LogicalResourceId": "ArtifactBucket",
            "ResourceType": "AWS::S3::Bucket",
            "PhysicalResourceId": BUCKET,
        }
        self.cfn.describe_stacks.return_value = {"Stacks": [self.stack]}
        self.cfn.describe_stack_resource.return_value = {"StackResourceDetail": self.resource}
        self.cfn.list_change_sets.return_value = {"Summaries": []}
        self.cfn.get_template.side_effect = self.get_template
        self.cfn.create_change_set.side_effect = self.create_change
        self.cfn.execute_change_set.side_effect = self.execute
        self.s3.get_public_access_block.return_value = {
            "PublicAccessBlockConfiguration": deepcopy(
                self.template["Resources"]["ArtifactBucket"]["Properties"][
                    "PublicAccessBlockConfiguration"
                ]
            )
        }
        self.publish()

    def publish(self):
        policy = deepcopy(access._policy(self.template))
        arn = f"arn:aws:s3:::{BUCKET}"
        rows = policy["Statement"]
        rows[0]["Resource"] = [arn + "/*", arn]
        for row in rows[1:3]:
            row["Resource"] = f"{arn}/opencdr-stacksets/*"
        rows[2]["Action"].reverse()
        for row in rows[3:]:
            if len(row["Principal"]["AWS"]) == 1:
                row["Principal"]["AWS"] = row["Principal"]["AWS"][0]
        self.s3.get_bucket_policy.return_value = {"Policy": json.dumps(policy)}

    def get_template(self, **kw):
        if "ChangeSetName" in kw:
            assert kw["ChangeSetName"] == self.change["ChangeSetId"]
            return {"TemplateBody": self.proposed}
        assert kw == {"StackName": STACK_ID, "TemplateStage": "Original"}
        return {"TemplateBody": json.dumps(self.template)}

    def create_change(self, **kw):
        validate_parameters(kw, MODEL.operation_model("CreateChangeSet").input_shape)
        assert kw["StackName"] == STACK_ID and kw["ChangeSetType"] == "UPDATE"
        self.proposed = json.loads(kw["TemplateBody"])
        name = kw["ChangeSetName"]
        self.change = {
            "StackId": STACK_ID,
            "StackName": STACK,
            "ChangeSetName": name,
            "ChangeSetId": f"{PREFIX}:changeSet/{name}/{UUID}",
            "Status": "CREATE_COMPLETE",
            "ExecutionStatus": "AVAILABLE",
            "Changes": [
                {
                    "Type": "Resource",
                    "ResourceChange": {
                        "LogicalResourceId": "ArtifactBucketPolicy",
                        "Action": "Modify",
                        "Replacement": "False",
                        "ResourceType": "AWS::S3::BucketPolicy",
                    },
                }
            ],
        }
        self.cfn.describe_change_set.return_value = self.change
        self.cfn.list_change_sets.return_value = {"Summaries": [self.change]}
        return {"StackId": STACK_ID, "Id": self.change["ChangeSetId"]}

    def execute(self, **kw):
        validate_parameters(kw, MODEL.operation_model("ExecuteChangeSet").input_shape)
        assert kw["ChangeSetName"] == self.change["ChangeSetId"]
        assert (
            kw["ClientRequestToken"] == self.cfn.create_change_set.call_args.kwargs["ClientToken"]
        )
        self.change["ExecutionStatus"] = "EXECUTE_COMPLETE"
        self.stack.update(StackStatus="UPDATE_COMPLETE", ChangeSetId=kw["ChangeSetName"])
        self.template = self.proposed
        self.publish()
        return {}

    def prepare(self):
        return access.prepare(self.native, "synthetic")

    def ensure(self, intent):
        access.ensure(self.outer, self.args, intent)


@pytest.fixture
def aws(tmp_path, monkeypatch):
    aws = Storage()
    monkeypatch.setattr("boto3.Session", lambda **_: aws.session)
    monkeypatch.setattr(access.bucket.time, "sleep", Mock())
    artifact = release(tmp_path / "core", version="1.3.1")
    aws.org.describe_organization.return_value["Organization"]["MasterAccountId"] = "555555555555"
    aws.org.list_delegated_administrators.return_value = {
        "DelegatedAdministrators": [{"Id": ADMIN, "State": "ACTIVE"}]
    }
    inputs = args_for(
        artifact,
        call_as="delegated-admin",
        management_account_id="555555555555",
        artifact_bucket=BUCKET,
        target_account_id=[ADMIN, *aws.members],
        parallel_create=True,
    )
    aws.native = deploy.plan(inputs, aws.session)
    aws.args = reviewed_args(tmp_path / "core.json", aws.native, artifact)
    aws.outer = SimpleNamespace(plan=tmp_path / "plan.json", review_sha256="a" * 64)
    return aws


def test_delegated_three_accounts_only_add_missing_readers_preserve_prior_grants(aws):
    scope = aws.native["scope"] | {"target_account_id": [ACCOUNT]}
    policy = access._policy(aws.template)
    policy.update(guided_runtime_policy(policy, scope, aws.native["artifact"]))
    aws.publish()
    before = deepcopy(aws.template)
    intent = aws.prepare()
    aws.cfn.create_change_set.assert_not_called()
    assert intent["statement"]["Principal"]["AWS"] == [f"arn:aws:iam::{aws.members[1]}:root"]
    aws.ensure(intent)
    expected = deepcopy(before)
    access._policy(expected)["Statement"].append(intent["statement"])
    assert aws.template == expected
    deploy.check_guided_readers(aws.args)
    aws.ensure(intent)
    assert aws.prepare() is None
    aws.cfn.create_change_set.assert_called_once()
    aws.cfn.execute_change_set.assert_called_once()
    aws.s3.put_bucket_policy.assert_not_called()
    aws.s3.put_object.assert_not_called()
    aws.cfn.create_stack_instances.assert_not_called()


def test_guided_delegated_rollout_from_approval_to_three_results(aws, tmp_path, monkeypatch):
    from test_guided_install import organization
    from test_stackset_managed_roles import ADMIN_ROLE, EXEC_ROLE

    from opencdr_deploy import guided_install as guide
    from opencdr_deploy import guided_wizard as wizard

    scope = aws.native["scope"]
    management = scope["management_account_id"]
    config = organization(tmp_path)
    config["core"].update(
        release_directory=str(aws.args.directory),
        release_sha256=aws.native["artifact"]["manifest_sha256"],
        artifact_bucket=BUCKET,
    )
    config["organization"].update(
        stack_set_name=scope["stack_set_name"],
        call_as="delegated-admin",
        management_account_id=management,
        organizational_unit_ids=scope["organizational_unit_id"],
        target_account_ids=scope["target_account_id"],
    )
    roles = {k: f"arn:aws:iam::{ADMIN}:role/{k}" for k in guide.FLEET_READ_ROLES}
    monkeypatch.setattr(guide, "fleet_verified", lambda *_: roles)
    aws.outer.plan_sha256 = "f" * 64
    wizard.infrastructure_step(aws.outer, config, "prepare Core")
    monkeypatch.setattr(wizard, "ask", lambda *_: "no")
    with pytest.raises(FleetManagerError, match="No approval"):
        wizard.infrastructure_step(aws.outer, config, "apply Core")
    aws.cfn.create_change_set.assert_not_called()
    aws.s3.put_object.assert_not_called()

    def create(**kw):
        assert aws.change["ExecutionStatus"] == "EXECUTE_COMPLETE"
        result = aws.create_set(**kw)
        aws.current["StackSetARN"] = aws.current["StackSetARN"].replace(ADMIN, management)
        aws.current.update(
            AdministrationRoleARN=ADMIN_ROLE.replace(ADMIN, management),
            ExecutionRoleName=EXEC_ROLE,
        )
        return result

    aws.cfn.create_stack_set.side_effect = create
    monkeypatch.setattr(wizard, "ask", lambda *_: "yes")
    result = wizard.infrastructure_step(aws.outer, config, "apply Core")
    op = aws.operations[result["operation_id"]]
    op["Status"] = "SUCCEEDED"
    op["OperationPreferences"].pop("ConcurrencyMode")
    aws.results = [
        {"Account": a, "Region": REGION, "Status": "SUCCEEDED"} for a in scope["target_account_id"]
    ]
    record = guide.read_review(aws.outer, "core", config)
    outcome = deploy.observe(guide.native_args(aws.outer, config, record))
    assert outcome["deployment_verified"] and not outcome["runtime_verified"]
    assert len(outcome["targets"]) == 3
    assert len(record["runtime_access"]["statement"]["Principal"]["AWS"]) == 2
    aws.cfn.create_stack_instances.assert_called_once()
    aws.cfn.execute_change_set.assert_called_once()
    aws.s3.put_bucket_policy.assert_not_called()


def test_owner_only_and_custom_bucket_never_updated(aws):
    aws.native["scope"]["target_account_id"] = [ADMIN]
    assert aws.prepare() is None
    aws.native["scope"].update(target_account_id=[ACCOUNT], artifact_bucket="customer-artifacts")
    with pytest.raises(FleetManagerError, match="original OpenCDR"):
        aws.prepare()
    aws.cfn.describe_stacks.assert_not_called()
    aws.cfn.create_change_set.assert_not_called()


@pytest.mark.parametrize(
    "drift",
    [
        "physical",
        "stack",
        "template",
        "live",
        "protection",
        "review",
        "account",
        "zip",
        "membership",
        "release",
        "competing",
        "role",
        "existing-set",
    ],
)
def test_drift_stops_before_create(aws, drift):
    intent = aws.prepare()
    if drift == "physical":
        aws.resource["PhysicalResourceId"] = "foreign"
    elif drift == "stack":
        aws.stack["StackId"] = STACK_ID[:-1] + "9"
    elif drift == "template":
        aws.template["Metadata"] = {"foreign": True}
    elif drift == "live":
        policy = json.loads(aws.s3.get_bucket_policy.return_value["Policy"])
        policy["Statement"].append({"Effect": "Deny", "Resource": "*"})
        aws.s3.get_bucket_policy.return_value["Policy"] = json.dumps(policy)
    elif drift == "protection":
        aws.s3.get_public_access_block.return_value["PublicAccessBlockConfiguration"] = {}
    elif drift == "review":
        intent["before_sha256"] = "c" * 64
    elif drift == "account":
        intent["statement"]["Principal"]["AWS"][0] = f"arn:aws:iam::{ADMIN}:root"
    elif drift == "zip":
        intent["statement"]["Resource"] += "*"
    elif drift == "membership":
        aws.org.list_parents.return_value = {"Parents": []}
    elif drift == "release":
        (aws.args.directory / "runtime.zip").write_bytes(b"unreviewed")
    elif drift == "competing":
        aws.cfn.list_change_sets.return_value = {"Summaries": [{"Status": "CREATE_PENDING"}]}
    elif drift == "role":
        aws.stack["RoleARN"] = "foreign"
    elif drift == "existing-set":
        aws.cfn.describe_stack_set.side_effect = lambda **_: {"StackSet": {"Status": "ACTIVE"}}
    with pytest.raises(FleetManagerError):
        aws.ensure(intent)
    aws.cfn.create_change_set.assert_not_called()
    aws.cfn.execute_change_set.assert_not_called()


@pytest.mark.parametrize("unexpected", ["replace", "pagination", "modified", "drift", "foreign"])
def test_changing_or_unrelated_review_cannot_execute(aws, unexpected):
    intent = aws.prepare()

    def create(**kw):
        response = aws.create_change(**kw)
        if unexpected == "replace":
            aws.change["Changes"][0]["ResourceChange"]["Replacement"] = "True"
        elif unexpected == "pagination":
            aws.change["NextToken"] = "more"
        elif unexpected == "modified":
            aws.proposed["Description"] = "changed by someone else"
        elif unexpected == "foreign":
            aws.change["ChangeSetId"] += "b"
        else:
            aws.resource["PhysicalResourceId"] = "customer-owned"
        return response

    aws.cfn.create_change_set.side_effect = create
    with pytest.raises(FleetManagerError):
        aws.ensure(intent)
    aws.cfn.execute_change_set.assert_not_called()


@pytest.mark.parametrize("step", ["prepare", "execute"])
def test_lost_acknowledgment_recovers_the_original_change_only(aws, step):
    intent = aws.prepare()

    def interrupted(**kw):
        (aws.create_change if step == "prepare" else aws.execute)(**kw)
        raise KeyboardInterrupt

    method = aws.cfn.create_change_set if step == "prepare" else aws.cfn.execute_change_set
    method.side_effect = interrupted
    with pytest.raises(KeyboardInterrupt):
        aws.ensure(intent)
    if step == "prepare":
        with pytest.raises(FleetManagerError, match="unidentified"):
            aws.ensure(intent)
        aws.cfn.create_change_set.assert_called_once()
        aws.cfn.execute_change_set.assert_not_called()
        return
    aws.stack.pop("ChangeSetId", None)
    aws.ensure(intent)
    aws.cfn.create_change_set.assert_called_once()
    aws.cfn.execute_change_set.assert_called_once()


@pytest.mark.parametrize("drift", ["arn", "sibling", "original", "failure"])
def test_resume_binds_review_arn_and_checks_other_changes(aws, drift):
    intent = aws.prepare()
    aws.cfn.describe_change_set.side_effect = KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        aws.ensure(intent)
    aws.cfn.describe_change_set.side_effect = None
    if drift == "arn":
        aws.change["ChangeSetId"] = aws.change["ChangeSetId"][:-1] + "a"
    elif drift == "sibling":
        aws.cfn.list_change_sets.side_effect = [
            {"Summaries": [aws.change], "NextToken": "next"},
            {"Summaries": [{"Status": "CREATE_IN_PROGRESS", "ChangeSetId": "other"}]},
        ]
    elif drift == "original":

        def get_template(**kw):
            if "ChangeSetName" in kw and kw.get("TemplateStage") == "Original":
                return {"TemplateBody": {"Transform": "unexpected"}}
            return aws.get_template(**kw)

        aws.cfn.get_template.side_effect = get_template
    else:
        aws.change["Status"] = "FAILED"
    with pytest.raises(FleetManagerError) as exc:
        aws.ensure(intent)
    if drift == "failure":
        assert "stopped (FAILED)" in str(exc.value)
    aws.cfn.create_change_set.assert_called_once()
    aws.cfn.execute_change_set.assert_not_called()


def test_rollback_stops_with_actionable_guidance(aws):
    intent = aws.prepare()

    def rollback(**kw):
        aws.stack["StackStatus"] = "UPDATE_ROLLBACK_COMPLETE"

    aws.cfn.execute_change_set.side_effect = rollback
    for _ in range(2):
        with pytest.raises(FleetManagerError, match="stopped .*UPDATE_ROLLBACK_COMPLETE"):
            aws.ensure(intent)
    aws.cfn.execute_change_set.assert_called_once()


def test_old_complete_stack_is_not_an_acknowledgment(aws):
    intent = aws.prepare()
    aws.stack["StackStatus"] = "UPDATE_COMPLETE"
    aws.cfn.execute_change_set.side_effect = lambda **_: {}
    with pytest.raises(FleetManagerError, match="unconfirmed"):
        aws.ensure(intent)
    with pytest.raises(FleetManagerError, match="unconfirmed"):
        aws.ensure(intent)
    aws.cfn.execute_change_set.assert_called_once()
    aws.execute(**aws.cfn.execute_change_set.call_args.kwargs)
    aws.ensure(intent)


def test_refused_execute_explains_permission_and_can_retry(aws):
    intent = aws.prepare()
    aws.cfn.execute_change_set.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "sensitive"}}, "ExecuteChangeSet"
    )
    with pytest.raises(FleetManagerError, match="ExecuteChangeSet") as exc:
        aws.ensure(intent)
    assert "sensitive" not in str(exc.value)
    aws.cfn.execute_change_set.side_effect = aws.execute
    aws.ensure(intent)
    aws.cfn.create_change_set.assert_called_once()

import json
import time
from copy import deepcopy
from hashlib import sha256
from types import SimpleNamespace

import pytest
from botocore.exceptions import ClientError

from opencdr_deploy import artifacts, guided_bucket_setup, guided_wizard
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.wizard_draft import Draft

PROFILE = "fixture-deployer"
ACCOUNT = "111111111111"
REGION = "us-east-2"
BUCKET = f"opencdr-artifacts-{ACCOUNT}-{REGION}"
STACK = f"opencdr-artifacts-{REGION}"
ARN_PREFIX = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}"
STACK_ID = f"{ARN_PREFIX}:stack/{STACK}/11111111-1111-1111-1111-111111111111"
DRAFT_KEY = "artifact-bucket-fixture"


def aws_error(operation, code, message):
    return ClientError({"Error": {"Code": code, "Message": message}}, operation)


class FixtureCloudFormation:
    def __init__(self):
        self.create_calls = []
        self.execute_calls = []
        self.template = None
        self.change_name = None
        self.state = None
        self.interrupt_after_execute = False
        self.reads_after_execute = 0

    @property
    def change_arn(self):
        return f"{ARN_PREFIX}:changeSet/{self.change_name}/22222222-2222-2222-2222-222222222222"

    def describe_stacks(self, *, StackName):
        assert StackName in (STACK, STACK_ID)
        if self.state is None:
            raise aws_error(
                "DescribeStacks", "ValidationError", f"Stack with id {STACK} does not exist"
            )
        result = {"StackName": STACK, "StackId": STACK_ID, "StackStatus": self.state}
        if self.state == "CREATE_COMPLETE":
            result["Outputs"] = [{"OutputKey": "ArtifactBucketName", "OutputValue": BUCKET}]
        elif self.state == "CREATE_IN_PROGRESS":
            self.reads_after_execute += 1
            if self.reads_after_execute >= 2:
                self.state = "CREATE_COMPLETE"
        return {"Stacks": [result]}

    def create_change_set(self, **kwargs):
        assert self.state is None, "The original change set must be observed instead of replaced"
        assert kwargs["StackName"] == STACK
        assert kwargs["ChangeSetType"] == "CREATE"
        self.create_calls.append(kwargs)
        self.template = json.loads(kwargs["TemplateBody"])
        self.change_name = kwargs["ChangeSetName"]
        self.state = "REVIEW_IN_PROGRESS"
        return {"Id": self.change_arn, "StackId": STACK_ID}

    def describe_change_set(self, *, ChangeSetName, StackName=None):
        assert StackName in (None, STACK, STACK_ID)
        if not self.change_name or ChangeSetName not in (self.change_name, self.change_arn):
            raise aws_error("DescribeChangeSet", "ChangeSetNotFound", "Change set does not exist")
        return {
            "ChangeSetId": self.change_arn,
            "ChangeSetName": self.change_name,
            "StackId": STACK_ID,
            "StackName": STACK,
            "Status": "CREATE_COMPLETE",
            "ExecutionStatus": {
                "REVIEW_IN_PROGRESS": "AVAILABLE",
                "CREATE_IN_PROGRESS": "EXECUTE_IN_PROGRESS",
                "CREATE_COMPLETE": "EXECUTE_COMPLETE",
            }[self.state],
            "Changes": [
                {
                    "Type": "Resource",
                    "ResourceChange": {
                        "Action": "Add",
                        "LogicalResourceId": logical_id,
                        "ResourceType": self.template["Resources"][logical_id]["Type"],
                    },
                }
                for logical_id in ("ArtifactBucket", "ArtifactBucketPolicy")
            ],
        }

    def list_change_sets(self, *, StackName):
        assert StackName in (STACK, STACK_ID)
        if not self.change_name:
            return {"Summaries": []}
        return {"Summaries": [self.describe_change_set(ChangeSetName=self.change_arn)]}

    def get_template(self, *, ChangeSetName=None, StackName=None, TemplateStage=None):
        assert ChangeSetName in (None, self.change_arn)
        assert StackName in (None, STACK, STACK_ID)
        assert TemplateStage in (None, "Original")
        return {"TemplateBody": deepcopy(self.template)}

    def execute_change_set(self, **kwargs):
        assert self.state == "REVIEW_IN_PROGRESS", "ExecuteChangeSet must not be replayed"
        assert kwargs["ChangeSetName"] == self.change_arn
        self.execute_calls.append(kwargs)
        self.state = "CREATE_IN_PROGRESS"
        if self.interrupt_after_execute:
            raise KeyboardInterrupt
        return {}


@pytest.fixture
def aws(monkeypatch):
    cfn = FixtureCloudFormation()

    def head_bucket(*, Bucket, ExpectedBucketOwner):
        assert (Bucket, ExpectedBucketOwner) == (BUCKET, ACCOUNT)
        if cfn.state != "CREATE_COMPLETE":
            raise aws_error("HeadBucket", "404", "Not Found")
        return {"BucketRegion": REGION}

    services = {
        "cloudformation": cfn,
        "s3": SimpleNamespace(head_bucket=head_bucket),
        "sts": SimpleNamespace(
            get_caller_identity=lambda: {
                "Account": ACCOUNT,
                "Arn": f"arn:aws:iam::{ACCOUNT}:role/test-deployer",
            }
        ),
    }
    session = SimpleNamespace(region_name=REGION, client=lambda service, **_: services[service])

    def own_session(target):
        assert target["account_id"] == ACCOUNT
        assert target["profile"] == PROFILE
        assert target["region"] == REGION
        return session

    monkeypatch.setattr(guided_bucket_setup.guide, "own_session", own_session)
    monkeypatch.setattr(time, "sleep", lambda _: None)
    return cfn


def run_bucket_setup(registry):
    with Draft.open(registry) as draft, guided_wizard.recording(draft):
        return guided_bucket_setup.run(
            PROFILE, ACCOUNT, REGION, stackset=False, draft=draft, key=DRAFT_KEY
        )


def test_inline_bucket_setup_reviews_and_applies_before_continuing(
    tmp_path, monkeypatch, capsys, aws
):
    approvals = []

    def approve(label, default=None):
        approvals.append((label, default, len(aws.create_calls), len(aws.execute_calls)))
        return "yes"

    monkeypatch.setattr(guided_wizard, "ask", approve)
    assert run_bucket_setup(tmp_path / "registry.json") == BUCKET

    assert [(created, executed) for _, _, created, executed in approvals] == [(0, 0), (1, 0)]
    assert len(aws.create_calls) == len(aws.execute_calls) == 1
    assert aws.change_name == f"opencdr-bootstrap-{aws.create_calls[0]['ClientToken']}"
    assert aws.execute_calls[0]["ChangeSetName"] == aws.change_arn
    assert aws.execute_calls[0]["ClientRequestToken"]
    assert aws.state == "CREATE_COMPLETE"
    output = capsys.readouterr().out
    for expected in (BUCKET, ACCOUNT, REGION, "AWS::S3::Bucket", "CREATE_COMPLETE"):
        assert expected in output
    assert '"change_set_arn":' not in output
    assert "another terminal" not in output


def test_back_from_bucket_apply_preserves_the_original_review(tmp_path, monkeypatch, aws):
    registry = tmp_path / "registry.json"
    key = sha256(f"artifact-bucket/{ACCOUNT}/{REGION}".encode()).hexdigest()
    session = guided_bucket_setup.guide.own_session(
        {"profile": PROFILE, "account_id": ACCOUNT, "region": REGION}
    )
    answers = iter(["", "yes", "yse", "/back", "/exit"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))

    with Draft.open(registry) as draft, guided_wizard.recording(draft):
        with pytest.raises(EOFError):
            guided_wizard._artifact_bucket_input(PROFILE, session, ACCOUNT, REGION, stackset=False)
        assert key in draft.answers
    assert len(aws.create_calls) == 1
    assert aws.execute_calls == []
    original = aws.change_arn
    answers = iter(["", "yes"])
    with Draft.open(registry) as draft, guided_wizard.recording(draft):
        assert (
            guided_wizard._artifact_bucket_input(PROFILE, session, ACCOUNT, REGION, stackset=False)
            == BUCKET
        )
    assert len(aws.create_calls) == 1
    assert len(aws.execute_calls) == 1
    assert aws.execute_calls[0]["ChangeSetName"] == original


def test_inline_bucket_setup_resumes_original_change_set_after_interrupt(
    tmp_path, monkeypatch, aws
):
    registry = tmp_path / "registry.json"
    monkeypatch.setattr(guided_wizard, "ask", lambda *args, **kwargs: "yes")
    aws.interrupt_after_execute = True

    with pytest.raises(KeyboardInterrupt):
        run_bucket_setup(registry)
    assert aws.state == "CREATE_IN_PROGRESS"
    assert len(aws.create_calls) == len(aws.execute_calls) == 1

    def reject_unexpected_approval(*args, **kwargs):
        pytest.fail("Resuming an in-flight operation must not request a new write")

    monkeypatch.setattr(guided_wizard, "ask", reject_unexpected_approval)
    assert run_bucket_setup(registry) == BUCKET
    assert aws.state == "CREATE_COMPLETE"
    assert len(aws.create_calls) == len(aws.execute_calls) == 1


def test_inline_bucket_setup_does_not_create_before_approval(tmp_path, monkeypatch, aws):
    monkeypatch.setattr(guided_wizard, "ask", lambda *args, **kwargs: "no")

    assert run_bucket_setup(tmp_path / "registry.json") is None
    assert aws.create_calls == []
    assert aws.execute_calls == []


def test_inline_bucket_setup_reviews_existing_manual_change_set(tmp_path, monkeypatch, aws):
    aws.template = artifacts.artifact_bucket_template(ACCOUNT, REGION)
    aws.change_name = "opencdr-bootstrap-" + "0" * 32
    aws.state = "REVIEW_IN_PROGRESS"
    approvals = []

    def approve(label, default=None):
        approvals.append((label, default))
        assert aws.create_calls == []
        assert aws.execute_calls == []
        return "yes"

    monkeypatch.setattr(guided_wizard, "ask", approve)
    assert run_bucket_setup(tmp_path / "registry.json") == BUCKET

    assert len(approvals) == 1
    assert aws.create_calls == []
    assert len(aws.execute_calls) == 1
    assert aws.execute_calls[0]["ChangeSetName"] == aws.change_arn


def test_declining_apply_leaves_only_the_review_and_resumes_without_preparing_again(
    tmp_path, monkeypatch, aws
):
    registry = tmp_path / "registry.json"
    answers = iter(("yes", "no"))
    monkeypatch.setattr(guided_wizard, "ask", lambda *args, **kwargs: next(answers))

    assert run_bucket_setup(registry) is None
    assert len(aws.create_calls) == 1
    assert aws.execute_calls == []
    assert aws.state == "REVIEW_IN_PROGRESS"

    answers = iter(("yes",))
    assert run_bucket_setup(registry) == BUCKET
    assert len(aws.create_calls) == len(aws.execute_calls) == 1


def test_existing_change_set_with_a_different_template_is_never_applied(tmp_path, monkeypatch, aws):
    aws.template = artifacts.artifact_bucket_template(ACCOUNT, REGION)
    properties = aws.template["Resources"]["ArtifactBucket"]["Properties"]
    properties["PublicAccessBlockConfiguration"]["BlockPublicPolicy"] = False
    aws.change_name = "opencdr-bootstrap-" + "0" * 32
    aws.state = "REVIEW_IN_PROGRESS"

    def reject_prompt(*args, **kwargs):
        pytest.fail("An unexpected template must not be offered for approval")

    monkeypatch.setattr(guided_wizard, "ask", reject_prompt)
    with pytest.raises(FleetManagerError, match="change set differs from the expected"):
        run_bucket_setup(tmp_path / "registry.json")
    assert aws.create_calls == aws.execute_calls == []

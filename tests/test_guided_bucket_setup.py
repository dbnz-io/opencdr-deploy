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
    monkeypatch.setattr(
        guided_wizard,
        "storage_setup_authorized",
        lambda profile, account: (profile, account) == (PROFILE, ACCOUNT),
    )

    cfn.reviews = []

    def approve(question, action, **kwargs):
        cfn.reviews.append((question, action))
        return True

    monkeypatch.setattr(guided_wizard, "decide", approve)

    def no_prompt(*args, **kwargs):
        pytest.fail("Deployment storage must not ask an extra question")

    monkeypatch.setattr(guided_wizard, "ask", no_prompt)
    monkeypatch.setattr(guided_wizard, "choose", no_prompt)
    return cfn


def run_bucket_setup(registry):
    with Draft.open(registry) as draft, guided_wizard.recording(draft):
        return guided_bucket_setup.run(
            PROFILE, ACCOUNT, REGION, stackset=False, draft=draft, key=DRAFT_KEY
        )


@pytest.mark.parametrize("resume", [False, True])
def test_missing_stack_bracket_message_in_new_region(tmp_path, monkeypatch, aws, resume):
    registry = tmp_path / "registry.json"
    describe = aws.describe_change_set
    looked_up = []

    def read(**kwargs):
        if aws.state is None:
            looked_up.append(kwargs["ChangeSetName"])
            raise aws_error(
                "DescribeChangeSet", "ValidationError", f"Stack [{STACK}] does not exist"
            )
        return describe(**kwargs)

    monkeypatch.setattr(aws, "describe_change_set", read)
    if resume:
        # The old installer saved the request before DescribeChangeSet failed.
        def interrupted(**kwargs):
            looked_up.append(kwargs["ChangeSetName"])
            raise KeyboardInterrupt

        monkeypatch.setattr(aws, "describe_change_set", interrupted)
        with pytest.raises(KeyboardInterrupt):
            run_bucket_setup(registry)
        monkeypatch.setattr(aws, "describe_change_set", read)
        assert aws.create_calls == aws.execute_calls == []

    assert run_bucket_setup(registry) == BUCKET
    assert len(aws.create_calls) == 1
    assert looked_up == [aws.change_name] * (2 if resume else 1)
    assert aws.change_name == f"opencdr-bootstrap-{aws.create_calls[0]['ClientToken']}"
    assert len(aws.execute_calls) == 1


@pytest.mark.parametrize(
    "message",
    [
        "Stack [different-stack] does not exist",
        f"Stack [{STACK}] does not exist; unexpected detail",
        "Unrelated validation failure",
    ],
)
def test_unrelated_validation_error_never_creates_a_bucket_review(
    tmp_path, monkeypatch, aws, message
):
    def fail(**kwargs):
        raise aws_error("DescribeChangeSet", "ValidationError", message)

    monkeypatch.setattr(aws, "describe_change_set", fail)
    with pytest.raises(FleetManagerError, match="could not verify the bucket change set") as error:
        run_bucket_setup(tmp_path / "registry.json")
    assert message not in str(error.value)
    assert aws.create_calls == aws.execute_calls == []


def interrupt_before_apply(monkeypatch, operation):
    def stop(*args, **kwargs):
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(guided_bucket_setup, "_apply", stop)
        with pytest.raises(KeyboardInterrupt):
            operation()


def test_missing_bound_review_never_starts_another_request(tmp_path, monkeypatch, aws):
    registry = tmp_path / "registry.json"
    interrupt_before_apply(monkeypatch, lambda: run_bucket_setup(registry))
    assert len(aws.create_calls) == 1 and aws.execute_calls == []

    def missing(**kwargs):
        assert kwargs["ChangeSetName"] == aws.change_arn
        raise aws_error("DescribeChangeSet", "ValidationError", f"Stack [{STACK}] does not exist")

    monkeypatch.setattr(aws, "describe_change_set", missing)
    assert run_bucket_setup(registry) is None
    assert len(aws.create_calls) == 1 and aws.execute_calls == []


def bucket_input():
    session = guided_bucket_setup.guide.own_session(
        {"profile": PROFILE, "account_id": ACCOUNT, "region": REGION}
    )
    return guided_wizard._artifact_bucket_input(PROFILE, session, ACCOUNT, REGION, stackset=False)


def test_inline_bucket_setup_reviews_once_then_reuses_without_prompts(tmp_path, capsys, aws):
    with Draft.open(tmp_path / "registry.json") as draft, guided_wizard.recording(draft):
        assert bucket_input() == BUCKET
        assert draft.answers == {f"deployment-storage/{ACCOUNT}/{REGION}": "verified"}
        assert bucket_input() == BUCKET
        assert len(aws.reviews) == 1

    assert len(aws.create_calls) == len(aws.execute_calls) == 1
    assert aws.change_name == f"opencdr-bootstrap-{aws.create_calls[0]['ClientToken']}"
    assert aws.execute_calls[0]["ChangeSetName"] == aws.change_arn
    assert aws.execute_calls[0]["ClientRequestToken"]
    assert aws.state == "CREATE_COMPLETE"
    output = capsys.readouterr().out
    for expected in (BUCKET, ACCOUNT, REGION, "charges", "CREATE_COMPLETE"):
        assert expected in output
    assert '"change_set_arn":' not in output
    assert "another terminal" not in output


def test_inline_bucket_setup_recovers_stale_name_without_restarting_scope(
    tmp_path, monkeypatch, aws
):
    session = guided_bucket_setup.guide.own_session(
        {"profile": PROFILE, "account_id": ACCOUNT, "region": REGION}
    )
    s3 = session.client("s3")
    head = s3.head_bucket

    def reject_old(**kwargs):
        if kwargs["Bucket"] == "tes":
            raise aws_error("HeadBucket", "403", "AccessDenied")
        return head(**kwargs)

    monkeypatch.setattr(s3, "head_bucket", reject_old)
    with Draft.open(tmp_path / "registry.json") as draft, guided_wizard.recording(draft):
        choice = guided_wizard.artifact_bucket_choice(ACCOUNT, REGION)
        guided_wizard.save_answer(choice, "tes")
        guided_wizard.save_answer("Core Region", REGION)
        assert bucket_input() == BUCKET
        assert guided_wizard.saved_answer(choice) is None
        assert guided_wizard.saved_answer("Core Region") == REGION
    assert len(aws.create_calls) == len(aws.execute_calls) == 1


def test_interruption_before_apply_preserves_the_original_review(tmp_path, monkeypatch, aws):
    registry = tmp_path / "registry.json"
    key = sha256(f"artifact-bucket/{ACCOUNT}/{REGION}".encode()).hexdigest()
    with Draft.open(registry) as draft, guided_wizard.recording(draft):
        interrupt_before_apply(monkeypatch, bucket_input)
        assert key in draft.answers
    assert len(aws.create_calls) == 1
    assert aws.execute_calls == []
    original = aws.change_arn
    with Draft.open(registry) as draft, guided_wizard.recording(draft):
        assert bucket_input() == BUCKET
        assert key not in draft.answers
    assert len(aws.create_calls) == 1
    assert len(aws.execute_calls) == 1
    assert aws.execute_calls[0]["ChangeSetName"] == original


@pytest.mark.parametrize("stale", [False, True])
def test_inline_bucket_setup_resumes_original_change_set_after_interrupt(tmp_path, aws, stale):
    registry = tmp_path / "registry.json"
    aws.interrupt_after_execute = True
    with pytest.raises(KeyboardInterrupt):
        run_bucket_setup(registry)
    assert aws.state == "CREATE_IN_PROGRESS"
    assert len(aws.create_calls) == len(aws.execute_calls) == 1
    if stale:
        aws.state = "REVIEW_IN_PROGRESS"
        assert run_bucket_setup(registry) is None
        aws.state = "CREATE_IN_PROGRESS"
    assert run_bucket_setup(registry) == BUCKET
    assert aws.state == "CREATE_COMPLETE"
    assert len(aws.create_calls) == len(aws.execute_calls) == 1


def test_inline_bucket_setup_requires_install_authority(tmp_path, monkeypatch, aws):
    monkeypatch.setattr(guided_wizard, "storage_setup_authorized", lambda *_: False)
    with pytest.raises(FleetManagerError):
        run_bucket_setup(tmp_path / "registry.json")
    assert aws.create_calls == aws.execute_calls == []


@pytest.mark.parametrize("response", ["403", "Timeout", "wrong-region"])
def test_unverifiable_default_owner_or_region_cannot_authorize_creation(
    tmp_path, monkeypatch, aws, response
):
    session = guided_bucket_setup.guide.own_session(
        {"profile": PROFILE, "account_id": ACCOUNT, "region": REGION}
    )

    def check(**kwargs):
        if response == "wrong-region":
            return {"BucketRegion": "us-west-1"}
        raise aws_error("HeadBucket", response, "sensitive error")

    monkeypatch.setattr(session.client("s3"), "head_bucket", check)
    with Draft.open(tmp_path / "registry.json") as draft, guided_wizard.recording(draft):
        with pytest.raises(FleetManagerError, match="s3:ListBucket") as failure:
            bucket_input()
        assert "sensitive error" not in str(failure.value)
    assert aws.create_calls == aws.execute_calls == []


@pytest.mark.parametrize("key", ["RoleARN", "NotificationARNs", "Tags"])
def test_existing_change_set_with_unapproved_settings_is_never_applied(
    tmp_path, monkeypatch, aws, key
):
    aws.template = artifacts.artifact_bucket_template(ACCOUNT, REGION)
    aws.change_name = "opencdr-bootstrap-" + "0" * 32
    aws.state = "REVIEW_IN_PROGRESS"
    describe = aws.describe_change_set
    monkeypatch.setattr(aws, "describe_change_set", lambda **kw: {**describe(**kw), key: "other"})
    with pytest.raises(FleetManagerError, match="change set differs from the expected"):
        run_bucket_setup(tmp_path / "registry.json")
    assert aws.create_calls == aws.execute_calls == []


def test_unresolved_setup_reports_operation_without_blind_retry(tmp_path, monkeypatch, aws):
    attempts = []

    def failed(**kwargs):
        attempts.append(kwargs["ClientToken"])
        raise aws_error("CreateChangeSet", "ValidationError", "sensitive detail")

    monkeypatch.setattr(aws, "create_change_set", failed)
    with Draft.open(tmp_path / "registry.json") as draft, guided_wizard.recording(draft):
        with pytest.raises(FleetManagerError, match="CreateChangeSet") as failure:
            bucket_input()
        assert "sensitive detail" not in str(failure.value)
        assert draft.answers
    assert len(attempts) == 1
    assert aws.execute_calls == []


def test_denied_execution_preserves_original_review_for_authorized_resume(
    tmp_path, monkeypatch, aws
):
    attempts = []

    def denied(**kwargs):
        attempts.append(kwargs)
        raise aws_error("ExecuteChangeSet", "AccessDenied", "sensitive detail")

    registry = tmp_path / "registry.json"
    with (
        Draft.open(registry) as draft,
        guided_wizard.recording(draft),
        monkeypatch.context() as patch,
    ):
        patch.setattr(aws, "execute_change_set", denied)
        with pytest.raises(FleetManagerError, match="cloudformation:ExecuteChangeSet") as failure:
            bucket_input()
        for expected in (PROFILE, ACCOUNT, REGION):
            assert expected in str(failure.value)
        assert "sensitive detail" not in str(failure.value)
        assert len(attempts) == 1 and not aws.execute_calls

    with Draft.open(registry) as draft, guided_wizard.recording(draft):
        assert bucket_input() == BUCKET
    assert len(aws.create_calls) == 1
    assert attempts == aws.execute_calls


def test_inline_bucket_setup_verifies_and_adopts_exact_existing_change_set(tmp_path, aws):
    aws.template = artifacts.artifact_bucket_template(ACCOUNT, REGION)
    aws.change_name = "opencdr-bootstrap-" + "0" * 32
    aws.state = "REVIEW_IN_PROGRESS"
    assert run_bucket_setup(tmp_path / "registry.json") == BUCKET
    assert aws.create_calls == []
    assert len(aws.execute_calls) == 1
    assert aws.execute_calls[0]["ChangeSetName"] == aws.change_arn


def test_existing_change_set_with_a_different_template_is_never_applied(tmp_path, aws):
    aws.template = artifacts.artifact_bucket_template(ACCOUNT, REGION)
    properties = aws.template["Resources"]["ArtifactBucket"]["Properties"]
    properties["PublicAccessBlockConfiguration"]["BlockPublicPolicy"] = False
    aws.change_name = "opencdr-bootstrap-" + "0" * 32
    aws.state = "REVIEW_IN_PROGRESS"
    with pytest.raises(FleetManagerError, match="change set differs from the expected"):
        run_bucket_setup(tmp_path / "registry.json")
    assert aws.create_calls == aws.execute_calls == []


def test_storage_pause_before_first_write_and_receipt(tmp_path, monkeypatch, aws, capsys):
    registry = tmp_path / "registry.json"
    with Draft.open(registry) as draft, guided_wizard.recording(draft):
        with monkeypatch.context() as patch:
            patch.setattr(guided_wizard, "decide", lambda *_: False)
            with pytest.raises(EOFError):
                bucket_input()
        assert not aws.create_calls and not aws.execute_calls
        assert f"deployment-storage/{ACCOUNT}/{REGION}" not in draft.answers
        assert BUCKET in capsys.readouterr().out
        aws.interrupt_after_execute = True
        with pytest.raises(KeyboardInterrupt):
            bucket_input()
    with Draft.open(registry) as draft, guided_wizard.recording(draft):
        guided_wizard.paused_setup(draft, "ocdr install core")
        out = " ".join(capsys.readouterr().out.split())
        assert f"Change unconfirmed · {BUCKET}" in out
        assert "ocdr install core" in out and "charges" in out
        assert bucket_input() == BUCKET
        guided_wizard.paused_setup(draft, "ocdr install core")
        assert "Access verified during setup" in capsys.readouterr().out
        assert len(aws.reviews) == len(aws.execute_calls) == 1


def test_shared_storage_approval_expires_and_cannot_expand(tmp_path, aws, capsys):
    def target(region):
        return SimpleNamespace(
            profile=PROFILE,
            account_id=ACCOUNT,
            region=region,
            bucket=f"opencdr-artifacts-{ACCOUNT}-{region}",
        )

    with Draft.open(tmp_path / "registry.json") as draft, guided_wizard.recording(draft):
        with guided_wizard.storage_regions(PROFILE, ACCOUNT, [REGION, "us-west-1"]):
            guided_wizard.review_storage(target(REGION), upgrade=False)
            guided_wizard.review_storage(target("us-west-1"), upgrade=False)
            assert len(aws.reviews) == 1
            assert target("us-west-1").bucket in capsys.readouterr().out
            with pytest.raises(FleetManagerError):
                guided_wizard.review_storage(target("eu-west-1"), upgrade=False)
            guided_wizard.review_storage(target(REGION), upgrade=True)
            assert len(aws.reviews) == 2
        guided_wizard.review_storage(target(REGION), upgrade=False)
        assert len(aws.reviews) == 3

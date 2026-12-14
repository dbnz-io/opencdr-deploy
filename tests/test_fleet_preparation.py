from argparse import Namespace
from unittest.mock import Mock, call

import pytest
from botocore.exceptions import ClientError

from opencdr_deploy import fleet_preparation as preparation
from opencdr_deploy import guided_install as guide

ACCOUNT = "111111111111"
REGION = "us-east-2"
STACK = "opencdr-fleet-manager-prod"
STACK_ID = (
    f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/{STACK}/00000000-1111-2222-3333-444444444444"
)


@pytest.fixture
def request_state(tmp_path, monkeypatch):
    config = guide.validate_config(
        {
            "mode": "fleet",
            "fleet": {
                "profile": "fleet",
                "account_id": ACCOUNT,
                "region": REGION,
                "stage": "prod",
                "release_directory": str(tmp_path / "release"),
                "release_sha256": "a" * 64,
                "artifact_bucket": "reviewed-artifact-bucket",
                "principal_arns": [],
            },
        },
        tmp_path,
    )
    plan = guide.private_write(
        tmp_path / "plan.json", {"schema": guide.PLAN_SCHEMA, "config": config}
    )
    args = Namespace(plan=plan, plan_sha256=guide.artifacts.sha256(plan.read_bytes()))
    change_name = guide.review_name(args.plan_sha256, "fleet")
    change_id = (
        f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:changeSet/{change_name}/"
        "11111111-2222-3333-4444-555555555555"
    )
    claim = guide.private_write(
        guide.companion(plan, "fleet", "prepare-started.json"),
        {
            "plan_sha256": args.plan_sha256,
            "part": "fleet",
            "stack": STACK,
            "change_set_name": change_name,
        },
    )
    cfn = Mock(spec_set=["describe_change_set", "describe_events"])
    cfn.describe_change_set.return_value = {
        "ChangeSetId": change_id,
        "ChangeSetName": change_name,
        "StackId": STACK_ID,
        "StackName": STACK,
        "Status": "FAILED",
        "ExecutionStatus": "UNAVAILABLE",
        "StatusReason": "private provider diagnostic",
    }
    cfn.describe_events.return_value = {"OperationEvents": []}
    sts = Mock(spec_set=["get_caller_identity"])
    sts.get_caller_identity.return_value = {"Account": ACCOUNT}
    session = Mock(spec_set=["client"])
    session.client.side_effect = lambda service, **_: {"cloudformation": cfn, "sts": sts}[service]
    session_factory = Mock(return_value=session)
    monkeypatch.setattr(guide.boto3, "Session", session_factory)
    return Namespace(
        args=args,
        config=config,
        claim=claim,
        cfn=cfn,
        sts=sts,
        session_factory=session_factory,
        change_name=change_name,
        change_id=change_id,
    )


def inspect(request_state):
    return preparation.inspect(request_state.args, request_state.config, request_state.claim)


def conflict(logical_id, **override):
    return {
        "StackId": STACK_ID,
        "OperationType": "CREATE_CHANGESET",
        "EventType": "VALIDATION_ERROR",
        "ValidationStatus": "FAILED",
        "ValidationName": "NAME_CONFLICT_VALIDATION",
        "ResourceType": "AWS::DynamoDB::Table",
        "LogicalResourceId": logical_id,
        "PhysicalResourceId": "private-table-name",
        "ValidationStatusReason": "private validation diagnostic",
        **override,
    }


def test_failed_preparation_with_exact_scoped_table_collisions_is_read_only(request_state):
    state = request_state
    plan_before = state.args.plan.read_bytes()
    claim_before = state.claim.read_bytes()
    state.cfn.describe_events.side_effect = [
        {
            "NextToken": "next-page",
            "OperationEvents": [
                conflict("RegistryTable"),
                conflict("LogBucket", ResourceType="AWS::S3::Bucket"),
                conflict("OtherStack", StackId=f"{STACK_ID}-unrelated"),
                conflict("WrongOperation", OperationType="UPDATE_STACK"),
                conflict("WrongEvent", EventType="STACK_EVENT"),
                conflict("OtherValidation", ValidationName="OTHER_VALIDATION"),
                conflict("Warning", ValidationStatus="WARN"),
                conflict("Unprintable\nId"),
            ],
        },
        {"OperationEvents": [conflict("DetectionTable"), conflict("RegistryTable")]},
    ]

    assert inspect(state) == {
        "state": "preparation-failed",
        "deployment_verified": False,
        "conflicting_tables": ["DetectionTable", "RegistryTable"],
    }
    state.session_factory.assert_called_once_with(profile_name="fleet", region_name=REGION)
    state.sts.get_caller_identity.assert_called_once_with()
    assert state.cfn.mock_calls == [
        call.describe_change_set(StackName=STACK, ChangeSetName=state.change_name),
        call.describe_events(ChangeSetName=state.change_id, Filters={"FailedEvents": True}),
        call.describe_events(
            ChangeSetName=state.change_id, Filters={"FailedEvents": True}, NextToken="next-page"
        ),
    ]
    assert state.args.plan.read_bytes() == plan_before
    assert state.claim.read_bytes() == claim_before
    assert sorted(state.args.plan.parent.iterdir()) == sorted([state.args.plan, state.claim])


@pytest.mark.parametrize(
    ("change_status", "execution_status", "expected"),
    [
        ("CREATE_PENDING", "UNAVAILABLE", "preparation-pending"),
        ("CREATE_IN_PROGRESS", "UNAVAILABLE", "preparation-pending"),
        ("CREATE_COMPLETE", "AVAILABLE", "preparation-review-missing"),
        ("CREATE_COMPLETE", "EXECUTE_IN_PROGRESS", "preparation-unconfirmed"),
        ("CREATE_COMPLETE", "EXECUTE_COMPLETE", "preparation-unconfirmed"),
        ("FAILED", "AVAILABLE", "preparation-unconfirmed"),
        ("DELETE_COMPLETE", "UNAVAILABLE", "preparation-unconfirmed"),
    ],
)
def test_change_set_state_never_authorizes_deployment(
    request_state, change_status, execution_status, expected
):
    state = request_state
    state.cfn.describe_change_set.return_value.update(
        Status=change_status, ExecutionStatus=execution_status
    )
    result = inspect(state)
    assert result["state"] == expected
    assert result["deployment_verified"] is False
    assert not guide.companion(state.args.plan, "fleet", "review.json").exists()
    state.cfn.describe_events.assert_not_called()


@pytest.mark.parametrize("field", ["StackName", "StackId", "ChangeSetName", "ChangeSetId"])
def test_mismatched_cloud_identity_is_not_confirmed(request_state, field):
    state = request_state
    state.cfn.describe_change_set.return_value[field] += "-different"
    assert inspect(state) == {
        "state": "preparation-unconfirmed",
        "deployment_verified": False,
        "reason": "change-set-identity-unverified",
    }
    state.cfn.describe_events.assert_not_called()


@pytest.mark.parametrize(
    ("code", "reason"),
    [
        ("ChangeSetNotFound", "change-set-not-found"),
        ("AccessDenied", "change-set-lookup-unavailable"),
        ("ValidationError", "change-set-lookup-unavailable"),
    ],
)
def test_ambiguous_lookup_keeps_original_claim(request_state, code, reason):
    state = request_state
    state.cfn.describe_change_set.side_effect = ClientError(
        {"Error": {"Code": code, "Message": "private provider diagnostic"}}, "DescribeChangeSet"
    )
    assert inspect(state) == {
        "state": "preparation-unconfirmed",
        "deployment_verified": False,
        "reason": reason,
    }
    state.cfn.describe_events.assert_not_called()
    assert state.claim.is_file()


@pytest.mark.parametrize("scenario", ["denied", "missing", "repeated-token", "too-many-tables"])
def test_event_failure_does_not_hide_confirmed_change_set_failure(request_state, scenario):
    state = request_state
    reason = "event-lookup-unavailable"
    if scenario == "denied":
        state.cfn.describe_events.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "private provider diagnostic"}},
            "DescribeEvents",
        )
    elif scenario == "missing":
        del state.cfn.describe_events
    else:
        reason = "event-lookup-incomplete"
        state.cfn.describe_events.return_value = (
            {"OperationEvents": [conflict("TableOne")], "NextToken": "repeated"}
            if scenario == "repeated-token"
            else {"OperationEvents": [conflict(f"Table{index}") for index in range(40)]}
        )
    assert inspect(state) == {
        "state": "preparation-failed",
        "deployment_verified": False,
        "reason": reason,
    }


@pytest.mark.parametrize(
    "scenario", ["public-file", "wrong-pin", "symlink", "review-existing", "apply-existing"]
)
def test_invalid_or_advanced_local_record_makes_no_aws_calls(request_state, scenario):
    state = request_state
    if scenario == "public-file":
        state.claim.chmod(0o644)
    elif scenario == "wrong-pin":
        state.args.plan_sha256 = "c" * 64
    elif scenario == "symlink":
        target = state.claim.rename(state.claim.with_suffix(".copy"))
        state.claim.symlink_to(target)
    else:
        suffix = "review.json" if scenario == "review-existing" else "apply-started.json"
        guide.private_write(guide.companion(state.args.plan, "fleet", suffix), {})
    assert inspect(state) == {
        "state": "preparation-unconfirmed",
        "deployment_verified": False,
        "reason": "local-record-unverified",
    }
    state.session_factory.assert_not_called()


def test_wrong_aws_account_makes_no_cloudformation_calls(request_state):
    state = request_state
    state.sts.get_caller_identity.return_value = {"Account": "222222222222"}
    assert inspect(state) == {
        "state": "preparation-unconfirmed",
        "deployment_verified": False,
        "reason": "aws-identity-unverified",
    }
    assert state.cfn.mock_calls == []

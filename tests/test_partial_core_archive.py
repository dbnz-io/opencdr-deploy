"""Synthetic deleted StackSets. No service has a write or content-read method."""

from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock, call
from uuid import UUID

import pytest
from botocore.exceptions import ClientError
from test_core_recovery_import import _fixtures

from opencdr_deploy import partial_core_archive as archive
from opencdr_deploy import stackset_deploy as deploy
from opencdr_deploy.fleet_api import FleetManagerError

REGION = "us-east-2"
ACCOUNTS = ["111111111111", "222222222222", "333333333333"]
_BUCKET = "AWS::S3::Bucket"
_TABLE = "AWS::DynamoDB::Table"
_GENERATED = {"LibraryBucket": "library", "CaseBucket": "case"}


def _error(method, code, status):
    return ClientError(
        {
            "Error": {"Code": code, "Message": "private provider detail"},
            "ResponseMetadata": {"HTTPStatusCode": status},
        },
        method,
    )


def _member(agent, a, i):
    stack_name = f"StackSet-Prod-Core-{i}"
    sid = f"arn:aws:cloudformation:{REGION}:{a}:stack/{stack_name}/{UUID(int=i + 1)}"
    plan = agent.plan
    values = deploy.expected_parameters(agent.template, plan["artifact"])
    tags = deploy.owned_tags(plan["artifact"], agent.scope, plan["plan_id"], plan["plan_id"])
    stack = {
        "StackId": sid,
        "StackName": stack_name,
        "StackStatus": "DELETE_COMPLETE",
        "Parameters": [{"ParameterKey": k, "ParameterValue": v} for k, v in values.items()],
        "Tags": [{"Key": k, "Value": v} for k, v in tags.items()],
    }
    rows, events, validations = [], [], []
    root = {"StackId": sid, "StackName": stack_name}
    bucket = f"opencdr-prod-archive-{a}"
    if i < 2:
        conflicts = {"ArchiveBucket": bucket}
        if i == 0:
            conflicts["OpsDashboard"] = "opencdr-prod-ops"
        for key, name in conflicts.items():
            kind = agent.template["Resources"][key]["Type"]
            validations.append(
                {
                    "StackId": sid,
                    "LogicalResourceId": key,
                    "EventType": "VALIDATION_ERROR",
                    "OperationType": "CREATE_STACK",
                    "ResourceType": kind,
                    "ValidationName": "NAME_CONFLICT_VALIDATION",
                    "ValidationStatus": "FAILED",
                    "ValidationStatusReason": (
                        f"Resource of type '{kind}' with identifier '{name}' already exists."
                    ),
                }
            )
        events.append(
            root
            | {
                "LogicalResourceId": stack_name,
                "PhysicalResourceId": sid,
                "ResourceType": "AWS::CloudFormation::Stack",
                "ResourceStatus": "CREATE_FAILED",
                "ResourceStatusReason": (
                    f"Validation failed with {len(conflicts)} error(s). "
                    "Call DescribeEvents for more details."
                ),
            }
        )
    else:
        for key, spec in agent.template["Resources"].items():
            kind = spec["Type"]
            if key == "IngestionBucket" or kind not in (_TABLE, _BUCKET):
                continue
            row = {
                "LogicalResourceId": key,
                "ResourceType": kind,
                "ResourceStatus": "DELETE_SKIPPED",
            }
            if key == "ArchiveBucket":
                reason = (
                    f'Resource handler returned message: "{bucket} already exists '
                    '(Service: S3, Status Code: 0, Request ID: null)" '
                    f"(RequestToken: {UUID(int=1)}, HandlerErrorCode: AlreadyExists)"
                )
            else:
                reason = "Resource creation cancelled"
                row["PhysicalResourceId"] = (
                    f"test-{_GENERATED[key]}-{a}"
                    if key in _GENERATED
                    else spec["Properties"]["TableName"]
                )
            rows.append(row)
            events.extend(
                [
                    root | row,
                    root
                    | row
                    | {"ResourceStatus": "CREATE_FAILED", "ResourceStatusReason": reason},
                ]
            )
        rows.append(
            {
                "LogicalResourceId": "IngestionQueue",
                "ResourceType": "AWS::SQS::Queue",
                "ResourceStatus": "DELETE_COMPLETE",
            }
        )
    cfn = Mock(
        spec_set=[
            "describe_stacks",
            "list_stack_resources",
            "describe_stack_events",
            "get_template",
            "describe_events",
        ]
    )
    cfn.describe_stacks.return_value = {"Stacks": [stack]}
    cfn.get_template.return_value = {"TemplateBody": deepcopy(agent.template)}
    cfn.list_stack_resources.return_value = {"StackResourceSummaries": rows}
    cfn.describe_stack_events.return_value = {"StackEvents": events}
    cfn.describe_events.return_value = {"OperationEvents": validations}
    ddb = Mock(spec_set=["describe_table"])
    ddb.describe_table.side_effect = _error("DescribeTable", "ResourceNotFoundException", 400)
    s3 = Mock(spec_set=["get_bucket_location", "get_bucket_tagging"])
    s3.get_bucket_location.return_value = {"LocationConstraint": None}
    s3.get_bucket_tagging.side_effect = _error("GetBucketTagging", "NoSuchBucket", 404)
    clients = {"cloudformation": cfn, "dynamodb": ddb, "s3": s3}
    agent.sessions[a] = SimpleNamespace(
        region_name=REGION, client=lambda name, config: clients[name]
    )
    agent.stacks[a] = sid
    return SimpleNamespace(
        cfn=cfn,
        s3=s3,
        ddb=ddb,
        events=events,
        rows=rows,
        validations=validations,
        stack=stack,
        bucket=bucket,
    )


@pytest.fixture
def agent():
    source = _fixtures()
    plan, template = source["plan"], source["template"]
    resources = template["Resources"]
    resources["ArchiveBucket"]["Properties"]["BucketName"] = {
        "Fn::Sub": "opencdr-${Stage}-archive-${AWS::AccountId}"
    }
    resources["IngestionBucket"]["Properties"]["BucketName"] = {
        "Fn::Sub": "opencdr-${Stage}-ingestion-${AWS::AccountId}-${AWS::Region}"
    }
    resources["OpsDashboard"] = {
        "Type": "AWS::CloudWatch::Dashboard",
        "Properties": {"DashboardName": {"Fn::Sub": "opencdr-${Stage}-ops"}},
    }
    plan["artifact"]["manifest_sha256"] = (
        "82838fe89c685d6b327a4cf2225fcd9124b94b7f2d5dbe7982b6da8a7f53b65e"
    )
    plan["artifact"]["template_sha256"] = deploy.digest(template)
    plan["plan_id"] = "a" * 32
    scope = plan["scope"]
    scope.update(
        region=REGION,
        organization_id="o-abcdefghij",
        management_account_id="999999999999",
        artifact_bucket_owner=ACCOUNTS[0],
        organizational_unit_id=["ou-test-abcd1234"],
        target_account_id=list(ACCOUNTS),
        principal_arn=[],
    )
    aws = SimpleNamespace(
        plan=plan,
        template=template,
        scope=scope,
        region=REGION,
        failed=list(ACCOUNTS),
        sessions={},
        stacks={},
    )
    aws.members = [_member(aws, a, i) for i, a in enumerate(ACCOUNTS)]
    return aws


def test_conflicts_after_cancellation_or_empty_validation_probe_exact_absence(agent):
    first, _, last = agent.members
    for method, field, rows in (
        (first.cfn.describe_events, "OperationEvents", first.validations),
        (last.cfn.list_stack_resources, "StackResourceSummaries", last.rows),
        (last.cfn.describe_stack_events, "StackEvents", last.events),
    ):
        method.side_effect = [{field: rows[:1], "NextToken": "tail"}, {field: rows[1:]}]
    assert archive.inspect(agent, agent.stacks) == {
        a: {"absent_tables": 14, "absent_buckets": 3 if i == 2 else 1}
        for i, a in enumerate(ACCOUNTS)
    }
    for i, a in enumerate(ACCOUNTS):
        member = agent.members[i]
        sid = agent.stacks[a]
        member.cfn.describe_stacks.assert_called_once_with(StackName=sid)
        member.cfn.get_template.assert_called_once_with(StackName=sid, TemplateStage="Original")
        member.s3.get_bucket_location.assert_called_once_with(
            Bucket=member.bucket, ExpectedBucketOwner=a
        )
        expected = [f"opencdr-prod-ingestion-{a}-{REGION}"]
        if i == 2:
            expected.extend([f"test-case-{a}", f"test-library-{a}"])
            member.cfn.describe_events.assert_not_called()
        assert member.s3.get_bucket_tagging.call_args_list == [
            call(Bucket=b, ExpectedBucketOwner=a) for b in expected
        ]
        assert member.ddb.describe_table.call_args_list == [
            call(TableName=f"reviewed-table{j}") for j in range(14)
        ]
    first.cfn.describe_events.assert_called_with(
        StackName=agent.stacks[ACCOUNTS[0]], NextToken="tail"
    )
    last.cfn.list_stack_resources.assert_called_with(
        StackName=agent.stacks[ACCOUNTS[2]], NextToken="tail"
    )


def test_empty_s3_location_result_requires_success_status(agent):
    agent.members[0].s3.get_bucket_location.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": 200}
    }
    assert archive.inspect(agent, agent.stacks)[ACCOUNTS[0]]["absent_buckets"] == 1


@pytest.mark.parametrize(
    "change",
    [
        lambda a: a.stacks.pop(ACCOUNTS[0]),
        lambda a: a.stacks.update({ACCOUNTS[1]: a.stacks[ACCOUNTS[0]]}),
        lambda a: a.failed.pop(),
        lambda a: a.sessions.pop(ACCOUNTS[0]),
        lambda a: setattr(a.sessions[ACCOUNTS[0]], "region_name", "us-east-1"),
        lambda a: a.plan["artifact"].update(manifest_sha256="0" * 64),
        lambda a: a.plan["artifact"].update(archive_naming="regional-v1"),
        lambda a: a.members[1].stack.update(StackStatus="ROLLBACK_COMPLETE"),
        lambda a: a.members[1].stack.update(StackName="Other"),
        lambda a: a.members[1].stack.update(ParentId="nested"),
        lambda a: a.members[2].stack["Parameters"][0].update(ParameterValue="other"),
        lambda a: a.members[1].stack["Tags"].pop(),
        lambda a: (
            a.members[2].cfn.get_template.return_value["TemplateBody"]["Resources"].pop("Runtime")
        ),
        lambda a: a.members[0].validations.pop(0),
        lambda a: a.members[1].validations[0].update(StackId="wrong"),
        lambda a: a.members[0].validations[0].update(ValidationName="OTHER"),
        lambda a: a.members[0].validations[0].update(OperationType="UPDATE_STACK"),
        lambda a: a.members[1].validations[0].update(LogicalResourceId="Other"),
        lambda a: a.members[1].validations[0].update(ValidationStatus="WARN"),
        lambda a: a.members[1].validations[0].update(ValidationStatusReason="already exists"),
        lambda a: a.members[1].validations[0].update(ResourceType="AWS::SQS::Queue"),
        lambda a: a.members[1].events[0].update(ResourceStatusReason="another cause"),
        lambda a: a.members[1].events.append(a.members[2].events[0]),
        lambda a: a.members[0].rows.append(a.members[2].rows[-1]),
        lambda a: a.members[2].rows.pop(2),
        lambda a: a.members[2].rows.append(a.members[2].rows[2]),
        lambda a: a.members[2].rows[0].update(PhysicalResourceId=a.members[2].bucket),
        lambda a: a.members[2].rows[1].update(PhysicalResourceId="incorrect"),
        lambda a: a.members[2].rows[4].update(PhysicalResourceId="wrong-name"),
        lambda a: a.members[2].rows[-1].update(ResourceStatus="DELETE_SKIPPED"),
        lambda a: a.members[2].rows[-1].update(ResourceType=_BUCKET),
        lambda a: a.members[2].events.pop(1),
        lambda a: a.members[2].events.append(
            a.members[2].events[2] | {"LogicalResourceId": "UnmatchedBucket"}
        ),
        lambda a: a.members[2].events[1].update(ResourceStatusReason="AlreadyExists"),
        lambda a: a.members[2].events[1].update(PhysicalResourceId="another"),
        lambda a: a.members[2].events[3].update(ResourceStatusReason="Another failure"),
        lambda a: a.members[2].events[4].update(ResourceStatus="DELETE_FAILED"),
        lambda a: a.members[2].events[5].update(PhysicalResourceId="other"),
        lambda a: a.members[2].events[5].update(StackId="other"),
        lambda a: a.members[2].events[5].update(ResourceStatus="CREATE_COMPLETE"),
        lambda a: a.members[0].cfn.describe_events.return_value.update(NextToken="repeat"),
        lambda a: a.members[2].cfn.list_stack_resources.return_value.update(NextToken="repeat"),
        lambda a: a.members[2].cfn.describe_stack_events.return_value.update(NextToken="repeat"),
    ],
)
def test_incomplete_or_mismatched_evidence_stops(agent, change):
    change(agent)
    with pytest.raises(FleetManagerError):
        archive.inspect(agent, agent.stacks)


@pytest.mark.parametrize(
    "reply",
    [
        {},
        {"LocationConstraint": REGION},
        {"LocationConstraint": "invalid"},
        {"LocationConstraint": "cn-north-1"},
        {"LocationConstraint": None, "ResponseMetadata": {"HTTPStatusCode": 403}},
        _error("GetBucketLocation", "NoSuchBucket", 404),
        _error("GetBucketLocation", "AccessDenied", 403),
    ],
)
def test_archive_owner_and_different_region_are_mandatory(agent, reply):
    call = agent.members[0].s3.get_bucket_location
    if isinstance(reply, dict):
        call.return_value = reply
    else:
        call.side_effect = reply
    with pytest.raises(FleetManagerError):
        archive.inspect(agent, agent.stacks)


@pytest.mark.parametrize(
    ("reader", "response"),
    [
        ("table", {"Table": {}}),
        ("table", _error("DescribeTable", "ResourceNotFoundException", 403)),
        ("table", _error("DescribeTable", "AccessDenied", 403)),
        ("table", _error("Other", "ResourceNotFoundException", 400)),
        ("fixed", _error("GetBucketTagging", "NoSuchTagSet", 404)),
        ("fixed", _error("GetBucketTagging", "NoSuchBucket", 403)),
        ("generated", {"TagSet": []}),
        ("generated", _error("GetBucketTagging", "AccessDenied", 403)),
        ("generated", _error("GetBucketTagging", "404", 404)),
        ("generated", _error("Other", "NoSuchBucket", 404)),
        ("event", _error("DescribeEvents", "AccessDenied", 403)),
    ],
)
def test_reject_present_or_uncertain_storage_and_redact_errors(agent, reader, response):
    first, _, last = agent.members
    if reader == "table":
        first.ddb.describe_table.side_effect = [response]
    elif reader == "fixed":
        first.s3.get_bucket_tagging.side_effect = [response]
    elif reader == "generated":
        last.s3.get_bucket_tagging.side_effect = [
            _error("GetBucketTagging", "NoSuchBucket", 404),
            response,
        ]
    else:
        first.cfn.describe_events.side_effect = [response]
    with pytest.raises(FleetManagerError) as exc:
        archive.inspect(agent, agent.stacks)
    assert "private provider detail" not in str(exc.value)


def test_early_validation_alone_is_not_the_reviewed_cancellation_case(agent):
    # All member probes indicate absence, but none has the matching original
    # failed ArchiveBucket create + cancelled storage history.
    _member(agent, ACCOUNTS[2], 1)
    with pytest.raises(FleetManagerError):
        archive.inspect(agent, agent.stacks)

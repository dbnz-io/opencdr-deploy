"""Metadata-only checks for retained Core ownership and import continuity."""

from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest
from botocore.exceptions import ClientError

from opencdr_deploy import recovery_storage as storage
from opencdr_deploy.fleet_api import FleetManagerError

ACCOUNT = "111122223333"
REGION = "us-east-1"
STACK = "StackSet-reviewed-core-test"
STACK_ID = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/{STACK}/" + (
    "62fdc578-c9de-4e93-890d-88fdc9911662"
)
NEW_STACK = "StackSet-recovery-core-test"
NEW_ID = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/{NEW_STACK}/" + (
    "4d3ffb08-87f2-4b02-8420-0b16072ac3b4"
)
TABLE = "opencdr-prod-detection-feed"
ARN = f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/{TABLE}"
TABLE_ID = "2653a8a3-acc6-48d3-95d5-da957313c70f"
BUCKET = f"opencdr-prod-ingestion-{ACCOUNT}-{REGION}"
GENERATED = "stackset-reviewed-core-library-123456789abc"
RETAIN = {"DeletionPolicy": "Retain", "UpdateReplacePolicy": "Retain"}


def error(operation, code, status=404):
    return ClientError(
        {
            "Error": {"Code": code, "Message": "private provider detail"},
            "ResponseMetadata": {"HTTPStatusCode": status},
        },
        operation,
    )


def tags(logical):
    return [
        {"Key": "aws:cloudformation:logical-id", "Value": logical},
        {"Key": "aws:cloudformation:stack-id", "Value": STACK_ID},
        {"Key": "aws:cloudformation:stack-name", "Value": STACK},
    ]


@pytest.fixture
def env():
    resources = {
        "LibraryBucket": {"Type": "AWS::S3::Bucket", **RETAIN},
        "Processor": {"Type": "AWS::Lambda::Function"},
        "IngestionBucket": {
            "Type": "AWS::S3::Bucket",
            **RETAIN,
            "Properties": {
                "BucketName": {
                    "Fn::Sub": "opencdr-${Stage}-ingestion-${AWS::AccountId}-${AWS::Region}"
                }
            },
        },
        "DetectionFeedTable": {
            "Type": "AWS::DynamoDB::Table",
            **RETAIN,
            "Properties": {"TableName": {"Fn::Sub": "opencdr-${Stage}-detection-feed"}},
        },
    }
    request = {
        "account": ACCOUNT,
        "region": REGION,
        "stage": "prod",
        "template": {"Resources": resources, "Conditions": {}},
    }
    stack = {
        "StackId": STACK_ID,
        "StackName": STACK,
        "StackStatus": "DELETE_COMPLETE",
        "Parameters": [{"ParameterKey": "Stage", "ParameterValue": "prod"}],
    }
    rows = [
        {
            "LogicalResourceId": logical,
            "ResourceType": spec["Type"],
            "PhysicalResourceId": name,
            "ResourceStatus": "DELETE_SKIPPED" if "DeletionPolicy" in spec else "DELETE_COMPLETE",
        }
        for (logical, spec), name in zip(
            resources.items(), [GENERATED, "function", BUCKET, TABLE], strict=True
        )
    ]
    cfn = Mock(spec_set=["describe_stacks", "list_stack_resources"])
    ddb = Mock(spec_set=["describe_table", "list_tags_of_resource"])
    s3 = Mock(spec_set=["get_bucket_tagging", "get_bucket_location"])
    clients = {"cloudformation": cfn, "dynamodb": ddb, "s3": s3}
    session = SimpleNamespace(region_name=REGION, client=lambda name, config: clients[name])
    cfn.describe_stacks.return_value = {"Stacks": [stack]}
    cfn.list_stack_resources.side_effect = lambda StackName, NextToken=None: (
        {"StackResourceSummaries": rows[2:]}
        if NextToken == "more"
        else {"StackResourceSummaries": rows[:2], "NextToken": "more"}
    )
    table = {
        "TableId": TABLE_ID,
        "TableStatus": "ACTIVE",
        "TableName": TABLE,
        "TableArn": ARN,
    }
    ddb.describe_table.return_value = {"Table": table}
    labels = tags("DetectionFeedTable")
    ddb.list_tags_of_resource.side_effect = lambda ResourceArn, NextToken=None: (
        {"Tags": labels[1:]} if NextToken == "last" else {"Tags": labels[:1], "NextToken": "last"}
    )

    def read_tags(Bucket, ExpectedBucketOwner):
        assert ExpectedBucketOwner == ACCOUNT
        if Bucket == GENERATED:
            raise error("GetBucketTagging", "NoSuchTagSet")
        return {"TagSet": tags("IngestionBucket")}

    s3.get_bucket_tagging.side_effect = read_tags
    s3.get_bucket_location.return_value = {"LocationConstraint": None}
    return SimpleNamespace(
        inventory=lambda: storage.inventory(session, stack_id=STACK_ID, **request),
        attach=lambda rows: storage.verify_attached(
            session, stack_id=NEW_ID, original_stack_id=STACK_ID, rows=rows, **request
        ),
        cfn=cfn,
        ddb=ddb,
        s3=s3,
        session=session,
        stack=stack,
        table=table,
        labels=labels,
        rows=rows,
        resources=resources,
        conditions=request["template"]["Conditions"],
    )


def test_metadata_is_sorted_paged_and_private(env):
    assert env.inventory() == [
        {
            "logical_id": "DetectionFeedTable",
            "type": "AWS::DynamoDB::Table",
            "name": TABLE,
            "fixed": True,
            "exists": True,
            "identity": TABLE_ID,
            "tags": "match",
        },
        {
            "logical_id": "IngestionBucket",
            "type": "AWS::S3::Bucket",
            "name": BUCKET,
            "fixed": True,
            "exists": True,
            "identity": BUCKET,
            "tags": "match",
        },
        {
            "logical_id": "LibraryBucket",
            "type": "AWS::S3::Bucket",
            "name": GENERATED,
            "fixed": False,
            "exists": True,
            "identity": GENERATED,
            "tags": "unconfirmed",
        },
    ]
    env.cfn.describe_stacks.assert_called_once_with(StackName=STACK_ID)
    assert env.cfn.list_stack_resources.call_args_list == [
        call(StackName=STACK_ID),
        call(StackName=STACK_ID, NextToken="more"),
    ]
    assert env.ddb.list_tags_of_resource.call_args_list == [
        call(ResourceArn=ARN),
        call(ResourceArn=ARN, NextToken="last"),
    ]
    assert env.s3.get_bucket_location.call_args_list == [
        call(Bucket=name, ExpectedBucketOwner=ACCOUNT) for name in (BUCKET, GENERATED)
    ]


def test_absent_storage_retains_its_historical_names(env):
    env.ddb.describe_table.side_effect = error("DescribeTable", "ResourceNotFoundException", 400)
    env.s3.get_bucket_tagging.side_effect = error("GetBucketTagging", "NoSuchBucket")
    rows = env.inventory()
    assert [row["name"] for row in rows] == [TABLE, BUCKET, GENERATED]
    assert all(
        not row["exists"] and row["identity"] == "" and row["tags"] == "unconfirmed" for row in rows
    )
    with pytest.raises(FleetManagerError, match="missing"):
        storage.require_ownership(rows)
    env.ddb.list_tags_of_resource.assert_not_called()
    env.s3.get_bucket_location.assert_not_called()


@pytest.mark.parametrize(
    "change",
    [
        lambda e: e.stack.update(StackStatus="DELETE_IN_PROGRESS"),
        lambda e: e.stack.update(StackId=STACK_ID + "x"),
        lambda e: e.stack.update(StackName="another"),
        lambda e: e.stack["Parameters"][0].update(ParameterValue="other"),
        lambda e: e.rows[0].update(PhysicalResourceId="bad/path"),
        lambda e: e.rows[0].update(PhysicalResourceId=BUCKET),
        lambda e: e.rows[1].update(ResourceStatus="DELETE_SKIPPED"),
        lambda e: e.rows[1].update(ResourceStatus="DELETE_IN_PROGRESS"),
        lambda e: e.rows[2].update(PhysicalResourceId="unrelated"),
        lambda e: e.rows[3].update(PhysicalResourceId="unrelated"),
        lambda e: e.rows[3].update(ResourceType="AWS::S3::Bucket"),
        lambda e: e.rows[3].update(StackId="foreign"),
        lambda e: e.rows[3].update(ResourceStatus="DELETE_COMPLETE"),
        lambda e: e.rows.append(e.rows[3]),
        lambda e: e.rows.pop(),
        lambda e: e.resources["LibraryBucket"].update(DeletionPolicy="Delete"),
        lambda e: e.resources["LibraryBucket"].update(Condition="IfSomething"),
        lambda e: e.resources["LibraryBucket"].update(Type="AWS::DynamoDB::GlobalTable"),
        lambda e: setattr(e.session, "region_name", "eu-west-1"),
    ],
)
def test_ambiguous_history_stops_before_storage_reads(env, change):
    change(env)
    with pytest.raises(FleetManagerError):
        env.inventory()
    assert not env.s3.method_calls and not env.ddb.method_calls


@pytest.mark.parametrize(
    "change",
    [
        lambda e: e.table.update(TableStatus="UPDATING"),
        lambda e: e.table.update(TableId="wrong"),
        lambda e: e.table.update(TableName="wrong"),
        lambda e: e.table.update(TableArn=ARN.replace(ACCOUNT, "111111111111")),
        lambda e: e.labels[-1].update(Value="wrong"),
        lambda e: e.labels.append(e.labels[0]),
        lambda e: setattr(e.s3.get_bucket_location, "return_value", {"LocationConstraint": "EU"}),
        lambda e: setattr(e.s3.get_bucket_location, "return_value", {}),
        lambda e: setattr(e.s3.get_bucket_tagging, "side_effect", [{"TagSet": tags("wrong")}]),
        lambda e: setattr(
            e.ddb.list_tags_of_resource,
            "side_effect",
            error("ListTagsOfResource", "AccessDenied", 403),
        ),
        lambda e: setattr(
            e.cfn.list_stack_resources,
            "side_effect",
            lambda **_: {"StackResourceSummaries": [], "NextToken": "loop"},
        ),
    ],
)
def test_conflicts_or_incomplete_metadata_are_never_accepted(env, change):
    change(env)
    with pytest.raises(FleetManagerError) as exc:
        env.inventory()
    assert "private provider detail" not in str(exc.value)


def test_incomplete_labels_mean_unconfirmed(env):
    env.labels.pop()
    rows = env.inventory()
    assert rows[0]["tags"] == "unconfirmed"
    with pytest.raises(FleetManagerError, match="ownership"):
        storage.require_ownership(rows)


@pytest.mark.parametrize(
    "failure",
    [
        error("GetBucketTagging", "AccessDenied", 403),
        error("GetBucketTagging", "NoSuchBucket", 403),
        error("GetBucketTagging", "404"),
        error("HeadBucket", "NoSuchBucket"),
        {"TagSet": None},
    ],
)
def test_metadata_failure_cannot_mark_bucket_absent(env, failure):
    env.s3.get_bucket_tagging.side_effect = [failure]
    with pytest.raises(FleetManagerError) as exc:
        env.inventory()
    assert "private provider detail" not in str(exc.value)


@pytest.mark.parametrize(
    "failure",
    [
        error("DescribeTable", "AccessDeniedException", 403),
        error("DescribeTable", "ResourceNotFoundException", 403),
        error("GetItem", "ResourceNotFoundException"),
        {"Table": None},
        {"Table": {"TableStatus": "DELETING"}},
    ],
)
def test_metadata_failure_cannot_mark_table_absent(env, failure):
    env.s3.get_bucket_tagging.side_effect = error("GetBucketTagging", "NoSuchBucket")
    env.ddb.describe_table.side_effect = [failure]
    with pytest.raises(FleetManagerError) as exc:
        env.inventory()
    assert "private provider detail" not in str(exc.value)


@pytest.mark.parametrize("name", [{"Fn::Join": []}, {"Fn::Sub": "${Other}"}, "${Stage}", None])
def test_unresolved_or_unsupported_name_fails_closed(env, name):
    env.resources["IngestionBucket"]["Properties"]["BucketName"] = name
    with pytest.raises(FleetManagerError):
        env.inventory()
    assert not env.s3.method_calls and not env.ddb.method_calls


def _bucket_tags(Bucket, ExpectedBucketOwner):
    assert ExpectedBucketOwner == ACCOUNT
    logical = {GENERATED: "LibraryBucket", BUCKET: "IngestionBucket"}[Bucket]
    return {"TagSet": tags(logical)}


def _original(env):
    env.s3.get_bucket_tagging.side_effect = _bucket_tags
    rows = env.inventory()
    assert storage.require_ownership(rows) is None
    return rows


@pytest.mark.parametrize("missing", ["table", "bucket", "generated", "tags"])
def test_partial_or_unverified_ownership_stops_reuse(env, missing):
    if missing == "table":
        env.ddb.describe_table.side_effect = error(
            "DescribeTable", "ResourceNotFoundException", 400
        )
    if missing != "tags":

        def partial(Bucket, ExpectedBucketOwner):
            if Bucket == {"bucket": BUCKET, "generated": GENERATED}.get(missing):
                raise error("GetBucketTagging", "NoSuchBucket")
            return _bucket_tags(Bucket, ExpectedBucketOwner)

        env.s3.get_bucket_tagging.side_effect = partial
    with pytest.raises(FleetManagerError, match="ownership" if missing == "tags" else "missing"):
        storage.require_ownership(env.inventory())


@pytest.mark.parametrize(
    "change",
    [
        lambda rows: rows.clear(),
        lambda rows: rows.append(rows[0]),
        lambda rows: rows[0].update(identity="malformed"),
        lambda rows: rows[1].update(identity="foreign"),
        lambda rows: rows[1].update(exists=1),
        lambda rows: rows[1].update(tags="unconfirmed"),
        lambda rows: rows[2].pop("fixed"),
        lambda rows: rows[2].update(name=BUCKET, identity=BUCKET),
    ],
)
def test_never_authorize_incomplete_or_ambiguous_rows(env, change):
    rows = _original(env)
    change(rows)
    with pytest.raises(FleetManagerError):
        storage.require_ownership(rows)


def _attach(env, *, full):
    approved = _original(env)
    env.stack.update(
        StackName=NEW_STACK,
        StackId=NEW_ID,
        StackStatus="UPDATE_COMPLETE" if full else "IMPORT_COMPLETE",
    )
    for item in env.rows:
        if item["ResourceStatus"] == "DELETE_SKIPPED":
            item["ResourceStatus"] = "IMPORT_COMPLETE"
        else:
            item["ResourceStatus"] = "CREATE_COMPLETE"
    if not full:
        env.rows.pop(1)
    return approved


@pytest.mark.parametrize("full", [False, True])
@pytest.mark.parametrize("lineage", ["old", "new", "mixed-resources"])
def test_attachment_retains_every_identity_and_accepts_coherent_tags(env, full, lineage):
    approved = _attach(env, full=full)
    if full:
        env.rows[0]["ResourceStatus"] = "UPDATE_COMPLETE"
        env.resources["Conditional"] = {"Type": "AWS::Lambda::Function", "Condition": "Disabled"}
        # The active-resource verifier must ignore the disabled template member.
        env.conditions["Disabled"] = {"Fn::Equals": ["false", "true"]}
    if lineage != "old":
        env.labels[1]["Value"] = NEW_ID
        env.labels[2]["Value"] = NEW_STACK
    if lineage == "new":

        def updated(Bucket, ExpectedBucketOwner):
            detail = _bucket_tags(Bucket, ExpectedBucketOwner)
            detail["TagSet"][1]["Value"] = NEW_ID
            detail["TagSet"][2]["Value"] = NEW_STACK
            return detail

        env.s3.get_bucket_tagging.side_effect = updated
    assert env.attach(approved) is None


@pytest.mark.parametrize(
    "change",
    [
        lambda e: e.stack.update(StackId=STACK_ID),
        lambda e: e.stack.update(StackName=STACK),
        lambda e: e.stack.update(StackStatus="CREATE_COMPLETE"),
        lambda e: e.stack.update(StackStatus="IMPORT_IN_PROGRESS"),
        lambda e: e.stack.update(StackStatus="UPDATE_COMPLETE"),
        lambda e: e.labels[1].update(Value=NEW_ID),
        lambda e: e.labels[1].update(Value=NEW_ID + "x"),
        lambda e: e.labels.pop(),
        lambda e: e.table.update(TableId="ee9e2d0b-1cbb-48ad-9461-586a419f180d"),
        lambda e: e.rows.pop(),
        lambda e: e.rows[0].update(PhysicalResourceId="replaced-generated-bucket"),
        lambda e: e.rows[0].update(ResourceStatus="CREATE_COMPLETE"),
        lambda e: e.rows.append(
            {
                "LogicalResourceId": "Processor",
                "ResourceType": "AWS::Lambda::Function",
                "ResourceStatus": "CREATE_COMPLETE",
            }
        ),
        lambda e: setattr(
            e.s3.get_bucket_tagging, "side_effect", error("GetBucketTagging", "NoSuchTagSet")
        ),
    ],
)
def test_attachment_rejects_replacement_or_loss_of_evidence(env, change):
    approved = _attach(env, full=False)
    change(env)
    with pytest.raises(FleetManagerError):
        env.attach(approved)

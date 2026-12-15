"""Metadata-only checks for retained Core ownership and import continuity."""

import json
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest
from botocore.exceptions import ClientError

from opencdr_deploy import recovery_storage as storage
from opencdr_deploy import stackset_deploy as deploy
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
    cfn = Mock(
        spec_set=[
            "describe_stacks",
            "list_stack_resources",
            "get_template",
            "describe_stack_events",
        ]
    )
    ddb = Mock(spec_set=["describe_table", "list_tags_of_resource"])
    s3 = Mock(spec_set=["get_bucket_tagging", "get_bucket_location", "list_buckets"])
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
        clients=clients,
        request=request,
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
    _move_to_new_stack(env, full=full)
    return approved


def _move_to_new_stack(env, *, full):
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


@pytest.fixture
def ownership(env, monkeypatch):
    # Reuse the matching synthetic CloudTrail and stack-event shapes. Import
    # here because that module takes its account and physical IDs from this one.
    import test_recovery_provenance as events

    monkeypatch.setattr(storage.recovery_provenance, "sleep", lambda _: None)
    template = env.request["template"]
    template["Parameters"] = {"Stage": {"Type": "String"}}
    scope = {
        "stage": "prod",
        "region": REGION,
        "target_account_id": [ACCOUNT],
        "stack_set_name": "reviewed-core-test",
        "organization_id": "o-abcdefghij",
        "management_account_id": "999999999999",
        "artifact_bucket": "opencdr-artifacts-test",
        "artifact_bucket_owner": "111111111111",
        "principal_arn": [],
        "organizational_unit_id": ["ou-test-abcd1234"],
    }
    artifact = {
        "manifest_sha256": "a" * 64,
        "template_sha256": deploy.digest(template),
        "parameters": {"Stage": "prod"},
    }
    plan_id = "b" * 32
    env.plan = {"operation": "create", "plan_id": plan_id, "scope": scope, "artifact": artifact}
    env.origin = (env.plan, events.ROLE, events.ROLE_ID)
    env.deployment = deploy.owned_tags(artifact, scope, plan_id, plan_id)
    labels = [{"Key": k, "Value": v} for k, v in env.deployment.items()]
    env.stack["Tags"] = deepcopy(labels)
    env.cfn.get_template.return_value = {"TemplateBody": deepcopy(template)}
    # Only OpenCDR deployment tags remain. An extra non-OpenCDR tag is harmless.
    labels.append({"Key": "Team", "Value": "test"})
    env.labels[:] = deepcopy(labels)
    env.bucket_tags = {k: deepcopy(labels) for k in (BUCKET, GENERATED)}

    def read_tags(Bucket, ExpectedBucketOwner):
        assert ExpectedBucketOwner == ACCOUNT
        return {"TagSet": env.bucket_tags[Bucket]}

    env.s3.get_bucket_tagging.side_effect = read_tags
    env.when = datetime.now(UTC).replace(microsecond=0) - timedelta(hours=2)
    logicals = ("DetectionFeedTable", "IngestionBucket", "LibraryBucket")
    env.cfn.describe_stack_events.return_value = {
        "StackEvents": [row for key in logicals for row in events._events(key, env.when)]
    }
    env.history = {events.ROWS[k][1]: events._event(k, env.when) for k in logicals}
    env.dates = dict.fromkeys((BUCKET, GENERATED), env.when)

    def buckets(*, Prefix, BucketRegion, MaxBuckets):
        assert BucketRegion == REGION and MaxBuckets == 1000
        return {
            "Buckets": [{"Name": Prefix, "BucketRegion": REGION, "CreationDate": env.dates[Prefix]}]
        }

    env.s3.list_buckets.side_effect = buckets

    def lookup(*, LookupAttributes, **kwargs):
        (selector,) = LookupAttributes
        name = selector["AttributeValue"]
        if selector["AttributeKey"] == "EventName":
            assert name == "CreateTable"
            name = TABLE
        else:
            assert selector["AttributeKey"] == "ResourceName"
        item = env.history.get(name)
        if item is None:
            return {"Events": []}
        return {"Events": [item | {"CloudTrailEvent": json.dumps(item["CloudTrailEvent"])}]}

    env.trail = Mock(spec_set=["lookup_events"])
    env.trail.lookup_events.side_effect = lookup
    env.clients["cloudtrail"] = env.trail
    env.read = lambda **kw: storage.inventory(
        env.session, stack_id=STACK_ID, origin=env.origin, **env.request, **kw
    )
    return env


@pytest.mark.parametrize("reserved", [False, True])
def test_original_stack_corroborates_every_resource_even_with_reserved_tags(ownership, reserved):
    e = ownership
    if reserved:
        e.labels.extend(tags("DetectionFeedTable"))
        e.bucket_tags[BUCKET].extend(tags("IngestionBucket"))
        e.bucket_tags[GENERATED].extend(tags("LibraryBucket"))
    rows = e.read()
    assert storage.require_ownership(rows) is None
    assert [r["name"] for r in rows] == [TABLE, BUCKET, GENERATED]
    for row in rows:
        name = row["name"]
        assert row["tags"] == "history"
        assert row["proof"] == {
            "event_id": e.history[name]["EventId"],
            "tag_sha256": deploy.digest(e.deployment),
            "bucket_stamp": None if name == TABLE else e.when.isoformat(),
        }
    e.cfn.get_template.assert_called_once_with(StackName=STACK_ID, TemplateStage="Original")
    e.cfn.describe_stack_events.assert_called_once_with(StackName=STACK_ID)
    assert e.trail.lookup_events.call_count == 3
    assert e.s3.list_buckets.call_count == 2


@pytest.mark.parametrize(
    "mutate",
    [
        lambda e: e.plan.update(operation="update"),
        lambda e: e.plan["artifact"].update(template_sha256="c" * 64),
        lambda e: e.plan["artifact"]["parameters"].update(Stage="wrong"),
        lambda e: e.cfn.get_template.return_value["TemplateBody"]["Resources"].pop("Processor"),
        lambda e: e.stack["Parameters"].append(e.stack["Parameters"][0]),
        lambda e: e.stack["Tags"].pop(),
        lambda e: e.stack["Tags"].append(e.stack["Tags"][0]),
        lambda e: e.stack["Tags"][0].update(Value="different"),
    ],
)
def test_origin_rejects_changed_stack_or_template_before_probing_storage(ownership, mutate):
    mutate(ownership)
    with pytest.raises(FleetManagerError):
        ownership.read()
    assert not ownership.ddb.method_calls and not ownership.s3.method_calls
    ownership.trail.lookup_events.assert_not_called()


@pytest.mark.parametrize("name", [TABLE, BUCKET, GENERATED])
@pytest.mark.parametrize("drift", ["missing", "changed", "extra"])
def test_deployment_tags_must_match_before_history_lookup(ownership, name, drift):
    e = ownership
    labels = e.labels if name == TABLE else e.bucket_tags[name]
    if drift == "missing":
        labels.pop(0)
    elif drift == "changed":
        labels[1]["Value"] = "unreviewed"
    else:
        labels.append({"Key": "OpenCDR:unknown", "Value": "private"})
    with pytest.raises(FleetManagerError, match="deployment tags differ") as exc:
        e.read()
    assert "private" not in str(exc.value)
    e.trail.lookup_events.assert_not_called()
    e.cfn.describe_stack_events.assert_not_called()


@pytest.mark.parametrize(
    "change",
    [
        lambda e: e.history.pop(GENERATED),
        lambda e: e.dates.update({BUCKET: e.when + timedelta(days=1)}),
        lambda e: setattr(e, "origin", (e.plan, e.origin[1], "other-role-id")),
        lambda e: e.table.update(TableId="ee9e2d0b-1cbb-48ad-9461-586a419f180d"),
        lambda e: setattr(
            e.trail.lookup_events, "side_effect", error("LookupEvents", "AccessDenied", 403)
        ),
    ],
)
def test_deployment_tags_without_valid_provenance_are_insufficient(ownership, change):
    change(ownership)
    with pytest.raises(FleetManagerError) as exc:
        ownership.read()
    assert "private provider detail" not in str(exc.value)


def test_partial_loss_is_reported_but_never_upgraded_to_history(ownership):
    e = ownership
    e.ddb.describe_table.side_effect = error("DescribeTable", "ResourceNotFoundException", 400)
    rows = e.read()
    assert [r["exists"] for r in rows] == [False, True, True]
    assert all("proof" not in r for r in rows)
    e.trail.lookup_events.assert_not_called()
    with pytest.raises(FleetManagerError, match="missing"):
        storage.require_ownership(rows)


@pytest.mark.parametrize("logical", ["DetectionFeedTable", "LibraryBucket"])
def test_only_rechecks_one_identity_with_the_same_reviewed_proof(ownership, logical):
    e = ownership
    approved = next(r for r in e.read() if r["logical_id"] == logical)
    for client in e.clients.values():
        client.reset_mock()
    assert e.read(only=logical) == [approved]
    e.cfn.get_template.assert_called_once_with(StackName=STACK_ID, TemplateStage="Original")
    assert e.trail.lookup_events.call_count == 1
    if logical == "DetectionFeedTable":
        e.ddb.describe_table.assert_called_once_with(TableName=TABLE)
        assert not e.s3.method_calls
    else:
        assert not e.ddb.method_calls
        e.s3.get_bucket_tagging.assert_called_once_with(
            Bucket=GENERATED, ExpectedBucketOwner=ACCOUNT
        )
        e.s3.list_buckets.assert_called_once_with(
            Prefix=GENERATED, BucketRegion=REGION, MaxBuckets=1000
        )


@pytest.mark.parametrize("fault", ["no-origin", "non-storage", "incomplete-map"])
def test_only_requires_origin_and_the_entire_physical_mapping(ownership, fault):
    e = ownership
    if fault == "no-origin":
        e.origin = None
    elif fault == "incomplete-map":
        e.rows.pop()
    with pytest.raises(FleetManagerError):
        e.read(only="Processor" if fault == "non-storage" else "LibraryBucket")
    assert not e.ddb.method_calls and not e.s3.method_calls and not e.trail.method_calls


@pytest.mark.parametrize("fault", [None, "protection", "role", "residual-id", "no-flag"])
def test_rollback_uses_history_only_for_unprotected_deleted_or_uncreated_resources(
    ownership, fault
):
    e = ownership
    e.stack.update(
        StackStatus="ROLLBACK_COMPLETE", EnableTerminationProtection=fault == "protection"
    )
    if fault == "role":
        e.stack["RoleARN"] = "custom-role"
    e.rows[1]["ResourceStatus"] = "CREATE_FAILED"
    if fault != "residual-id":
        e.rows[1].pop("PhysicalResourceId")
    if fault is None:
        assert storage.require_ownership(e.read(rollback=True)) is None
    else:
        with pytest.raises(FleetManagerError):
            e.read(rollback=fault != "no-flag")
        e.trail.lookup_events.assert_not_called()


@pytest.mark.parametrize("full", [False, True])
@pytest.mark.parametrize("reserved", [False, True])
def test_import_rechecks_ids_and_deployment_without_relying_on_old_trail(ownership, full, reserved):
    e = ownership
    approved = e.read()
    _move_to_new_stack(e, full=full)
    if reserved:
        for name, key in ((BUCKET, "IngestionBucket"), (GENERATED, "LibraryBucket")):
            lineage = tags(key)
            lineage[1]["Value"] = NEW_ID
            lineage[2]["Value"] = NEW_STACK
            e.bucket_tags[name].extend(lineage)
    e.trail.reset_mock()
    e.s3.list_buckets.reset_mock()
    e.cfn.describe_stack_events.reset_mock()
    e.history.clear()
    assert e.attach(approved) is None
    e.trail.lookup_events.assert_not_called()
    e.cfn.describe_stack_events.assert_not_called()
    assert e.s3.list_buckets.call_count == (0 if reserved else 2)


@pytest.mark.parametrize(
    "change",
    [
        lambda e: e.dates.update({GENERATED: e.when + timedelta(seconds=1)}),
        lambda e: e.labels[0].update(Value="another"),
        lambda e: e.bucket_tags[BUCKET].pop(0),
        lambda e: e.bucket_tags[GENERATED].extend(tags("IngestionBucket")),
        lambda e: e.table.update(TableId="ee9e2d0b-1cbb-48ad-9461-586a419f180d"),
        lambda e: setattr(
            e.s3.list_buckets, "side_effect", error("ListBuckets", "AccessDenied", 403)
        ),
        lambda e: setattr(
            e.s3.get_bucket_tagging, "side_effect", error("GetBucketTagging", "NoSuchBucket")
        ),
    ],
)
def test_import_history_cannot_cover_changed_or_unreadable_storage(ownership, change):
    e = ownership
    approved = e.read()
    _move_to_new_stack(e, full=False)
    change(e)
    with pytest.raises(FleetManagerError):
        e.attach(approved)


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r[0].pop("proof"),
        lambda r: r[0]["proof"].update(event_id="invalid"),
        lambda r: r[1]["proof"].update(tag_sha256="invalid"),
        lambda r: r[0]["proof"].update(bucket_stamp="2026-01-01T00:00:00+00:00"),
        lambda r: r[1]["proof"].update(bucket_stamp=None),
        lambda r: r[2]["proof"].update(bucket_stamp="2026-01-01T00:00:00"),
        lambda r: r[2]["proof"].update(extra="unknown"),
        lambda r: r[2].update(tags="match"),
    ],
)
def test_malformed_history_proof_never_authorizes_attachment(ownership, change):
    rows = ownership.read()
    change(rows)
    ownership.cfn.reset_mock()
    with pytest.raises(FleetManagerError, match="ownership"):
        ownership.attach(rows)
    assert not ownership.cfn.method_calls

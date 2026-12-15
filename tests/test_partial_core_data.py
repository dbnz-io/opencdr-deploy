"""Offline retained-member evidence, content, interruption and identity tests."""

import json
from argparse import Namespace
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError

from opencdr_deploy import partial_core_data as data
from opencdr_deploy.fleet_api import FleetManagerError

ACCOUNT = "111111111111"
REGION = "us-east-2"
STACK = "StackSet-opencdr-prod-dead"
UUID = "11111111-2222-3333-4444-555555555555"
STACK_ID = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/{STACK}/{UUID}"
TABLE = "opencdr-prod-alerts"
ARN = f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/{TABLE}"
BUCKET = "opencdr-prod-example-bucket"
SCOPE = {"account": ACCOUNT, "region": REGION, "stack_id": STACK_ID}
CREATED = datetime.now(UTC) - timedelta(days=1)
TAGS = {
    "opencdr:scope": "a" * 64,
    "opencdr:manager": "opencdr-deploy-stacksets-v1",
    "opencdr:created-by-plan": "d" * 32,
    "opencdr:last-plan": "d" * 32,
    "opencdr:release-sha256": "e" * 64,
    "opencdr:template-sha256": "f" * 64,
}
REQUEST = {"Bucket": BUCKET, "ExpectedBucketOwner": ACCOUNT}


def _error(name, code):
    return ClientError({"Error": {"Code": code, "Message": "private-object-key"}}, name)


def _row(logical, name, kind):
    bucket = kind == data.fleet.BUCKET
    return {
        "logical_id": logical,
        "type": kind,
        "name": name,
        "fixed": not bucket,
        "exists": True,
        "identity": name if bucket else UUID,
        "tags": "history",
        "proof": {
            "event_id": ("a" if bucket else "b") + UUID[1:],
            "tag_sha256": data.deploy.digest(TAGS),
            "bucket_stamp": CREATED.isoformat() if bucket else None,
        },
    }


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(data, "sleep", lambda _: None)
    monkeypatch.setattr(data.fleet, "MAX_TABLE_CHECKS", 3)
    rows = [
        _row("LibraryBucket", BUCKET, data.fleet.BUCKET),
        _row("AlertsTable", TABLE, data.fleet.TABLE),
    ]
    session = Mock(region_name=REGION)
    services = {n: Mock() for n in ("sts", "cloudformation", "s3", "dynamodb", "lambda", "sqs")}

    def client(name, *, config):
        assert config.retries["total_max_attempts"] == 1
        return services[name]

    session.client.side_effect = client
    services["sts"].get_caller_identity.return_value = {"Account": ACCOUNT}
    stack = {
        "StackName": STACK,
        "StackId": STACK_ID,
        "StackStatus": "DELETE_COMPLETE",
        "Tags": [{"Key": k, "Value": v} for k, v in TAGS.items()],
        "Parameters": [{"ParameterKey": "ArtifactBucket", "ParameterValue": "custom-admin-store"}],
    }
    cfn = services["cloudformation"]
    cfn.describe_stacks.return_value = {"Stacks": [stack]}
    cfn.list_stack_resources.return_value = {
        "StackResourceSummaries": [
            {
                "LogicalResourceId": row["logical_id"],
                "PhysicalResourceId": row["name"],
                "ResourceType": row["type"],
                "ResourceStatus": "DELETE_SKIPPED",
            }
            for row in rows
        ]
    }
    tags = [{"Key": k, "Value": v} for k, v in TAGS.items()]
    ddb, s3 = services["dynamodb"], services["s3"]
    table = {
        "TableName": TABLE,
        "TableArn": ARN,
        "TableId": UUID,
        "TableStatus": "ACTIVE",
        "DeletionProtectionEnabled": True,
    }
    ddb.describe_table.return_value = {"Table": table}
    ddb.list_tags_of_resource.return_value = {"Tags": tags}
    ddb.get_resource_policy.side_effect = _error("GetResourcePolicy", "PolicyNotFoundException")
    ddb.describe_kinesis_streaming_destination.return_value = {"TableName": TABLE}
    records = []

    def scan(*, TableName, ConsistentRead, Select):
        assert TableName == ARN and ConsistentRead
        return {"Count": len(records)} | ({"Items": records} if Select == "ALL_ATTRIBUTES" else {})

    ddb.scan.side_effect = scan

    def update(**args):
        assert args == {"TableName": ARN, "DeletionProtectionEnabled": False}
        table["DeletionProtectionEnabled"] = False

    ddb.update_table.side_effect = update

    def delete_table(*, TableName):
        assert TableName == ARN and not table["DeletionProtectionEnabled"]
        ddb.describe_table.side_effect = _error("DescribeTable", "ResourceNotFoundException")

    ddb.delete_table.side_effect = delete_table
    s3.get_bucket_tagging.return_value = {"TagSet": tags}
    s3.get_bucket_location.return_value = {"LocationConstraint": REGION}
    s3.list_buckets.return_value = {
        "Buckets": [{"Name": BUCKET, "BucketRegion": REGION, "CreationDate": CREATED}]
    }
    s3.get_bucket_versioning.return_value = {"Status": "Enabled"}
    s3.get_bucket_replication.side_effect = _error(
        "GetBucketReplication", "ReplicationConfigurationNotFoundError"
    )
    s3.get_bucket_policy.side_effect = _error("GetBucketPolicy", "NoSuchBucketPolicy")
    s3.get_object_lock_configuration.side_effect = _error(
        "GetObjectLockConfiguration", "ObjectLockConfigurationNotFoundError"
    )
    s3.get_bucket_notification_configuration.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": 200}
    }
    objects, markers, uploads = [], [], []
    s3.list_object_versions.return_value = {
        "IsTruncated": False,
        "Versions": objects,
        "DeleteMarkers": markers,
    }
    s3.list_objects_v2.return_value = {"IsTruncated": False, "KeyCount": 0}
    s3.list_multipart_uploads.return_value = {"IsTruncated": False, "Uploads": uploads}
    s3.head_object.return_value = {"ContentLength": 2, "ETag": '"a123"', "LastModified": CREATED}
    s3.list_parts.return_value = {
        "IsTruncated": False,
        "Parts": [{"PartNumber": 1, "Size": 2, "ETag": '"e421"'}],
    }

    def abort(**params):
        assert params == REQUEST | uploads[0]
        uploads.clear()
        s3.list_parts.side_effect = _error("ListParts", "NoSuchUpload")

    s3.abort_multipart_upload.side_effect = abort

    def delete_objects(*, Delete, **params):
        assert params == REQUEST
        for row in Delete["Objects"]:
            (objects if row in objects else markers).remove(row)
        return {"Deleted": Delete["Objects"]}

    s3.delete_objects.side_effect = delete_objects

    def delete_bucket(**request):
        assert request == REQUEST and not (markers or objects or uploads)
        s3.get_bucket_tagging.side_effect = _error("GetBucketTagging", "NoSuchBucket")

    s3.delete_bucket.side_effect = delete_bucket
    check = Mock(return_value=True)

    def inspect():
        return data.inspect(session, **SCOPE, rows=rows)

    def remove(items):
        return data.remove(session, **SCOPE, items=items, journal=tmp_path / "member", check=check)

    def no_writes():
        for method in (
            ddb.update_table,
            ddb.delete_table,
            s3.abort_multipart_upload,
            s3.delete_object,
            s3.delete_objects,
            s3.delete_bucket,
        ):
            method.assert_not_called()

    return Namespace(**locals())


def test_member_snapshot_and_complete_removal_are_private_and_replay_safe(env):
    env.records.append({"pk": {"S": "private-item"}, "blob": {"B": b"secret"}})
    env.objects.append({"Key": "private-object-key", "VersionId": "private-version"})
    env.markers.append({"Key": "private-object-key", "VersionId": "private-marker"})
    env.uploads.append({"Key": "private-object-key", "UploadId": "private-upload"})
    items = env.inspect()
    table, bucket = items
    assert [row["count"] for row in items] == [1, 1]
    assert table["deletion_protection"] is True and bucket["deletion_protection"] is False
    assert bucket["uploads"] == bucket["delete_markers"] == 1
    assert "private-" not in json.dumps(items)
    env.no_writes()
    assert env.remove(items)
    assert env.remove(items)
    assert [a.args[0] for a in env.check.call_args_list] == [
        table,
        table,
        bucket,
        bucket,
        bucket,
        bucket,
    ]
    env.ddb.update_table.assert_called_once()
    env.ddb.delete_table.assert_called_once()
    env.s3.delete_bucket.assert_called_once()
    assert env.s3.delete_objects.call_count == 2
    env.s3.abort_multipart_upload.assert_called_once()
    for marker in env.tmp_path.iterdir():
        assert "private-" not in marker.read_text() and not marker.stat().st_mode & 0o077
    env.s3.put_bucket_encryption.assert_not_called()
    env.s3.delete_bucket_encryption.assert_not_called()


@pytest.mark.parametrize(
    "change",
    [
        "stack",
        "account",
        "mapping",
        "artifact",
        "tag",
        "lineage",
        "global",
        "replica",
        "stamp",
        "policy",
        "notification",
        "stream",
        "mfa",
        "lock",
        "replication",
        "upload",
        "external",
        "missing",
        "role",
        "history",
    ],
)
def test_conflicting_or_external_evidence_stops_before_any_member_write(env, change):
    items = env.inspect()
    if change == "stack":
        env.stack["StackStatus"] = "CREATE_COMPLETE"
    elif change == "account":
        env.services["sts"].get_caller_identity.return_value["Account"] = "000000000000"
    elif change == "mapping":
        env.cfn.list_stack_resources.return_value["StackResourceSummaries"][0][
            "PhysicalResourceId"
        ] = "new"
    elif change == "artifact":
        env.stack["Parameters"][0]["ParameterValue"] = BUCKET
    elif change == "tag":
        env.tags[0]["Value"] = "b" * 64
    elif change == "lineage":
        env.tags.append({"Key": "aws:cloudformation:logical-id", "Value": "AnotherTable"})
    elif change == "global":
        env.table["GlobalTableVersion"] = "1"
    elif change == "replica":
        env.table["Replicas"] = [{"RegionName": "us-east-1"}]
    elif change == "stamp":
        env.s3.list_buckets.return_value["Buckets"][0]["CreationDate"] = CREATED + timedelta(
            seconds=1
        )
    elif change == "policy":
        env.s3.get_bucket_policy.side_effect = None
    elif change == "notification":
        env.s3.get_bucket_notification_configuration.return_value["EventBridgeConfiguration"] = {}
    elif change == "stream":
        env.table["LatestStreamArn"] = ARN + "/stream/time"
        env.services["lambda"].list_event_source_mappings.return_value = {
            "EventSourceMappings": [{}]
        }
    elif change == "mfa":
        env.s3.get_bucket_versioning.return_value["MFADelete"] = "Enabled"
    elif change == "lock":
        env.s3.get_object_lock_configuration.side_effect = None
    elif change == "replication":
        env.s3.get_bucket_replication.side_effect = None
    elif change == "upload":
        env.uploads.append({"Key": "private-object-key", "UploadId": "unreviewed"})
    elif change == "external":
        env.ddb.describe_kinesis_streaming_destination.return_value[
            "KinesisDataStreamDestinations"
        ] = [{}]
    elif change == "missing":
        env.s3.get_bucket_tagging.side_effect = _error("GetBucketTagging", "NoSuchBucket")
    elif change == "role":
        env.check.return_value = False
    else:
        items[0].pop("proof")
        items[0]["tags"] = "match"
    with pytest.raises(FleetManagerError) as exc:
        env.remove(items)
    assert "private-" not in str(exc.value)
    env.no_writes()


@pytest.mark.parametrize("change", ["table", "object", "parts", "identity"])
def test_same_size_replacement_or_handler_drift_stops_all_writes(env, change):
    env.records.append({"pk": {"S": "private"}})
    env.objects.append({"Key": "secret", "VersionId": "v1"})
    env.uploads.append({"Key": "secret", "UploadId": "u1"})
    items = env.inspect()
    if change == "table":
        env.records[0]["pk"]["S"] = "changed"
    elif change == "object":
        env.objects[0]["VersionId"] = "v2"
    elif change == "parts":
        env.s3.list_parts.return_value["Parts"][0]["ETag"] = '"changed"'
    else:

        def swap(_):
            env.table["TableId"] = "f" + UUID[1:]
            return True

        env.check.side_effect = swap
    with pytest.raises(FleetManagerError):
        env.remove(items)
    env.no_writes()


@pytest.mark.parametrize("error_code", ["ResourceNotFoundException", "AccessDeniedException"])
def test_resource_policy_must_be_conclusively_absent(env, error_code):
    env.ddb.get_resource_policy.side_effect = _error("GetResourcePolicy", error_code)
    with pytest.raises(FleetManagerError) as exc:
        env.inspect()
    assert "private-" not in str(exc.value)
    env.no_writes()


@pytest.mark.parametrize("confirmed", [False, True])
def test_lost_table_delete_ack_never_reissues(env, confirmed):
    items = env.inspect()

    def lost(**kw):
        if confirmed:
            env.delete_table(**kw)
        raise _error("DeleteTable", "InternalServerError")

    env.ddb.delete_table.side_effect = lost
    with pytest.raises(FleetManagerError, match="unconfirmed"):
        env.remove(items)
    assert env.remove(items) is confirmed
    env.ddb.update_table.assert_called_once()
    env.ddb.delete_table.assert_called_once()
    if not confirmed:
        env.s3.delete_bucket.assert_not_called()


def test_interrupted_protection_change_requires_new_check_and_no_repeat(env):
    items = env.inspect()
    env.check.side_effect = [True, False]
    with pytest.raises(FleetManagerError):
        env.remove(items)
    env.ddb.update_table.assert_called_once()
    env.ddb.delete_table.assert_not_called()
    env.check.side_effect = None
    assert env.remove(items)
    env.ddb.update_table.assert_called_once()


def test_async_protection_and_delete_poll_before_continuing(env, capsys):
    items = env.inspect()

    def update(**args):
        env.update(**args)
        env.ddb.describe_table.side_effect = [
            {"Table": dict(env.table, TableStatus="UPDATING")},
            {"Table": env.table},
            {"Table": env.table},
        ]

    def delete(**args):
        env.ddb.describe_table.side_effect = [
            {"Table": dict(env.table, TableStatus="DELETING")},
            _error("DescribeTable", "ResourceNotFoundException"),
            _error("DescribeTable", "ResourceNotFoundException"),
        ]

    env.ddb.update_table.side_effect = update
    env.ddb.delete_table.side_effect = delete
    assert env.remove(items)
    assert "Disabling deletion protection" in capsys.readouterr().err


def test_unversioned_object_uses_etag_if_match(env):
    env.s3.get_bucket_versioning.return_value = {}
    env.s3.list_objects_v2.return_value = {
        "IsTruncated": False,
        "KeyCount": 1,
        "Contents": [{"Key": "private-object-key"}],
    }

    def delete(**params):
        assert params == REQUEST | {"Key": "private-object-key", "IfMatch": '"a123"'}
        env.s3.list_objects_v2.return_value = {"IsTruncated": False, "KeyCount": 0}

    env.s3.delete_object.side_effect = delete
    items = env.inspect()
    assert env.remove(items)
    env.s3.delete_object.assert_called_once()
    env.s3.delete_objects.assert_not_called()


def test_lost_version_batch_ack_and_tampered_journal(env):
    env.objects.append({"Key": "one", "VersionId": "1"})
    env.markers.append({"Key": "two", "VersionId": "2"})
    items = env.inspect()

    def lost(**params):
        env.delete_objects(**params)
        raise _error("DeleteObjects", "RequestTimeout")

    env.s3.delete_objects.side_effect = lost
    with pytest.raises(FleetManagerError):
        env.remove(items)
    marker = env.tmp_path / "member.data-1-0.json"
    saved = marker.read_text()
    damaged = json.loads(saved)
    damaged["action"][3] = "b" * 64
    marker.write_text(json.dumps(damaged))
    with pytest.raises(FleetManagerError):
        env.remove(items)
    env.s3.delete_objects.assert_called_once()
    marker.write_text(saved)
    env.s3.delete_objects.side_effect = env.delete_objects
    assert env.remove(items)
    assert env.s3.delete_objects.call_count == 2


def test_replaced_after_nonempty_scan_cannot_be_unprotected(env):
    env.records.append({"pk": {"S": "test"}})
    items = env.inspect()

    def stale(**kwargs):
        result = env.scan(**kwargs)
        if env.check.called and kwargs["Select"] == "ALL_ATTRIBUTES":
            env.table["TableId"] = "a" + UUID[1:]
        return result

    env.ddb.scan.side_effect = stale
    with pytest.raises(FleetManagerError):
        env.remove(items)
    env.no_writes()


def test_stale_member_stack_tags_stop_before_inspection(env):
    env.stack["Tags"][-1]["Value"] = "1" * 64
    with pytest.raises(FleetManagerError):
        env.inspect()
    env.ddb.scan.assert_not_called()
    env.no_writes()


def test_unconfirmed_protection_change_is_not_replayed(env):
    items = env.inspect()
    env.ddb.update_table.side_effect = _error("UpdateTable", "RequestTimeout")
    with pytest.raises(FleetManagerError, match="unconfirmed"):
        env.remove(items)
    assert env.remove(items) is False
    env.ddb.update_table.assert_called_once()
    env.ddb.delete_table.assert_not_called()


def test_rollback_allowed_only_for_preflight(env):
    env.stack.update(StackStatus="ROLLBACK_COMPLETE", EnableTerminationProtection=False)
    with pytest.raises(FleetManagerError):
        env.inspect()
    items = data.inspect(env.session, **SCOPE, rows=env.rows, rollback=True)
    with pytest.raises(FleetManagerError):
        env.remove(items)
    env.no_writes()
    env.stack["StackStatus"] = "DELETE_COMPLETE"
    assert env.remove(items)


@pytest.mark.parametrize("variant", ["exact", "different", "active", "extra", "incomplete"])
def test_ingestion_only_original_deleted_queue_and_prefix(env, variant):
    env.rows[0]["logical_id"] = "IngestionBucket"
    env.cfn.list_stack_resources.return_value["StackResourceSummaries"][0]["LogicalResourceId"] = (
        "IngestionBucket"
    )
    url = f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/original"
    env.cfn.describe_stack_resource.return_value = {
        "StackResourceDetail": {
            "StackId": STACK_ID,
            "LogicalResourceId": "IngestionQueue",
            "ResourceType": "AWS::SQS::Queue",
            "ResourceStatus": "DELETE_COMPLETE",
            "PhysicalResourceId": url,
        }
    }
    route = {
        "QueueArn": f"arn:aws:sqs:{REGION}:{ACCOUNT}:original",
        "Events": ["s3:ObjectCreated:*"],
        "Filter": {"Key": {"FilterRules": [{"Name": "Prefix", "Value": "ingest%2F"}]}},
    }
    env.s3.get_bucket_notification_configuration.return_value["QueueConfigurations"] = [route]
    result = {"ResponseMetadata": {"HTTPStatusCode": 200}, "QueueUrls": []}
    env.services["sqs"].list_queues.return_value = result
    items = env.inspect()
    if variant == "different":
        route["QueueArn"] += "-other"
    elif variant == "active":
        result["QueueUrls"] = [url]
    elif variant == "extra":
        env.s3.get_bucket_notification_configuration.return_value["TopicConfigurations"] = [{}]
    elif variant == "incomplete":
        result["NextToken"] = "more"
    if variant == "exact":
        assert env.remove(items)
        env.s3.put_bucket_notification_configuration.assert_not_called()
        env.services["sqs"].delete_queue.assert_not_called()
    else:
        with pytest.raises(FleetManagerError):
            env.remove(items)
        env.no_writes()

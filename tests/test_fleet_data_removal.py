import json
from argparse import Namespace
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock, call

import pytest
from botocore.exceptions import ClientError

from opencdr_deploy import fleet_data_removal as removal
from opencdr_deploy import fleet_purge
from opencdr_deploy.fleet_api import FleetManagerError

ACCOUNT = "111111111111"
REGION = "us-east-2"
STACK = "opencdr-fleet-manager-prod"
UUID = "11111111-2222-3333-4444-555555555555"
STACK_ID = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/{STACK}/{UUID}"
TABLE = STACK + "-status"
BUCKET = STACK + "-librarybucket-a1b2c3d4e5f6"
BUCKET_ARGS = {"Bucket": BUCKET, "ExpectedBucketOwner": ACCOUNT}
TABLE_ARN = f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/{TABLE}"
CREATED = datetime.now(UTC).replace(microsecond=0) - timedelta(hours=4)
DELETED = CREATED + timedelta(hours=2)
WINDOW = {
    "creation_started_at": (CREATED - timedelta(seconds=15)).isoformat(),
    "creation_completed_at": (CREATED + timedelta(seconds=15)).isoformat(),
}
LIVE = {
    "part": "fleet",
    "account_id": ACCOUNT,
    "region": REGION,
    "stage": "prod",
    "profile": "fixture",
    "stack_id": STACK_ID,
    "plan_sha256": "a" * 64,
    "source": "guided",
    "name": STACK,
}
DEAD = {**LIVE, "deleted_at": DELETED.isoformat()}
TABLE_ROW = {
    "logical_id": "StatusTable",
    "physical_id": TABLE,
    "type": removal.TABLE,
    "action": "retain",
    **WINDOW,
}
BUCKET_ROW = {
    "logical_id": "LibraryBucket",
    "physical_id": BUCKET,
    "type": removal.BUCKET,
    "action": "retain",
    **WINDOW,
}


def error(operation, code):
    return ClientError({"Error": {"Code": code, "Message": "provider-private-detail"}}, operation)


def tags(logical):
    return [
        {"Key": "aws:cloudformation:logical-id", "Value": logical},
        {"Key": "aws:cloudformation:stack-id", "Value": STACK_ID},
        {"Key": "aws:cloudformation:stack-name", "Value": STACK},
    ]


def trail_event(name="CreateBucket", *, when=CREATED, event_id=UUID, bucket=BUCKET):
    return {
        "EventName": name,
        "EventId": event_id,
        "EventTime": when,
        "CloudTrailEvent": json.dumps(
            {
                "eventName": name,
                "eventID": event_id,
                "eventSource": "s3.amazonaws.com",
                "awsRegion": REGION,
                "recipientAccountId": ACCOUNT,
                "eventTime": when.isoformat(),
                "requestParameters": {"bucketName": bucket},
                "userIdentity": {"invokedBy": "cloudformation.amazonaws.com"},
            }
        ),
    }


@pytest.fixture
def aws(monkeypatch):
    monkeypatch.setattr(removal, "sleep", lambda _: None)
    session = Mock(region_name=REGION)
    sts, ddb, s3, trail = Mock(), Mock(), Mock(), Mock()
    session.client.side_effect = lambda service, **_: {
        "sts": sts,
        "dynamodb": ddb,
        "s3": s3,
        "cloudtrail": trail,
    }[service]
    sts.get_caller_identity.return_value = {"Account": ACCOUNT}
    table = {
        "TableName": TABLE,
        "TableArn": TABLE_ARN,
        "TableId": UUID,
        "TableStatus": "ACTIVE",
        "CreationDateTime": CREATED,
        "DeletionProtectionEnabled": False,
    }
    ddb.describe_table.return_value = {"Table": table}
    ddb.list_tags_of_resource.return_value = {"Tags": tags("StatusTable")}
    ddb.scan.return_value = {"Items": []}
    s3.get_bucket_tagging.return_value = {"TagSet": tags("LibraryBucket")}
    s3.get_bucket_location.return_value = {"LocationConstraint": REGION}
    s3.get_bucket_versioning.return_value = {"Status": "Enabled"}
    s3.get_object_lock_configuration.side_effect = error(
        "GetObjectLockConfiguration", "ObjectLockConfigurationNotFoundError"
    )
    s3.get_bucket_replication.side_effect = error(
        "GetBucketReplication", "ReplicationConfigurationNotFoundError"
    )
    s3.list_buckets.return_value = {
        "Buckets": [{"Name": BUCKET, "BucketRegion": REGION, "CreationDate": DELETED}]
    }
    s3.list_object_versions.return_value = {"IsTruncated": False}
    s3.list_multipart_uploads.return_value = {"IsTruncated": False}
    s3.list_objects_v2.return_value = {"IsTruncated": False, "KeyCount": 0}
    s3.head_object.return_value = {}
    s3.list_parts.return_value = {"IsTruncated": False, "Parts": [{"PartNumber": 1}]}
    s3.delete_objects.side_effect = lambda **args: {"Deleted": args["Delete"]["Objects"]}
    trail.lookup_events.return_value = {"Events": [trail_event()]}
    return Namespace(session=session, sts=sts, ddb=ddb, s3=s3, trail=trail, table=table)


def one(aws, row, identity=LIVE):
    return removal.inventory(aws.session, identity, [row])[0]


def assert_no_storage_writes(aws):
    aws.ddb.delete_table.assert_not_called()
    aws.s3.abort_multipart_upload.assert_not_called()
    aws.s3.delete_objects.assert_not_called()
    aws.s3.delete_bucket.assert_not_called()


@pytest.fixture
def all_storage(aws):
    rows = [
        BUCKET_ROW
        | {"logical_id": logical, "physical_id": f"{STACK}-{logical.lower()}-a1b2c3d4e5f6"}
        for logical in sorted(removal.BUCKETS)
    ]
    names = {row["physical_id"]: row["logical_id"] for row in rows}
    aws.s3.get_bucket_tagging.side_effect = lambda Bucket, **_: {"TagSet": tags(names[Bucket])}

    def lookup(*, LookupAttributes, **_):
        bucket = LookupAttributes[0]["AttributeValue"]
        event_id = UUID[:-1] + str(list(names).index(bucket))
        return {"Events": [trail_event(bucket=bucket, event_id=event_id)]}

    def versions(**kwargs):
        if "KeyMarker" not in kwargs:
            return {
                "IsTruncated": True,
                "NextKeyMarker": "private/key",
                "NextVersionIdMarker": "current",
                "Versions": [{"Key": "private/key", "VersionId": "current"}],
            }
        return {
            "IsTruncated": False,
            "Versions": [{"Key": "private/key", "VersionId": "old"}],
            "DeleteMarkers": [{"Key": "private/deleted", "VersionId": "marker"}],
        }

    aws.trail.lookup_events.side_effect = lookup
    aws.s3.list_object_versions.side_effect = versions
    aws.s3.list_objects_v2.return_value = {
        "IsTruncated": False,
        "KeyCount": 1,
        "Contents": [{"Key": "private/key"}],
    }
    aws.s3.list_multipart_uploads.return_value = {
        "IsTruncated": False,
        "Uploads": [{"Key": "private/upload", "UploadId": "pending"}],
    }
    return [TABLE_ROW, *rows]


@pytest.mark.parametrize("phase", ["initial", "after-confirmation"])
def test_final_bucket_blocked_old_version_stops_all_storage(
    aws, all_storage, phase, tmp_path, monkeypatch
):
    if phase == "after-confirmation":
        items = removal.inventory(aws.session, DEAD, all_storage)
        assert "private/" not in json.dumps(items)
        saved = {"items": items, "placeholder": None}
        aws.s3.reset_mock()

    def metadata(*, Bucket, VersionId, **_):
        if Bucket == all_storage[-1]["physical_id"] and VersionId == "old":
            return {"ReplicationStatus": "REPLICA"}
        return {}

    aws.s3.head_object.side_effect = metadata
    with pytest.raises(FleetManagerError, match="protected"):
        if phase == "initial":
            monkeypatch.setattr(
                fleet_purge, "_lineage", lambda _session, _plan: (LIVE, all_storage)
            )
            fleet_purge.Preflight()(aws.session, {})
        else:
            fleet_purge._resume(
                tmp_path / "registry.json",
                Namespace(stack_id=STACK_ID),
                aws.session,
                DEAD,
                all_storage,
                saved,
                None,
            )
    for row in all_storage[1:]:
        args = {"Bucket": row["physical_id"], "ExpectedBucketOwner": ACCOUNT}
        aws.s3.list_multipart_uploads.assert_any_call(**args, MaxUploads=1000)
        aws.s3.list_parts.assert_any_call(
            **args, MaxParts=1, Key="private/upload", UploadId="pending"
        )
        aws.s3.list_objects_v2.assert_any_call(**args, MaxKeys=1000)
        aws.s3.list_object_versions.assert_any_call(
            **args, MaxKeys=1000, KeyMarker="private/key", VersionIdMarker="current"
        )
        for version in ("current", "old"):
            aws.s3.head_object.assert_any_call(**args, Key="private/key", VersionId=version)
    assert aws.s3.head_object.call_count == 2 * len(removal.BUCKETS)
    assert_no_storage_writes(aws)


@pytest.mark.parametrize(
    "operation",
    [
        "list_object_versions",
        "list_multipart_uploads",
        "list_parts",
        "list_objects_v2",
        "head_object",
    ],
)
def test_bucket_inventory_read_denied_is_redacted_and_prevents_all_writes(aws, operation):
    aws.s3.list_object_versions.return_value = {
        "IsTruncated": False,
        "Versions": [{"Key": "private/key", "VersionId": "v1"}],
    }
    aws.s3.list_multipart_uploads.return_value = {
        "IsTruncated": False,
        "Uploads": [{"Key": "private/upload", "UploadId": "pending"}],
    }
    getattr(aws.s3, operation).side_effect = error(operation, "AccessDenied")
    with pytest.raises(FleetManagerError, match="storage preflight") as exc:
        removal.inventory(aws.session, DEAD, [TABLE_ROW, BUCKET_ROW])
    assert "private" not in str(exc.value)
    assert_no_storage_writes(aws)


@pytest.mark.parametrize(
    ("operation", "page"),
    [
        ("list_object_versions", {"IsTruncated": False, "DeleteMarkers": [{"Key": "private/key"}]}),
        ("list_multipart_uploads", {"IsTruncated": True, "NextKeyMarker": "private/upload"}),
        ("list_objects_v2", {"IsTruncated": False, "KeyCount": 1}),
        (
            "list_objects_v2",
            {"IsTruncated": False, "KeyCount": 1, "Contents": [{"Key": "missing-version"}]},
        ),
    ],
)
def test_bucket_inventory_rejects_incomplete_listings(aws, operation, page):
    getattr(aws.s3, operation).return_value = page
    with pytest.raises(FleetManagerError, match="incomplete"):
        one(aws, BUCKET_ROW)
    assert_no_storage_writes(aws)


def test_unversioned_object_is_rechecked_before_any_bucket_mutation(aws):
    aws.s3.get_bucket_versioning.return_value = {}
    aws.s3.list_objects_v2.return_value = {
        "IsTruncated": False,
        "KeyCount": 1,
        "Contents": [{"Key": "private/key"}],
    }
    aws.s3.list_multipart_uploads.return_value = {
        "IsTruncated": False,
        "Uploads": [{"Key": "private/upload", "UploadId": "pending"}],
    }
    item = one(aws, BUCKET_ROW, DEAD)
    aws.s3.head_object.assert_called_once_with(**BUCKET_ARGS, Key="private/key")
    aws.s3.head_object.return_value = {"ReplicationStatus": "PENDING"}
    with pytest.raises(FleetManagerError, match="protected"):
        removal.remove(aws.session, DEAD, item)
    assert aws.s3.head_object.call_count == 2
    assert_no_storage_writes(aws)


def test_old_bucket_with_recent_stack_deletion_explains_cloudtrail_history_limit(aws):
    old = CREATED - timedelta(days=91)
    row = BUCKET_ROW | {
        "creation_started_at": old.isoformat(),
        "creation_completed_at": (old + timedelta(seconds=15)).isoformat(),
    }
    with pytest.raises(FleetManagerError, match="bucket creation window.*CloudTrail.*90-day"):
        one(aws, row, DEAD)
    aws.trail.lookup_events.assert_not_called()
    assert_no_storage_writes(aws)


def test_inventory_pins_two_kinds_and_ignores_stack_deleted_resources(aws):
    before = removal.inventory(
        aws.session, LIVE, [TABLE_ROW, BUCKET_ROW, BUCKET_ROW | {"action": "delete"}]
    )
    assert json.loads(json.dumps(before)) == before
    assert [(row["logical_id"], row["action"]) for row in before] == [
        ("LibraryBucket", "retain"),
        ("StatusTable", "retain"),
    ]
    assert before[1]["table_id"] == UUID
    aws.ddb.list_tags_of_resource.return_value = {"Tags": []}
    aws.s3.get_bucket_tagging.side_effect = error("GetBucketTagging", "NoSuchTagSet")
    assert removal.inventory(aws.session, DEAD, [TABLE_ROW, BUCKET_ROW]) == before
    aws.ddb.delete_table.assert_not_called()
    aws.s3.delete_bucket.assert_not_called()


@pytest.mark.parametrize(
    "row",
    [
        BUCKET_ROW | {"physical_id": f"opencdr-artifacts-{ACCOUNT}-{REGION}"},
        BUCKET_ROW | {"logical_id": "ArbitraryBucket"},
        TABLE_ROW | {"physical_id": "unrelated-table"},
    ],
)
def test_unmapped_storage_is_rejected_before_aws(aws, row):
    with pytest.raises(FleetManagerError):
        one(aws, row)
    aws.session.client.assert_not_called()


@pytest.mark.parametrize(
    "change",
    [
        {"DeletionProtectionEnabled": True},
        {"Replicas": [{"RegionName": "us-east-1"}]},
        {"GlobalTableVersion": "2019.11.21"},
        {"TableStatus": "UPDATING"},
        {"TableId": "00000000-0000-0000-0000-000000000000"},
        {"CreationDateTime": DELETED},
    ],
)
def test_changed_or_protected_table_is_not_deleted(aws, change):
    item = one(aws, TABLE_ROW)
    aws.table.update(change)
    with pytest.raises(FleetManagerError):
        removal.remove(aws.session, DEAD, item)
    aws.ddb.delete_table.assert_not_called()


def test_table_delete_verifies_immutable_id_then_waits_for_exact_absence(aws):
    item = one(aws, TABLE_ROW)
    aws.ddb.list_tags_of_resource.return_value = {"Tags": []}
    aws.ddb.describe_table.side_effect = [
        {"Table": aws.table},
        {"Table": aws.table},
        {"Table": aws.table | {"TableStatus": "DELETING"}},
        error("DescribeTable", "ResourceNotFoundException"),
        error("DescribeTable", "ResourceNotFoundException"),
    ]
    removal.remove(aws.session, DEAD, item)
    aws.ddb.delete_table.assert_called_once_with(TableName=TABLE_ARN)
    assert removal.absent(aws.session, DEAD, item)


def test_table_remove_rechecks_work_and_requires_completion_evidence(aws):
    registry_name = TABLE.removesuffix("status") + "agents"
    row = TABLE_ROW | {"logical_id": "RegistryTable", "physical_id": registry_name}
    aws.table.update(TableName=registry_name, TableArn=TABLE_ARN.replace(TABLE, registry_name))
    aws.ddb.list_tags_of_resource.return_value = {"Tags": tags("RegistryTable")}
    item = one(aws, row)
    with pytest.raises(FleetManagerError):
        removal.remove(aws.session, LIVE, item)
    aws.ddb.scan.return_value = {
        "Items": [
            {"id": {"S": "AGENT#fixture"}, "record_type": {"S": "AGENT"}, "enabled": {"BOOL": True}}
        ]
    }
    with pytest.raises(FleetManagerError, match="Disable registered Fleet agents"):
        removal.remove(aws.session, DEAD, item)
    aws.ddb.delete_table.assert_not_called()


def test_bucket_drains_version_pages_markers_and_multipart_under_expected_owner(aws):
    item = one(aws, BUCKET_ROW)
    old = {"Key": "library/file", "VersionId": "old"}
    null = {"Key": "library/file", "VersionId": "null"}
    marker = {"Key": "library/file", "VersionId": "marker"}
    upload = {"Key": "library/upload", "UploadId": "upload-fixture"}
    aws.s3.get_bucket_tagging.side_effect = [
        *[error("GetBucketTagging", "NoSuchTagSet") for _ in range(6)],
        error("GetBucketTagging", "NoSuchBucket"),
    ]
    aws.s3.list_object_versions.side_effect = [
        {
            "IsTruncated": True,
            "NextKeyMarker": "library/file",
            "NextVersionIdMarker": "old",
            "Versions": [old],
        },
        {"IsTruncated": False, "Versions": [null], "DeleteMarkers": [marker]},
        {"IsTruncated": False},
    ]
    aws.s3.list_multipart_uploads.side_effect = [
        {"IsTruncated": False, "Uploads": [upload]},
        {"IsTruncated": False},
    ]
    aws.s3.list_parts.side_effect = [
        {"IsTruncated": True, "Parts": [{"PartNumber": 1}]},
        error("ListParts", "NoSuchUpload"),
    ]
    removal.remove(aws.session, DEAD, item)
    aws.s3.list_object_versions.assert_any_call(
        **BUCKET_ARGS, MaxKeys=1000, KeyMarker="library/file", VersionIdMarker="old"
    )
    aws.s3.abort_multipart_upload.assert_called_once_with(**BUCKET_ARGS, **upload)
    assert aws.s3.list_parts.call_args_list == [call(**BUCKET_ARGS, **upload, MaxParts=1)] * 2
    assert aws.s3.delete_objects.call_args_list == [
        call(**BUCKET_ARGS, Delete={"Objects": [old, null], "Quiet": False}),
        call(**BUCKET_ARGS, Delete={"Objects": [marker], "Quiet": False}),
    ]
    aws.s3.delete_bucket.assert_called_once_with(**BUCKET_ARGS)


def test_unversioned_bucket_uses_current_object_inventory(aws):
    item = one(aws, BUCKET_ROW)
    obj = {"Key": "library/unversioned"}
    aws.s3.get_bucket_versioning.return_value = {}
    aws.s3.get_bucket_tagging.side_effect = [
        *[{"TagSet": tags("LibraryBucket")} for _ in range(4)],
        error("GetBucketTagging", "NoSuchBucket"),
    ]
    aws.s3.list_objects_v2.side_effect = [
        {"IsTruncated": False, "KeyCount": 1, "Contents": [obj]},
        {"IsTruncated": False, "KeyCount": 0},
    ]
    removal.remove(aws.session, DEAD, item)
    aws.s3.delete_objects.assert_called_once_with(
        **BUCKET_ARGS, Delete={"Objects": [obj], "Quiet": False}
    )


@pytest.mark.parametrize("scenario", ["mfa", "replication", "object-lock", "wrong-stack", "newer"])
def test_bucket_protection_or_lineage_drift_blocks_before_mutation(aws, scenario):
    item = one(aws, BUCKET_ROW)
    if scenario == "mfa":
        aws.s3.get_bucket_versioning.return_value = {"Status": "Enabled", "MFADelete": "Enabled"}
    elif scenario in ("replication", "object-lock"):
        operation = (
            aws.s3.get_bucket_replication
            if scenario == "replication"
            else aws.s3.get_object_lock_configuration
        )
        operation.side_effect = None
        operation.return_value = {}
    elif scenario == "wrong-stack":
        aws.s3.get_bucket_tagging.return_value = {
            "TagSet": tags("LibraryBucket")[:1]
            + [{"Key": "aws:cloudformation:stack-id", "Value": STACK_ID + "-other"}]
        }
    else:
        aws.s3.get_bucket_tagging.side_effect = error("GetBucketTagging", "NoSuchTagSet")
        aws.s3.list_buckets.return_value["Buckets"][0]["CreationDate"] = DELETED + timedelta(
            seconds=1
        )
    with pytest.raises(FleetManagerError):
        removal.remove(aws.session, DEAD, item)
    aws.s3.delete_objects.assert_not_called()
    aws.s3.delete_bucket.assert_not_called()
    aws.s3.abort_multipart_upload.assert_not_called()


def test_later_cloudtrail_deletion_blocks_tagless_bucket_inventory(aws):
    aws.s3.get_bucket_tagging.side_effect = error("GetBucketTagging", "NoSuchTagSet")
    aws.trail.lookup_events.side_effect = [
        {"Events": [trail_event("DeleteBucket", when=DELETED)], "NextToken": "next"},
        {"Events": [trail_event()]},
    ]
    with pytest.raises(FleetManagerError):
        one(aws, BUCKET_ROW, DEAD)
    aws.s3.delete_bucket.assert_not_called()


def test_partial_delete_result_keeps_bucket_and_redacts_provider_errors(aws):
    item = one(aws, BUCKET_ROW)
    version = {"Key": "private/object", "VersionId": "opaque"}
    aws.s3.list_object_versions.return_value = {"IsTruncated": False, "Versions": [version]}
    aws.s3.delete_objects.side_effect = None
    aws.s3.delete_objects.return_value = {
        "Deleted": [],
        "Errors": [{"Key": version["Key"], "Code": "AccessDenied", "Message": "private detail"}],
    }
    with pytest.raises(FleetManagerError, match="incomplete") as exc:
        removal.remove(aws.session, DEAD, item)
    assert "private" not in str(exc.value)
    aws.s3.delete_bucket.assert_not_called()


def test_bucket_ambiguous_absence_is_not_treated_as_removed(aws):
    item = one(aws, BUCKET_ROW)
    for code in ("404", "AccessDenied"):
        aws.s3.get_bucket_tagging.side_effect = error("GetBucketTagging", code)
        with pytest.raises(FleetManagerError) as exc:
            removal.absent(aws.session, DEAD, item)
        assert "provider-private-detail" not in str(exc.value)
    aws.s3.get_bucket_tagging.side_effect = error("GetBucketTagging", "NoSuchBucket")
    assert removal.absent(aws.session, DEAD, item)


def test_repeated_version_cursor_stops_before_any_bucket_mutation(aws):
    item = one(aws, BUCKET_ROW)
    aws.s3.list_object_versions.return_value = {
        "IsTruncated": True,
        "NextKeyMarker": "private/key",
        "NextVersionIdMarker": "opaque",
    }
    with pytest.raises(FleetManagerError, match="incomplete"):
        removal.remove(aws.session, DEAD, item)
    aws.s3.abort_multipart_upload.assert_not_called()
    aws.s3.delete_objects.assert_not_called()
    aws.s3.delete_bucket.assert_not_called()


def test_upload_disappearing_during_preflight_stops_before_abort(aws):
    aws.s3.list_multipart_uploads.return_value = {
        "IsTruncated": False,
        "Uploads": [{"Key": "private/upload", "UploadId": "pending"}],
    }
    aws.s3.list_parts.side_effect = error("ListParts", "NoSuchUpload")
    with pytest.raises(FleetManagerError, match="incomplete"):
        one(aws, BUCKET_ROW, DEAD)
    assert_no_storage_writes(aws)


def test_multipart_upload_with_remaining_parts_keeps_the_bucket(aws):
    item = one(aws, BUCKET_ROW)
    upload = {"Key": "library/upload", "UploadId": "opaque"}
    aws.s3.list_multipart_uploads.return_value = {"IsTruncated": False, "Uploads": [upload]}
    with pytest.raises(FleetManagerError, match="incomplete"):
        removal.remove(aws.session, DEAD, item)
    aws.s3.abort_multipart_upload.assert_called_once_with(**BUCKET_ARGS, **upload)
    aws.s3.delete_objects.assert_not_called()
    aws.s3.delete_bucket.assert_not_called()


@pytest.fixture
def notification_storage(aws):
    name = STACK + "-notifications"
    row = TABLE_ROW | {"logical_id": "NotificationTable", "physical_id": name}
    aws.table.update(
        TableName=name,
        TableArn=TABLE_ARN.replace(TABLE, name),
        AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"} for key in ("pk", "sk")],
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
    )
    aws.ddb.list_tags_of_resource.return_value = {"Tags": tags("NotificationTable")}
    aws.ddb.describe_time_to_live.return_value = {
        "TimeToLiveDescription": {"TimeToLiveStatus": "ENABLED", "AttributeName": "expires_at"}
    }
    aws.ssm = Mock()
    aws.ssm.describe_parameters.return_value = {"Parameters": []}
    original = aws.session.client.side_effect
    aws.session.client.side_effect = lambda service, **kw: (
        aws.ssm if service == "ssm" else original(service, **kw)
    )
    return row


def test_notification_table_exact_scope_no_parameter_values_or_deletes(aws, notification_storage):
    aws.ssm.describe_parameters.side_effect = [
        {"Parameters": [], "NextToken": "next"},
        {"Parameters": []},
        {"Parameters": []},
    ]
    item = one(aws, notification_storage)
    assert aws.ssm.describe_parameters.call_args.kwargs == {
        "ParameterFilters": [
            {
                "Key": "Name",
                "Option": "BeginsWith",
                "Values": ["/opencdr-fleet-manager/prod/notifications/"],
            }
        ],
        "NextToken": "next",
    }
    aws.ddb.describe_table.side_effect = [
        {"Table": aws.table},
        {"Table": aws.table},
        error("DescribeTable", "ResourceNotFoundException"),
    ]
    removal.remove(aws.session, DEAD, item)
    aws.ddb.delete_table.assert_called_once_with(TableName=aws.table["TableArn"])
    assert aws.ssm.describe_parameters.call_count == 3
    assert all(c[0] == "describe_parameters" for c in aws.ssm.method_calls)


@pytest.mark.parametrize(
    "block",
    ["credential", "no-access", "token-loop", "unknown", "ttl", "shape", "active", "wrong-stack"],
)
def test_notification_removal_rechecks_after_review(aws, notification_storage, block):
    item = one(aws, notification_storage)
    if block == "credential":
        aws.ssm.describe_parameters.return_value = {"Parameters": [{"Name": "redact-this"}]}
    elif block == "no-access":
        aws.ssm.describe_parameters.side_effect = error("DescribeParameters", "AccessDenied")
    elif block == "token-loop":
        aws.ssm.describe_parameters.return_value = {"Parameters": [], "NextToken": "same"}
    elif block == "unknown":
        aws.ddb.scan.return_value = {
            "Items": [
                {
                    "pk": {"S": "ATTEMPT#slack"},
                    "sk": {"S": "1"},
                    "kind": {"S": "test"},
                    "request_id": {"S": "1"},
                    "state": {"S": "unknown"},
                }
            ]
        }
    elif block == "ttl":
        aws.ddb.describe_time_to_live.return_value["TimeToLiveDescription"]["TimeToLiveStatus"] = (
            "DISABLED"
        )
    elif block == "shape":
        aws.table["KeySchema"].pop()
    else:
        target = {"slack": {"M": {}}} if block == "active" else {}
        aws.ddb.scan.return_value = {
            "Items": [
                {
                    "pk": {"S": "NOTIFICATIONS"},
                    "sk": {"S": "CONFIG"},
                    "stack_id": {"S": STACK_ID if block == "active" else STACK_ID + "-other"},
                    "targets": {"M": target},
                }
            ]
        }
    with pytest.raises(FleetManagerError) as info:
        removal.remove(aws.session, DEAD, item)
    assert "redact-this" not in str(info.value)
    assert "provider-private-detail" not in str(info.value)
    assert_no_storage_writes(aws)

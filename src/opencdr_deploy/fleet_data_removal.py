"""Remove the exact retained Fleet storage from an approved, completed uninstall.

The caller verifies the original CloudFormation resource mapping and completed
stack deletion, and journals the separate data removal approval and attempt.
"""

import json
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from re import escape
from time import sleep

from botocore.exceptions import BotoCoreError, ClientError

from . import guided_install as guide
from . import uninstall_safety
from .fleet_api import FleetManagerError, aws_client, verify_account
from .stackset_deploy import partition

TABLE = "AWS::DynamoDB::Table"
BUCKET = "AWS::S3::Bucket"
TABLES = {
    "LibraryTable": "library",
    "CaseTable": "cases",
    "DetectionTable": "detections",
    "RolloutTable": "rollouts",
    "RegistryTable": "agents",
    "StatusTable": "status",
    "ConfigurationTable": "configuration",
    "NotificationTable": "notifications",
}
BUCKETS = {"LibraryBucket", "CaseBucket", "DetectionBucket"}
ROW_KEYS = {"logical_id", "physical_id", "type", "action"}
WINDOW_KEYS = {"creation_started_at", "creation_completed_at"}
UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
MAX_PAGES = 1000
MAX_ITEMS = 100_000
MAX_TABLE_CHECKS = 61

CHANGED = "The original Fleet storage identity could not be verified."
PROTECTED = "Fleet storage is protected, replicated, or busy. Review it independently."
INCOMPLETE = "AWS returned an incomplete Fleet storage inventory or removal result."
PREFLIGHT = (
    "Could not finish the Fleet storage preflight. Check CloudTrail, DynamoDB and S3 read "
    "access, including object versions, multipart uploads, their parts and object metadata."
)
RECHECK = "Fleet storage removal is unconfirmed. Check the original operation before continuing."


def _require(condition, message=CHANGED):
    guide.require(condition, message)


@contextmanager
def _verify_response(message=RECHECK):
    try:
        yield
    except (BotoCoreError, ClientError, AttributeError, KeyError, OSError, TypeError, ValueError):
        raise FleetManagerError(message) from None


def _missing(error, operation, code):
    return error.operation_name == operation and error.response.get("Error", {}).get("Code") == code


def _scope(session, identity):
    account, region, stage = (identity[key] for key in ("account_id", "region", "stage"))
    _require(
        identity.get("part") == "fleet"
        and session.region_name == region
        and guide.matches(r"[0-9]{12}", account)
        and guide.matches(guide.REGION, region)
        and guide.matches(guide.STAGE, stage)
        and guide.matches(guide.SHA, identity.get("plan_sha256"))
    )
    stack = f"opencdr-fleet-manager-{stage}"
    prefix = f"arn:{partition(region)}:cloudformation:{region}:{account}:stack/{stack}/"
    stack_id = identity.get("stack_id")
    _require(
        isinstance(stack_id, str)
        and stack_id.startswith(prefix)
        and guide.matches(UUID, stack_id.removeprefix(prefix))
    )
    if "deleted_at" in identity:
        _require(_time(identity["deleted_at"]) <= datetime.now(UTC))
    return stack


def _time(value):
    stamp = datetime.fromisoformat(value) if isinstance(value, str) else value
    _require(isinstance(stamp, datetime) and stamp.utcoffset() is not None)
    return stamp.astimezone(UTC)


def _window(item):
    start, end = _time(item["creation_started_at"]), _time(item["creation_completed_at"])
    _require(start <= end <= datetime.now(UTC))
    return start, end


def _resource_pin(identity, stack, row):
    logical, name, kind = (row[key] for key in ("logical_id", "physical_id", "type"))
    _require(row["action"] == "retain")
    aws = partition(identity["region"])
    if kind == TABLE:
        _require(logical in TABLES and name == f"{stack}-{TABLES[logical]}")
        region, account = identity["region"], identity["account_id"]
        return f"arn:{aws}:dynamodb:{region}:{account}:table/{name}"
    _require(
        kind == BUCKET
        and logical in BUCKETS
        and guide.matches(guide.BUCKET, name)
        and not name.startswith("opencdr-artifacts-")
        and not name.endswith("--x-s3")
    )
    return f"arn:{aws}:s3:::{name}"


def _check_pin(identity, stack, item):
    keys = ROW_KEYS | WINDOW_KEYS | {"stack_id", "resource_arn", "created_at"}
    start, end = _window(item)
    if "deleted_at" in identity:
        _require(end <= _time(identity["deleted_at"]))
    lower = start if item["type"] == TABLE else start.replace(microsecond=0)
    _require(lower <= _time(item["created_at"]) <= end)
    if item.get("type") == TABLE:
        keys.add("table_id")
        _require(guide.matches(UUID, item.get("table_id")))
    else:
        keys.add("create_event_id")
        _require(guide.matches(UUID, item.get("create_event_id")))
    _require(
        set(item) == keys
        and item["stack_id"] == identity["stack_id"]
        and item["resource_arn"] == _resource_pin(identity, stack, item)
    )


def _lineage(tags, identity, stack, logical):
    expected = {
        "aws:cloudformation:stack-id": identity["stack_id"],
        "aws:cloudformation:stack-name": stack,
        "aws:cloudformation:logical-id": logical,
    }
    _require(isinstance(tags, list))
    observed = {}
    for tag in tags:
        key = tag["Key"]
        if key in expected:
            _require(key not in observed)
            observed[key] = tag["Value"]
    _require(all(expected[key] == value for key, value in observed.items()))
    return observed == expected


def _table_tags(ddb, arn):
    params, seen, tags = {"ResourceArn": arn}, set(), []
    for _ in range(16):
        page = ddb.list_tags_of_resource(**params)
        rows = page["Tags"]
        _require(isinstance(rows, list), INCOMPLETE)
        tags.extend(rows)
        token = page.get("NextToken")
        if token is None:
            return tags
        _require(isinstance(token, str) and token and token not in seen, INCOMPLETE)
        params["NextToken"] = token
        seen.add(token)
    raise FleetManagerError(INCOMPLETE)


def _describe_table(ddb, item):
    try:
        table = ddb.describe_table(TableName=item["resource_arn"])["Table"]
    except ClientError as error:
        if _missing(error, "DescribeTable", "ResourceNotFoundException"):
            return None
        raise
    created = _time(table["CreationDateTime"])
    start, end = _window(item)
    _require(
        table["TableName"] == item["physical_id"]
        and table["TableArn"] == item["resource_arn"]
        and guide.matches(UUID, table.get("TableId"))
        and ("table_id" not in item or table["TableId"] == item["table_id"])
        and start <= created <= end
        and ("created_at" not in item or created == _time(item["created_at"]))
    )
    return table


def _eligible_table(ddb, identity, stack, item):
    table = _describe_table(ddb, item)
    _require(table is not None)
    _require(
        table["TableStatus"] == "ACTIVE"
        and table.get("DeletionProtectionEnabled", False) is False
        and table.get("Replicas", []) == []
        and table.get("GlobalTableWitnesses", []) == []
        and "GlobalTableVersion" not in table
        and not any(
            index.get("IndexStatus") != "ACTIVE"
            for index in table.get("GlobalSecondaryIndexes", [])
        ),
        PROTECTED,
    )
    tagged = _lineage(_table_tags(ddb, item["resource_arn"]), identity, stack, item["logical_id"])
    _require(tagged or "deleted_at" in identity)
    if item["logical_id"] == "NotificationTable":
        uninstall_safety.notification_table_contract(ddb, table)
    return table


def _table_work(session, ddb, item):
    logical = item["logical_id"]
    if logical in uninstall_safety._FIELDS:
        uninstall_safety._check_work(ddb, item["resource_arn"], logical, stack_id=item["stack_id"])
    if logical == "NotificationTable":
        uninstall_safety.require_no_notification_parameters(session, item["physical_id"])


def _bucket_request(identity, item):
    return {"Bucket": item["physical_id"], "ExpectedBucketOwner": identity["account_id"]}


def _bucket_created(s3, identity, request):
    bucket = request["Bucket"]
    params = {"Prefix": bucket, "BucketRegion": identity["region"], "MaxBuckets": 1000}
    seen, matches = set(), []
    for _ in range(16):
        page = s3.list_buckets(**params)
        _require(isinstance(page["Buckets"], list), INCOMPLETE)
        matches.extend(row for row in page["Buckets"] if row["Name"] == bucket)
        token = page.get("ContinuationToken")
        if token is None:
            _require(len(matches) == 1 and matches[0]["BucketRegion"] == identity["region"])
            return _time(matches[0]["CreationDate"])
        _require(isinstance(token, str) and token and token not in seen, INCOMPLETE)
        seen.add(token)
        params["ContinuationToken"] = token
    raise FleetManagerError(INCOMPLETE)


def _bucket_create_event(trail, identity, item):
    name = item["physical_id"]
    start, end = _window(item)
    start = start.replace(microsecond=0)  # CloudTrail event times use whole seconds.
    now = datetime.now(UTC)
    _require(
        now - timedelta(days=90) <= start,
        "The Fleet bucket creation window begins outside CloudTrail's 90-day event history. "
        "OpenCDR cannot verify the original bucket. Keep the data and review its history.",
    )
    params = {
        "LookupAttributes": [{"AttributeKey": "ResourceName", "AttributeValue": name}],
        "StartTime": start,
        "EndTime": now,
        "MaxResults": 50,
    }
    seen, created = set(), []
    for _ in range(64):
        page = trail.lookup_events(**params)
        sleep(0.55)  # LookupEvents permits only two requests/second per account and Region.
        _require(isinstance(page["Events"], list), INCOMPLETE)
        for row in page["Events"]:
            if row["EventName"] not in ("CreateBucket", "DeleteBucket"):
                continue
            event = json.loads(row["CloudTrailEvent"])
            _require(
                event["eventName"] == row["EventName"]
                and event["eventID"] == row["EventId"]
                and event["eventSource"] == "s3.amazonaws.com"
                and event["awsRegion"] == identity["region"]
                and event["recipientAccountId"] == identity["account_id"]
                and event["requestParameters"]["bucketName"] == name
                and _time(event["eventTime"]) == _time(row["EventTime"])
            )
            if event.get("errorCode"):
                continue
            _require(
                event["eventName"] == "CreateBucket"
                and start <= _time(row["EventTime"]) <= end
                and event.get("userIdentity", {}).get("invokedBy") == "cloudformation.amazonaws.com"
                and guide.matches(UUID, row["EventId"])
            )
            created.append((_time(row["EventTime"]), row["EventId"]))
        token = page.get("NextToken")
        if token is None:
            _require(len(created) == 1)
            when, event_id = created[0]
            _require(
                "create_event_id" not in item
                or (item["create_event_id"] == event_id and _time(item["created_at"]) == when)
            )
            return when.isoformat(), event_id
        _require(isinstance(token, str) and token and token not in seen, INCOMPLETE)
        seen.add(token)
        params["NextToken"] = token
    raise FleetManagerError(INCOMPLETE)


def _bucket_exists(s3, identity, stack, item, request):
    # HeadBucket can return a generic 404. Only a typed absence on this scoped
    # read is evidence that the exact bucket name no longer exists.
    try:
        tags = s3.get_bucket_tagging(**request)["TagSet"]
    except ClientError as error:
        if _missing(error, "GetBucketTagging", "NoSuchBucket"):
            return False
        if not _missing(error, "GetBucketTagging", "NoSuchTagSet"):
            raise
        tags = []
    tagged = _lineage(tags, identity, stack, item["logical_id"])
    location = s3.get_bucket_location(**request)
    _require(
        "LocationConstraint" in location
        or location.get("ResponseMetadata", {}).get("HTTPStatusCode") == 200
    )
    region = location.get("LocationConstraint")
    resolved = "us-east-1" if region is None or region == "" else region
    _require(("eu-west-1" if resolved == "EU" else resolved) == identity["region"])
    if not tagged:
        prefix = f"{stack}-{item['logical_id'].lower()}"[:49].rstrip("-")
        _require(
            "deleted_at" in identity
            and "create_event_id" in item
            and guide.matches(escape(prefix) + r"-[a-z0-9]{12,13}", item["physical_id"])
            and (
                _time(item["created_at"])
                <= _bucket_created(s3, identity, request)
                <= _time(identity["deleted_at"])
            )
        )
    return True


def _require_unconfigured(check, request, operation, error_code):
    try:
        check(**request)
    except ClientError as error:
        if _missing(error, operation, error_code):
            return
        raise
    raise FleetManagerError(PROTECTED)


def _eligible_bucket(s3, identity, stack, item, request):
    _require(_bucket_exists(s3, identity, stack, item, request))
    version = s3.get_bucket_versioning(**request)
    status = version.get("Status")
    _require(
        version.get("MFADelete") in (None, "Disabled") and status in (None, "Enabled", "Suspended"),
        PROTECTED,
    )
    _require_unconfigured(
        s3.get_object_lock_configuration,
        request,
        "GetObjectLockConfiguration",
        "ObjectLockConfigurationNotFoundError",
    )
    _require_unconfigured(
        s3.get_bucket_replication,
        request,
        "GetBucketReplication",
        "ReplicationConfigurationNotFoundError",
    )
    return status


def _entries(operation, request, limit, *, fields, keys, cursors):
    """Read complete S3 listings without mutating data behind a cursor."""
    params, seen, found, rows = {**request, **limit}, set(), set(), []
    for _ in range(MAX_PAGES):
        page = operation(**params)
        _require(type(page.get("IsTruncated")) is bool, INCOMPLETE)
        for field in fields:
            entries = page.get(field, [])
            _require(isinstance(entries, list), INCOMPLETE)
            if field == "Contents":
                _require(
                    type(page.get("KeyCount")) is int and page["KeyCount"] == len(entries),
                    INCOMPLETE,
                )
            for entry in entries:
                _require(isinstance(entry, dict), INCOMPLETE)
                values = tuple(entry.get(key) for key in keys)
                _require(all(isinstance(value, str) and value for value in values), INCOMPLETE)
                _require(values not in found and len(found) < MAX_ITEMS, INCOMPLETE)
                found.add(values)
                rows.append((field, dict(zip(keys, values, strict=True))))
        if not page["IsTruncated"]:
            return rows
        cursor = tuple(page.get(response_name) for response_name, _ in cursors)
        _require(all(isinstance(value, str) and value for value in cursor), INCOMPLETE)
        _require(cursor not in seen, INCOMPLETE)
        seen.add(cursor)
        params.update(
            (request_name, value) for (_, request_name), value in zip(cursors, cursor, strict=True)
        )
    raise FleetManagerError(INCOMPLETE)


def _versions(s3, request):
    return _entries(
        s3.list_object_versions,
        request,
        {"MaxKeys": 1000},
        fields=("Versions", "DeleteMarkers"),
        keys=("Key", "VersionId"),
        cursors=(("NextKeyMarker", "KeyMarker"), ("NextVersionIdMarker", "VersionIdMarker")),
    )


def _uploads(s3, request):
    return _entries(
        s3.list_multipart_uploads,
        request,
        {"MaxUploads": 1000},
        fields=("Uploads",),
        keys=("Key", "UploadId"),
        cursors=(("NextKeyMarker", "KeyMarker"), ("NextUploadIdMarker", "UploadIdMarker")),
    )


def _current_objects(s3, request):
    return _entries(
        s3.list_objects_v2,
        request,
        {"MaxKeys": 1000},
        fields=("Contents",),
        keys=("Key",),
        cursors=(("NextContinuationToken", "ContinuationToken"),),
    )


def _bucket_contents(s3, request, status):
    """Check all pages before mutation. Keep object names out of the approval journal."""
    versions = _versions(s3, request)
    uploads = _uploads(s3, request)
    live = [entry for _, entry in _current_objects(s3, request)]
    objects = [entry for field, entry in versions if field == "Versions"]
    markers = [entry for field, entry in versions if field == "DeleteMarkers"]
    live_keys = {row["Key"] for row in live}
    version_keys = {row["Key"] for row in objects}
    if status is None:
        _require(not markers and all(row["VersionId"] == "null" for row in objects), INCOMPLETE)
        _require(version_keys <= live_keys, INCOMPLETE)
        objects = live
    else:
        # A delete marker can hide older versions, but every live key needs a version.
        _require(live_keys <= version_keys, INCOMPLETE)
    for _, upload in uploads:
        # Check the same read needed after abort. A vanished upload may have
        # completed since we listed it, so require a fresh inventory then.
        try:
            parts = s3.list_parts(**request, **upload, MaxParts=1)
        except ClientError as error:
            if _missing(error, "ListParts", "NoSuchUpload"):
                raise FleetManagerError(INCOMPLETE) from None
            raise
        _require(
            isinstance(parts, dict)
            and type(parts.get("IsTruncated")) is bool
            and isinstance(parts.get("Parts", []), list),
            INCOMPLETE,
        )
    for obj in objects:
        metadata = s3.head_object(**request, **obj)
        _require(isinstance(metadata, dict), INCOMPLETE)
        _require("ReplicationStatus" not in metadata, PROTECTED)
    return objects, markers, uploads


def _empty(s3, request):
    current = s3.list_objects_v2(**request, MaxKeys=1)
    return (
        current.get("IsTruncated") is False
        and current.get("KeyCount") == 0
        and current.get("Contents", []) == []
        and not _versions(s3, request)
        and not _uploads(s3, request)
    )


def _abort_upload(s3, request, upload):
    args = {**request, **upload}
    try:
        s3.abort_multipart_upload(**args)
    except ClientError as error:
        if not _missing(error, "AbortMultipartUpload", "NoSuchUpload"):
            raise
    try:
        parts = s3.list_parts(**args, MaxParts=1)
    except ClientError as error:
        if not _missing(error, "ListParts", "NoSuchUpload"):
            raise
    else:
        _require(parts.get("IsTruncated") is False and parts.get("Parts", []) == [], INCOMPLETE)


def _delete_batch(s3, request, objects):
    reply = s3.delete_objects(**request, Delete={"Objects": objects, "Quiet": False})
    deleted = reply.get("Deleted")
    _require(reply.get("Errors", []) == [] and isinstance(deleted, list), INCOMPLETE)
    expected = {(row["Key"], row.get("VersionId")) for row in objects}
    observed = {
        (row["Key"], row.get("VersionId") or row.get("DeleteMarkerVersionId")) for row in deleted
    }
    _require(observed == expected and len(deleted) == len(objects), INCOMPLETE)


def _remove_bucket(s3, trail, identity, stack, item):
    _bucket_create_event(trail, identity, item)
    request = _bucket_request(identity, item)
    status = _eligible_bucket(s3, identity, stack, item, request)

    def recheck():
        _require(_eligible_bucket(s3, identity, stack, item, request) == status, PROTECTED)

    objects, markers, uploads = _bucket_contents(s3, request, status)
    for _, upload in uploads:
        recheck()
        _abort_upload(s3, request, upload)
    for entries in (objects, markers):
        for start in range(0, len(entries), 1000):
            recheck()
            _delete_batch(s3, request, entries[start : start + 1000])
    recheck()
    _require(_empty(s3, request), INCOMPLETE)
    recheck()
    s3.delete_bucket(**request)
    _require(not _bucket_exists(s3, identity, stack, item, request), RECHECK)


def _remove_table(session, ddb, identity, stack, item):
    _eligible_table(ddb, identity, stack, item)
    _table_work(session, ddb, item)
    _eligible_table(ddb, identity, stack, item)
    ddb.delete_table(TableName=item["resource_arn"])
    for attempt in range(MAX_TABLE_CHECKS):
        observed = _describe_table(ddb, item)
        if observed is None:
            return
        _require(observed["TableStatus"] in ("ACTIVE", "DELETING"), RECHECK)
        if attempt + 1 < MAX_TABLE_CHECKS:
            sleep(5)
    raise FleetManagerError(RECHECK)


def inventory(session, identity, resources):
    """Pin retained storage using each row's verified CloudFormation creation window.

    After verified stack deletion, identity includes the original UTC deleted_at.
    """
    with _verify_response(PREFLIGHT):
        stack = _scope(session, identity)
        _require(isinstance(resources, list))
        items, logical_ids, physical_ids = [], set(), set()
        for row in resources:
            _require(isinstance(row, dict) and set(row) in (ROW_KEYS, ROW_KEYS | WINDOW_KEYS))
            _require(row["action"] in ("retain", "delete"))
            if row["action"] != "retain" or row["type"] not in (TABLE, BUCKET):
                continue
            start, end = _window(row)
            if "deleted_at" in identity:
                _require(end <= _time(identity["deleted_at"]))
            arn = _resource_pin(identity, stack, row)
            _require(row["logical_id"] not in logical_ids and arn not in physical_ids)
            logical_ids.add(row["logical_id"])
            physical_ids.add(arn)
            items.append(
                {
                    **row,
                    "creation_started_at": start.isoformat(),
                    "creation_completed_at": end.isoformat(),
                    "stack_id": identity["stack_id"],
                    "resource_arn": arn,
                }
            )
        verify_account(session, identity["account_id"])
        for item in items:
            if item["type"] == TABLE:
                ddb = aws_client(session, "dynamodb")
                table = _eligible_table(ddb, identity, stack, item)
                item.update(
                    table_id=table["TableId"],
                    created_at=_time(table["CreationDateTime"]).isoformat(),
                )
                _table_work(session, ddb, item)
            else:
                s3 = aws_client(session, "s3")
                created_at, event_id = _bucket_create_event(
                    aws_client(session, "cloudtrail"), identity, item
                )
                item.update(created_at=created_at, create_event_id=event_id)
                request = _bucket_request(identity, item)
                status = _eligible_bucket(s3, identity, stack, item, request)
                _bucket_contents(s3, request, status)
        return sorted(items, key=lambda item: item["logical_id"])


def remove(session, identity, item):
    """Remove one approved retained resource and verify its absence."""
    with _verify_response():
        stack = _scope(session, identity)
        _check_pin(identity, stack, item)
        _require(
            "deleted_at" in identity and _time(item["created_at"]) <= _time(identity["deleted_at"])
        )
        verify_account(session, identity["account_id"])
        if item["type"] == TABLE:
            _remove_table(session, aws_client(session, "dynamodb"), identity, stack, item)
        else:
            _remove_bucket(
                aws_client(session, "s3"), aws_client(session, "cloudtrail"), identity, stack, item
            )


def absent(session, identity, item):
    """Confirm typed absence. A denial or a replacement is an error."""
    with _verify_response():
        stack = _scope(session, identity)
        _check_pin(identity, stack, item)
        verify_account(session, identity["account_id"])
        if item["type"] == TABLE:
            return _describe_table(aws_client(session, "dynamodb"), item) is None
        s3 = aws_client(session, "s3")
        return not _bucket_exists(s3, identity, stack, item, _bucket_request(identity, item))

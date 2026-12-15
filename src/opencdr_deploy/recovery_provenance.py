"""Corroborate retained CREATEs when a StackSet member has no AWS lineage tags.

Only called after checking the exact approved template, physical mappings, role
and all six deployment tags. Never infer continuity from a bucket name, an
absence of DeleteBucket records, or a customer-controlled tag in isolation.
"""

import json
from datetime import UTC, datetime, timedelta
from time import sleep

from botocore.exceptions import BotoCoreError, ClientError

from . import stackset_deploy as deploy
from .fleet_api import FleetManagerError

_TABLE = "AWS::DynamoDB::Table"
_BUCKET = "AWS::S3::Bucket"
_UUID = r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"
_INVALID = "The creation evidence is incomplete or conflicts with the original rollout."
_HISTORY = "CloudTrail creation history is outside the 90-day lookup window. Keep the data."
_READ = "Cannot verify storage history. Check access to stack events, CloudTrail and ListBuckets."


def _check(ok, message=_INVALID):
    if not ok:
        raise FleetManagerError(message)


def _time(value):
    _check(isinstance(value, datetime) and value.utcoffset() is not None)
    return value.astimezone(UTC)


def _window(events, row):
    logical, name, kind = row["logical_id"], row["name"], row["type"]
    found = [e for e in events if e["LogicalResourceId"] == logical]
    _check(all(e["ResourceType"] == kind for e in found))
    ordered = sorted(found, key=lambda e: _time(e["Timestamp"]))
    _check(len(ordered) >= 3)
    *starts, terminal, retained = ordered
    # An in-flight CreateBucket can succeed just as another resource starts
    # rollback. Cancellation never substitutes for a successful AWS create event.
    _check(
        terminal["ResourceStatus"] == "CREATE_COMPLETE"
        or (
            kind == _BUCKET
            and logical == "IngestionBucket"
            and terminal["ResourceStatus"] == "CREATE_FAILED"
            and terminal.get("ResourceStatusReason") == "Resource creation cancelled"
        )
    )
    _check(
        retained["ResourceStatus"] == "DELETE_SKIPPED"
        and retained["PhysicalResourceId"] == terminal["PhysicalResourceId"] == name
        and all(
            e["ResourceStatus"] == "CREATE_IN_PROGRESS"
            and e.get("PhysicalResourceId") in (None, "", name)
            and e.get("ClientRequestToken") == terminal.get("ClientRequestToken")
            for e in starts
        )
        and starts[0].get("PhysicalResourceId") in (None, "")
        and any(e.get("PhysicalResourceId") == name for e in starts)
    )
    # Both CloudTrail event times and S3 bucket timestamps have second precision.
    return _time(starts[0]["Timestamp"]).replace(microsecond=0), _time(terminal["Timestamp"])


def _lookup(client, key, value, start, end):
    query = {
        "LookupAttributes": [{"AttributeKey": key, "AttributeValue": value}],
        "StartTime": start,
        "EndTime": end,
        "MaxResults": 50,
    }
    seen = set()
    for _ in range(64):
        page = client.lookup_events(**query)
        sleep(0.55)  # LookupEvents is limited to two requests per second.
        _check(isinstance(page["Events"], list))
        yield from page["Events"]
        token = page.get("NextToken")
        if token is None:
            return
        _check(isinstance(token, str) and token and token not in seen)
        seen.add(token)
        query["NextToken"] = token
    raise FleetManagerError("CloudTrail history is incomplete. Keep the original data.")


def _created(event, item, request, window, owner):
    account, region, role_name, role_id = owner
    start, end = window
    when = _time(item["EventTime"])
    actor = event["userIdentity"]
    issuer = actor["sessionContext"]["sessionIssuer"]
    _check(
        start <= when <= end
        and _time(datetime.fromisoformat(event["eventTime"])) == when
        and event["eventID"] == item["EventId"]
        and deploy.matches(_UUID, item["EventId"])
        and event["recipientAccountId"] == account
        and event["awsRegion"] == region
        and not event.get("errorMessage")
        and actor["invokedBy"] == "cloudformation.amazonaws.com"
        and actor["type"] == "AssumedRole"
        and actor["accountId"] == issuer["accountId"] == account
        and actor["principalId"].partition(":")[0] == role_id
        and deploy.matches(r"[\w+=,.@-]{2,64}", actor["principalId"].partition(":")[2])
        and actor["arn"]
        == f"arn:aws:sts::{account}:assumed-role/{role_name}/"
        + actor["principalId"].partition(":")[2]
        and event["eventSource"] == item["EventSource"]
        and issuer["type"] == "Role"
        and issuer["arn"] == f"arn:aws:iam::{account}:role/{role_name}"
        and issuer["userName"] == role_name
        and issuer["principalId"] == role_id
    )
    if request["type"] == _TABLE:
        table = event["responseElements"]["tableDescription"]
        _check(
            event["eventSource"] == "dynamodb.amazonaws.com"
            and table["tableId"] == request["identity"]
            and table.get("tableName", request["name"]) == request["name"],
            "The original DynamoDB table ID could not be confirmed.",
        )
    else:
        _check(event["eventSource"] == "s3.amazonaws.com")
    return item["EventId"]


def bucket_stamp(s3, name, region):
    """List only the reviewed prefix. An edited date can disqualify a bucket."""
    query = {"Prefix": name, "BucketRegion": region, "MaxBuckets": 1000}
    seen, matches = set(), []
    for _ in range(16):
        page = s3.list_buckets(**query)
        _check(isinstance(page["Buckets"], list))
        matches.extend(b for b in page["Buckets"] if b["Name"] == name)
        token = page.get("ContinuationToken")
        if token is None:
            _check(len(matches) == 1 and matches[0]["BucketRegion"] == region)
            return _time(matches[0]["CreationDate"])
        _check(isinstance(token, str) and token and token not in seen)
        seen.add(token)
        query["ContinuationToken"] = token
    raise FleetManagerError(_INVALID)


def _verify(session, account, region, stack_id, rows, role_name, role_id, stamps):
    cfn = session.client("cloudformation", config=deploy.CONFIG)
    events = deploy.pages(cfn.describe_stack_events, "StackEvents", StackName=stack_id)
    _check(events and all(e["StackId"] == stack_id for e in events))
    windows = {row["logical_id"]: _window(events, row) for row in rows}
    now = datetime.now(UTC)
    first = min(start for start, _ in windows.values())
    last = max(end for _, end in windows.values())
    _check(first >= now - timedelta(days=90), _HISTORY)
    _check(last <= now)
    owner = (account, region, role_name, role_id)
    trail = session.client("cloudtrail", config=deploy.CONFIG)
    created = {}
    tables = {r["name"]: r for r in rows if r["type"] == _TABLE}
    if tables:
        for item in _lookup(trail, "EventName", "CreateTable", first, last):
            event = json.loads(item["CloudTrailEvent"])
            _check(item["EventName"] == event["eventName"] == "CreateTable")
            # Glue also emits CreateTable in the same deployment.
            _check(event["eventSource"] == item["EventSource"])
            if event.get("errorCode") or event["eventSource"] != "dynamodb.amazonaws.com":
                continue
            row = tables.get(event["requestParameters"]["tableName"])
            if row is None:
                continue
            logical = row["logical_id"]
            _check(logical not in created)
            created[logical] = _created(event, item, row, windows[logical], owner)
    for row in rows:
        if row["type"] != _BUCKET:
            continue
        logical, name = row["logical_id"], row["name"]
        start, end = windows[logical]
        for item in _lookup(trail, "ResourceName", name, start, now):
            if item["EventName"] not in ("CreateBucket", "DeleteBucket"):
                continue
            event = json.loads(item["CloudTrailEvent"])
            _check(item["EventName"] == event["eventName"])
            if event.get("errorCode"):
                continue
            _check(
                event["eventName"] == "CreateBucket"
                and event["requestParameters"]["bucketName"] == name
                and logical not in created,
                "Bucket deletion or another creation was recorded. Do not reuse this bucket.",
            )
            created[logical] = _created(event, item, row, (start, end), owner)
        stamp = bucket_stamp(session.client("s3", config=deploy.CONFIG), name, region)
        _check(start <= stamp <= end, "Bucket date differs from the original creation window.")
        stamps[logical] = stamp.isoformat()
    _check(
        created.keys() == windows.keys() and len(set(created.values())) == len(rows),
        "Missing or ambiguous CloudTrail creation records. Keep the data and check again later.",
    )
    return created


def verify(session, *, account, region, stack_id, rows, role_name, role_id, stamps=None):
    """Return original AWS creation event IDs for the private review receipt."""
    try:
        return _verify(
            session,
            account,
            region,
            stack_id,
            rows,
            role_name,
            role_id,
            stamps if stamps is not None else {},
        )
    except (ClientError, BotoCoreError) as error:
        operation = getattr(error, "operation_name", "")
        if operation in ("LookupEvents", "DescribeStackEvents", "ListBuckets"):
            raise FleetManagerError(
                f"Cannot read {operation} in {account}. Check AWS access."
            ) from None
        raise FleetManagerError(_READ) from None
    except (KeyError, TypeError, ValueError, AttributeError, OSError, OverflowError):
        raise FleetManagerError(_INVALID) from None

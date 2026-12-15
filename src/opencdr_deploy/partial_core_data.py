"""Reviewed, permanent removal of one failed Core member's retained storage.

The controller pins the entire review, checks the original deployment and recovery
lock, and obtains explicit approval (including contents and deletion protection).
Stop all writers and consumers first. AWS does not offer an atomic scan-and-delete.
No row, object key or upload ID is written to the review or the private journal.
"""

import base64
import hashlib
import json
import os
import sys
from copy import deepcopy
from pathlib import Path
from time import sleep

from . import core_recovery_import, recovery_provenance, recovery_storage, uninstall_safety
from . import fleet_data_removal as fleet
from . import guided_install as guide
from . import stackset_deploy as deploy
from .fleet_api import FleetManagerError

_CHANGED = "Failed Core storage differs from the approved review. Keep the data and investigate."
_BUSY = "Core storage is replicated, locked or in use. Stop and review it independently."
_READ = "Could not verify the complete failed Core storage inventory. Check read access."
_UNKNOWN = (
    "Core removal is unconfirmed. Check the original attempt and resume only this review. "
    "Keep its private journal, including any deletion protection change."
)
_FIELDS = {
    "count",
    "delete_markers",
    "uploads",
    "deletion_protection",
    "versioning",
    "content_sha256",
}
_EMPTY = deploy.digest([])
_WAIT = object()


def _require(ok, message=_CHANGED):
    if not ok:
        raise FleetManagerError(message)


def _scope(session, account, region, stack_id, rows, *, rollback=False):
    recovery_storage.require_ownership(rows)
    _require(
        deploy.matches(deploy.ACCOUNT, account)
        and deploy.matches(deploy.REGION, region)
        and session.region_name == region
        and all(row["tags"] == "history" for row in rows)
        and len({r["proof"]["event_id"] for r in rows}) == len(rows)
    )
    name = recovery_storage._stack_name(stack_id, account, region)
    _require(
        session.client("sts", config=deploy.CONFIG).get_caller_identity()["Account"] == account
    )
    cfn = session.client("cloudformation", config=deploy.CONFIG)
    response = cfn.describe_stacks(StackName=stack_id)
    (stack,) = response["Stacks"]
    tags = recovery_storage._tag_map(stack["Tags"])
    _require(
        len(tags) == 6
        and tags["opencdr:manager"] == "opencdr-deploy-stacksets-v1"
        and deploy.matches(r"[a-f0-9]{32}", tags["opencdr:created-by-plan"])
        and tags["opencdr:created-by-plan"] == tags["opencdr:last-plan"]
        and all(
            deploy.matches(deploy.HASH, tags[key])
            for key in ("opencdr:scope", "opencdr:release-sha256", "opencdr:template-sha256")
        )
        and all(row["proof"]["tag_sha256"] == deploy.digest(tags) for row in rows)
    )
    artifacts = [
        p["ParameterValue"] for p in stack["Parameters"] if p["ParameterKey"] == "ArtifactBucket"
    ]
    _require(
        not response.get("NextToken")
        and stack["StackId"] == stack_id
        and stack["StackName"] == name
        and type(rollback) is bool
        and stack["StackStatus"] == ("ROLLBACK_COMPLETE" if rollback else "DELETE_COMPLETE")
        and (
            not rollback
            or (not stack.get("RoleARN") and stack.get("EnableTerminationProtection") is False)
        )
        and not stack.get("ParentId")
        and not stack.get("RootId")
        and len(artifacts) == 1
        and deploy.matches(deploy.BUCKET, artifacts[0])
    )
    records = deploy.pages(cfn.list_stack_resources, "StackResourceSummaries", StackName=stack_id)
    for row in rows:
        (record,) = [r for r in records if r["LogicalResourceId"] == row["logical_id"]]
        _require(
            record.get("StackId", stack_id) == stack_id
            and record.get("StackName", name) == name
            and record["ResourceType"] == row["type"]
            and record["PhysicalResourceId"] == row["name"]
            and record["ResourceStatus"] == "DELETE_SKIPPED"
            and (row["type"] != fleet.BUCKET or row["name"] != artifacts[0])
        )


def _hash(value):
    # DynamoDB wire values use bytes for B/BS. No stringification of arbitrary objects.
    def binary(obj):
        return base64.b64encode(obj).decode("ascii")

    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), default=binary)
    return hashlib.sha256(raw.encode()).hexdigest()


def _scan(ddb, arn, select):
    params = {"TableName": arn, "ConsistentRead": True, "Select": select}
    count, seen, hashes = 0, set(), []
    for _ in range(fleet.MAX_PAGES):
        page = ddb.scan(**params)
        size = page["Count"]
        _require(type(size) is int and 0 <= size <= fleet.MAX_ITEMS - count, _READ)
        count += size
        if select == "ALL_ATTRIBUTES":
            _require(isinstance(page["Items"], list) and len(page["Items"]) == size, _READ)
            hashes.extend(_hash(row) for row in page["Items"])
        token = page.get("LastEvaluatedKey")
        if token is None or token == {}:
            return count, deploy.digest(sorted(hashes))
        _require(isinstance(token, dict) and _hash(token) not in seen, _READ)
        seen.add(_hash(token))
        params["ExclusiveStartKey"] = token
    raise FleetManagerError(_READ)


def _unconfigured(call, params, operation, code):
    try:
        fleet._require_unconfigured(call, params, operation, code)
    except FleetManagerError:
        raise FleetManagerError(_BUSY) from None


def _table(session, ddb, arn, row, table):
    protection = table["DeletionProtectionEnabled"]
    _require(
        type(protection) is bool
        and not table.get("GlobalTableWitnesses")
        and all(i["IndexStatus"] == "ACTIVE" for i in table.get("GlobalSecondaryIndexes", [])),
        _BUSY,
    )
    _unconfigured(
        ddb.get_resource_policy,
        {"ResourceArn": arn},
        "GetResourcePolicy",
        "PolicyNotFoundException",
    )
    destinations = ddb.describe_kinesis_streaming_destination(TableName=row["name"])
    _require(
        destinations["TableName"] == row["name"]
        and destinations.get("KinesisDataStreamDestinations", []) == [],
        _BUSY,
    )
    stream = table.get("LatestStreamArn")
    _require(not table.get("StreamSpecification", {}).get("StreamEnabled") or stream, _BUSY)
    if stream:
        _require(stream.startswith(arn + "/stream/"))
        mappings = session.client("lambda", config=deploy.CONFIG).list_event_source_mappings(
            EventSourceArn=stream
        )
        _require(mappings["EventSourceMappings"] == [] and not mappings.get("NextMarker"), _BUSY)
    count, content = _scan(ddb, arn, "COUNT")
    if count:
        if row["logical_id"] in uninstall_safety._FIELDS:
            uninstall_safety._check_work(ddb, arn, row["logical_id"])
        size, content = _scan(ddb, arn, "ALL_ATTRIBUTES")
        _require(size == count)
    return dict(
        row,
        deletion_protection=protection,
        count=count,
        content_sha256=content,
        delete_markers=0,
        uploads=0,
        versioning=None,
    )


def _parts(s3, request, upload):
    params = {**request, **upload, "MaxParts": 1000}
    parts = []
    for _ in range(10):
        page = s3.list_parts(**params)
        _require(
            type(page["IsTruncated"]) is bool and isinstance(page.get("Parts", []), list), _READ
        )
        for part in page.get("Parts", []):
            _require(part["PartNumber"] > (parts[-1][0] if parts else 0), _READ)
            parts.append((part["PartNumber"], part["Size"], part["ETag"]))
        if not page["IsTruncated"]:
            return parts
        _require(parts and page["NextPartNumberMarker"] == parts[-1][0], _READ)
        params["PartNumberMarker"] = parts[-1][0]
    raise FleetManagerError(_READ)


def _chain(actions):
    # Each claimed removal discloses only a hash of its batch and the tail pin.
    # A restart validates the chain back to the explicitly approved inventory.
    tail = _EMPTY
    for field, batch, pin in reversed(actions):
        tail = deploy.digest([field, len(batch), pin, tail])
    return tail


def _bucket(s3, request, row):
    version = s3.get_bucket_versioning(**request)
    status = version.get("Status")
    _require(version.get("MFADelete") in (None, "Disabled") and status in (None, "Enabled"), _BUSY)
    _unconfigured(
        s3.get_object_lock_configuration,
        request,
        "GetObjectLockConfiguration",
        "ObjectLockConfigurationNotFoundError",
    )
    _unconfigured(
        s3.get_bucket_replication,
        request,
        "GetBucketReplication",
        "ReplicationConfigurationNotFoundError",
    )
    objects, markers, uploads = fleet._bucket_contents(s3, request, status)
    actions = []
    for _, upload in sorted(uploads, key=deploy.digest):
        actions.append(("uploads", [upload], deploy.digest([upload, _parts(s3, request, upload)])))
    immutable = []
    for obj in sorted(objects, key=deploy.digest):
        if obj.get("VersionId", "null") != "null":
            immutable.append(obj)
            continue
        head = s3.head_object(**request, **obj)
        _require("ReplicationStatus" not in head and head["ETag"] and head["ETag"] != "*", _BUSY)
        action = dict(obj, IfMatch=head["ETag"])
        pin = deploy.digest([action, head["ContentLength"], head["LastModified"].isoformat()])
        actions.append(("count", [action], pin))
    for field, entries in (
        ("count", immutable),
        ("delete_markers", sorted(markers, key=deploy.digest)),
    ):
        for start in range(0, len(entries), 1000):
            batch = entries[start : start + 1000]
            actions.append((field, batch, deploy.digest(batch)))
    snapshot = dict(
        row,
        deletion_protection=False,
        count=len(objects),
        content_sha256=_chain(actions),
        delete_markers=len(markers),
        uploads=len(uploads),
        versioning=status,
    )
    return snapshot, actions


def _observe(session, account, region, stack_id, item):
    row = {key: val for key, val in item.items() if key not in _FIELDS}
    kind, name = row["type"], row["name"]
    service = "dynamodb" if kind == fleet.TABLE else "s3"
    client = session.client(service, config=deploy.CONFIG)
    if kind == fleet.TABLE:
        table = recovery_storage._probe(client, kind, account, name)
        if table is None:
            return None, None
        arn = f"arn:{deploy.partition(region)}:dynamodb:{region}:{account}:table/{name}"
        _require(
            table["TableName"] == name
            and table["TableArn"] == arn
            and table["TableId"] == row["identity"]
            and table.get("Replicas", []) == []
            and "GlobalTableVersion" not in table
            and table.get("GlobalTableWitnesses", []) == []
        )
        if table["TableStatus"] in ("UPDATING", "DELETING"):
            return _WAIT, table["TableStatus"]
        _require(table["TableStatus"] == "ACTIVE", _BUSY)
        tags = fleet._table_tags(client, arn)
        recovery_storage._lineage(tags, [stack_id], row["logical_id"])
        _require(deploy.digest(recovery_storage._deployment(tags)) == row["proof"]["tag_sha256"])
        snapshot = _table(session, client, arn, row, table)
        if snapshot["deletion_protection"]:
            return snapshot, (
                "unprotect",
                lambda: client.update_table(TableName=arn, DeletionProtectionEnabled=False),
            )
        return snapshot, ("delete", lambda: client.delete_table(TableName=arn))

    identity, _, tags = recovery_storage._evidence(
        client, kind, account, region, name, [stack_id], row["logical_id"]
    )
    if not identity:
        return None, None
    _require(
        identity == row["identity"]
        and deploy.digest(tags) == row["proof"]["tag_sha256"]
        and recovery_provenance.bucket_stamp(client, name, region).isoformat()
        == row["proof"]["bucket_stamp"]
    )
    request = {"Bucket": name, "ExpectedBucketOwner": account}
    if row["logical_id"] == "IngestionBucket":
        # The original deleted queue may still be named. Never edit its route.
        core_recovery_import._notifications(
            session,
            session.client("cloudformation", config=deploy.CONFIG),
            {
                "account_id": account,
                "region": region,
                "source_stack_id": stack_id,
                "inventory": [row],
            },
        )
    else:
        _unconfigured(client.get_bucket_policy, request, "GetBucketPolicy", "NoSuchBucketPolicy")
        notices = client.get_bucket_notification_configuration(**request)
        _require(
            notices.get("ResponseMetadata", {}).get("HTTPStatusCode") == 200
            and not set(notices).difference({"ResponseMetadata"}),
            _BUSY,
        )
    snapshot, actions = _bucket(client, request, row)
    if not actions:
        _require(fleet._empty(client, request), _CHANGED)
        return snapshot, ("delete", lambda: client.delete_bucket(**request))
    field, batch, pin = actions[0]

    def drain():
        if field == "uploads":
            fleet._abort_upload(client, request, batch[0])
        elif "IfMatch" in batch[0]:
            client.delete_object(**request, **batch[0])
        else:
            fleet._delete_batch(client, request, batch)

    return snapshot, ([field, len(batch), pin, _chain(actions[1:])], drain)


def inspect(session, *, account, region, stack_id, rows, rollback=False):
    """Check the entire member without mutations. Only digests and counts leave memory."""
    with fleet._verify_response(_READ):
        _scope(session, account, region, stack_id, rows, rollback=rollback)
        result = []
        for row in sorted(rows, key=lambda r: r["logical_id"]):
            item, _ = _observe(session, account, region, stack_id, row)
            _require(isinstance(item, dict))
            result.append(item)
        return deepcopy(result)


def _advance(item, step):
    """Derive the only permitted result of a single private write claim."""
    _require(item is not None)
    if step == "unprotect":
        _require(item["type"] == fleet.TABLE and item["deletion_protection"] is True)
        return dict(item, deletion_protection=False)
    if step == "delete":
        _require(
            item["deletion_protection"] is False
            and (
                item["type"] == fleet.TABLE
                or (
                    item["count"] == item["uploads"] == item["delete_markers"] == 0
                    and item["content_sha256"] == _EMPTY
                )
            )
        )
        return None
    _require(isinstance(step, list) and len(step) == 4)
    field, n, pin, tail = step
    _require(
        item["type"] == fleet.BUCKET
        and field in ("count", "uploads", "delete_markers")
        and type(n) is int
        and 0 < n <= item[field]
        and deploy.matches(deploy.HASH, pin)
        and deploy.matches(deploy.HASH, tail)
        and deploy.digest(step) == item["content_sha256"]
    )
    return {**item, field: item[field] - n, "content_sha256": tail}


def _path(prefix, index, step):
    return prefix.with_name(f"{prefix.name}.data-{index}-{step}.json")


def _read(prefix, index, pin, item):
    number, expected, before = 0, item, None
    while os.path.lexists(path := _path(prefix, index, number)):
        marker = guide.read_json(path, private=True)
        _require(
            deploy.digest(marker)
            == deploy.digest(
                {"review": pin, "item": index, "step": number, "action": marker["action"]}
            )
        )
        before, expected = expected, _advance(expected, marker["action"])
        number += 1
    return number, before, expected


def _claim(prefix, index, pin, number, action):
    path = _path(prefix, index, number)
    guide.private_write(path, {"review": pin, "item": index, "step": number, "action": action})
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def _ready(live, op, expected, before):
    if live is _WAIT:
        _require(
            before is not None
            and (
                (op == "DELETING" and expected is None)
                or (op == "UPDATING" and expected is not None and before["deletion_protection"])
            )
        )
        return False
    if live is not None and live == before:
        # Claimed but not observed. Never replay even after an interrupted request.
        return False
    _require(live == expected)
    return True


def _settled(session, account, region, stack_id, item, expected, before):
    attempts = fleet.MAX_TABLE_CHECKS if item["type"] == fleet.TABLE else 1
    for attempt in range(attempts):
        live, op = _observe(session, account, region, stack_id, item)
        if _ready(live, op, expected, before):
            return True
        if attempt + 1 < attempts:
            sleep(5)
    return False


def remove(session, *, account, region, stack_id, items, journal, check):
    """Run only from the explicit permanent-removal controller. False means unresolved."""
    with fleet._verify_response(_UNKNOWN):
        _require(isinstance(items, list) and items and callable(check))
        rows = [{k: v for k, v in item.items() if k not in _FIELDS} for item in items]
        _scope(session, account, region, stack_id, rows)
        _require(items == sorted(items, key=lambda r: r["logical_id"]))
        prefix = Path(journal)
        pin = deploy.digest([account, region, stack_id, items])
        steps = []
        for index, item in enumerate(items):
            _require(
                type(item["deletion_protection"]) is bool
                and all(
                    type(item[k]) is int and item[k] >= 0
                    for k in ("count", "delete_markers", "uploads")
                )
                and deploy.matches(deploy.HASH, item["content_sha256"])
                and item["versioning"] in (None, "Enabled")
            )
            number, before, expected = _read(prefix, index, pin, item)
            if not _settled(session, account, region, stack_id, item, expected, before):
                return False
            steps.append((number, expected))

        for index, (number, expected) in enumerate(steps):
            item = items[index]
            while expected is not None:
                # External authority is independent of the local journal. Observe
                # again after the callback, including data changes during its reads.
                _require(check(deepcopy(item)) is True)
                live, op = _observe(session, account, region, stack_id, item)
                _require(live == expected)
                # Nonempty inventories can take multiple paginated reads. A table
                # ARN or bucket name can survive replacement during those reads.
                if live["count"] or live["uploads"] or live["delete_markers"]:
                    kind, name = item["type"], item["name"]
                    client = session.client(
                        "s3" if kind == fleet.BUCKET else "dynamodb", config=deploy.CONFIG
                    )
                    identity, _, tags = recovery_storage._evidence(
                        client, kind, account, region, name, [stack_id], item["logical_id"]
                    )
                    _require(
                        identity == item["identity"]
                        and deploy.digest(tags) == item["proof"]["tag_sha256"]
                    )
                    if kind == fleet.BUCKET:
                        _require(
                            recovery_provenance.bucket_stamp(client, name, region).isoformat()
                            == item["proof"]["bucket_stamp"]
                        )
                action, submit = op
                after = _advance(expected, action)
                label = (
                    "Disabling deletion protection"
                    if action == "unprotect"
                    else "Removing resource"
                    if action == "delete"
                    else "Removing reviewed contents"
                )
                print(
                    f"{account} [{index + 1}/{len(items)}] {item['logical_id']} · {label}",
                    file=sys.stderr,
                    flush=True,
                )
                _claim(prefix, index, pin, number, action)
                submit()
                if not _settled(session, account, region, stack_id, item, after, expected):
                    return False
                number, expected = number + 1, after
        for item in items:
            live, _ = _observe(session, account, region, stack_id, item)
            _require(live is None)
        return True

"""Read-only evidence for an all-failed Core rollout with an archive name collision.

The controller verifies the original StackSet, roster, roles and caller before
each inspection. A failed create, cancellation or DELETE_SKIPPED alone does not
prove absence. The pre-existing archive is never counted as removable storage.
"""

from re import escape

from botocore.exceptions import BotoCoreError, ClientError

from . import recovery_storage
from . import stackset_deploy as deploy
from .fleet_api import FleetManagerError
from .stackset_recovery import ARCHIVE_RELEASE

_TABLE = "AWS::DynamoDB::Table"
_BUCKET = "AWS::S3::Bucket"
_STACK = "AWS::CloudFormation::Stack"
_GENERATED = {"CaseBucket", "LibraryBucket"}
_STOP = "Archive conflict or storage absence could not be verified. Keep the failed rollout."
_ERRORS = (
    BotoCoreError,
    ClientError,
    KeyError,
    TypeError,
    ValueError,
    OSError,
    AttributeError,
    IndexError,
)


def _check(condition):
    if not condition:
        raise FleetManagerError(_STOP)


def _outside(s3, account, region, name):
    reply = s3.get_bucket_location(Bucket=name, ExpectedBucketOwner=account)
    status = reply.get("ResponseMetadata", {}).get("HTTPStatusCode")
    _check(status in (None, 200) and ("LocationConstraint" in reply or status == 200))
    location = reply.get("LocationConstraint")
    if location in (None, ""):
        location = "us-east-1"
    if location == "EU":
        location = "eu-west-1"
    _check(
        deploy.matches(deploy.REGION, location)
        and deploy.partition(location) == deploy.partition(region)
        and location != region
    )


def _inventory(cfn, stack, template, storage):
    rows = deploy.pages(
        cfn.list_stack_resources, "StackResourceSummaries", StackName=stack["StackId"]
    )
    seen, physical = set(), {}
    for row in rows:
        logical, kind = row["LogicalResourceId"], row["ResourceType"]
        _check(
            logical not in seen
            and row.get("StackId", stack["StackId"]) == stack["StackId"]
            and row.get("StackName", stack["StackName"]) == stack["StackName"]
            and template["Resources"][logical]["Type"] == kind
        )
        seen.add(logical)
        if logical not in storage:
            _check(row["ResourceStatus"] == "DELETE_COMPLETE")
            continue
        _check(row["ResourceStatus"] == "DELETE_SKIPPED")
        name = row.get("PhysicalResourceId")
        if logical == "ArchiveBucket":
            _check(name in (None, ""))
            continue
        _check(
            recovery_storage._valid_name(kind, name)
            and (logical in _GENERATED or name == storage[logical][1])
        )
        physical[logical] = name
    if rows:
        _check(
            "ArchiveBucket" in seen
            and set(physical) == storage.keys() - {"ArchiveBucket", "IngestionBucket"}
        )
    return physical


def _early(cfn, stack_id, archive, template, reason):
    targets = {
        "ArchiveBucket": (_BUCKET, archive),
        "OpsDashboard": ("AWS::CloudWatch::Dashboard", "opencdr-prod-ops"),
    }
    failed = set()
    for event in deploy.pages(cfn.describe_events, "OperationEvents", StackName=stack_id):
        _check(event["StackId"] == stack_id)
        if event.get("ValidationStatus") != "FAILED":
            _check(event.get("EventType") != "VALIDATION_ERROR")
            continue
        logical = event["LogicalResourceId"]
        kind, name = targets[logical]
        _check(
            logical not in failed
            and event.get("EventType") == "VALIDATION_ERROR"
            and event.get("OperationType") == "CREATE_STACK"
            and event["ValidationName"] == "NAME_CONFLICT_VALIDATION"
            and event["ResourceType"] == template["Resources"][logical]["Type"] == kind
            and event["ValidationStatusReason"]
            == f"Resource of type '{kind}' with identifier '{name}' already exists."
        )
        failed.add(logical)
    _check(
        "ArchiveBucket" in failed
        and reason.startswith(
            f"Validation failed with {len(failed)} error(s). Call DescribeEvents "
        )
    )


def _cancelled(events, physical, storage, archive):
    # ArchiveBucket conflicted before receiving any physical ID. Only the
    # exact reviewed physical names on both history and inventory are probed.
    expected = {**physical, "ArchiveBucket": None}
    failures, skipped = set(), set()
    for event in events:
        logical = event["LogicalResourceId"]
        if logical not in storage:
            # A cancelled generated bucket missing from the list must not be overlooked.
            _check(
                event["ResourceType"] not in {_BUCKET, _TABLE}
                and event["ResourceStatus"] != "DELETE_SKIPPED"
            )
            continue
        status = event["ResourceStatus"]
        name = expected[logical]
        current = event.get("PhysicalResourceId")
        _check(event["ResourceType"] == storage[logical][0])
        if status == "CREATE_IN_PROGRESS":
            _check(current in (None, "", name))
            continue
        _check(current == name or name is None and current == "")
        if status == "DELETE_SKIPPED":
            _check(logical not in skipped)
            skipped.add(logical)
            continue
        _check(status == "CREATE_FAILED" and logical not in failures)
        failures.add(logical)
        reason = event["ResourceStatusReason"]
        if logical == "ArchiveBucket":
            _check(
                deploy.matches(
                    escape(
                        f'Resource handler returned message: "{archive} already exists '
                        '(Service: S3, Status Code: 0, Request ID: null)" (RequestToken: '
                    )
                    + "(?i:"
                    + recovery_storage._UUID
                    + ")"
                    + escape(", HandlerErrorCode: AlreadyExists)"),
                    reason,
                )
            )
        else:
            _check(reason == "Resource creation cancelled")
    _check(failures == skipped == expected.keys())


def _member(agent, account, stack_id):
    session, template, region = agent.sessions[account], agent.template, agent.region
    stage = agent.scope["stage"]
    name = recovery_storage._stack_name(stack_id, account, region)
    storage = recovery_storage._storage(session, account, region, template, stage)
    archive = f"opencdr-prod-archive-{account}"
    ingestion = f"opencdr-prod-ingestion-{account}-{region}"
    tables = {k: n for k, (kind, n) in storage.items() if kind == _TABLE}
    _check(
        len(storage) == 18
        and len(tables) == 14
        and all(tables.values())
        and storage["ArchiveBucket"] == (_BUCKET, archive)
        and storage["IngestionBucket"] == (_BUCKET, ingestion)
        and all(storage[k] == (_BUCKET, None) for k in _GENERATED)
    )
    cfn = session.client("cloudformation", config=deploy.CONFIG)
    response = cfn.describe_stacks(StackName=stack_id)
    (stack,) = response["Stacks"]
    _check(
        response.get("NextToken") is None
        and stack["StackId"] == stack_id
        and stack["StackName"] == name
        and stack["StackStatus"] == "DELETE_COMPLETE"
        and not stack.get("ParentId")
        and not stack.get("RootId")
    )
    recovery_storage._original(cfn, stack, template, account, region, stage, agent.plan)
    physical = _inventory(cfn, stack, template, storage)
    events = deploy.pages(cfn.describe_stack_events, "StackEvents", StackName=stack_id)
    _check(all(e["StackId"] == stack_id and e["StackName"] == name for e in events))
    if physical:
        _cancelled(events, physical, storage, archive)
    else:
        _check(
            all(e["ResourceType"] == _STACK and e["PhysicalResourceId"] == stack_id for e in events)
        )
        (failed,) = [e for e in events if e["ResourceStatus"] == "CREATE_FAILED"]
        _early(cfn, stack_id, archive, template, failed["ResourceStatusReason"])
    buckets = [ingestion] + [physical[k] for k in sorted(_GENERATED) if k in physical]
    _check(
        len(set(buckets)) == len(buckets)
        and archive not in buckets
        and agent.scope["artifact_bucket"] not in [archive, *buckets]
    )
    clients = recovery_storage._clients(session, storage)
    _outside(clients[_BUCKET], account, region, archive)
    for kind, names in ((_TABLE, tables.values()), (_BUCKET, buckets)):
        for target in names:
            _check(recovery_storage._probe(clients[kind], kind, account, target) is None)
    return {"absent_tables": len(tables), "absent_buckets": len(buckets)}


def inspect(agent, stacks):
    """Return only counts. Reject partial cohorts, storage or ambiguous metadata."""
    try:
        _check(
            agent.plan["scope"] == agent.scope
            and agent.plan["artifact"]["manifest_sha256"] == ARCHIVE_RELEASE
            and "archive_naming" not in agent.plan["artifact"]
            and agent.failed
            == agent.scope["target_account_id"]
            == sorted(stacks)
            == sorted(agent.sessions)
            and 0 < len(agent.failed) <= 10
        )
        result = {a: _member(agent, a, stacks[a]) for a in agent.failed}
        _check(any(r["absent_buckets"] == 3 for r in result.values()))
        return result
    except _ERRORS:
        raise FleetManagerError(_STOP) from None

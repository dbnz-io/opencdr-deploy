"""Offline evidence checks for retained Core storage with missing CloudFormation tags."""

import json
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import NAMESPACE_DNS, uuid5

import pytest
from botocore.exceptions import ClientError
from test_recovery_storage import (
    ACCOUNT,
    BUCKET,
    GENERATED,
    REGION,
    STACK,
    STACK_ID,
    TABLE,
    TABLE_ID,
)

from opencdr_deploy import recovery_provenance as provenance
from opencdr_deploy.fleet_api import FleetManagerError

ROLE = "stacksets-exec-" + "ab" * 16
ROLE_ID = "AROA123456789ABCDEF12"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/{ROLE}"
DDB = "AWS::DynamoDB::Table"
S3 = "AWS::S3::Bucket"
FEED = "DetectionFeedTable"
INGEST = "IngestionBucket"
LIBRARY = "LibraryBucket"
ROWS = {
    FEED: (DDB, TABLE, TABLE_ID),
    "SignalsTableV2": (DDB, "opencdr-prod-signals", "4dff8c7b-2d20-4414-b15b-98e8bec31abf"),
    INGEST: (S3, BUCKET, BUCKET),
    LIBRARY: (S3, GENERATED, GENERATED),
}


def _id(name):
    return str(uuid5(NAMESPACE_DNS, name))


def _events(logical, when):
    kind, name, _ = ROWS[logical]
    statuses = ("CREATE_IN_PROGRESS", "CREATE_IN_PROGRESS", "CREATE_COMPLETE", "DELETE_SKIPPED")
    return [
        {
            "StackId": STACK_ID,
            "StackName": STACK,
            "EventId": _id(logical + str(n)),
            "ResourceType": kind,
            "LogicalResourceId": logical,
            **({"PhysicalResourceId": name} if n else {}),
            "ResourceStatus": state,
            "ClientRequestToken": "create" if n < 3 else "delete",
            "Timestamp": when + timedelta(seconds=offset),
        }
        for n, (state, offset) in enumerate(zip(statuses, (-2, 1, 8, 600), strict=True))
    ]


def _event(logical, when):
    kind, name, identity = ROWS[logical]
    table = kind == DDB
    action = "CreateTable" if table else "CreateBucket"
    source = "dynamodb.amazonaws.com" if table else "s3.amazonaws.com"
    return {
        "EventId": _id(logical),
        "EventTime": when,
        "EventName": action,
        "EventSource": source,
        "CloudTrailEvent": {
            "eventID": _id(logical),
            "eventName": action,
            "eventSource": source,
            "recipientAccountId": ACCOUNT,
            "awsRegion": REGION,
            "eventTime": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "requestParameters": {"tableName" if table else "bucketName": name},
            "responseElements": {
                "tableDescription": {
                    "tableName": name,
                    "tableId": identity,
                    "tableArn": f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/{name}",
                }
            }
            if table
            else None,
            "userIdentity": {
                "type": "AssumedRole",
                "invokedBy": "cloudformation.amazonaws.com",
                "accountId": ACCOUNT,
                "principalId": ROLE_ID + ":session",
                "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/session",
                "sessionContext": {
                    "sessionIssuer": {
                        "type": "Role",
                        "accountId": ACCOUNT,
                        "arn": ROLE_ARN,
                        "userName": ROLE,
                        "principalId": ROLE_ID,
                    }
                },
            },
        },
    }


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setattr(provenance, "sleep", lambda _: None, raising=False)
    start = datetime.now(UTC).replace(microsecond=0) - timedelta(hours=2)
    times = {k: start + timedelta(seconds=30 * i) for i, k in enumerate(ROWS)}
    rows = [
        {
            "logical_id": k,
            "type": t,
            "name": n,
            "exists": True,
            "identity": identity,
            "fixed": k != LIBRARY,
            "tags": "unconfirmed",
        }
        for k, (t, n, identity) in sorted(ROWS.items())
    ]
    state = SimpleNamespace(
        rows=rows,
        times=times,
        repeat=None,
        paged=False,
        cfn=Mock(spec_set=["describe_stack_events"]),
        trail=Mock(spec_set=["lookup_events"]),
        s3=Mock(spec_set=["list_buckets"]),
        events={k: _events(k, t) for k, t in times.items()},
        log={k: [_event(k, t)] for k, t in times.items()},
        buckets={
            n: [{"Name": n, "BucketRegion": REGION, "CreationDate": times[k]}]
            for k, (t, n, _) in ROWS.items()
            if t == S3
        },
    )

    def page(field, entries, token):
        cursor = "ContinuationToken" if field == "Buckets" else "NextToken"
        if state.repeat == field:
            return {field: [], cursor: "again"}
        if state.paged and token is None:
            return {field: entries[:-1], cursor: "more"}
        if token is not None:
            assert token == "more"
            return {field: entries[-1:]}
        return {field: entries}

    def history(StackName, NextToken=None):
        assert StackName == STACK_ID
        events = [r for entries in state.events.values() for r in entries]
        return page(
            "StackEvents", sorted(events, key=lambda r: r["Timestamp"], reverse=True), NextToken
        )

    def lookup(*, LookupAttributes, StartTime, EndTime, NextToken=None, **kw):
        (selector,) = LookupAttributes
        key, value = selector["AttributeKey"], selector["AttributeValue"]
        if key == "EventName":
            assert value == "CreateTable"
            keys = [k for k, (t, _, _) in ROWS.items() if t == DDB]
        else:
            assert key == "ResourceName" and value in (BUCKET, GENERATED)
            keys = [k for k, (_, n, _) in ROWS.items() if n == value]
        entries = [r for k in keys for r in state.log[k]]
        return page(
            "Events",
            [r | {"CloudTrailEvent": json.dumps(r["CloudTrailEvent"])} for r in entries],
            NextToken,
        )

    def buckets(*, Prefix, BucketRegion, MaxBuckets, ContinuationToken=None):
        assert BucketRegion == REGION and 0 < MaxBuckets <= 10000
        return page("Buckets", state.buckets[Prefix], ContinuationToken)

    state.cfn.describe_stack_events.side_effect = history
    state.trail.lookup_events.side_effect = lookup
    state.s3.list_buckets.side_effect = buckets
    clients = {"cloudformation": state.cfn, "cloudtrail": state.trail, "s3": state.s3}
    session = SimpleNamespace(region_name=REGION, client=lambda name, config: clients[name])
    state.verify = lambda **options: provenance.verify(
        session,
        account=ACCOUNT,
        region=REGION,
        stack_id=STACK_ID,
        rows=rows,
        role_name=ROLE,
        role_id=ROLE_ID,
        **options,
    )
    return state


@pytest.mark.parametrize("paged", [False, True])
def test_reads_exact_scope_and_returns_only_pinned_create_ids(env, paged):
    env.paged = paged
    env.rows[0]["tags"] = "match"  # corroborate even a row that still has reserved tags
    original = deepcopy(env.rows)
    assert env.verify() == {k: _id(k) for k in ROWS}
    assert env.rows == original
    lookups = [
        c.kwargs
        for c in env.trail.lookup_events.call_args_list
        if c.kwargs.get("NextToken") is None
    ]
    assert len(lookups) == 3
    (table,) = [q for q in lookups if q["LookupAttributes"][0]["AttributeKey"] == "EventName"]
    assert table["StartTime"] <= env.times[FEED] < env.times["SignalsTableV2"] <= table["EndTime"]
    assert {q["LookupAttributes"][0]["AttributeValue"] for q in lookups} == {
        "CreateTable",
        BUCKET,
        GENERATED,
    }
    assert {c.kwargs["Prefix"] for c in env.s3.list_buckets.call_args_list} == {BUCKET, GENERATED}


def test_cancellation_only_for_exact_ingestion_bucket_with_creation_proof(env):
    env.events[INGEST][2].update(
        ResourceStatus="CREATE_FAILED", ResourceStatusReason="Resource creation cancelled"
    )
    assert env.verify()[INGEST] == _id(INGEST)
    env.log[INGEST].clear()
    with pytest.raises(FleetManagerError):
        env.verify()


@pytest.mark.parametrize(
    "logical,reason",
    [
        (FEED, "Resource creation cancelled"),
        (LIBRARY, "Resource creation cancelled"),
        (INGEST, "Resource creation cancelled earlier"),
        (INGEST, "Access denied"),
    ],
)
def test_no_other_failed_creation_is_eligible(env, logical, reason):
    env.events[logical][2].update(ResourceStatus="CREATE_FAILED", ResourceStatusReason=reason)
    with pytest.raises(FleetManagerError):
        env.verify()


@pytest.mark.parametrize(
    "fault",
    [
        "foreign-stack",
        "foreign-type",
        "other-name",
        "missing-start",
        "no-completion",
        "duplicate-completion",
        "not-skipped",
        "out-of-order",
        "naive",
    ],
)
def test_original_logical_creation_and_retention_must_be_unambiguous(env, fault):
    rows = env.events[INGEST]
    if fault == "foreign-stack":
        rows[2]["StackId"] = STACK_ID.replace(ACCOUNT, "555566667777")
    elif fault == "foreign-type":
        rows[2]["ResourceType"] = DDB
    elif fault == "other-name":
        rows[1]["PhysicalResourceId"] = GENERATED
    elif fault == "missing-start":
        rows.pop(0)
    elif fault == "no-completion":
        rows.pop(2)
    elif fault == "duplicate-completion":
        rows.append(rows[2] | {"EventId": _id("other")})
    elif fault == "not-skipped":
        rows[3]["ResourceStatus"] = "DELETE_COMPLETE"
    elif fault == "out-of-order":
        rows[3]["Timestamp"] = rows[0]["Timestamp"] - timedelta(seconds=1)
    else:
        for group in env.events.values():
            for row in group:
                row["Timestamp"] = row["Timestamp"].replace(tzinfo=None)
    with pytest.raises(FleetManagerError):
        env.verify()


@pytest.mark.parametrize("logical", [FEED, LIBRARY])
@pytest.mark.parametrize(
    "path,value",
    [
        ("eventSource", "iam.amazonaws.com"),
        ("eventID", _id("different")),
        ("eventTime", "2001-01-01T09:00:00Z"),
        ("recipientAccountId", "999988887777"),
        ("awsRegion", "eu-central-1"),
        ("errorCode", "AccessDenied"),
        ("userIdentity.type", "IAMUser"),
        ("userIdentity.invokedBy", "other.amazonaws.com"),
        ("userIdentity.principalId", ROLE_ID + "X:session"),
        ("userIdentity.sessionContext.sessionIssuer.type", "User"),
        ("userIdentity.sessionContext.sessionIssuer.userName", ROLE + "1"),
        (
            "userIdentity.sessionContext.sessionIssuer.arn",
            ROLE_ARN.replace(ACCOUNT, "555566667777"),
        ),
        ("userIdentity.sessionContext.sessionIssuer.principalId", ROLE_ID + "X"),
    ],
)
def test_event_scope_and_exact_execution_identity_are_mandatory(env, logical, path, value):
    row = env.log[logical][0]["CloudTrailEvent"]
    *keys, field = path.split(".")
    for key in keys:
        row = row[key]
    row[field] = value
    with pytest.raises(FleetManagerError):
        env.verify()


@pytest.mark.parametrize("logical", [FEED, LIBRARY])
@pytest.mark.parametrize("fault", ["missing", "bad-id", "ambiguous", "name", "outside-window"])
def test_original_create_event_cannot_be_inferred_or_reused(env, logical, fault):
    events = env.log[logical]
    event = events[0]
    raw = event["CloudTrailEvent"]
    if fault == "missing":
        events.clear()
    elif fault == "bad-id":
        raw["eventID"] = event["EventId"] = "invalid"
    elif fault == "ambiguous":
        other = deepcopy(event)
        other["CloudTrailEvent"]["eventID"] = other["EventId"] = _id("another")
        events.append(other)
    elif fault == "name":
        raw["requestParameters"]["tableName" if logical == FEED else "bucketName"] = (
            "other-resource"
        )
    else:
        event["EventTime"] = env.times[INGEST]
        raw["eventTime"] = event["EventTime"].strftime("%Y-%m-%dT%H:%M:%SZ")
    with pytest.raises(FleetManagerError):
        env.verify()


@pytest.mark.parametrize("fault", ["response", "id-missing", "recreated"])
def test_table_name_is_not_a_generation_pin(env, fault):
    raw = env.log[FEED][0]["CloudTrailEvent"]
    if fault == "response":
        raw["responseElements"] = None
    elif fault == "id-missing":
        del raw["responseElements"]["tableDescription"]["tableId"]
    else:
        raw["responseElements"]["tableDescription"]["tableId"] = _id("replacement")
    with pytest.raises(FleetManagerError):
        env.verify()


@pytest.mark.parametrize("operation", ["DeleteBucket", "CreateBucket"])
def test_later_bucket_history_on_final_page_stops_recovery(env, operation):
    env.paged = True
    later = _event(INGEST, env.times[INGEST] + timedelta(hours=1))
    later.update(EventName=operation, EventId=_id("later"))
    later["CloudTrailEvent"].update(eventName=operation, eventID=_id("later"))
    env.log[INGEST].append(later)
    with pytest.raises(FleetManagerError):
        env.verify()


@pytest.mark.parametrize("fault", ["missing", "duplicate", "prefix", "region", "old", "new"])
def test_current_exact_bucket_and_creation_interval_required(env, fault):
    entries = env.buckets[BUCKET]
    if fault == "missing":
        entries.clear()
    elif fault == "duplicate":
        entries.append(entries[0].copy())
    elif fault == "prefix":
        entries[0]["Name"] += "-other"
    elif fault == "region":
        entries[0]["BucketRegion"] = "eu-central-1"
    else:
        entries[0]["CreationDate"] += timedelta(hours=-1 if fault == "old" else 1)
    with pytest.raises(FleetManagerError):
        env.verify()


@pytest.mark.parametrize("field", ["StackEvents", "Buckets", "Events"])
def test_repeated_cursor_never_implies_complete_evidence(env, field):
    env.repeat = field
    with pytest.raises(FleetManagerError):
        env.verify()


@pytest.mark.parametrize(
    "client,method,op",
    [
        ("cfn", "describe_stack_events", "DescribeStackEvents"),
        ("trail", "lookup_events", "LookupEvents"),
        ("s3", "list_buckets", "ListBuckets"),
    ],
)
def test_metadata_errors_are_redacted_and_block_recovery(env, client, method, op):
    error = {"Code": "AccessDenied", "Message": "private provider reason"}
    getattr(getattr(env, client), method).side_effect = ClientError({"Error": error}, op)
    with pytest.raises(FleetManagerError) as exc:
        env.verify()
    assert "private provider reason" not in str(exc.value)


def test_second_precision_and_optional_bucket_stamps(env):
    env.events[INGEST][0]["Timestamp"] = env.times[INGEST].replace(microsecond=450000)
    stamps = {}
    assert env.verify(stamps=stamps) == {k: _id(k) for k in ROWS}
    assert stamps == {k: env.times[k].isoformat() for k in [INGEST, LIBRARY]}


@pytest.mark.parametrize("shift", [-91, 1])
def test_creation_window_must_be_available_and_not_in_the_future(env, shift):
    for event in env.events[INGEST]:
        event["Timestamp"] += timedelta(days=shift)
    with pytest.raises(FleetManagerError):
        env.verify()
    env.trail.lookup_events.assert_not_called()


def test_create_event_ids_are_unique_across_resources(env):
    event = env.log[INGEST][0]
    event["EventId"] = event["CloudTrailEvent"]["eventID"] = _id(FEED)
    with pytest.raises(FleetManagerError):
        env.verify()


def test_ignore_unrelated_table_and_non_lifecycle_bucket_events(env):
    other = deepcopy(env.log[FEED][0])
    other["CloudTrailEvent"]["requestParameters"]["tableName"] = "another-table"
    other["EventId"] = other["CloudTrailEvent"]["eventID"] = _id("another-table")
    env.log[FEED].insert(0, other)
    update = deepcopy(env.log[INGEST][0])
    update["EventName"] = update["CloudTrailEvent"]["eventName"] = "PutBucketTagging"
    update["EventId"] = update["CloudTrailEvent"]["eventID"] = _id("tag")
    env.log[INGEST].append(update)
    assert env.verify() == {k: _id(k) for k in ROWS}


def test_corroboration_includes_rows_that_still_have_cloudformation_tags(env):
    item = next(r for r in env.rows if r["logical_id"] == FEED)
    item["tags"] = "match"
    env.log[FEED].clear()
    with pytest.raises(FleetManagerError):
        env.verify()


@pytest.mark.parametrize("suffix", ["", "session:extra"])
def test_role_id_requires_one_nonempty_session_suffix(env, suffix):
    actor = env.log[INGEST][0]["CloudTrailEvent"]["userIdentity"]
    actor["principalId"] = ROLE_ID + ":" + suffix
    with pytest.raises(FleetManagerError):
        env.verify()


def test_physical_start_alone_cannot_establish_the_creation_window(env):
    events = env.events[INGEST]
    events.pop(0)
    # Even when the create event and bucket timestamp fall within the later interval.
    events[0]["Timestamp"] = env.times[INGEST] - timedelta(seconds=1)
    with pytest.raises(FleetManagerError):
        env.verify()


@pytest.mark.parametrize("logical", [FEED, INGEST])
def test_conflicting_aws_event_source_and_embedded_source_is_ambiguous(env, logical):
    env.log[logical][0]["EventSource"] = "iam.amazonaws.com"
    with pytest.raises(FleetManagerError):
        env.verify()


def test_glue_create_table_without_dynamodb_parameters_is_unrelated(env):
    glue = deepcopy(env.log[FEED][0])
    event = glue["CloudTrailEvent"]
    glue["EventId"] = event["eventID"] = _id("glue-table")
    glue["EventSource"] = event["eventSource"] = "glue.amazonaws.com"
    event["requestParameters"] = {"databaseName": "analytics", "tableInput": {"name": TABLE}}
    event["responseElements"] = None
    env.log[FEED].insert(0, glue)
    assert env.verify() == {k: _id(k) for k in ROWS}
    env.log[FEED] = [glue]
    with pytest.raises(FleetManagerError):
        env.verify()


@pytest.mark.parametrize("field", ["accountId", "arn", "issuer-account"])
def test_execution_account_and_assumed_role_session_must_agree(env, field):
    actor = env.log[FEED][0]["CloudTrailEvent"]["userIdentity"]
    if field == "issuer-account":
        actor["sessionContext"]["sessionIssuer"]["accountId"] = "222233334444"
    elif field == "arn":
        actor["arn"] = f"arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/other-session"
    else:
        actor["accountId"] = "222233334444"
    with pytest.raises(FleetManagerError):
        env.verify()

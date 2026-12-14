"""Synthetic Lambda API only. No AWS resources or credential lookups."""

import base64
import copy
import json
from unittest.mock import Mock

import pytest

from opencdr_deploy import uninstall_workers as workers
from opencdr_deploy.fleet_api import FleetManagerError

ACCOUNT = "111111111111"
REGION = "us-east-1"
PREFIX = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:"
RESOURCES = [
    {
        "logical_id": "Ignored",
        "physical_id": "not-a-worker",
        "type": "AWS::S3::Bucket",
        "action": "retain",
    },
    {
        "logical_id": "WorkerB",
        "physical_id": "second",
        "type": "AWS::Lambda::Function",
        "action": "delete",
    },
    {
        "logical_id": "WorkerA",
        "physical_id": "first",
        "type": "AWS::Lambda::Function",
        "action": "delete",
    },
]
CODE = base64.b64encode(b"a" * 32).decode()


class LocalLambda:
    def __init__(self):
        self.functions = {}
        self.concurrency = {PREFIX + "first": None, PREFIX + "second": 4}
        self.writes = []
        for arn in self.concurrency:
            self.functions[arn] = {
                "FunctionArn": arn,
                "FunctionName": arn.split(":")[-1],
                "Version": "$LATEST",
                "RevisionId": "initial",
                "LastModified": "initial",
                "CodeSha256": CODE,
                "Timeout": 40,
                "State": "Active",
                "LastUpdateStatus": "Successful",
                "Environment": {"Variables": {"PRIVATE": "hidden-value"}},
            }
        self.older = {
            **self.functions[PREFIX + "second"],
            "Version": "1",
            "FunctionArn": PREFIX + "second:1",
            "Timeout": 900,
        }

    def client(self, service, *, config):
        assert service == "lambda" and config.retries["total_max_attempts"] == 1
        return self

    def get_function_configuration(self, *, FunctionName):
        return copy.deepcopy(self.functions[FunctionName])

    def list_versions_by_function(self, *, FunctionName, Marker=None):
        if Marker:
            assert Marker == "next" and FunctionName == PREFIX + "second"
            return {"Versions": [self.older]}
        latest = {**self.functions[FunctionName], "FunctionArn": FunctionName + ":$LATEST"}
        page = {"Versions": [latest]}
        if FunctionName == PREFIX + "second":
            page["NextMarker"] = "next"
        return page

    def get_function_concurrency(self, *, FunctionName):
        count = self.concurrency[FunctionName]
        return {} if count is None else {"ReservedConcurrentExecutions": count}

    def put_function_concurrency(self, *, FunctionName, ReservedConcurrentExecutions):
        assert ReservedConcurrentExecutions == 0
        self.writes.append(FunctionName)
        self.concurrency[FunctionName] = 0
        self.functions[FunctionName].update(RevisionId="changed", LastModified="changed")
        return {"ReservedConcurrentExecutions": 0}

    def inspect(self, resources=RESOURCES):
        return workers.inspect_workers(self, resources, ACCOUNT, REGION)


def test_snapshot_redaction_longest_published_version_and_resume():
    aws = LocalLambda()
    rows = aws.inspect()
    assert not aws.writes
    assert [r["logical_id"] for r in rows] == ["WorkerA", "WorkerB"]
    assert [r["concurrency"] for r in rows] == [None, 4]
    assert rows[1]["timeout"] == 900 and workers.drain_seconds(rows) == 960
    assert workers.drain_seconds(rows[:1]) == 100
    assert json.loads(json.dumps(rows)) == rows
    assert not any(
        token in json.dumps(rows) for token in ("hidden-value", "PRIVATE", "Environment")
    )
    with pytest.raises(FleetManagerError):
        workers.verify_fenced(aws, rows)
    workers.fence(aws, rows)
    assert aws.writes == [PREFIX + "first", PREFIX + "second"]
    assert aws.inspect() == [{**r, "concurrency": 0} for r in rows]
    workers.fence(aws, rows)
    workers.verify_fenced(aws, rows)
    assert len(aws.writes) == 2
    aws.concurrency[PREFIX + "first"] = None
    with pytest.raises(FleetManagerError):
        workers.verify_fenced(aws, rows)


def test_no_workers_has_no_aws_calls():
    session = Mock()
    assert workers.inspect_workers(session, RESOURCES[:1], ACCOUNT, REGION) == []
    assert workers.drain_seconds([]) == 0
    workers.verify_fenced(session, [])
    workers.fence(session, [])
    session.client.assert_not_called()


@pytest.mark.parametrize(
    "change",
    [
        {"CapacityProviderConfig": {}},
        {"DurableConfig": {"ExecutionTimeout": 100}},
        {"Timeout": 0},
        {"Timeout": 901},
        {"Timeout": True},
        {"CodeSha256": "not-code"},
        {"FunctionName": "elsewhere"},
        {"FunctionArn": PREFIX.replace(ACCOUNT, "444444444444") + "second"},
        {"Version": "1"},
        {"State": "Pending"},
        {"LastUpdateStatus": "Failed"},
        {"Environment": {"Error": {"Message": "unavailable"}}},
    ],
)
def test_unsettled_or_nonstandard_function_fails_before_writes(change):
    aws = LocalLambda()
    rows = aws.inspect()
    aws.functions[PREFIX + "second"].update(change)
    with pytest.raises(FleetManagerError):
        workers.fence(aws, rows)
    assert not aws.writes


@pytest.mark.parametrize(
    "drift",
    ["other-reservation", "config", "code", "version", "durable-version", "duplicate-version"],
)
def test_drift_in_last_worker_prevents_first_write(drift):
    aws = LocalLambda()
    rows = aws.inspect()
    fn = aws.functions[PREFIX + "second"]
    if drift == "other-reservation":
        aws.concurrency[PREFIX + "second"] = 2
    elif drift == "config":
        fn["Environment"]["Variables"]["PRIVATE"] = "new-hidden-value"
    elif drift == "code":
        fn["CodeSha256"] = base64.b64encode(b"b" * 32).decode()
    elif drift == "version":
        aws.older["Timeout"] = 899
    elif drift == "durable-version":
        aws.older["DurableConfig"] = {"ExecutionTimeout": 3600}
    else:
        aws.older.update(Version="$LATEST", FunctionArn=PREFIX + "second:$LATEST")
    with pytest.raises(FleetManagerError) as exc:
        workers.fence(aws, rows)
    assert "hidden" not in str(exc.value)
    assert not aws.writes


def test_response_loss_does_not_retry_or_restore(monkeypatch):
    aws = LocalLambda()
    rows = aws.inspect()
    put = aws.put_function_concurrency

    def lost(**kwargs):
        put(**kwargs)
        raise TimeoutError("sensitive information")

    monkeypatch.setattr(aws, "put_function_concurrency", lost)
    with pytest.raises(FleetManagerError, match="unconfirmed"):
        workers.fence(aws, rows)
    assert aws.writes == [PREFIX + "first"]
    monkeypatch.setattr(aws, "put_function_concurrency", put)
    workers.fence(aws, rows)
    assert aws.writes == [PREFIX + "first", PREFIX + "second"]


def test_immediate_recheck_catches_change_after_preflight(monkeypatch):
    aws = LocalLambda()
    rows = aws.inspect()
    put = aws.put_function_concurrency

    def change(**kwargs):
        aws.concurrency[PREFIX + "second"] = 8
        return put(**kwargs)

    monkeypatch.setattr(aws, "put_function_concurrency", change)
    with pytest.raises(FleetManagerError, match="reserved concurrency"):
        workers.fence(aws, rows)
    assert aws.writes == [PREFIX + "first"]


def test_success_response_requires_actual_zero_readback(monkeypatch):
    aws = LocalLambda()
    rows = aws.inspect()
    monkeypatch.setattr(
        aws, "put_function_concurrency", lambda **kwargs: {"ReservedConcurrentExecutions": 0}
    )
    with pytest.raises(FleetManagerError, match="reserved concurrency"):
        workers.fence(aws, rows)


@pytest.mark.parametrize(
    "change",
    [
        {"action": "retain"},
        {"physical_id": "first"},
        {"physical_id": "second:live"},
        {"logical_id": "WorkerA"},
        {"physical_id": PREFIX + "second"},
    ],
)
def test_ambiguous_or_unreviewed_functions_are_rejected(change):
    aws = LocalLambda()
    with pytest.raises(FleetManagerError):
        aws.inspect([RESOURCES[2], {**RESOURCES[1], **change}])
    assert not aws.writes


def test_malformed_review_never_writes():
    aws = LocalLambda()
    rows = aws.inspect()
    rows[-1]["concurrency"] = False
    with pytest.raises(FleetManagerError):
        workers.fence(aws, rows)
    rows[-1]["timeout"] = True
    with pytest.raises(FleetManagerError):
        workers.drain_seconds(rows)
    assert not aws.writes


def test_latest_arn_forms_and_response_metadata_have_same_identity(monkeypatch):
    aws = LocalLambda()
    rows = aws.inspect()
    original = aws.list_versions_by_function

    def list_versions(**kwargs):
        result = original(**kwargs)
        for item in result["Versions"]:
            if item["Version"] == "$LATEST":
                item["FunctionArn"] = kwargs["FunctionName"]
        return result

    monkeypatch.setattr(aws, "list_versions_by_function", list_versions)
    for fn in aws.functions.values():
        fn.update(RevisionId="other", LastModified="changed", ResponseMetadata={"RequestId": "new"})
    assert aws.inspect() == rows
    workers.fence(aws, rows)
    assert aws.inspect() == [{**r, "concurrency": 0} for r in rows]
    aws.older["FunctionArn"] = PREFIX + "second"
    with pytest.raises(FleetManagerError):
        workers.verify_fenced(aws, rows)


def test_resumed_worker_cannot_be_reenabled_mid_fence(monkeypatch):
    aws = LocalLambda()
    rows = aws.inspect()
    aws.concurrency[PREFIX + "second"] = 0
    put = aws.put_function_concurrency

    def change(**kwargs):
        aws.concurrency[PREFIX + "second"] = 4
        return put(**kwargs)

    monkeypatch.setattr(aws, "put_function_concurrency", change)
    with pytest.raises(FleetManagerError, match="reserved concurrency"):
        workers.fence(aws, rows)
    assert aws.writes == [PREFIX + "first"]

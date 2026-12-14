"""Retained Fleet records and deleted-stack checks. No AWS sessions are used."""

from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest
from botocore.exceptions import ClientError

from opencdr_deploy import guided_install as guide
from opencdr_deploy import installation_uninstall as uninstall
from opencdr_deploy import retained_fleet
from opencdr_deploy.deployment_template import digest
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.installation_inventory import Installation

ACCOUNT = "123456789012"
REGION = "us-east-2"
STACK = (
    f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/"
    "opencdr-fleet-manager-prod/11111111-2222-3333-4444-555555555555"
)
OTHER = STACK[:-1] + "6"
TOKEN = "ocdr-remove-" + "a" * 32


@pytest.fixture
def journal(tmp_path, monkeypatch):
    monkeypatch.setattr(guide.boto3, "Session", lambda **_: pytest.fail("Unexpected AWS session"))
    path = tmp_path / "registry.json"
    row = Installation(
        "fleet",
        f"fleet-{'c' * 12}-{ACCOUNT}",
        ACCOUNT,
        REGION,
        "fleet tester",
        "prod",
        "guided",
        "handoff recorded",
        tmp_path / "past-plan.json",
        STACK,
        "c" * 64,
    )
    resources = [
        {
            "logical_id": "RegistryTable",
            "physical_id": "opencdr-fleet-manager-prod-agents",
            "type": "AWS::DynamoDB::Table",
            "action": "retain",
        },
        {
            "logical_id": "CaseBucket",
            "physical_id": "example-case-bucket",
            "type": "AWS::S3::Bucket",
            "action": "retain",
        },
        {
            "logical_id": "Worker",
            "physical_id": "example-worker",
            "type": "AWS::Lambda::Function",
            "action": "delete",
        },
    ]
    review = {
        "schema": uninstall.SCHEMA,
        "token": TOKEN,
        "plan": {
            "identity": uninstall._identity(row),
            "stack_sha256": "b" * 64,
            "template_sha256": "d" * 64,
            "workers": [{"logical_id": "Worker"}],
            "resources": resources,
            "member": None,
            "service_role": None,
        },
    }

    def file(kind):
        return path.parent / f".ocdr-remove-{digest(STACK)}.{kind}.json"

    def write():
        submit = {"review_sha256": digest(review)}
        guide.private_write(file("review"), review)
        guide.private_write(file("submit"), submit)
        guide.private_write(file("done"), {**submit, "stack_id": STACK, "token": review["token"]})

    return SimpleNamespace(path=path, row=row, review=review, file=file, write=write)


@pytest.mark.parametrize("source", ["guided", "registry"])
def test_discovers_only_original_private_receipts_without_install_files_or_aws(journal, source):
    original = journal.row
    if source == "registry":
        original = replace(original, source="registry", name="saved", path=journal.path)
        journal.review["plan"]["identity"] = uninstall._identity(original)
    journal.write()
    assert not journal.path.exists() and not original.path.exists()
    row = replace(
        original,
        source="retained",
        name=f"retained-{digest(STACK)[:12]}",
        path=journal.file("review"),
        status="retained data",
    )
    assert retained_fleet.records(journal.path) == [row]
    for selected in (original, row):
        assert retained_fleet.read(journal.path, selected) == journal.review
        with pytest.raises(FleetManagerError):
            retained_fleet.read(journal.path, replace(selected, profile="wrong"))
    with pytest.raises(FleetManagerError):
        retained_fleet.read(journal.path, replace(row, path=journal.file("submit")))
    assert len(list(journal.path.parent.iterdir())) == 3


@pytest.mark.parametrize("kind", ["review", "submit", "done"])
@pytest.mark.parametrize("fault", ["missing", "wrong", "world-readable", "link", "duplicate"])
def test_rechecks_each_file_and_rejects_ambiguous_or_unbound_receipts(journal, kind, fault):
    journal.write()
    (row,) = retained_fleet.records(journal.path)
    file = journal.file(kind)
    if fault == "missing":
        file.rename(file.with_suffix(".other"))
    elif fault == "wrong":
        value = guide.read_json(file)
        if kind == "review":
            value["plan"]["identity"]["profile"] = "new"
        else:
            value["review_sha256"] = "a" * 64
        file.write_bytes(guide.encode(value))
    elif fault == "world-readable":
        file.chmod(0o644)
    elif fault == "link":
        file.symlink_to(file.rename(file.with_suffix(".other")))
    else:
        first = "schema" if kind == "review" else "review_sha256"
        file.write_bytes(b'{"' + first.encode() + b'":null,' + file.read_bytes()[1:])
    assert retained_fleet.records(journal.path) == []
    with pytest.raises(FleetManagerError):
        retained_fleet.read(journal.path, row)


@pytest.mark.parametrize(
    "change",
    [
        {"source": "retained"},
        {"source": "reused"},
        {"part": "core"},
        {"region": "us-east-1"},
        {"stage": "qa"},
        {"stack_id": OTHER},
        {"stack_id": "opencdr-fleet-manager-prod"},
        {"account_id": "999999999999"},
        {"plan_sha256": None},
        {"profile": "invalid\nprofile"},
    ],
)
def test_matching_digests_alone_do_not_validate_scope(journal, change):
    journal.review["plan"]["identity"].update(change)
    journal.write()
    assert retained_fleet.records(journal.path) == []
    with pytest.raises(FleetManagerError):
        retained_fleet.read(journal.path, journal.row)


@pytest.mark.parametrize("field", ["stack_id", "token"])
def test_done_must_be_for_the_same_delete_operation(journal, field):
    journal.write()
    done = journal.file("done")
    done.write_bytes(guide.encode({**guide.read_json(done), field: "other"}))
    assert retained_fleet.records(journal.path) == []


def test_completed_purge_removes_entry_and_stale_selection_is_rejected(journal):
    journal.write()
    (row,) = retained_fleet.records(journal.path)
    guide.private_write(
        journal.file("purged"),
        {
            "schema": "opencdr.fleet-purge-done/v1",
            "stack_id": STACK,
            "review_sha256": digest(journal.review),
        },
    )
    assert retained_fleet.records(journal.path) == []
    with pytest.raises(FleetManagerError):
        retained_fleet.read(journal.path, row)


@pytest.fixture
def history(journal):
    journal.write()
    review = retained_fleet.read(journal.path, journal.row)
    stack = {"StackId": STACK, "StackName": STACK.split("/")[-2], "StackStatus": "DELETE_COMPLETE"}
    event = {
        "StackId": STACK,
        "PhysicalResourceId": STACK,
        "ClientRequestToken": TOKEN,
        "ResourceType": "AWS::CloudFormation::Stack",
        "ResourceStatus": "DELETE_COMPLETE",
    }
    mappings = [
        {
            "LogicalResourceId": item["logical_id"],
            "PhysicalResourceId": item["physical_id"],
            "ResourceType": item["type"],
            "ResourceStatus": "DELETE_SKIPPED" if item["action"] == "retain" else "DELETE_COMPLETE",
        }
        for item in review["plan"]["resources"]
    ]
    cfn = Mock(spec=["describe_stacks", "describe_stack_events", "list_stack_resources"])
    cfn.describe_stacks.return_value = {"Stacks": [stack]}
    cfn.describe_stack_events.return_value = {"StackEvents": [event]}
    cfn.list_stack_resources.return_value = {"StackResourceSummaries": mappings}
    return SimpleNamespace(
        stack=stack,
        event=event,
        mappings=mappings,
        review=review,
        cfn=cfn,
        session=SimpleNamespace(region_name=REGION, client=Mock(return_value=cfn)),
    )


def test_uses_the_deleted_arn_and_all_pages_of_evidence(history):
    h = history
    skipped = dict(h.mappings[0], ClientRequestToken=TOKEN, StackId=STACK)
    h.cfn.describe_stack_events.side_effect = [
        {"StackEvents": [skipped], "NextToken": "events"},
        {"StackEvents": [h.event]},
    ]
    h.cfn.list_stack_resources.side_effect = [
        {"StackResourceSummaries": h.mappings[1:2], "NextToken": "resources"},
        {"StackResourceSummaries": h.mappings[:1]},
    ]
    assert retained_fleet.verify_deleted(h.session, h.review) is None
    assert h.cfn.mock_calls == [
        call.describe_stacks(StackName=STACK),
        call.describe_stack_events(StackName=STACK),
        call.describe_stack_events(StackName=STACK, NextToken="events"),
        call.list_stack_resources(StackName=STACK),
        call.list_stack_resources(StackName=STACK, NextToken="resources"),
    ]
    assert h.session.client.call_args.args == ("cloudformation",)


@pytest.mark.parametrize(
    "fault",
    [
        "session",
        "replaced",
        "wrong-name",
        "nested",
        "running",
        "duplicates",
        "no-event",
        "token",
        "other-stack",
        "event-id",
        "event-state",
        "two-events",
        "contradiction",
        "missing",
        "extra",
        "status",
        "logical",
        "physical",
        "type",
        "repeated",
        "unreviewed-retain",
        "ambiguous-name",
        "ambiguous-logical",
        "event-pagination",
        "resource-pagination",
        "provider",
    ],
)
def test_wrong_or_incomplete_history_stops_before_purge(history, fault):
    h = history
    events = h.cfn.describe_stack_events.return_value["StackEvents"]
    resources = h.review["plan"]["resources"]
    if fault == "session":
        h.session.region_name = "us-east-1"
    elif fault == "replaced":
        h.stack["StackId"] = OTHER
    elif fault == "wrong-name":
        h.stack["StackName"] = "different"
    elif fault == "nested":
        h.stack["ParentId"] = OTHER
    elif fault == "running":
        h.stack["StackStatus"] = "DELETE_IN_PROGRESS"
    elif fault == "duplicates":
        h.cfn.describe_stacks.return_value["Stacks"].append(h.stack)
    elif fault == "no-event":
        events.clear()
    elif fault == "token":
        h.event["ClientRequestToken"] = "ocdr-remove-" + "c" * 32
    elif fault == "other-stack":
        h.event["StackId"] = OTHER
    elif fault == "event-id":
        h.event["PhysicalResourceId"] = OTHER
    elif fault == "event-state":
        h.event["ResourceStatus"] = "CREATE_COMPLETE"
    elif fault == "two-events":
        events.append(h.event)
    elif fault == "contradiction":
        events.append(
            dict(
                h.mappings[0],
                StackId=STACK,
                ClientRequestToken=TOKEN,
                PhysicalResourceId="different",
            )
        )
    elif fault == "missing":
        h.mappings.pop(1)
    elif fault == "extra":
        h.mappings.append(dict(h.mappings[0], LogicalResourceId="Unreviewed"))
    elif fault == "status":
        h.mappings[0]["ResourceStatus"] = "DELETE_COMPLETE"
    elif fault == "logical":
        h.mappings[1]["LogicalResourceId"] = "Different"
    elif fault == "physical":
        h.mappings[1]["PhysicalResourceId"] = "different"
    elif fault == "type":
        h.mappings[1]["ResourceType"] = "AWS::DynamoDB::Table"
    elif fault == "repeated":
        h.mappings.append(h.mappings[1])
    elif fault == "unreviewed-retain":
        h.mappings[-1]["ResourceStatus"] = "DELETE_SKIPPED"
    elif fault == "ambiguous-name":
        resources.append(dict(resources[1], logical_id="Other"))
    elif fault == "ambiguous-logical":
        resources.append(dict(resources[1], physical_id="other"))
    elif fault == "event-pagination":
        h.cfn.describe_stack_events.return_value["NextToken"] = "same"
    elif fault == "resource-pagination":
        h.cfn.list_stack_resources.return_value["NextToken"] = "same"
    elif fault == "provider":
        h.cfn.list_stack_resources.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "private detail"}}, "ListStackResources"
        )
    with pytest.raises(FleetManagerError, match="CloudFormation") as error:
        retained_fleet.verify_deleted(h.session, h.review)
    assert "private detail" not in str(error.value)


def test_conflicting_purge_receipt_cannot_authorize_a_repeat(journal):
    journal.write()
    (row,) = retained_fleet.records(journal.path)
    guide.private_write(
        journal.file("purged"),
        {
            "schema": "opencdr.fleet-purge-done/v1",
            "stack_id": OTHER,
            "review_sha256": digest(journal.review),
        },
    )
    with pytest.raises(FleetManagerError):
        retained_fleet.read(journal.path, row)


def test_older_update_events_do_not_conflict_with_the_verified_final_deletion(history):
    h = history
    skipped = dict(h.mappings[0], StackId=STACK, ClientRequestToken=TOKEN)
    previous = dict(skipped, PhysicalResourceId="old-table", ClientRequestToken="previous")
    h.cfn.describe_stack_events.return_value["StackEvents"] = [
        h.event,
        skipped,
        dict(h.event, ResourceStatus="DELETE_IN_PROGRESS"),
        previous,
    ]
    assert retained_fleet.verify_deleted(h.session, h.review) is None


@pytest.mark.parametrize("fault", ["contradictory-token", "duplicate-skipped", "missing-stack"])
def test_original_operation_proof_must_be_unambiguous(history, fault):
    h = history
    events = h.cfn.describe_stack_events.return_value["StackEvents"]
    skip = dict(h.mappings[0], StackId=STACK, ClientRequestToken=TOKEN)
    if fault == "contradictory-token":
        events.append(dict(skip, ClientRequestToken="other"))
    elif fault == "duplicate-skipped":
        events.extend([skip, skip])
    else:
        h.cfn.describe_stacks.return_value["Stacks"] = []
    with pytest.raises(FleetManagerError, match="CloudFormation"):
        retained_fleet.verify_deleted(h.session, h.review)

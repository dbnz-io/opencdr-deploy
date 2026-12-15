import hashlib
import json
from datetime import UTC, datetime, timedelta, timezone
from unittest.mock import MagicMock, call

import boto3
import pytest
from botocore.exceptions import ClientError
from botocore.stub import Stubber

from opencdr_deploy import cli, stacksets

ADMIN = "111111111111"
DELEGATE = "222222222222"
ACCOUNTS = ("333333333333", "444444444444", "555555555555")
EXTRA = "999999999999"
REGION = "us-east-1"
TARGET_REGION = "us-west-2"
SET_ID = "opencdr-core:3f3a3fbe-c937-4eb3-a87d-e36a0af3f663"
SET_ARN = f"arn:aws:cloudformation:{REGION}:{ADMIN}:stackset/{SET_ID}"
DRIFT_TIME = datetime(2025, 1, 1, 3, tzinfo=timezone(timedelta(hours=3)))
SECRET = "stripe-key-placeholder-and-unapproved-stack-details"


def manifest():
    return {
        "schema": stacksets.TARGET_SCHEMA,
        "stack_set_arn": SET_ARN,
        "stage": "sandbox-core",
        "management": "gitops",
        "release_version": "v1.2.3",
        "targets": [
            {"account_id": account, "region": TARGET_REGION} for account in reversed(ACCOUNTS)
        ],
    }


def arguments(tmp_path, document=None, **options):
    path = tmp_path / "approved-targets.json"
    data = document if isinstance(document, bytes) else json.dumps(document or manifest()).encode()
    path.write_bytes(data)
    flags = {
        "profile": "reviewed-reader",
        "account-id": ADMIN,
        "region": REGION,
        "stack-set-arn": SET_ARN,
        "targets": str(path),
        "targets-sha256": hashlib.sha256(data).hexdigest(),
    }
    flags.update(options)
    return [
        "--registry",
        str(tmp_path / "unreadable-registry"),
        "stacksets",
        "inventory",
        *(item for key, value in flags.items() for item in (f"--{key}", value)),
    ]


def identity(account):
    return {"Account": account, "Arn": f"arn:aws:sts::{account}:assumed-role/reader/private"}


def stack_set():
    return {
        "StackSetARN": SET_ARN,
        "StackSetId": SET_ID,
        "Status": "ACTIVE",
        "PermissionModel": "SERVICE_MANAGED",
        "TemplateBody": SECRET,
    }


def test_member_command_resolves_only_the_selected_verified_stack(tmp_path, monkeypatch, capsys):
    from opencdr_deploy import stackset_activation

    plan = tmp_path / "plan.json"
    receipt = tmp_path / "observe.json"
    arn = f"arn:aws:cloudformation:{TARGET_REGION}:{ACCOUNTS[0]}:stack/StackSet-test/id"
    verified = MagicMock()
    verified.member_arn.return_value = arn
    verify = MagicMock(return_value=verified)
    monkeypatch.setattr(stackset_activation, "verify_deployment", verify)
    args = [
        "stacksets",
        "member",
        "--plan",
        str(plan),
        "--plan-sha256",
        "a" * 64,
        "--receipt",
        str(receipt),
        "--receipt-sha256",
        "b" * 64,
        "--profile",
        "reviewed-reader",
        "--target-account-id",
        ACCOUNTS[0],
        "--region",
        TARGET_REGION,
    ]
    assert cli.main(args) == 0
    assert capsys.readouterr().out == arn + "\n"
    verify.assert_called_once_with(
        deployment_plan=plan,
        deployment_plan_sha256="a" * 64,
        receipt=receipt,
        receipt_sha256="b" * 64,
        admin_profile="reviewed-reader",
    )
    verified.member_arn.assert_called_once_with(ACCOUNTS[0], TARGET_REGION)

    verify.reset_mock()
    assert cli.main(args[:-1] + ["invalid-region"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "exact member account ID and Region" in captured.err
    verify.assert_not_called()


def instance(account, **extra):
    return {
        "StackSetId": SET_ID,
        "Account": account,
        "Region": TARGET_REGION,
        "Status": "CURRENT",
        "StatusReason": SECRET,
        **extra,
    }


@pytest.fixture
def provider(monkeypatch):
    services = MagicMock()
    services.get_partition_for_region.return_value = "aws"
    sts, formation = MagicMock(), MagicMock()

    def client(name, *, config):
        assert config.ignore_configured_endpoint_urls is True
        assert config.retries["total_max_attempts"] == 1
        return {"sts": sts, "cloudformation": formation}[name]

    services.client.side_effect = client
    sts.get_caller_identity.return_value = identity(ADMIN)
    formation.describe_stack_set.return_value = {"StackSet": stack_set()}
    session = MagicMock(return_value=services)
    monkeypatch.setattr(stacksets.boto3, "Session", session)
    monkeypatch.setattr(
        cli, "load_registry", MagicMock(side_effect=AssertionError("Registry must remain unused"))
    )
    return session, services, sts, formation


def test_complete_paginated_projection_and_drift_provenance(tmp_path, capsys, provider):
    session, services, sts, formation = provider
    formation.list_stack_instances.side_effect = [
        {
            "Summaries": [
                instance(ACCOUNTS[0], DriftStatus="IN_SYNC", LastDriftCheckTimestamp=DRIFT_TIME),
                instance(EXTRA),
            ],
            "NextToken": "private-aws-continuation",
        },
        {
            "Summaries": [
                instance(ACCOUNTS[1], Status="OUTDATED", DriftStatus="NOT_CHECKED"),
            ],
        },
    ]
    args = arguments(tmp_path)
    assert cli.main(args) == 0
    output = capsys.readouterr()
    report = json.loads(output.out)
    assert SECRET not in output.out + output.err
    assert EXTRA not in output.out and "private-aws-continuation" not in output.out
    assert report == {
        "schema": "opencdr.stackset-inventory/v1",
        "collected_at": report["collected_at"],
        "source": {
            "provider": "aws-cloudformation-stacksets",
            "stack_set_arn": SET_ARN,
            "administration_account_id": ADMIN,
            "region": REGION,
        },
        "scope": {
            "sha256": args[-1],
            "expected_count": 3,
            "stage": "sandbox-core",
            "management": "gitops",
            "release_version": "v1.2.3",
        },
        "state": "complete",
        "targets": [
            {
                "account_id": ACCOUNTS[0],
                "region": TARGET_REGION,
                "state": "current",
                "drift": "in_sync",
                "drift_checked_at": "2025-01-01T00:00:00Z",
            },
            {
                "account_id": ACCOUNTS[1],
                "region": TARGET_REGION,
                "state": "outdated",
                "drift": "not_checked",
            },
            {
                "account_id": ACCOUNTS[2],
                "region": TARGET_REGION,
                "state": "missing",
                "drift": "unknown",
            },
        ],
        "unexpected_count": 1,
    }
    assert report["collected_at"].endswith("Z")
    assert datetime.fromisoformat(report["collected_at"]) <= datetime.now(UTC)
    session.assert_called_once_with(profile_name="reviewed-reader", region_name=REGION)
    assert [entry.args[0] for entry in services.client.call_args_list] == ["sts", "cloudformation"]
    assert sts.method_calls == [call.get_caller_identity()]
    expected = {"StackSetName": SET_ID, "CallAs": "SELF"}
    assert formation.method_calls == [
        call.describe_stack_set(**expected),
        call.list_stack_instances(**expected, MaxResults=100),
        call.list_stack_instances(**expected, MaxResults=100, NextToken="private-aws-continuation"),
    ]


def test_aws_stubber_uses_explicit_delegated_admin(tmp_path, capsys, monkeypatch):
    caller = identity(DELEGATE) | {"UserId": "EXAMPLE"}
    params = {"StackSetName": SET_ID, "CallAs": "DELEGATED_ADMIN"}
    session = boto3.Session(
        aws_access_key_id="synthetic", aws_secret_access_key="synthetic", region_name=REGION
    )
    sts = session.client("sts")
    formation = session.client("cloudformation")
    monkeypatch.setattr(stacksets.boto3, "Session", lambda **_: session)
    monkeypatch.setattr(
        session, "client", lambda service, **_: {"sts": sts, "cloudformation": formation}[service]
    )
    with Stubber(sts) as sts_stub, Stubber(formation) as formation_stub:
        sts_stub.add_response("get_caller_identity", caller, {})
        formation_stub.add_response("describe_stack_set", {"StackSet": stack_set()}, params)
        formation_stub.add_response(
            "list_stack_instances", {"Summaries": []}, params | {"MaxResults": 100}
        )
        args = arguments(tmp_path, **{"account-id": DELEGATE, "call-as": "delegated-admin"})
        assert cli.main(args) == 0
        sts_stub.assert_no_pending_responses()
        formation_stub.assert_no_pending_responses()
    report = json.loads(capsys.readouterr().out)
    assert report["source"]["administration_account_id"] == ADMIN
    assert report["unexpected_count"] == 0
    assert [row["state"] for row in report["targets"]] == ["missing"] * 3


@pytest.mark.parametrize(
    ("bad_scope", "flag", "value"),
    [
        (None, "region", "us-west-2"),
        (None, "account-id", DELEGATE),
        (None, "stack-set-arn", "opencdr-core"),
        (None, "targets-sha256", "0" * 64),
        (manifest() | {"targets": [manifest()["targets"][0]] * 2}, "profile", "reader"),
        (manifest() | {"management": "fleet"}, "profile", "reader"),
        (manifest() | {"stage": "User.Env"}, "profile", "reader"),
        (manifest() | {"release_version": "../uh"}, "profile", "reader"),
        (manifest() | {"unexpected": SECRET}, "profile", "reader"),
        (b'{"targets": [], "targets": []}', "profile", "reader"),
    ],
)
def test_rejects_unapproved_local_scope_before_aws_reads(
    tmp_path, capsys, provider, bad_scope, flag, value
):
    session, *_ = provider
    assert cli.main(arguments(tmp_path, bad_scope, **{flag: value})) == 2
    session.assert_not_called()
    output = capsys.readouterr()
    assert not output.out and SECRET not in output.err


def test_caller_mismatch_stops_before_cloudformation(tmp_path, capsys, provider):
    _, services, sts, formation = provider
    sts.get_caller_identity.return_value = identity(EXTRA)
    assert cli.main(arguments(tmp_path)) == 1
    assert [entry.args[0] for entry in services.client.call_args_list] == ["sts"]
    assert formation.method_calls == []
    output = capsys.readouterr()
    assert EXTRA not in output.out
    report = json.loads(output.out)
    assert report["state"] == "unavailable" and report["error_code"] == "caller_mismatch"
    assert all(row["state"] == "unavailable" for row in report["targets"])


@pytest.mark.parametrize("field", ["StackSetARN", "StackSetId", "Status", "PermissionModel"])
def test_stackset_identity_and_permission_model_are_pinned(tmp_path, capsys, provider, field):
    _, _, sts, formation = provider
    sts.get_caller_identity.return_value = identity(DELEGATE)
    formation.describe_stack_set.return_value = {"StackSet": stack_set() | {field: SECRET}}
    args = arguments(tmp_path, **{"account-id": DELEGATE, "call-as": "delegated-admin"})
    assert cli.main(args) == 1
    formation.list_stack_instances.assert_not_called()
    output = capsys.readouterr()
    assert SECRET not in output.out + output.err
    report = json.loads(output.out)
    assert report["state"] == "unavailable" and report["error_code"] == "stack_set_mismatch"
    assert "unexpected_count" not in report


@pytest.mark.parametrize("code", ["StackSetNotFound", "StackSetNotFoundException"])
def test_missing_stackset_inventory_is_unavailable(tmp_path, capsys, provider, code):
    *_, formation = provider
    formation.describe_stack_set.side_effect = ClientError(
        {"Error": {"Code": code, "Message": SECRET}}, "DescribeStackSet"
    )
    assert cli.main(arguments(tmp_path)) == 1
    formation.list_stack_instances.assert_not_called()
    output = capsys.readouterr()
    assert SECRET not in output.out + output.err
    report = json.loads(output.out)
    assert report["state"] == "unavailable" and report["error_code"] == "stack_set_not_found"
    assert {row["state"] for row in report["targets"]} == {"unavailable"}


DENIED = ClientError({"Error": {"Code": "AccessDenied", "Message": SECRET}}, "List")


@pytest.mark.parametrize(
    ("first_page", "later", "error"),
    [
        (False, DENIED, "access_denied"),
        (True, DENIED, "access_denied"),
        (True, {"Summaries": [], "NextToken": "repeat"}, "invalid_response"),
        (True, {"Summaries": [instance(ACCOUNTS[0])]}, "invalid_response"),
        (True, {"Summaries": [instance(ACCOUNTS[1], StackSetId="other")]}, "invalid_response"),
        (True, {}, "invalid_response"),
    ],
)
def test_incomplete_pages_cannot_declare_target_missing(
    tmp_path, capsys, provider, first_page, later, error
):
    *_, formation = provider
    formation.list_stack_instances.side_effect = [
        *([{"Summaries": [instance(ACCOUNTS[0])], "NextToken": "repeat"}] if first_page else []),
        later,
    ]
    assert cli.main(arguments(tmp_path)) == 1
    output = capsys.readouterr()
    assert SECRET not in output.out + output.err
    report = json.loads(output.out)
    assert report["state"] == ("partial" if first_page else "unavailable")
    assert report["error_code"] == error
    assert "unexpected_count" not in report
    assert [row["state"] for row in report["targets"]] == [
        "current" if first_page else "unavailable",
        "unavailable",
        "unavailable",
    ]


def test_page_budget_cannot_declare_target_missing(tmp_path, capsys, provider, monkeypatch):
    *_, formation = provider
    monkeypatch.setattr(stacksets, "MAX_PAGES", 1)
    formation.list_stack_instances.return_value = {"Summaries": [], "NextToken": "next"}
    assert cli.main(arguments(tmp_path)) == 1
    report = json.loads(capsys.readouterr().out)
    formation.list_stack_instances.assert_called_once()
    assert report["state"] == "partial" and report["error_code"] == "limit_exceeded"
    assert {row["state"] for row in report["targets"]} == {"unavailable"}


def test_future_or_unverified_drift_cannot_look_in_sync(tmp_path, capsys, provider):
    *_, formation = provider
    formation.list_stack_instances.return_value = {
        "Summaries": [
            instance(ACCOUNTS[0], DriftStatus="IN_SYNC"),
            instance(
                ACCOUNTS[1],
                DriftStatus="DRIFTED",
                LastDriftCheckTimestamp=datetime(2099, 1, 1, tzinfo=UTC),
            ),
            instance(ACCOUNTS[2], DriftStatus="DRIFTED", LastDriftCheckTimestamp=DRIFT_TIME),
        ],
    }
    assert cli.main(arguments(tmp_path)) == 0
    targets = json.loads(capsys.readouterr().out)["targets"]
    assert [row["drift"] for row in targets] == ["unknown", "unknown", "drifted"]
    assert all("drift_checked_at" not in row for row in targets[:2])
    assert targets[2]["drift_checked_at"] == "2025-01-01T00:00:00Z"


def drift_arguments(tmp_path, command):
    argv = arguments(tmp_path)
    argv[argv.index("inventory")] = command
    return [*argv, "--operation-id", "opencdr-staging-drift-01"]


def test_start_drift_checks_exact_full_inventory_before_dispatch(tmp_path, capsys, provider):
    _, _, _, formation = provider
    formation.list_stack_instances.return_value = {
        "Summaries": [instance(account) for account in ACCOUNTS],
    }
    formation.detect_stack_set_drift.return_value = {"OperationId": "opencdr-staging-drift-01"}
    assert cli.main(drift_arguments(tmp_path, "start-drift")) == 0
    formation.detect_stack_set_drift.assert_called_once_with(
        StackSetName=SET_ID,
        CallAs="SELF",
        OperationId="opencdr-staging-drift-01",
        OperationPreferences={
            "FailureToleranceCount": 0,
            "MaxConcurrentCount": 1,
            "RegionConcurrencyType": "SEQUENTIAL",
        },
    )
    assert json.loads(capsys.readouterr().out) == {
        "operation_id": "opencdr-staging-drift-01",
        "state": "submitted",
    }


@pytest.mark.parametrize("accounts", [(*ACCOUNTS, EXTRA), ACCOUNTS[:-1]])
def test_drift_never_scans_changed_or_out_of_scope_stackset(tmp_path, capsys, provider, accounts):
    _, _, _, formation = provider
    formation.list_stack_instances.return_value = {
        "Summaries": [instance(account) for account in accounts],
    }
    assert cli.main(drift_arguments(tmp_path, "start-drift")) == 1
    formation.detect_stack_set_drift.assert_not_called()
    assert "live targets must exactly match" in capsys.readouterr().err


def test_drift_status_rejects_an_operation_for_a_different_action(tmp_path, capsys, provider):
    _, _, _, formation = provider
    formation.describe_stack_set_operation.return_value = {
        "StackSetOperation": {
            "OperationId": "opencdr-staging-drift-01",
            "StackSetId": SET_ID,
            "Action": "UPDATE",
            "Status": "SUCCEEDED",
        }
    }
    assert cli.main(drift_arguments(tmp_path, "drift-status")) == 1
    assert "did not return a verified drift operation" in capsys.readouterr().err
    assert not formation.detect_stack_set_drift.called


def test_release_plan_routes_organizational_targets_to_same_stacksets_backend(
    tmp_path, capsys, monkeypatch
):
    from opencdr_deploy import artifacts

    calls = []
    monkeypatch.setattr(artifacts, "prepare_change", lambda args: calls.append(("single", args)))
    monkeypatch.setattr(
        stacksets, "run_rollout", lambda args, command: calls.append((command, args)) or 0
    )
    common = [
        "release",
        "plan",
        str(tmp_path),
        "--sha256",
        "a" * 64,
        "--profile",
        "staging",
        "--account-id",
        ADMIN,
        "--region",
        REGION,
        "--stage",
        "sandbox",
        "--artifact-bucket",
        "sandbox-artifacts",
    ]
    multi = [
        "--organization-id",
        "o-sandbox",
        "--management-account-id",
        ADMIN,
        "--stack-set-name",
        "opencdr-sandbox",
        "--organizational-unit-id",
        "ou-test-abcdef12",
        "--target-account-id",
        ACCOUNTS[0],
        "--target-account-id",
        ACCOUNTS[1],
        "--artifact-bucket-owner",
        ADMIN,
    ]
    assert cli.main(common) == 0
    assert cli.main(common + multi) == 0
    assert [name for name, _ in calls] == ["single", "plan"]
    assert calls[1][1].target_account_id == list(ACCOUNTS[:2])

    assert cli.main(common + multi + ["--legacy-api"]) == 1
    assert "single-stack selectors" in capsys.readouterr().err


def test_incomplete_organization_scope_has_no_legacy_fallback(tmp_path, capsys, monkeypatch):
    from opencdr_deploy import artifacts

    monkeypatch.setattr(
        artifacts, "prepare_change", lambda _: pytest.fail("fell back to per-account deployment")
    )
    flags = [
        "release",
        "plan",
        str(tmp_path),
        "--sha256",
        "a" * 64,
        "--profile",
        "staging",
        "--account-id",
        ADMIN,
        "--stage",
        "sandbox",
        "--artifact-bucket",
        "sandbox-artifacts",
        "--target-account-id",
        ACCOUNTS[0],
    ]
    assert cli.main(flags) == 1
    assert "requires the Organization" in capsys.readouterr().err

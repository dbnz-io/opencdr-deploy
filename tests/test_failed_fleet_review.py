from argparse import Namespace
from unittest.mock import Mock, call

import pytest
from botocore.exceptions import ClientError

from opencdr_deploy import failed_fleet_review as review
from opencdr_deploy import guided_install as guide
from opencdr_deploy.fleet_api import FleetManagerError

ACCOUNT = "111111111111"
REGION = "us-east-2"
STACK = "opencdr-fleet-manager-prod"
PREFIX = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/{STACK}/"
ORIGINAL = PREFIX + "00000000-1111-2222-3333-444444444444"
PLACEHOLDER = PREFIX + "11111111-2222-3333-4444-555555555555"
REPLACEMENT = PREFIX + "22222222-3333-4444-5555-666666666666"
RELEASE = "a" * 64


def missing(name=STACK, code="ValidationError"):
    return ClientError(
        {"Error": {"Code": code, "Message": f"Stack with id {name} does not exist"}},
        "DescribeStacks",
    )


def stack(status="REVIEW_IN_PROGRESS", stack_id=PLACEHOLDER, **fields):
    return {"Stacks": [{"StackName": STACK, "StackId": stack_id, "StackStatus": status, **fields}]}


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setattr(review.time, "sleep", Mock())
    scope = {"profile": "security", "account_id": ACCOUNT, "region": REGION, "stage": "prod"}
    identity = {"part": "fleet", "stack_id": ORIGINAL, "plan_sha256": "b" * 64, **scope}
    target = {
        **scope,
        "release_directory": str(tmp_path / "release"),
        "release_sha256": RELEASE,
        "artifact_bucket": "reviewed-artifact-bucket",
        "principal_arns": [],
    }
    config = guide.validate_config({"mode": "fleet", "fleet": target}, tmp_path)
    plan = guide.private_write(
        tmp_path / "fleet.plan.json", {"schema": guide.PLAN_SCHEMA, "config": config}
    )
    pin = guide.artifacts.sha256(plan.read_bytes())
    change = guide.review_name(pin, "fleet")
    arn = (
        f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:changeSet/{change}/"
        "22222222-3333-4444-5555-666666666666"
    )
    claim = guide.private_write(
        guide.companion(plan, "fleet", "prepare-started.json"),
        {"plan_sha256": pin, "part": "fleet", "stack": STACK, "change_set_name": change},
    )
    # Other historical preparations for the same stage must not authorize this one.
    guide.private_write(
        tmp_path / "older.plan.json.fleet.prepare-started.json",
        {"change_set_name": guide.review_name(identity["plan_sha256"], "fleet")},
    )
    cfn = Mock(
        spec_set=[
            "describe_stacks",
            "list_change_sets",
            "describe_change_set",
            "list_stack_resources",
            "delete_stack",
        ]
    )
    cfn.describe_stacks.return_value = stack()
    summary = {
        "StackId": PLACEHOLDER,
        "StackName": STACK,
        "ChangeSetName": change,
        "ChangeSetId": arn,
        "Status": "FAILED",
        "ExecutionStatus": "UNAVAILABLE",
        "Description": f"Reviewed opencdr-fleet-manager 0.10.5 {RELEASE}",
        "IncludeNestedStacks": False,
    }
    cfn.list_change_sets.return_value = {"Summaries": [summary]}
    detail = {
        **summary,
        "Changes": [{"Type": "Resource", "ResourceChange": {"Action": "Add"}}],
    }
    cfn.describe_change_set.return_value = detail
    cfn.list_stack_resources.return_value = {"StackResourceSummaries": []}
    session = Namespace(region_name=REGION, client=Mock(return_value=cfn))
    return Namespace(
        arguments=(session, identity, tmp_path),
        cfn=cfn,
        plan=plan,
        claim=claim,
        summary=summary,
        detail=detail,
        expected={"stack_id": PLACEHOLDER, "change_set_arn": arn, "plan_sha256": pin},
    )


def blocked(case):
    with pytest.raises(FleetManagerError):
        review.clear(*case.arguments, case.expected)
    case.cfn.delete_stack.assert_not_called()


def test_only_exact_missing_stack_means_absent(case):
    case.cfn.describe_stacks.side_effect = missing()
    assert review.inspect(*case.arguments) is None
    review.clear(*case.arguments, None)
    blocked(case)
    assert case.cfn.mock_calls == [call.describe_stacks(StackName=STACK)] * 3


@pytest.mark.parametrize(
    "response",
    [
        missing("another-stack"),
        missing(code="AccessDenied"),
        {},
        {"Stacks": []},
        {"Stacks": [None]},
        {"Stacks": [{}, {}]},
        {**stack(), "NextToken": "more"},
        stack("CREATE_COMPLETE"),
        stack("CREATE_IN_PROGRESS"),
        stack("DELETE_COMPLETE"),
        stack(stack_id=ORIGINAL),
        stack(stack_id=PLACEHOLDER + "-other"),
        stack(stack_id=PLACEHOLDER.replace(REGION, "us-west-2")),
        stack(ParentId=ORIGINAL),
        stack(EnableTerminationProtection=True),
        stack(Outputs=[{}]),
        stack(ChangeSetId="other"),
    ],
)
def test_no_ambiguous_or_deployed_stack(case, response):
    case.cfn.describe_stacks.side_effect = [response]
    blocked(case)


@pytest.mark.parametrize(
    ("method", "response"),
    [
        ("list_change_sets", {}),
        ("list_change_sets", {"Summaries": []}),
        ("list_change_sets", {"Summaries": [{}]}),
        ("list_stack_resources", {}),
        ("list_stack_resources", {"StackResourceSummaries": [{}]}),
        ("list_stack_resources", {"StackResourceSummaries": [], "NextToken": "more"}),
    ],
)
def test_incomplete_or_nonempty_inventory_blocks_delete(case, method, response):
    getattr(case.cfn, method).return_value = response
    blocked(case)


def test_reject_other_change_sets_including_on_another_page(case):
    page = case.cfn.list_change_sets.return_value
    page["NextToken"] = "more"
    blocked(case)
    del page["NextToken"]
    page["Summaries"].append({**case.summary, "Status": "CREATE_COMPLETE"})
    blocked(case)


@pytest.mark.parametrize(
    "change",
    [
        {"Status": "CREATE_PENDING"},
        {"ExecutionStatus": "AVAILABLE"},
        {"ChangeSetType": "UPDATE"},
        {"ParentChangeSetId": "another"},
        {"ImportExistingResources": True},
        {"IncludeNestedStacks": True},
        {"StackId": ORIGINAL},
        {"StackName": "unrelated"},
        {"ChangeSetName": "opencdr-" + "f" * 32},
        {"ChangeSetId": "invalid"},
        {"Description": f"Reviewed opencdr-fleet-manager 0.10.5 {'b' * 64}"},
        {"Changes": [{"Type": "Resource", "ResourceChange": {"Action": "Remove"}}]},
        {"Changes": None},
    ],
)
def test_reject_mismatched_or_non_create_details(case, change):
    case.detail.update(change)
    blocked(case)


def test_change_inventory_requires_all_pages_match(case):
    first = {**case.detail, "NextToken": "more"}
    case.cfn.describe_change_set.side_effect = [first, {**case.detail, "StackId": REPLACEMENT}]
    blocked(case)
    case.cfn.describe_change_set.side_effect = [first, first]
    blocked(case)
    case.cfn.describe_change_set.side_effect = [first, case.detail]
    assert review.inspect(*case.arguments) == case.expected
    case.cfn.delete_stack.assert_not_called()


@pytest.mark.parametrize("suffix", ["apply-started.json", "review.json", "installation.json"])
def test_no_advanced_local_plan(case, suffix):
    guide.private_write(guide.companion(case.plan, "fleet", suffix), {})
    blocked(case)


@pytest.mark.parametrize(
    "scenario",
    ["missing", "public", "symlink", "duplicate", "altered", "profile", "region", "core"],
)
def test_reject_unverified_local_scope(case, scenario):
    session, identity, directory = case.arguments
    if scenario == "missing":
        case.claim.unlink()
    elif scenario == "public":
        case.plan.chmod(0o644)
    elif scenario == "symlink":
        case.claim.rename(directory / "elsewhere")
        case.claim.symlink_to(directory / "elsewhere")
    elif scenario == "duplicate":
        guide.private_write(directory / ("copy" + review.CLAIM), guide.read_json(case.claim))
    elif scenario == "altered":
        case.plan.write_bytes(case.plan.read_bytes() + b"\n")
    elif scenario == "profile":
        identity["profile"] = "different"
    elif scenario == "region":
        session.region_name = "us-west-2"
    elif scenario == "core":
        identity["part"] = "core"
    blocked(case)


def test_approval_is_pinned_to_exact_refresh_and_final_stack_state(case):
    assert review.inspect(*case.arguments) == case.expected
    case.cfn.delete_stack.assert_not_called()
    with pytest.raises(FleetManagerError):
        review.clear(*case.arguments, {**case.expected, "change_set_arn": "different"})
    case.cfn.describe_stacks.side_effect = [stack(), stack("CREATE_IN_PROGRESS")]
    blocked(case)


def test_clear_one_approved_empty_placeholder_by_physical_id_and_wait_for_absence(case):
    expected = review.inspect(*case.arguments)
    case.cfn.delete_stack.assert_not_called()
    case.cfn.reset_mock()
    case.cfn.describe_stacks.side_effect = [
        stack(),
        stack(),
        stack("DELETE_IN_PROGRESS"),
        missing(),
    ]
    review.clear(*case.arguments, expected)
    case.cfn.list_change_sets.assert_called_once_with(StackName=PLACEHOLDER)
    case.cfn.describe_change_set.assert_called_once_with(
        StackName=PLACEHOLDER, ChangeSetName=case.expected["change_set_arn"]
    )
    case.cfn.list_stack_resources.assert_called_once_with(StackName=PLACEHOLDER)
    token = "ocdr-failed-review-" + guide.artifacts.sha256(guide.encode(expected))
    case.cfn.delete_stack.assert_called_once_with(StackName=PLACEHOLDER, ClientRequestToken=token)
    assert case.claim.is_file() and case.plan.is_file()


@pytest.mark.parametrize(
    "scenario", ["timeout", "denied", "replacement", "failed", "lost-response"]
)
def test_never_retry_or_switch_target_on_unconfirmed_result(case, scenario):
    if scenario == "lost-response":
        case.cfn.delete_stack.side_effect = OSError("sensitive provider error")
    elif scenario != "timeout":
        response = {
            "denied": missing(code="AccessDenied"),
            "replacement": stack(stack_id=REPLACEMENT),
            "failed": stack("DELETE_FAILED"),
        }[scenario]
        case.cfn.describe_stacks.side_effect = [stack(), stack(), response]
    with pytest.raises(FleetManagerError) as exc:
        review.clear(*case.arguments, case.expected)
    assert "sensitive" not in str(exc.value)
    case.cfn.delete_stack.assert_called_once()
    assert case.cfn.describe_stacks.call_count <= 18

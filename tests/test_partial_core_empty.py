"""Regression for collision-only cleanup. The emulated StackSet is never a data owner."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from test_partial_core_stackset import _ArchivePilot
from test_stackset_deploy import REGION

from opencdr_deploy import guided_execution, guided_failed_rollout, guided_review
from opencdr_deploy import partial_core_empty as empty
from opencdr_deploy.fleet_api import FleetManagerError


@pytest.fixture
def scenario(tmp_path, monkeypatch):
    pilot = _ArchivePilot(tmp_path)
    agent = pilot.agent
    agent.child.plan = tmp_path / "child.json"
    agent.child.approved_member_profiles = {}
    pilot.journal = empty.path(agent.child.plan, "archive-journal")
    answer = Mock(return_value=f"REMOVE EMPTY CORE {REGION} prod")
    monkeypatch.setattr(empty.wizard, "ask", answer)
    monkeypatch.setattr(empty.flow, "Recovery", Mock(return_value=agent))
    monkeypatch.setattr(empty.deploy, "observe", Mock(return_value={}))
    monkeypatch.setattr(empty.deploy, "require_unlocked", Mock())
    absent = {a: {"absent_tables": 14, "absent_buckets": 1} for a in agent.failed}
    absent[agent.failed[1]]["absent_buckets"] = 3
    checks = Mock(return_value=absent)
    monkeypatch.setattr(empty.archive, "inspect", checks)

    def confirm_empty(**kwargs):
        pilot.empty_check("empty")
        return pilot.retire(**kwargs)

    pilot.cfn.delete_stack_set.side_effect = confirm_empty
    return SimpleNamespace(
        pilot=pilot,
        agent=agent,
        answer=answer,
        checks=checks,
        run=lambda dry=False: empty.run(agent.child, {}, agent.native, Mock(), dry),
        done=empty.path(agent.child.plan, "archive-done"),
    )


@pytest.mark.parametrize("case", ["dry", "blank", "yes", "another-region", "wrong-stage"])
def test_no_changes_without_exact_confirmation(scenario, case, capsys):
    s = scenario
    s.answer.return_value = {
        "blank": "",
        "another-region": "REMOVE EMPTY CORE other prod",
        "wrong-stage": f"REMOVE EMPTY CORE {REGION} dev",
    }.get(case, "yes")
    assert s.run(case == "dry") == 0
    assert s.answer.call_count == (case != "dry")
    assert not s.done.exists() and not empty.path(s.agent.child.plan, "archive-review").exists()
    s.pilot.cfn.delete_stack_instances.assert_not_called()
    s.pilot.cfn.delete_stack_set.assert_not_called()
    text = capsys.readouterr().out
    assert "Archive name conflict" in text and "No tables or buckets" in text


def test_detach_then_retire_only_after_verifying_storage_again(scenario):
    s = scenario
    assert s.run() == 0
    assert s.done.is_file()
    assert s.checks.call_count == 3
    s.pilot.cfn.delete_stack_instances.assert_called_once()
    s.pilot.cfn.delete_stack_set.assert_called_once()
    assert s.pilot.cfn.delete_stack_instances.call_args.kwargs["RetainStacks"] is True
    with pytest.raises(FleetManagerError):
        s.run()
    assert s.answer.call_count == 1


@pytest.mark.parametrize("stop", [1, 2, 3])
def test_storage_change_before_either_action_blocks_it(scenario, stop):
    s = scenario
    s.checks.side_effect = ([s.checks.return_value] * (stop - 1)) + [FleetManagerError("uncertain")]
    with pytest.raises(FleetManagerError):
        s.run()
    assert s.pilot.cfn.delete_stack_instances.call_count == (stop == 3)
    s.pilot.cfn.delete_stack_set.assert_not_called()
    assert not s.done.exists()


def test_retired_attempts_require_matching_completion_evidence(scenario):
    s = scenario
    row = SimpleNamespace(
        path=s.agent.child.plan, plan_sha256=s.agent.child.plan_sha256, account_id=s.agent.failed[0]
    )
    assert not empty.retired(row)
    assert s.run() == 0 and empty.retired(row)
    row.account_id = "999999999999"
    assert not empty.retired(row)
    row.account_id = s.agent.failed[0]
    s.done.write_bytes(b"{}")
    assert not empty.retired(row)


def test_resume_lost_final_ack_does_not_target_a_replacement(scenario):
    s = scenario
    s.pilot.problem = "after"
    with pytest.raises(FleetManagerError):
        s.run()
    assert not s.done.exists()
    empty.deploy.observe.side_effect = AssertionError("may refer to a different StackSet")
    s.agent._live = Mock(side_effect=AssertionError("no live stack"))
    assert s.run() == 0
    assert s.done.is_file()
    s.pilot.cfn.delete_stack_instances.assert_called_once()
    s.pilot.cfn.delete_stack_set.assert_called_once()
    assert s.answer.call_count == 1


def test_physical_inventory_ignores_unallocated_archive(capsys):
    cfn = Mock()
    resource = "AWS::S3::Bucket"
    template = {
        "Resources": {
            k: {"Type": resource, "Properties": {"BucketName": "a"}}
            for k in ("ArchiveBucket", "CaseBucket")
        }
    }
    row = {
        "LogicalResourceId": "ArchiveBucket",
        "ResourceType": resource,
        "ResourceStatus": "DELETE_SKIPPED",
    }
    cfn.list_stack_resources.return_value = {
        "StackResourceSummaries": [
            row,
            dict(row, LogicalResourceId="CaseBucket", PhysicalResourceId="b"),
        ]
    }
    counts = guided_failed_rollout._retained(cfn, "id", template)
    assert counts == {"retained_tables": 0, "retained_buckets": 1, "fixed_names": 1}
    cfn.list_stack_resources.return_value = {"StackResourceSummaries": []}
    guided_execution._member_recovery(guided_failed_rollout._retained(cfn, "id", template))
    assert "No retained storage IDs" in capsys.readouterr().out


def test_conflict_messages_are_scoped_and_never_echo_event_text(capsys):
    cfn = Mock()
    row = {
        "StackId": "original",
        "ResourceType": "AWS::S3::Bucket",
        "LogicalResourceId": "ArchiveBucket",
        "ResourceStatus": "CREATE_FAILED",
        "ResourceStatusReason": "private HandlerErrorCode: AlreadyExists",
    }
    cfn.describe_stack_events.return_value = {"StackEvents": [row]}
    validation = {
        "StackId": "other",
        "ResourceType": "AWS::CloudWatch::Dashboard",
        "LogicalResourceId": "OpsDashboard",
        "OperationType": "CREATE_STACK",
        "ValidationName": "NAME_CONFLICT_VALIDATION",
        "ValidationStatus": "FAILED",
    }
    cfn.describe_events.return_value = {"OperationEvents": [validation]}
    assert guided_failed_rollout._conflicts(cfn, "original") == ["ArchiveBucket"]
    validation["StackId"] = "original"
    guided_execution._member_recovery(
        {"name_conflicts": guided_failed_rollout._conflicts(cfn, "original")}
    )
    output = capsys.readouterr().out
    assert (
        "Archive bucket" in output and "CloudWatch dashboard" in output and "private" not in output
    )


def test_budget_disclosure_only_given_for_new_regional_create(scenario, capsys):
    doc = {"kind": "stackset"}
    native = scenario.pilot.native
    guided_review.summarize(doc, native)
    assert "duplicate budget" not in capsys.readouterr().out
    native["artifact"]["archive_naming"] = "regional-v1"
    guided_review.summarize(doc, native)
    assert "duplicate budget alerts" in " ".join(capsys.readouterr().out.split())

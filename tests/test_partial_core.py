"""Offline ordinary Core reset and reinstall, using real controller and private journals."""

from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import MethodType
from unittest.mock import Mock
from uuid import UUID

import pytest
import test_stackset_rejoin as fixtures
from test_partial_core_retry import _Fixture
from test_stackset_deploy import ADMIN, REGION, args_for, cf_error, release

from opencdr_deploy import guided_install as guide
from opencdr_deploy import partial_core as core
from opencdr_deploy import partial_core_data as data
from opencdr_deploy import partial_core_retry as retry
from opencdr_deploy import partial_core_stackset as detach
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.guided_recovery import Recovery
from opencdr_deploy.stackset_recovery import path


def _rows(account):
    rows = []
    for i in range(18):
        table = i < 14
        name = f"opencdr-test-{account}-{i}"
        rows.append(
            {
                "logical_id": f"Resource{i:02}",
                "type": "AWS::DynamoDB::Table" if table else "AWS::S3::Bucket",
                "name": name,
                "fixed": i < 16,
                "exists": True,
                "identity": str(UUID(int=i + 1)) if table else name,
                "tags": "history",
                "proof": {
                    "event_id": str(UUID(int=100 + i)),
                    "tag_sha256": "9" * 64,
                    "bucket_stamp": None if table else "2026-01-02T00:00:00+00:00",
                },
            }
        )
    return rows


def _inspected(session, *, rows, **kwargs):
    return [
        r
        | {
            "count": 3,
            "delete_markers": 4 if r["type"] == "AWS::S3::Bucket" else 0,
            "uploads": 5 if r["type"] == "AWS::S3::Bucket" else 0,
            "content_sha256": "d" * 64,
            "versioning": None,
            "deletion_protection": r["type"] == "AWS::DynamoDB::Table",
        }
        for r in rows
    ]


def _patch(monkeypatch, target, name, **opts):
    stub = Mock(**opts)
    monkeypatch.setattr(target, name, stub)
    return stub


@pytest.fixture
def pilot(tmp_path, monkeypatch):
    # Reuse the simulated service-managed StackSet with a real reviewed native plan.
    monkeypatch.setattr(fixtures, "release", lambda p: release(p, version="1.3.1"))
    monkeypatch.setattr(
        fixtures, "args_for", lambda artifact, **kw: args_for(artifact, stage="prod", **kw)
    )
    aws = _Fixture(tmp_path)
    agent = aws.agent
    monkeypatch.setattr(core.deploy, "open_session", lambda **kw: aws.session)
    agent.admin, agent.base = aws.session, aws.base
    agent.sizes = {"runtime": 1, "template": 2}
    agent.config = {
        "mode": "organization",
        "organization": {"enrollment_mode": "review-first"},
        "core": {"profile": "synthetic", "stage": "prod", "release_sha256": core.restore.RELEASE},
    }
    agent.child.approved_member_profiles = dict.fromkeys(aws.members, "synthetic")
    agent.child.plan = guide.private_write(aws.base, agent.config)
    agent.child.plan_sha256 = core.deploy.sha256(aws.base.read_bytes())
    agent.claim["kind"] = "stackset"
    guide.private_write(guide.companion(aws.base, "core", "apply-started.json"), agent.claim)
    parent = guide.private_write(
        tmp_path / "parent.json",
        {
            "topology": "regional",
            "cohorts": [{"region": REGION}],
            "requested_regions": [REGION],
            "forwarding": [],
            "excluded": [],
        },
    )
    aws.row = core.installation_inventory.Installation(
        "core",
        "synthetic",
        ADMIN,
        REGION,
        "synthetic",
        "prod",
        "stackset",
        core.installation_inventory._ATTEMPT,
        aws.base,
        plan_sha256=agent.child.plan_sha256,
        parent_path=parent,
    )
    _patch(monkeypatch, core.regional_install, "validate")
    _patch(
        monkeypatch, core.regional_install, "receipt_for", return_value=(agent.child, agent.config)
    )
    _patch(monkeypatch, guide, "read_review", return_value={})
    _patch(monkeypatch, guide, "native_args", return_value=agent.native)
    monkeypatch.setattr(guide, "read_plan", guide.read_json)
    # Keep Recovery's actual review, ownership validation and digest recheck.
    agent._review = MethodType(Recovery._review, agent)
    agent._pinned = MethodType(Recovery._pinned, agent)
    agent._roles = Mock(return_value={a: "R" * 20 for a in aws.failed})
    _patch(monkeypatch, core.flow, "Recovery", return_value=agent)
    _patch(monkeypatch, core.flow, "_artifacts", return_value={"runtime": "v1", "template": "v2"})
    _patch(monkeypatch, core.access, "recovery_prepare", return_value=None)
    aws.ensure = _patch(
        monkeypatch, core.access, "recovery_ensure", side_effect=lambda *args, **kw: args[6]()
    )
    monkeypatch.setattr(core.deploy, "check_runtime_access", aws.check)
    aws.recheck = Mock()
    aws.choose = _patch(monkeypatch, core.wizard, "choose", return_value="inspect")
    aws.ask_scan = _patch(monkeypatch, core.wizard, "ask_yes_no", return_value="yes")
    aws.phrase = "DELETE FAILED CORE " + " ".join(aws.failed)
    aws.ask = _patch(monkeypatch, core.wizard, "ask", return_value=aws.phrase)
    _patch(monkeypatch, core.wizard, "heading")
    output = _patch(monkeypatch, core.wizard, "print_wrapped")
    aws.output = lambda: "\n".join(c.args[0] for c in output.call_args_list)
    aws.rows = {a: _rows(a) for a in aws.failed}
    aws.cleared = set()

    def inventory(session, *, account, region, stack_id, only=None, **kw):
        assert account in aws.failed and session is agent.sessions[account]
        assert region == REGION and stack_id == aws.original[account]
        rows = deepcopy(aws.rows[account])
        if account in aws.cleared:
            return [r | {"exists": False} for r in rows]
        return [r for r in rows if only is None or only == r["logical_id"]]

    def remove(session, *, account, items, journal, check, **kw):
        assert session is agent.sessions[account] and account in aws.failed
        assert journal == path(agent.base, "reset-" + account)
        assert detach.completed(aws.journal)
        assert [i["logical_id"] for i in items] == [r["logical_id"] for r in aws.rows[account]]
        if account not in aws.cleared:
            for item in items:
                assert check(deepcopy(item)) is True
            aws.cleared.add(account)
        return True

    aws.inventory = _patch(monkeypatch, core.recovery_storage, "inventory", side_effect=inventory)
    aws.inspect = _patch(monkeypatch, data, "inspect", side_effect=_inspected)
    aws.remove = _patch(monkeypatch, data, "remove", side_effect=remove)
    aws.run_reset = lambda dry=False: core.run(aws.row, aws.recheck, dry_run=dry)
    aws.receipt = guide.companion(aws.base, "core", "stackset-receipt.json")
    aws.cfn.reset_mock()
    return aws


def _no_changes(pilot):
    pilot.cfn.delete_stack_instances.assert_not_called()
    pilot.cfn.delete_stack_set.assert_not_called()
    pilot.cfn.create_stack_instances.assert_not_called()
    pilot.remove.assert_not_called()
    pilot.ensure.assert_not_called()
    assert not pilot.cleared and not detach.claimed(pilot.journal)
    assert not path(pilot.base, "reset-done").exists()


def _prepare(pilot):
    review = pilot.agent._review(reset=True)
    review["reset"] = core._snapshot(pilot.agent, review, recheck=False)
    return review


def _persist(pilot, review):
    journal = core._bind(pilot.agent, review)
    assert journal == pilot.journal
    guide.private_write(path(pilot.base, "review"), review)
    guide.private_write(path(pilot.base, "approved"), {"review_sha256": pilot.agent.pin})


def _files(pilot):
    return {p: p.read_bytes() for p in pilot.base.parent.iterdir() if p.is_file()}


@pytest.mark.parametrize("pending", [False, True])
def test_dry_run_does_not_prompt_scan_lock_or_write(pilot, pending):
    if pending:
        _persist(pilot, _prepare(pilot))
        pilot.inspect.reset_mock()
    files = _files(pilot)
    assert pilot.run_reset(dry=True) == 0 and files == _files(pilot)
    pilot.choose.assert_not_called()
    pilot.ask_scan.assert_not_called()
    pilot.ask.assert_not_called()
    pilot.inspect.assert_not_called()
    _no_changes(pilot)


@pytest.mark.parametrize("decline", ["keep", "scan", "empty", "yes", "admin", "wrong-order"])
def test_only_exact_failed_account_phrase_authorizes_reset(pilot, decline):
    if decline == "keep":
        pilot.choose.return_value = "keep"
    elif decline == "scan":
        pilot.ask_scan.return_value = "no"
    else:
        pilot.ask.return_value = {
            "empty": "",
            "yes": "yes",
            "admin": pilot.phrase + " " + ADMIN,
            "wrong-order": "DELETE FAILED CORE " + " ".join(reversed(pilot.failed)),
        }[decline]
    assert pilot.run_reset() == 0
    if decline in ("keep", "scan"):
        pilot.inspect.assert_not_called()
        pilot.ask.assert_not_called()
    else:
        assert "3 rows" in pilot.output() and "4 markers, 5 uploads" in pilot.output()
        assert "disable deletion protection" in pilot.output()
        assert pilot.phrase in pilot.output() and ADMIN in pilot.output()
    assert not path(pilot.base, "review").exists() and not path(pilot.base, "approved").exists()
    _no_changes(pilot)


@pytest.mark.parametrize(
    "problem",
    ["busy", "denied", "identity", "fleet", "paginated", "deployment-lock", "approval-interrupt"],
)
def test_lock_authority_and_registration_fail_closed(pilot, problem, monkeypatch):
    if problem == "busy":
        with core.lock(pilot.base), pytest.raises(FleetManagerError):
            pilot.run_reset()
        pilot.choose.assert_not_called()
        _no_changes(pilot)
        return
    if problem == "denied":
        pilot.cfn.describe_stack_set.side_effect = cf_error("AccessDenied")
    elif problem == "identity":
        pilot.agent._live = Mock(side_effect=FleetManagerError("Account changed"))
    elif problem in ("fleet", "paginated"):
        pilot.agent.config["fleet"] = {}
        api = Mock()
        api.agents.return_value = (
            {"items": [], "next_token": "unverified"}
            if problem == "paginated"
            else {
                "items": [
                    {"agent": {"account_id": pilot.failed[0], "stage": "prod", "region": REGION}}
                ]
            }
        )
        _patch(monkeypatch, core.guided_registration, "fleet_api", return_value=api)
    elif problem == "deployment-lock":
        pilot.s3.get_object.side_effect = cf_error("AccessDenied")
    else:
        pilot.ask.side_effect = KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt if problem == "approval-interrupt" else FleetManagerError):
        pilot.run_reset()
    assert not path(pilot.base, "approved").exists()
    _no_changes(pilot)


@pytest.mark.parametrize(
    "issue", ["account", "schema", "omitted", "ownership", "name", "changed", "zip"]
)
def test_bind_rejects_unreviewed_or_mismatched_inventory(pilot, issue):
    review = _prepare(pilot)
    a = pilot.failed[0]
    row = review["storage"][a][0]
    item = review["reset"]["items"][a][0]
    if issue == "account":
        review["reset"]["items"][ADMIN] = []
    elif issue == "schema":
        review["reset"]["schema"] = "unknown"
    elif issue == "omitted":
        review["reset"]["items"][a].pop()
    elif issue == "ownership":
        row["tags"] = item["tags"] = "match"
    elif issue == "name":
        row["name"] = item["name"] = pilot.agent.scope["artifact_bucket"]
    elif issue == "changed":
        item["identity"] = "different"
    else:
        review["zip_access"] = {"unapproved": True}
    with pytest.raises(FleetManagerError):
        core._bind(pilot.agent, review)
    _no_changes(pilot)


@pytest.mark.parametrize(
    "problem", ["approval-pin", "identity", "expired", "future", "changes-after-inspection"]
)
def test_resume_or_late_change_is_stopped_before_detachment(pilot, problem):
    review = _prepare(pilot)
    if problem in ("expired", "future"):
        review["expires"] = (
            datetime.now(UTC) + timedelta(hours=-1 if problem == "expired" else 26)
        ).isoformat()
    _persist(pilot, review)
    if problem == "approval-pin":
        path(pilot.base, "approved").write_bytes(guide.encode({"review_sha256": "9" * 64}))
    elif problem == "identity":
        pilot.agent.identities = {"administrator": "different"}
    elif problem == "changes-after-inspection":
        pilot.inspect.side_effect = lambda *args, **kw: [
            r | {"count": 10} for r in _inspected(*args, **kw)
        ]
    with pytest.raises(FleetManagerError):
        pilot.run_reset()
    _no_changes(pilot)


def test_failed_only_reset_resume_and_reinstall_use_original_journals(pilot):
    healthy = deepcopy(pilot.instances[0])
    assert pilot.run_reset() == 0
    assert pilot.cleared == set(pilot.failed)
    assert pilot.instances == [healthy]
    assert (
        pilot.cfn.delete_stack_instances.call_args.kwargs["DeploymentTargets"]["Accounts"]
        == pilot.failed
    )
    assert pilot.cfn.delete_stack_instances.call_args.kwargs["RetainStacks"] is True
    pilot.cfn.create_stack_instances.assert_not_called()
    pilot.ensure.assert_not_called()
    assert not pilot.receipt.exists()
    assert guide.read_json(path(pilot.base, "reset-done"), private=True) == {
        "review_sha256": pilot.agent.pin
    }
    files = _files(pilot)
    assert pilot.run_reset() == 0 and _files(pilot) == files
    assert pilot.remove.call_count == len(pilot.failed)
    pilot.cfn.delete_stack_instances.assert_called_once()
    pilot.ask.assert_called_once()
    pilot.ask.return_value = "yes"
    core.reinstall(pilot.agent)
    assert pilot.ensure.call_args.args[3] == pilot.failed
    assert pilot.check.call_args.args[1]["target_account_id"] == pilot.failed
    assert (
        pilot.cfn.create_stack_instances.call_args.kwargs["DeploymentTargets"]["Accounts"]
        == pilot.failed
    )
    assert pilot.instances[0] == healthy
    proof = guide.read_json(pilot.receipt, private=True)
    assert proof["runtime_verified"] is False
    assert proof["recovery"]["restored"] == pilot.restored
    assert retry.completed(pilot.journal)
    pilot.cfn.delete_stack_set.assert_not_called()


@pytest.mark.parametrize(
    "problem", ["missing-done", "cancel", "invalid-done", "data-returned", "identity"]
)
def test_reinstall_needs_valid_completion_and_a_separate_approval(pilot, problem):
    if problem == "missing-done":
        _persist(pilot, _prepare(pilot))
    else:
        pilot.run_reset()
        if problem == "invalid-done":
            path(pilot.base, "reset-done").write_bytes(guide.encode({"review_sha256": "1" * 64}))
        elif problem == "data-returned":
            pilot.cleared.remove(pilot.failed[0])
        elif problem == "identity":
            pilot.agent.identities = {}
    pilot.ask.return_value = "no" if problem == "cancel" else "yes"
    with pytest.raises(FleetManagerError):
        core.reinstall(pilot.agent)
    pilot.ensure.assert_not_called()
    pilot.cfn.create_stack_instances.assert_not_called()
    assert not retry.claimed(pilot.journal) and not pilot.receipt.exists()


@pytest.mark.parametrize(
    "case", ["ok", "duplicate", "retired", "unknown", "wrong-region", "enrollment", "wrong-child"]
)
def test_resume_one_rollout_preserves_the_newer_wizard_draft(pilot, monkeypatch, case):
    from opencdr_deploy import regional_wizard
    from opencdr_deploy.wizard_draft import Draft

    registry = pilot.base.parent / "registry.json"
    _patch(monkeypatch, core.wizard, "terminal")
    resumed = _patch(
        monkeypatch, regional_wizard, "_resume_saved_plan", return_value={"setup": "complete"}
    )
    _patch(monkeypatch, core.wizard, "_after_core", side_effect=lambda result, registry: result)
    existing = {"plan": str(pilot.base.parent / "other.json"), "plan_sha256": "d" * 64}
    with Draft.open(registry) as draft:
        draft.set_plan(existing["plan"], existing["plan_sha256"])
    row = pilot.row
    reference = "rollout-" + row.plan_sha256[:12]
    rows = [row, replace(row, account_id=pilot.failed[0])]
    if case == "duplicate":
        rows.append(replace(row, parent_path=pilot.base.parent / "also.json"))
    if case == "retired":
        guide.private_write(path(row.path, "archive-done"), {})
    if case == "wrong-region":
        parent = guide.read_json(row.parent_path)
        parent["requested_regions"] = ["unrelated"]
        row.parent_path.write_bytes(guide.encode(parent))
    if case == "unknown":
        reference = "rollout-000000000000"
    if case == "wrong-child":
        pilot.agent.child.plan_sha256 = "0" * 64
    _patch(monkeypatch, core.installation_inventory, "inventory", return_value=rows)
    from argparse import Namespace

    args = Namespace(
        install_command="core",
        resume_rollout=reference,
        enrollment_mode=None,
        core_enrollment_mode="automatic" if case == "enrollment" else None,
    )
    if case == "ok":
        assert guide.run(args, registry) == 0
        resumed.assert_called_once_with(
            registry,
            {
                "plan": str(row.parent_path),
                "plan_sha256": core.deploy.sha256(row.parent_path.read_bytes()),
            },
        )
    else:
        with pytest.raises(FleetManagerError):
            guide.run(args, registry)
        resumed.assert_not_called()
    assert Draft.saved_plan(registry) == existing
    _no_changes(pilot)


def test_candidates_deduplicate_without_aws_or_guessing_from_a_name(pilot, monkeypatch):
    r = pilot.row
    _patch(
        monkeypatch,
        core.installation_inventory,
        "inventory",
        return_value=[
            replace(r, source="local"),
            replace(r, status="verified"),
            replace(r, stack_id=pilot.original[ADMIN]),
            replace(r, parent_path=None),
            replace(r, plan_sha256="1" * 64),
            r,
            replace(r, account_id=pilot.failed[0]),
        ],
    )
    [row] = core.candidates("synthetic")
    assert row.name == "rollout-" + r.plan_sha256[:12]
    assert row.account_id is None and row.path == r.path and row.source == "partial"
    assert not pilot.cfn.method_calls


@pytest.mark.parametrize(
    "issue",
    [
        "two-regions",
        "forwarding",
        "automatic",
        "receipt",
        "reuse",
        "orphan-approval",
        "different-release",
    ],
)
def test_ineligible_source_stops_before_aws_or_approval(pilot, issue):
    if issue in ("two-regions", "forwarding"):
        parent = guide.read_json(pilot.row.parent_path)
        if issue == "two-regions":
            parent["requested_regions"].append("us-west-2")
        else:
            parent["forwarding"] = [{"source": "us-west-2"}]
        pilot.row.parent_path.write_bytes(guide.encode(parent))
    elif issue == "automatic":
        pilot.agent.config["organization"]["enrollment_mode"] = "automatic"
    elif issue == "receipt":
        guide.private_write(pilot.receipt, {})
    elif issue == "reuse":
        guide.private_write(path(pilot.base, "review"), {"schema": core.recovery.REVIEW})
    elif issue == "orphan-approval":
        guide.private_write(path(pilot.base, "approved"), {"review_sha256": "e" * 64})
    else:
        pilot.agent.config["core"]["release_sha256"] = "0" * 64
    with pytest.raises(FleetManagerError):
        pilot.run_reset()
    assert not pilot.cfn.method_calls
    pilot.ask.assert_not_called()
    _no_changes(pilot)


@pytest.mark.parametrize("stage", ["registry", "identity", "owner"])
def test_late_changes_after_exact_approval_are_rechecked_before_submission(pilot, stage):
    def approval(prompt):
        if stage == "registry":
            pilot.recheck.side_effect = FleetManagerError("registry changed")
        elif stage == "identity":
            pilot.agent.identities = {}
        else:
            pilot.rows[pilot.failed[0]][0]["proof"]["tag_sha256"] = "2" * 64
        return pilot.phrase

    pilot.ask.side_effect = approval
    with pytest.raises(FleetManagerError):
        pilot.run_reset()
    _no_changes(pilot)


@pytest.mark.parametrize("interruption", ["detach-ack", "between-members", "last-proof"])
def test_resume_keeps_original_failed_only_operation_and_proves_absence_before_done(
    pilot, interruption
):
    original = pilot.remove.side_effect
    detach_members = pilot.cfn.delete_stack_instances.side_effect
    if interruption == "detach-ack":

        def no_ack(**kw):
            detach_members(**kw)
            raise TimeoutError("response lost")

        pilot.cfn.delete_stack_instances.side_effect = no_ack
    else:

        def interrupted(session, **kw):
            if kw["account"] == pilot.failed[-1]:
                # A false success must also be rejected by the final absence check.
                return interruption == "last-proof"
            return original(session, **kw)

        pilot.remove.side_effect = interrupted
    with pytest.raises(FleetManagerError):
        pilot.run_reset()
    assert not path(pilot.base, "reset-done").exists()
    assert detach.claimed(pilot.journal)
    assert pilot.cleared == (set() if interruption == "detach-ack" else {pilot.failed[0]})
    pin = pilot.agent.pin
    pilot.remove.side_effect = original
    assert pilot.run_reset() == 0
    assert guide.read_json(path(pilot.base, "reset-done"), private=True) == {"review_sha256": pin}
    assert pilot.cleared == set(pilot.failed)
    pilot.cfn.delete_stack_instances.assert_called_once()
    pilot.cfn.delete_stack_set.assert_not_called()
    pilot.cfn.create_stack_instances.assert_not_called()


def test_reinstall_lost_response_observes_without_second_approval_or_submission(pilot):
    assert pilot.run_reset() == 0
    pilot.ask.return_value = "yes"

    def no_ack(**kw):
        pilot.create_members(**kw)
        raise TimeoutError("response lost")

    pilot.cfn.create_stack_instances.side_effect = no_ack
    with pytest.raises(FleetManagerError):
        core.reinstall(pilot.agent)
    assert retry.claimed(pilot.journal) and not pilot.receipt.exists()
    pilot.ask.side_effect = AssertionError("observation should not ask for a new approval")
    core.reinstall(pilot.agent)
    pilot.ensure.assert_called_once()
    pilot.cfn.create_stack_instances.assert_called_once()
    assert guide.read_json(pilot.receipt, private=True)["recovery"]["restored"] == pilot.restored


def test_mixed_rollback_and_deleted_members_stop_before_inspection(pilot):
    pilot.live[pilot.original[pilot.failed[0]]]["StackStatus"] = "ROLLBACK_COMPLETE"
    with pytest.raises(FleetManagerError):
        pilot.run_reset()
    pilot.inspect.assert_not_called()
    pilot.ask.assert_not_called()
    _no_changes(pilot)


def test_only_explicitly_reviewed_rollback_shells_are_removed_before_data(pilot):
    for account in pilot.failed:
        pilot.live[pilot.original[account]].update(
            StackStatus="ROLLBACK_COMPLETE", EnableTerminationProtection=False
        )
    detach_members = pilot.cfn.delete_stack_instances.side_effect

    def remove_shells(**kw):
        assert kw["RetainStacks"] is False
        assert kw["DeploymentTargets"]["Accounts"] == pilot.failed
        review = guide.read_json(path(pilot.base, "review"), private=True)
        assert review["rollback_stacks"] == pilot.failed
        assert "Rolled-back stack still present" in pilot.output()
        assert "any listed rolled-back stacks" in pilot.output()
        assert not pilot.cleared
        result = detach_members(**kw)
        for account in pilot.failed:
            pilot.live[pilot.original[account]]["StackStatus"] = "DELETE_COMPLETE"
        return result

    pilot.cfn.delete_stack_instances.side_effect = remove_shells
    assert pilot.run_reset() == 0
    assert pilot.cleared == set(pilot.failed)
    assert [c.kwargs["account"] for c in pilot.inspect.call_args_list] == pilot.failed * 2
    assert all(c.kwargs["rollback"] is True for c in pilot.inspect.call_args_list)
    assert all(
        c.kwargs["rollback"] is False
        for c in pilot.inventory.call_args_list
        if c.kwargs.get("only")
    )
    assert [r["Account"] for r in pilot.instances] == [ADMIN]
    pilot.cfn.delete_stack_instances.assert_called_once()
    pilot.cfn.delete_stack_set.assert_not_called()

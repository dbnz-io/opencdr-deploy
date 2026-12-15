from argparse import Namespace
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock

import pytest
from test_guided_backfill import backfill, guided_backfill_step, system  # noqa: F401
from test_guided_install import ACCOUNT, REGION, disallow_session, pinned_release, standalone  # noqa: F401

from opencdr_deploy import guided_execution as execution
from opencdr_deploy import guided_install as guide
from opencdr_deploy import guided_members, guided_organization, guided_packages, regional_wizard
from opencdr_deploy import guided_wizard as wizard
from opencdr_deploy import regional_install as regional
from opencdr_deploy.fleet_api import FleetManagerError


@pytest.fixture
def approved(tmp_path, monkeypatch, pinned_release):  # noqa: F811
    config = standalone(tmp_path)
    plan = regional.write_plan(
        tmp_path / "regional.json",
        topology="regional",
        requested=[REGION],
        cohorts=[{"config": config, "region": REGION, "members": {ACCOUNT: "core"}}],
        forwarding=[],
        excluded=[],
    )
    monkeypatch.setattr(wizard, "terminal", lambda: None)
    monkeypatch.setattr(guide.boto3, "Session", disallow_session)
    monkeypatch.setattr(regional, "_refresh_preflight", lambda *a, **kw: None)
    return Namespace(
        plan=Path(plan["plan"]),
        plan_sha256=plan["plan_sha256"],
        install_command="resume",
        guided=True,
    )


def test_guided_flow_waits_and_bounds_one_job_then_resumes_without_replaying(
    approved, monkeypatch, capsys
):
    approvals, calls = [], []
    statuses = iter(["not-prepared", "REVIEW_IN_PROGRESS", "CREATE_IN_PROGRESS"])

    def status(*_):
        state = next(statuses, "CREATE_COMPLETE")
        return {
            "parts": {"core": {"state": state, "deployment_verified": state == "CREATE_COMPLETE"}}
        }

    monkeypatch.setattr(guide, "status", status)
    monkeypatch.setattr(wizard, "infrastructure_step", lambda _, __, step: calls.append(step))
    monkeypatch.setattr(wizard, "confirm", lambda _, __, summary, **kw: approvals.append(summary))
    waits = []
    monkeypatch.setattr(execution.time, "sleep", waits.append)
    monkeypatch.setattr(execution.time, "time", lambda: 1000)
    now = datetime.fromtimestamp(1960, UTC).isoformat()
    jobs = iter(
        [
            {"state": "waiting", "earliest_start": now},
            {"state": "ready-to-start"},
            {"state": "planned", "revision": 1},
            {"state": "running", "revision": 2},
            {"state": "completed", "revision": 3, "retained_scan_verified": True},
        ]
    )

    def job(args, config):
        if args.apply:
            assert args.approved_job == "original"
            calls.append(args.approved_revision)
        return {"job_id": "original", **next(jobs)}

    monkeypatch.setattr(guided_members, "backfill", job)

    def activation(args, config):
        assert args.backfill_id == "original"
        assert args.reason
        guide.private_write(
            args.output,
            {
                "account_id": args.target_account_id,
                "action": "activate",
                "stack": "reviewed-core",
                "reason": args.reason,
                "region": REGION,
                "snapshot": {"backfill": {"id": args.backfill_id}},
            },
        )
        calls.append("prepare activation")

    monkeypatch.setattr(guide, "activation_plan", activation)

    def apply(args, config):
        calls.append("apply activation")
        return {"applied": True}

    monkeypatch.setattr(guide, "activate", apply)
    monkeypatch.setattr(guided_members, "activation_readback", lambda *_: {"active": True})
    for _ in range(2):
        assert regional.run_parent(approved, None) == 0
        assert approved.install_summary["setup"] == "complete"
        assert approved.install_summary["targets"] == [
            {
                "account_id": ACCOUNT,
                "region": REGION,
                "deployment": "verified",
                "detection": "active",
                "indexing": "completed",
                "fleet_registration": "not used",
                "collection": "not used",
            }
        ]
    assert waits == [10, 960]
    assert calls == [
        "prepare Core",
        "apply Core",
        0,
        1,
        2,
        "prepare activation",
        "apply activation",
    ]
    assert len(approvals) == 2
    out = capsys.readouterr().out
    assert "16:00 remaining" in out and "Core infrastructure verified" in out
    clean = " ".join(out.split())
    assert "Next check at 00:32:40 UTC" in clean
    assert "without replaying past events" in clean
    assert "Job · original · up to 100 calls, at most 10 items per batch" in clean
    assert "Retained detection indexing · completed" in clean
    assert "Checking retained events" not in clean
    assert "Verified Core detection feeds · 1 of 1 planned" in out
    assert "Core detections active" not in out and "Core installation complete" not in out
    assert "Choose a reviewed regional step" not in out
    assert "cloud_writes" not in out and "{" not in out


@pytest.mark.parametrize("choice", ["core", "resume-core"])
def test_independent_core_ends_with_one_package_offer(approved, monkeypatch, choice):
    registry = approved.plan.parent / "registry.json"
    result = {
        "setup": "complete",
        "plan": str(approved.plan),
        "plan_sha256": approved.plan_sha256,
        "targets": [{"account_id": ACCOUNT, "region": REGION, "collection": "not used"}],
    }
    start = Mock(return_value=result)
    monkeypatch.setattr(regional_wizard, "start", start)
    monkeypatch.setattr(wizard, "_welcome", lambda _: choice)
    offer = Mock(side_effect=lambda summary: summary.update(setup="partial"))
    monkeypatch.setattr(guided_packages, "offer", offer)

    assert wizard.start(registry)["setup"] == "partial"
    start.assert_called_once_with(
        registry, None, core_only=True, resume_saved=choice == "resume-core"
    )
    offer.assert_called_once_with(result)


def test_fleet_to_core_preserves_package_pause_without_reopening_fleet_menu(approved, monkeypatch):
    fleet = {"deployment_verified": True, "plan": "fleet.json", "plan_sha256": "a" * 64}
    summary = {
        "setup": "complete",
        "plan": str(approved.plan),
        "plan_sha256": approved.plan_sha256,
        "targets": [{"account_id": ACCOUNT, "region": REGION, "collection": "verified"}],
    }
    menu = Mock(side_effect=["core"])
    monkeypatch.setattr(wizard, "choose", menu)
    monkeypatch.setattr(wizard, "_used_fleet", lambda *_: True)
    monkeypatch.setattr(regional_wizard, "start", Mock(return_value=summary))
    offer = Mock(side_effect=lambda result: result.update(setup="paused"))
    monkeypatch.setattr(guided_packages, "offer", offer)
    result = wizard.offer_core(approved.plan.parent / "registry.json", fleet)
    assert result["setup"] == "paused" and result["core"] is summary
    offer.assert_called_once_with(summary)
    menu.assert_called_once()


def test_core_pause_and_legacy_handoffs_never_prompt_for_packages(monkeypatch):
    offer = Mock()
    monkeypatch.setattr(guided_packages, "offer", offer)
    for result in (
        {"setup": "complete", "plan": "old", "plan_sha256": "a" * 64},
        {"setup": "partial", "targets": [{}]},
        {"setup": "paused", "plan": "saved", "plan_sha256": "b" * 64, "targets": [{}]},
    ):
        assert wizard._after_core(result) is result
    offer.assert_not_called()


def test_manual_regional_resume_has_one_parent_action_and_read_only_status(approved, monkeypatch):
    _, plan = regional.open_parent(approved)
    child, config = regional.receipt_for(approved, plan, plan["cohorts"][0], create=True)
    guide.private_write(
        guide.companion(child.plan, "member", f"{ACCOUNT}.backfill-receipt.json"), {"job_id": "job"}
    )
    guide.private_write(guide.companion(child.plan, "core", "connection.json"), {})
    monkeypatch.setattr(
        guide, "status", lambda *_: {"parts": {"core": {"deployment_verified": True}}}
    )
    monkeypatch.setattr(wizard, "completed_status", lambda *_: None)
    assert wizard.workflow(child, config)[0] is None

    resume = Mock()
    monkeypatch.setattr(guided_packages, "resume", resume)
    approved.guided = False
    approved.install_command = "status"
    approved.output = None
    assert regional.run_parent(approved, None) == 0
    resume.assert_not_called()
    approved.install_command = "resume"
    choices = iter(["Check status", wizard.PACKAGES_ACTION, "Exit"])

    def choose(_, options):
        assert options.count(wizard.PACKAGES_ACTION) == 1
        return next(choices)

    monkeypatch.setattr(wizard, "choose", choose)
    assert regional.run_parent(approved, None) == 0
    resume.assert_called_once_with(approved, regional_plan=plan)


def test_flat_resume_offers_packages_after_feed_and_handoff(approved, monkeypatch):
    config = standalone(approved.plan.parent)
    path = approved.plan.parent / "flat.json"
    args = Namespace(plan=path, plan_sha256=guide.plan(config, path)["plan_sha256"])
    monkeypatch.setattr(
        guide, "status", lambda *_: {"parts": {"core": {"deployment_verified": True}}}
    )
    guide.private_write(
        guide.companion(path, "member", f"{ACCOUNT}.backfill-receipt.json"), {"job_id": "job"}
    )
    assert wizard.workflow(args, config)[0] == "prepare activation"
    monkeypatch.setattr(wizard, "completed_status", lambda *_: None)
    assert wizard.workflow(args, config)[0] == "export Core connection"
    guide.private_write(guide.companion(path, "core", "connection.json"), {})
    resume = Mock()
    monkeypatch.setattr(guided_packages, "resume", resume)
    choices = iter([wizard.PACKAGES_ACTION, "exit"])

    def choose(_, options):
        assert options.count(wizard.PACKAGES_ACTION) == 1
        return next(choices)

    monkeypatch.setattr(wizard, "choose", choose)
    wizard.resume(args, config)
    resume.assert_called_once_with(args, config=config)


def test_timeout_rechecks_original_operation_and_never_reapplies(approved, monkeypatch):
    states = iter(["REVIEW_IN_PROGRESS", "CREATE_IN_PROGRESS", "CREATE_IN_PROGRESS"])
    monkeypatch.setattr(guide, "status", lambda *_: {"parts": {"core": {"state": next(states)}}})
    monkeypatch.setattr(execution, "MAX_POLLS", 1)
    monkeypatch.setattr(execution.time, "sleep", lambda _: None)
    effect = Mock()
    monkeypatch.setattr(wizard, "infrastructure_step", effect)
    assert regional.run_parent(approved, None) == 1
    assert approved.install_summary["targets"][0]["deployment"] == "unverified"
    effect.assert_called_once()
    assert effect.call_args.args[2] == "apply Core"


@pytest.mark.parametrize("error", [KeyboardInterrupt(), EOFError(), wizard.Back()])
def test_pause_leaves_original_plan(approved, monkeypatch, error):
    original = approved.plan.read_bytes()
    monkeypatch.setattr(guide, "status", Mock(side_effect=error))
    assert regional.run_parent(approved, None) == 2
    assert approved.install_summary["setup"] == "paused"
    assert approved.plan.read_bytes() == original


@pytest.mark.parametrize("wrong", ["job", "missing", "revision"])
def test_reject_changed_scan_before_any_write(backfill, wrong):  # noqa: F811
    _, core, options, path, draft, missing = backfill
    core.request = Mock(return_value=missing if wrong == "missing" else (200, draft))
    with pytest.raises(FleetManagerError, match="scan"):
        guided_backfill_step(
            core,
            **options,
            allow_mutation=True,
            approved_job="different" if wrong == "job" else draft["job_id"],
            approved_revision=2 if wrong == "revision" else 1,
        )
    assert all(call.args == ("GET", path) for call in core.request.call_args_list)


def test_unconfirmed_scan_stops_instead_of_reissuing(approved, monkeypatch):
    first = {"job_id": "same", "state": "ready-to-start"}
    lost = {"job_id": "same", "state": "unconfirmed"}
    monkeypatch.setattr(
        guide, "status", lambda *_: {"parts": {"core": {"deployment_verified": True}}}
    )
    calls = Mock(side_effect=[first, lost])
    monkeypatch.setattr(guided_members, "backfill", calls)
    monkeypatch.setattr(wizard, "confirm", lambda *a, **k: None)
    assert regional.run_parent(approved, None) == 1
    assert [call.args[0].apply for call in calls.call_args_list] == [False, True]
    assert approved.install_summary["targets"][0]["detection"] == "unverified"


def test_access_propagation_is_read_only(approved, monkeypatch):
    org = {"organization": {"call_as": "delegated-admin", "management_profile": "owner"}}
    statuses = iter([{"state": "pending"}, {"state": "ready"}])
    monkeypatch.setattr(guided_organization, "inspect", lambda *_: next(statuses))
    monkeypatch.setattr(execution.time, "sleep", lambda _: None)
    monkeypatch.setattr(wizard, "infrastructure_step", disallow_session)
    execution._delegation(approved, org)


def test_failed_stackset_shows_members_without_retry_or_activation(
    approved, monkeypatch, tmp_path, capsys
):
    from test_guided_install import MEMBER_ACCOUNT, organization

    failed = "222233334444"
    config = organization(tmp_path)
    config["organization"]["target_account_ids"] = [failed, MEMBER_ACCOUNT]
    saved = regional.write_plan(
        tmp_path / "org.plan.json",
        topology="regional",
        requested=[REGION],
        cohorts=[
            {
                "config": config,
                "region": REGION,
                "members": {failed: "other", MEMBER_ACCOUNT: "member"},
            }
        ],
        forwarding=[],
        excluded=[],
    )
    approved.plan, approved.plan_sha256 = Path(saved["plan"]), saved["plan_sha256"]
    current = {
        "state": "failed",
        "targets": [
            {"account_id": MEMBER_ACCOUNT, "state": "succeeded"},
            {"account_id": failed, "state": "failed", "failure": "s3-get-object-denied"},
        ],
    }
    parts = {"core": current, "fleet": {"deployment_verified": True}}
    monkeypatch.setattr(guide, "status", lambda *_: {"parts": parts})
    monkeypatch.setattr(wizard, "infrastructure_step", disallow_session)
    monkeypatch.setattr(execution, "_member", disallow_session)
    monkeypatch.setattr(guided_packages, "_run", disallow_session)
    assert regional.run_parent(approved, None) == 1
    summary = approved.install_summary
    guided_packages.offer(summary)
    assert all(row["deployment"] == "unverified" for row in summary["targets"])
    assert [row["stackset_result"] for row in summary["targets"]] == ["failed", "succeeded"]
    output = " ".join(capsys.readouterr().out.split())
    assert "StackSet instance · succeeded" in output
    assert "S3 denied GetObject" in output and "retained resources" in output
    assert "Run ocdr install core" not in output
    assert "Checking current ZIP access" not in output


@pytest.mark.parametrize("access", ["missing", "candidate", "unknown", None, "error", "stale"])
def test_failed_rollout_inspection_preserves_original_result_on_resume(
    approved, monkeypatch, tmp_path, capsys, access
):
    from test_guided_install import MEMBER_ACCOUNT, organization

    from opencdr_deploy import guided_failed_rollout

    failed, other = "222233334444", "444455556666"
    members = {MEMBER_ACCOUNT: "healthy", failed: "first", other: "second"}
    config = organization(tmp_path)
    config["organization"]["target_account_ids"] = sorted(members)
    cohort = {"config": config, "region": REGION, "members": members}
    plan = {"cohorts": [cohort], "forwarding": [], "excluded": []}
    current = {
        "operation_id": "a" * 32,
        "stack_set_arn": "private-stack-set",
        "state": "stopped" if access == "unknown" else "failed",
        "targets": [
            {"account_id": MEMBER_ACCOUNT, "state": "succeeded"},
            {"account_id": failed, "state": "failed", "failure": "s3-get-object-denied"},
            {"account_id": other, "state": "failed", "failure": "s3-get-object-denied"},
        ],
    }
    report = {
        "operation_id": "b" * 32 if access == "stale" else current["operation_id"],
        "legacy_review": access == "missing",
        "zip_access": access,
        "members": {
            MEMBER_ACCOUNT: {"instance": "CURRENT", "stack": "CREATE_COMPLETE"},
            failed: {
                "instance": "OUTDATED",
                "stack": "DELETE_COMPLETE",
                "retained_tables": 14,
                "retained_buckets": 4,
                "fixed_names": 16,
            },
        },
    }
    inspect = Mock(return_value=report if access else None)
    if access == "error":
        inspect.side_effect = FleetManagerError("private AWS failure detail")
    monkeypatch.setattr(guided_failed_rollout, "inspect", inspect)
    monkeypatch.setattr(regional, "checked_cohort", lambda *_: (approved, config))
    parts = {"core": current, "fleet": {"deployment_verified": True}}
    monkeypatch.setattr(guide, "status", lambda *_: {"parts": parts})
    monkeypatch.setattr(wizard, "infrastructure_step", disallow_session)
    monkeypatch.setattr(wizard, "installation_step", disallow_session)
    monkeypatch.setattr(execution, "_member", disallow_session)

    for _ in range(2):
        summary = execution.run(approved, plan)
        inspect.assert_called_once_with(approved, config, members, current)
        inspect.reset_mock()
        assert summary["setup"] == "partial"
        rows = summary["targets"]
        assert [row["stackset_result"] for row in rows] == ["succeeded", "failed", "failed"]
        assert all(row["deployment"] == row["detection"] == "unverified" for row in rows)
        output = " ".join(capsys.readouterr().out.split())
        assert "private-stack-set" not in output and "private AWS failure detail" not in output
        assert "Checking current ZIP access and member stacks (read-only)…" in output
        assert "S3 denied GetObject" in output and "Feed activation blocked" in output
        assert "Keep this plan and successful members" in output
        assert "Run ocdr install core" not in output
        if access in (None, "error", "stale"):
            assert "Read-only rollout inspection unavailable" in output
            assert "recovery" not in summary and all("recovery" not in row for row in rows)
            continue
        assert summary["recovery"] == {REGION: {k: v for k, v in report.items() if k != "members"}}
        assert [row["recovery"] for row in rows] == [
            report["members"][MEMBER_ACCOUNT],
            report["members"][failed],
            {},
        ]
        assert current["operation_id"] in output
        assert "Current instance · CURRENT · Stack · CREATE_COMPLETE" in output
        assert "Current instance · OUTDATED · Stack · DELETE_COMPLETE" in output
        assert "14 tables · 4 buckets · 16 fixed names" in output
        assert "Current existence and contents are unverified" in output
        assert output.count("Retained resources unverified") == 1 and "0 tables" not in output
        assert ("Could not match a ZIP read grant" in output) == (access == "missing")
        assert ("Ask the bucket owner" in output) == (access == "missing")
        assert ("cannot grant new ZIP permissions" in output) == (access == "missing")
        assert ("Effective access remains unverified" in output) == (access == "candidate")
        assert ("ZIP read access could not be checked" in output) == (access == "unknown")


def test_guided_organization_continues_other_members_and_separates_collection(
    approved, monkeypatch, tmp_path, capsys
):
    from test_guided_install import MEMBER_ACCOUNT, organization

    from opencdr_deploy import guided_collection, guided_registration

    failed = "222233334444"
    config = organization(tmp_path)
    config["organization"]["target_account_ids"] = [failed, MEMBER_ACCOUNT]
    saved = regional.write_plan(
        tmp_path / "org.plan.json",
        topology="regional",
        requested=[REGION],
        cohorts=[
            {
                "config": config,
                "region": REGION,
                "members": {failed: "missing", MEMBER_ACCOUNT: "member"},
            }
        ],
        forwarding=[],
        excluded=[],
    )
    approved.plan, approved.plan_sha256 = Path(saved["plan"]), saved["plan_sha256"]
    monkeypatch.setattr(
        guide,
        "status",
        lambda *_: {
            "parts": {"core": {"deployment_verified": True}, "fleet": {"deployment_verified": True}}
        },
    )

    def receipt(args, config):
        assert args.require_complete
        guide.private_write(args.output, {"member": MEMBER_ACCOUNT})

    def backfill_job(args, config):
        if args.target_account_id == failed:
            raise FleetManagerError("The historical scan is unavailable")
        assert not args.apply
        return {"job_id": "original", "retained_scan_verified": True, "state": "completed"}

    def activation(args, config):
        guide.private_write(
            args.output,
            {
                "account_id": args.target_account_id,
                "action": "activate",
                "stack": "reviewed-core",
                "reason": args.reason,
                "region": REGION,
                "snapshot": {"backfill": {"id": args.backfill_id}},
            },
        )

    api = Mock()
    api.agents.return_value = {"items": []}
    api.request.return_value = (201, {})
    agent = {
        "account_id": MEMBER_ACCOUNT,
        "region": REGION,
        "stage": "core",
        "agent_id": f"core-{MEMBER_ACCOUNT}-{REGION}-core",
        "auth_mode": "iam",
        "enabled": True,
        "allow_writes": False,
        "allow_triage": False,
    }
    monkeypatch.setattr(guide, "stackset_receipt", receipt)
    monkeypatch.setattr(guided_members, "backfill", backfill_job)
    monkeypatch.setattr(guide, "activation_plan", activation)
    monkeypatch.setattr(guide, "activate", lambda *_: {"applied": True})
    monkeypatch.setattr(guided_members, "activation_readback", lambda *_: {"active": True})
    monkeypatch.setattr(guided_registration, "fleet_api", lambda *_: api)
    monkeypatch.setattr(guided_registration, "membership", lambda *_: ("stack", agent))
    monkeypatch.setattr(
        guided_registration,
        "check_agent",
        lambda *_: {"state": "registered" if api.request.called else "absent"},
    )
    collection = Mock(return_value="paused")
    monkeypatch.setattr(guided_collection, "observe_collection", collection)
    confirmations = Mock(return_value="yes")
    monkeypatch.setattr(wizard, "ask", confirmations)
    assert regional.run_parent(approved, None) == 1
    summary = approved.install_summary
    assert summary["setup"] == "partial"
    unavailable, active = summary["targets"]
    assert unavailable["detection"] == unavailable["fleet_registration"] == "unverified"
    assert active["detection"] == "active"
    assert active["fleet_registration"] == "registered"
    assert active["collection"] == "paused"
    assert collection.call_args.args[-1] == MEMBER_ACCOUNT
    api.request.assert_called_once_with("POST", "/v1/agents", agent)
    assert confirmations.call_count == 2
    out = capsys.readouterr().out
    assert failed in out and MEMBER_ACCOUNT in out
    assert "Core installation needs attention" in out
    assert "{" not in out and "registration_revision" not in out
    assert "Review SHA-256" not in out
    assert "Core infrastructure verified" not in out
    offer = Mock()
    monkeypatch.setattr(guided_packages, "offer", offer)
    wizard._after_core(summary)
    offer.assert_called_once_with(summary)


@pytest.fixture
def approved_member(approved, tmp_path, monkeypatch):
    from test_guided_install import MEMBER_ACCOUNT, organization

    from opencdr_deploy import sso_access, sso_discovery

    sessions = {"team": {"sso_start_url": "https://team.awsapps.com/start", "sso_region": REGION}}
    sdk = Namespace(full_config={"profiles": {}, "sso_sessions": sessions})
    monkeypatch.setattr(sso_discovery, "sessions", lambda: sessions)
    monkeypatch.setattr(sso_access, "get_session", lambda: sdk)
    profile = sso_access.profile_for("team", MEMBER_ACCOUNT, "CoreOperator")
    other = sso_access.profile_for("team", MEMBER_ACCOUNT, "OtherRole")
    saved = regional.write_plan(
        tmp_path / "org.plan.json",
        topology="regional",
        requested=[REGION],
        cohorts=[
            {
                "config": organization(tmp_path),
                "region": REGION,
                "members": {MEMBER_ACCOUNT: profile},
            }
        ],
        forwarding=[],
        excluded=[],
    )
    approved.plan, approved.plan_sha256 = Path(saved["plan"]), saved["plan_sha256"]
    return approved, MEMBER_ACCOUNT, profile, other


def test_same_account_role_swap_after_stackset_check_blocks_member_steps(
    approved_member, monkeypatch
):
    approved, account, original, other = approved_member

    def deploy(child, config):
        # The regional receipt has already been checked. Simulate a change while AWS deploys.
        binding = guide.companion(child.plan, "member", f"{account}.profile.json")
        reference = guide.read_json(binding, private=True)
        assert reference["profile"] == original
        binding.write_bytes(guide.encode({**reference, "profile": other}))
        receipt = guide.companion(child.plan, "core", "stackset-receipt.json")
        guide.private_write(receipt, {"member": account})

    monkeypatch.setattr(execution, "_deploy", deploy)
    monkeypatch.setattr(execution, "_backfill", disallow_session)
    monkeypatch.setattr(wizard, "completed_status", disallow_session)
    monkeypatch.setattr(wizard, "members_step", disallow_session)
    assert regional.run_parent(approved, None) == 1
    (row,) = approved.install_summary["targets"]
    assert row["deployment"] == "verified"
    assert row["detection"] == row["fleet_registration"] == "unverified"


@pytest.mark.parametrize("drift", ["role", "account", "pin", "permissions", "missing"])
def test_reopened_regional_child_rechecks_member_binding(approved_member, drift):
    approved, account, original, other = approved_member
    _, plan = regional.open_parent(approved)
    cohort = plan["cohorts"][0]
    child, _ = regional.checked_cohort(approved, plan, cohort)
    receipt = guide.companion(child.plan, "core", "stackset-receipt.json")
    guide.private_write(receipt, {"member": account})
    child, config = regional.receipt_for(approved, plan, cohort, create=False)
    assert wizard.member_fields(child, config, account)["profile"] == original
    binding = guide.companion(child.plan, "member", f"{account}.profile.json")
    if drift == "permissions":
        binding.chmod(0o644)
    elif drift == "missing":
        binding.unlink()
    else:
        changes = {
            "role": {"profile": other},
            "account": {"account_id": ACCOUNT},
            "pin": {"plan_sha256": "0" * 64},
        }
        binding.write_bytes(guide.encode({**guide.read_json(binding), **changes[drift]}))
    with pytest.raises(FleetManagerError):
        wizard.member_fields(child, config, account)


def test_standalone_child_cannot_override_reviewed_profile(approved):
    _, plan = regional.open_parent(approved)
    child, config = regional.checked_cohort(approved, plan, plan["cohorts"][0])
    assert wizard.member_fields(child, config, ACCOUNT)["profile"] == "core"
    guide.private_write(
        guide.companion(child.plan, "member", f"{ACCOUNT}.profile.json"),
        {"account_id": ACCOUNT, "plan_sha256": child.plan_sha256, "profile": "different-role"},
    )
    with pytest.raises(FleetManagerError, match="original regional plan"):
        wizard.member_fields(child, config, ACCOUNT)


def test_scope_drift_between_members_blocks_registration_before_any_approval(approved, monkeypatch):
    wrong = guide.companion(approved.plan, "member", f"{ACCOUNT}.registration.json")
    guide.private_write(
        wrong,
        {
            "profile": "core",
            "registration": {"account_id": "222233334444"},
        },
    )
    monkeypatch.setattr(execution, "_backfill", lambda *_: "original")
    monkeypatch.setattr(wizard, "completed_status", disallow_session)
    monkeypatch.setattr(wizard, "confirm", disallow_session)
    with pytest.raises(FleetManagerError, match="approved Core member"):
        execution._member(
            approved, standalone(approved.plan.parent), {"account_id": ACCOUNT, "region": REGION}
        )


def test_forwarding_ready_is_approved_once_and_rechecked(approved, monkeypatch):
    from opencdr_deploy import regional_forwarding

    status = iter(
        [
            "ready-to-prepare",
            "ready-to-prepare",
            "ready-to-apply",
            "ready-to-apply",
            "applying",
            "verified",
        ]
    )
    scope = {
        "profile": "core",
        "account_id": ACCOUNT,
        "stage": "prod",
        "home_region": REGION,
        "source_region": "us-east-2",
    }
    monkeypatch.setattr(regional, "forward_target", lambda *_: (scope, "original"))
    monkeypatch.setattr(
        regional_forwarding,
        "status",
        lambda *_: {
            "state": next(status),
            "review": {"resources": {"Source": "Rule"}},
            "review_sha256": "a" * 64,
        },
    )
    prepare = Mock(return_value={"state": "preparation-pending"})
    apply = Mock(return_value={"state": "apply-unconfirmed"})
    monkeypatch.setattr(regional_forwarding, "prepare", prepare)
    monkeypatch.setattr(regional_forwarding, "apply", apply)
    waits = []
    monkeypatch.setattr(execution.time, "sleep", waits.append)
    approve = Mock()
    monkeypatch.setattr(wizard, "confirm", approve)
    execution._forward(approved, {}, scope)
    prepare.assert_called_once()
    apply.assert_called_once()
    assert approve.call_count == 2
    assert waits == [10, 10, 10]


def test_approval_has_a_maximum_even_if_job_keeps_advancing(approved, monkeypatch, capsys):
    monkeypatch.setattr(execution, "MAX_BATCHES", 2)
    steps = Mock(
        side_effect=[{"job_id": "initial", "state": "running", "revision": i} for i in range(1, 4)]
    )
    monkeypatch.setattr(guided_members, "backfill", steps)
    confirm = Mock()
    monkeypatch.setattr(wizard, "confirm", confirm)
    config = standalone(approved.plan.parent)
    context = {"account": ACCOUNT, "member": wizard.member_fields(approved, config, ACCOUNT)}
    with pytest.raises(FleetManagerError, match="approved scan limit"):
        execution._backfill(approved, config, context)
    confirm.assert_called_once()
    assert [call.args[0].apply for call in steps.call_args_list] == [False, True, True]
    assert "up to 2 calls" in capsys.readouterr().out


def test_excluded_regions_are_not_reported_as_installed(approved, monkeypatch, capsys):
    _, plan = regional.open_parent(approved)
    plan["excluded"] = [{"account_id": ACCOUNT, "region": "us-west-2"}]
    monkeypatch.setattr(
        guide, "status", lambda *_: {"parts": {"core": {"deployment_verified": True}}}
    )

    def active(child, config, row):
        row["detection"] = "active"

    monkeypatch.setattr(execution, "_member", active)
    result = execution.run(approved, plan)
    assert result["setup"] == "partial"
    message = capsys.readouterr().out
    assert "Excluded · 111111111111 · us-west-2" in message
    assert "separate plan" in message
    assert "Core infrastructure verified" not in message
    assert "registration not used" not in message


def test_drain_countdown_shows_only_remaining_time(approved, monkeypatch, capsys):
    monkeypatch.setattr(execution.terminal_ui, "interactive", lambda: True)
    waits = []
    monkeypatch.setattr(execution.time, "time", lambda: 1000)
    monkeypatch.setattr(execution.time, "sleep", waits.append)
    execution._wait_for_runtime(datetime.fromtimestamp(1002, UTC).isoformat())
    message = capsys.readouterr().out
    assert "00:02 remaining" in message and "00:01 remaining" in message
    assert waits == [1, 1]


def test_declining_first_approval_pauses_without_mutation(approved, monkeypatch, capsys):
    monkeypatch.setattr(guide, "status", lambda *_: {"parts": {"core": {"state": "not-prepared"}}})
    monkeypatch.setattr(guide, "prepare", disallow_session)
    monkeypatch.setattr(wizard, "ask", lambda _, default: default)
    assert regional.run_parent(approved, None) == 2
    assert approved.install_summary["setup"] == "paused"
    message = capsys.readouterr().out
    assert "Core installation paused" in message and "ocdr install core" in message
    assert "{" not in message


def test_resume_activated_core_registers_once_then_summarizes_after_packages(
    approved, tmp_path, monkeypatch, capsys
):
    from test_guided_install import MEMBER_ACCOUNT, organization

    from opencdr_deploy import guided_collection, guided_registration

    config = organization(tmp_path)
    saved = regional.write_plan(
        tmp_path / "active.json",
        topology="regional",
        requested=[REGION],
        cohorts=[{"config": config, "region": REGION, "members": {MEMBER_ACCOUNT: "member"}}],
        forwarding=[],
        excluded=[],
    )
    approved.plan, approved.plan_sha256 = Path(saved["plan"]), saved["plan_sha256"]
    _, parent = regional.open_parent(approved)
    child, _ = regional.receipt_for(approved, parent, parent["cohorts"][0], create=True)
    guide.private_write(guide.companion(child.plan, "core", "stackset-receipt.json"), {})

    def path(suffix):
        return guide.companion(child.plan, "member", f"{MEMBER_ACCOUNT}.{suffix}.json")

    guide.private_write(
        path("backfill-receipt"),
        {"job_id": "original", "retained_scan_verified": True, "state": "completed"},
    )
    guide.private_write(
        path("activation"),
        {"account_id": MEMBER_ACCOUNT, "snapshot": {"backfill": {"id": "original"}}},
    )
    guide.private_write(path("activation-receipt"), {"applied": True})
    verified = {"deployment_verified": True}
    monkeypatch.setattr(
        guide, "status", lambda *_: {"parts": {"fleet": verified, "core": verified}}
    )
    monkeypatch.setattr(wizard, "infrastructure_step", disallow_session)
    monkeypatch.setattr(guided_members, "backfill", disallow_session)
    monkeypatch.setattr(guide, "activate", disallow_session)
    monkeypatch.setattr(guided_members, "activation_readback", lambda *_: {"active": True})
    name = f"core-{MEMBER_ACCOUNT}-{REGION}-core"
    member = {
        "account_id": MEMBER_ACCOUNT,
        "agent_id": name,
        "name": name,
        "region": REGION,
        "stage": "core",
        "api_url": f"https://example123.execute-api.{REGION}.amazonaws.com/core",
        "auth_mode": "iam",
        "enabled": True,
        "allow_writes": False,
        "allow_triage": False,
    }
    monkeypatch.setattr(guided_registration, "membership", lambda *_: ("stack", member))
    posted = []
    denied = True

    def request(method, route, body=None):
        if method == "POST":
            assert route == "/v1/agents" and body == member and not posted
            posted.append(body)
            return 201, {}
        assert method == "GET" and route == f"/v1/agents/{name}"
        if denied:
            return 403, {"error_code": "access_denied"}
        if not posted:
            return 404, {"error_code": "agent_not_found", "request_id": "fixture"}
        return 200, {"agent": {**posted[0], "rev": 1}}

    api = Mock()
    api.request.side_effect = request
    api.agents.return_value = {"items": [], "next_token": None}
    monkeypatch.setattr(guided_registration, "fleet_api", lambda *_: api)
    approval = Mock(side_effect=["no", "yes"])
    monkeypatch.setattr(wizard, "ask", approval)
    observe = Mock(return_value={"package_id": "aws-standard", "state": "stored"})
    monkeypatch.setattr(guided_packages, "_observe", observe)
    monkeypatch.setattr(guided_collection, "observe_collection", lambda *_: "paused")
    monkeypatch.setattr(guided_collection, "offer_collection", lambda *_: None)

    def resume():
        summary = regional_wizard._review_plan(None, saved, resumed=True)
        final = wizard._after_core(summary)
        return final, " ".join(capsys.readouterr().out.split())

    result, out = resume()
    assert result["setup"] == "partial"
    assert out.count("Core installation needs attention") == 1
    assert "Fleet registration unverified" in out and "Continue setup" in out
    assert "HTTP 403" in out and "permission to read this agent" in out
    assert "Final step" not in out and "Detection packages stored" not in out
    assert not path("registration").exists() and not posted
    observe.assert_not_called()
    approval.assert_not_called()

    denied = False
    result, out = resume()
    assert result["setup"] == "paused" and "Core installation paused" in out
    assert "Give Fleet Manager read-only access to this Core" in out and "Register Core" in out
    assert path("registration").exists() and not posted
    observe.assert_not_called()

    for _ in range(2):
        result, out = resume()
        assert result["targets"][0]["fleet_registration"] == "registered"
        assert out.count("Fleet collection needs verification") == 1
        assert out.index("Detection packages stored") < out.index("Fleet registration verified ·")
        assert "Collection paused" in out and "Detection package · aws-standard · stored" in out
    assert approval.call_count == 2 and posted == [member]
    assert observe.call_count == 2

    denied = True
    result, out = resume()
    assert result["setup"] == "partial" and "Detection feed active" in out
    assert "Fleet registration unverified" in out
    assert observe.call_count == 2 and posted == [member]


def test_packages_skip_only_unregistered_members(monkeypatch, capsys):
    accounts = ["111111111111", "222222222222", "333333333333"]
    rows = [
        {
            "account_id": account,
            "region": REGION,
            "deployment": "verified",
            "detection": "active",
            "fleet_registration": state,
        }
        for account, state in zip(accounts, ["unverified", "registered", "not used"], strict=True)
    ]
    summary = {"setup": "partial", "targets": rows, "plan": "saved", "plan_sha256": "a" * 64}
    targets = [
        Namespace(account=account, deployment={"home_region": REGION}) for account in accounts[1:]
    ]
    selected = Mock(return_value=targets)
    monkeypatch.setattr(guided_packages, "_targets", selected)
    configure = Mock(return_value=[{"state": "stored"}, {"state": "stored"}])
    monkeypatch.setattr(guided_packages, "configure", configure)
    guided_packages.offer(summary)
    assert selected.call_args.kwargs["active"] == {(account, REGION) for account in accounts[1:]}
    assert configure.call_args.args[1] == targets
    assert summary["setup"] == "partial"
    assert "Skipping package setup" in capsys.readouterr().out


def test_linear_wait_shows_next_check_without_redraw(monkeypatch, capsys):
    monkeypatch.setattr(execution.terminal_ui, "interactive", lambda: False)
    monkeypatch.setattr(execution.time, "time", lambda: 1000)
    sleep = Mock()
    monkeypatch.setattr(execution.time, "sleep", sleep)
    execution._wait_for_runtime(datetime.fromtimestamp(1130, UTC).isoformat())
    sleep.assert_called_once_with(130)
    output = capsys.readouterr().out
    assert "02:10 remaining" in output and "Next check at 00:18:50 UTC" in output
    assert "Ctrl+C" in output and "\\r" not in output and "\\x1b" not in output


@pytest.mark.parametrize(
    "package, expected",
    [
        ({"state": "stored", "runtime_activation": "verified"}, "catalog generation observed"),
        ({"state": "stored", "runtime_activation": "not_verified"}, "checks pending"),
        ({"state": "stored", "historical_receipt": True}, "Evaluator · unverified"),
        ({"state": "pending", "approval_id": "review-123"}, "Owner review · review-123"),
        ({"state": "deferred"}, "deferred · no rules added"),
        ({"state": "attention", "reason": "Ask the Core owner."}, "Ask the Core owner."),
    ],
)
def test_receipt_keeps_rule_storage_separate_from_a_new_detection(capsys, package, expected):
    execution.print_summary(
        {
            "plan": "saved.json",
            "setup": "partial" if package["state"] in {"pending", "attention"} else "complete",
            "targets": [
                {
                    "account_id": ACCOUNT,
                    "region": REGION,
                    "deployment": "verified",
                    "detection": "active",
                    "indexing": "completed",
                    "fleet_registration": "registered",
                    "collection": "verified",
                }
            ],
            "detection_packages": [
                {"account_id": ACCOUNT, "home_region": REGION, "rule_count": 2, **package}
            ],
            "excluded": [],
            "forwarding": [],
        }
    )
    output = " ".join(capsys.readouterr().out.split())
    assert expected in output
    assert "Detection feed active" in output
    assert "Fleet registration verified · Collection verified" in output
    assert "New detection match · unverified" in output
    assert "Notification delivery · unverified" in output
    assert "Control Plane synchronization · unverified" in output
    if package["state"] == "stored":
        assert "stored · 2 rules" in output and "Check one authorized test event" in output
    else:
        assert "stored" not in output and "Check one authorized test event" not in output
        assert "Evaluator · unverified" in output

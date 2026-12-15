"""Offline streamlined Core wizard and private plan checks. No native deployment."""

from argparse import Namespace
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from test_guided_install import (
    ACCOUNT,
    MEMBER_ACCOUNT,
    REGION,
    disallow_session,
    organization,
    pinned_release,  # noqa: F401
)

from opencdr_deploy import guided_install as guide
from opencdr_deploy import guided_review, regional_install
from opencdr_deploy import guided_wizard as wizard
from opencdr_deploy import regional_wizard as regional
from opencdr_deploy.fleet_api import FleetManagerError

DEFAULT = "opencdr-prod"
PROPOSED = "opencdr-prod-cohort-0a1b2c3d4e5f6789"
MANAGEMENT = "555555555555"
SECOND = "444444444444"


@pytest.fixture
def scope(tmp_path, monkeypatch):
    from opencdr_deploy import cohort_scope

    monkeypatch.setattr(guide.boto3, "Session", disallow_session)
    monkeypatch.setattr(regional.stackset_deploy, "open_session", disallow_session)
    config = organization(tmp_path)
    config["core"]["stage"] = "prod"
    profiles = {MEMBER_ACCOUNT: "first-member", SECOND: "second-member"}
    parents = {MEMBER_ACCOUNT: "ou-abcd-12345678", SECOND: "ou-abcd-12345679"}
    org = config["organization"]
    org.update(
        management_account_id=MANAGEMENT,
        call_as="delegated-admin",
        stack_set_name=DEFAULT,
        target_account_ids=sorted(profiles),
        organizational_unit_ids=sorted(parents.values()),
    )
    state = SimpleNamespace(
        config=config,
        core=guide.part_scope(config["core"]),
        org=org,
        profiles=profiles,
        parents=parents,
        present={DEFAULT},
        blocked=set(),
        select=Mock(return_value=PROPOSED),
        actual_select=cohort_scope.select,
    )
    monkeypatch.setattr(cohort_scope, "select", state.select)

    def read(profile, account, region, seed, kind, stage, **kw):
        admin = kind == "stackset-admin"
        key = kw["stack_set_name"] if admin else account
        present = key in state.present
        check = {
            "action": "cloudformation:DescribeStackSet"
            if admin
            else "cloudformation:DescribeStacks",
            "state": "allowed",
            "resource_state": "present" if present else "absent",
        }
        if present:
            check["resource_status"] = "ACTIVE" if admin else "CREATE_COMPLETE"
        return {
            "kind": kind,
            "account_id": account,
            "region": region,
            "checks": [check],
            "state": "blocked" if key in state.blocked else "available",
        }

    state.check = Mock(side_effect=read)
    monkeypatch.setattr(regional, "_check", state.check)
    return state


def _candidates(s, *, streamlined=True, regions=(REGION,), forwarding=False):
    return regional._cohort_candidates(
        s.core,
        s.org,
        s.profiles,
        s.parents,
        list(regions),
        REGION,
        forwarding=forwarding,
        streamlined=streamlined,
    )


def _admin_names(scope):
    return [
        c.kwargs["stack_set_name"]
        for c in scope.check.call_args_list
        if c.args[4] == "stackset-admin"
    ]


@pytest.mark.parametrize("management", [False, True])
def test_disjoint_members_get_one_separate_preflight_with_original_stage(scope, management):
    if management:
        scope.org["management_profile"] = "management"
    original = deepcopy((scope.core, scope.org, scope.profiles))
    candidates, _, excluded = _candidates(scope)
    [(core, org, selected)] = candidates
    assert not excluded and (scope.core, scope.org, scope.profiles) == original
    scope.select.assert_called_once_with(*original)
    assert core == scope.core and core["stage"] == "prod"
    assert selected == scope.profiles and org == scope.org | {"stack_set_name": PROPOSED}
    assert _admin_names(scope) == [DEFAULT, PROPOSED]
    for call in scope.check.call_args_list:
        profile, account, region, _, kind, stage = call.args
        assert region == REGION and stage == "prod"
        if kind == "stackset-admin":
            expected = (
                ("management", MANAGEMENT, "self")
                if management
                else ("core", ACCOUNT, "delegated-admin")
            )
            assert (profile, account, call.kwargs["call_as"]) == expected
        else:
            assert kind == "member" and profile == scope.profiles[account]


def test_default_available_keeps_original_name_without_extra_checks(scope):
    scope.present.clear()
    candidates, _, excluded = _candidates(scope)
    assert not excluded and candidates == [(scope.core, scope.org, scope.profiles)]
    assert _admin_names(scope) == [DEFAULT]
    scope.select.assert_not_called()


@pytest.mark.parametrize(
    "case",
    [
        "custom",
        "automatic",
        "legacy",
        "forward",
        "multiple",
        "blocked-admin",
        "blocked-member",
        "existing-member",
        "missing-profile",
    ],
)
def test_collision_is_not_permission_to_bypass_ineligible_or_incomplete_checks(scope, case):
    if case == "custom":
        scope.org["stack_set_name"] = "explicit-name"
        scope.present.add("explicit-name")
    elif case == "automatic":
        scope.org["enrollment_mode"] = "automatic"
    elif case == "blocked-admin":
        scope.blocked.add(DEFAULT)
    elif case == "blocked-member":
        scope.blocked.add(SECOND)
    elif case == "existing-member":
        scope.present.add(SECOND)
    elif case == "missing-profile":
        scope.profiles.pop(SECOND)
    regions = [REGION]
    if case == "multiple":
        regions.append("us-west-2")
        scope.present.update(f"{DEFAULT}-{r}" for r in regions)
    candidates, _, excluded = _candidates(
        scope, streamlined=case != "legacy", regions=regions, forwarding=case == "forward"
    )
    assert not candidates and excluded
    scope.select.assert_not_called()
    assert PROPOSED not in _admin_names(scope)


@pytest.mark.parametrize("problem", ["present", "blocked"])
def test_an_unavailable_proposed_name_never_churns_to_another_name(scope, problem):
    if problem == "present":
        scope.present.add(PROPOSED)
    else:
        scope.blocked.add(PROPOSED)
    candidates, _, excluded = _candidates(scope)
    assert not candidates and excluded
    assert _admin_names(scope) == [DEFAULT, PROPOSED]
    scope.select.assert_called_once()
    assert scope.org["stack_set_name"] == DEFAULT


def _deployment_inputs(scope, monkeypatch):
    session = SimpleNamespace(region_name=REGION)
    monkeypatch.setattr(regional, "_core_profile", lambda *a: ("core", session, ACCOUNT))
    monkeypatch.setattr(
        regional, "_regions", lambda *a: ([{"region": REGION, "state": "enabled"}], REGION)
    )
    core = scope.config["core"]
    monkeypatch.setattr(
        wizard, "release", lambda *a, **kw: (core["release_directory"], core["release_sha256"])
    )

    def deployment(part, profile, aws, account, *, region, stage, stackset, **kw):
        assert (part, profile, aws, account, region, stage, stackset) == (
            "core",
            "core",
            session,
            ACCOUNT,
            REGION,
            "prod",
            True,
        )
        return core, session

    monkeypatch.setattr(wizard, "deployment_input", deployment)


def _gather(scope, monkeypatch):
    _deployment_inputs(scope, monkeypatch)
    monkeypatch.setattr(regional, "_choose_regions", lambda *a, **kw: [REGION])
    monkeypatch.setattr(wizard, "org_input", lambda *a, **kw: (scope.org, None))
    monkeypatch.setattr(
        regional, "_profiles_and_parents", lambda *a, **kw: (scope.profiles, scope.parents)
    )
    return regional._gather_core(
        {"profiles": ["core", *scope.profiles.values()]},
        "organization",
        scope.config["fleet"],
        None,
        core_only=True,
    )


def test_selector_refusal_never_falls_back_to_the_original_or_a_blind_suffix(scope, monkeypatch):
    scope.select.side_effect = FleetManagerError("Unverified previous member")
    with pytest.raises(FleetManagerError):
        _gather(scope, monkeypatch)
    scope.select.assert_called_once()
    assert _admin_names(scope) == [DEFAULT] and scope.org["stack_set_name"] == DEFAULT


@pytest.mark.usefixtures("pinned_release")
def test_core_wizard_persists_and_displays_the_same_name_in_parent_and_child(
    scope, monkeypatch, tmp_path, capsys
):
    topology, requested, cohorts, routes, excluded, reports = _gather(scope, monkeypatch)
    assert topology == "regional" and requested == [REGION] and not routes and not excluded
    assert _admin_names(scope) == [DEFAULT, PROPOSED, PROPOSED]
    assert scope.check.call_args.kwargs["artifact_buckets"] == {
        REGION: scope.config["core"]["artifact_bucket"]
    }
    [cohort] = cohorts
    assert cohort["config"]["organization"]["stack_set_name"] == PROPOSED
    assert cohort["config"]["core"]["stage"] == "prod"
    assert cohort["members"] == scope.profiles
    assert scope.org["stack_set_name"] == DEFAULT
    capsys.readouterr()
    regional._display_plan(
        topology, scope.config["fleet"], cohorts, routes, excluded, core_only=True
    )
    assert PROPOSED in capsys.readouterr().out

    parent = tmp_path / "regional.json"
    result = regional_install.write_plan(
        parent,
        topology=topology,
        requested=requested,
        cohorts=cohorts,
        forwarding=routes,
        excluded=excluded,
        inventory=reports,
    )
    args = Namespace(plan=parent, plan_sha256=result["plan_sha256"])
    plan = guide.read_json(parent, args.plan_sha256, private=True)
    assert plan["cohorts"] == cohorts
    [stored] = plan["cohorts"]
    refresh = Mock()
    monkeypatch.setattr(regional_install, "_refresh_preflight", refresh)
    child, config = regional_install.checked_cohort(args, plan, stored)
    assert refresh.call_args_list[0].kwargs["stack_set_name"] == PROPOSED
    assert config == cohort["config"] == guide.read_plan(child.plan, child.plan_sha256)
    assert guide.scope_arguments(config)["stack_set_name"] == PROPOSED
    assert guide.scope_arguments(config)["stack_set_arn"] is None
    document = guide.read_json(child.plan, child.plan_sha256, private=True)
    assert document["releases"]["core"]["stack"] == PROPOSED
    guided_review.summarize(document)
    assert PROPOSED in capsys.readouterr().out
    again, original = regional_install.receipt_for(args, plan, stored, create=False)
    assert again.plan_sha256 == child.plan_sha256 and original == config
    scope.select.assert_called_once()


def test_streamlined_selector_accepts_the_wizard_scope_before_a_native_plan_exists(
    scope, monkeypatch
):
    from opencdr_deploy import cohort_members, cohort_scope

    # No StackSet ARN or release is available during this early wizard step.
    # Keep the actual inventory request construction, stop at the provider boundary.
    cfn = Mock(spec_set=["list_stack_sets"])
    incumbent = DEFAULT + ":12345678-1234-1234-1234-123456789012"
    cfn.list_stack_sets.return_value = {
        "Summaries": [{"StackSetId": incumbent, "StackSetName": DEFAULT, "Status": "ACTIVE"}]
    }
    session = Mock(spec_set=["client"])
    session.client.return_value = cfn
    verify = Mock()
    members = Mock()
    monkeypatch.setattr(cohort_scope.deploy, "client_session", Mock(return_value=session))
    monkeypatch.setattr(cohort_scope, "_inspect", verify)
    monkeypatch.setattr(cohort_members, "check", members)
    selected = scope.actual_select(scope.core, scope.org, scope.profiles)
    assert cohort_scope.separate({"stage": "prod", "stack_set_name": selected})
    cfn.list_stack_sets.assert_called_once_with(
        Status="ACTIVE", MaxResults=100, CallAs="DELEGATED_ADMIN"
    )
    verify.assert_called_once()
    assert verify.call_args.args[-1] == incumbent
    members.assert_called_once_with(scope.profiles, REGION, "prod", sorted(scope.profiles))


@pytest.mark.usefixtures("pinned_release")
def test_restart_rechecks_saved_members_then_reuses_the_saved_cohort_plan(
    scope, monkeypatch, tmp_path
):
    from opencdr_deploy import fleet_wizard, guided_polling, guided_scope

    registry = tmp_path / "registry.json"
    _deployment_inputs(scope, monkeypatch)
    monkeypatch.setattr(wizard, "terminal", lambda: None)
    monkeypatch.setattr(wizard.terminal_ui, "interactive", lambda: False)
    monkeypatch.setattr(fleet_wizard, "last_installation", lambda _: None)
    monkeypatch.setattr(regional, "_fleet", lambda *a, **kw: scope.config["fleet"])
    monkeypatch.setattr(
        guide, "inspect_local", lambda _: {"profiles": ["core", *scope.profiles.values()]}
    )

    # Use the actual Region, account and member-profile prompts and private draft.
    monkeypatch.setattr(
        guided_scope, "_resolve", lambda *a: (scope.org["organization_id"], MANAGEMENT, {})
    )
    monkeypatch.setattr(guided_scope, "_delegated_read", lambda *a: True)
    units = {unit: unit for unit in scope.parents.values()}
    monkeypatch.setattr(
        wizard, "_organization_inventory", lambda core, session, *a: (core, session, units, True)
    )
    members = [
        {"account_id": member, "eligibility": "candidate", "parent_ou_id": parent}
        for member, parent in scope.parents.items()
    ]
    monkeypatch.setattr(
        guided_scope,
        "discover_enrollment_candidates",
        lambda **kw: {"state": "complete", "accounts": members},
    )
    organizations = Mock(spec_set=["list_parents"])
    organizations.list_parents.side_effect = lambda ChildId: {
        "Parents": [{"Type": "ORGANIZATIONAL_UNIT", "Id": scope.parents[ChildId]}]
    }
    monkeypatch.setattr(regional, "aws_client", lambda *a: organizations)
    monkeypatch.setattr(guide, "own_session", Mock(return_value=object()))
    monkeypatch.setattr(regional, "_profile_hints", lambda *a: {})
    monkeypatch.setattr(regional.guided_member_sso, "choose", lambda *a: None)

    review, reconcile = Mock(return_value=0), Mock()
    monkeypatch.setattr(regional_install, "run_parent", review)
    monkeypatch.setattr(guided_polling, "reconcile", reconcile)
    answers = Mock(
        side_effect=["organization", "", "all", *scope.profiles.values(), "Save and exit"]
    )
    monkeypatch.setattr("builtins.input", answers)
    scope.select.side_effect = [FleetManagerError("Unverified previous member"), PROPOSED]
    assert regional.start(registry, core_only=True) == {"setup": "paused", "plan": None}
    assert regional.Draft.has_progress(registry)
    review.assert_not_called()

    # Reopen after an inventory change. Selecting "all" saved only the original IDs.
    members.append(
        {
            "account_id": "666666666666",
            "eligibility": "candidate",
            "parent_ou_id": scope.parents[SECOND],
        }
    )
    monkeypatch.setattr(
        "builtins.input", lambda prompt: pytest.fail(f"Unexpected re-prompt: {prompt}")
    )
    saved = regional.start(registry, core_only=True, resume_saved=True)
    assert scope.select.call_count == 2
    for call in scope.select.call_args_list:
        assert call.args == (scope.core, scope.org, scope.profiles)
    assert organizations.list_parents.call_count == 4
    assert regional.Draft.saved_plan(registry) == saved
    reconcile.assert_not_called()
    plan = guide.read_json(saved["plan"], saved["plan_sha256"], private=True)
    [cohort] = plan["cohorts"]
    assert cohort["config"]["organization"]["stack_set_name"] == PROPOSED
    assert cohort["members"] == scope.profiles

    # A saved plan is reconciled by its original path and digest, never renamed.
    assert regional.start(registry, core_only=True, resume_saved=True) == saved
    reconcile.assert_called_once_with(saved)
    assert review.call_count == 2 and scope.select.call_count == 2
    for call in review.call_args_list:
        args, path = call.args
        assert path == registry and args.guided and args.install_command == "resume"
        assert str(args.plan) == saved["plan"] and args.plan_sha256 == saved["plan_sha256"]

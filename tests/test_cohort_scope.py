"""Independent StackSet creation for known-new accounts. All AWS calls are simulated."""

from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from test_stackset_deploy import (
    ACCOUNT,
    ADMIN,
    BUCKET,
    ORG,
    OU,
    REGION,
    Provider,
    _members,
    args_for,
    cf_error,
    release,
)

from opencdr_deploy import cohort_members, cohort_scope, guided_registration
from opencdr_deploy import guided_install as guide
from opencdr_deploy import stackset_deploy as deploy
from opencdr_deploy.fleet_api import FleetManagerError

BASE = "opencdr-prod"
OLD = BASE + ":12345678-1234-1234-1234-123456789abc"
PREVIOUS = "b" * 32
NEW = "87654321-4321-4321-4321-cba987654321"


def _summary(identity):
    return {"StackSetId": identity, "StackSetName": identity.split(":")[0], "Status": "ACTIVE"}


def _instance(account, identity=OLD, state="OUTDATED"):
    return {
        "Account": account,
        "Region": REGION,
        "StackSetId": identity,
        "Status": state,
        "LastOperationId": PREVIOUS,
    }


@pytest.fixture
def rollout(tmp_path, monkeypatch):
    aws = Provider()
    members = _members(aws, 2)
    built = release(tmp_path / "core")
    management = "555555555555"
    aws.org.describe_organization.return_value["Organization"]["MasterAccountId"] = management
    aws.org.list_delegated_administrators.return_value = {
        "DelegatedAdministrators": [{"Id": ADMIN, "State": "ACTIVE"}]
    }
    old_args = args_for(
        built,
        stage="prod",
        stack_set_name=BASE,
        target_account_id=[ADMIN],
        call_as="delegated-admin",
        management_account_id=management,
    )
    previous = deploy.plan(old_args, aws.session)
    old = previous["scope"]
    artifact, template, _, body = deploy.reviewed_source(built[0], previous)
    tags = deploy.owned_tags(artifact, old, PREVIOUS, PREVIOUS)
    stored = {
        **_summary(OLD),
        "StackSetARN": deploy.set_arn_prefix(old) + OLD,
        "PermissionModel": "SERVICE_MANAGED",
        "AutoDeployment": {"Enabled": False},
        "ManagedExecution": {"Active": False},
        "TemplateBody": body.decode(),
        "Parameters": deploy.parameters_from(template, artifact),
        "Tags": [{"Key": k, "Value": v} for k, v in tags.items()],
    }
    aws.old = stored
    aws.rows = [_instance(ADMIN, state="CURRENT"), _instance("222222222222")]
    aws.old_ops = [{"OperationId": PREVIOUS, "Status": "FAILED"}]
    aws.sets = [_summary(OLD)]
    cfn = aws.cfn
    cfn.list_stack_sets.side_effect = lambda **kw: (
        {"Summaries": aws.sets} if "NextToken" in kw else {"Summaries": [], "NextToken": "p2"}
    )

    def describe(StackSetName, **kw):
        if StackSetName == OLD:
            return {"StackSet": deepcopy(stored)}
        return aws.describe()

    cfn.describe_stack_set.side_effect = describe
    cfn.list_stack_set_operations.side_effect = lambda StackSetName, **kw: {
        "Summaries": aws.old_ops if StackSetName == OLD else list(aws.operations.values())
    }
    cfn.list_stack_instances.side_effect = lambda StackSetName, **kw: {
        "Summaries": aws.rows if StackSetName == OLD else aws.instances
    }

    def create(**kw):
        assert kw["StackSetName"] == aws.name
        aws.create_set(**kw)
        ident = aws.name + ":" + NEW
        aws.current.update(**_summary(ident), StackSetARN=deploy.set_arn_prefix(old) + ident)
        aws.sets.append(_summary(ident))
        return {"StackSetId": ident}

    cfn.create_stack_set.side_effect = create

    def submit(**kw):
        response = aws.submit("CREATE", kw)
        aws.operations[kw["OperationId"]]["StackSetId"] = aws.current["StackSetId"]
        return response

    cfn.create_stack_instances.side_effect = submit
    aws.scope = old | {"target_account_id": members}
    aws.name = cohort_scope._name(aws.scope, OLD)
    aws.scope["stack_set_name"] = aws.name
    aws.config = {
        "mode": "organization",
        "core": dict(
            profile="admin",
            account_id=ADMIN,
            stage="prod",
            region=REGION,
            artifact_bucket=BUCKET,
            principal_arns=[],
            release_directory=str(built[0]),
            release_sha256=built[1],
        ),
        "fleet": {"source": "existing"},
        "organization": dict(
            target_account_ids=members,
            organizational_unit_ids=[OU],
            stack_set_name=aws.name,
            call_as="delegated-admin",
            organization_id=ORG,
            management_account_id=management,
            enrollment_mode="review-first",
        ),
    }
    aws.args = SimpleNamespace(plan=tmp_path / "child.json", plan_sha256="a" * 64, part="core")
    aws.profiles = {a: f"member-{a}" for a in members}
    for a, p in aws.profiles.items():
        guide.private_write(
            guide.companion(aws.args.plan, "member", a + ".profile.json"),
            dict(account_id=a, plan_sha256=aws.args.plan_sha256, profile=p),
        )
    aws.agent = Mock()
    aws.agent.agents.return_value = {"items": [], "next_token": None}
    aws.verify = Mock(return_value=True)
    monkeypatch.setattr(deploy, "open_session", lambda **kw: aws.session)
    monkeypatch.setattr(cohort_members, "check", aws.verify)
    roles = {key: f"arn:aws:iam::{ADMIN}:role/{key}" for key in guide.FLEET_READ_ROLES}
    monkeypatch.setattr(guide, "fleet_verified", lambda *_: roles)
    monkeypatch.setattr(guided_registration, "fleet_api", lambda *_: aws.agent)
    return aws


def _prepare(aws):
    review = guide.prepare(aws.args, aws.config)
    aws.args.review_sha256 = review["review_sha256"]
    aws.s3.put_object.assert_not_called()
    aws.cfn.create_stack_set.assert_not_called()
    return review


def test_management_discovery_before_delegation_pins_actual_administrator(rollout):
    aws = rollout
    config = aws.config
    org = config["organization"] | {"management_profile": "org-reader", "stack_set_name": BASE}
    management = org["management_account_id"]
    aws.sts.get_caller_identity.return_value = {
        "Account": management,
        "Arn": f"arn:aws:sts::{management}:assumed-role/test-reader/session",
    }
    assert cohort_scope.select(config["core"], org, aws.profiles) == aws.name
    assert aws.cfn.list_stack_sets.call_args.kwargs["CallAs"] == "SELF"
    assert aws.cfn.list_stack_instances.call_args.kwargs["CallAs"] == "SELF"
    assert aws.scope["call_as"] == "delegated-admin"


def test_pinned_new_targets_and_replay_preserve_original(rollout):
    aws = rollout
    original = deepcopy(aws.old)
    _prepare(aws)
    assert aws.verify.call_args.args[0] == aws.profiles
    assert "Resources" in aws.verify.call_args.kwargs["template"]
    result = guide.apply(aws.args, aws.config)
    assert result["state"] == "submitted" and aws.verify.call_count == 3
    options = aws.cfn.create_stack_instances.call_args.kwargs
    assert options["StackSetName"] == aws.name + ":" + NEW
    assert options["DeploymentTargets"] == {
        "Accounts": sorted(aws.profiles),
        "OrganizationalUnitIds": [OU],
        "AccountFilterType": "INTERSECTION",
    }
    assert options["Regions"] == [REGION]
    assert options["OperationPreferences"]["MaxConcurrentCount"] == 2
    aws.verify.side_effect = AssertionError("No greenfield checks on an existing submission")
    assert guide.apply(aws.args, aws.config) == result
    aws.cfn.update_stack_set.assert_not_called()
    assert aws.cfn.create_stack_instances.call_count == aws.cfn.create_stack_set.call_count == 1
    assert aws.old == original


@pytest.mark.parametrize("status", ["CURRENT", "OUTDATED", "INOPERABLE"])
def test_do_not_bypass_original_even_for_failed_instance(rollout, status):
    aws = rollout
    aws.rows.append(_instance(ACCOUNT, state=status))
    with pytest.raises(FleetManagerError, match=ACCOUNT):
        _prepare(aws)
    aws.verify.assert_not_called()
    aws.cfn.create_stack_set.assert_not_called()


@pytest.mark.parametrize(
    "case",
    [
        "operation",
        "empty",
        "automatic",
        "owner",
        "template",
        "stage",
        "missing",
        "replacement",
        "collision",
        "unknown",
        "invalid-page",
        "drift",
        "ambiguous",
    ],
)
def test_unverified_or_changed_inventory_stops_before_upload(rollout, case):
    aws = rollout
    _prepare(aws)
    if case == "operation":
        aws.old_ops[0]["Status"] = "RUNNING"
    elif case == "empty":
        aws.rows.clear()
    elif case == "automatic":
        aws.old["AutoDeployment"]["Enabled"] = True
    elif case == "owner":
        aws.old["Tags"].clear()
    elif case == "template":
        aws.old["TemplateBody"] = "{}"
    elif case == "stage":
        next(p for p in aws.old["Parameters"] if p["ParameterKey"] == "Stage")["ParameterValue"] = (
            "test"
        )
    elif case == "missing":
        aws.sets.clear()
    elif case == "replacement":
        aws.sets[0] = _summary(BASE + ":" + NEW)
    elif case == "collision":
        aws.sets.append(_summary(aws.name + ":" + NEW))
    elif case == "unknown":
        aws.cfn.list_stack_sets.side_effect = cf_error("AccessDenied")
    elif case == "invalid-page":
        aws.cfn.list_stack_sets.side_effect = lambda **kw: {"Summaries": [], "NextToken": "loop"}
    elif case == "drift":
        aws.rows.append(_instance(ACCOUNT))
    else:
        aws.rows.append(aws.rows[0])
    with pytest.raises(FleetManagerError) as error:
        guide.apply(aws.args, aws.config)
    assert "private aws details" not in str(error.value)
    assert "Fleet Core trust" not in str(error.value)
    assert aws.cfn.list_stack_sets.call_count >= 3
    aws.cfn.create_stack_set.assert_not_called()
    aws.s3.put_object.assert_not_called()


def test_membership_changed_while_creating_set_stops_instance_creation(rollout):
    aws = rollout
    _prepare(aws)
    create = aws.cfn.create_stack_set.side_effect

    def change(**kw):
        result = create(**kw)
        aws.rows.append(_instance(ACCOUNT))
        return result

    aws.cfn.create_stack_set.side_effect = change
    with pytest.raises(FleetManagerError, match=ACCOUNT):
        guide.apply(aws.args, aws.config)
    aws.cfn.create_stack_instances.assert_not_called()


@pytest.mark.parametrize("case", ["pin", "registration", "incomplete", "malformed", "conflict"])
def test_preapproval_member_conflicts_stop_before_the_approval_files(rollout, case):
    aws = rollout
    if case == "pin":
        aws.args.plan_sha256 = "d" * 64
    elif case == "registration":
        aws.agent.agents.return_value["items"] = [
            {"agent": {"account_id": ACCOUNT, "stage": "prod", "region": REGION}}
        ]
    elif case == "incomplete":
        aws.agent.agents.return_value["next_token"] = "more"
    elif case == "malformed":
        aws.agent.agents.return_value["items"] = [{}]
    else:
        aws.verify.side_effect = FleetManagerError("retained storage")
    with pytest.raises(FleetManagerError):
        _prepare(aws)
    assert not guide.companion(aws.args.plan, "core", "stackset.json").exists()


def test_native_apply_cannot_skip_new_member_checks(rollout):
    aws = rollout
    _prepare(aws)
    review = guide.read_review(aws.args, "core", aws.config, aws.args.review_sha256)
    with pytest.raises(FleetManagerError, match="original guided"):
        deploy.apply(guide.native_args(aws.args, aws.config, review), aws.session)
    aws.s3.put_object.assert_not_called()
    aws.cfn.create_stack_set.assert_not_called()


def test_recheck_exact_template_after_slow_member_reads(rollout):
    aws = rollout
    _prepare(aws)

    def change(**kwargs):
        if aws.current is not None:
            aws.current["TemplateBody"] = "{}"
        return True

    aws.verify.side_effect = lambda *args, **kwargs: change()
    with pytest.raises(FleetManagerError, match="exact submitted plan"):
        guide.apply(aws.args, aws.config)
    aws.cfn.create_stack_instances.assert_not_called()


def test_empty_set_resume_checks_members_again_before_requesting_instances(rollout):
    aws = rollout
    _prepare(aws)
    aws.verify.side_effect = [True, FleetManagerError("new member storage")]
    with pytest.raises(FleetManagerError, match="new member storage"):
        guide.apply(aws.args, aws.config)
    aws.cfn.create_stack_set.assert_called_once()
    aws.cfn.create_stack_instances.assert_not_called()
    aws.verify.side_effect = FleetManagerError("still occupied")
    with pytest.raises(FleetManagerError, match="still occupied"):
        guide.apply(aws.args, aws.config)
    aws.cfn.create_stack_set.assert_called_once()
    aws.cfn.create_stack_instances.assert_not_called()


def test_name_binds_original_id_organization_region_and_sorted_accounts(rollout):
    aws = rollout
    backwards = aws.scope | {"target_account_id": list(reversed(aws.scope["target_account_id"]))}
    assert cohort_scope._name(backwards, OLD) == aws.name
    assert cohort_scope._name(aws.scope, BASE + ":" + NEW) != aws.name
    for field, value in [
        ("region", "us-east-2"),
        ("organization_id", "o-abcdefghik"),
        ("target_account_id", [ACCOUNT]),
    ]:
        assert cohort_scope._name(aws.scope | {field: value}, OLD) != aws.name

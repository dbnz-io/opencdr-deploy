"""Fleet wizard recovery, using local drafts and synthetic AWS only."""

from argparse import Namespace
from unittest.mock import Mock

import pytest
from botocore.exceptions import WaiterError
from test_guided_fleet_reuse import fleet as fleet
from test_guided_install import target
from test_split_install_wizard import (
    BUCKET,
    FLEET_ACCOUNT,
    FLEET_REGION,
    PROFILE,
    fake_aws_deployment,
    fleet_release,
)

from opencdr_deploy import (
    artifacts,
    cli,
    fleet_preparation,
    fleet_wizard,
    guided_wizard,
    official_releases,
)
from opencdr_deploy import guided_install as guide
from opencdr_deploy.wizard_draft import Draft


@pytest.fixture
def attempt(tmp_path, monkeypatch, fleet):
    _, services, _, _ = fleet
    cfn, _ = fake_aws_deployment(monkeypatch, services, hosted=False)
    release = tmp_path / "fleet"
    pin = fleet_release(release)
    monkeypatch.setattr(guided_wizard, "terminal", lambda: None)
    monkeypatch.setattr(official_releases, "catalogue", dict)
    monkeypatch.setattr(
        guided_wizard.guided_releases, "reviewed_release", lambda *_: (str(release), pin, "1.2.3")
    )
    scope = dict(
        target(FLEET_ACCOUNT, "fleet"),
        profile=PROFILE,
        region=FLEET_REGION,
        stage="prod",
        artifact_bucket=BUCKET,
        release_directory=str(release),
        release_sha256=pin,
    )
    config = guide.validate_config({"mode": "fleet", "fleet": scope}, tmp_path)
    plan = tmp_path / "original.json"
    saved = guide.plan(config, plan)
    registry = tmp_path / "registry.json"
    with Draft.open(registry, fleet=True) as draft:
        draft.set_plan(plan, saved["plan_sha256"])
    args = fleet_wizard.plan_args(saved)
    marker = guide.companion(plan, "fleet", "prepare-started.json")
    guide.private_write(
        marker,
        {
            "plan_sha256": args.plan_sha256,
            "part": "fleet",
            "stack": guide.stack_name(config, "fleet"),
            "change_set_name": guide.review_name(args.plan_sha256, "fleet"),
        },
    )
    inspect = Mock(
        return_value={
            "state": "preparation-failed",
            "deployment_verified": False,
            "conflicting_tables": ["RegistryTable", "CaseTable"],
        }
    )
    monkeypatch.setattr(fleet_preparation, "inspect", inspect)
    yield Namespace(
        args=args,
        config=config,
        registry=registry,
        cfn=cfn,
        marker=marker,
        inspect=inspect,
        services=services,
    )
    cfn.execute_change_set.assert_not_called()
    cfn.delete_stack.assert_not_called()
    cfn.delete_change_set.assert_not_called()


def test_saved_failed_attempt_offers_a_separate_plan_without_overwriting_evidence(
    attempt, monkeypatch, capsys
):
    previous = attempt.args.plan.read_bytes(), attempt.marker.read_bytes()
    answers = iter(
        [
            ("Fleet installation", "Continue saved Fleet installation"),
            ("Fleet installation", "Choose a different environment"),
            ("New environment name", "prod"),
            ("New environment name", "pilot"),
            ("Allow AWS checks", "yes"),
            ("Confirm this exact action", "/exit"),
        ]
    )

    def answer(prompt):
        expected, value = next(answers)
        assert prompt.startswith(expected), prompt
        return value

    monkeypatch.setattr("builtins.input", answer)
    assert cli.main(["--registry", str(attempt.registry), "install", "fleet"]) == 0
    assert next(answers, None) is None
    new = fleet_wizard.plan_args(Draft.saved_plan(attempt.registry, fleet=True))
    assert new.plan != attempt.args.plan
    assert (attempt.args.plan.read_bytes(), attempt.marker.read_bytes()) == previous
    assert guide.read_plan(new.plan, new.plan_sha256)["fleet"] == {
        **attempt.config["fleet"],
        "stage": "pilot",
    }
    attempt.inspect.assert_called_once()
    attempt.cfn.create_change_set.assert_not_called()
    text = " ".join(capsys.readouterr().out.split())
    assert "2 DynamoDB tables already exist" in text and "RegistryTable" in text
    assert "separate Fleet with empty storage" in text and "other than prod" in text
    assert "preparation-unconfirmed" not in text


@pytest.mark.parametrize("replies", [["save"], ["new", "/exit"]])
def test_save_and_exit_preserves_the_current_plan(attempt, monkeypatch, replies):
    before = Draft.saved_plan(attempt.registry, fleet=True)
    monkeypatch.setattr("builtins.input", Mock(side_effect=replies))
    result = fleet_wizard.start(attempt.registry, resume_saved=True)
    assert result["setup"] == "paused"
    assert Draft.saved_plan(attempt.registry, fleet=True) == before
    attempt.cfn.create_change_set.assert_not_called()


def test_failed_waiter_checks_original_without_second_prepare(attempt, monkeypatch, capsys):
    attempt.marker.rename(attempt.marker.with_suffix(".fixture"))

    def prepare(*_):
        attempt.marker.with_suffix(".fixture").rename(attempt.marker)
        raise WaiterError(name="ChangeSetCreateComplete", reason="private detail", last_response={})

    effect = Mock(side_effect=prepare)
    monkeypatch.setattr(guided_wizard, "infrastructure_step", effect)
    monkeypatch.setattr(fleet_wizard.regional_install, "_refresh_preflight", Mock())
    monkeypatch.setattr("builtins.input", Mock(side_effect=["save"]))
    result = fleet_wizard.start(attempt.registry, resume_saved=True)
    assert result["setup"] == "paused"
    effect.assert_called_once()
    attempt.inspect.assert_called_once()
    text = " ".join(capsys.readouterr().out.split())
    assert "private detail" not in text and "Check again" not in text
    assert "CloudFormation rejected the change set" in text


def test_pending_rechecks_and_ambiguous_result_never_applies(attempt, monkeypatch):
    attempt.inspect.side_effect = [
        {"state": "preparation-pending"},
        {"state": "preparation-unconfirmed"},
        {"state": "preparation-review-missing"},
    ]
    wait = Mock()
    monkeypatch.setattr(fleet_wizard.time, "sleep", wait)
    monkeypatch.setattr("builtins.input", Mock(side_effect=["Check status"]))
    result = fleet_wizard.start(attempt.registry, resume_saved=True)
    assert result["setup"] == "paused" and attempt.inspect.call_count == 3
    wait.assert_called_once_with(5)
    attempt.cfn.create_change_set.assert_not_called()


def test_preflight_stops_before_claim_or_upload_when_storage_exists(attempt, monkeypatch):
    session = Mock()
    monkeypatch.setattr(guide, "own_session", lambda _: session)
    monkeypatch.setattr(guide, "described_stack", lambda *_: None)
    table = "opencdr-fleet-manager-prod-agents"
    session.client.return_value.describe_table.return_value = {
        "Table": {
            "TableName": table,
            "TableArn": f"arn:aws:dynamodb:{FLEET_REGION}:{FLEET_ACCOUNT}:table/{table}",
        }
    }
    template = {
        "Resources": {
            "RegistryTable": {
                "Type": "AWS::DynamoDB::Table",
                "Properties": {"TableName": {"Fn::Sub": "opencdr-fleet-manager-${Stage}-agents"}},
            }
        }
    }
    monkeypatch.setattr(
        artifacts, "load_release", lambda *_: ({"product": "opencdr-fleet-manager"}, template)
    )
    effect = Mock()
    monkeypatch.setattr(artifacts, "prepare_change", effect)
    args = Namespace(
        plan=attempt.args.plan.with_name("fresh.json"),
        part="fleet",
        plan_sha256=attempt.args.plan_sha256,
    )
    with pytest.raises(guide.FleetTableConflict, match="RegistryTable"):
        guide.prepare(args, attempt.config)
    effect.assert_not_called()
    assert not guide.companion(args.plan, "fleet", "prepare-started.json").exists()


@pytest.mark.parametrize("orphan", [False, True])
def test_start_over_reuses_environment_without_reusing_claim_or_review(
    attempt, monkeypatch, orphan
):
    # Match the synthetic stack in fake_aws_deployment. The original failed CREATE
    # has been cleared in AWS; its private evidence still belongs to that attempt.
    scope = {**attempt.config["fleet"], "stage": "pilot"}
    config = {"mode": "fleet", "fleet": scope}
    default = attempt.registry.with_name(f"fleet-{FLEET_ACCOUNT}-{FLEET_REGION}-pilot.plan.json")
    previous = guide.plan(config, default)
    pin = previous["plan_sha256"]
    old_name = guide.review_name(pin, "fleet")
    claim = guide.private_write(
        guide.companion(default, "fleet", "prepare-started.json"),
        {
            "plan_sha256": pin,
            "part": "fleet",
            "stack": guide.stack_name(config, "fleet"),
            "change_set_name": old_name,
        },
    )
    before = claim.read_bytes()
    with Draft.open(attempt.registry, fleet=True) as draft:
        draft.set_plan(default, pin)
    if orphan:
        default.unlink()
    monkeypatch.setattr(fleet_wizard.regional_wizard, "_new_fleet", lambda profiles: scope)
    monkeypatch.setattr("builtins.input", Mock(side_effect=["Start over", "yes", "/exit"]))

    assert cli.main(["--registry", str(attempt.registry), "install", "fleet"]) == 0
    current = Draft.saved_plan(attempt.registry, fleet=True)
    args = fleet_wizard.plan_args(current)
    assert args.plan != default and args.plan_sha256 != pin
    assert guide.read_plan(args.plan, args.plan_sha256) == config
    assert claim.read_bytes() == before
    if orphan:
        assert not default.exists()
    else:
        assert guide.read_plan(default, pin) == config
    attempt.inspect.assert_not_called()
    attempt.cfn.create_change_set.assert_called_once()
    fresh_name = attempt.cfn.create_change_set.call_args.kwargs["ChangeSetName"]
    assert fresh_name == guide.review_name(args.plan_sha256, "fleet") != old_name
    assert guide.read_review(args, "fleet", config)["change_set_name"] == fresh_name

    # Resume still pins that exact reviewed change set rather than generating another.
    monkeypatch.setattr("builtins.input", Mock(side_effect=["/exit"]))
    assert fleet_wizard.start(attempt.registry, resume_saved=True)["setup"] == "paused"
    assert Draft.saved_plan(attempt.registry, fleet=True) == current
    attempt.cfn.create_change_set.assert_called_once()

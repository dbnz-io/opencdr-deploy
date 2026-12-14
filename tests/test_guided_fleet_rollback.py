"""An optional workspace update must not weaken Fleet scope or trigger a reinstallation."""

from argparse import Namespace
from unittest.mock import Mock

import pytest
from test_fleet_installation import installed as installed_fixture
from test_fleet_installation import pinned_release as pinned_release_fixture
from test_guided_fleet_reuse import FLEET_ACCOUNT, FLEET_REGION, core_config
from test_guided_fleet_reuse import fleet as fleet_fixture

from opencdr_deploy import fleet_installation, guided_execution, guided_fleet_reuse
from opencdr_deploy import guided_install as guide
from opencdr_deploy import guided_wizard as wizard
from opencdr_deploy.fleet_api import FleetManagerError

fleet = fleet_fixture
installed = installed_fixture
pinned_release = pinned_release_fixture


def test_rollback_preserves_original_handoff_and_gives_recovery(installed):
    args, config, cfn, stack, secrets = installed()
    fleet_installation.export_local(args, config)
    original = fleet_installation.local_path(args).read_bytes()
    stack["StackStatus"] = "UPDATE_ROLLBACK_COMPLETE"
    cfn.reset_mock()
    args.output = None
    assert guide.status(args, config)["parts"]["fleet"]["deployment_verified"] is False
    with pytest.raises(guided_fleet_reuse.FleetRollbackError) as raised:
        fleet_installation.export_local(args, config)
    message = str(raised.value)
    assert config["fleet"]["account_id"] in message
    assert "Events" in message and "UPDATE_ROLLBACK_COMPLETE" in message
    assert "opencdr-fleet-manager-fleet" in message
    assert fleet_installation.local_path(args).read_bytes() == original
    cfn.execute_change_set.assert_not_called()
    cfn.describe_stack_resource.assert_not_called()
    secrets.get_secret_value.assert_not_called()

    # A changed template remains ineligible even after a later update succeeds.
    stack["StackStatus"] = "UPDATE_COMPLETE"
    original_template = cfn.get_template.return_value
    cfn.get_template.return_value = {"TemplateBody": {"Resources": {"Other": {}}}}
    with pytest.raises(FleetManagerError, match="Verify the original"):
        fleet_installation.export_local(args, config)
    cfn.get_template.return_value = original_template
    assert fleet_installation.export_local(args, config) == str(fleet_installation.local_path(args))
    assert fleet_installation.local_path(args).read_bytes() == original


def test_rollback_blocks_new_and_saved_bindings_without_querying_agent(fleet):
    source, services, _, calls = fleet
    saved = guide.reuse_fleet_target(source, "fleet-admin")
    calls.clear()
    cloudformation = services["cloudformation"]
    cloudformation.reset_mock()
    stack = cloudformation.describe_stacks.return_value["Stacks"][0]
    stack["StackStatus"] = "UPDATE_ROLLBACK_COMPLETE"
    with pytest.raises(guided_fleet_reuse.FleetRollbackError) as raised:
        guided_fleet_reuse.verify(saved)
    assert FLEET_ACCOUNT in str(raised.value) and FLEET_REGION in str(raised.value)
    assert "UPDATE_COMPLETE" in str(raised.value) and "receipts" in str(raised.value)
    with pytest.raises(guided_fleet_reuse.FleetRollbackError):
        guide.reuse_fleet_target(source, "fleet-admin")
    assert not calls
    cloudformation.describe_stack_resource.assert_not_called()
    stack["StackId"] = stack["StackId"].replace("fleet-123", "fleet-456")
    with pytest.raises(FleetManagerError, match="unavailable or changed"):
        guided_fleet_reuse.verify(saved)
    assert not calls


def test_rollback_stops_guided_core_resume_with_actionable_recovery(fleet, tmp_path, monkeypatch):
    source, services, _, calls = fleet
    config = core_config(tmp_path, guide.reuse_fleet_target(source, "fleet-admin"))
    args = Namespace(plan=tmp_path / "child.json", plan_sha256="b" * 64)
    calls.clear()
    stack = services["cloudformation"].describe_stacks.return_value["Stacks"][0]
    stack["StackStatus"] = "UPDATE_ROLLBACK_COMPLETE"
    infrastructure = Mock()
    monkeypatch.setattr(wizard, "infrastructure_step", infrastructure)
    with pytest.raises(guided_fleet_reuse.FleetRollbackError, match="Events"):
        guided_execution._deploy(args, config)
    infrastructure.assert_not_called()
    assert not calls


def test_fleet_resume_keeps_rollback_visible_and_pauses(installed, monkeypatch, capsys):
    from opencdr_deploy import fleet_wizard

    args, config, cfn, stack, secrets = installed()
    stack["StackStatus"] = "UPDATE_ROLLBACK_COMPLETE"
    monkeypatch.setattr(wizard, "terminal", lambda: None)
    monkeypatch.setattr(wizard, "choose", lambda *_: "Save and exit")
    effect = Mock()
    monkeypatch.setattr(wizard, "infrastructure_step", effect)
    result = fleet_wizard.resume(args, config)
    text = " ".join(capsys.readouterr().out.split())
    assert "UPDATE_ROLLBACK_COMPLETE" in text and "Events" in text
    assert "Fleet Manager installation complete" not in text
    assert result["setup"] == "paused"
    effect.assert_not_called()
    cfn.execute_change_set.assert_not_called()
    secrets.get_secret_value.assert_not_called()

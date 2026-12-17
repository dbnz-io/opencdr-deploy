"""Exercise the interactive workspace switch without contacting AWS."""

import json
from pathlib import Path
from unittest.mock import Mock

import pytest
import test_fleet_additional_workspaces as fixtures

from opencdr_deploy import fleet_control_plane as link
from opencdr_deploy import guided_install as guide
from opencdr_deploy import guided_wizard as wizard

installed = fixtures.installed
legacy = fixtures.legacy
pinned_release = fixtures.pinned_release
setup = fixtures.setup
connected = fixtures.connected


@pytest.fixture
def terminal(connected, monkeypatch):
    monkeypatch.setattr(wizard, "terminal", lambda: None)
    monkeypatch.setenv("OCDR_SIMPLE_TERMINAL", "1")
    monkeypatch.setattr(wizard.sys.stdin, "isatty", lambda: False)
    ctx = connected
    plan = {"plan": str(ctx.args.plan), "plan_sha256": ctx.args.plan_sha256}

    def run(*inputs):
        replies = iter(inputs)
        monkeypatch.setattr("builtins.input", lambda _: next(replies))
        result = link.connect(plan)
        assert next(replies, None) is None
        return result

    return run


def test_switch_then_reopen_and_export_original(connected, terminal, monkeypatch, capsys):
    ctx = connected
    original = ctx.first_file.read_bytes()
    inputs = ("2", fixtures.SECOND["bootstrap_role_arn"], fixtures.SECOND["external_id"])

    def complete():
        ctx.complete()
        ctx.remote["Outputs"][0]["OutputValue"] = fixtures.SECOND_SECRET

    steps = iter([ctx.ready, complete])
    monkeypatch.setattr(link.time, "sleep", lambda _: next(steps)())
    result = terminal(*inputs, "3")
    assert result["control_plane"] == "connection-file-saved"
    path = Path(result["connection"])
    assert path != ctx.first_file
    assert guide.read_json(path, private=True) == fixtures.SECOND_BUNDLE
    assert terminal(*inputs) == result
    assert terminal("1")["connection"] == str(ctx.first_file)
    assert ctx.first_file.read_bytes() == original
    ctx.cfn.create_change_set.assert_called_once()
    ctx.cfn.execute_change_set.assert_called_once()
    ctx.cfn.delete_stack.assert_not_called()
    ctx.cfn.update_stack.assert_not_called()
    output = " ".join(capsys.readouterr().out.split())
    assert "Connect another workspace" in output and "original connection is unchanged" in output
    for values in [fixtures.BOOTSTRAP, fixtures.SECOND]:
        assert values["external_id"] not in output + json.dumps(result)


@pytest.mark.parametrize("stop", [("3",), ("2", ""), ("2", "/exit")])
def test_pause_leaves_original_untouched(connected, terminal, stop, capsys):
    before = connected.first_file.read_bytes()
    assert terminal(*stop)["control_plane"] == "setup-paused"
    output = " ".join(capsys.readouterr().out.split())
    assert "original workspace connection is unchanged" in output
    assert "Saved request" not in output and "apply attempt" not in output
    assert connected.first_file.read_bytes() == before
    connected.cfn.create_change_set.assert_not_called()
    connected.cfn.execute_change_set.assert_not_called()


def test_input_correction_does_not_reuse_previous_approval(connected, terminal, monkeypatch):
    ctx = connected
    before = ctx.first_file.read_bytes()
    decisions = Mock(side_effect=[wizard.Back, wizard.ApprovalDeclined])
    monkeypatch.setattr(wizard, "confirm", decisions)
    role = fixtures.SECOND["bootstrap_role_arn"]
    extra = fixtures.SECOND["external_id"]
    assert terminal("2", role + "-other", extra, role, extra)["control_plane"] == "setup-paused"
    assert decisions.call_count == 2
    assert ctx.first_file.read_bytes() == before
    ctx.cfn.create_change_set.assert_not_called()
    ctx.cfn.execute_change_set.assert_not_called()


def test_paused_preparation_requires_new_approval_to_apply(connected, terminal, monkeypatch):
    ctx = connected
    before = ctx.first_file.read_bytes()
    inputs = ("2", fixtures.SECOND["bootstrap_role_arn"], fixtures.SECOND["external_id"])
    monkeypatch.setattr(link.time, "sleep", Mock(side_effect=KeyboardInterrupt))
    assert terminal(*inputs, "3")["control_plane"] == "setup-paused"
    ctx.cfn.create_change_set.assert_called_once()
    ctx.cfn.execute_change_set.assert_not_called()

    ctx.change.update(Status="CREATE_COMPLETE", ExecutionStatus="AVAILABLE")
    assert terminal(*inputs, "1")["control_plane"] == "setup-paused"
    ctx.cfn.execute_change_set.assert_not_called()
    assert terminal(*inputs, "3")["control_plane"] == "setup-paused"
    ctx.cfn.create_change_set.assert_called_once()
    ctx.cfn.execute_change_set.assert_called_once()
    assert ctx.first_file.read_bytes() == before


def test_post_install_shortcut_keeps_original_handoff(connected, monkeypatch, tmp_path):
    ctx = connected
    plan = {"plan": str(ctx.args.plan), "plan_sha256": ctx.args.plan_sha256}
    result = {**plan, "deployment_verified": True, "connection": str(ctx.first_file)}
    choices = iter(["another", "exit"])

    def choose(label, options):
        assert "another" in options and "view" in options
        return next(choices)

    monkeypatch.setattr(wizard, "choose", choose)
    switch = Mock(return_value={"connection": "different.json"})
    monkeypatch.setattr(link, "connect", switch)
    saved = wizard.offer_core(tmp_path / "registry.json", result)
    switch.assert_called_once_with(plan, another=True)
    assert saved["connection"] == str(ctx.first_file)

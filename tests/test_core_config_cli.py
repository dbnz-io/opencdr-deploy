"""Core settings from CLI selection through verified synthetic AWS requests."""

from copy import deepcopy
from unittest.mock import Mock

import pytest
from test_core_config_update import ENDPOINT, REPLAY
from test_core_config_update import installed as installed
from test_core_config_update import managed as managed
from test_core_config_update import standalone as standalone
from test_uninstall_stackset import TARGET

from opencdr_deploy import cli, notifications, rule_targets
from opencdr_deploy import core_config as config
from opencdr_deploy import core_config_cli as cmd
from opencdr_deploy import core_config_presets as presets
from opencdr_deploy import core_config_ui as editor
from opencdr_deploy.fleet_api import FleetManagerError

SETTINGS = {
    "cloudtrail": True,
    "guardduty": False,
    "disabled_sources": ["aws.iam", "aws.ec2"],
    "log_days": 90,
    "replay_days": 14,
    "archive": True,
    "xray": False,
    "recovery": True,
    "custom_metrics": True,
    "budget_usd": 20,
    "alarm_actions": False,
    "alarm_email": "test@example.org",
}


def _template():
    return {
        "Parameters": {
            field.parameter: {
                "Type": "Number" if field.kind is int else "String",
                "Default": config._encode(SETTINGS[key]),
            }
            for key, field in config.FIELDS.items()
        },
        "Outputs": {"CoreConfigurationVersion": {"Value": "1"}},
    }


@pytest.mark.parametrize("stackset", [False, True])
def test_release_parameter_roundtrip_and_old_defaults(stackset):
    template = _template()
    chosen = config.validate(SETTINGS, stackset=stackset)
    request = config.parameters(chosen, template, stackset=stackset)
    assert request["DisabledCloudTrailSources"] == "aws.ec2,aws.iam"
    assert request["AdditionalPointInTimeRecoveryEnabled"] == "true"
    assert config.current(template, request) == chosen
    assert config.current(template, {}) == chosen
    assert len(config.describe(chosen)) == 12
    config.validate_parameters(request, template, stackset=stackset)
    template["Outputs"].clear()
    assert config.current(template, {}) == {"replay_days": 14}
    with pytest.raises(FleetManagerError, match="compatible release"):
        config.parameters(chosen, template, stackset=stackset)


@pytest.mark.parametrize(
    "patch",
    [
        {"replay_days": 6},
        {"budget_usd": True},
        {"log_days": 91},
        {"disabled_sources": ["aws.iam"] * 2},
        {"alarm_email": "one@example.org,two@example.org"},
        {"disabled_sources": ["iam"]},
        {"xray": "false"},
        {"package": "user-defined"},
        {"require_hardened": False},
        {"account_id": "123456789012"},
        {"CloudTrailEnabled": "true"},
        {"LegacyApiEnabled": True},
    ],
)
def test_strict_settings(patch):
    with pytest.raises(FleetManagerError):
        config.validate(patch, stackset=True)


def test_private_portable_settings(tmp_path):
    path = presets.save(tmp_path / "share.yaml", SETTINGS)
    assert path.stat().st_mode & 0o777 == 0o600
    assert presets.load(path) == config.validate(SETTINGS, stackset=False)
    with pytest.raises(FleetManagerError, match="already exists"):
        presets.save(path, SETTINGS)
    other = tmp_path / "link"
    other.symlink_to(path)
    with pytest.raises(FleetManagerError):
        presets.load(other)


@pytest.mark.parametrize(
    "bad",
    [
        "settings: {xray: false, xray: true}",
        "settings: {xray: &a true, custom_metrics: *a}",
        "settings: {xray: true}\nprofile: admin",
        "settings: {xray: true}\nsettings: {xray: false}",
        "settings: !!python/object:foo.Bar {}",
        "settings: {}\n---\nsettings: {}",
        "settings: [" * 2048,
    ],
)
def test_presets_reject_ambiguous_or_external_values(tmp_path, bad):
    path = tmp_path / "bad.yaml"
    path.write_text(f"schema: {presets.SCHEMA}\n{bad}\n")
    with pytest.raises(FleetManagerError):
        presets.load(path)


def test_installer_menu_filters_services_and_allows_reset(monkeypatch):
    choices = iter(
        ["events", "disabled_sources", "done", "reset", "monitor", "xray", "on", "done", "done"]
    )
    monkeypatch.setattr(editor.ui, "choose", lambda *a, **kw: next(choices))
    monkeypatch.setattr(editor.terminal_ui, "interactive", lambda: True)

    def select(prompt, labels, *, initial, multiple):
        assert multiple and labels == list(config.SOURCES.values())
        assert initial == {
            i for i, k in enumerate(config.SOURCES) if k not in SETTINGS["disabled_sources"]
        }
        return "2 3"

    monkeypatch.setattr(editor.terminal_ui, "menu", select)
    assert editor.edit(SETTINGS, SETTINGS, lambda x: None, installing=True) == {"xray": True}


def _core(row, *args):
    return cli.main(["--registry", str(row.path), "configure", "core", "--name", row.name, *args])


def test_standalone_cli_inspect_and_private_export(standalone, tmp_path, capsys):
    path = tmp_path / "production.yaml"
    assert _core(standalone.row, "--show") == 0
    assert "7 days" in capsys.readouterr().out
    assert _core(standalone.row, "--export", str(path)) == 0
    assert presets.load(path)["replay_days"] == 7
    assert "Other" not in path.read_text() and "****" not in path.read_text()
    standalone.cfn.create_change_set.assert_not_called()


def test_standalone_cli_dry_run_and_separate_approvals(standalone, monkeypatch, tmp_path, capsys):
    args = ["--import", str(presets.save(tmp_path / "preview.yml", {"replay_days": 14}))]
    monkeypatch.setattr(notifications, "_interactive", lambda: False)
    assert _core(standalone.row, *args, "--dry-run") == 0
    assert "7 days → 14 days" in capsys.readouterr().out
    assert _core(standalone.row, *args) == 1
    standalone.cfn.create_change_set.assert_not_called()
    monkeypatch.setattr(notifications, "_interactive", lambda: True)
    prompt = Mock(side_effect=["details", "yes", "yes"])
    monkeypatch.setattr(cmd.ui, "_decision", prompt)
    assert _core(standalone.row, *args) == 0
    assert prompt.call_count == 3
    assert "CoreLambda" in capsys.readouterr().out
    standalone.cfn.execute_change_set.assert_called_once()
    assert _core(standalone.row, *args) == 0
    assert prompt.call_count == 3


def _fleet(monkeypatch, managed):
    row = managed.row
    manager = Mock(mode="fleet", label="My Fleet")
    member = Mock(
        source=Mock(row=row),
        label="Verified member",
        account=row.account_id,
        region=row.region,
        stage=row.stage,
        fleet=manager,
        direct=True,
        _agent={"api_url": ENDPOINT},
        profile="member",
    )
    member.name = "agent-a"
    manager.members.return_value = [member]
    monkeypatch.setattr(rule_targets, "discover", lambda *a, **kw: [manager])
    monkeypatch.setattr(notifications, "_interactive", lambda: True)
    return manager, member


def _run(*args):
    return cli.main(["configure", "fleet", *args])


def test_fleet_cli_named_account_stackset_update(managed, monkeypatch, tmp_path, capsys):
    _, item = _fleet(monkeypatch, managed)
    path = presets.save(tmp_path / "preset.yml", {"replay_days": 14})
    args = ["--account", item.account, "--region", item.region, "--import", str(path)]
    assert _run(*args, "--dry-run") == 0
    assert "member override" in capsys.readouterr().out
    managed.admin.cfn.update_stack_instances.assert_not_called()
    approve = Mock(return_value="yes")
    monkeypatch.setattr(cmd.ui, "_decision", approve)
    assert _run(*args) == 0
    assert item._recheck.call_count >= 4
    approve.assert_called_once()
    call = managed.admin.cfn.update_stack_instances.call_args.kwargs
    assert call["DeploymentTargets"] == TARGET
    assert call["ParameterOverrides"] == [{"ParameterKey": REPLAY, "ParameterValue": "14"}]
    managed.admin.cfn.update_stack_set.assert_not_called()


@pytest.mark.parametrize(
    "cause", ["endpoint", "missing", "stale", "pending", "duplicate", "account", "ou"]
)
def test_unverified_fleet_selection_blocks_writes(managed, monkeypatch, tmp_path, cause):
    manager, item = _fleet(monkeypatch, managed)
    scope = ["--all"]
    if cause == "endpoint":
        item._agent["api_url"] = "other"
    elif cause == "missing":
        item.direct = False
    elif cause == "stale":
        item._recheck.side_effect = [None, None, None, FleetManagerError("Registration changed")]
    elif cause == "pending":
        monkeypatch.setattr(cmd.updates, "reconcile", lambda row: "pending")
    elif cause == "duplicate":
        manager.members.return_value = [item, item]
    elif cause == "account":
        scope = ["--account", "999999999999"]
    else:
        scope = ["--ou", "ou-unknown"]
    monkeypatch.setattr(cmd.ui, "_decision", Mock(return_value="yes"))
    path = presets.save(tmp_path / "preset.yml", {"replay_days": 14})
    assert _run(*scope, "--import", str(path)) == 1
    managed.admin.cfn.update_stack_instances.assert_not_called()


def test_mixed_settings_do_not_overwrite_unedited_fields(managed, monkeypatch, tmp_path, capsys):
    manager, item = _fleet(monkeypatch, managed)
    second = deepcopy(item)
    second.account = "000000000000"
    second.name = "agent-b"
    manager.members.return_value = [item, second]
    state = cmd.updates.inspect(managed.row)
    different = deepcopy(state)
    different["configuration"]["replay_days"] = 28
    monkeypatch.setattr(cmd.updates, "inspect", Mock(side_effect=[state, different]))
    dest = tmp_path / "preset.yml"
    assert _run("--all", "--export", str(dest)) == 1
    assert "Settings differ" in capsys.readouterr().out and not dest.exists()
    common, available = cmd._common([cmd.Selection(item, state), cmd.Selection(second, different)])
    assert "replay_days" not in common and "replay_days" in available
    managed.admin.cfn.update_stack_instances.assert_not_called()


def test_ou_selection_precedes_live_member_reads(managed, monkeypatch):
    manager, member = _fleet(monkeypatch, managed)
    other = deepcopy(member)
    other.account = "222222222222"
    other.name = "agent-b"
    manager.members.return_value = [member, other]
    ou = cmd.updates.saved_ou(managed.row)
    monkeypatch.setattr(
        cmd.updates, "saved_ou", lambda row: ou if row is managed.row else "unrelated"
    )
    assert _run("--ou", ou, "--show") == 0
    member._recheck.assert_called()
    other._recheck.assert_not_called()


@pytest.mark.parametrize("selection", ["select", "ou", "group", "all"])
def test_guide_selects_agents_from_fleet(managed, monkeypatch, tmp_path, selection):
    manager, member = _fleet(monkeypatch, managed)
    manager.groups.return_value = {"demo": "Demo group"}
    choices = iter([selection, "demo"])
    monkeypatch.setattr(cmd.ui, "choose", lambda *args: next(choices))
    monkeypatch.setattr(editor, "multi", lambda label, choices: list(choices))
    path = presets.save(tmp_path / "change.yaml", {"replay_days": 28})
    assert _run("--import", str(path), "--dry-run") == 0
    manager.members.assert_called_once_with(group="demo" if selection == "group" else None)
    member._recheck.assert_called()
    managed.admin.cfn.update_stack_instances.assert_not_called()


def test_no_implicit_recovery_downgrade_or_mixed_subscription_change(
    managed, monkeypatch, tmp_path
):
    _fleet(monkeypatch, managed)
    state = cmd.updates.inspect(managed.row)
    state["parameters"]["AdditionalPointInTimeRecoveryEnabled"] = "true"
    state["configuration"]["recovery"] = True
    with pytest.raises(FleetManagerError, match="separate review"):
        cmd.updates._review(state, {"recovery": False})
    monkeypatch.setattr(cmd.updates, "inspect", lambda row: state)
    for key, value in (
        ("recovery", False),
        ("alarm_email", "new@example.org"),
        ("package", "aws-standard"),
    ):
        path = presets.save(tmp_path / (key + ".yaml"), {key: value})
        assert _run("--all", "--import", str(path)) == 1
    managed.admin.cfn.update_stack_instances.assert_not_called()


def test_read_only_poll_on_unconfirmed_result(managed, monkeypatch, tmp_path):
    _fleet(monkeypatch, managed)
    submit = Mock(return_value="pending")
    poll = Mock(side_effect=["none", "pending", "verified"])
    monkeypatch.setattr(cmd.updates, "apply", submit)
    monkeypatch.setattr(cmd.updates, "reconcile", poll)
    monkeypatch.setattr(cmd.time, "sleep", lambda _: None)
    path = presets.save(tmp_path / "settings.yaml", {"replay_days": 28})
    assert _run("--all", "--import", str(path)) == 0
    submit.assert_called_once()
    assert poll.call_count == 3


@pytest.mark.parametrize("use_menu", [False, True])
@pytest.mark.parametrize("key", ["1", "2", "5", "7", "14", "30 days"])
def test_retention_choices_use_the_highlighted_number(monkeypatch, use_menu, key):
    if use_menu and " " in key:
        key = "7"
    monkeypatch.setattr(editor.terminal_ui, "interactive", lambda: use_menu)
    monkeypatch.setattr(editor.ui, "ask", lambda *args: key)
    monkeypatch.setattr(editor.ui, "_menu_read", lambda *args: key)
    expected = {"1": None, "2": 1, "5": 7, "7": 30, "14": 400, "30 days": 30}[key]
    changed = editor._change("log_days", SETTINGS)
    assert changed == ({"log_days": expected} if expected else {})


def test_setup_reads_preset_and_keeps_reviewed_settings(monkeypatch, tmp_path):
    path = presets.save(tmp_path / "profile.yaml", SETTINGS)
    template = _template()
    monkeypatch.setattr(
        editor.artifacts,
        "load_release",
        lambda *a: ({"product": "opencdr", "version": "test"}, template),
    )
    monkeypatch.setattr(editor.packages, "load", lambda *a: None)
    monkeypatch.setattr(editor.terminal_ui, "interactive", lambda: False)
    answers = iter(["3", str(path), "2", "done"])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    cohorts = [
        {
            "config": {
                "mode": "organization",
                "core": {"release_directory": "core", "release_sha256": "1" * 64},
            },
            "members": {"111111111111": "admin", "222222222222": "member"},
        }
    ]
    editor.install(cohorts, "forward")
    assert cohorts[0]["config"]["core"]["configuration"] == config.validate(SETTINGS, stackset=True)

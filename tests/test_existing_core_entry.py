"""Exercise the public entry points without opening an AWS session."""

import json
from unittest.mock import Mock

import pytest

from opencdr_deploy import (
    cli,
    fleet_manager,
    fleet_wizard,
    guided_agent,
    guided_wizard,
    regional_wizard,
)

REGISTER = ["fleet", "agents", "register"]


@pytest.fixture
def entry(tmp_path, monkeypatch):
    registry = tmp_path.resolve() / "deployments.json"
    run = Mock(return_value=0)
    monkeypatch.setattr(guided_agent, "run", run)
    monkeypatch.setattr(fleet_manager, "FleetAPI", Mock(side_effect=AssertionError("AWS")))
    return registry, run


def test_registration_help_describes_guided_and_file_modes(entry, capsys):
    registry, run = entry
    with pytest.raises(SystemExit) as result:
        cli.main(["--registry", str(registry), *REGISTER, "--help"])
    assert result.value.code == 0
    text = capsys.readouterr().out
    for name in ("--fleet", "--core-profile", "--region", "--output", "--file"):
        assert name in text
    assert "guided" in text.lower() or "existing core" in text.lower()
    run.assert_not_called()
    assert not registry.exists()


@pytest.mark.parametrize("status", [0, 1])
def test_no_file_opens_wizard_without_manual_registry(entry, status):
    registry, run = entry
    run.return_value = status
    assert cli.main(["--registry", str(registry), *REGISTER]) == status
    run.assert_called_once()
    assert run.call_args.args == (registry,)
    assert all(value is None for value in run.call_args.kwargs.values())
    assert not registry.exists()


def test_guided_registration_forwards_options(entry):
    registry, run = entry
    output = registry.parent / "agent.json"
    options = ["--fleet", "security", "--core-profile", "member", "--region", "us-west-2"]
    argv = ["--registry", str(registry), *REGISTER, *options, "--output", str(output)]
    assert cli.main(argv) == 0
    run.assert_called_once_with(
        registry, fleet="security", core_profile="member", region="us-west-2", output=output
    )


@pytest.mark.parametrize("status", [0, 1])
def test_install_menu_opens_existing_core_without_deploying(entry, monkeypatch, status):
    registry, run = entry
    run.return_value = status

    def select_agent(title, choices):
        assert "agent" in choices
        assert "core" in choices["agent"].lower()
        return "agent"

    monkeypatch.setattr(guided_wizard, "terminal", lambda: None)
    monkeypatch.setattr(guided_wizard, "choose", select_agent)
    for module in (fleet_wizard, regional_wizard):
        monkeypatch.setattr(module, "start", Mock(side_effect=AssertionError("New deployment")))

    assert cli.main(["--registry", str(registry), "install"]) == status
    run.assert_called_once_with(registry)
    assert not registry.exists()


@pytest.fixture
def file_mode(entry):
    registry, run = entry
    fleet = {
        "security_account_id": "111111111111",
        "region": "us-east-1",
        "stage": "prod",
        "aws_profile": "security-admin",
        "api_url": "https://abcdefghij.execute-api.us-east-1.amazonaws.com/prod",
        "access": "administrator",
    }
    cli.save_registry(
        registry, {"version": 1, "deployments": {}, "fleet_managers": {"security": fleet}}
    )
    body = {
        "agent_id": "member-prod",
        "name": "Member",
        "account_id": "222222222222",
        "region": "us-east-1",
        "stage": "prod",
        "api_url": "https://coreabcd.execute-api.us-east-1.amazonaws.com/prod",
        "auth_mode": "iam",
        "allow_writes": False,
        "allow_triage": False,
        "enabled": True,
    }
    source = registry.parent / "agent.json"
    source.write_text(json.dumps(body))
    argv = ["--registry", str(registry), *REGISTER, "--fleet", "security", "--file", str(source)]
    return argv, body, run


def test_explicit_file_keeps_existing_registration_path(file_mode, monkeypatch):
    argv, body, run = file_mode
    api = Mock()
    api.request.return_value = (201, {"agent": body})
    monkeypatch.setattr(fleet_manager, "FleetAPI", Mock(return_value=api))
    assert cli.main(argv) == 0
    run.assert_not_called()
    api.verify.assert_called_once_with()
    api.request.assert_called_once_with("POST", "/v1/agents", body)


@pytest.mark.parametrize("option", [("--output", "other.json"), ("--region", "us-west-2")])
def test_file_rejects_guided_only_options_before_aws(file_mode, option):
    argv, _, run = file_mode
    try:
        result = cli.main([*argv, *option])
    except SystemExit as error:
        assert error.code == 2
    else:
        assert result == 1
    run.assert_not_called()


def test_missing_agent_file_explains_how_to_generate_it(file_mode, capsys):
    argv, _, run = file_mode
    argv[-1] += ".missing"
    assert cli.main(argv) == 1
    error = capsys.readouterr().err
    assert "ocdr fleet agents register without --file" in error
    assert "agent.json" in error
    run.assert_not_called()

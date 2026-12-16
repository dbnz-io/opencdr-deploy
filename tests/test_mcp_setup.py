"""Exercise CLI dispatch, client transactions and private-runtime ownership offline."""

import json
import sys
import tomllib
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from opencdr_deploy import (
    cli,
    guided_collection,
    guided_packages,
    mcp_probe,
    notifications,
    terminal_ui,
)
from opencdr_deploy import (
    guided_wizard as ui,
)
from opencdr_deploy import (
    mcp_clients as clients,
)
from opencdr_deploy import (
    mcp_records as records,
)
from opencdr_deploy import (
    mcp_runtime as runtime,
)
from opencdr_deploy import (
    mcp_setup as setup,
)
from opencdr_deploy import (
    mcp_targets as targets,
)
from opencdr_deploy.fleet_api import FleetManagerError

FLEET = targets.Target(
    "fleet",
    "222222222222",
    "us-east-1",
    "prod",
    "https://demo.execute-api.us-east-1.amazonaws.com/prod",
    "dev",
)
CORE = replace(FLEET, mode="core", account="111111111111")
SHARED_VERSION = runtime.shared_version
NAME = "opencdr-fleet-222222222222-us-east-1-prod"


def invoke(*args):
    return cli.main(["--registry", str(Path.home() / "registry.json"), *args])


def wire(spec, config):
    _, env, path, _, _ = mcp_probe._launch(spec, config)
    assert path.stat().st_mode & 0o777 == 0o600
    assert json.loads(path.read_bytes()) == config
    assert "AWS_SECRET_ACCESS_KEY" not in env
    return {
        "version": "1.4.0",
        "profile": env["OPENCDR_MCP_PROFILE"],
        "tool_count": 46,
        "agent_count": 0 if config["mode"] == "fleet" else None,
    }


@pytest.fixture(autouse=True)
def offline(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "never-print-this")
    monkeypatch.setattr(runtime, "_run", lambda *a: pytest.fail("unexpected pip install"))
    monkeypatch.setattr(runtime, "shared_version", lambda: "0.4.0")
    monkeypatch.setattr(targets, "discover", lambda *a, **k: [FLEET])
    monkeypatch.setattr(targets, "resolve", lambda *a: pytest.fail("unexpected AWS check"))
    monkeypatch.setattr(setup, "_interactive", lambda: True)
    monkeypatch.setattr(terminal_ui, "interactive", lambda: False)
    monkeypatch.setattr(ui, "choose", lambda prompt, values, **kw: next(iter(values)))
    monkeypatch.setattr(ui, "ask", lambda *a: "1, 2")
    monkeypatch.setattr(ui, "decide", lambda *a, **kw: True)
    check = Mock(side_effect=wire)
    monkeypatch.setattr(mcp_probe, "probe", check)
    return check


def test_fleet_lifecycle_keeps_other_settings(monkeypatch, offline, capsys):
    path = clients.client_path("claude-code", NAME)
    path.write_text('{"other":true,"mcpServers":{"existing":{"command":"keep"}}}')
    codex = clients.client_path("codex", NAME)
    codex.parent.mkdir()
    codex.write_text('model = "keep"\n')
    assert invoke("install", "mcp") == 0
    record = records.load()[NAME]
    assert record.target == FLEET
    assert record.access == "observer"
    assert record.verify() == "0.4.0"
    assert record.path.stat().st_mode & 0o777 == 0o600
    assert record.python == Path(sys.executable)
    assert record.spec == tomllib.loads(codex.read_text())["mcp_servers"][NAME]
    assert json.loads(path.read_text())["mcpServers"][NAME] == record.spec
    assert "never-print-this" not in record.connection_file.read_text()
    assert invoke("list", "mcp") == 0
    assert invoke("install", "mcp") == 0
    assert offline.call_count == 1
    assert invoke("mcp", "status") == invoke("mcp", "test", "--name", NAME) == 0
    assert offline.call_count == 3
    text = capsys.readouterr().out
    assert "Registered Core agents · 0" in text and "Already configured" in text
    assert NAME in text and "AWS PROFILE" in text
    assert "never-print-this" not in text
    answers = iter(["item0", "triage"])
    monkeypatch.setattr(ui, "choose", lambda *a, **kw: next(answers))
    monkeypatch.setattr(ui, "ask", lambda *a: "1")
    assert invoke("mcp", "setup", "--name", NAME) == 0
    current = records.load()[NAME]
    assert list(current.paths) == ["codex"]
    assert current.access == "triage"
    assert not record.connection_file.exists()
    assert current.verify()
    assert json.loads(path.read_text()) == {
        "other": True,
        "mcpServers": {"existing": {"command": "keep"}},
    }
    assert invoke("remove", "mcp", "--name", NAME, "--dry-run") == 0
    assert invoke("remove", "mcp", "--name", NAME, "--aws") == 1
    assert current.verify()
    assert invoke("remove", "mcp", "--name", NAME) == 0
    assert records.load() == {}
    assert not current.connection_file.exists()
    assert tomllib.loads(codex.read_text())["model"] == "keep"
    assert NAME not in codex.read_text()
    assert not runtime.directory().exists()


def test_manual_core_export_with_invalid_inputs_and_removal(monkeypatch):
    choices = iter(["manual", "core", "observer"])
    answers = iter(["not a URL", CORE.url, "1", CORE.account, CORE.profile, "0", "1"])
    monkeypatch.setattr(ui, "choose", lambda *a, **kw: next(choices))
    monkeypatch.setattr(ui, "ask", lambda *a: next(answers))
    monkeypatch.setattr(targets, "profiles", lambda: [])
    monkeypatch.setattr(clients, "CLIENTS", {"other": "Other"})
    assert invoke("install", "mcp", "--name", "lab") == 0
    item = records.load()["lab"]
    assert item.target == CORE
    assert item.verify()
    export = Path(item.paths["other"])
    assert json.loads(export.read_text()) == {"mcpServers": {"lab": item.spec}}
    assert invoke("remove", "mcp", "--local") == 0
    assert not export.exists()


def test_interactive_multiple_selection(monkeypatch):
    monkeypatch.setattr(terminal_ui, "interactive", lambda: True)
    monkeypatch.setattr(ui, "_menu_read", lambda *a, multiple: "1,2" if multiple else "1")
    assert setup._clients(None) == ["codex", "claude-code"]


def test_dry_run_and_cancel_are_read_only(monkeypatch, offline, capsys):
    monkeypatch.setattr(setup, "_interactive", lambda: False)
    assert invoke("install", "mcp", "--dry-run") == 0
    assert "222222222222" in capsys.readouterr().out
    assert invoke("install", "mcp") == 1
    monkeypatch.setattr(setup, "_interactive", lambda: True)
    monkeypatch.setattr(ui, "decide", lambda *a, **kw: False)
    assert invoke("install", "mcp", "--name", "../no") == 1
    assert invoke("install", "mcp") == 0
    assert invoke("list", "mcp") == 0
    assert not runtime.home().exists()
    offline.assert_not_called()


@pytest.mark.parametrize("failure", [FleetManagerError("denied"), KeyboardInterrupt()])
def test_probe_failure_precedes_client_edits(offline, failure):
    offline.side_effect = failure
    assert invoke("install", "mcp") == (0 if isinstance(failure, KeyboardInterrupt) else 1)
    assert not clients.client_path("codex", NAME).exists()
    assert not clients.client_path("claude-code", NAME).exists()
    assert records.load() == {}
    assert not list(runtime.home().rglob("*.json"))


def test_client_changed_during_probe_rolls_back_earlier_edit(offline):
    path = clients.client_path("codex", NAME)

    def change(*args):
        path.parent.mkdir()
        path.write_text('model = "new"\n')
        return wire(*args)

    offline.side_effect = change
    assert invoke("install", "mcp") == 1
    assert path.read_text() == 'model = "new"\n'
    assert not clients.client_path("claude-code", NAME).exists()
    assert not list(runtime.home().rglob("*.json"))


def test_changed_settings_prevent_removal_or_probe(offline):
    assert invoke("install", "mcp") == 0
    path = clients.client_path("codex", NAME)
    path.write_text(path.read_text().replace("observer", "administrator"))
    assert invoke("mcp", "test") == 1
    assert invoke("remove", "mcp") == 1
    assert records.load()[NAME].connection_file.exists()
    assert "administrator" in path.read_text()
    assert offline.call_count == 1


def test_config_tamper_stops_check_before_starting_server(offline):
    assert invoke("install", "mcp") == 0
    item = records.load()[NAME]
    item.connection_file.write_text("{}")
    assert invoke("mcp", "status") == 1
    assert invoke("remove", "mcp", "--name", NAME) == 1
    assert offline.call_count == 1


def test_missing_agent_count_stays_unknown(offline, capsys):
    offline.side_effect = lambda *args: {**wire(*args), "agent_count": None}
    assert invoke("install", "mcp") == 0
    assert invoke("mcp", "test") == 1
    text = capsys.readouterr().out
    assert "Agent count unavailable" in text and "Registered Core agents · 0" not in text


def test_discovery_respects_current_limit(monkeypatch):
    assert invoke("install", "mcp") == 0
    old = records.load()[NAME]
    current = replace(FLEET, access="observer")
    assert setup._target([current], old).allowed_access == ("observer",)


def test_core_offer_is_scoped_and_optional(monkeypatch, offline):
    registry = Path.home() / "registry"
    summary = {"setup": "complete", "plan": "one", "plan_sha256": "pin", "targets": [{}]}
    discover = Mock(return_value=[CORE])
    monkeypatch.setattr(targets, "discover", discover)
    monkeypatch.setattr(guided_collection, "offer_collection", Mock())
    monkeypatch.setattr(guided_packages, "offer", Mock())
    monkeypatch.setattr(notifications, "offer", Mock())
    monkeypatch.setattr(ui, "_used_fleet", lambda *a: False)
    monkeypatch.setattr(ui, "decide", lambda *a, **kw: False)
    assert ui._after_core(summary, registry, fleet_reference="unrelated") == summary
    discover.assert_called_once_with(registry, summary=summary)
    offline.assert_not_called()
    monkeypatch.setattr(ui, "_used_fleet", lambda *a: True)
    assert ui._after_core(summary, registry, fleet_reference="connected") == summary
    assert discover.call_count == 1


def test_fleet_offer_uses_only_its_own_record(monkeypatch):
    monkeypatch.setattr(targets, "discover", lambda *a, **kw: [CORE, FLEET])
    setup.offer(Path.home() / "registry", {}, fleet=True)
    assert records.load()[NAME].target == FLEET


def test_previously_unsaved_runtime_installs_once_and_only_last_can_uninstall(monkeypatch):
    calls = []

    def fake_run(cmd):
        calls.append(cmd)
        assert runtime.managed()
        if "venv" in cmd:
            python = runtime.interpreter()
            python.parent.mkdir()
            python.touch()
        else:
            assert cmd[-1] == runtime.PACKAGE and "--isolated" in cmd
            dist = runtime.directory() / "lib/python3.14/site-packages/opencdr_mcp-0.4.1.dist-info"
            dist.mkdir(parents=True)
            (dist / "METADATA").write_text("Name: opencdr-mcp\nVersion: 0.4.1\n")

    monkeypatch.setattr(runtime, "shared_version", lambda: None)
    monkeypatch.setattr(runtime, "_run", fake_run)
    assert invoke("install", "mcp", "--name", "first") == 0
    assert invoke("install", "mcp", "--name", "second") == 0
    assert len(calls) == 2
    assert records.load()["first"].verify() == "0.4.1"
    assert invoke("remove", "mcp", "--name", "first") == 0
    assert runtime.managed()
    assert records.load()["second"].verify()
    assert invoke("remove", "mcp", "--name", "second", "--local") == 0
    assert runtime.managed()
    assert invoke("remove", "mcp", "--dry-run") == 0
    assert runtime.managed()
    assert invoke("remove", "mcp") == 0
    assert not runtime.directory().exists()


def test_unowned_environment_is_preserved_even_when_name_matches():
    runtime.directory().mkdir(mode=0o700, parents=True)
    existing = runtime.directory() / "keep"
    existing.write_bytes(b"keep")
    assert invoke("remove", "mcp") == 1
    assert invoke("install", "mcp") == 1
    assert existing.read_bytes() == b"keep"


def test_partial_runtime_after_install_failure_can_be_removed(monkeypatch):
    monkeypatch.setattr(runtime, "shared_version", lambda: None)
    monkeypatch.setattr(runtime, "_run", Mock(side_effect=FleetManagerError("install failed")))
    assert invoke("install", "mcp") == 1
    assert runtime.managed()
    assert not records.load()
    assert invoke("remove", "mcp") == 0
    assert not runtime.managed()


def test_unsupported_environment_and_unsafe_registry(monkeypatch, tmp_path):
    monkeypatch.setattr(runtime, "shared_version", lambda: "0.2.0")
    assert runtime.select() == (runtime.interpreter(), None)
    with pytest.raises(FleetManagerError):
        runtime.check(tmp_path / "unknown")
    (tmp_path / "registry.json").symlink_to(tmp_path / "elsewhere")
    for args in (("install", "mcp", "--dry-run"), ("mcp", "setup")):
        with pytest.raises(SystemExit) as exc:
            invoke(*args)
        assert exc.value.code == 2


def test_shared_python_excludes_pythonpath_and_user_site(monkeypatch, tmp_path):
    site = tmp_path / "packages"
    meta = site / "opencdr_mcp-0.4.0.dist-info"
    meta.mkdir(parents=True)
    (meta / "METADATA").write_text("Name: opencdr-mcp\nVersion: 0.4.0\n")
    monkeypatch.setattr(runtime, "shared_version", SHARED_VERSION)
    with monkeypatch.context() as patch:
        patch.setenv("HOME", str(tmp_path))
        patch.syspath_prepend(str(site))
        patch.setattr(runtime.site, "getsitepackages", lambda: [])
        assert runtime.shared_version() is None
        patch.setattr(runtime.site, "getsitepackages", lambda: [str(site)])
        assert runtime.shared_version() == "0.4.0"


def test_temporary_sso_profile_requires_compatible_server(monkeypatch):
    alias = f"ocdr-sso-{CORE.account}-{'a' * 32}-{b'Read'.hex()}"
    target = replace(CORE, profile=alias, access="observer")
    target.validate()
    assert setup._compatible(target) == target
    monkeypatch.setattr(runtime, "shared_version", lambda: "0.3.0")
    monkeypatch.setattr(targets, "profiles", lambda: ["named"])
    monkeypatch.setattr(ui, "ask", lambda *a: "1")
    assert setup._compatible(target) == replace(target, profile="named")


def test_existing_config_can_be_repaired_after_lost_client_file():
    assert invoke("install", "mcp") == 0
    path = clients.client_path("codex", NAME)
    path.unlink()
    assert invoke("mcp", "status") == 1
    assert invoke("mcp", "setup", "--name", NAME) == 0
    assert records.load()[NAME].verify()


def test_changed_target_before_approval_cannot_replace_receipt(monkeypatch, offline):
    def approve(*args, **kwargs):
        path = runtime.home() / "records" / (NAME + ".json")
        path.parent.mkdir(parents=True)
        path.write_bytes(b"{}")
        path.chmod(0o600)
        return True

    monkeypatch.setattr(ui, "decide", approve)
    assert invoke("install", "mcp") == 1
    offline.assert_not_called()
    assert not clients.client_path("codex", NAME).exists()


def test_no_deployments_goes_directly_to_manual_setup(monkeypatch):
    manual = Mock(return_value=CORE)
    monkeypatch.setattr(setup, "_manual", manual)
    assert setup._target([]) == CORE
    manual.assert_called_once_with()


@pytest.mark.parametrize(
    ("error", "login_hint"),
    [
        (FleetManagerError("different deployment"), False),
        (mcp_probe.StatusUnavailable("AWS"), True),
    ],
)
def test_only_service_failures_suggest_renewing_sso(offline, capsys, error, login_hint):
    offline.side_effect = error
    assert invoke("install", "mcp") == 1
    assert ("aws sso login --profile dev" in capsys.readouterr().out) is login_hint


def test_legacy_private_environment_stays_separate_after_cli_rename(monkeypatch):
    monkeypatch.setattr(runtime, "_run", Mock(side_effect=FleetManagerError("interrupted")))
    with pytest.raises(FleetManagerError, match="interrupted"):
        runtime.install()
    monkeypatch.setattr(runtime, "_run", lambda *a: pytest.fail("unexpected installation"))
    site = runtime.directory() / "lib/python3.14/site-packages"

    def add(name, version):
        meta = site / f"{name}-{version}.dist-info"
        meta.mkdir(parents=True)
        (meta / "METADATA").write_text(f"Name: {name}\nVersion: {version}\n")

    add("opencdr_deploy", "0.15.0")
    with pytest.raises(FleetManagerError, match="still contains opencdr-deploy"):
        runtime.install()
    runtime.interpreter().parent.mkdir()
    runtime.interpreter().touch()
    add("opencdr_mcp", "0.4.0")
    assert runtime.select() == (runtime.interpreter(), "0.4.0")
    add("ocdr", "0.16.0")
    with pytest.raises(FleetManagerError, match="overlapping CLI files"):
        runtime.select()

"""Only synthetic MCP client settings in a fresh temporary home are used here."""

import json
import os
import stat
import tomllib
from pathlib import Path

import pytest

from opencdr_deploy import mcp_clients as clients
from opencdr_deploy.fleet_api import FleetManagerError

NAME = "opencdr-fleet-prod"
SPEC = {
    "command": '/Applications/Tools "Ö"/opencdr-mcp',
    "args": ["--profile", "read-only"],
    "env": {"OPENCDR_CONFIG_FILE": "/home/demo/connection.json", "OPENCDR_FLEET_NAME": ""},
}
NEW = {**SPEC, "args": ["--profile", "admin"]}
PRIVATE = "do-not-leak-private-value"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    folder = tmp_path.resolve() / "home"
    folder.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.delenv("APPDATA", raising=False)
    assert Path.home() == folder
    return folder


@pytest.mark.parametrize(
    ("client", "relative"),
    [
        ("codex", ".codex/config.toml"),
        ("claude-code", ".claude.json"),
        ("claude-desktop", "Library/Application Support/Claude/claude_desktop_config.json"),
        ("cursor", ".cursor/mcp.json"),
        ("other", f".config/opencdr/mcp/{NAME}.json"),
    ],
)
def test_lifecycle_and_exact_rollback(client, relative, home, monkeypatch):
    monkeypatch.setattr(clients.sys, "platform", "darwin")
    path = home / relative
    creation = clients.plan(client, NAME, SPEC)
    assert creation.path == path and not path.exists()
    assert not clients.matches(client, NAME, SPEC)
    assert clients.matches(client, NAME, None)
    creation.apply()
    original = path.read_bytes()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    parsed = tomllib.loads(original.decode()) if client == "codex" else json.loads(original)
    assert parsed == {"mcp_servers" if client == "codex" else "mcpServers": {NAME: SPEC}}
    assert clients.matches(client, NAME, SPEC)
    assert not clients.matches(client, NAME, None)
    clients.plan(client, NAME, SPEC).apply()
    assert path.read_bytes() == original
    for new, previous in [(NEW, None), (None, None), (NEW, NEW), (None, NEW)]:
        with pytest.raises(FleetManagerError):
            clients.plan(client, NAME, new, previous)
    change = clients.plan(client, NAME, NEW, previous=SPEC)
    change.apply()
    assert clients.matches(client, NAME, NEW)
    assert not clients.matches(client, NAME, SPEC)
    removal = clients.plan(client, NAME, None, previous=NEW)
    removal.apply()
    assert clients.matches(client, NAME, None)
    if client == "other":
        assert not path.exists()
    clients.plan(client, NAME, None, previous=NEW).apply()
    removal.rollback()
    assert clients.matches(client, NAME, NEW)
    change.rollback()
    assert path.read_bytes() == original
    creation.rollback()
    assert not path.exists()


def test_codex_override_toml_settings_comments_and_other_servers(home, monkeypatch):
    custom = home / "Profiles" / "Sample"
    monkeypatch.setenv("CODEX_HOME", str(custom))
    custom.mkdir(parents=True)
    path = custom / "config.toml"
    old = (
        b"# Keep all project keys\nmodel = 'example'\n"
        b"[mcp_servers.other]\ncommand = 'other'\n"
        b"[projects.\"/a project\"]\ntrust_level = 'trusted' # user choice"
    )
    path.write_bytes(old)
    change = clients.plan("codex", NAME, SPEC)
    assert change.path == path
    change.apply()
    assert path.read_bytes().startswith(old)
    clients.plan("codex", NAME, NEW, previous=SPEC).apply()
    clients.plan("codex", NAME, None, previous=NEW).apply()
    assert path.read_bytes() == old
    assert not (home / ".codex").exists()


def test_claude_desktop_windows_override_and_unsupported_platform(home, monkeypatch):
    monkeypatch.setattr(clients.sys, "platform", "win32")
    monkeypatch.setenv("APPDATA", str(home / "AppData/Roaming"))
    path = home / "AppData/Roaming/Claude/claude_desktop_config.json"
    assert clients.plan("claude-desktop", NAME, SPEC).path == path
    monkeypatch.setattr(clients.sys, "platform", "linux")
    with pytest.raises(FleetManagerError, match="export JSON"):
        clients.plan("claude-desktop", NAME, SPEC)


@pytest.mark.parametrize(
    "keys", [[], ["other"], ["other", NAME], [NAME, "other"], ["a", NAME, "b"]]
)
def test_json_preserves_project_scope_unrelated_settings_and_number_precision(home, keys):
    path = home / ".claude.json"
    projects = {"/repo": {"mcpServers": {NAME: {"command": "project-only"}}}}
    others = {key: {"command": PRIVATE} for key in keys if key != NAME}
    servers = {key: SPEC if key == NAME else others[key] for key in keys}
    text = json.dumps({"projects": projects, "mcpServers": servers}, indent=2)
    text = text.replace("{", '{ "decimal": 1.1111111111111111111111, ', 1)
    path.write_text(text)
    change = clients.plan("claude-code", NAME, NEW, previous=SPEC if NAME in keys else None)
    assert PRIVATE not in repr(change)
    change.apply()
    assert clients.matches("claude-code", NAME, NEW)
    clients.plan("claude-code", NAME, None, previous=NEW).apply()
    assert "1.1111111111111111111111" in path.read_text()
    parsed = json.loads(path.read_text())
    assert parsed["projects"] == projects
    assert parsed["mcpServers"] == others


def test_other_export_never_overwrites_existing_settings(home):
    path = clients.plan("other", NAME, SPEC).path
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"mcpServers": {NAME: SPEC}, "other": PRIVATE}))
    with pytest.raises(FleetManagerError) as error:
        clients.plan("other", NAME, None, previous=SPEC)
    assert PRIVATE not in str(error.value)
    assert PRIVATE in path.read_text()


@pytest.mark.parametrize(
    ("client", "text"),
    [
        ("codex", f'[mcp_servers.{NAME}]\ncommand = "{PRIVATE}"'),
        ("codex", f"mcp_servers = {{}}\n# {PRIVATE}"),
        ("codex", f'invalid = "{PRIVATE}'),
        ("cursor", f'{{"mcpServers": null,"other": "{PRIVATE}"}}'),
        ("cursor", f'{{"mcpServers":{{}},"mcpServers":{{}},"other":"{PRIVATE}"}}'),
        ("cursor", f'{{"mcpServers":{{"{NAME}":null}}}}'),
        ("cursor", f'{{"mcpServers":{{}}, "private": "{PRIVATE}"'),
        ("cursor", '{"x":NaN}'),
        ("cursor", "[]"),
        ("cursor", ""),
    ],
)
def test_malformed_or_unowned_files_never_written_or_echoed(client, text):
    path = clients.plan(client, NAME, SPEC).path
    path.parent.mkdir()
    path.write_text(text)
    assert not clients.matches(client, NAME, SPEC)
    with pytest.raises(FleetManagerError) as error:
        clients.plan(client, NAME, SPEC)
    assert PRIVATE not in str(error.value)
    assert path.read_text() == text


@pytest.mark.parametrize(
    "attack", ["symlink", "broken", "hardlink", "shared", "parent", "unsafe_dir"]
)
def test_reject_unsafe_settings_paths(home, attack):
    target = home / "untouched"
    target.write_text("{}")
    path = home / ".cursor/mcp.json"
    if attack == "parent":
        path.parent.symlink_to(home, target_is_directory=True)
    else:
        path.parent.mkdir()
        if attack == "symlink":
            path.symlink_to(target)
        if attack == "broken":
            path.symlink_to(home / "missing")
        if attack == "hardlink":
            os.link(target, path)
        if attack == "shared":
            path.write_text("{}")
            path.chmod(0o666)
        if attack == "unsafe_dir":
            path.parent.chmod(0o777)
    with pytest.raises(FleetManagerError):
        clients.plan("cursor", NAME, SPEC)
    assert not clients.matches("cursor", NAME, SPEC)
    assert target.read_text() == "{}"


@pytest.mark.parametrize("name", ["../../file", "bad\nname", "a.b", "a[b]", "", "a;ls", 1])
def test_names_cannot_change_file_or_table(name):
    with pytest.raises(FleetManagerError):
        clients.plan("other", name, SPEC)


@pytest.mark.parametrize(
    "spec",
    [
        {**SPEC, "args": "bad"},
        {**SPEC, "command": "relative"},
        {**SPEC, "env": {"name]": "injection"}},
        {**SPEC, "extra": "x"},
    ],
)
def test_malformed_specs_rejected(spec):
    with pytest.raises(FleetManagerError):
        clients.plan("codex", NAME, spec)


def test_unsafe_codex_home_rejected(home, monkeypatch):
    for value in ["relative", str(home / "../escape")]:
        monkeypatch.setenv("CODEX_HOME", value)
        with pytest.raises(FleetManagerError):
            clients.plan("codex", NAME, SPEC)


def test_stale_apply_and_rollback_preserve_newer_edits(home):
    change = clients.plan("claude-code", NAME, SPEC)
    other = clients.plan("claude-code", "another", NEW)
    change.apply()
    with pytest.raises(FleetManagerError, match="changed"):
        other.apply()
    assert clients.matches("claude-code", NAME, SPEC)
    manual = json.dumps({"manual": PRIVATE})
    change.path.write_text(manual)
    with pytest.raises(FleetManagerError, match="changed"):
        change.rollback()
    assert change.path.read_text() == manual


def test_failure_before_atomic_replace_keeps_existing_bytes_and_no_artifacts(home, monkeypatch):
    path = home / ".claude.json"
    path.write_text("{}")
    change = clients.plan("claude-code", NAME, SPEC)

    def fail(*args):
        raise OSError(PRIVATE)

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(FleetManagerError) as error:
        change.apply()
    assert PRIVATE not in str(error.value)
    assert list(home.iterdir()) == [path]
    assert path.read_text() == "{}"


def test_codex_uninstall_keeps_appended_preferences_separate(home):
    directory = home / ".codex"
    directory.mkdir()
    path = directory / "config.toml"
    path.write_text('model = "existing"')
    clients.plan("codex", NAME, SPEC).apply()
    with path.open("a") as stream:
        stream.write("[project]\nvalue = 'after'\n")
    clients.plan("codex", NAME, None, previous=SPEC).apply()
    assert tomllib.loads(path.read_text()) == {"model": "existing", "project": {"value": "after"}}


def test_symlink_changed_after_review_cannot_redirect_write(home):
    change = clients.plan("cursor", NAME, SPEC)
    victim = home / "other"
    victim.mkdir()
    change.path.parent.symlink_to(victim, target_is_directory=True)
    with pytest.raises(FleetManagerError):
        change.apply()
    assert not list(victim.iterdir())


def test_pending_edit_preserves_manual_deletion_and_requires_new_review(home):
    clients.plan("claude-code", NAME, SPEC).apply()
    path = home / ".claude.json"
    path.write_text("{}")
    with pytest.raises(FleetManagerError, match="changed"):
        clients.plan("claude-code", NAME, NEW, previous=SPEC)
    assert clients.matches("claude-code", NAME, None)
    clients.plan("claude-code", NAME, NEW).apply()
    assert clients.matches("claude-code", NAME, NEW)

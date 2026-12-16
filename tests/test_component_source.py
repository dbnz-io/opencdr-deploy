import os
import subprocess
from types import SimpleNamespace

import pytest

from opencdr_deploy import component_source, local_release
from opencdr_deploy.fleet_api import FleetManagerError

TARGET = {
    "profile": "sandbox",
    "account_id": "123456789012",
    "region": "us-east-1",
    "stage": "test",
}


@pytest.fixture
def public_source(monkeypatch):
    commit = component_source.source_pin("fleet")
    snapshot = {
        "commit": commit,
        "dirty": False,
        "snapshot_sha256": component_source._PINS["fleet"][1],
    }
    calls = []
    builds = []
    fixture = SimpleNamespace(
        commit=commit, fetched=commit, snapshot=snapshot, calls=calls, builds=builds
    )

    def run(command, *, cwd, env, **kwargs):
        assert cwd.is_dir()
        assert kwargs["check"] and kwargs["timeout"] > 0
        assert kwargs["stdin"] == subprocess.DEVNULL
        assert env["GIT_CONFIG_NOSYSTEM"] == "1"
        assert env["GIT_CONFIG_GLOBAL"] == os.devnull
        assert env["GIT_TERMINAL_PROMPT"] == "0"
        assert env["GIT_ALLOW_PROTOCOL"] == "https"
        assert "GIT_CONFIG_COUNT" not in env and "AWS_PROFILE" not in env
        assert f"core.hooksPath={os.devnull}" in command
        assert "http.followRedirects=false" in command
        assert "http.sslVerify=true" in command
        calls.append((cwd, command))
        return SimpleNamespace(stdout=(fixture.fetched + "\n").encode())

    def inspect(part, root):
        assert part == "fleet" and root == calls[0][0]
        return snapshot

    def package(part, root, **kwargs):
        builds.append((part, root, kwargs))
        return "package", "b" * 64, "0.2.0-local.test"

    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("AWS_PROFILE", "unrelated")
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(local_release, "inspect_repository", inspect)
    monkeypatch.setattr(local_release, "build_local_release", package)
    return fixture


def test_exact_public_revision_and_snapshot_rechecked_by_builder(public_source):
    data = public_source
    assert component_source.build("fleet", TARGET) == ("package", "b" * 64, "0.2.0-local.test")
    init, fetch, verify, checkout = [args for _, args in data.calls]
    assert "--template=" in init
    assert fetch[-6:] == [
        "fetch",
        "--depth=1",
        "--no-tags",
        "--no-recurse-submodules",
        "https://github.com/opencdr-io/opencdr-fleet-manager.git",
        data.commit,
    ]
    assert verify[-3:] == ["rev-parse", "--verify", "FETCH_HEAD^{commit}"]
    assert checkout[-5:] == ["checkout", "--quiet", "--detach", data.commit, "--"]
    root = data.calls[0][0]
    assert data.builds == [
        ("fleet", root, {**TARGET, "expected_snapshot_sha256": data.snapshot["snapshot_sha256"]})
    ]
    assert not root.exists()


@pytest.mark.parametrize("part", ["core", "another-repo"])
def test_unpinned_source_never_fetched(public_source, part):
    assert component_source.source_pin(part) is None
    with pytest.raises(FleetManagerError, match="No compatible public source"):
        component_source.build(part, TARGET)
    assert not public_source.calls and not public_source.builds


def test_wrong_commit_rejected_before_checkout(public_source):
    public_source.fetched = "0" * 40
    with pytest.raises(FleetManagerError, match="commit does not match"):
        component_source.build("fleet", TARGET)
    assert all("checkout" not in command for _, command in public_source.calls)
    assert not public_source.builds and not public_source.calls[0][0].exists()


@pytest.mark.parametrize(
    ("key", "value"), [("dirty", True), ("commit", "0" * 40), ("snapshot_sha256", "0" * 64)]
)
def test_unreviewed_snapshot_never_executes(public_source, key, value):
    public_source.snapshot[key] = value
    with pytest.raises(FleetManagerError, match="files do not match"):
        component_source.build("fleet", TARGET)
    assert not public_source.builds and not public_source.calls[0][0].exists()


def test_git_failure_does_not_expose_subprocess_details(public_source, monkeypatch):
    def fail(*args, **kwargs):
        raise subprocess.TimeoutExpired("private command details", 120)

    monkeypatch.setattr(subprocess, "run", fail)
    with pytest.raises(FleetManagerError, match="Check Git") as error:
        component_source.build("fleet", TARGET)
    assert "private command details" not in str(error.value)
    assert not public_source.builds

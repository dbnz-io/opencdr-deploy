"""Single-run approval must never transfer to another AWS operation."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import test_fleet_control_plane as fixtures

from opencdr_deploy import fleet_control_plane as link
from opencdr_deploy import guided_install as guide
from opencdr_deploy import guided_wizard as wizard

installed = fixtures.installed
legacy = fixtures.legacy
pinned_release = fixtures.pinned_release
setup = fixtures.setup


@pytest.fixture
def run(monkeypatch):
    monkeypatch.setattr(wizard, "terminal", lambda: None)
    monkeypatch.setenv("OCDR_SIMPLE_TERMINAL", "1")
    monkeypatch.setattr(wizard, "_refresh_sso", lambda *_: False)
    monkeypatch.setattr(wizard, "choose", lambda *_args, **_kw: "Do this later")
    monkeypatch.setattr(wizard, "confirm", Mock(wraps=wizard.confirm))

    def connect(ctx):
        # Approve the proposal. Pause if a fresh decision is required.
        replies = iter([ctx.workspace["platform_connection_file"], "3", "1"])
        monkeypatch.setattr("builtins.input", lambda _: next(replies))
        result = link.connect({"plan": str(ctx.args.plan), "plan_sha256": ctx.args.plan_sha256})
        assert result["control_plane"] == "setup-paused"
        ctx.cfn.execute_change_set.assert_not_called()
        assert not link._path(ctx.args, "apply-started").exists()

    return connect


@pytest.fixture(params=["setup", "legacy"])
def fleet(request):
    return request.getfixturevalue(request.param)


def test_different_ack_for_same_workspace_cannot_inherit_approval(fleet, run, monkeypatch):
    ctx = fleet

    def replace_change_set(_):
        path = link._path(ctx.args, "prepared")
        ack = guide.read_json(path, private=True)
        arn = ack["change_set_arn"] + "-other"
        path.write_bytes(guide.encode({**ack, "change_set_arn": arn}))
        ctx.change.update(ChangeSetId=arn, Status="CREATE_COMPLETE", ExecutionStatus="AVAILABLE")

    monkeypatch.setattr(link.time, "sleep", replace_change_set)
    run(ctx)
    assert link._read(ctx.args, "review")["change_set_arn"].endswith("-other")
    wizard.confirm.assert_called_once()
    ctx.cfn.create_change_set.assert_called_once()


def test_fleet_changed_while_deciding_never_prepares(fleet, run):
    def drift(*_args, **_kw):
        fleet.stack["LastUpdatedTime"] = "changed"

    wizard.confirm.side_effect = drift
    run(fleet)
    wizard.confirm.assert_called_once()
    fleet.cfn.create_change_set.assert_not_called()
    assert not link._path(fleet.args, "attempt").exists()


@pytest.mark.parametrize("interruption", ["timeout", "refresh"])
def test_long_wait_or_sign_in_needs_fresh_approval(fleet, run, monkeypatch, interruption):
    clock = SimpleNamespace(monotonic=lambda: 0)

    def wait(_):
        fleet.change.update(Status="CREATE_COMPLETE", ExecutionStatus="AVAILABLE")
        if interruption == "refresh":
            raise OSError("session expired")
        clock.monotonic = lambda: link.POLL_LIMIT * link.POLL_SECONDS

    clock.sleep = wait
    monkeypatch.setattr(link, "time", clock)
    monkeypatch.setattr(wizard, "_refresh_sso", lambda *_: True)
    run(fleet)
    assert wizard.confirm.call_count == 2
    fleet.cfn.create_change_set.assert_called_once()


def test_rediscovered_companion_ack_needs_fresh_approval(legacy, run, monkeypatch):
    create = legacy.cfn.create_change_set.side_effect

    def lose_ack(**request):
        create(**request)
        legacy.change.update(Status="CREATE_COMPLETE", ExecutionStatus="AVAILABLE")
        raise TimeoutError

    legacy.cfn.create_change_set.side_effect = lose_ack
    monkeypatch.setattr(wizard, "choose", lambda *_args, **_kw: "Check status")
    run(legacy)
    assert wizard.confirm.call_count == 2
    legacy.cfn.create_change_set.assert_called_once()
    assert link._read(legacy.args, "prepared")["change_set_arn"] == legacy.change["ChangeSetId"]

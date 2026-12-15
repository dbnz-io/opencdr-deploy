"""End-to-end CLI checks against private local fixture receipts only."""

import sys
from unittest.mock import Mock

import pytest
from test_installation_inventory import write
from test_rollout_inventory import FAILED, KEPT
from test_rollout_inventory import rollout as rollout

from opencdr_deploy import cli
from opencdr_deploy import installation_commands as commands
from opencdr_deploy import installation_inventory as inventory
from opencdr_deploy import partial_core as core
from opencdr_deploy import partial_core_retry as retry
from opencdr_deploy.stackset_recovery import path


@pytest.fixture
def invoke(rollout, tmp_path, monkeypatch, capsys):
    registry = tmp_path / "registry.json"
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setattr("builtins.input", Mock(side_effect=AssertionError("Unexpected prompt")))

    def call(*args, tty=False, expected=0):
        monkeypatch.setattr(sys.stdout, "isatty", lambda: tty)
        monkeypatch.setattr(sys.stdin, "isatty", lambda: tty)
        code = cli.main(["--registry", str(registry), *args])
        out, err = capsys.readouterr()
        assert code == expected, (out, err)
        return " ".join((out + err).split())

    return call


def archive_members(tmp_path):
    registry = tmp_path / "registry.json"
    keys = [commands._key(r) for r in inventory.inventory(registry) if r.source == "stackset"]
    assert len(keys) == 3
    write(
        registry, {"version": 1, "deployments": {}, "fleet_managers": {}, commands.ARCHIVED: keys}
    )


def test_cleared_members_are_history_even_if_original_attempt_is_visible(invoke, rollout):
    default = invoke("list", "core")
    assert KEPT in default and "Stack kept" in default
    assert all(account not in default for account in FAILED)
    assert "ocdr list core -a" in default
    assert "Unfinished" not in default and "ocdr remove" not in default
    assert "Cleared" not in invoke("list", "fleet", "-a")
    assert rollout.row.name not in invoke("list", "fleet", "--all")


def test_archived_members_after_reset_survive_only_in_history(invoke, rollout, tmp_path):
    archive_members(tmp_path)
    before = {p: p.read_bytes() for p in tmp_path.iterdir()}
    default = invoke("list")
    assert "rollout history" in default and "ocdr list -a" in default
    assert rollout.row.name not in default and KEPT not in default
    history = invoke("list", "-a")
    assert history == invoke("list", "--all") == invoke("list", "all")
    assert history.count(rollout.row.name) == 3
    assert "Unfinished" not in history and "ocdr remove" not in history
    assert history.count("Cleared") == 2 and history.count("Stack kept") == 1
    for account in (*FAILED, KEPT):
        expected = "Stack kept" if account == KEPT else "Cleared"
        assert (
            f"{account} {rollout.row.region} member prod {expected} {rollout.row.name}" in history
        )
    assert "No local Core records" in invoke("remove", "core", tty=True)
    assert {p: p.read_bytes() for p in tmp_path.iterdir()} == before


@pytest.mark.parametrize("flags", [[], ["--aws"]])
def test_named_previous_cleanup_directs_to_reinstall_without_another_removal(
    invoke, rollout, flags, monkeypatch
):
    run = Mock(side_effect=AssertionError("Unexpected repeat removal"))
    monkeypatch.setattr(core, "run", run)
    result = invoke("remove", "core", "--name", rollout.row.name, *flags, tty=True)
    assert "Failed accounts cleared" in result
    assert f"ocdr install core --resume-rollout {rollout.row.name}" in result
    run.assert_not_called()


def test_damaged_receipt_keeps_an_archived_rollout_discoverable(invoke, rollout, tmp_path):
    archive_members(tmp_path)
    path(rollout.base, "reset-done").write_text('{"review_sha256": "wrong"}')
    out = invoke("list", "core")
    assert "Needs review" in out and out.count(rollout.row.name) == 1
    assert "Cleared" not in out and all(account not in out for account in (*FAILED, KEPT))
    assert invoke("list", "core", "-a").count("Needs review") == 3


def test_new_reinstall_claim_invalidates_cleared_status(invoke, rollout, tmp_path):
    archive_members(tmp_path)
    write(retry._file(rollout.journal, "submit"), {})
    out = invoke("list", "core")
    assert "Check reinstall" in out and rollout.row.name in out
    assert "Cleared" not in invoke("list", "-a")
    assert "No local Core records" in invoke("remove", "core", tty=True)


@pytest.mark.parametrize("flags", [[], ["--aws"]])
def test_rollout_dry_run_is_read_only_and_needs_no_scope_flag(invoke, rollout, flags, monkeypatch):
    def check(row, recheck, *, dry_run):
        assert row == rollout.row and dry_run
        recheck()
        return 0

    run = Mock(side_effect=check)
    monkeypatch.setattr(core, "run", run)
    invoke("remove", "core", "--name", rollout.row.name, *flags, "--dry-run")
    run.assert_called_once()
    assert "Use a terminal" in invoke(
        "remove", "core", "--name", rollout.row.name, *flags, expected=1
    )
    run.assert_called_once()


@pytest.mark.parametrize("duplicate", [False, True])
def test_name_prefix_or_duplicate_never_implies_aws_scope(
    invoke, rollout, tmp_path, monkeypatch, duplicate
):
    forbidden = Mock(side_effect=AssertionError("Unexpected AWS check"))
    monkeypatch.setattr(core, "run", forbidden)
    name = rollout.row.name if duplicate else "rollout-0123456789ab"
    write(
        tmp_path / "registry.json",
        {
            "version": 1,
            "deployments": {
                name: {
                    "region": rollout.row.region,
                    "stage": "prod",
                    "expected_account_id": KEPT,
                }
            },
            "fleet_managers": {},
        },
    )
    assert "Use a terminal" in invoke("remove", "core", "--name", name, "--dry-run", expected=1)
    forbidden.assert_not_called()

import json
import os
import stat

import pytest

from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.wizard_draft import Draft


def test_resume_after_interrupt_and_start_over(tmp_path):
    registry = tmp_path / "registry.json"
    plan = tmp_path / "plan.json"
    plan.write_text("original review")
    reviewed = {"plan": str(plan), "plan_sha256": "a" * 64}

    with pytest.raises(KeyboardInterrupt), Draft.open(registry) as draft:
        assert (draft.answers, draft.plan) == ({}, None)
        draft.remember("fleet profile", "security-admin")
        draft.remember("fleet stage", "test")
        draft.forget("fleet stage")
        draft.set_plan(plan, reviewed["plan_sha256"])
        raise KeyboardInterrupt

    path = tmp_path / "registry.json.install-draft.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / (path.name + ".lock")).stat().st_mode) == 0o600
    with Draft.open(registry) as draft:
        assert draft.answers == {"fleet profile": "security-admin"}
        assert draft.plan == reviewed
        draft.clear()
    assert plan.read_text() == "original review"

    with Draft.open(registry) as draft:
        assert (draft.answers, draft.plan) == ({}, None)
    assert not registry.exists()


def test_draft_lock_is_exclusive_and_per_registry(tmp_path):
    registry = tmp_path / "main.json"
    with Draft.open(registry) as draft:
        draft.remember("region", "us-east-2")
        with pytest.raises(FleetManagerError, match="Another installer"), Draft.open(registry):
            pytest.fail("A second wizard acquired the lock")
        with Draft.open(tmp_path / "other.json") as other:
            assert not other.answers
    with Draft.open(registry) as draft:
        assert draft.answers == {"region": "us-east-2"}


def test_refuses_malformed_or_foreign_draft(tmp_path):
    registry = tmp_path / "main.json"
    path = tmp_path / "main.json.install-draft.json"
    with Draft.open(registry) as draft:
        draft.remember("region", "us-east-2")
    data = json.loads(path.read_text())
    data["registry"] = str(tmp_path / "other.json")

    for raw, message in (
        ("invalid json", "Could not read"),
        (json.dumps(data), "Invalid installer draft for this registry"),
    ):
        path.write_text(raw)
        with pytest.raises(FleetManagerError, match=message), Draft.open(registry):
            pytest.fail("An invalid draft was opened")
        assert path.read_text() == raw


@pytest.mark.parametrize("suffix", ["", ".lock"])
def test_refuses_symlink_and_public_file(tmp_path, suffix):
    registry = tmp_path / "main.json"
    target = tmp_path / "original.txt"
    target.write_text("original")
    path = tmp_path / ("main.json.install-draft.json" + suffix)
    path.symlink_to(target)
    with pytest.raises(FleetManagerError, match="Could not open"), Draft.open(registry):
        pytest.fail("A symlink was opened")
    assert target.read_text() == "original"
    assert path.is_symlink()

    path.unlink()
    path.write_text("original")
    path.chmod(0o644)
    with pytest.raises(FleetManagerError, match="owner-only"), Draft.open(registry):
        pytest.fail("A public draft or lock was opened")
    assert path.read_text() == "original"


def test_failed_atomic_replace_preserves_last_checkpoint(tmp_path, monkeypatch):
    registry = tmp_path / "main.json"

    def disk_error(*_, **__):
        raise OSError("test replacement failure")

    with Draft.open(registry) as draft:
        draft.remember("region", "us-east-2")
        monkeypatch.setattr(os, "replace", disk_error)
        with pytest.raises(FleetManagerError, match="Could not save"):
            draft.remember("region", "us-east-1")
        assert draft.answers == {"region": "us-east-2"}
        assert not list(tmp_path.glob(".opencdr-install-draft-*"))
    with Draft.open(registry) as draft:
        assert draft.answers == {"region": "us-east-2"}

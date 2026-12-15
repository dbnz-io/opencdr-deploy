"""List recorded failed-member cleanup without an AWS session or state changes."""

from dataclasses import replace
from types import SimpleNamespace

import pytest
from test_guided_adoption import UUID
from test_guided_install import (
    FLEET_ACCOUNT,
    MEMBER_ACCOUNT,
    REGION,
    disallow_session,
    organization,
)
from test_installation_inventory import write
from test_partial_core import _inspected, _rows

from opencdr_deploy import guided_install as guide
from opencdr_deploy import partial_core as core
from opencdr_deploy import partial_core_retry as retry
from opencdr_deploy import partial_core_stackset as detach
from opencdr_deploy import regional_install
from opencdr_deploy import stackset_deploy as deploy
from opencdr_deploy.rollout_inventory import Rollout, describe
from opencdr_deploy.stackset_recovery import REVIEW, path

FAILED = (MEMBER_ACCOUNT, "444444444444")
KEPT = "555555555555"


@pytest.fixture
def rollout(tmp_path, monkeypatch):
    for module, name in (
        (guide.boto3, "Session"),
        (guide, "own_session"),
        (deploy, "open_session"),
        (deploy, "client_session"),
    ):
        monkeypatch.setattr(module, name, disallow_session)

    config = organization(tmp_path)
    config["core"].update(stage="prod", release_sha256=core.restore.RELEASE)
    accounts = [*FAILED, KEPT]
    config["organization"]["target_account_ids"] = accounts
    parent = tmp_path / "core.plan.json"
    plan = regional_install.write_plan(
        parent,
        topology="regional",
        requested=[REGION],
        cohorts=[
            {"region": REGION, "config": config, "members": dict.fromkeys(accounts, "member")}
        ],
        forwarding=[],
        excluded=[],
    )
    child = guide.companion(parent, "region", REGION + ".json")
    pin = write(child, {"schema": guide.PLAN_SCHEMA, "config": config})
    write(child.with_suffix(".receipt.json"), {"parent_sha256": plan["plan_sha256"], "sha256": pin})
    roles = {key: f"arn:aws:iam::{FLEET_ACCOUNT}:role/{key}" for key in guide.FLEET_READ_ROLES}
    scope = deploy.scope_from(guide.scope_arguments(config, roles.values()))
    native = {
        "schema": deploy.SCHEMA,
        "operation": "create",
        "scope": scope,
        "created_at": "2025-01-01T00:00:00Z",
        "artifact": {"manifest_sha256": core.restore.RELEASE, "template_sha256": "a" * 64},
        "organizational_parents": dict.fromkeys(accounts, scope["organizational_unit_id"][0]),
        "baseline": None,
        "plan_id": "b" * 32,
    }
    native_pin = write(guide.companion(child, "core", "stackset.json"), native)
    original = write(
        guide.companion(child, "core", "review.json"),
        {
            "schema": guide.REVIEW_SCHEMA,
            "target": guide.part_scope(config["core"]),
            "part": "core",
            "plan_sha256": pin,
            "release_sha256": core.restore.RELEASE,
            "kind": "stackset",
            "native_plan_sha256": native_pin,
            "fleet_core_read_roles": roles,
        },
    )
    write(
        guide.companion(child, "core", "apply-started.json"),
        {"kind": "stackset", "review_sha256": original},
    )
    storage = {a: _rows(a) for a in FAILED}
    arn = deploy.set_arn_prefix(scope) + scope["stack_set_name"] + ":" + UUID
    review = {
        "schema": REVIEW,
        "plan_sha256": pin,
        "native_plan_sha256": native_pin,
        "original_review_sha256": original,
        "original_operation_id": native["plan_id"],
        "original_stacks": {
            a: f"arn:aws:cloudformation:{REGION}:{a}:stack/StackSet-test/{UUID}" for a in accounts
        },
        "stack_set_arn": arn,
        "failed": list(FAILED),
        "storage": storage,
        "rollback_stacks": list(FAILED),
        "execution_roles": dict.fromkeys(FAILED, "R" * 20),
        "role_name": "stacksets-exec-" + "c" * 32,
        "readers": {},
        "temporary_reader": None,
        "zip_access": None,
        "expires": "2025-01-02T00:00:00Z",
        "reset": {
            "schema": core.RESET,
            "items": {a: _inspected(None, rows=storage[a]) for a in FAILED},
        },
    }
    marker = {"review_sha256": write(path(child, "review"), review)}
    for key in ("approved", "reset-done"):
        write(path(child, key), marker)
    journal = path(child, "reset")
    submit, done = detach._records(SimpleNamespace(plan=native, arn=arn), review)
    write(detach._path(journal, "failed", "submit"), submit)
    write(detach._path(journal, "failed", "done"), done)
    [row] = core.candidates(tmp_path / "registry.json")
    return SimpleNamespace(
        row=row, base=child, journal=journal, native=native, review=review, arn=arn
    )


def test_only_original_failed_members_cleared_after_approval_has_expired(rollout, tmp_path):
    before = {f: (f.stat().st_mtime_ns, f.read_bytes()) for f in tmp_path.iterdir()}
    assert describe(rollout.row) == Rollout(FAILED, (KEPT,), "Cleared")
    assert describe(rollout.row) == Rollout(FAILED, (KEPT,), "Cleared")
    assert before == {f: (f.stat().st_mtime_ns, f.read_bytes()) for f in tmp_path.iterdir()}


@pytest.mark.parametrize(
    "key",
    [
        "approved",
        "reset-done",
        "review",
        "failed.submit",
        "failed.done",
        "apply-started",
        "stackset",
        "original-review",
        "parent",
        "child",
    ],
)
def test_missing_or_changed_receipt_cannot_clear_accounts(rollout, key):
    file = {
        "failed.submit": detach._path(rollout.journal, "failed", "submit"),
        "failed.done": detach._path(rollout.journal, "failed", "done"),
        "apply-started": guide.companion(rollout.base, "core", "apply-started.json"),
        "stackset": guide.companion(rollout.base, "core", "stackset.json"),
        "original-review": guide.companion(rollout.base, "core", "review.json"),
        "parent": rollout.row.parent_path,
        "child": rollout.base,
    }.get(key, path(rollout.base, key))
    data = guide.read_json(file)
    file.unlink()
    assert describe(rollout.row) == Rollout()
    write(file, data | {"review_sha256": "0" * 64})
    assert describe(rollout.row) == Rollout()


@pytest.mark.parametrize(
    "issue", ["permissions", "symlink", "malformed", "duplicate", "scope", "retry-receipt"]
)
def test_untrusted_or_conflicting_evidence_falls_back_to_review(rollout, issue):
    row = rollout.row
    file = path(rollout.base, "reset-done")
    if issue == "permissions":
        file.chmod(0o644)
    elif issue == "symlink":
        file.symlink_to(file.rename(file.with_suffix(".old")))
    elif issue == "malformed":
        file.write_bytes(b"{")
    elif issue == "duplicate":
        file.write_bytes(b'{"review_sha256":"other",' + file.read_bytes()[1:])
    elif issue == "scope":
        row = replace(row, region="us-west-1")
    else:
        write(guide.companion(row.path, "core", "stackset-receipt.json"), {})
    assert describe(row) == Rollout()


@pytest.mark.parametrize(
    "key", ["original_review_sha256", "native_plan_sha256", "original_operation_id", "failed"]
)
def test_new_approval_cannot_rebind_a_different_original(rollout, key):
    review = rollout.review
    review[key] = [KEPT] if key == "failed" else "d" * len(review[key])
    file = path(rollout.base, "review")
    file.write_bytes(guide.encode(review))
    marker = {"review_sha256": deploy.sha256(file.read_bytes())}
    for suffix in ("approved", "reset-done"):
        path(rollout.base, suffix).write_bytes(guide.encode(marker))
    assert describe(rollout.row) == Rollout()


@pytest.mark.parametrize("state", ["broken", "submitted", "orphan", "wrong-stack", "completed"])
def test_retry_supersedes_clearance_and_never_implies_live_health(rollout, state):
    review = rollout.review
    marker = retry._marker(rollout.native, rollout.arn, review)
    submit = retry._file(rollout.journal, "submit")
    if state == "broken":
        submit.symlink_to("missing")
    elif state != "orphan":
        write(submit, marker)
    if state not in ("broken", "submitted"):
        restored = {a: review["original_stacks"][a].replace("-test/", "-new/") for a in FAILED}
        if state == "wrong-stack":
            restored[FAILED[0]] = review["original_stacks"][FAILED[0]]
        write(retry._file(rollout.journal, "done"), marker | {"restored": restored})
    expected = "Resume setup" if state == "completed" else "Check reinstall"
    assert describe(rollout.row) == Rollout(status=expected)

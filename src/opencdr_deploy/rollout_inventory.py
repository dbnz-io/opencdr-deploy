"""Read-only recovery evidence for the incomplete regional plans in ocdr list."""

from __future__ import annotations

import os
from dataclasses import dataclass
from types import SimpleNamespace

from . import guided_install as guide
from . import installation_inventory as inventory
from . import partial_core as core
from . import partial_core_retry as retry
from . import partial_core_stackset as detach
from . import stackset_deploy as deploy
from .stackset_recovery import CHANGED, REVIEW, path


@dataclass(frozen=True)
class Rollout:
    cleared: tuple[str, ...] = ()
    preserved: tuple[str, ...] = ()
    status: str = "Needs review"


def _reset(row):
    base = row.path
    marker, _ = inventory._read(path(base, "reset-done"))
    pin = marker["review_sha256"]
    guide.require(
        guide.matches(guide.SHA, pin)
        and marker == {"review_sha256": pin}
        and inventory._read(path(base, "approved"))[0] == marker,
        CHANGED,
    )
    review, _ = inventory._read(path(base, "review"), pin)
    claim, _ = inventory._read(guide.companion(base, "core", "apply-started.json"))
    guide.require(
        row.source == "partial"
        and row.part == "core"
        and row.name == "rollout-" + row.plan_sha256[:12]
        and review["schema"] == REVIEW
        and review["plan_sha256"] == row.plan_sha256
        and "archive_reset" not in review
        and guide.matches(guide.SHA, review["original_review_sha256"])
        and claim == {"kind": "stackset", "review_sha256": review["original_review_sha256"]},
        CHANGED,
    )
    # Reopen the original private files before using the controller's plan and scope checks.
    inventory._read(guide.companion(base, "core", "review.json"), claim["review_sha256"])
    inventory._read(guide.companion(base, "core", "stackset.json"), review["native_plan_sha256"])
    child, config, native = core._source(row)
    plan = deploy.read_plan(native.plan, native.plan_sha256)
    scope = plan["scope"]
    failed = review["failed"]
    guide.require(
        review["native_plan_sha256"] == native.plan_sha256
        and review["original_operation_id"] == plan["plan_id"]
        and config["core"]["release_sha256"] == core.restore.RELEASE
        and row.region == scope["region"]
        and row.stage == scope["stage"]
        and sorted(child.approved_member_profiles) == scope["target_account_id"]
        and failed == sorted(review["storage"]) == sorted(review["execution_roles"])
        and review["readers"] == {}
        and review["temporary_reader"] is None,
        CHANGED,
    )
    # _bind only validates the reset and ZIP review and sets fields on this local object.
    # A historical receipt does not need a still-live authorization to delete resources.
    agent = SimpleNamespace(
        base=base, plan=plan, scope=scope, failed=failed, arn=review["stack_set_arn"]
    )
    journal = core._bind(agent, review)
    guide.require(agent.pin == pin, CHANGED)
    receipt = detach.verify_journal(agent, review, journal=journal)
    return agent, journal, receipt


def describe(row: inventory.Installation) -> Rollout:
    """Describe recorded operations only. This never establishes live stack health."""
    try:
        agent, journal, receipt = _reset(row)
        # Retirement and retained-storage recovery cannot coexist with this reset.
        incompatible = (
            "archive-review",
            "archive-approved",
            "archive-done",
            "access",
            "detach",
            "import",
        )
        if (
            any(os.path.lexists(path(row.path, key)) for key in incompatible)
            or detach.claimed(journal, "empty")
            or detach.completed(journal, "empty")
            or os.path.lexists(guide.companion(row.path, "core", "stackset-receipt.json"))
        ):
            return Rollout()
        if retry.completed(journal):
            try:
                result, _ = inventory._read(retry._file(journal, "done"))
                retry.verify_journal(
                    agent.plan,
                    agent.arn,
                    agent.review,
                    journal=journal,
                    restored=result["restored"],
                )
            except inventory._INVALID:
                return Rollout(status="Check reinstall")
            return Rollout(status="Resume setup")
        if retry.claimed(journal):
            # Even a broken submit marker precludes inferring these accounts remain clear.
            return Rollout(status="Check reinstall")
        return Rollout(
            cleared=tuple(receipt["detached"]),
            preserved=tuple(sorted(receipt["remaining_stacks"])),
            status="Cleared",
        )
    except (*inventory._INVALID, IndexError, OverflowError):
        return Rollout()

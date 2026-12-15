"""Retire an all-failed legacy CREATE after proving a cross-Region collision.

This path cannot purge, import or redeploy. A replacement needs a newly
reviewed regional template. Always retain the original deployment receipts.
"""

import os

from . import guided_install as guide
from . import guided_recovery as flow
from . import guided_wizard as wizard
from . import partial_core_archive as archive
from . import partial_core_stackset as detach
from . import stackset_deploy as deploy
from . import stackset_recovery as recovery
from .stackset_recovery import CHANGED, path, require

_SCHEMA = "opencdr.failed-core-empty/v1"


def retired(row):
    """Hide old local attempts only with a matching, completed retirement receipt."""
    base = row.path
    if not os.path.lexists(path(base, "archive-done")):
        return False
    try:
        marker = guide.read_json(path(base, "archive-done"), private=True)
        pin = marker["review_sha256"]
        if not guide.matches(guide.SHA, pin):
            return False
        review = guide.read_json(path(base, "archive-review"), pin, private=True)
        journal = path(base, "archive-journal")
        result = guide.read_json(detach._path(journal, "empty", "done"), private=True)
        return (
            review["schema"] == _SCHEMA
            and review["archive_reset"] is True
            and review["plan_sha256"] == row.plan_sha256
            and row.account_id in review["failed"]
            and result["stack_set_arn"] == review["stack_set_arn"]
            and result["review_sha256"] == pin
            and result["original_operation_id"] == review["original_operation_id"]
            and result["detach_operation_id"] == detach.operation_id(review)
            and result["empty_stack_set_removed"] is True
        )
    except (OSError, ValueError, KeyError, TypeError, guide.FleetManagerError):
        return False


def _review(agent, current, stacks):
    s3 = agent.admin.client("s3", config=deploy.CONFIG)
    for stack in stacks.values():
        deploy.require_unlocked(s3, agent.scope, stack)
    return {
        "schema": _SCHEMA,
        "archive_reset": True,
        "original_stacks": stacks,
        "original_operation_id": agent.plan["plan_id"],
        "failed": agent.failed,
        "stack_set_arn": agent.arn,
        "role_name": current["ExecutionRoleName"],
        "identities": agent.identities,
        "plan_sha256": agent.child.plan_sha256,
        "native_plan_sha256": agent.native.plan_sha256,
        "original_review_sha256": agent.claim["review_sha256"],
        "rollback_stacks": [],
        "absence": archive.inspect(agent, stacks),
    }


def _show(agent, review):
    wizard.heading(f"Archive name conflict · {agent.region} · prod")
    wizard.print_wrapped(
        "Every Core stack in this rollout was deleted. The archive bucket name in each "
        "account already belongs to another Region. No regional Core storage was found "
        "at the checked names."
    )
    for account in agent.failed:
        counts = review["absence"][account]
        unit = "bucket" if counts["absent_buckets"] == 1 else "buckets"
        wizard.print_wrapped(
            f"{account} · Stack deleted · Absent · {counts['absent_tables']} tables "
            f"and {counts['absent_buckets']} {unit}"
        )
    wizard.print_wrapped(f"Original operation · {agent.plan['plan_id']}")
    wizard.print_wrapped(f"StackSet · {agent.arn}")
    wizard.print_wrapped(
        "Remove only the failed instance records, then the verified empty StackSet. "
        "Keep all data, archives, dashboards, Fleet Manager, deployment buckets and "
        "other Regions. No tables or buckets will be deleted.",
        color="33",
    )


def run(child, config, native, recheck, dry_run):
    base = child.plan
    journal = path(base, "archive-journal")
    saved = path(base, "archive-review")
    approved = path(base, "archive-approved")
    done = path(base, "archive-done")
    prior = guide.read_json(saved, private=True) if os.path.lexists(saved) else None
    finishing = detach.claimed(journal, "empty")
    started = detach.claimed(journal)
    require(
        not os.path.lexists(path(base, "review"))
        and not os.path.lexists(done)
        and (not finishing or started)
        and (not started or (prior and os.path.lexists(approved))),
        CHANGED,
    )
    if finishing:
        # The original set can be gone or replaced. Only observe its immutable ID.
        observed = {
            "stack_set_arn": prior["stack_set_arn"],
            "operation_id": prior["original_operation_id"],
        }
    else:
        observed = flow.observe_for_removal(native, dry_run=dry_run)
    agent = flow.Recovery(
        child, config, child.approved_member_profiles, observed, archive_reset=True
    )
    if finishing:
        review = prior
    else:
        current = agent._live()
        stacks = (
            prior["original_stacks"]
            if started
            else recovery.baseline(agent.cfn, agent.plan, current, agent.failed)
        )
        wizard.print_wrapped("Checking deleted stacks and storage in every account…")
        review = _review(agent, current, stacks)
        require(prior is None or prior == review, CHANGED)
        _show(agent, review)

    pin = deploy.sha256(guide.encode(review))
    marker = {"review_sha256": pin}
    require(
        review["schema"] == _SCHEMA
        and review["archive_reset"] is True
        and review["plan_sha256"] == child.plan_sha256
        and review["native_plan_sha256"] == native.plan_sha256
        and review["original_review_sha256"] == agent.claim["review_sha256"]
        and review["failed"] == agent.failed
        and review["identities"] == agent.identities
        and (not os.path.lexists(approved) or guide.read_json(approved, private=True) == marker),
        CHANGED,
    )
    if dry_run:
        if started:
            wizard.print_wrapped(
                "A removal was requested. Use the same rollout to check its outcome."
            )
        wizard.print_wrapped("Read-only review. No AWS changes requested.")
        return 0

    def pinned():
        recheck()
        require(
            guide.read_json(saved, pin, private=True) == review
            and guide.read_json(approved, private=True) == marker
            and not os.path.lexists(done),
            CHANGED,
        )

    def check(phase):
        pinned()
        active = agent._live()
        require(
            phase in ("failed", "empty")
            and _review(agent, active, review["original_stacks"]) == review,
            CHANGED,
        )
        pinned()
        return True

    if not finishing:
        phrase = f"REMOVE EMPTY CORE {agent.region} prod"
        wizard.print_wrapped(phrase, color="1;36")
        if wizard.ask("Type the exact line to approve removal, or press Enter to cancel") != phrase:
            wizard.print_wrapped("Cancelled. No new changes requested.")
            return 0
        recheck()
        if prior is None:
            guide.private_write(saved, review)
        if not os.path.lexists(approved):
            guide.private_write(approved, marker)
        pinned()
        wizard.print_wrapped("Checking the original failed entries and removal operation…")
        detach.run(agent, review, check=check, journal=journal)
    pinned()
    wizard.print_wrapped("Verifying removal of the original empty StackSet…")
    detach.finish_empty(agent, review, check=check, journal=journal)
    pinned()
    guide.private_write(done, marker)
    wizard.print_wrapped(
        f"Empty StackSet removed. Run ocdr install core and start a new plan for {agent.region} "
        "to review Region-specific names. Keep the original plan as history.",
        color="32",
    )
    return 0

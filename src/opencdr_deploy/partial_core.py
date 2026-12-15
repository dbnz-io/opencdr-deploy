"""Reset only proven failed members of a pinned regional Core CREATE.

The successful members and deployment bucket survive. Removal and reinstall
have independent approvals and never share a claim with the storage import path.
"""

import os
from argparse import Namespace
from contextlib import nullcontext
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from botocore.exceptions import BotoCoreError, ClientError

from . import core_recovery_import as restore
from . import guided_install as guide
from . import guided_recovery as flow
from . import (
    guided_registration,
    installation_inventory,
    installation_uninstall,
    recovery_storage,
    regional_install,
)
from . import guided_runtime_access as access
from . import guided_wizard as wizard
from . import stackset_deploy as deploy
from . import stackset_recovery as recovery
from .fleet_api import FleetManagerError
from .stackset_read import StackSetReadError
from .stackset_recovery import CHANGED, path

require = guide.require
RESET = "opencdr.failed-core-reset/v1"
_READ_ERRORS = (KeyError, ValueError, TypeError, IndexError, AttributeError, OSError)
_KEEP = "Keep the original plan. Check the failed accounts with ocdr remove core."


def lock(base):
    return installation_uninstall._lock(base, SimpleNamespace(stack_id=str(base.absolute())))


def reset_pending(base):
    review = path(base, "review")
    return os.path.lexists(review) and "reset" in guide.read_json(review, private=True)


def _source(row, *, resume=False):
    parent, pin = guide.read_pinned_json(row.parent_path, private=True)
    regional_install.validate(parent, row.parent_path.parent)
    require(
        len(parent["cohorts"]) == 1
        and parent["topology"] == "regional"
        and parent["requested_regions"] == [parent["cohorts"][0]["region"]]
        and not parent["forwarding"]
        and not parent["excluded"],
        CHANGED,
    )
    child, config = regional_install.receipt_for(
        Namespace(plan=row.parent_path, plan_sha256=pin), parent, parent["cohorts"][0], create=False
    )
    require(
        child.plan == row.path
        and child.plan_sha256 == row.plan_sha256
        and config["mode"] == "organization"
        and config["core"]["stage"] == "prod"
        and config["organization"]["enrollment_mode"] == "review-first"
        and config["core"]["release_sha256"] in (restore.RELEASE, recovery.ARCHIVE_RELEASE)
        and (
            resume
            or not os.path.lexists(guide.companion(child.plan, "core", "stackset-receipt.json"))
        ),
        CHANGED,
    )
    claim = guide.read_json(guide.companion(child.plan, "core", "apply-started.json"), private=True)
    require(claim.get("kind") == "stackset", CHANGED)
    record = guide.read_review(child, "core", config, claim["review_sha256"])
    native = guide.native_args(child, config, record)
    if resume:
        require(
            not os.path.lexists(path(child.plan, "archive-done")),
            "The original StackSet was retired. Start a new regional installation.",
        )
        return {"plan": str(row.parent_path), "plan_sha256": pin}
    if os.path.lexists(path(child.plan, "review")):
        require(
            reset_pending(child.plan),
            "This deployment has a storage-reuse review. Resume it with ocdr install core.",
        )
    else:
        require(not os.path.lexists(path(child.plan, "approved")), CHANGED)
    return child, config, native


def resume(registry, reference):
    """Resume a specific parent without overwriting a newer wizard draft."""
    from . import regional_wizard
    from .wizard_draft import Draft

    wizard.terminal()
    require(
        guide.matches(r"rollout-[0-9a-f]{12}", reference),
        "Use a rollout reference from ocdr list core -a.",
    )
    with Draft.open(registry):
        found = {
            (r.parent_path, r.path, r.plan_sha256): r
            for r in installation_inventory.inventory(registry)
            if r.source == "stackset"
            and r.parent_path
            and r.plan_sha256
            and "rollout-" + r.plan_sha256[:12] == reference
        }
        require(len(found) == 1, "Choose one unambiguous rollout reference from ocdr list core -a.")
        row = next(iter(found.values()))
        try:
            parent = _source(row, resume=True)
        except _READ_ERRORS as error:
            raise FleetManagerError(
                "Check the original saved rollout and its private receipts."
            ) from error
        wizard.heading(f"Resume Core · {row.region} · {row.stage} · {reference}")
        result = regional_wizard._resume_saved_plan(registry, parent)
    return wizard._after_core(result, registry)


def candidates(registry):
    """List one read-only review per incomplete plan, even after local archival."""
    return candidates_from(installation_inventory.inventory(registry))


def candidates_from(members):
    found = {}
    for row in members:
        if (
            row.source != "stackset"
            or not row.parent_path
            or row.stack_id
            or row.status != installation_inventory._ATTEMPT
            or row.path in found
        ):
            continue
        try:
            _, cfg, _ = _source(row)
            if os.path.lexists(path(row.path, "archive-done")):
                continue
            found[row.path] = replace(
                row,
                name="rollout-" + row.plan_sha256[:12],
                account_id=None,
                profile=cfg["core"]["profile"],
                source="partial",
                status="Unfinished StackSet · check AWS to identify failed accounts",
            )
        except (FleetManagerError, RecursionError, OverflowError, *_READ_ERRORS):
            continue
    return list(found.values())


def _origin(agent, review, a):
    return agent.plan, review["role_name"], review["execution_roles"][a]


def _guard(agent, review):
    current = agent._live()
    require(
        review["schema"] == recovery.REVIEW
        and review["failed"] == agent.failed
        and review["plan_sha256"] == agent.child.plan_sha256
        and review["native_plan_sha256"] == agent.native.plan_sha256
        and review["original_review_sha256"] == agent.claim["review_sha256"]
        and review["original_operation_id"] == agent.plan["plan_id"]
        and review["stack_set_arn"] == agent.arn
        and review["identities"] == agent.identities
        and sorted(review["original_stacks"]) == agent.scope["target_account_id"]
        and sorted(review["storage"]) == agent.failed
        and review["role_name"] == current["ExecutionRoleName"]
        and review["execution_roles"] == agent._roles(review["role_name"])
        and review["artifacts"] == flow._artifacts(agent.admin, agent.plan, agent.sizes)
        and not review["readers"]
        and review["temporary_reader"] is None,
        CHANGED,
    )
    agent._healthy(review["original_stacks"])
    s3 = agent.admin.client("s3", config=deploy.CONFIG)
    for stack in review["original_stacks"].values():
        deploy.require_unlocked(s3, agent.scope, stack)
    if "fleet" in agent.config:
        agents = guided_registration.fleet_api(agent.child, agent.config).agents()
        require(agents.get("next_token") is None and isinstance(agents["items"], list), CHANGED)
        for item in agents["items"]:
            entry = item["agent"]
            require(
                not (
                    entry["account_id"] in agent.failed
                    and entry["region"] == agent.region
                    and entry["stage"] == agent.scope["stage"]
                ),
                "Review the existing Fleet registration before resetting this member.",
            )
    return current


def _scope(agent, review, a):
    return dict(account=a, region=agent.region, stack_id=review["original_stacks"][a])


def _check_rows(agent, review, a, *, rollback=False, only=None):
    rows = recovery_storage.inventory(
        agent.sessions[a],
        **_scope(agent, review, a),
        template=agent.template,
        stage=agent.scope["stage"],
        origin=_origin(agent, review, a),
        rollback=rollback,
        only=only,
    )
    expected = [r for r in review["storage"][a] if only is None or r["logical_id"] == only]
    require(rows == expected, CHANGED)
    recovery_storage.require_ownership(rows)
    return rows


def _snapshot(agent, review, *, recheck):
    from . import partial_core_data as data

    current = _guard(agent, review)
    require(
        recovery.baseline(agent.cfn, agent.plan, current, agent.failed)
        == review["original_stacks"],
        CHANGED,
    )
    result = {}
    for a in agent.failed:
        session = agent.sessions[a]
        rolled = a in review["rollback_stacks"]
        rows = _check_rows(agent, review, a, rollback=rolled) if recheck else review["storage"][a]
        recovery_storage.require_ownership(rows)
        require(
            len(rows) == 18
            and all(
                r["tags"] == "history" and r["name"] != agent.scope["artifact_bucket"] for r in rows
            ),
            CHANGED,
        )
        wizard.print_wrapped(f"{a} · Checking protection, activity and retained contents…")
        result[a] = data.inspect(session, **_scope(agent, review, a), rows=rows, rollback=rolled)
    return {"schema": RESET, "items": result}


def _summary(review):
    kept = sorted(set(review["original_stacks"]) - set(review["failed"]))
    wizard.print_wrapped("Leave running · " + ", ".join(kept), color="32")
    for a in review["failed"]:
        label = (
            "Rolled-back stack still present"
            if a in review["rollback_stacks"]
            else "Stack already deleted"
        )
        wizard.print_wrapped(f"{a} · {label} · Retained storage only", color="33")
    wizard.print_wrapped("Fleet Manager, the StackSet and the deployment bucket stay in place.")


def _approval(review):
    wizard.heading("Permanent removal · failed Core accounts only")
    _summary(review)
    for a, items in review["reset"]["items"].items():
        wizard.print_wrapped(f"{a} · {review['original_stacks'][a].split(':')[3]} · prod")
        for i in items:
            label = (
                f"{i['count']} rows"
                if i["type"] == recovery_storage._TABLE
                else f"{i['count']} objects or versions, {i['delete_markers']} markers, "
                f"{i['uploads']} uploads"
            )
            if i["deletion_protection"]:
                label += " · disable deletion protection"
            wizard.print_wrapped(f"{i['name']} · {label}", indent="    ")
    wizard.print_wrapped(
        "Stop all writers and consumers first. This permanently removes the failed StackSet "
        "entries, any listed rolled-back stacks, and all storage listed above. It disables "
        "table deletion protection where needed. You cannot undo this.",
        color="1;33",
    )
    phrase = "DELETE FAILED CORE " + " ".join(review["failed"])
    wizard.print_wrapped(phrase, color="1;36")
    return wizard.ask("Type the exact line to confirm, or press Enter to cancel") == phrase


def _bind(agent, review):
    agent.review = review
    agent.pin = deploy.sha256(guide.encode(review))
    agent.approval = Namespace(plan=agent.base, review_sha256=agent.pin)
    require(
        review["reset"]["schema"] == RESET and sorted(review["reset"]["items"]) == agent.failed,
        CHANGED,
    )
    for a in agent.failed:
        rows = review["storage"][a]
        items = review["reset"]["items"][a]
        require(
            len(rows) == len(items) == 18
            and all(
                {k: item[k] for k in row} == row
                and row["tags"] == "history"
                and row["name"] != agent.scope["artifact_bucket"]
                for row, item in zip(rows, items, strict=True)
            ),
            CHANGED,
        )
    access.recovery_validate(agent.plan, agent.failed, review["role_name"], review["zip_access"])
    return path(agent.base, "reset")


def _fresh(agent):
    agent._pinned()
    now = datetime.now(UTC)
    require(
        now < datetime.fromisoformat(agent.review["expires"]) <= now + timedelta(hours=24),
        "Removal approval expired. Keep the journal and review the remaining storage.",
    )


def _absent(agent, review):
    for a in agent.failed:
        rows = recovery_storage.inventory(
            agent.sessions[a],
            **_scope(agent, review, a),
            template=agent.template,
            stage=agent.scope["stage"],
        )
        require(
            len(rows) == 18 and all(not r["exists"] for r in rows),
            "A retained resource is still present. Do not start a new deployment.",
        )


def _remove(agent, journal, recheck):
    from . import partial_core_data as data
    from . import partial_core_stackset as detach

    review = agent.review

    def before(phase):
        _fresh(agent)
        recheck()
        require(
            phase == "failed" and _snapshot(agent, review, recheck=True) == review["reset"], CHANGED
        )
        _fresh(agent)
        return True

    wizard.heading("Remove only failed StackSet entries")
    detach.run(agent, review, check=before, journal=journal)
    for a in agent.failed:
        wizard.heading(f"Remove verified retained storage · {a}")
        _guard(agent, review)
        detach.verify(agent, review, journal=journal)

        def fence(item, account=a):
            _fresh(agent)
            recheck()
            stack = review["original_stacks"][account]
            deploy.require_unlocked(
                agent.admin.client("s3", config=deploy.CONFIG), agent.scope, stack
            )
            _check_rows(agent, review, account, only=item["logical_id"])
            _fresh(agent)
            return True

        require(
            data.remove(
                agent.sessions[a],
                **_scope(agent, review, a),
                items=review["reset"]["items"][a],
                journal=path(agent.base, "reset-" + a),
                check=fence,
            ),
            _KEEP,
        )
    detach.verify(agent, review, journal=journal)
    _absent(agent, review)
    agent._pinned()
    guide.private_write(path(agent.base, "reset-done"), {"review_sha256": agent.pin})
    wizard.print_wrapped(
        "Failed accounts cleared. Run ocdr install core --resume-rollout "
        f"rollout-{agent.child.plan_sha256[:12]} "
        "to review ZIP access and reinstall only those accounts.",
        color="32",
    )


def _run(row, recheck, dry_run):
    child, config, native = _source(row)
    if config["core"]["release_sha256"] == recovery.ARCHIVE_RELEASE:
        from . import partial_core_empty

        with lock(child.plan) if not dry_run else nullcontext():
            recheck()
            return partial_core_empty.run(child, config, native, recheck, dry_run)
    current = flow.observe_for_removal(native, dry_run=dry_run)
    agent = flow.Recovery(child, config, child.approved_member_profiles, current)
    with lock(child.plan) if not dry_run else nullcontext():
        recheck()
        if reset_pending(child.plan):
            review = guide.read_json(path(child.plan, "review"), private=True)
            _bind(agent, review)
            _guard(agent, review)
            wizard.print_wrapped("Original removal review · historical inventory")
            _summary(review)
            if path(child.plan, "reset-done").exists():
                agent._pinned()
                require(
                    guide.read_json(path(child.plan, "reset-done"), private=True)
                    == {"review_sha256": agent.pin},
                    CHANGED,
                )
                wizard.print_wrapped(
                    "Removal recorded. Continue with ocdr install core --resume-rollout "
                    f"rollout-{child.plan_sha256[:12]}."
                )
                return 0
            if dry_run:
                wizard.print_wrapped("An existing reset review is pending. No changes requested.")
                return 0
        else:
            review = agent._review(reset=True)
            _summary(review)
            if dry_run:
                _guard(agent, review)
                wizard.print_wrapped(
                    "Ownership and deployment checks only. No content scan or AWS changes."
                )
                return 0
            if (
                wizard.choose(
                    "How should the failed accounts be handled?",
                    {
                        "keep": "Keep storage and exit · resume with ocdr install core",
                        "inspect": "Review permanent removal of failed Core data",
                    },
                )
                != "inspect"
            ):
                wizard.print_wrapped(
                    "To review reuse, run ocdr install core --resume-rollout "
                    f"rollout-{child.plan_sha256[:12]}."
                )
                return 0
            wizard.print_wrapped(
                "This review counts stored data and compares content hashes for nonempty tables. "
                "Rows and object keys stay out of review files. AWS read charges may apply."
            )
            if wizard.ask_yes_no("Inspect the listed storage? Type yes") != "yes":
                return 0
            review["reset"] = _snapshot(agent, review, recheck=False)
        if not _approval(review):
            wizard.print_wrapped("Cancelled. No new changes requested.")
            return 0
        recheck()
        journal = _bind(agent, review)
        for key, body in (("review", review), ("approved", {"review_sha256": agent.pin})):
            destination = path(agent.base, key)
            if not os.path.lexists(destination):
                guide.private_write(destination, body)
        _fresh(agent)
        _remove(agent, journal, recheck)
        return 0


def run(row, recheck, *, dry_run):
    wizard.heading("Check failed Core accounts · read-only")
    try:
        return _run(row, recheck, dry_run)
    except StackSetReadError as error:
        if not guide.matches(r"rollout-[0-9a-f]{12}", row.name):
            raise
        raise FleetManagerError(
            f"{error}\n  Check again without making AWS changes\n"
            f"    ocdr remove core --name {row.name} --dry-run"
        ) from None
    except (BotoCoreError, ClientError, *_READ_ERRORS) as error:
        raise FleetManagerError(_KEEP) from error


def reinstall(agent):
    """The install command alone can approve a fresh, failed-only CREATE."""
    from . import partial_core_retry as retry
    from . import partial_core_stackset as detach

    review = guide.read_json(path(agent.base, "review"), private=True)
    journal = _bind(agent, review)
    require(path(agent.base, "reset-done").is_file(), _KEEP)

    def checked():
        agent._pinned()
        require(
            guide.read_json(path(agent.base, "reset-done"), private=True)
            == {"review_sha256": agent.pin},
            CHANGED,
        )
        _guard(agent, review)

    def before():
        checked()
        detach.verify(agent, review, journal=journal)
        return True

    def launch():
        before()
        _absent(agent, review)
        s3 = agent.admin.client("s3", config=deploy.CONFIG)
        current = deploy.describe_set(agent.cfn, agent.scope)
        deploy.check_runtime_access(
            s3, agent.scope | {"target_account_id": agent.failed}, agent.plan["artifact"], current
        )
        return True

    if not retry.claimed(journal):
        before()
        _absent(agent, review)
        wizard.heading("Reinstall only the cleared Core accounts")
        wizard.print_wrapped(f"{agent.region} · prod · Core {agent.plan['artifact']['version']}")
        wizard.print_wrapped("New stacks · " + ", ".join(agent.failed))
        wizard.print_wrapped(
            "Keep unchanged · "
            + ", ".join(sorted(set(review["original_stacks"]) - set(agent.failed)))
        )
        wizard.print_wrapped(
            "Core ZIP · "
            + agent.scope["artifact_bucket"]
            + "/"
            + agent.plan["artifact"]["runtime_key"]
        )
        if review["zip_access"]:
            wizard.print_wrapped(
                "Update the deployment bucket policy to grant s3:GetObject "
                "on this ZIP to the failed accounts’ execution roles only."
            )
            wizard.print_wrapped(review["role_name"])
        wizard.print_wrapped("AWS resources can incur charges. This can start processing events.")
        wizard.confirm(
            path(agent.base, "review"),
            agent.pin,
            "Approve ZIP access and reinstall",
            show_review=False,
            native_path=agent.native.plan,
        )
        access.recovery_ensure(
            agent.approval,
            agent.plan,
            agent.native.profile,
            agent.failed,
            review["role_name"],
            review["zip_access"],
            before,
            admin_session=agent.admin,
        )
    else:
        checked()
        wizard.print_wrapped("Checking the original reinstall operation. No repeat submission.")
    restored = retry.retry(agent, review, check=launch, journal=journal)
    checked()
    proof = recovery.receipt(agent.plan, review, agent.pin, restored, {})
    receipt = guide.companion(agent.base, "core", "stackset-receipt.json")
    recovery.verify(
        receipt, proof, agent.native.plan, agent.native.plan_sha256, agent.plan, agent.admin
    )
    guide.private_write(receipt, proof)
    wizard.print_wrapped("All Core stacks verified. Continuing detection setup.", color="32")

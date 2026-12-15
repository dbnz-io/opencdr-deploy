"""Single-installation selection for local inventory and reviewed uninstalls."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

from . import cli, retained_fleet, sso_access
from . import guided_install as guide
from . import guided_wizard as wizard
from . import installation_inventory as inventory
from .wizard_draft import Draft

ARCHIVED = "archived_installations"


def configure(commands):
    listing = commands.add_parser(
        "list", help="list local Fleet and Core records without AWS calls"
    )
    listing.add_argument("kind", choices=("fleet", "core", "all"), nargs="?", default="all")
    remove = commands.add_parser(
        "remove", help="remove one record locally or review an AWS uninstall"
    )
    remove.add_argument("kind", choices=("fleet", "core"))
    remove.add_argument("--name", help="exact name or reference shown by ocdr list")
    scope = remove.add_mutually_exclusive_group()
    scope.add_argument("--local", action="store_true", help="only remove the selected local record")
    scope.add_argument(
        "--aws", action="store_true", help="review one AWS uninstall before approval"
    )
    remove.add_argument(
        "--delete-data",
        action="store_true",
        help="with --aws for Fleet, review permanent deletion of Fleet tables and data buckets",
    )
    remove.add_argument(
        "--dry-run",
        action="store_true",
        help="inspect without writes (choose --local or --aws and --name outside a terminal)",
    )


def _key(row):
    # The installer can discover historical receipts even after its draft is cleared.
    identity = [row.part, row.account_id, row.region, row.stage, row.plan_sha256, str(row.path)]
    return hashlib.sha256(guide.encode(identity)).hexdigest()


def _visible(path, data):
    archived = data.get(ARCHIVED, [])
    guide.require(
        isinstance(archived, list) and all(guide.matches(guide.SHA, key) for key in archived),
        "The local installation archive index is invalid.",
    )
    hidden = set(archived)

    def include(row):
        if row.source == "stackset" and row.status == inventory._ATTEMPT:
            from . import partial_core_empty

            if partial_core_empty.retired(row):
                return False
        return row.source == "registry" or _key(row) not in hidden

    return inventory.inventory(path, include=include) + retained_fleet.records(path)


def _summary(row):
    if row.source == "partial":
        return f"Check failed Core accounts · {row.region} · {row.stage} · {row.name}"
    if row.source == "stackset" and row.status == inventory._ATTEMPT and not row.stack_id:
        return f"Local record only · {row.account_id} · {row.region} · {row.stage} · {row.name}"
    label = "Fleet data only" if row.source == "retained" else row.part.title()
    return (
        f"{label} · {row.account_id or 'account unknown'} · {row.region} · "
        f"{sso_access.display_profile(row.profile) or 'profile unknown'} · {row.stage} · {row.name}"
    )


def _select(records, name):
    if name:
        matches = [r for r in records if r.name == name]
        guide.require(len(matches) == 1, "Choose one unambiguous name or reference from ocdr list.")
        return matches[0]
    # Selection is distinct from approval, even when only one row exists.
    choices = {str(i): _summary(row) for i, row in enumerate(records, 1)}
    choice = wizard.choose("Select one installation", {**choices, "cancel": "Cancel"})
    return None if choice == "cancel" else records[int(choice) - 1]


def _remove_local(path, data, row):
    if row.source == "registry":
        collection = "fleet_managers" if row.part == "fleet" else "deployments"
        del data[collection][row.name]
        cli.save_registry(path, data)
        return
    # Never unlink plans, private handoffs, evidence or receipts. Keep a shared
    # regional draft usable for the remaining members.
    data.setdefault(ARCHIVED, []).append(_key(row))
    is_fleet = row.part == "fleet"
    with Draft.open(path, fleet=is_fleet) as draft:
        cli.save_registry(path, data)
        if (
            draft.plan
            and row.source == "guided"
            and row.parent_path is None
            and (
                Path(draft.plan["plan"]) == row.path
                and draft.plan["plan_sha256"] == row.plan_sha256
            )
        ):
            draft.clear()
    wizard.print_wrapped("Kept the original plans, receipts and private files for recovery.")


def _removal_mode(args, path, row):
    if row.source == "retained":
        guide.require(not args.local, "Keep this receipt to manage the retained data safely.")
        if args.aws:
            guide.require(
                args.delete_data,
                "Only data remains. Use --aws --delete-data --dry-run to review it.",
            )
            return "purge"
        return wizard.choose(
            "The Fleet stack was removed. What should happen to its data?",
            {
                "cancel": "Keep data and exit",
                "purge": "Permanently delete retained Fleet tables and data buckets",
            },
        )
    if args.local:
        return "local"

    from . import installation_uninstall as uninstall

    blocked = uninstall.aws_review_blocker(path, row)
    if args.aws:
        guide.require(not blocked, blocked)
        if args.delete_data:
            guide.require(
                not uninstall.pending(path, row),
                "Check the original --aws removal first, then select the retained data.",
            )
            return "purge"
        return "aws"

    choices = {}
    if uninstall.pending(path, row):
        guide.require(
            not blocked,
            "An AWS removal is unresolved. Reopen the original installation record to check it.",
        )
        choices["aws"] = "Review the existing AWS removal"
    else:
        choices["local"] = "Remove local record only · AWS resources stay unchanged"
        if blocked:
            wizard.print_wrapped(f"Local removal only. {blocked}", color="33")
        elif row.part == "fleet":
            choices["aws"] = "Review an uninstall from AWS · keep Fleet tables and data buckets"
            choices["purge"] = "Uninstall Fleet and permanently delete its tables and data buckets"
        else:
            choices["aws"] = "Review an uninstall from AWS"
    choices["cancel"] = "Cancel"
    return wizard.choose("What should be removed?", choices)


def run(args, path):
    guide.require(not args.deployment, "Use the name or reference from ocdr list.")
    guide.require(
        not Path(args.registry).expanduser().is_symlink(),
        "Use a regular registry file for installation management.",
    )
    if path.exists():
        inventory._read(path, registry=True)
    data = cli.load_registry(path)
    records = [row for row in _visible(path, data) if args.kind == "all" or row.part == args.kind]
    if args.command == "list":
        inventory.print_list(records)
        if args.kind in {"core", "all"}:
            from . import partial_core

            for attempt in partial_core.candidates(path):
                wizard.print_wrapped(
                    f"Unfinished rollout · {attempt.region} · {attempt.stage} · {attempt.name}",
                    color="1;36",
                )
                wizard.print_wrapped(
                    f"ocdr remove core --name {attempt.name} --aws --dry-run", indent="    "
                )
                wizard.print_wrapped(
                    f"ocdr install core --resume-rollout {attempt.name}", indent="    "
                )
        return 0
    guide.require(
        not args.delete_data or (args.aws and args.kind == "fleet"),
        "Use --delete-data only with ocdr remove fleet --aws.",
    )
    if args.kind == "core" and not args.local:
        from . import partial_core

        # Archiving local entries cannot establish deletion in AWS. Offer
        # an explicit read-only rollout check without reviving those entries.
        records = partial_core.candidates(path) + records
    if not records:
        print(f"No local {args.kind.title()} records found. Nothing changed.")
        return 1 if args.name else 0
    if not (args.name and args.dry_run and (args.local or args.aws)):
        guide.require(
            sys.stdin.isatty() and sys.stdout.isatty(),
            "Use a terminal to select and confirm one removal. For a read-only review, "
            "supply --name with --dry-run and either --local or --aws.",
        )
    try:
        wizard.heading(f"Remove {args.kind.title()}")
        row = _select(records, args.name)
        if row is None:
            return 0
        wizard.print_wrapped(_summary(row), color="1;36")
        wizard.print_wrapped(f"Local evidence · {row.status}")
        if row.source == "partial":

            def verify_plan():
                guide.require(
                    cli.load_registry(path) == data
                    and partial_core._source(row)[0].plan_sha256 == row.plan_sha256,
                    "The original rollout changed. Review it again.",
                )

            return partial_core.run(row, verify_plan, dry_run=args.dry_run)
        mode = _removal_mode(args, path, row)
        if mode == "cancel":
            return 0

        def recheck():
            guide.require(
                cli.load_registry(path) == data and _visible(path, data).count(row) == 1,
                "Local records changed. Run ocdr list again before continuing.",
            )

        erase = None
        if mode == "purge":
            from . import fleet_purge

            if row.source == "retained":
                return fleet_purge.run(path, row, recheck, dry_run=args.dry_run)
            erase = fleet_purge.Preflight()
        if mode == "local":
            wizard.print_wrapped(
                "This removes only the selected local entry. AWS resources remain active "
                "and may continue to incur charges. Installer evidence is preserved."
            )
            if args.dry_run:
                return 0
            from . import installation_uninstall as uninstall

            guide.require(
                not uninstall.pending(path, row),
                "An AWS removal is unresolved. Reopen the original installation to check it.",
            )
            if wizard.ask_yes_no("Remove only this local record? Type yes") != "yes":
                print("Cancelled. Nothing changed.")
                return 0
        else:
            from . import installation_uninstall as uninstall

            wizard.print_wrapped(
                "Checking AWS with read-only calls. This can take a minute.", color="36"
            )
            if not uninstall.run(path, row, recheck, dry_run=args.dry_run, review_data=erase):
                return 0 if args.dry_run else 1
        recheck()
        _remove_local(path, data, row)
        print(f"Removed {row.name} from the local list.")
        if mode != "local" and row.part == "fleet":
            retained = [
                item for item in retained_fleet.records(path) if item.stack_id == row.stack_id
            ]
            if retained:
                wizard.print_wrapped(
                    f"Fleet stack removed. Data remains. To manage it later, run ocdr remove fleet "
                    f"and choose {retained[0].name}.",
                    color="33",
                )
            if erase:
                guide.require(
                    len(retained) == 1 and erase.items,
                    "Reopen ocdr remove fleet to review retained data separately.",
                )
                row = retained[0]
                data = cli.load_registry(path)
                return fleet_purge.run(path, row, recheck, dry_run=False, expected=erase.items)
        return 0
    except (wizard.Back, KeyboardInterrupt, EOFError):
        print("Stopped. AWS operations may continue. Run ocdr list to find the current record.")
        return 1

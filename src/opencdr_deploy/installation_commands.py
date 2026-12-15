"""Single-installation selection for local inventory and reviewed uninstalls."""

from __future__ import annotations

import hashlib
import sys
from dataclasses import replace
from pathlib import Path

from . import cli, retained_fleet, sso_access
from . import guided_install as guide
from . import guided_wizard as wizard
from . import installation_inventory as inventory
from .wizard_draft import Draft

ARCHIVED = "archived_installations"


def configure(commands):
    listing = commands.add_parser(
        "list",
        help="list local Fleet, Core or MCP records without AWS calls",
        description="List local installations and rollouts that need review. No AWS calls.",
        epilog="To resume a rollout, use ocdr install core --resume-rollout NAME.",
    )
    listing.add_argument(
        "kind",
        choices=("fleet", "core", "mcp", "all"),
        nargs="?",
        help="filter by service, or use all to include history",
    )
    listing.add_argument(
        "-a",
        "--all",
        action="store_true",
        dest="show_all",
        help="include retained Fleet data and cleared Core rollouts",
    )
    remove = commands.add_parser(
        "remove",
        help="disconnect MCP, remove a local record or review an AWS uninstall",
        description="MCP removal only changes local files. For Fleet or Core, choose local "
        "removal or AWS review in the terminal. "
        "Use --name NAME --dry-run to check a rollout in AWS. Deletion requires confirmation.",
    )
    remove.add_argument("kind", choices=("fleet", "core", "mcp"))
    remove.add_argument("--name", help="name from ocdr list -a or ocdr list mcp")
    scope = remove.add_mutually_exclusive_group()
    scope.add_argument(
        "--local", action="store_true",
        help="remove the local record only. For MCP, disconnect and keep the server installed",
    )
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
        help="inspect without writes. Outside a terminal use --name. Add --local or --aws "
        "for individual Fleet and Core installations.",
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
        guide.require(
            len(matches) == 1, "Choose one unambiguous name or reference from ocdr list -a."
        )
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


def _listed(records, path, kind, show_all):
    """Use complete rollout evidence without reviving archived installations."""
    hidden = []
    if not show_all and any(r.source == "retained" for r in records):
        hidden.append("retained data")
        records = [r for r in records if r.source != "retained"]
    if kind != "fleet":
        from . import partial_core, rollout_inventory

        members = inventory.inventory(path)
        visible = set(records)
        for attempt in partial_core.candidates_from(members):
            state = rollout_inventory.describe(attempt)
            group = [r for r in members if _belongs_to(r, attempt)]
            records = [r for r in records if not _belongs_to(r, attempt)]
            if state.cleared and not show_all and "rollout history" not in hidden:
                hidden.append("rollout history")
            for member in group:
                if not show_all and (member not in visible or member.account_id in state.cleared):
                    continue
                if member.account_id in state.preserved:
                    status = "Stack kept"
                elif member.account_id in state.cleared:
                    status = "Cleared"
                else:
                    status = state.status
                records.append(replace(member, source="partial", name=attempt.name, status=status))
            if not state.cleared and not show_all and visible.isdisjoint(group):
                # Keep a recovery reference even if all member records were archived.
                records.append(replace(attempt, status=state.status))
    inventory.print_list(records, hidden=hidden, kind=kind)


def _belongs_to(row, attempt):
    return (
        row.source == "stackset"
        and row.status == inventory._ATTEMPT
        and not row.stack_id
        and row.path == attempt.path
        and row.plan_sha256 == attempt.plan_sha256
    )


def _removal_records(records, path, name):
    from . import partial_core, rollout_inventory

    attempts = partial_core.candidates(path)
    if name:
        return attempts + records
    pending = []
    for attempt in attempts:
        state = rollout_inventory.describe(attempt)
        if state.status == "Needs review":
            pending.append(attempt)
        else:
            # Neither recorded cleanup nor a subsequent reinstall is a new removal.
            records = [
                r
                for r in records
                if not (_belongs_to(r, attempt) and r.account_id in state.cleared)
            ]
    return pending + records


def run(args, path):
    if args.kind == "mcp":
        from . import mcp_setup

        return mcp_setup.run(args, path)
    guide.require(not args.deployment, "Use the name or reference from ocdr list.")
    guide.require(
        not Path(args.registry).expanduser().is_symlink(),
        "Use a regular registry file for installation management.",
    )
    if path.exists():
        inventory._read(path, registry=True)
    data = cli.load_registry(path)
    records = [r for r in _visible(path, data) if args.kind in (None, "all", r.part)]
    if args.command == "list":
        _listed(records, path, args.kind, args.show_all or args.kind == "all")
        return 0
    guide.require(
        not args.delete_data or (args.aws and args.kind == "fleet"),
        "Use --delete-data only with ocdr remove fleet --aws.",
    )
    if args.kind == "core" and not args.local:
        from . import partial_core

        records = _removal_records(records, path, args.name)
    if not records:
        print(f"No local {args.kind.title()} records found. Nothing changed.")
        return 1 if args.name else 0
    # Infer the read-only scope from an exact, unique rollout record, never a name prefix.
    named = [r for r in records if r.name == args.name]
    rollout = len(named) == 1 and named[0].source == "partial"
    if not (args.name and args.dry_run and (args.local or args.aws or rollout)):
        guide.require(
            sys.stdin.isatty() and sys.stdout.isatty(),
            "Use a terminal to select and confirm one removal. For a read-only review, "
            "supply --name with --dry-run. Add --local or --aws for individual installations.",
        )
    try:
        wizard.heading(f"Remove {args.kind.title()}")
        row = _select(records, args.name)
        if row is None:
            return 0
        wizard.print_wrapped(_summary(row), color="1;36")
        if row.source == "partial":
            from . import rollout_inventory

            state = rollout_inventory.describe(row)
            if state.status != "Needs review" and not args.dry_run:
                result = "Failed accounts cleared" if state.cleared else state.status
                wizard.print_wrapped(
                    f"Local record · {result}. Continue with "
                    f"ocdr install core --resume-rollout {row.name}"
                )
                return 0
            wizard.print_wrapped(f"Local evidence · {state.status}")

            def verify_plan():
                guide.require(
                    cli.load_registry(path) == data
                    and partial_core._source(row)[0].plan_sha256 == row.plan_sha256,
                    "The original rollout changed. Review it again.",
                )

            return partial_core.run(row, verify_plan, dry_run=args.dry_run)
        wizard.print_wrapped(f"Local evidence · {row.status}")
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
            if (
                wizard.ask_yes_no(
                    "Remove only this local record?",
                    action="Remove local record",
                    cancel="Keep local record",
                )
                != "yes"
            ):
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

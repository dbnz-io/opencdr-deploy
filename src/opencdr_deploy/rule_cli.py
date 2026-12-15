"""Interactive detection rule management with explicit scope and per-Core approvals."""

import json
import sys
from contextlib import suppress
from pathlib import Path

from botocore.exceptions import BotoCoreError, ClientError

from . import (
    guided_packages,
    notifications,
    rule_changes,
    rule_display,
    rule_journal,
    rule_status,
    rule_targets,
    rule_test,
)
from . import guided_wizard as ui
from .fleet_api import FleetManagerError
from .guided_install import require
from .terminal_ui import clean

say = ui.print_wrapped
READ = ("status", "list", "coverage", "packages")
FLAGS = ("enable", "disable", "notify")
TASKS = {
    "status": "Check installed rules and evaluator status",
    "list": "List rules and their settings",
    "coverage": "Check event sources and alert routing",
    "packages": "Explore packages and included rules",
    "install": "Install or switch packages",
    "update": "Update rules from a verified release",
    "enable": "Enable rules",
    "disable": "Disable rules",
    "notify": "Turn alerts on or off for selected rules",
    "test": "Test a rule with sample events",
    "resume": "Check or continue a rule review",
}
ERRORS = (
    FleetManagerError,
    BotoCoreError,
    ClientError,
    OSError,
    ValueError,
    KeyError,
    TypeError,
    IndexError,
    AttributeError,
    RecursionError,
)
NO_CATALOG = (
    "No verified package found. Restore the guided release or supply "
    "--catalog DIR with --runtime-sha256 SHA."
)
STOP = "Stopped. Use ocdr rules resume for edits or ocdr rules install for a first package."


def configure(commands):
    parent = commands.add_parser(
        "rules",
        help="inspect, test and manage detection rules",
        description="Run ocdr rules for a guided menu on one Core or selected Fleet agents.",
    )
    sub = parent.add_subparsers(dest="task")
    for task, text in TASKS.items():
        cmd = sub.add_parser(task, help=text, description=text + ".")
        cmd.add_argument(
            "--mode", choices=("fleet", "core"), help="select a Fleet Manager or one saved Core"
        )
        cmd.add_argument("--name", help="installation name from ocdr list")
        scope = cmd.add_mutually_exclusive_group()
        scope.add_argument(
            "--agent",
            action="append",
            metavar="ID",
            help="Fleet agent ID, repeat to select several",
        )
        scope.add_argument("--group", metavar="ID", help="one Fleet group")
        scope.add_argument("--all", action="store_true", help="all enabled IAM agents")
        if task in READ:
            cmd.add_argument(
                "--json", action="store_true", help="emit a redacted machine-readable report"
            )
            if task != "packages":
                cmd.add_argument(
                    "--direct",
                    action="store_true",
                    help="read with saved Core administrator access",
                )
        elif task not in ("resume", "test"):
            cmd.add_argument(
                "--dry-run", action="store_true", help="show planned edits without sending changes"
            )
        if task in (*FLAGS, "test"):
            cmd.add_argument(
                "--rule",
                action="append",
                metavar="ID",
                help="rule ID or kind:ID, repeat for multiple edits",
            )
        if task == "notify":
            setting = cmd.add_mutually_exclusive_group()
            setting.add_argument("--on", action="store_const", dest="notify", const=True)
            setting.add_argument("--off", action="store_const", dest="notify", const=False)
        if task == "test":
            cmd.add_argument(
                "--file", type=Path, help="JSON sample file to send only after confirmation"
            )
        if task in ("install", "packages", "update"):
            cmd.add_argument("--package", metavar="ID", help="e.g. aws-standard")
            cmd.add_argument(
                "--catalog",
                type=Path,
                metavar="DIR",
                help="release directory containing runtime.zip",
            )
            cmd.add_argument(
                "--runtime-sha256", metavar="SHA", help="independent trusted SHA-256 of runtime.zip"
            )
        if task in ("install", "update"):
            cmd.add_argument(
                "--previous-catalog",
                type=Path,
                metavar="DIR",
                help="prior release for matching older rule bodies",
            )
            cmd.add_argument(
                "--previous-sha256",
                metavar="SHA",
                help="trusted SHA-256 of the previous runtime.zip",
            )


def _target(registry, args):
    scoped = bool(args.all or args.agent or args.group)
    require(
        not (scoped and args.mode == "core"), "Select Fleet Manager to choose agents or groups."
    )
    mode = "fleet" if scoped else args.mode
    items = [
        t for t in rule_targets.discover(registry, name=args.name) if not mode or t.mode == mode
    ]
    require(items, "No matching installation. Check ocdr list or finish setup.")
    if len(items) == 1:
        return items[0]
    require(args.interactive, "Select one installation with --mode and --name.")
    options = {
        str(i + 1): f"{notifications.MODES[t.mode]} · {clean(t.label)}" for i, t in enumerate(items)
    }
    return items[int(ui.choose("Where do you want to manage rules?", options)) - 1]


def _members(target, args):
    if target.mode == "core":
        return [target]
    group = args.group
    agents = args.agent
    select = False
    if not (args.all or agents or group):
        require(args.interactive, "Choose --all, --agent ID or --group ID for this Fleet.")
        option = ui.choose(
            "Which agents?",
            {
                "select": "Choose individual agents",
                "group": "Use a Fleet group",
                "all": "All enabled IAM agents",
            },
        )
        select = option == "select"
        if option == "group":
            groups = target.groups()
            require(groups, "No available groups. Choose individual agents instead.")
            group = ui.choose("Which Fleet group?", {k: clean(v) for k, v in groups.items()})
    members = target.members(group=group)
    require(members, "No eligible agents found. Check Fleet registration and group membership.")
    found = {item.name: item for item in members}
    require(len(found) == len(members), "Fleet returned duplicate agents. Check registration.")
    if select:
        agents = notifications._many("Select agents", {k: clean(v.label) for k, v in found.items()})
    if agents:
        require(
            len(set(agents)) == len(agents) and all(k in found for k in agents),
            "Choose each registered Fleet agent once.",
        )
        members = [found[key] for key in agents]
    deployments = {(t.account, t.region, t.stage) for t in members}
    require(
        len(deployments) == len(members),
        "Multiple agents point to one Core. Select a single registration per Core.",
    )
    return members


def _package(catalog, key):
    ids = {p["id"] for p in catalog["profiles"]}
    if key and key not in ids:
        key = "aws-" + key
    require(key is None or key in ids, "Unknown package. Run ocdr rules packages to see the IDs.")
    return key


def _catalog(data, args):
    key = _package(data, args.package)
    if args.menu:
        key = ui.choose(
            "Which package would you like to explore?",
            {
                "overview": "Compare packages",
                **{p["id"]: clean(p["title"]) for p in data["profiles"]},
            },
        )
        if key == "overview":
            key = None
    result = rule_status.catalog_report(data)
    if key:
        result["rules"] = [r for r in result["rules"] if key in r["packages"]]
        result["packages"] = [p for p in result["packages"] if p["id"] == key]
    if not args.json:
        rule_display.catalog(result, key)
    return result


def _reason(error):
    if isinstance(error, FleetManagerError):
        return clean(str(error))
    return "Check AWS sign-in, Core read permissions and the original review."


def _read(target, members, args):
    failed = False
    output = []
    info = None
    if target.mode == "fleet" and args.task != "packages":
        with suppress(*ERRORS):
            info = target.notification_inventory()
    for member in members:
        item = {"name": member.name, "deployment": member.deployment}
        if not args.json:
            ui.heading(clean(member.label))
        try:
            if args.task == "packages":
                catalog = member.catalog()
                require(catalog, NO_CATALOG)
                item.update(_catalog(catalog, args))
            else:
                warning = False
                try:
                    catalog = member.catalog()
                except ERRORS:
                    warning = True
                    catalog = None
                data = rule_status.inspect_core(member.connect(direct=args.direct), catalog)
                require(
                    data["deployment"] == member.deployment,
                    "The selected Core changed. Check registration.",
                )
                if warning or not catalog:
                    data["warnings"].append(
                        "Package metadata unavailable. Rule source requirements may be unknown."
                    )
                if target.mode == "fleet":
                    rule_display.fleet_routes(data, member.name, info)
                if not args.json:
                    rule_display.report(args.task, data)
                failed |= data["inventory_state"] != "read"
                item.update(data)
        except ERRORS as error:
            item["error"] = "unavailable"
            failed = True
            if not args.json:
                say(_reason(error), color="33")
        output.append(item)
    if args.json:
        print(json.dumps({"targets": output}, sort_keys=True))
    return int(failed)


def _keys(rows, args):
    options = {(r["rule_kind"], r["rule_id"]): r for r in rows}
    require(options, "This Core has no rules. Run ocdr rules install first.")
    if not args.rule:
        require(args.interactive, "Specify --rule ID.")
        labels = {
            f"{kind}:{name}": (
                f"{name} · {kind} · "
                f"Enabled {rule_display.flag(row.get('enabled', True))} · "
                f"Notify {rule_display.flag(row.get('notify', True))}"
            )
            for (kind, name), row in options.items()
        }
        args.rule = (
            [ui.choose("Which rule should we test?", labels)]
            if args.task == "test"
            else notifications._many("Select rules", labels)
        )
    keys = []
    for raw in args.rule:
        matched = [k for k in options if raw in (k[1], ":".join(k))]
        require(
            len(matched) == 1 and matched[0] not in keys,
            "Choose an existing rule once. Use kind:ID for duplicate names.",
        )
        keys.append(matched[0])
    require(args.task != "test" or len(keys) == 1, "Choose one rule per test.")
    return keys


def _test(api, rows, args):
    key = _keys(rows, args)[0]
    rule = next(r for r in rows if (r["rule_kind"], r["rule_id"]) == key)
    if args.sample is None:
        if (
            args.menu
            and ui.choose(
                "Which events?",
                {
                    "example": "Built-in synthetic root console sign-in",
                    "file": "My JSON sample file",
                },
            )
            == "file"
        ):
            args.file = Path(ui.ask("Path to JSON file")).expanduser()
        args.sample = rule_test.load_sample(args.file)
    sample = args.sample
    source = "your file" if args.file else "the built-in root console sign-in"
    count = len(sample["events"])
    say(f"Test {key[1]} · {count} {'event' if count == 1 else 'events'} from {source}.")
    say("Core receives the sample and lists. Disabled rules can match. No alerts or actions run.")
    if not ui.decide("Send this sample to the selected Core?", "Run simulation", cancel="Cancel"):
        raise ui.Back
    data = rule_test.evaluate(api, rule, sample)
    say(
        f"{data['matches']} matches · {data['evaluated']} evaluated · {data['skipped']} skipped · "
        f"{data['unknown']} unknown · {data['warnings']} warnings",
        color="36",
    )
    return not (data["unknown"] or data["skipped"])


def _plan(args, rows, catalog, prior=None):
    if args.task in FLAGS:
        keys = _keys(rows, args)
        if args.task == "notify" and args.notify is None:
            require(args.interactive, "Choose --on or --off.")
            args.notify = (
                ui.choose(
                    "Send alerts for future matches?", {"on": "Allow alerts", "off": "Mute alerts"}
                )
                == "on"
            )
        return rule_changes.plan(
            rows,
            ids=keys,
            catalog=catalog,
            notify=args.notify if args.task == "notify" else None,
            enabled=None if args.task == "notify" else args.task == "enable",
        )
    require(catalog, NO_CATALOG)
    if args.task == "install" and not args.package:
        require(args.interactive, "Choose --package ID.")
        options = {
            p["id"]: (
                f"{clean(p['title'])} · {p['rule_count']} rules · "
                f"{p['notify_rule_count']} set to notify"
            )
            for p in rule_status.catalog_report(catalog)["packages"]
        }
        args.package = ui.choose("Which package should Core use?", options)
    args.package = _package(catalog, args.package)
    return rule_changes.plan(
        rows,
        catalog=catalog,
        package_id=args.package,
        previous_catalog=args.previous or prior,
        update_only=args.task == "update",
    )


def _confirm(question, action):
    if not ui.decide(question, action, cancel="Pause"):
        raise ui.Back


def _advance(review, api):
    attempt = review.current["attempt"]
    say(f"Review ID · {attempt['approval_id']}")
    say(f"Submitting identity · {clean(attempt['actor'])}")
    outcome = rule_changes.advance(api, attempt)
    if outcome["state"] == "setup_required":
        say(
            "Core needs permission for this edit. It lasts up to 30 minutes and "
            "replaces the previous rule edit permission."
        )
        say("This changes the review revision. Other pending reviews may need to be recreated.")
        _confirm("Allow this review for the original installer role?", "Allow temporary permission")
        outcome = rule_changes.advance(api, attempt, setup=True, save=review.save)
    state = outcome["state"]
    sole = attempt["can_self_approve"]
    if state == "ready" or (state == "pending" and sole) or state == "approved":
        if state == "approved":
            verb = "Apply approved changes"
        elif sole:
            say("You are the only reviewer. Core allows you to approve this change.")
            verb = "Submit, approve and apply" if state == "ready" else "Approve and apply"
        else:
            verb = "Submit for owner review"
        _confirm("Continue with the changes shown above?", verb)
        outcome = rule_changes.advance(
            api,
            attempt,
            propose=state == "ready",
            approve=sole,
            execute=state == "approved" or sole,
            save=review.save,
        )
    state = outcome["state"]
    if state in rule_journal.FINAL:
        review.save(attempt, state)
    if state == "rejected" and "stage" in outcome:
        say("Stopped at " + clean(outcome["stage"]), color="33")
    if state == "stored":
        say("Core verified the saved rules.", color="32")
        say(guided_packages.evaluator_status(outcome))
        return True
    if state == "pending":
        say(
            "Waiting for the Core owner to approve this review. Then run ocdr rules resume.",
            color="33",
        )
    elif state == "unknown":
        say(
            "Result unknown. Check the original request with ocdr rules resume.",
            color="33",
        )
    else:
        say(
            "Review "
            + state
            + ". "
            + clean(outcome.get("reason", "Check the Core owner policy and current rules.")),
            color="33",
        )
    return False


def _write(member, registry, args):
    say(f"Direct Core access · {clean(member.profile) if member.profile else 'No local profile'}")
    api = member.connect(write=args.task != "test", direct=args.task == "test")
    if args.task == "test":
        return _test(api, rule_status.read_rules(api), args)
    actor = member.actor(api)
    with rule_journal.locked(registry, member, api, actor) as review:
        if args.task == "resume":
            require(
                review.current is not None,
                "No open rule edit. For first-time package setup, run ocdr rules install.",
            )
            rule_display.changes(review.current)
            return _advance(review, api)
        require(review.current is None, "An earlier rule review is open. Run ocdr rules resume.")
        rows = rule_status.read_rules(api)
        local = member.catalog() if not (args.catalog_data and args.previous) else None
        catalog = args.catalog_data or local
        plan = _plan(args, rows, catalog, local if args.catalog_data else None)
        if args.task in ("install", "update"):
            say(
                f"Package · {args.package or 'all installed rules'} · "
                f"Catalog {catalog['sha256'][:12]}"
            )
            if args.task == "install":
                say(
                    "Core enables the selected package and disables other recognized rules. "
                    "Existing alert preferences are kept."
                )
            else:
                say("Core keeps your settings and updates only recognized older rules.")
        elif args.task == "notify":
            say("This changes Core and Fleet alerts for future matches. Filters still apply.")
        rule_display.changes(plan)
        if args.dry_run or not plan["changes"]:
            if args.dry_run:
                say("Dry run. No review submitted. Permissions are checked when you apply.")
            return not plan["skipped"]
        if args.task == "install" and not rows:
            first = member.package_target()
            if first is not None:
                installed = member.catalog()
                require(
                    installed and installed["sha256"] == catalog["sha256"],
                    "Use the release that deployed this Core for its first package.",
                )
                results = guided_packages.configure(first.plan, [first], package_id=args.package)
                return len(results) == 1 and results[0]["state"] == "stored"
        attempt = rule_changes.prepare(api, actor, plan)
        review.begin(attempt, plan)
        return _advance(review, api) and not plan["skipped"]


def _source(directory, pin):
    require(
        (directory is None) == (pin is None),
        "Supply both the release directory and its trusted runtime SHA-256.",
    )
    return rule_status.load_catalog(directory.expanduser(), pin) if directory else None


def _run(args, registry):
    require(not args.deployment, "Use --name NAME after the rules action.")
    args.interactive = notifications._interactive() and not getattr(args, "json", False)
    args.menu = args.task is None
    if args.menu:
        require(args.interactive, "Use ocdr rules status or ocdr rules --help.")
        args.task = ui.choose("Detection rules", TASKS)
    for key in ("all", "dry_run", "json", "direct"):
        vars(args).setdefault(key, False)
    for key in (
        "name",
        "mode",
        "agent",
        "group",
        "rule",
        "package",
        "file",
        "sample",
        "notify",
        "catalog",
        "runtime_sha256",
        "previous_catalog",
        "previous_sha256",
    ):
        vars(args).setdefault(key, None)
    require(
        args.interactive or args.task in READ or args.dry_run,
        "Use an interactive terminal to approve rule changes or send a test.",
    )
    args.catalog_data = _source(args.catalog, args.runtime_sha256)
    args.previous = _source(args.previous_catalog, args.previous_sha256)
    if args.task == "packages" and args.catalog_data:
        require(
            not (args.mode or args.name or args.agent or args.group or args.all),
            "Inspect a release directory or an installation, one at a time.",
        )
        result = _catalog(args.catalog_data, args)
        if args.json:
            print(json.dumps(result, sort_keys=True))
        return 0
    if args.task == "packages" and not (
        args.mode or args.name or args.agent or args.group or args.all
    ):
        # Inspect a shared release locally even when a Fleet profile is also saved.
        # Keep the target picker when releases differ or evidence is missing.
        local = [t for t in rule_targets.discover(registry) if t.mode == "core"]
        if len(local) > 1:
            try:
                releases = [t.catalog() for t in local]
            except ERRORS:
                releases = []
            if releases and all(releases) and len({r["sha256"] for r in releases}) == 1:
                if not args.json:
                    say(f"Same local catalog for {len(local)} saved Core installations.")
                result = _catalog(releases[0], args)
                if args.json:
                    print(
                        json.dumps(
                            {
                                "targets": [
                                    {"name": t.name, "deployment": t.deployment, **result}
                                    for t in local
                                ]
                            },
                            sort_keys=True,
                        )
                    )
                return 0
    target = _target(registry, args)
    members = _members(target, args)
    if args.task in READ:
        if target.mode == "fleet" and args.direct and not args.json:
            say("Using each saved Core administrator profile for these reads.")
        return _read(target, members, args)
    ui.heading(TASKS[args.task])
    if len(members) > 1:
        say(f"{len(members)} Core agents. Each has its own review.")
        for member in members:
            say(clean(member.label))
    done = 0
    for member in members:
        ui.heading(clean(member.label))
        try:
            done += int(_write(member, registry, args))
        except ui.ApprovalDeclined:
            raise ui.Back from None
        except ERRORS as error:
            say(_reason(error), color="33")
            if args.task != "test" and not args.dry_run:
                say("If a change was submitted, check ocdr rules resume before trying again.")
    if len(members) > 1:
        say(f"{done} of {len(members)} targets completed · {len(members) - done} need attention")
    return int(done != len(members))


def run(args, registry):
    try:
        return _run(args, registry)
    except (KeyboardInterrupt, EOFError, ui.Back):
        say(STOP)
    except ERRORS as error:
        print("Rules · " + _reason(error), file=sys.stderr)
    return 1

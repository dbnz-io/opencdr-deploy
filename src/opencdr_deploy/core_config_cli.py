"""Review explicit parameter changes for Core, individually or from Fleet inventory."""

from __future__ import annotations

import time
from dataclasses import dataclass

from . import core_config as config
from . import core_config_presets as presets
from . import core_config_ui as editor
from . import core_config_update as updates
from . import guided_wizard as ui
from . import rule_cli, rule_targets
from .fleet_api import FleetManagerError
from .guided_install import require
from .terminal_ui import clean

say = ui.print_wrapped
_PENDING = (
    "The previous AWS update is still unverified. Run this command again with --show "
    "to check the same update. No further changes will be submitted."
)
_MISSING = (
    "A matching local installation with a verified stack and AWS profile is required. "
    "Restore the original ocdr records or select a different Core."
)


def configure(commands):
    parser = commands.add_parser(
        "configure",
        help="Inspect or change settings on installed Core deployments",
        description="Read live Core settings and review changes before applying them. "
        "Fleet supplies the inventory. Updates use the original AWS installation profiles.",
    )
    parser.add_argument(
        "mode", choices=("core", "fleet"), help="one Core or members of a Fleet Manager"
    )
    parser.add_argument("--name", help="saved Core or Fleet Manager name from ocdr list")
    action = parser.add_mutually_exclusive_group()
    action.add_argument(
        "--show", action="store_true", help="read current settings and check outstanding updates"
    )
    action.add_argument(
        "--export", metavar="FILE", help="write matching settings to a new private YAML preset"
    )
    action.add_argument(
        "--import", dest="preset", metavar="FILE", help="review a YAML preset for these targets"
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="show changes without submitting anything to AWS"
    )
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--all", action="store_true", help="all enabled IAM agents in this Fleet")
    scope.add_argument("--group", help="one Fleet group")
    scope.add_argument("--agent", action="append", help="Fleet agent ID (repeatable)")
    scope.add_argument("--account", action="append", help="Fleet AWS account ID (repeatable)")
    scope.add_argument(
        "--ou",
        action="append",
        help="direct StackSet OU ID from verified ocdr records (repeatable)",
    )
    parser.add_argument(
        "--region", action="append", help="restrict Fleet members to these Regions (repeatable)"
    )


def _filter(items, wanted, key, label):
    if not wanted:
        return items
    found = [item for item in items if key(item) in wanted]
    require(
        {key(item) for item in found} == set(wanted),
        f"No matching member for one or more selected {label}. Check the Fleet scope.",
    )
    return found


def _targets(args, registry):
    scoped = args.account or args.ou or args.region or args.all or args.agent or args.group
    require(args.mode == "fleet" or not scoped, "Use configure fleet to select members.")
    if args.mode == "core":
        from . import notification_targets

        choices = [
            rule_targets.Target(t)
            for t in notification_targets.discover(registry, name=args.name, for_install=True)
            if t.mode == "core" and t.row.stack_id
        ]
    else:
        choices = [
            t for t in rule_targets.discover(registry, name=args.name) if t.mode == args.mode
        ]
    require(choices, "No matching installation. Check ocdr list and the saved installation name.")
    if len(choices) == 1:
        target = choices[0]
    else:
        require(args.interactive, "Choose one saved installation with --name.")
        titles = {str(i): clean(t.label) for i, t in enumerate(choices, 1)}
        target = choices[int(ui.choose("Which installation?", titles)) - 1]
    if args.mode == "core":
        return [target]
    say(f"Fleet Manager · {clean(target.label)}", color="36")
    say("Fleet supplies the account list. Each update uses the original AWS deployment access.")
    return _fleet_scope(target, args, scoped)


def _fleet_scope(target, args, scoped):
    prompt = None
    if args.interactive and not scoped and not args.show:
        prompt = ui.choose(
            "Which Core deployments?",
            {
                "select": "Select individual agents",
                "ou": "Select direct StackSet organizational units (OUs)",
                "group": "Choose a Fleet group",
                "all": "All enabled IAM agents",
            },
        )
        if prompt == "group":
            groups = target.groups()
            require(groups, "No available Fleet groups. Choose individual agents instead.")
            args.group = ui.choose("Which Fleet group?", {k: clean(v) for k, v in groups.items()})
    if not (args.agent or args.group) and (scoped or prompt or args.show):
        args.all = True
    items = rule_cli._members(target, args)
    items = _filter(items, args.region, lambda x: x.region, "Regions")
    if prompt == "select":
        agents = {item.name: item for item in items}
        keys = editor.multi("Select agents", {k: clean(v.label) for k, v in agents.items()})
        return [agents[k] for k in keys]
    if args.ou or prompt == "ou":
        grouped = {}
        for item in items:
            require(item.direct, "Cannot verify OU membership. Select accounts with --account.")
            row = item.source.row
            if row.source == "stackset":
                grouped.setdefault(updates.saved_ou(row), []).append(item)
        if prompt == "ou":
            say("Only registered agents in each direct OU are included. Nested OUs are separate.")
            args.ou = editor.multi(
                "Select direct StackSet OUs",
                {k: f"{k} · {len(v)} deployments" for k, v in grouped.items()},
            )
        require(
            set(args.ou) <= grouped.keys(), "Choose direct StackSet OUs recorded for this Fleet."
        )
        return [item for ou in grouped if ou in args.ou for item in grouped[ou]]
    return _filter(items, args.account, lambda x: x.account, "accounts")


@dataclass
class Selection:
    member: rule_targets.Target
    state: dict

    @property
    def row(self):
        return self.member.source.row

    def check(self, state):
        require(
            state["stack_id"] == self.row.stack_id
            and (not self.member.fleet or state["endpoint"] == self.member._agent["api_url"]),
            "The live Core endpoint or stack differs from the selected installation.",
        )
        self.member._recheck()


def _inspect(item):
    require(item.direct and item.source.row.stack_id, _MISSING)
    row = item.source.row
    item._recheck()
    status = updates.reconcile(row)
    require(status != "pending", _PENDING)
    if status == "verified":
        say("The previous AWS update is verified.", color="32")
    target = Selection(item, updates.inspect(row))
    target.check(target.state)
    return target


def _read(args, registry):
    scope = _targets(args, registry)
    ready = []
    failures = 0
    for item in scope:
        say(f"Checking · {clean(item.label)}")
        try:
            ready.append(_inspect(item))
        except FleetManagerError as exc:
            failures += 1
            say(f"Unavailable · {exc}", color="33")
    if args.ou:
        require(
            all(t.state["ou"] == updates.saved_ou(t.row) in args.ou for t in ready),
            "The verified StackSet OU differs from the selected scope.",
        )
    if failures and not args.show:
        raise FleetManagerError("Check the unavailable targets above. No AWS changes submitted.")
    return ready, failures


def _common(targets):
    first = targets[0].state["configuration"]
    common = {
        k: v for k, v in first.items() if all(t.state["configuration"].get(k) == v for t in targets)
    }
    available = set.intersection(*(set(t.state["configuration"]) for t in targets))
    available.discard("alarm_email")
    # A mixed fleet can add protection. Removal needs a separate restoration review.
    if common.get("recovery"):
        available.discard("recovery")
    if any(t.state["forwarding"] for t in targets):
        available -= {"cloudtrail", "guardduty"}
    return common, available


def _show(targets):
    groups = {}
    for t in targets:
        state = t.state
        profile = config.output(state["template"], "CoreSecurityProfile")
        if profile not in ("standard", "hardened"):
            profile = None
        key = (tuple(config.describe(state["configuration"])), profile, state["forwarding"])
        groups.setdefault(key, []).append(t)
    for i, ((settings, profile, forwarding), matches) in enumerate(groups.items(), 1):
        if len(targets) == 1:
            ui.heading(clean(matches[0].member.label))
        else:
            ui.heading(f"Core settings · {i} of {len(groups)} · {len(matches)} deployments")
        for t in matches:
            if len(targets) > 1:
                say(clean(t.member.label), color="36")
            if t.member.fleet:
                say(f"AWS profile · {clean(t.member.profile)}")
            if t.state["ou"]:
                say(f"Direct OU · {t.state['ou']}")
        if profile:
            say(f"Storage protection · {profile} · fixed by the installed release")
        for line in settings:
            say(line)
        current = matches[0].state["configuration"]
        if forwarding and "cloudtrail" in current:
            say(
                "Regional forwarding is active or unverified. Feed switches are locked. "
                "Individual services can still be filtered.",
                color="33",
            )
        if "cloudtrail" not in current:
            say(
                "For event filters, tracing, metrics and backup options, install a Core release "
                "with configuration support.",
                color="33",
            )
    if len(targets) > 1:
        keys = set.union(*(set(t.state["configuration"]) for t in targets))
        mixed = keys - _common(targets)[0].keys()
        if mixed:
            say(
                "Settings differ · " + ", ".join(config.FIELDS[k].title for k in sorted(mixed)),
                color="33",
            )
        else:
            say(f"Configurable settings match across {len(targets)} deployments.", color="32")


def _changes(plan):
    for parameter, change in plan["changes"].items():
        key = config.BY_PARAMETER[parameter]
        before = config.display(key, config._decode(key, change["before"]))
        after = config.display(key, config._decode(key, change["after"]))
        say(f"{config.FIELDS[key].title} · {before} → {after}", color="36")


def _review(targets, settings):
    planned = []
    ui.heading("Review Core changes")
    for t in targets:
        plan = updates.review(t.row, settings)
        t.check(plan)
        say(clean(t.member.label))
        if not plan["changes"]:
            say("Already matches · no update needed")
            continue
        _changes(plan)
        editor.warnings(settings, t.state["configuration"])
        if plan["stack_set_arn"]:
            say(
                "This sets a member override. Runtime upgrades for this StackSet will pause "
                "until ocdr can preserve member overrides.",
                color="33",
            )
        planned.append((t, plan))
    say(f"{len(planned)} of {len(targets)} deployments would change.")
    return planned


def _approve(target, action):
    labels = {
        "prepare": ("Prepare a CloudFormation change set?", "Prepare change set"),
        "execute": ("Apply this change set in AWS?", "Apply to this Core"),
        "update_member": ("Update this StackSet member in AWS?", "Apply to this member"),
    }
    question, accept = labels[action["action"]]
    ui.heading(clean(target.member.label))
    say(f"Stack · {action['stack_id']}")
    say(f"AWS profile · {clean(target.member.profile)}")
    if action["stack_set_arn"]:
        say(f"StackSet · {action['stack_set_arn']}")
        say(f"Administrator · {clean(action['admin_profile'])} · Direct OU · {action['ou']}")
    if action["role"]:
        say(f"Execution role · {action['role']}")
    _changes(action)
    if action["action"] == "prepare":
        say("You will review the AWS change set before it runs.")
    elif action["action"] == "update_member":
        say(
            "StackSets applies this directly to the selected member. AWS does not preview "
            "the change."
        )
    if action["resources"]:
        say(f"Resources in scope · {len(action['resources'])}")
    while True:
        answer = ui._decision(question, accept, "Stop here", details=True)
        if answer == "details":
            say(f"Operation · {action['token']}")
            for resource in action["resources"]:
                say(f"{resource['id']} · {resource['type']}")
            continue
        if answer == "yes":
            target.check(action)
            return True
        return False


def _submit(t, plan):
    status = updates.apply(t.row, plan, lambda action: _approve(t, action))
    if status == "pending":
        say(
            "Waiting for AWS verification. Press Ctrl+C to pause. "
            "Use --show to check the original update later."
        )
        for _ in range(30):
            time.sleep(10)
            status = updates.reconcile(t.row)
            if status == "verified":
                break
    if status == "cancelled":
        say("Stopped. A prepared change set may remain in CloudFormation.")
        return False
    require(status == "verified", _PENDING)
    say(f"Verified settings · {clean(t.member.label)}", color="32")
    return True


def _run(args, registry):
    from . import notifications

    require(not args.deployment, "Use --name with configure to select a saved installation.")
    args.interactive = notifications._interactive()
    require(
        not args.dry_run or not (args.show or args.export),
        "Use --dry-run to review a change. Showing or exporting settings already "
        "leaves AWS unchanged.",
    )
    require(
        args.interactive or args.show or args.export or (args.dry_run and args.preset),
        "Use a terminal for approvals, --show to inspect or --import FILE --dry-run to review.",
    )
    settings = presets.load(args.preset) if args.preset else None
    targets, failures = _read(args, registry)
    if not targets:
        return 1
    _show(targets)
    if args.show:
        return int(bool(failures))
    common, available = _common(targets)
    if args.export:
        require(
            common and all(t.state["configuration"] == common for t in targets),
            "Choose deployments with matching settings to export a preset.",
        )
        if common.get("alarm_email"):
            say("This private preset includes the operational alarm email.", color="33")
        say(f"Saved · {presets.save(args.export, common)}", color="32")
        return 0

    def validate(patch):
        require(
            "package" not in patch,
            "Package selection is for new installations. Remove package from this preset "
            "and use ocdr rules install to review a package on existing Core.",
        )
        for t in targets:
            require(
                patch.get("recovery") is not False or not t.state["configuration"].get("recovery"),
                "Keep additional recovery enabled. Removing protection requires separate review.",
            )
            require(
                "alarm_email" not in patch
                or patch["alarm_email"] == t.state["configuration"].get("alarm_email"),
                "Operational alarm email can only be set during installation. "
                "Remove alarm_email from this preset to keep the current subscription.",
            )
            config.parameters(patch, t.state["template"], stackset=t.row.source == "stackset")

    if settings is None:
        require(
            available,
            "These deployments have no settings you can edit together. "
            "Narrow the selection or choose a compatible Core release.",
        )
        settings = editor.edit(common, available, validate)
    if not settings:
        say("No updates requested.")
        return 0
    validate(settings)
    planned = _review(targets, settings)
    if args.dry_run or not planned:
        say("No changes submitted to AWS.")
        return 0
    if len(planned) > 1:
        say("You approve each deployment separately. Stopping leaves earlier updates in place.")
    for i, (target, plan) in enumerate(planned, 1):
        say(f"Update {i} of {len(planned)}")
        if not _submit(target, plan):
            return 1
    say("To check detection coverage, run ocdr rules coverage.")
    return 0


def run(args, registry):
    try:
        return _run(args, registry)
    except (ui.Back, EOFError, KeyboardInterrupt):
        say("Stopped. Completed changes remain in place. Check submitted updates with --show.")
        return 1

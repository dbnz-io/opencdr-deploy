"""A single terminal flow for centralized Fleet or one standalone Core."""

import getpass
import json
import re
import sys
import warnings
from urllib.parse import urlsplit

from botocore.exceptions import BotoCoreError, ClientError

from . import guided_wizard as ui
from . import notification_api as service
from . import notification_support as support
from . import notification_targets as targets
from . import terminal_ui
from .fleet_api import FleetManagerError
from .guided_install import require
from .notification_api import CHANNELS, LEVELS

say = ui.print_wrapped
MODES = support.PRODUCTS
TASKS = {
    "setup": "Set up or replace a destination",
    "list": "Show notification settings",
    "test": "Send a test message",
    "remove": "Remove a destination",
    "resume": "Check an earlier request",
    "check": "Check saved packages for notification support (offline by default)",
}
LATER = "Run ocdr notifications setup whenever you're ready."


def configure(commands):
    parent = commands.add_parser(
        "notifications",
        help="set up and check Fleet or Core alerts",
        description="Manage alerts for Fleet Manager or one Core. Credentials stay private.",
    )
    sub = parent.add_subparsers(dest="task")
    for name, description in TASKS.items():
        parser = sub.add_parser(name, help=description, description=description + ".")
        parser.add_argument("--mode", choices=MODES, help="central Fleet alerts or one Core")
        parser.add_argument("--name", help="saved installation name from ocdr list")
        if name == "check":
            parser.add_argument(
                "--json", action="store_true", help="output the compatibility report"
            )
            source = parser.add_mutually_exclusive_group()
            source.add_argument(
                "--live",
                action="store_true",
                help="read the selected service in AWS without sending alerts",
            )
            source.add_argument(
                "--directory", help="inspect a portable release directory with --mode and --sha256"
            )
            parser.add_argument("--sha256", help="reviewed SHA-256 of release.json")
        elif name == "list":
            parser.add_argument(
                "--json", action="store_true", help="output redacted settings for one target"
            )
        else:
            parser.add_argument("--channel", choices=CHANNELS, help="choose one integration")


def _interactive():
    return sys.stdin.isatty() and sys.stdout.isatty()


def _select(rows, mode=None):
    require(
        rows,
        "No match. Finish setup or choose an IAM administrator connection from ocdr list.",
    )
    modes = {k: label for k, label in MODES.items() if any(t.mode == k for t in rows)}
    if mode is None and len(modes) > 1:
        require(_interactive(), "Specify --mode fleet or --mode core and --name NAME.")
        mode = ui.choose(
            "Where should alerts come from?",
            {
                "fleet": "Fleet Manager · one destination for multiple Core agents",
                "core": "One Core · send directly from its AWS account",
            },
        )
    rows = [t for t in rows if not mode or t.mode == mode]
    require(rows, "No matching installation with administrator access. Check ocdr list.")
    if len(rows) == 1:
        return rows[0]
    require(_interactive(), "Choose one installation with --mode and --name.")
    labels = {t.name: terminal_ui.clean(t.label) for t in rows}
    require(len(labels) == len(rows), "More than one installation uses this name. Check ocdr list.")
    chosen = ui.choose(f"Which {MODES[rows[0].mode]}?", labels)
    return next(t for t in rows if t.name == chosen)


def _many(prompt, choices):
    labels = list(choices.values())
    keys = list(choices)
    require(keys, "No options available.")
    if not terminal_ui.interactive():
        ui.print_choices(labels)
        say("Enter numbers separated by spaces, or + for all.")
    while True:
        if terminal_ui.interactive():
            raw = ui._menu_read(prompt, labels, multiple=True)
        else:
            raw = ui.ask(prompt)
        if raw in {"+", "all"}:
            return keys
        parts = raw.replace(",", " ").split()
        if parts and all(
            p.isascii() and p.isdecimal() and len(p) <= 5 and 1 <= int(p) <= len(keys)
            for p in parts
        ):
            return list(dict.fromkeys(keys[int(p) - 1] for p in parts))
        say("Choose at least one listed number. Use /back to cancel.")


def _agents(api, info):
    enabled = targets.agents(api)
    choices = {}
    if enabled:
        choices["select"] = "Choose from current Core agents"
    if not info["owner_review_required"]:
        choices["all"] = "All eligible IAM agents, including future agents"
    require(choices, "Register at least one enabled Core before requesting a Fleet review.")
    if not enabled:
        say("This Fleet has no eligible IAM agents. Alerts can start when a Core joins.")
    else:
        say(f"{len(enabled)} eligible IAM agents. Fleet sends alerts as it collects detections.")
    if ui.choose("Which agents should send alerts through this Fleet?", choices) == "all":
        return ["*"]
    while True:
        selected = _many("Select Core agents", enabled)
        if len(selected) <= 90:
            return selected
        say("Choose up to 90 agents.", color="33")


def _levels():
    choices = {
        "priority": "Critical and high",
        "all": "All severities",
        "pick": "Choose severities",
    }
    selected = ui.choose("Which detections should send alerts?", choices)
    if selected == "priority":
        return list(LEVELS[:2])
    if selected == "all":
        return list(LEVELS)
    return _many("Select severities", {k: k.title() for k in LEVELS})


def _private(label):
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            value = getpass.getpass(f"{label} (hidden): ").strip()
        except getpass.GetPassWarning:
            raise FleetManagerError("Use a private terminal that supports hidden input.") from None
    if value.casefold() in {"/exit", "/back"} or not value:
        raise ui.Back
    return value


def _https(value, channel, mode="fleet"):
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        if (
            not host
            or not value.isascii()
            or parsed.netloc != host
            or not re.fullmatch(r"[a-z0-9][a-z0-9.-]*\.[a-z]{2,63}", host)
            or parsed.scheme != "https"
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
            or "\\" in value
            or not value.isprintable()
            or any(c.isspace() for c in value)
        ):
            return False
        if channel == "slack":
            if mode == "core":
                return host in {
                    "hooks.slack.com",
                    "hooks.slack-gov.com",
                } and parsed.path.startswith("/services/")
            return (
                host == "hooks.slack.com"
                and not parsed.query
                and bool(
                    re.fullmatch(
                        r"/services/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+", parsed.path
                    )
                )
            )
        if channel == "discord":
            if host not in {"discord.com", "discordapp.com"}:
                return False
            if mode == "core":
                return parsed.path.startswith("/api/webhooks/")
            return not parsed.query and bool(
                re.fullmatch(r"/api(?:/v[0-9]+)?/webhooks/[0-9]+/[A-Za-z0-9_.-]+", parsed.path)
            )
        if channel == "jira":
            return (
                bool(re.fullmatch(r"[a-z0-9-]+\.atlassian\.net", host))
                and parsed.path in {"", "/"}
                and not parsed.query
            )
        return True
    except ValueError:
        return False


def _config(target, channel):
    if channel in ("slack", "discord", "webhook"):
        say(
            {
                "slack": "In Slack, copy the incoming webhook URL for the destination channel.",
                "discord": "Discord → Server Settings → Integrations → Webhooks. Copy the URL.",
                "webhook": "Use a public HTTPS endpoint that accepts OpenCDR alert JSON.",
            }[channel]
        )
        say("Paste it here. Input stays hidden. Press Enter with no value to cancel.")
        while True:
            value = _private("Webhook URL")
            if _https(value, channel, target.mode):
                return {"webhook_url": value}
            say(f"Check the full {CHANNELS[channel]} URL and paste it again.", color="33")
    if channel == "email":
        prefix = f"arn:aws:sns:{target.region}:{target.account}:opencdr-"
        if target.mode == "core":
            arn = prefix + target.stage + "-alerts"
            say("Core uses this SNS topic. Confirm each email subscription in your inbox.")
            say(arn)
            return {"topic_arn": arn}
        say("Use an opencdr-* SNS topic in this account and Region. Confirm subscriptions.")
        while True:
            arn = ui.ask("SNS topic ARN")
            if re.fullmatch(re.escape(prefix) + r"[a-zA-Z0-9_-]{1,248}", arn):
                return {"topic_arn": arn}
            say("Expected a topic ARN starting with " + prefix)
    if channel == "jira":
        say("Jira Cloud creates issues in the project you choose.")
        while True:
            url = ui.ask("Jira site (https://your-team.atlassian.net)").rstrip("/")
            if _https(url, "jira", target.mode):
                break
            say("Enter only the HTTPS address of your Jira Cloud site.")
        key = ui.ask("Project key")
        email = ui.ask("Jira account email")
        require(
            re.fullmatch(
                r"[A-Z][A-Z0-9_]{1,39}" if target.mode == "fleet" else r"[A-Z][A-Z0-9_]{0,49}", key
            )
            and re.fullmatch(r"[^@:\s]+@[^@:\s]+", email),
            "Check the Jira project key and account email.",
        )
        return {
            "base_url": url,
            "project_key": key,
            "email": email,
            "api_token": _private("Jira API token"),
        }
    require(channel == "securityhub", "Unknown integration.")
    say("Security Hub must be enabled in the selected account and Region.")
    return {}


def _show_scope(row):
    if "agents" in row:
        agents = row["agents"]
        if agents == ["*"]:
            say("Agents · All eligible IAM agents, including future agents")
        else:
            say(f"Agents · {len(agents)} selected")
            for name in agents:
                say(name, indent="    ")
    if "severities" in row:
        say("Severities · " + ", ".join(level.title() for level in row["severities"]))


def _show(data):
    if data.get("collection_enabled") is False:
        say("Fleet collection is off. Centralized alerts are paused.", color="33")
    if data.get("legacy_channels"):
        say(
            "Existing Core channels managed separately · "
            + ", ".join(CHANNELS[k] for k in data["legacy_channels"])
        )
    if data.get("custom_routing"):
        say("Existing Core routing rules can further restrict delivery.")
    if not data["channels"] and not data.get("legacy_channels"):
        say("No notification destinations configured.")
    if data.get("notifications_enabled") is False and data["channels"]:
        say("Core notifications are switched off.", color="33")
    for channel, row in data["channels"].items():
        say(
            CHANNELS[channel] + (" · disabled" if row.get("enabled") is False else ""), color="1;36"
        )
        _show_scope(row)
        for key, label in [("last_test", "Latest test"), ("last_delivery", "Latest alert")]:
            if key in row:
                say(f"{label} · {row[key]['state']}")
    say("Provider acceptance does not confirm that a person received an alert.")


def _report(registry, target, channel, state):
    if state in {"cleanup-saved", "cleanup-removed"}:
        say(
            "Fleet changed its settings. The previous credential still needs cleanup in AWS.",
            color="33",
        )
        return False
    if state == "saved":
        say(f"{CHANNELS[channel]} settings saved and checked.", color="32")
        return True
    if state == "removed":
        say(f"{CHANNELS[channel]} removed. Revoke credentials at the provider if no longer needed.")
        return True
    if state == "accepted":
        say("The provider accepted the test. Check the destination for the message.", color="32")
        return True
    if state == "closed":
        say("The original review closed without applying this change.")
        return False
    if state == "failed":
        say("Test failed. Check the destination and its permissions.", color="33")
        return False
    if state == "cancelled":
        say("Change cancelled.")
        return True
    item = service.pending(registry, target, channel)
    if state == "pending" and item and item.get("approval_id"):
        say("Waiting for owner review · " + item["approval_id"], color="33")
        say("After approval, run ocdr notifications resume.")
    else:
        say(service.UNKNOWN, color="33")
    return False


def _consent(question, action):
    return ui.decide(question, action, cancel="Cancel")


def _test(registry, target, api, channel, rev):
    ui.heading("Send a test · " + CHANNELS[channel])
    effects = {
        "jira": "This creates a real test issue.",
        "securityhub": "This imports a test finding.",
        "email": "This publishes a test to the topic and can notify every subscriber.",
    }
    say(effects.get(channel, "This sends a test message to the saved destination."))
    say("The test bypasses severity filters. It does not generate a detection.")
    if not ui.decide("Send a test now?", "Send test", cancel="Skip test"):
        return True
    state = service.submit(
        registry, target, api, "test", {"channel": channel, "expected_rev": rev}, _consent
    )
    return _report(registry, target, channel, state)


def _change(registry, target, api, info, action, channel, scope):
    row = info["channels"].get(channel)
    setup = action == "setup"
    verb = ("Replace" if row else "Set up") if setup else "Remove"
    ui.heading(f"{verb} {CHANNELS[channel]}")
    body = {"channel": channel, "expected_rev": info["revision"]}
    say(f"{MODES[target.mode]} · {target.label}")
    if setup:
        if row:
            say("This replaces the saved destination and filters for this channel.", color="33")
        body.update(scope)
        _show_scope(body)
        body["config"] = _config(target, channel)
    else:
        require(row, "This integration is no longer configured.")
        _show_scope(row)
        say("Future alerts to this destination will stop. Provider credentials stay valid.")
    if target.mode == "core":
        if info["review_setup"] == "blocked":
            raise FleetManagerError("Ask the Core owner to check the notification review policy.")
        if info["review_setup"] != "configured":
            say(
                "This grants your IAM identity 30 minutes to review this exact settings change. "
                "Other sessions of the same role share that access.",
                color="33",
            )
            say("The owner policy remains. This can invalidate earlier setup reviews.")
            if not _consent("Allow this temporary review access?", "Allow this change only"):
                return False
            body["bootstrap"] = True
    if target.mode == "core" and setup:
        say(
            "Core stores a protected copy in AWS before approval. "
            "Removing this route leaves the copy in AWS."
        )
    if setup:
        say("AWS stores the destination. New alerts can leave this account.")
    if target.mode == "fleet":
        say("Fleet will prepare a review for the agents shown above.")
    else:
        say("Core will prepare an owner review. Existing notification routes still apply.")
    if not _consent(f"Prepare this {CHANNELS[channel]} change?", "Prepare review"):
        return False
    state = service.submit(
        registry,
        target,
        api,
        action,
        body,
        _consent,
        owner_review=info.get("owner_review_required", False),
    )
    ok = _report(registry, target, channel, state)
    if state == "saved":
        return _test(registry, target, api, channel, info["revision"] + 1)
    return ok


def _resume(registry, target, api, channel):
    record = service.pending(registry, target, channel)
    require(record, "No earlier request was found.")
    ui.heading("Check original " + CHANNELS[channel] + " request")
    say(f"{record['action'].title()} · {record['request_id']}")
    _show_scope(record)

    def original_config(t, c):
        say("Enter the original destination again. Only the approved values can be applied.")
        return _config(t, c)

    state = service.reconcile(registry, target, api, record, _consent, original_config)
    if state == "unknown":
        say("Result unconfirmed. Check the provider and owner review history.")
        say("Stopping local tracking cannot undo a request or prevent a later delivery.")
        if ui.decide(
            "Have you independently resolved this request?",
            "Stop local tracking",
            cancel="Keep tracking",
        ):
            service.stop_tracking(registry, target, record)
            say("Local tracking stopped. No request was repeated.")
        return False
    return _report(registry, target, channel, state)


def _perform(registry, target, action, channel=None, *, as_json=False):
    if not as_json:
        ui.heading(f"{MODES[target.mode]} notifications")
        say(terminal_ui.clean(target.label))
        say("Checking the installation and its notification settings…")
    api = target.connect()
    available_api, release = support.advertised(target.mode, api.verify())
    require(available_api, support.remedy(target.mode, release, live=True))
    info = service.inventory(target, api)
    waiting = {ch: service.pending(registry, target, ch) for ch in CHANNELS}
    waiting = {ch: item for ch, item in waiting.items() if item}
    if action == "list":
        if as_json:
            print(json.dumps({**info, "local_pending": list(waiting)}, sort_keys=True))
        else:
            _show(info)
            if waiting:
                say("Check earlier requests with ocdr notifications resume.", color="33")
        return 0
    blocker = support.blocker(info, action)
    if blocker:
        raise FleetManagerError(blocker)
    if action == "setup":
        if target.mode == "fleet":
            say(
                "Fleet sends alerts for newly collected detections. No Core write access is needed."
            )
            say(
                "Core alerts continue. Using the same destination can duplicate messages.",
                color="33",
            )
        else:
            say("Only this Core will send alerts. Rule settings and existing routes still apply.")
        legacy = info.get("legacy_channels", [])
        if legacy:
            say("Managed separately · " + ", ".join(CHANNELS[c] for c in legacy))
        available = [c for c in info["supported"] if c not in legacy]
    elif action == "resume":
        available = waiting
        require(available, "No earlier notification request is waiting on this installation.")
    else:
        available = info["channels"]
        require(available, "No destination configured. Run ocdr notifications setup.")
        if action == "test":
            available = [key for key, item in available.items() if item.get("enabled", True)]
            require(
                available, "All destinations are disabled. Enable a destination before testing."
            )
    require(
        available, "There are no destinations available for this action. Check existing routes."
    )
    choices = {
        k: v + (" · configured" if action == "setup" and k in info["channels"] else "")
        for k, v in CHANNELS.items()
        if k in available
    }
    if channel:
        require(channel in choices, "This destination is unavailable for the selected action.")
        selected = [channel]
    elif action == "setup":
        selected = _many("Which integrations?", choices)
    else:
        selected = [ui.choose("Which destination?", choices)]
    if action == "resume":
        return 0 if _resume(registry, target, api, selected[0]) else 1
    require(
        not set(selected).intersection(waiting),
        "Check the earlier request with ocdr notifications resume.",
    )
    if action == "test":
        return 0 if _test(registry, target, api, selected[0], info["revision"]) else 1
    scope = {}
    if action == "setup":
        if target.mode == "fleet":
            scope["agents"] = _agents(api, info)
        scope["severities"] = _levels()
    for idx, ch in enumerate(selected):
        if idx:
            previous = info["revision"]
            info = service.inventory(target, api)
            require(
                info["revision"] == previous + 1,
                "The settings changed. Review the other integrations separately.",
            )
        if not _change(registry, target, api, info, action, ch, scope):
            if idx + 1 < len(selected):
                say("Others skipped. Check settings with ocdr notifications list.")
            return 1
    return 0


def _guard(operation):
    try:
        return operation()
    except (KeyboardInterrupt, EOFError, ui.Back):
        say("Stopped. Check ocdr notifications list before continuing any earlier request.")
        return 1
    except FleetManagerError as err:
        print(f"Notifications · {err}", file=sys.stderr)
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        IndexError,
        OSError,
        BotoCoreError,
        ClientError,
    ):
        print(
            "Notifications · Check AWS sign-in, permissions and the original request. "
            "Use ocdr notifications resume before retrying.",
            file=sys.stderr,
        )
    return 1


def _check(registry, args):
    mode = getattr(args, "mode", None)
    name = getattr(args, "name", None)
    directory = getattr(args, "directory", None)
    pin = getattr(args, "sha256", None)
    live = getattr(args, "live", False)
    results = []
    if directory is not None or pin is not None:
        require(
            mode and directory and pin and not name and not live,
            "To inspect a release, use --mode, --directory and --sha256 together without --name.",
        )
        try:
            state, release = support.package(mode, directory, pin)
        except (
            KeyError,
            AttributeError,
            TypeError,
            ValueError,
            IndexError,
            OSError,
            FleetManagerError,
        ):
            raise FleetManagerError(
                "Cannot verify this package. Check the product, directory and manifest SHA-256."
            ) from None
        source = "package"
        results.append(dict(mode=mode, status=state, version=release))
    else:
        rows = [t for t in targets.discover(registry, name=name) if not mode or t.mode == mode]
        require(
            rows,
            "No matching installations. Check ocdr list or inspect a release with --directory.",
        )
        source = "live" if live else "saved"
        if live:
            require(len(rows) == 1, "Choose one installation for --live with --mode and --name.")
        for target in rows:
            result = dict(
                mode=target.mode,
                account=target.account,
                region=target.region,
                stage=target.stage,
                name=target.name,
            )
            if live:
                api = target.connect()
                advertised, release = support.advertised(target.mode, api.verify())
                state = "unsupported"
                if advertised:
                    info = service.inventory(target, api)
                    reason = support.blocker(info, "setup")
                    state = "blocked" if reason else "available"
                    if reason:
                        result["reason"] = reason
            else:
                state, release = support.local(target)
            result.update(status=state, version=release)
            results.append(result)
    if getattr(args, "json", False):
        print(json.dumps(dict(source=source, results=results), sort_keys=True))
    else:
        ui.heading(
            {
                "live": "Live notification check",
                "saved": "Saved installation packages",
                "package": "Notification package check",
            }[source]
        )
        if not live:
            say("Offline check only. AWS access and delivery have not been tested.")
        labels = {
            "missing": "No setup API",
            "present": "Notification components found",
            "unverified": "Package unverified",
            "available": "Settings readable",
            "blocked": "Setup blocked",
            "unsupported": "No setup API",
        }
        hints = []
        for row in results:
            product = MODES[row["mode"]]
            if row["version"]:
                product += " v" + row["version"]
            if "account" in row:
                product += " · " + " · ".join(row[key] for key in ("account", "region", "stage"))
            say(terminal_ui.clean(product + " · " + labels[row["status"]]))
            if row["status"] in {"missing", "unsupported"}:
                hints.append(support.remedy(row["mode"], row["version"], live=live))
            if row.get("reason"):
                hints.append(row["reason"])
        for hint in dict.fromkeys(hints):
            say(hint, color="33")
        if source == "saved":
            say("Get NAME from ocdr list, then run ocdr notifications check --live --name NAME.")
        elif source == "live" and results[0]["status"] == "available":
            say("Run ocdr notifications setup to review destinations. No message was sent.")
    return 0 if all(row["status"] in {"present", "available"} for row in results) else 1


def run(args, registry):
    def execute():
        require(not args.deployment, "Use --name NAME after the notifications action.")
        require(
            args.task in {"list", "check"} or _interactive(),
            "Use an interactive terminal to configure, test or remove destinations.",
        )
        task = args.task or ui.choose("Notifications", TASKS)
        name = getattr(args, "name", None)
        if task == "check":
            return _check(registry, args)
        rows = targets.discover(registry, name=name)
        as_json = getattr(args, "json", False)
        mode = getattr(args, "mode", None)
        if as_json:
            require(
                len([t for t in rows if not mode or t.mode == mode]) == 1,
                "Choose one installation with --mode and --name.",
            )
        return _perform(
            registry, _select(rows, mode), task, getattr(args, "channel", None), as_json=as_json
        )

    return _guard(execute)


def _installed(registry, summary, *, fleet):
    from . import fleet_installation, fleet_wizard, regional_install

    plan = fleet_wizard.plan_args(summary)
    if fleet:
        local = fleet_installation.local_path(plan)
        from . import guided_install

        document = guided_install.read_json(local, private=True)
        require(
            document["plan_sha256"] == plan.plan_sha256, "Check the original Fleet installation."
        )
        stack_ids = {document["fleet"]["stack_id"]}
        mode = "fleet"
    else:
        _, parent = regional_install.open_parent(plan)
        fleet_targets = [row["config"].get("fleet") for row in parent["cohorts"]]
        mode = "fleet" if any(fleet_targets) else "core"
        if mode == "fleet":
            require(
                all(t and t == fleet_targets[0] for t in fleet_targets),
                "Choose one Fleet with ocdr notifications setup.",
            )
            if fleet_targets[0].get("stack_id"):
                stack_ids = {fleet_targets[0]["stack_id"]}
            else:
                # Combined plans create Fleet in the first regional child. The
                # original parent cannot contain its future physical stack ID.
                receipt = regional_install.receipt_for(
                    plan, parent, parent["cohorts"][0], create=False
                )
                require(receipt, "Check the original Fleet installation receipt.")
                child, config = receipt
                saved = fleet_installation.read_local(child, config)
                stack_ids = {saved["fleet"]["stack_id"]}
    choices = targets.discover(registry, for_install=True)
    if mode == "fleet":
        matches = [
            t for t in choices if t.mode == mode and t.row.stack_id and t.row.stack_id in stack_ids
        ]
        return [t for t in matches if t.row.source != "registry"] or matches
    deployed = {
        (row["account_id"], row["region"])
        for row in summary["targets"]
        if row["detection"] == "active" and row["deployment"] == "verified"
    }
    return [
        t
        for t in choices
        if t.mode == "core"
        and t.row.parent_path
        and t.row.parent_path.absolute() == plan.plan.absolute()
        and (t.account, t.region) in deployed
    ]


def offer(registry, summary, *, fleet=False):
    """An optional action cannot change the verified installation result."""
    if not registry or not _interactive():
        return

    def execute():
        candidates = None
        if summary.get("plan") and summary.get("plan_sha256"):
            candidates = _installed(registry, summary, fleet=fleet)
            if candidates:
                available = []
                missing = set()
                for target in candidates:
                    status, release = support.local(target)
                    if status == "missing":
                        hint = support.remedy(target.mode, release)
                        if hint not in missing:
                            say(hint, color="33")
                            missing.add(hint)
                    else:
                        available.append(target)
                if not available:
                    return 0
                candidates = available
        if not fleet:
            ui.heading("Optional · Notifications")
            say("Get alerts in Slack, Discord or another service. You can set this up later.")
            if not ui.decide(
                "Set up notifications now?", "Choose destinations", cancel="Finish for now"
            ):
                say(LATER)
                return 0
        target = _select(
            _installed(registry, summary, fleet=fleet) if candidates is None else candidates
        )
        return _perform(registry, target, "setup")

    if _guard(execute):
        say(
            "Installation status is unchanged. Run ocdr notifications check to review support.",
            color="33",
        )

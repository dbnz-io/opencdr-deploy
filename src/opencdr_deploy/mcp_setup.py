"""Guided local MCP installation and maintenance. No cloud provisioning or IAM grants."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import sys
from dataclasses import replace

from . import guided_wizard as ui
from . import mcp_clients as clients
from . import mcp_probe, sso_access, terminal_ui
from . import mcp_records as records
from . import mcp_runtime as runtime
from . import mcp_targets as targets
from .fleet_api import FleetManagerError
from .guided_install import require

ROLES = {
    "observer": "Observer · read only (recommended)",
    "triage": "Triage · investigate and update cases",
    "operator": "Operator · change rules, settings and integrations",
    "responder": "Responder · manage response roles and request rollbacks",
    "administrator": "Administrator · full management, including registry and maintenance",
}
MODES = {"fleet": "Fleet Manager", "core": "Standalone Core"}
say = ui.print_wrapped


def _interactive():
    return sys.stdin.isatty() and sys.stdout.isatty()


def _terminal():
    require(_interactive(), "Open a terminal for MCP setup or removal. Use --dry-run to inspect.")


def _manual():
    mode = ui.choose("What are you connecting to?", MODES)
    say("In AWS, open the deployment in CloudFormation. Copy its API URL from Outputs.")
    say("Include the stage at the end, for example /prod. No API key is needed.")
    while True:
        url = ui.ask("API Gateway URL").rstrip("/")
        match = re.fullmatch(
            r"https://[a-z0-9]+\.execute-api\.([a-z0-9-]+)\.amazonaws\.com/([A-Za-z0-9_-]+)",
            url,
        )
        if match:
            break
        say("Use https://API_ID.execute-api.REGION.amazonaws.com/STAGE", color="33")
    region, stage = match.groups()
    say(f"Detected Region · {region}    Stage · {stage}")
    while True:
        account = ui.ask("AWS account ID that hosts this API (12 digits)")
        if re.fullmatch(r"[0-9]{12}", account):
            break
        say("Enter the 12 digits, including leading zeros.", color="33")
    profile = _named_profile()
    selected = targets.Target(mode, account, region, stage, url, profile)
    selected.validate()
    return selected


def _named_profile():
    available = targets.profiles()
    while True:
        profile = ui.selected_profile(available)
        if not sso_access.is_managed(profile):
            return profile
        say("Choose a named AWS profile, including a named SSO profile.", color="33")


def _compatible(target):
    if not sso_access.is_managed(target.profile):
        return target
    _, version = runtime.select()
    if version and version.startswith("0.4."):
        return target
    say("This Core uses temporary SSO access. MCP 0.3 needs a named AWS profile.")
    say(f"Choose a profile with access to Core in {target.account}. Named SSO works too.")
    return replace(target, profile=_named_profile())


def _target(rows, previous=None, *, fixed=False):
    def deployment(item):
        return item.mode, item.account, item.region, item.stage, item.profile

    if previous and all(deployment(previous.target) != deployment(row) for row in rows):
        rows = [previous.target, *rows]
    if fixed and len(rows) == 1:
        selected = rows[0]
    else:
        labels = {f"item{i}": item.label for i, item in enumerate(rows)}
        if not fixed:
            labels["manual"] = "Enter a Fleet or Core connection manually"
        if not rows:
            say("No saved deployment found. Enter the connection details below.")
            return _manual()
        key = ui.choose("Choose one deployment", labels)
        if key == "manual":
            return _manual()
        selected = rows[int(key[4:])]
    if not selected.url:
        say(selected.label)
        say("The saved Core has no API URL. We can find it in AWS CloudFormation.")
        say("This checks the account, original stack, template and API. No changes to AWS.")
        if not ui.decide("Find the Core URL in AWS?", "Look up the URL", cancel="Cancel setup"):
            raise ui.Back
        return targets.resolve(selected)
    return selected


def _clients(existing):
    options = dict(clients.CLIENTS)
    if sys.platform != "darwin" and os.name != "nt":
        options.pop("claude-desktop", None)
    if existing:
        say("Currently configured · " + ", ".join(clients.CLIENTS[k] for k in existing.paths))
        say("Select every client to keep. We'll disconnect clients you leave out.")
    say("Choose one or more clients. For other apps, export a local JSON file.")
    titles = list(options.values())
    prompt = "Which AI clients should use this connection?"
    if not terminal_ui.interactive():
        ui.print_choices(titles)
        say("Enter numbers separated by spaces or commas.")
    while True:
        answer = (
            ui._menu_read(prompt, titles, multiple=True)
            if terminal_ui.interactive()
            else ui.ask(prompt)
        )
        keys = [part for part in re.split(r"[\s,]+", answer.strip()) if part]
        indexes = {str(i): key for i, key in enumerate(options, 1)}
        if keys and all(k in indexes for k in keys):
            return list(dict.fromkeys(indexes[k] for k in keys))
        say("Choose at least one listed number.", color="33")


def _label(item):
    return f"{item.name} · {item.target.label} · {item.access}"


def _pick(saved, name, *, add=False):
    if name:
        require(name in saved, "Unknown MCP connection. Run ocdr list mcp.")
        return saved[name]
    if not saved:
        return None
    if len(saved) == 1 and not add:
        return next(iter(saved.values()))
    _terminal()
    choices = {f"row{i}": _label(item) for i, item in enumerate(saved.values())}
    if add:
        choices["new"] = "Add another connection"
    selected = ui.choose("Choose an MCP connection", choices)
    return None if selected == "new" else list(saved.values())[int(selected[3:])]


def _changes(previous, current):
    old = previous.paths if previous else {}
    new = current.paths if current else {}
    for key in sorted(old.keys() | new.keys()):
        action = "Disconnect" if key not in new else "Update" if key in old else "Add"
        say(f"{action} · {clients.CLIENTS[key]}", color="36")
        say(new.get(key) or old[key], indent="    ")


def _check_profile(item, version):
    require(
        not sso_access.is_managed(item.target.profile) or version.startswith("0.4."),
        "This MCP version needs a named profile. Run ocdr mcp setup to choose one.",
    )


def _probe(item):
    say("Starting MCP and checking its tools and deployment identity…")
    try:
        result = mcp_probe.probe(item.spec, item.config)
    except mcp_probe.StatusUnavailable:
        if sso_access.is_managed(item.target.profile):
            say("If your SSO session expired, renew it and check the connection again.")
        else:
            say("For AWS SSO, renew this profile in your terminal if needed.")
            say(f"aws sso login --profile {shlex.quote(item.target.profile)}", color="36")
        raise
    say(
        f"{MODES[item.target.mode]} {result['version']} verified · "
        f"{result['profile']} · {result['tool_count']} tools",
        color="32",
    )
    if item.target.mode == "fleet":
        count = result["agent_count"]
        if count is None:
            say("Agent count unavailable. Check Fleet inventory read access.", color="33")
        else:
            say(f"Registered Core agents · {count}", color="36")
    return result


def _execute(previous, current):
    python, version = runtime.select()
    require(current.python == python, "MCP environment changed. Review setup again.")
    edits = records.review(previous, current)
    ui.heading("4 of 4 · Review MCP setup")
    say(current.name, color="36")
    if previous:
        say(f"Previous · {previous.target.label} · {previous.access}")
    say(current.target.label)
    say(current.target.url)
    say(ROLES[current.access], color="36")
    if current.access != "observer":
        say("These tools can change data when AWS allows it. Use trusted clients.", color="33")
    if version:
        say(f"Reuse MCP {version} · {python}")
    else:
        say(f"Install {runtime.PACKAGE} from PyPI into a private Python environment.")
        say(str(runtime.directory()))
    say("These client settings apply across projects for your user account.")
    say("Close the affected clients. We test MCP before editing settings.")
    say("The check reads deployment status and, for Fleet, registered agents.")
    _changes(previous, current)
    if not ui.decide("Apply these local changes?", "Set up and test MCP", cancel="Cancel"):
        say("No MCP changes made.")
        return 0
    with records.lock():
        require(records.load().get(current.name) == previous, "Connection changed. Review again.")
        require(runtime.select() == (python, version), "MCP environment changed. Review again.")
        if not version:
            say("Installing the MCP server. This can take a few minutes…")
            version = runtime.install()
            say(f"MCP {version} installed. Run ocdr remove mcp to uninstall it.", color="32")
        _check_profile(current, runtime.check(current.python))
        records.apply(edits, verify=lambda: _probe(current))
    ui.heading("MCP connection verified")
    for key, path in current.paths.items():
        if key == "other":
            say("Import this JSON into your client. Keep it on this computer.")
            say(path, color="36")
        else:
            say(f"{clients.CLIENTS[key]} configured · restart the client to load MCP.")
    say(f"Test again · ocdr mcp test --name {current.name}")
    return 0


def _setup(registry, *, name=None, reconfigure=False, rows=None):
    _terminal()
    saved = records.load()
    previous = _pick(saved, name, add=True) if reconfigure else None
    if name:
        records.valid_name(name)
    fixed = rows is not None
    if not fixed:
        rows = targets.discover(registry)
    stage = 1
    while stage > 0:
        try:
            if stage == 1:
                ui.heading("1 of 4 · Connect an AI assistant")
                say("MCP lets your AI client use OpenCDR tools through a local server.")
                if previous:
                    say(f"Reconfiguring · {previous.name}")
                target = _compatible(_target(rows, previous, fixed=fixed))
                key = name or (
                    previous.name
                    if previous
                    else f"opencdr-{target.mode}-{target.account}-{target.region}-{target.stage}"
                )
                existing = saved.get(key)
                if existing and not previous:
                    say(f"Already configured · {key}", color="33")
                    say(f"Use ocdr mcp setup --name {key} to change it.")
                    return 0
            elif stage == 2:
                ui.heading("2 of 4 · Choose access")
                say(target.label)
                say("Observer is read-only. This choice grants no new AWS permissions.")
                if existing:
                    say(f"Current access · {existing.access}")
                access = ui.choose(
                    "What can the assistant do?",
                    {k: ROLES[k] for k in target.allowed_access},
                    default="observer",
                )
            elif stage == 3:
                ui.heading("3 of 4 · Select AI clients")
                selected = _clients(existing)
            else:
                python, _ = runtime.select()
                paths = {k: str(clients.client_path(k, key)) for k in selected}
                return _execute(existing, records.Record(key, target, access, paths, python))
            stage += 1
        except ui.Back:
            stage -= 1
    return 0


def _list(saved):
    if not saved:
        say("No MCP connections configured. Run ocdr install mcp to add one.")
        if runtime.managed():
            say("A private environment remains. Run ocdr remove mcp to uninstall it.")
        return 0
    rows = [("NAME", "SERVICE", "ACCOUNT", "REGION", "STAGE", "AWS PROFILE", "ACCESS", "CLIENTS")]
    for item in saved.values():
        t = item.target
        rows.append(
            (
                item.name,
                t.mode,
                t.account,
                t.region,
                t.stage,
                t.profile,
                item.access,
                ", ".join(item.paths),
            )
        )
    widths = [max(map(len, col)) for col in zip(*rows, strict=True)]
    if sys.stdout.isatty() and sum(widths) + 14 > shutil.get_terminal_size().columns:
        for item in saved.values():
            say(item.name, color="36")
            say(item.target.label)
            say(f"{item.access} · {', '.join(item.paths)}")
    else:
        for row in rows:
            print("  ".join(x.ljust(w) for x, w in zip(row, widths, strict=True)).rstrip())
    return 0


def _remove(args, saved):
    require(not args.aws and not args.delete_data, "MCP removal is local. Omit AWS and data flags.")
    item = _pick(saved, args.name)
    private = runtime.managed()
    if not item and not private:
        say("No managed MCP connections or private environment to remove.")
        return 0
    ui.heading("Remove MCP · local changes only")
    if item:
        say(_label(item))
        _changes(item, None)
        say("Remove the saved MCP connection. Fleet, Core and AWS resources stay in place.")
        if "other" in item.paths:
            say("Remove any manually imported entry in the other client yourself.")
    edits = records.review(item, None) if item else []
    can_uninstall = private and len(saved) <= 1 and not args.local
    if can_uninstall:
        say(f"Private MCP environment · {runtime.directory()}")
    elif not item:
        say("No saved connections. Omit --local to review uninstalling the private environment.")
        return 0
    elif len(saved) > 1:
        say("Other connections still need MCP. The server will stay installed.")
    elif not private:
        say("The shared Python installation will stay in place.")
    if args.dry_run:
        say("Dry run · no files changed.")
        return 0
    _terminal()
    if item and can_uninstall:
        selection = ui.choose(
            "What should be removed?",
            {
                "connection": "Disconnect this server and keep MCP installed",
                "all": "Disconnect and uninstall the private MCP environment",
                "cancel": "Cancel",
            },
        )
        if selection == "cancel":
            return 0
        uninstall = selection == "all"
    else:
        uninstall = not item
    if not ui.decide(
        "Confirm local removal?",
        "Uninstall private MCP" if uninstall else "Disconnect MCP",
        cancel="Cancel",
    ):
        return 0
    with records.lock():
        require(records.load() == saved, "Saved connections changed. Review removal again.")
        records.apply(edits)
        if item:
            say("MCP disconnected. Restart clients to stop existing sessions.", color="32")
        if uninstall:
            runtime.uninstall()
            say("Private MCP environment removed.", color="32")
    return 0


def _check(saved, args):
    from . import cli

    if args.name:
        saved = {args.name: _pick(saved, args.name)}
    if not saved:
        if args.mcp_command == "status" and not runtime.managed():
            return cli.cmd_mcp(args)
        say("No configured connection to check. Run ocdr install mcp.")
        return 1
    failed = False
    for item in saved.values():
        ui.heading(item.name)
        say(item.target.label)
        try:
            version = item.verify()
            _check_profile(item, version)
            say(f"MCP {version} · {', '.join(clients.CLIENTS[k] for k in item.paths)}")
            if args.mcp_command == "test":
                say("Testing server startup, tool permissions and a read-only status request.")
            report = _probe(item)
            if item.target.mode == "fleet" and report["agent_count"] is None:
                failed = True
        except (FleetManagerError, OSError) as error:
            failed = True
            say(
                str(error)
                if isinstance(error, FleetManagerError)
                else "Check access to the local settings files.",
                color="33",
            )
            say(f"Review this connection with ocdr mcp setup --name {item.name}")
    return int(failed)


def _guard(operation):
    try:
        return operation()
    except (ui.Back, EOFError, KeyboardInterrupt):
        say("MCP setup stopped. Check saved connections with ocdr list mcp.")
        return 0
    except FleetManagerError as error:
        say(f"MCP · {error}", color="33")
    except (OSError, ValueError):
        say("MCP · Check local settings, file permissions and the selected deployment.", color="33")
    return 1


def start(registry):
    return _guard(lambda: _setup(registry))


def run(args, registry):
    def execute():
        require(not args.deployment, "Choose a connection with ocdr list mcp.")
        if args.command == "install" and args.dry_run:
            ui.heading("MCP setup · local discovery only")
            choices = targets.discover(registry)
            if not choices:
                say("No saved deployment found. Use manual entry in ocdr install mcp.")
            for target in choices:
                say(target.label)
            say("Manual entry is available. No AWS calls or local changes.")
            return 0
        if args.command == "install" or (args.command == "mcp" and args.mcp_command == "setup"):
            return _setup(registry, name=args.name, reconfigure=args.command == "mcp")
        saved = records.load()
        if args.command == "list":
            return _list(saved)
        if args.command == "remove":
            return _remove(args, saved)
        return _check(saved, args)

    return _guard(execute)


def offer(registry, summary, *, fleet=False):
    """Never turn an optional configuration problem into an installation failure."""
    if not _interactive():
        return

    def execute():
        mode = "fleet" if fleet else "core"
        available = [t for t in targets.discover(registry, summary=summary) if t.mode == mode]
        if not available:
            if fleet:
                say("No matching Fleet connection. Use ocdr install mcp to choose manually.")
            return 0
        if not fleet:
            ui.heading("Optional · Connect an AI assistant")
            say("Use Codex, Claude or Cursor to inspect this Core. Observer access is read-only.")
            if not ui.decide("Configure MCP now?", "Choose AI clients", cancel="Do this later"):
                say("Whenever you're ready, run ocdr install mcp.")
                return 0
        return _setup(registry, rows=available)

    if _guard(execute):
        say("Your deployment is unchanged. Retry with ocdr install mcp.", color="33")

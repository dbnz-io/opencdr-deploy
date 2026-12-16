"""Guided settings shared by first install and post-install configuration."""

from __future__ import annotations

import json
import re

from . import artifacts, terminal_ui
from . import core_config as config
from . import core_config_packages as packages
from . import core_config_presets as presets
from . import guided_wizard as ui
from .fleet_api import FleetManagerError
from .guided_install import require

say = ui.print_wrapped
GROUPS = {
    "events": ("Event sources", ("cloudtrail", "disabled_sources", "guardduty")),
    "monitor": ("Observability", ("xray", "custom_metrics", "alarm_actions", "alarm_email")),
    "protection": ("Security and recovery", ("recovery",)),
    "storage": ("Storage and retention", ("archive", "log_days", "replay_days")),
    "cost": ("Cost controls", ("budget_usd",)),
}
HELP = {
    "cloudtrail": "Accept supported AWS CloudTrail events. This leaves your AWS trails unchanged.",
    "guardduty": "Process findings from GuardDuty. The detector must already be sending findings.",
    "disabled_sources": (
        "Choose which CloudTrail services Core processes. Service filters run inside "
        "Core. AWS logging, transport and invocation charges can still apply."
    ),
    "xray": "Trace API and Lambda requests for troubleshooting. X-Ray may add AWS charges.",
    "custom_metrics": (
        "Publish OpenCDR metrics to CloudWatch. If disabled, dashboards and "
        "associated alarms may have missing data. AWS service metrics and logs "
        "continue."
    ),
    "alarm_actions": (
        "Allow operational alarms to trigger actions. Security detection "
        "notifications are configured separately."
    ),
    "alarm_email": (
        "Subscribe one address to operational alarms. AWS may ask the recipient to "
        "confirm. This address is stored in the deployment plan."
    ),
    "archive": (
        "Deliver new stream records to the S3 archive. Delivery and storage can incur "
        "charges. Turning delivery off keeps existing archive data."
    ),
    "log_days": (
        "Days to keep CloudWatch logs. Reducing retention can permanently expire older logs."
    ),
    "replay_days": (
        "Days of detection history available for replay. A shorter window can expire older entries."
    ),
    "recovery": (
        "Extend DynamoDB point-in-time recovery to additional Core tables. Recovery "
        "storage can cost extra. Removing protection later needs separate review."
    ),
    "budget_usd": (
        "Monthly AWS budget alert per deployment in USD. An alert does not limit spending."
    ),
}


def multi(prompt, options, *, initial=()):
    keys = list(options)
    require(keys, "No eligible items found.")
    titles = list(options.values())
    rich = terminal_ui.interactive()
    if not rich:
        ui.print_choices(titles)
        say("Enter numbers separated by spaces, or type all.")
    while True:
        if rich:
            reply = terminal_ui.menu(
                prompt,
                titles,
                multiple=True,
                initial={i for i, k in enumerate(keys) if k in initial},
            )
            if reply == "/back":
                raise ui.Back
            if reply == "/exit":
                raise EOFError
        else:
            reply = ui.ask(prompt)
        if reply.casefold() == "all":
            return keys
        values = re.split(r"[\s,]+", reply.strip())
        choices = {str(i): k for i, k in enumerate(keys, 1)}
        if values and all(v in choices for v in values):
            return list(dict.fromkeys(choices[v] for v in values))
        say("Choose one or more listed numbers.", color="33")


def _label(key, values):
    if key not in values:
        return "Varies by target"
    if key == "disabled_sources":
        return f"{len(config.SOURCES) - len(values[key])} of {len(config.SOURCES)} services"
    return config.display(key, values[key])


def _title(key):
    if key == "disabled_sources":
        return "CloudTrail services"
    return config.FIELDS[key].title


def _change(key, values):
    field = config.FIELDS[key]
    ui.heading(field.title if key != "disabled_sources" else "CloudTrail services to monitor")
    say(HELP[key])
    say(f"Current selection · {_label(key, values)}", color="36")
    if field.kind is bool:
        result = ui.choose(
            "Choose a setting", {"keep": "Keep current selection", "on": "On", "off": "Off"}
        )
        if result != "keep":
            return {key: result == "on"}
    elif key == "disabled_sources":
        say(
            "Select the services to keep. To stop all CloudTrail intake, turn CloudTrail "
            "events off."
        )
        current = (
            [k for k in config.SOURCES if k not in values.get(key, ())] if key in values else []
        )
        selected = multi("Services to keep", config.SOURCES, initial=current)
        return {key: sorted(config.SOURCES.keys() - set(selected))}
    elif key == "log_days":
        options = {
            "keep": "Keep current selection",
            **{f"days-{d}": config.display(key, d) for d in config.LOG_DAYS},
        }
        selected = ui.choose("Keep logs for", options)
        if selected != "keep":
            return {key: int(selected.removeprefix("days-"))}
    else:
        numeric = field.kind is int
        if numeric:
            low, high = field.bounds
            say(f"Choose {low} to {high}. Press Enter to keep the current selection.")
        else:
            say("Enter an email, type clear for no subscription or press Enter to keep it.")
        while True:
            text = ui.ask(field.title)
            if not text:
                return {}
            try:
                if numeric:
                    require(re.fullmatch(r"[0-9]{1,8}", text), "Enter a whole number.")
                    value = int(text)
                else:
                    value = "" if text == "clear" else text
                return config.validate({key: value}, stackset=False)
            except FleetManagerError as exc:
                say(str(exc), color="33")
    return {}


def _summary(section, keys, values):
    if section == "events":
        cloud = (
            _label("disabled_sources", values)
            if values.get("cloudtrail")
            else _label("cloudtrail", values)
        )
        return f"CloudTrail {cloud} · GuardDuty {_label('guardduty', values)}"
    return " · ".join(f"{_title(k)} {_label(k, values)}" for k in keys[:2])


def _section(section, available, base, changes):
    title, fields = GROUPS[section]
    keys = [k for k in fields if k in available]
    while True:
        values = {**base, **changes}
        ui.heading(title)
        if section == "protection":
            say(
                "The release sets the storage protection profile. Extra backups keep table "
                "and bucket retention unchanged."
            )
        choices = {k: f"{_title(k)} · {_label(k, values)}" for k in keys}
        choices["done"] = "Back to Core settings"
        try:
            key = ui.choose("What would you like to change?", choices)
            if key == "done":
                break
            changes.update(_change(key, values))
        except ui.Back:
            break


def warnings(values, before=None):
    messages = []
    if values.get("cloudtrail") is False and values.get("guardduty") is False:
        messages.append(
            "Both native event inputs are off. Rules that rely on them cannot receive new events."
        )
    if (
        values.get("disabled_sources")
        or values.get("cloudtrail") is False
        or values.get("guardduty") is False
    ):
        messages.append(
            "Excluded inputs can leave detection rules without data. Check coverage with "
            "ocdr rules coverage."
        )
    if values.get("alarm_actions") is False:
        messages.append("Operational alarm actions are off.")
    if values.get("custom_metrics") is False:
        messages.append("Core custom metrics are off. Dashboards and alarms may lack data.")
    if any(values.get(k) for k in ("archive", "recovery", "xray")):
        messages.append("Archiving, additional backups and tracing can increase AWS charges.")
    if before and any(
        k in values and k in before and values[k] < before[k] for k in ("log_days", "replay_days")
    ):
        messages.append("Shorter retention can permanently expire existing logs or replay data.")
    for message in messages:
        say(message, color="33")
    return messages


def _import(validate):
    path = ui.ask("Path to your Core settings preset")
    if not path:
        return None
    result = presets.load(path)
    validate(result)
    for line in config.describe(result):
        say(line)
    return result if ui.decide("Use these settings?", "Use preset", cancel="Go back") else None


def _save(values):
    if not values:
        say("Choose settings before saving a preset.", color="33")
        return
    say("Save shared settings to a private YAML file. This excludes AWS accounts and profiles.")
    if values.get("alarm_email"):
        say("This preset will include the operational alarm email.", color="33")
    path = ui.ask("New preset file path (Enter to cancel)")
    if path:
        say(f"Saved · {presets.save(path, values)}", color="32")


def edit(base, available, validate, *, installing=False, catalog=None, initial=None):
    """Collect one patch. Unchanged values stay per target even in mixed fleets."""
    changes = dict(initial or {})
    while True:
        values = {**base, **changes}
        ui.heading("Customize Core" if installing else "Review Core settings")
        choices = {}
        for section, (name, fields) in GROUPS.items():
            keys = [k for k in fields if k in available]
            if keys:
                choices[section] = f"{name} · {_summary(section, keys, values)}"
        if catalog:
            choices["package"] = "Detection package · " + packages.label(
                catalog, changes.get("package")
            )
        choices.update(
            {
                "load": "Load a saved preset",
                "save": "Save current settings as a preset",
                "reset": "Discard my changes",
                "done": "Review my selection",
            }
        )
        if not installing:
            choices["cancel"] = "Exit without changes"
        selected = ui.choose("Choose a section", choices)
        try:
            if selected in GROUPS:
                _section(selected, available, base, changes)
            elif selected == "package":
                selected_id = packages.choose(catalog, changes.get("package"))
                if selected_id:
                    changes["package"] = selected_id
                    packages.preview(catalog, selected_id, config.disabled(values))
                else:
                    changes.pop("package", None)
            elif selected == "load":
                loaded = _import(validate)
                if loaded:
                    changes = loaded
            elif selected == "save":
                _save({k: v for k, v in values.items() if k in available or k in config.EXTRA})
            elif selected == "reset":
                changes.clear()
            elif selected == "cancel":
                return None
            elif selected == "done":
                if changes:
                    validate(changes)
                if installing:
                    for line in config.describe(changes):
                        say(line)
                    warnings(values)
                    if desired := changes.get("package"):
                        affected = packages.preview(catalog, desired, config.disabled(values))
                        if affected and not ui.decide(
                            "Keep this package with reduced coverage?",
                            "Keep these exclusions",
                            cancel="Review event sources",
                        ):
                            continue
                return changes
        except ui.Back:
            continue
        except FleetManagerError as exc:
            say(str(exc), color="33")


def install(cohorts, topology):
    """One selection for all deployment targets, pinned into every child plan."""
    target = cohorts[0]["config"]["core"]
    path, pin = target["release_directory"], target["release_sha256"]
    manifest, template = artifacts.load_release(path, pin)
    require(manifest["product"] == "opencdr", "Choose an OpenCDR Core release.")
    available = config.supported(template)
    if not available:
        say("This release has fixed infrastructure settings. Review rules after activation.")
        return
    stackset = cohorts[0]["config"]["mode"] == "organization"
    defaults = config.current(template, {})
    initial_key = f"core-settings-v1-{pin}"

    def collect():
        ui.heading("Core configuration")
        total = sum(len(c["members"]) for c in cohorts)
        say(f"Core {manifest['version']} · {total} deployment targets")
        protection = config.output(template, "CoreSecurityProfile")
        if protection in ("standard", "hardened"):
            say(f"Storage protection · {protection} · fixed by this release")
        if topology == "forward":
            say("The same event source choices apply to the home Core and its forwarding Regions.")
        if stackset:
            say(
                "All selected members start with these settings. Review overrides later with "
                "ocdr configure fleet."
            )
        if "cloudtrail" not in defaults:
            say(
                "This version has fixed event and monitoring settings. A newer Core release "
                "is needed to change them."
            )
        else:
            say(f"{_summary('events', [], defaults)} · X-Ray {_label('xray', defaults)}")
        while True:
            choice = ui.choose(
                "How would you like to configure Core?",
                {
                    "default": "Recommended · use the release defaults",
                    "custom": "Customize settings and detection coverage",
                    "load": "Load a saved configuration preset",
                },
                default="default",
            )
            if choice == "default":
                return "{}"
            try:
                catalog = packages.load(path, pin)

                def validate(values, catalog=catalog):
                    config.parameters(values, template, stackset=stackset)
                    if package := values.get("package"):
                        packages.label(catalog, package)

                loaded = _import(validate) if choice == "load" else None
                if choice == "load" and not loaded:
                    continue
                selected = edit(
                    defaults, available, validate, installing=True, catalog=catalog, initial=loaded
                )
                return json.dumps(selected, sort_keys=True)
            except ui.Back:
                continue
            except FleetManagerError as exc:
                say(str(exc), color="33")

    try:
        chosen = json.loads(ui.saved(initial_key, collect))
    except (ValueError, TypeError):
        raise FleetManagerError("Core settings in the draft are invalid. Start over.") from None
    if chosen == {}:
        return
    normalized = config.validate(chosen, stackset=stackset)
    config.parameters(normalized, template, stackset=stackset)
    if package := normalized.get("package"):
        packages.label(packages.load(path, pin), package)
    for cohort in cohorts:
        core = cohort["config"]["core"]
        require(core["release_sha256"] == pin, "Review settings for each Core release separately.")
        core["configuration"] = normalized.copy()


def show_plan(cohorts):
    settings = cohorts[0]["config"]["core"].get("configuration")
    if settings:
        ui.heading("Core settings · all planned targets")
        for line in config.describe(settings):
            say(line)
        warnings(settings)
    else:
        say("Core settings · release defaults")

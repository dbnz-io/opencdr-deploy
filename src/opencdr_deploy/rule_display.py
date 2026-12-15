"""Shared, credential-free views of the local catalog and live Core observations."""

from . import guided_wizard as ui
from .guided_packages import source_names
from .terminal_ui import clean

say = ui.print_wrapped


def flag(value):
    return "on" if value is True else "off" if value is False else "—"


def _route(row, agent, info):
    if row["enabled"] is False:
        return "disabled", []
    if row["notify"] is False:
        return "rule-off", []
    if row.get("fleet_source") == "guardduty":
        return "guardduty-off", []
    if not info or row["enabled"] is not True or row["notify"] is not True:
        return "unknown", []
    if not info["collection_enabled"]:
        return "collection-off", []
    if not info["channels"]:
        return "no-channel", []
    if row["severity"] == "UNKNOWN":
        return "unknown", []
    severity = "INFORMATIONAL" if row["severity"] == "INFO" else row["severity"]
    channels = sorted(
        name
        for name, item in info["channels"].items()
        if ("*" in item["agents"] or agent in item["agents"]) and severity in item["severities"]
    )
    if not channels:
        return "filtered", []
    return ("eligible" if row.get("fleet_source") == "other" else "conditional"), channels


def fleet_routes(report, agent, info):
    report["fleet_collection"] = info and info["collection_enabled"]
    if info is None:
        report["warnings"].append(
            "Fleet alert settings unavailable. Check Fleet Manager access and version."
        )
    for row in report["rules"]:
        row["fleet_notification"], row["fleet_channels"] = _route(row, agent, info)


def catalog(data, package=None):
    ui.heading("Detection packages")
    say("Defaults in this release. Installing a package applies it to new events.")
    for item in data["packages"]:
        say(f"{clean(item['title'])} · {item['id']} · v{item['version']}", color="1;36")
        say(f"{item['enabled_rule_count']} enabled · {item['notify_rule_count']} set to notify")
    if package:
        ui.heading("Included rules")
        for row in data["rules"]:
            say(f"{row['rule_id']} · {row['severity']} · Notify {flag(row['notify'])}", color="36")
            say(clean(row["title"]))
            say("Needs " + (source_names(row["sources"]) or "source review"))
            if row["known_ingestion_issue"]:
                say("Check event collection for this rule.", color="33")
    else:
        say("Add --package ID to see its rules and event sources.")


def _route_text(row, prefix):
    names = ", ".join(row[prefix + "channels"])
    label = {
        "eligible": "Allowed by current settings",
        "unknown": "Settings unavailable or rule source unverified",
        "conditional": "Depends on the event and routing settings",
        "disabled": "Rule disabled",
        "rule-off": "Muted for this rule",
        "global-off": "Core alerts turned off",
        "guardduty-off": "GuardDuty forwarding excluded",
        "filtered": "Excluded by the destination filters",
        "no-channel": "No destination configured",
        "collection-off": "Collection turned off",
    }[row[prefix + "notification"]]
    return label + (f" ({names})" if names else "")


def report(task, data):
    rows = data["rules"]
    fleet = "fleet_collection" in data
    if data["inventory_state"] != "read":
        say("Rules unavailable. The number installed is unknown.", color="33")
    elif not rows:
        say("No rules stored. Run ocdr rules install to choose a package.")
    else:
        enabled = sum(r["enabled"] is True for r in rows)
        observed = sum(r["evaluator"] == "observed" for r in rows)
        loaded = f"{observed} observed by an evaluator"
        if data["runtime"] == "unknown" and not observed:
            loaded = "Evaluator status unknown"
        say(
            f"{len(rows)} stored · {enabled} enabled · {loaded}",
            color="1;36",
        )
        for package in data["packages"]:
            if package["state"] == "stored":
                say(f"Matches {clean(package['title'])} v{package['version']}")
        if data["packages"] and not any(p["state"] == "stored" for p in data["packages"]):
            say("No exact package match. Local edits can change the match.")
        if task == "status":
            say(f"Evaluator status · {data['runtime']}")
            settings = data["notifications"]
            say(
                f"Core alerts · {settings['state']}"
                + (" · " + ", ".join(settings["channels"]) if settings["channels"] else "")
            )
            if fleet:
                say(f"Fleet collection · {flag(data['fleet_collection'])}")
            say("Use ocdr rules coverage to check sources and alert routing.")
        else:
            for r in rows:
                say(
                    f"{r['rule_kind']}:{r['rule_id']} · {r['severity']} · rev {r['rev'] or '—'}",
                    color="36",
                )
                if r["title"] != r["rule_id"].replace("_", " "):
                    say(clean(r["title"]))
                say(
                    f"Enabled {flag(r['enabled'])} · Notify {flag(r['notify'])} · "
                    f"Evaluator {r['evaluator']}"
                    + (" · Response configured" if r["response"] else "")
                )
                if task == "coverage":
                    say(
                        f"Source {r['source_status']} · "
                        + (source_names(r["sources"]) or "requirements unknown")
                    )
                    say("Core alerts · " + _route_text(r, ""))
                    if fleet:
                        say("Fleet alerts · " + _route_text(r, "fleet_"))
            if task == "coverage":
                for sample in data["sources"]:
                    say(
                        f"{sample['source']} · {sample['region']} · "
                        f"{sample['outcome']} · {sample['observed_at']}"
                    )
                say("Samples are historical. Unknown means we lack evidence for this source.")
                say("Use ocdr notifications test to check delivery separately.")
                if fleet:
                    say("Fleet skips GuardDuty findings and forwards only new live detections.")
    for warning in data["warnings"]:
        say(warning, color="33")


def changes(plan):
    for row in plan["summary"]:
        parts = []
        for label, key in (("Enabled", "enabled"), ("Notify", "notify"), ("Version", "version")):
            before = row["before_" + key]
            after = row[key]
            if before != after:
                show = (
                    flag
                    if key != "version"
                    else lambda value: clean(str(value)) if value is not None else "—"
                )
                parts.append(f"{label} {show(before)} → {show(after)}")
        say(
            f"{row['action'].capitalize()} {row['rule_kind']}:{row['rule_id']} · "
            + " · ".join(parts),
            color="36",
        )
    for row in plan.get("skipped", []):
        say(f"Skipped {row['rule_kind']}:{row['rule_id']} · {row['reason']}", color="33")
    if not plan["summary"]:
        say("No changes to apply.")

"""Read-only package selection and source impact for the reviewed Core release."""

from __future__ import annotations

import re
import zipfile
from pathlib import Path

from . import artifacts, detection_packages, guided_packages, rule_status
from . import guided_wizard as wizard
from .fleet_api import FleetManagerError
from .guided_install import require


def load(directory, pin):
    """Derive requirements from the selected release, never a local rules checkout."""
    try:
        manifest, _ = artifacts.load_release(directory, pin)
        require(manifest["product"] == "opencdr", "Choose a Core release for detection packages.")
        with zipfile.ZipFile(Path(directory) / "runtime.zip") as archive:
            if detection_packages.ASSET not in archive.namelist():
                return None
        return rule_status.load_catalog(directory, manifest["files"]["runtime.zip"])
    except FleetManagerError:
        raise
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, zipfile.BadZipFile) as error:
        raise FleetManagerError("Could not verify the selected Core package catalog.") from error


def _profile(catalog, package):
    require(catalog, detection_packages.UNSUPPORTED)
    profile = guided_packages._profiles(catalog).get(package)
    require(profile, "Choose a detection package available in this Core release.")
    return profile


def label(catalog, package):
    if not package:
        return "Choose after installation" if catalog else "Unavailable in this release"
    return guided_packages.package_label(_profile(catalog, package), catalog)


def choose(catalog, current=None):
    """Save a preference. Applying rules still requires a separate review on live Core."""
    if not catalog:
        wizard.print_wrapped(detection_packages.UNSUPPORTED, color="33")
        return None
    result = guided_packages._choose(catalog, preferred=current, planning=True)
    return None if result == "later" else result


def _cloudtrail_services(document):
    """Only explicit, matching API service conditions identify a specific AWS source."""
    sources = set()
    for condition in document.get("conditions", []):
        if not isinstance(condition, dict) or condition.get("field") != "api.service":
            continue
        op, value = condition.get("op"), condition.get("value")
        if op == "equals":
            values = [value]
        elif op == "in" and isinstance(value, list):
            values = value
        else:
            continue
        for item in values:
            if not isinstance(item, str):
                continue
            match = re.fullmatch(r"([a-z0-9-]+)\.amazonaws\.com", item)
            if match:
                sources.add("aws." + match[1])
    return sources


def rule_inputs(profile, document):
    """A rule's own category, plus any service filter relevant to that category."""
    for row in profile.get("telemetry_requirements", []):
        if row.get("rule_id") == document["rule_id"]:
            sources = set(row["telemetry"])
            if any(s.startswith("cloudtrail-") for s in sources):
                sources |= _cloudtrail_services(document)
            return sources
    return set()


def _impact(catalog, profile, disabled):
    from .core_config import SOURCES

    affected = []
    unknown = []
    for change in detection_packages.operation(catalog, profile)["changes"]:
        key = change["id"]
        inputs = rule_inputs(profile, change["document"])
        if not inputs:
            unknown.append(key)
            continue
        services = {s for s in inputs if s.startswith("aws.")}
        missing = (inputs - services) & disabled
        partial = False
        if not missing and any(s.startswith("cloudtrail-") for s in inputs):
            if services:
                missing |= services & disabled
                partial = bool(services - disabled)
            else:
                # Broad rules (such as root activity) can still receive other events.
                missing = SOURCES.keys() & disabled
                partial = bool(SOURCES.keys() - disabled)
        if missing:
            affected.append((key, missing, partial))
    return affected, unknown


def preview(catalog, package, disabled=()):
    """Explain missing inputs without inferring source delivery from AWS settings."""
    if not package:
        wizard.print_wrapped("Choose a detection package to check which rules need these sources.")
        return ()
    profile = _profile(catalog, package)
    say = wizard.print_wrapped
    say(label(catalog, package), color="36")
    sources = {
        source for row in profile.get("telemetry_requirements", []) for source in row["telemetry"]
    }
    if sources:
        guided_packages._sources(profile)
    if "cloudtrail-data-events" in sources:
        say("Check CloudTrail data logging for the selected resources. AWS charges may apply.")
    result = report_impact(catalog, profile, disabled)
    say("Check actual event delivery in each account and Region after installation.")
    return result


def report_impact(catalog, profile, disabled):
    affected, unknown = _impact(catalog, profile, set(disabled))
    say = wizard.print_wrapped
    if unknown:
        noun = "rule" if len(unknown) == 1 else "rules"
        say(f"Source requirements unavailable for {len(unknown)} {noun}.", color="33")
    if disabled and not affected and not unknown:
        say("No conflicts found between these exclusions and the listed rule requirements.")
    if affected:
        say(
            f"Disabled sources affect {len(affected)} of {profile['rule_count']} "
            f"{'rule' if profile['rule_count'] == 1 else 'rules'}.",
            color="33",
        )
        for name, missing, partial in affected:
            detail = guided_packages.source_names(missing)
            if partial:
                detail += " · possible partial coverage"
            say(f"{name} · {detail}", indent="    ")
    return tuple(name for name, _, _ in affected)

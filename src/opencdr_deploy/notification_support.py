"""Local package evidence and live notification setup checks. No provider calls."""

import re
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from . import artifacts, release_builder
from . import guided_install as guide
from .fleet_api import FleetManagerError

PRODUCTS = {"core": "Core", "fleet": "Fleet Manager"}
MODULES = {
    "core": {
        "src/handlers/notifications.py",
        "src/handlers/notification_authority.py",
        "src/notifier/managed.py",
    },
    "fleet": {
        "opencdr_fleet/notifications.py",
        "opencdr_fleet/notification_delivery.py",
        "opencdr_fleet/notification_review.py",
        "opencdr_fleet/notification_channels.py",
    },
}
UNKNOWN = "unverified", None


def version(value):
    if (
        isinstance(value, str)
        and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", value)
        and len(value) <= 64
    ):
        return value
    return None


def inspect_package(mode, directory, manifest, template):
    try:
        return _components(mode, directory, manifest, template)
    except (
        AttributeError,
        TypeError,
        ValueError,
        KeyError,
        OSError,
        BadZipFile,
        FleetManagerError,
    ):
        return UNKNOWN


def _components(mode, directory, manifest, template):
    """Inspect an already digest-checked release. Only a live call can verify access."""
    label = version(manifest["version"])
    with ZipFile(Path(directory) / "runtime.zip") as archive:
        entries = archive.infolist()
        if len(entries) != len({item.filename for item in entries}):
            return "unverified", label
        files = {item.filename for item in entries if item.file_size > 0}
    required = MODULES[mode]
    if not required.intersection(files):
        return "missing", label
    if not required.issubset(files):
        return "unverified", label
    resources = template["Resources"]
    handler = "src.handlers.api.lambda_handler" if mode == "core" else "opencdr_fleet.handlers.api"
    admin = [
        item["Properties"].get("Environment", {}).get("Variables", {})
        for item in resources.values()
        if item.get("Type") == "AWS::Lambda::Function"
        and item["Properties"].get("Handler") == handler
    ]
    if mode == "fleet":
        wired = release_builder.notification_stream(resources) and any(
            env.get("NOTIFICATION_TABLE") == {"Ref": "NotificationTable"} for env in admin
        )
    else:
        notifier = resources.get("NotifierLambdaFunction", {})
        wired = (
            any(
                env.get("OPENCDR_MANAGEMENT_ACCESS") == "administrator"
                and env.get("OPENCDR_REVIEW_ENFORCEMENT") == "true"
                and env.get("NOTIFICATION_TEST_FUNCTION")
                == {"Fn::GetAtt": ["NotifierLambdaFunction", "Arn"]}
                for env in admin
            )
            and notifier.get("Type") == "AWS::Lambda::Function"
            and notifier["Properties"].get("Handler") == "src.handlers.notifier.lambda_handler"
        )
    return ("present" if wired else "unverified"), label


def package(mode, directory, pin):
    manifest, template = artifacts.load_release(directory, pin)
    guide.require(
        manifest["product"] == guide.PRODUCTS[mode], "Choose the matching product for this package."
    )
    return inspect_package(mode, directory, manifest, template)


def saved(mode, path, digest):
    try:
        record = guide.read_plan(path, digest)[mode]
        return package(mode, record["release_directory"], record["release_sha256"])
    except (
        AttributeError,
        IndexError,
        TypeError,
        ValueError,
        KeyError,
        OSError,
        BadZipFile,
        FleetManagerError,
    ):
        return UNKNOWN


def local(target):
    row = getattr(target, "row", None)
    if row is None or row.source not in {"guided", "stackset"}:
        return UNKNOWN
    return saved(target.mode, row.path, row.plan_sha256)


def remedy(mode, release, *, live=False):
    product = PRODUCTS[mode]
    if release:
        product += f" v{release}"
    explanation = (
        "does not advertise compatible notification management."
        if live
        else "lacks notification management in this package."
    )
    if mode == "core":
        action = (
            "Upgrade Core for standalone alerts. For centralized alerts, "
            "check Fleet Manager instead."
        )
    else:
        action = (
            "Upgrade Fleet Manager for centralized alerts. Keep your existing Core installations."
        )
    return f"{product} {explanation} {action}"


def advertised(mode, report):
    release = version(report.get("core_version" if mode == "core" else "version"))
    capabilities = report.get("capabilities")
    guide.require(
        isinstance(capabilities, dict),
        "Cannot verify the service capabilities. Check administrator access.",
    )
    return capabilities.get("notifications") == "1.0.0", release


def blocker(info, action):
    """Match authoritative service restrictions before collecting destination secrets."""
    if action in {"test", "setup"} and info.get("collection_enabled") is False:
        return "Enable detection collection on this Fleet first. Run ocdr install core to resume."
    if action in {"setup", "remove"} and info.get("legacy_webhook_migration_required"):
        return "Ask the Core owner to migrate the existing webhook before changing destinations."
    if action == "setup":
        if info.get("review_setup") == "blocked":
            return "Ask the Core owner to check your notification review access."
        if info.get("global_enable_blocked") or (
            info.get("notifications_enabled") is False
            and any(channel.get("enabled") for channel in info["channels"].values())
        ):
            return "Core alerts are switched off. Review enabled routes with your Core owner."
        if not set(info["supported"]).difference(info.get("legacy_channels", [])):
            return "The Core owner must migrate an existing route before adding a destination."
    return None

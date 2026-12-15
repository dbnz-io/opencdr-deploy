"""Discover stable GitHub releases. Only locally reviewed commits can be built."""

import json
import re
from http.client import HTTPException
from pathlib import Path
from urllib.request import Request

from . import component_source
from .fleet_api import FleetManagerError, open_request
from .guided_release_index import PRODUCTS

_LIMIT = 2_000_000
_TAG = re.compile(r"v(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")
OTHER = "Choose another version"
LOCAL = "Build from a local source repository"
NEARBY = "Review detected Core checkout"
DIRECTORY = "Use a reviewed release directory"
BACK = "Back"
EXIT = "Save and exit"


def _versions(tags):
    return sorted(tags, key=lambda t: tuple(map(int, t[1:].split("."))), reverse=True)


def published(part):
    """Names are informative only. Never follow a URL or use a commit from the response."""
    repository = "dbnz-io/" + PRODUCTS[part]
    request = Request(
        f"https://api.github.com/repos/{repository}/releases?per_page=100",
        headers={"Accept": "application/vnd.github+json", "User-Agent": "opencdr-deploy"},
    )
    try:
        with open_request(request, timeout=5) as response:
            body = response.read(_LIMIT + 1)
            if response.code != 200 or len(body) > _LIMIT:
                return None
            rows = json.loads(body)
        if not isinstance(rows, list) or len(rows) > 100:
            return None
        tags = set()
        for row in rows:
            if row["draft"] is not False or row["prerelease"] is not False:
                continue
            tag = row["tag_name"]
            if not _TAG.fullmatch(tag):
                continue
            if row["html_url"] != f"https://github.com/{repository}/releases/tag/{tag}":
                return None
            tags.add(tag)
        return _versions(tags)
    except (ValueError, KeyError, TypeError, OSError, HTTPException, RecursionError):
        return None


def _reason(info):
    return info["blocked"] if info else "Update ocdr to verify this release before building it."


def pick_official(component, releases, options, cached):
    """Keep the saved choice tied to a version even as the default changes."""
    from . import guided_wizard as ui

    menu = {}
    if releases:
        latest = next(iter(releases))
        label = "Latest in saved catalogue" if cached else "Latest compatible release"
        menu[latest] = f"{label} · {latest.rsplit(' ', 1)[1]}"
        if len(releases) > 1:
            menu[OTHER] = OTHER
        ui.print_wrapped("Official packages are ready to install. No local build is needed.")
    if LOCAL in options:
        menu[LOCAL] = "Build from a local checkout"
    menu.update({DIRECTORY: DIRECTORY, BACK: BACK, EXIT: EXIT})
    while True:
        choice = ui.choose(f"{component} release source", menu, "1" if releases else None)
        if choice != OTHER:
            return choice
        previous = {key: key.rsplit(" ", 1)[1] for key in list(releases)[1:]}
        previous[BACK] = BACK
        try:
            chosen = ui.choose(f"{component} version", previous)
        except ui.Back:
            continue
        if chosen != BACK:
            return chosen


def pick(part, component, options):
    """Return the exact release choice and an optional local path to review."""
    from . import guided_wizard as ui

    reviewed = component_source.tagged_releases(part)
    ui.print_wrapped(f"Checking published {component} versions on GitHub…")
    tags = published(part)
    label = "Latest release"
    if tags is None:
        ui.print_wrapped(
            "GitHub is unavailable. Showing the versions listed by this installer.", color="33"
        )
        tags = _versions(reviewed)
        label = "Latest listed release"

    available = [tag for tag in tags if tag in options and not _reason(reviewed.get(tag))]
    menu = {}
    nearby = None
    if available:
        latest = available[0]
        if latest != tags[0]:
            ui.print_wrapped(f"{tags[0]} · {_reason(reviewed.get(tags[0]))}", color="33")
            label = "Latest compatible release"
        if warning := reviewed[latest]["warning"]:
            ui.print_wrapped(f"{latest} · {warning}", color="33")
        ui.print_wrapped(
            "Choosing a supported version downloads the verified source from "
            f"dbnz-io/{PRODUCTS[part]} and builds it with Serverless. "
            "The build runs code and may read the selected AWS account."
        )
        menu[latest] = f"{label} · {latest}"
        if len(available) > 1:
            menu[OTHER] = OTHER
    else:
        ui.print_wrapped(f"No compatible {component} release was found.", color="33")
        if tags:
            ui.print_wrapped(f"{tags[0]} · {_reason(reviewed.get(tags[0]))}")
        if part == "core" and LOCAL in options:
            nearby = ui._nearby_repository(part)
            if nearby:
                ui.print_wrapped(f"Local Core source found · {nearby}", color="36")
                ui.print_wrapped(
                    "Review the checkout and commit before building. "
                    "The installer verifies the package before deployment."
                )
                menu[NEARBY] = f"Review local Core · {Path(nearby).name}"
            else:
                ui.print_wrapped(
                    "Choose a Core checkout with detection activation and the IAM observer, "
                    "or a reviewed package with its release.json checksum."
                )

    for key in options:
        if key in reviewed:
            continue
        line = key
        if key == LOCAL:
            line = "Choose another local checkout" if nearby else "Build from a local checkout"
        elif key.startswith("Download and build pinned "):
            line = f"Build the pinned {component} development revision"
        menu[key] = line
    menu.update({BACK: BACK, EXIT: EXIT})
    while True:
        choice = ui.choose(f"{component} release source", menu, "1" if available else None)
        if choice == NEARBY:
            return LOCAL, nearby
        if choice != OTHER:
            return choice, None
        choices = {}
        for tag in available[1:]:
            note = reviewed[tag]["warning"]
            choices[tag] = f"{tag} · {note}" if note else tag
        choices[BACK] = BACK
        try:
            chosen = ui.choose(f"{component} version", choices)
        except ui.Back:
            continue
        if chosen != BACK:
            return chosen, None


def build(part, target, tag):
    entry = component_source.tagged_releases(part).get(tag)
    if reason := _reason(entry):
        raise FleetManagerError(reason)
    print(f"Building {PRODUCTS[part]} {tag} · commit {entry['commit'][:12]}")
    return component_source.build_tag(part, target, tag, entry["commit"])

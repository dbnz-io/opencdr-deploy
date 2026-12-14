"""Discover stable GitHub releases. Only locally reviewed commits can be built."""

import json
import re
from http.client import HTTPException
from urllib.request import Request

from . import component_source
from .fleet_api import FleetManagerError, open_request
from .guided_release_index import PRODUCTS

_LIMIT = 2_000_000
_TAG = re.compile(r"v(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")
OTHER = "Choose another version"
LOCAL = "Build from a local source repository"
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


def pick(part, component, options):
    """Keep the exact version as the draft answer, never a moving 'latest' alias."""
    from . import guided_wizard as ui

    reviewed = component_source.tagged_releases(part)
    ui.print_wrapped(f"Checking published {component} versions on GitHub…")
    tags = published(part)
    reason = ""
    label = "Latest release"
    if tags is None:
        ui.print_wrapped(
            "GitHub is unavailable. Showing the versions listed by this installer.", color="33"
        )
        tags = _versions(reviewed)
        label = "Latest listed release"
    latest = tags[0] if tags else None
    if latest:
        detail = reviewed.get(latest)
        reason = _reason(detail)
        if reason:
            ui.print_wrapped(
                f"{label} · {latest} · unavailable for guided installation. {reason}", color="33"
            )
        elif detail["warning"]:
            ui.print_wrapped(f"{latest} · {detail['warning']}", color="33")
        ui.print_wrapped(
            "Choosing a supported version downloads the verified source from "
            f"dbnz-io/{PRODUCTS[part]} and builds it with Serverless. "
            "The build runs code and may read the selected AWS account."
        )
    else:
        ui.print_wrapped("No published stable release was found.", color="33")

    menu = {}
    if tags and not reason:
        menu[latest] = f"{label} · {latest}"
    if len(tags) > 1:
        menu[OTHER] = OTHER
    for key in options:
        if key in reviewed:
            continue
        line = key
        if key == LOCAL:
            line = "Build a local patch · use a modified checkout"
        elif key.startswith("Download and build pinned "):
            line = f"Build the pinned {component} development revision"
        menu[key] = line
    menu.update({BACK: BACK, EXIT: EXIT})
    while True:
        choice = ui.choose(
            f"{component} release source", menu, "1" if tags and not reason else None
        )
        if choice != OTHER:
            return choice
        choices = {}
        for tag in tags[1:]:
            info = reviewed.get(tag)
            why = _reason(info)
            note = "Unavailable" if why else info["warning"]
            choices[tag] = f"{tag} · {note}" if note else tag
        choices[BACK] = BACK
        try:
            chosen = ui.choose(f"{component} version", choices)
        except ui.Back:
            continue
        if chosen == BACK:
            continue
        why = _reason(reviewed.get(chosen))
        if not why:
            return chosen
        ui.print_wrapped(f"{chosen} · {why}", color="33")


def build(part, target, tag):
    entry = component_source.tagged_releases(part).get(tag)
    if reason := _reason(entry):
        raise FleetManagerError(reason)
    print(f"Building {PRODUCTS[part]} {tag} · commit {entry['commit'][:12]}")
    return component_source.build_tag(part, target, tag, entry["commit"])

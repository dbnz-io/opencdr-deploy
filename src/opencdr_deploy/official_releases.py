"""Download verified prebuilt components from signed catalogues or legacy CLI pins."""

from __future__ import annotations

import argparse
import json
import re
import stat
from errno import EEXIST, ENOTEMPTY
from http.client import HTTPException
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from . import artifacts
from .core_console_observer import verify_native_observer
from .fleet_api import FleetManagerError
from .guided_release_index import CONTRACT, PRODUCTS, SCHEMA, _entries, _local_directory
from .guided_releases import home_directory

CATALOG = Path(__file__).with_name("data") / "official-release-set.json"
RELEASES = "https://github.com/opencdr-io"
# Historical signed catalogues retain the original URL and digest byte for byte.
_LEGACY_RELEASES = "https://github.com/dbnz-io"
ASSET_HOST = "release-assets.githubusercontent.com"
TAG = r"v(\d+\.\d+\.\d+(?:-[A-Za-z0-9][A-Za-z0-9.-]*)?)"
UNAVAILABLE = (
    "This CLI build has no pinned official Core and Fleet release set. "
    "Use an ocdr build with the official signer or an approved administrator catalogue."
)


def _version(part, url):
    for origin in (RELEASES, _LEGACY_RELEASES):
        prefix = re.escape(f"{origin}/{PRODUCTS[part]}/releases/download/")
        match = re.fullmatch(prefix + TAG + r"/release\.json", url)
        if match:
            return match.group(1)
    raise FleetManagerError("Official component URLs must name exact OpenCDR GitHub tags")


def catalogue():
    try:
        with CATALOG.open("rb") as stream:
            raw = stream.read(32_769)
        if len(raw) > 32_768:
            raise ValueError("catalogue size")
        entries = _entries(raw)
        for part, entry in entries.items():
            _version(part, entry["url"])
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, FleetManagerError) as error:
        raise FleetManagerError("The CLI's pinned official release catalogue is invalid") from error
    return entries


class _GitHubReleaseRedirect(HTTPRedirectHandler):
    max_redirections = 1

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        original = urlsplit(req.full_url)
        target = urlsplit(newurl)
        if (
            (original.scheme, original.netloc) != ("https", "github.com")
            or target.scheme != "https"
            or target.netloc != ASSET_HOST
            or target.fragment
            or not target.path.startswith("/")
        ):
            raise FleetManagerError("The official GitHub release redirected outside its asset host")
        return Request(newurl)


_open_asset = build_opener(_GitHubReleaseRedirect()).open


def _verify_component(directory, part, pin, version):
    _local_directory(directory)
    for name in ("release.json", "template.json", "runtime.zip"):
        info = (directory / name).lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != directory.stat().st_uid
            or info.st_mode & 0o022
        ):
            raise FleetManagerError("The cached official release contains an unsafe file")
    manifest, template = artifacts.load_release(directory, pin)
    if manifest["product"] != PRODUCTS[part] or manifest["version"] != version:
        raise FleetManagerError("Official component manifest does not match its product and tag")
    if part == "core":
        if template.get("Resources", {}).get("DetectionFeedTable", {}).get("Type") != (
            "AWS::DynamoDB::Table"
        ):
            raise FleetManagerError("The official Core release lacks guided detection activation")
        verify_native_observer(template)
    elif (
        "PlatformBootstrapRoleArn" not in template["Parameters"]
        or template["Parameters"].get("PlatformExternalId", {}).get("NoEcho") is not True
        or "FleetManagerApiUrl" not in template.get("Outputs", {})
    ):
        raise FleetManagerError(
            "The official Fleet release lacks guided Console connection support"
        )
    return str(directory), pin, version


def fetch_component(part, entry, root=None, *, signed=False):
    verify = _verify_component
    if signed:
        from .catalogue_publish import verify_component

        verify = verify_component
    pin = entry["manifest_sha256"]
    version = _version(part, entry["url"])
    # Download exclusively from the current owner, including for a pre-transfer pin.
    url = f"{RELEASES}/{PRODUCTS[part]}/releases/download/v{version}/release.json"
    root = root or home_directory()
    cache = root / "official-releases"
    destination = cache / f"{part}-{pin}"
    try:
        root.mkdir(parents=True, mode=0o700, exist_ok=True)
        _local_directory(root)
        cache.mkdir(mode=0o700, exist_ok=True)
        _local_directory(cache)
        if not (destination.exists() or destination.is_symlink()):
            with TemporaryDirectory(prefix=".download-", dir=cache) as temporary:
                staged = Path(temporary) / part
                artifacts.download_release(url, pin, staged, opener=_open_asset)
                verify(staged, part, pin, version)
                try:
                    staged.rename(destination)
                except OSError as error:
                    if error.errno not in {EEXIST, ENOTEMPTY}:
                        raise
        return verify(destination, part, pin, version)
    except (URLError, TimeoutError, HTTPException):
        raise FleetManagerError(f"Could not download the pinned official {part} release") from None
    except (OSError, ValueError):
        raise FleetManagerError(
            f"Could not read or verify the pinned official {part} release"
        ) from None


def fetch_selected(document, part, entry, root):
    """Recheck time after the operator has chosen a version in the wizard."""
    from .signed_catalogue import require_current

    require_current(document)
    if entry not in document["releases"][part]:
        raise FleetManagerError("This version is outside the signed catalogue.")
    return fetch_component(part, entry, root, signed=True)


def sync_official(parts=None, root=None):
    from . import catalogue_client

    root = root or home_directory()
    if catalogue_client.configured(root):
        document, _ = catalogue_client.refresh(root)
        versions = {}
        for part in dict.fromkeys(parts or PRODUCTS):
            entry = document["releases"][part][0]
            _, _, versions[part] = fetch_selected(document, part, entry, root)
        return {
            "source": "signed-official",
            "sequence": document["sequence"],
            "expires_at": document["expires_at"],
            "versions": versions,
        }

    entries = catalogue()
    if not entries:
        raise FleetManagerError(UNAVAILABLE)
    versions = {}
    for part in dict.fromkeys(parts or PRODUCTS):
        _, _, versions[part] = fetch_component(part, entries[part], root)
    return {"source": "pinned-official", "versions": versions}


def reviewed_pins(components):
    """Construct both pins from independent release evidence, without network or publication."""
    entries = {}
    for part, product in PRODUCTS.items():
        directory, tag, pin = components[part]
        url = f"{RELEASES}/{product}/releases/download/{tag}/release.json"
        version = _version(part, url)
        _verify_component(Path(directory), part, pin, version)
        entries[part] = {"url": url, "manifest_sha256": pin}
    result = {"schema": SCHEMA, "installer_contract": CONTRACT, "releases": entries}
    _entries(json.dumps(result).encode())
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Check reviewed deployment packages and print the official release catalogue."
    )
    for part in PRODUCTS:
        parser.add_argument(
            f"--{part}", nargs=3, metavar=("DIRECTORY", "TAG", "APPROVED_SHA256"), required=True
        )
    args = parser.parse_args(argv)
    try:
        pins = reviewed_pins(vars(args))
    except (FleetManagerError, OSError, ValueError, AttributeError, TypeError, KeyError) as error:
        parser.error(f"Could not verify both reviewed packages. {error}")
    print(json.dumps(pins, indent=2))


if __name__ == "__main__":
    main()

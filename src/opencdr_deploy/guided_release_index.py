"""Synchronize a compatible release set from an independently trusted HTTPS index."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from contextlib import suppress
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request

from .artifacts import download_release, load_release
from .fleet_api import FleetManagerError, open_request
from .guided_releases import CATALOG, TRUST, home_directory, verify_signed_document

SCHEMA = "opencdr.release-set/v1"
CONTRACT = "guided-install/1"
PRODUCTS = {"core": "opencdr", "fleet": "opencdr-fleet-manager"}
POINTER = "active-set"


def _local_directory(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise FleetManagerError("Use a release cache controlled by your local user")
    return path


def _https(url, filename):
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or not parsed.path.endswith("/" + filename)
    ):
        raise FleetManagerError(f"Use an HTTPS {filename} URL without credentials or query")


def _get(url, maximum):
    with open_request(Request(url), timeout=15) as response:
        content = response.read(maximum + 1)
        if response.code != 200 or not 0 < len(content) <= maximum:
            raise FleetManagerError("The release catalogue download is unavailable or out of scope")
    return content


def _index(directory, root):
    content = verify_signed_document(
        directory / CATALOG, directory / (CATALOG + ".sig"), root / TRUST
    )
    return hashlib.sha256(content).hexdigest(), _entries(content)


def _entries(content):
    try:
        value = json.loads(content)
        if (
            not isinstance(value, dict)
            or set(value) != {"schema", "installer_contract", "releases"}
            or value["schema"] != SCHEMA
            or value["installer_contract"] != CONTRACT
            or not isinstance(value["releases"], dict)
            or set(value["releases"]) != set(PRODUCTS)
        ):
            raise ValueError
        releases = value["releases"]
        for entry in releases.values():
            if (
                not isinstance(entry, dict)
                or set(entry) != {"url", "manifest_sha256"}
                or not isinstance(entry["url"], str)
                or not isinstance(entry["manifest_sha256"], str)
                or not re.fullmatch(r"[a-f0-9]{64}", entry["manifest_sha256"])
            ):
                raise ValueError
            _https(entry["url"], "release.json")
    except (TypeError, ValueError) as exc:
        raise FleetManagerError(
            "The signed index is not a compatible Core and Fleet release set"
        ) from exc
    return releases


def _verified_part(directory, part, pin, product):
    release = _local_directory(directory / part)
    manifest, _ = load_release(release, pin)
    if manifest["product"] != product:
        raise FleetManagerError("The signed release set references the wrong product")
    return str(release), pin, manifest["version"]


def sync(url, root=None):
    root = _local_directory(root or home_directory())
    _https(url, CATALOG)
    trust = (root / TRUST).lstat()
    if not stat.S_ISREG(trust.st_mode) or trust.st_uid != os.geteuid() or trust.st_mode & 0o022:
        raise FleetManagerError(
            "Provision the approved release signer independently before syncing"
        )
    cache = root / "release-sets"
    cache.mkdir(mode=0o700, exist_ok=True)
    _local_directory(cache)
    with tempfile.TemporaryDirectory(prefix=".sync-", dir=cache) as work:
        staging = Path(work)
        (staging / CATALOG).write_bytes(_get(url, 32_768))
        (staging / (CATALOG + ".sig")).write_bytes(_get(url + ".sig", 8_192))
        fingerprint, entries = _index(staging, root)
        destination = cache / fingerprint
        if not destination.exists():
            for part, entry in entries.items():
                download_release(entry["url"], entry["manifest_sha256"], staging / part)
                _verified_part(staging, part, entry["manifest_sha256"], PRODUCTS[part])
            with suppress(FileExistsError):
                # Another local sync can finish the same immutable set first.
                staging.rename(destination)
        _local_directory(destination)
        current_digest, current = _index(destination, root)
        if current_digest != fingerprint or current != entries:
            raise FleetManagerError("The cached release index differs from the signed download")
        versions = {}
        for part, entry in entries.items():
            _, _, versions[part] = _verified_part(
                destination, part, entry["manifest_sha256"], PRODUCTS[part]
            )
        with tempfile.NamedTemporaryFile(mode="w", dir=cache, delete=False) as stream:
            reference = Path(stream.name)
            stream.write(fingerprint + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        try:
            reference.replace(cache / POINTER)
        finally:
            reference.unlink(missing_ok=True)
    return {"release_set_sha256": fingerprint, "versions": versions}


def cached_releases(root, products):
    cache = root / "release-sets"
    pointer = cache / POINTER
    if not pointer.exists() and not pointer.is_symlink():
        return {}
    _local_directory(cache)
    info = pointer.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_size != 65
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o022
    ):
        raise FleetManagerError("The local release set reference is invalid")
    fingerprint = pointer.read_text().strip()
    if not re.fullmatch(r"[a-f0-9]{64}", fingerprint):
        raise FleetManagerError("The local release set reference is invalid")
    directory = _local_directory(cache / fingerprint)
    observed, entries = _index(directory, root)
    if observed != fingerprint or any(
        PRODUCTS.get(part) != product for part, product in products.items()
    ):
        raise FleetManagerError("The local release set does not match its reviewed identity")
    return {
        part: _verified_part(directory, part, entries[part]["manifest_sha256"], product)
        for part, product in products.items()
    }

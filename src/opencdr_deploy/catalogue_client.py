"""Discover the official catalogue, with a locally authenticated rollback floor."""

from __future__ import annotations

import fcntl
import json
import os
import re
import stat
import time
from http.client import HTTPException
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.request import Request

from . import official_releases
from . import signed_catalogue as signed
from .fleet_api import FleetManagerError, open_request
from .guided_release_index import PRODUCTS, _local_directory
from .guided_releases import home_directory

REPO = "opencdr-io/ocdr"
LEGACY_REPO = "opencdr-io/opencdr-deploy"
REPO_ID = 1436057056
TAG = "ocdr-catalogue-v1"
API = f"https://api.github.com/repositories/{REPO_ID}/releases"
CACHE = "official-catalogue-v1.json"
ASSET = re.compile(r"catalogue-([0-9]{20})\.json")
INVALID = "Cannot identify the current official release catalogue on GitHub."
OFFLINE = "Cannot refresh the official release catalogue. Check GitHub access and retry."


def configured(root: Path | None = None) -> bool:
    """A missing key must never silently demote a signed installation to legacy pins."""
    for path in (signed.TRUST, (root or home_directory()) / CACHE):
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise FleetManagerError("Cannot check the official catalogue configuration.") from exc
        return True
    return False


def _fetch(url: str, deadline: float, *, asset: bool = False) -> bytes:
    limit = signed.MAX_ENVELOPE if asset else 2_000_000
    opener = official_releases._open_asset if asset else open_request
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    request = Request(url, headers={"User-Agent": "ocdr"})
    try:
        with opener(request, timeout=min(6, remaining)) as response:
            raw = response.read(limit + 1)
            if response.code != 200 or not 0 < len(raw) <= limit:
                raise FleetManagerError(INVALID)
            return raw
    except HTTPError as error:
        # A missing asset, changed endpoint or redirect is not a connectivity failure.
        if error.code in {403, 429} or 500 <= error.code < 600:
            raise
        raise FleetManagerError(INVALID) from error


def _head(deadline: float) -> tuple[int, str]:
    """Treat API metadata as untrusted. Never follow URLs supplied by API responses."""
    try:
        release = json.loads(_fetch(f"{API}/tags/{TAG}", deadline))
        number = release["id"]
        if (
            release["tag_name"] != TAG
            or release["draft"] is not False
            or release["prerelease"] is not True
            or type(number) is not int
            or number <= 0
        ):
            raise ValueError
        # Select one local constant. Never follow a URL or repository name from metadata.
        allowed = {
            f"https://api.github.com/repos/{name}/releases/{number}": name
            for name in (REPO, LEGACY_REPO)
        }
        repository = allowed[release["url"]]
        found = set()
        for page in range(1, 101):
            rows = json.loads(_fetch(f"{API}/{number}/assets?per_page=100&page={page}", deadline))
            if not isinstance(rows, list) or len(rows) > 100:
                raise ValueError
            for row in rows:
                match = ASSET.fullmatch(row["name"])
                if not match or row["state"] != "uploaded":
                    raise ValueError
                seq = int(match[1])
                if seq == 0 or seq in found:
                    raise ValueError
                found.add(seq)
            if len(rows) < 100:
                return max(found), repository
        raise ValueError
    except (TypeError, ValueError, KeyError, RecursionError) as exc:
        raise FleetManagerError(INVALID) from exc


def _download() -> tuple[int, bytes]:
    deadline = time.monotonic() + 15
    sequence, repository = _head(deadline)
    url = f"https://github.com/{repository}/releases/download/{TAG}/catalogue-{sequence:020}.json"
    return sequence, _fetch(url, deadline, asset=True)


def _previous(path: Path) -> dict | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise FleetManagerError("Unsafe official catalogue cache. Check file ownership and mode.")
    with path.open("rb") as stream:
        raw = stream.read(signed.MAX_ENVELOPE + 1)
    return signed.verify(raw, signed.TRUST, allow_expired=True)


def _advance(previous: dict, current: dict) -> None:
    if current["sequence"] <= previous["sequence"] or current["issued_at"] < previous["issued_at"]:
        raise FleetManagerError("Official catalogue rollback or conflicting sequence rejected.")
    for part in PRODUCTS:
        before, after = previous["releases"][part], current["releases"][part]
        highest = signed.version_key(part, before[0])
        # Updates prepend releases and only trim the oldest entries at the history bound.
        overlap = [entry for entry in after if signed.version_key(part, entry) <= highest]
        if overlap != before[: len(overlap)] or len(after) != min(
            signed.HISTORY, len(before) + len(after) - len(overlap)
        ):
            raise FleetManagerError(f"Official {part} version rollback or changed pin rejected.")


def _save(path: Path, envelope: bytes) -> None:
    with TemporaryDirectory(dir=path.parent, prefix=".catalogue-") as temporary:
        staged = Path(temporary) / CACHE
        with staged.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(envelope)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(staged, path)
        directory = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


def refresh(root: Path | None = None, *, allow_cached: bool = False) -> tuple[dict, bool]:
    """Return a verified catalogue and whether a transport outage required the cache."""
    root = root or home_directory()
    path = root / CACHE
    try:
        root.mkdir(parents=True, mode=0o700, exist_ok=True)
        _local_directory(root)
        if not signed.TRUST.exists():
            raise FleetManagerError("Install an ocdr build with the official release signer.")
        try:
            seq, raw = _download()
        except (OSError, HTTPException) as exc:
            if not allow_cached:
                raise FleetManagerError(OFFLINE) from exc
            raw = None
        # The lock serializes only the local comparison and commit, never a network call.
        fd = os.open(root / ".catalogue.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "r+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            previous = _previous(path)
            if raw is None:
                if previous is None:
                    raise FleetManagerError(OFFLINE)
                signed.require_current(previous)
                return previous, True
            current = signed.verify(raw, signed.TRUST)
            if current["sequence"] != seq:
                raise FleetManagerError("Official catalogue sequence does not match the asset.")
            if current != previous:
                if previous:
                    _advance(previous, current)
                _save(path, raw)
            return current, False
    except OSError as exc:
        raise FleetManagerError(
            "Cannot read or update the private official catalogue cache."
        ) from exc

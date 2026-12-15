"""Wire format and independent OpenSSH trust for official prebuilt releases."""

from __future__ import annotations

import base64
import json
import os
import re
import stat
import subprocess
import time
from pathlib import Path
from tempfile import TemporaryDirectory

from .fleet_api import FleetManagerError
from .guided_release_index import CONTRACT, PRODUCTS
from .official_releases import _version

SCHEMA = "opencdr.official-catalogue/v1"
LIFETIME = 90 * 86400
HISTORY = 20
SIGNER = "ocdr-official"
NAMESPACE = "ocdr-catalogue-v1"
TRUST = Path(__file__).with_name("data") / "official-allowed-signers"
MAX_PAYLOAD = 32768
MAX_SIGNATURE = 8192
MAX_ENVELOPE = 65536
_STABLE = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")


def serialize(obj: dict) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def _canonical(raw: bytes, maximum: int, fields: set[str]) -> dict:
    if not isinstance(raw, bytes) or not 0 < len(raw) <= maximum:
        raise ValueError("size")
    obj = json.loads(raw.decode("ascii"))
    # The byte-for-byte round trip also excludes duplicate keys at every depth.
    if not isinstance(obj, dict) or set(obj) != fields or serialize(obj) != raw:
        raise ValueError("noncanonical document")
    return obj


def version_key(part: str, entry: dict) -> tuple[int, ...]:
    version = _version(part, entry["url"])
    if not _STABLE.fullmatch(version):
        raise ValueError("unstable release")
    return tuple(map(int, version.split(".")))


def parse(payload: bytes) -> dict:
    """Check structure independently of time so an expired baseline can be renewed."""
    try:
        obj = _canonical(
            payload,
            MAX_PAYLOAD,
            {"schema", "installer_contract", "sequence", "issued_at", "expires_at", "releases"},
        )
        releases = obj["releases"]
        if (
            obj["schema"] != SCHEMA
            or obj["installer_contract"] != CONTRACT
            or any(type(obj[k]) is not int for k in ("sequence", "issued_at", "expires_at"))
            or not 1 <= obj["sequence"] < 10**20
            or obj["issued_at"] <= 0
            or not 0 < obj["expires_at"] - obj["issued_at"] <= LIFETIME
            or not isinstance(releases, dict)
            or set(releases) != set(PRODUCTS)
        ):
            raise ValueError("invalid release set")
        seen = set()
        for part, entries in releases.items():
            if not isinstance(entries, list) or not 1 <= len(entries) <= HISTORY:
                raise ValueError("history size")
            last = None
            for entry in entries:
                if not isinstance(entry, dict) or set(entry) != {"url", "manifest_sha256"}:
                    raise ValueError("release format")
                pin = entry["manifest_sha256"]
                version = version_key(part, entry)
                if (
                    not re.fullmatch("[0-9a-f]{64}", pin)
                    or pin in seen
                    or (last is not None and version >= last)
                ):
                    raise ValueError("version order or digest")
                last = version
                seen.add(pin)
        return obj
    except (TypeError, ValueError, RecursionError, FleetManagerError) as exc:
        raise FleetManagerError("Invalid or incompatible official release catalogue.") from exc


def pack(payload: bytes, signature: bytes) -> bytes:
    parse(payload)
    if not isinstance(signature, bytes) or not 0 < len(signature) <= MAX_SIGNATURE:
        raise FleetManagerError("Invalid official release signature size.")
    return serialize(
        {
            "payload": base64.b64encode(payload).decode(),
            "signature": base64.b64encode(signature).decode(),
        }
    )


def unpack(envelope: bytes) -> tuple[bytes, bytes]:
    try:
        data = _canonical(envelope, MAX_ENVELOPE, {"payload", "signature"})
        payload = base64.b64decode(data["payload"], validate=True)
        signature = base64.b64decode(data["signature"], validate=True)
        if (
            not 0 < len(payload) <= MAX_PAYLOAD
            or not 0 < len(signature) <= MAX_SIGNATURE
            or base64.b64encode(payload).decode() != data["payload"]
            or base64.b64encode(signature).decode() != data["signature"]
        ):
            raise ValueError("invalid envelope")
        return payload, signature
    except (ValueError, TypeError, RecursionError) as exc:
        raise FleetManagerError("Invalid official release catalogue envelope.") from exc


def _public_key(trust: Path) -> bytes:
    info = trust.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid not in (0, os.geteuid())
        or info.st_mode & 0o022
        or not 0 < info.st_size <= 4096
    ):
        raise ValueError("unsafe signer file")
    with trust.open("rb") as stream:
        text = stream.read(4097).decode("ascii")
    match = re.fullmatch(
        SIGNER + r"[ \t]+ssh-ed25519[ \t]+([A-Za-z0-9+/=]+)(?:[ \t]+[ -~]*)?\n?", text
    )
    if not match or len(text) > 4096:
        raise ValueError("expected one official Ed25519 signer")
    return f"{SIGNER} ssh-ed25519 {match[1]}\n".encode()


def require_current(obj: dict) -> None:
    if obj["expires_at"] <= time.time():
        raise FleetManagerError("The official release catalogue expired. Refresh it before setup.")


def verify(envelope: bytes, trust: Path, *, allow_expired: bool = False) -> dict:
    """Authenticate the exact published bytes. Never accept a key from the network."""
    payload, signature = unpack(envelope)
    try:
        with TemporaryDirectory(prefix="ocdr-verify-") as directory:
            public = Path(directory) / "signers"
            public.write_bytes(_public_key(trust))
            detached = Path(directory) / "signature"
            detached.write_bytes(signature)
            subprocess.run(
                [
                    "ssh-keygen",
                    "-Y",
                    "verify",
                    "-f",
                    str(public),
                    "-I",
                    SIGNER,
                    "-n",
                    NAMESPACE,
                    "-s",
                    str(detached),
                ],
                input=payload,
                capture_output=True,
                check=True,
                timeout=8,
            )
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise FleetManagerError(
            "Cannot verify the official catalogue signature. Check the installed signer "
            "and OpenSSH ssh-keygen support."
        ) from exc
    obj = parse(payload)
    if obj["issued_at"] > time.time() + 300:
        raise FleetManagerError(
            "Official catalogue is dated in the future. Check the system clock."
        )
    if not allow_expired:
        require_current(obj)
    return obj

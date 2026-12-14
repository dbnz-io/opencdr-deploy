"""Find a locally approved release without trusting a companion checksum."""

import json
import os
import re
import stat
import subprocess
from http.client import HTTPException
from pathlib import Path
from urllib.parse import urlsplit

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from .artifacts import load_release
from .fleet_api import FleetManagerError

NAMESPACE = "opencdr-release-index"
SIGNER = "opencdr-release"
SCHEMA = "opencdr.approved-releases/v1"
CATALOG = "approved-releases.json"
TRUST = "release-allowed-signers"


def home_directory():
    return Path.home() / ".config" / "opencdr"


def verify_signed_document(catalog, signature, trust):
    try:
        trust_mode = trust.lstat()
        if (
            not stat.S_ISREG(trust_mode.st_mode)
            or trust_mode.st_uid != os.getuid()
            or trust_mode.st_mode & 0o022
        ):
            raise ValueError("trust custody")
        for signed_file, size in ((catalog, 32768), (signature, 8192)):
            info = signed_file.lstat()
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= size:
                raise ValueError("signed file format")
        with catalog.open("rb") as handle:
            content = handle.read(32769)
        if len(content) > 32768:
            raise ValueError("catalog size")
        verification = subprocess.run(
            (
                "ssh-keygen",
                "-Y",
                "verify",
                "-f",
                str(trust),
                "-I",
                SIGNER,
                "-n",
                NAMESPACE,
                "-s",
                str(signature),
            ),
            input=content,
            capture_output=True,
            check=False,
            timeout=8,
        )
        if verification.returncode:
            raise ValueError("signature")
        return content
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        raise FleetManagerError(
            "The approved release catalogue could not be verified. "
            "Use a catalogue signed by your independently configured release signer."
        ) from error


def verified_catalog(root):
    catalog = root / CATALOG
    signature = root / (CATALOG + ".sig")
    if not any(path.exists() or path.is_symlink() for path in (catalog, signature)):
        return None
    try:
        value = json.loads(verify_signed_document(catalog, signature, root / TRUST))
        if (
            not isinstance(value, dict)
            or set(value) != {"schema", "releases"}
            or value["schema"] != SCHEMA
            or not isinstance(value["releases"], dict)
            or set(value["releases"]) - {"core", "fleet"}
        ):
            raise ValueError("catalog format")
        return value["releases"]
    except ValueError as error:
        raise FleetManagerError(
            "The signed local release catalogue has an invalid format."
        ) from error


def reviewed_release(part, expected_product, root=None):
    return reviewed_releases({part: expected_product}, root).get(part)


def reviewed_releases(products, root=None):
    from .guided_release_index import cached_releases

    if not products:
        return {}
    root = root or home_directory()
    if active := cached_releases(root, products):
        return active
    catalog = verified_catalog(root)
    if catalog is None:
        return _configured_releases(root, products)
    return {
        part: verify_local_entry(root, catalog[part], product)
        for part, product in products.items()
        if part in catalog
    }


def _configured_releases(root, products):
    """Bootstrap once. Never replace a local selection or its independent trust anchor."""
    from .guided_release_index import PRODUCTS, cached_releases, sync

    url = os.environ.get("OCDR_RELEASE_INDEX_URL")
    if not url:
        return {}
    if any(part not in PRODUCTS or PRODUCTS[part] != name for part, name in products.items()):
        raise FleetManagerError("The requested release does not match a supported component")
    try:
        parsed = urlsplit(url)
        if (
            not url.isprintable()
            or any(c in url for c in " ?#\\")
            or parsed.username is not None
            or parsed.port == 0
        ):
            raise ValueError("invalid configured URL")
        # sync validates the HTTPS endpoint and local signer before network access.
        receipt = sync(url, root)
        active = cached_releases(root, products)
    except (OSError, HTTPException, TypeError, ValueError) as error:
        raise FleetManagerError(
            "Cannot sync the configured release index. Check OCDR_RELEASE_INDEX_URL "
            "and the independently provisioned release-allowed-signers file."
        ) from error
    expected = root / "release-sets" / receipt["release_set_sha256"]
    if active.keys() != products.keys() or any(
        Path(release[0]) != expected / part for part, release in active.items()
    ):
        raise FleetManagerError("The active release set changed during setup. Check it again.")
    return active


def verify_local_entry(root, entry, expected_product):
    try:
        if not isinstance(entry, dict) or set(entry) != {"directory", "manifest_sha256"}:
            raise ValueError("entry shape")
        pin = entry["manifest_sha256"]
        if not isinstance(pin, str) or not re.fullmatch(r"[a-f0-9]{64}", pin):
            raise ValueError("catalog digest")
        relative = Path(entry["directory"])
        if relative.is_absolute() or not relative.parts or ".." in relative.parts:
            raise ValueError("catalog directory")
        directory = (root / relative).resolve(strict=True)
        if not directory.is_relative_to(root.resolve(strict=True)):
            raise ValueError("catalog directory scope")
        manifest, _ = load_release(directory, pin)
        if manifest["product"] != expected_product:
            raise ValueError("catalog product")
    except (OSError, TypeError, ValueError, FleetManagerError) as error:
        raise FleetManagerError(
            "The signed release catalogue entry could not be verified."
        ) from error
    return str(directory), pin, manifest["version"]


def verified_default_artifact_bucket(session, account, region, *, stackset=False):
    """Offer the default only after verifying it for the selected workflow."""
    if (
        session is None
        or not re.fullmatch(r"[0-9]{12}", account)
        or not re.fullmatch(r"[a-z]{2}(?:-[a-z0-9]+)+-[1-9][0-9]*", region)
    ):
        return None
    bucket = f"opencdr-artifacts-{account}-{region}"
    try:
        verify_artifact_bucket(session, bucket, account, region, stackset=stackset)
    except (BotoCoreError, ClientError, FleetManagerError, ValueError):
        return None
    return bucket


def verify_artifact_bucket(session, bucket, account, region, *, stackset=False):
    """Fail unless the selected bucket belongs to this target and supports its workflow."""
    config = Config(
        connect_timeout=3,
        read_timeout=4,
        retries={"total_max_attempts": 1},
        ignore_configured_endpoint_urls=True,
    )
    s3 = session.client("s3", region_name=region, config=config)
    response = s3.head_bucket(Bucket=bucket, ExpectedBucketOwner=account)
    actual_region = response.get("BucketRegion") or response.get("ResponseMetadata", {}).get(
        "HTTPHeaders", {}
    ).get("x-amz-bucket-region")
    if actual_region != region:
        raise FleetManagerError("Artifact bucket is outside the selected AWS Region")
    if stackset:
        from .stackset_deploy import verify_bucket

        verify_bucket(
            s3,
            {
                "artifact_bucket": bucket,
                "artifact_bucket_owner": account,
                "region": region,
            },
        )

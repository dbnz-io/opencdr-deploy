"""Build a release catalogue from reviewed artifacts. Signing happens separately."""

import argparse
import re
import stat
import sys
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from . import (
    artifacts,
    detection_packages,
    notification_support,
    official_releases,
    stackset_deploy,
)
from . import signed_catalogue as catalogue
from .detection_activation import digest, runtime_functions
from .fleet_api import FleetManagerError
from .guided_install import FLEET_READ_ROLES, require
from .release_choices import _TAG

# The release downloader rejects larger artifacts. Check before reading their bytes.
_LIMITS = {"release.json": 64_000, "template.json": 1_000_000, "runtime.zip": 250_000_000}


def _read(path, maximum):
    info = path.lstat()
    require(
        stat.S_ISREG(info.st_mode) and 0 < info.st_size <= maximum,
        "Use a regular file within the catalogue size limit.",
    )
    with path.open("rb") as stream:
        content = stream.read(maximum + 1)
    require(len(content) == info.st_size, "Catalogue input changed while reading.")
    return content


def _core_catalog(directory, runtime_pin):
    with ZipFile(directory / "runtime.zip") as archive:
        require(
            "src/handlers/detection_packages.py" in archive.namelist()
            and archive.getinfo("src/handlers/detection_packages.py").file_size > 0,
            detection_packages.UNSUPPORTED,
        )
    data = detection_packages.load_catalog(directory, runtime_pin)
    profiles = data["profiles"]
    require(
        data["schema"] == detection_packages.SCHEMA
        and data["sha256"] == digest({k: v for k, v in data.items() if k != "sha256"})
        and isinstance(profiles, list)
        and 0 < len(profiles) <= 16
        and len({item["id"] for item in profiles}) == len(profiles),
        detection_packages.MISMATCH,
    )
    for item in profiles:
        ids = item["rule_ids"]
        require(
            re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", item["id"])
            and type(item["rule_count"]) is int
            and isinstance(ids, list)
            and 0 < item["rule_count"] == len(ids) == len(set(ids)) <= 50,
            detection_packages.MISMATCH,
        )
        detection_packages.operation(data, item)


def _fleet_version(directory, version):
    """Read only Fleet's literal version declaration. Never import the packaged runtime."""
    with ZipFile(directory / "runtime.zip") as archive:
        name = "opencdr_fleet/__init__.py"
        require(archive.getinfo(name).file_size <= 65536, "Fleet metadata is too large.")
        text = archive.read(name).decode("utf-8")
    values = re.findall(r"(?m)^__version__[ \t]*=[ \t]*[\"']([0-9.]+)[\"'][ \t]*$", text)
    require(values == [version], "Fleet runtime version must match the release tag.")


def _entry(part, directory, tag, pin):
    require(_TAG.fullmatch(tag), "Use a stable vMAJOR.MINOR.PATCH release tag.")
    product = catalogue.PRODUCTS[part]
    url = f"{official_releases.RELEASES}/{product}/releases/download/{tag}/release.json"
    version = official_releases._version(part, url)
    verify_component(directory, part, pin, version)
    return {"url": url, "manifest_sha256": pin}


def verify_component(directory, part, pin, version):
    """Require the same package checks before signing and after customer download."""
    try:
        directory = Path(directory)
        for filename, limit in _LIMITS.items():
            require(
                (directory / filename).lstat().st_size <= limit,
                f"{filename} exceeds the download limit.",
            )
        result = official_releases._verify_component(directory, part, pin, version)
        manifest, template = artifacts.load_release(directory, pin)
        status, _ = notification_support.inspect_package(part, directory, manifest, template)
        require(status == "present", f"Could not verify {part} notification support.")
        if part == "core":
            stackset_deploy.require_core_retention(template)
            api_versions = {
                fn["Environment"]["Variables"].get("OPENCDR_CORE_VERSION")
                for fn in runtime_functions(template).values()
                if fn["Handler"] == "src.handlers.api.lambda_handler"
            }
            require(api_versions == {version}, "Core API version must match the release tag.")
            _core_catalog(directory, manifest["files"]["runtime.zip"])
        else:
            _fleet_version(directory, version)
            require(
                all(key in template["Outputs"] for key in FLEET_READ_ROLES),
                "The Fleet release lacks guided read-only role outputs.",
            )
        return result
    except (
        AttributeError,
        IndexError,
        KeyError,
        OSError,
        RecursionError,
        TypeError,
        ValueError,
        BadZipFile,
    ):
        raise FleetManagerError("Could not validate this deployment package.") from None


def _verified(path, trust, *, allow_expired=False):
    require(trust, "Supply the independently approved allowed-signers file with --trust.")
    return catalogue.verify(_read(path, catalogue.MAX_ENVELOPE), trust, allow_expired=allow_expired)


def build(updates, issued_at, *, previous=None, trust=None, renew=False):
    """Advance signed history from the current published envelope, or bootstrap both products."""
    require(set(updates) <= set(catalogue.PRODUCTS), "Unknown product.")
    require(type(issued_at) is int and issued_at > 0, "Supply --issued-at in Unix seconds.")
    if previous is None:
        require(
            not renew and updates.keys() == catalogue.PRODUCTS.keys(),
            "The initial catalogue needs both --core and --fleet.",
        )
        releases = {part: [] for part in catalogue.PRODUCTS}
        sequence = 1
    else:
        require(bool(updates) != renew, "Supply updated products or --renew alone.")
        prior = _verified(previous, trust, allow_expired=True)
        require(issued_at > prior["issued_at"], "Issue time must advance.")
        releases = prior["releases"].copy()
        sequence = prior["sequence"] + 1
    for part, args in updates.items():
        entry = _entry(part, *args)
        history = releases[part]
        require(
            not history
            or catalogue.version_key(part, entry) > catalogue.version_key(part, history[0]),
            f"Use a newer {part} version. Existing release pins cannot change.",
        )
        releases[part] = [entry, *history][: catalogue.HISTORY]
    document = {
        "schema": catalogue.SCHEMA,
        "installer_contract": catalogue.CONTRACT,
        "sequence": sequence,
        "issued_at": issued_at,
        "expires_at": issued_at + catalogue.LIFETIME,
        "releases": releases,
    }
    payload = catalogue.serialize(document)
    catalogue.parse(payload)
    return payload


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--initial", action="store_true", help="bootstrap the first reviewed pair")
    action.add_argument("--previous", type=Path, help="current signed catalogue envelope")
    action.add_argument(
        "--pack",
        type=Path,
        nargs=2,
        metavar=("PAYLOAD", "SIGNATURE"),
        help="combine externally signed bytes into an envelope",
    )
    parser.add_argument("--trust", type=Path, help="independently approved allowed-signers file")
    parser.add_argument("--issued-at", type=int, help="Unix seconds used to build this update")
    parser.add_argument(
        "--renew", action="store_true", help="advance the expiry without changing releases"
    )
    parser.add_argument(
        "--verify", type=Path, help="verify an envelope against the exact reviewed update"
    )
    for part in catalogue.PRODUCTS:
        parser.add_argument(
            f"--{part}", nargs=3, action="append", metavar=("DIRECTORY", "TAG", "APPROVED_SHA256")
        )
    argv = sys.argv[1:] if argv is None else argv
    args = parser.parse_args(argv)
    try:
        if args.pack:
            require(len(argv) == 3, "Use --pack with the payload and signature only.")
            payload, signature = args.pack
            sys.stdout.buffer.write(
                catalogue.pack(
                    _read(payload, catalogue.MAX_PAYLOAD), _read(signature, catalogue.MAX_SIGNATURE)
                )
            )
            return
        updates = {}
        for part in catalogue.PRODUCTS:
            values = getattr(args, part)
            if values:
                require(len(values) == 1, f"Specify --{part} once.")
                updates[part] = values[0]
        expected = build(
            updates, args.issued_at, previous=args.previous, trust=args.trust, renew=args.renew
        )
        if args.verify:
            observed = _verified(args.verify, args.trust)
            require(
                catalogue.serialize(observed) == expected,
                "The signed catalogue differs from the reviewed update.",
            )
        else:
            sys.stdout.buffer.write(expected)
    except FleetManagerError as error:
        parser.error(str(error))
    except (
        AttributeError,
        IndexError,
        KeyError,
        OSError,
        RecursionError,
        TypeError,
        ValueError,
        BadZipFile,
    ):
        parser.error("Could not verify the supplied catalogue or deployment artifacts.")


if __name__ == "__main__":
    main()

"""Build a portable release from the exact local source selected in the wizard."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path

import boto3
from botocore.config import Config

from .artifacts import load_release
from .fleet_api import FleetManagerError
from .guided_install import FLEET_READ_ROLES, PROFILE, REGION, STAGE
from .guided_release_index import PRODUCTS
from .release_builder import export_release

SOURCE_SUFFIXES = {".py", ".json", ".yaml", ".yml"}
PRIVATE_NAMES = {
    ".aws",
    ".git",
    ".netrc",
    ".npmrc",
    ".opencdr.json",
    ".pypirc",
    ".serverless",
    ".ssh",
    ".venv",
    "__pycache__",
    "build",
    "credentials",
    "id_ed25519",
    "id_rsa",
    "node_modules",
    "secrets",
}
PRIVATE_SUFFIXES = {".key", ".pem", ".p12", ".pfx", ".jks"}
BUILD_ENV = {
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "PIP_INDEX_URL",
}
PACKAGE_ENV = {
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    "SERVERLESS_ACCESS_KEY",
    "SERVERLESS_LICENSE_KEY",
}
VERSION = r"(\d+\.\d+\.\d+)(?:[.a-zA-Z0-9+-]*)"


def _git(repository, *args):
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    try:
        return subprocess.run(
            [
                "git",
                "--no-optional-locks",
                "-c",
                "core.fsmonitor=false",
                "-C",
                str(repository),
                *args,
            ],
            env=env,
            capture_output=True,
            check=True,
            timeout=20,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        raise FleetManagerError(
            "Choose a readable local Git checkout with a committed HEAD"
        ) from None


def _private_path(path):
    return (
        any(name.lower() in PRIVATE_NAMES or name.lower().startswith(".env") for name in path.parts)
        or path.suffix.lower() in PRIVATE_SUFFIXES
    )


def _source_file(repository, path):
    if (
        path.is_absolute()
        or ".." in path.parts
        or not path.parts
        or any((repository / parent).is_symlink() for parent in path.parents)
    ):
        raise FleetManagerError("Source snapshot contains an unsafe path or symbolic link")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        descriptor = os.open(repository / path, flags)
    except FileNotFoundError:
        return None
    with os.fdopen(descriptor, "rb") as source:
        mode = os.fstat(source.fileno()).st_mode
        if not stat.S_ISREG(mode):
            raise FleetManagerError("Source snapshot may contain only regular files")
        return source.read(), bool(mode & stat.S_IXUSR)


def _snapshot_paths(repository):
    paths = {}
    for row in _git(repository, "ls-files", "--cached", "--stage", "-z").split(b"\0"):
        if not row:
            continue
        entry, raw_path = row.split(b"\t", 1)
        mode, digest, stage = entry.split()
        if stage != b"0":
            raise FleetManagerError("Resolve the repository's merge conflicts before building")
        path = Path(os.fsdecode(raw_path))
        # Supported build layouts do not copy submodules or reuse checked-in build outputs.
        if mode != b"160000" and not _private_path(path):
            paths[path] = (mode, digest)
    untracked_source = sorted(
        path
        for raw_path in _git(repository, "ls-files", "--others", "--exclude-standard", "-z").split(
            b"\0"
        )
        if raw_path
        and (path := Path(os.fsdecode(raw_path))).parts[0] in {"src", "deployment"}
        and path.suffix.lower() in SOURCE_SUFFIXES
        and not _private_path(path)
    )
    paths.update(dict.fromkeys(untracked_source))
    return paths, untracked_source


def _snapshot(part, repository, destination=None):
    product = PRODUCTS.get(part)
    if product is None:
        raise FleetManagerError("Choose Core or Fleet Manager source")
    try:
        root = Path(repository).expanduser().resolve(strict=True)
    except (OSError, RuntimeError):
        raise FleetManagerError("The local repository directory does not exist") from None
    if (
        not root.is_dir()
        or root != Path(os.fsdecode(_git(root, "rev-parse", "--show-toplevel")).strip()).resolve()
    ):
        raise FleetManagerError("Enter the root directory of the local Git checkout")
    commit = _git(root, "rev-parse", "--verify", "HEAD").decode().strip()
    paths, untracked_source = _snapshot_paths(root)
    required = {
        Path("pyproject.toml"),
        Path("serverless.yml"),
        Path("package-lock.json"),
        Path("package.json"),
        Path("scripts/verify_package.py"),
        Path("requirements.lock" if part == "fleet" else "requirements.txt"),
    }
    if part == "fleet":
        required.add(Path("scripts/package.py"))
    digest = hashlib.sha256(commit.encode() + b"\0")
    dirty = bool(_git(root, "diff", "--cached", "--name-only", "--ignore-submodules=all", "-z"))
    git_algorithm = "sha1" if len(commit) == 40 else "sha256"
    metadata = {}
    copied = set()
    for path, indexed in sorted(paths.items()):
        tracked = indexed is not None
        data = _source_file(root, path)
        if data is None:
            if not tracked:
                raise FleetManagerError("Source changed while the checkout was inspected. Retry.")
            dirty = True
            continue
        content, executable = data
        if tracked and not dirty:
            mode, indexed_digest = indexed
            blob = hashlib.new(git_algorithm, usedforsecurity=False)
            blob.update(f"blob {len(content)}\0".encode())
            blob.update(content)
            dirty = blob.hexdigest().encode() != indexed_digest or executable != (mode == b"100755")
        digest.update(os.fsencode(path) + b"\0" + bytes((int(tracked), int(executable))))
        digest.update(hashlib.sha256(content).digest())
        copied.add(path)
        if path in {Path("pyproject.toml"), Path("serverless.yml")}:
            metadata[path] = content
        if destination is not None:
            target = destination / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
            target.chmod(0o700 if executable else 0o600)

    manifest = metadata.get(Path("serverless.yml"), b"")
    if not required.issubset(copied) or not re.search(
        rb"(?m)^service:\s*" + re.escape(product.encode()) + rb"[ \t]*$", manifest
    ):
        raise FleetManagerError(f"The checkout is missing the supported {product} build layout")
    base = (
        tomllib.loads(metadata[Path("pyproject.toml")].decode()).get("project", {}).get("version")
    )
    match = re.fullmatch(VERSION, base or "")
    if not match:
        raise FleetManagerError("The checkout has no supported project version")
    if commit != _git(root, "rev-parse", "--verify", "HEAD").decode().strip():
        raise FleetManagerError("The repository HEAD changed during the snapshot. Retry.")
    fingerprint = digest.hexdigest()
    return {
        "repository": str(root),
        "product": product,
        "commit": commit,
        "dirty": bool(dirty or untracked_source),
        "untracked_source": [path.as_posix() for path in untracked_source],
        "snapshot_sha256": fingerprint,
        "project_version": base,
        "version": f"{match.group(1)}-local.{fingerprint}",
    }


def inspect_repository(part, repository):
    """Inspect tracked files and explicitly listed new runtime/configuration sources."""
    try:
        return _snapshot(part, repository)
    except (OSError, ValueError, TypeError):
        raise FleetManagerError("Could not read the repository or its build metadata") from None


def _verify_account(profile, account_id, region):
    session = boto3.Session(profile_name=profile, region_name=region)
    sts = session.client(
        "sts",
        config=Config(
            connect_timeout=5,
            read_timeout=10,
            retries={"total_max_attempts": 1},
            ignore_configured_endpoint_urls=True,
        ),
    )
    if sts.get_caller_identity().get("Account") != account_id:
        raise FleetManagerError("The build profile no longer resolves to the selected AWS account")


def _run(command, repository, env, label):
    print(f"[{label}]", flush=True)
    try:
        subprocess.run(command, cwd=repository, env=env, stdin=subprocess.DEVNULL, check=True)
    except OSError:
        raise FleetManagerError(
            f"{label} could not start. Check the build prerequisites."
        ) from None
    except subprocess.CalledProcessError:
        raise FleetManagerError(
            f"{label} failed. Correct the error above and retry the build."
        ) from None


def _package(part, repository, *, profile, account_id, region, stage, version):
    env = {key: value for key, value in os.environ.items() if key in BUILD_ENV}
    env.update(CI="1", PYTHONDONTWRITEBYTECODE="1")
    npm = shutil.which("npm")
    if npm is None or not shutil.which("node"):
        raise FleetManagerError("Install Node.js and npm to build the selected local repository")
    python312 = shutil.which("python3.12")
    if part == "core" and not (shutil.which("docker") and python312):
        raise FleetManagerError("The Core build requires Docker and Python 3.12 on PATH")
    build_python = python312 or (sys.executable if sys.version_info >= (3, 12) else None)
    if not build_python:
        raise FleetManagerError("Install Python 3.12 or later for the Fleet build")
    _run([npm, "ci", "--ignore-scripts"], repository, env, "Installing locked Node dependencies")
    if part == "fleet":
        _run(
            [build_python, "scripts/verify_package.py"],
            repository,
            env,
            "Building and verifying the Fleet runtime",
        )
    package_env = {**env, **{key: os.environ[key] for key in PACKAGE_ENV if key in os.environ}}
    # Without this flag, Serverless v4 can create its shared S3 bucket and
    # SSM parameter while packaging. The exporter rebinds Lambda code to
    # the artifact bucket reviewed by ocdr.
    package_env.update(
        AWS_PROFILE=profile,
        AWS_DEFAULT_PROFILE=profile,
        AWS_REGION=region,
        AWS_DEFAULT_REGION=region,
        SECURITY_ACCOUNT_ID=account_id,
        AWS_EC2_METADATA_DISABLED="true",
        AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",
        ENABLE_LEGACY_DEPLOYMENT_BUCKET="true",
    )
    security_profile = "hardened" if part == "core" else "standard"
    compiled = repository / ".serverless"
    serverless = repository / "node_modules/.bin/serverless"
    _run(
        [
            str(serverless),
            "package",
            "--stage",
            stage,
            "--region",
            region,
            "--package",
            str(compiled),
            "--aws-profile",
            profile,
            f"--param=securityProfile={security_profile}",
            *([f"--param=coreVersion={version}"] if part == "core" else []),
        ],
        repository,
        package_env,
        "Packaging the AWS template",
    )
    if part == "core":
        _run(
            [build_python, "scripts/verify_package.py", str(compiled)],
            repository,
            env,
            "Verifying the Core runtime",
        )
    template = compiled / "cloudformation-template-update-stack.json"
    runtime = compiled / "opencdr.zip" if part == "core" else repository / "build/fleet-manager.zip"
    for item in (template, runtime):
        if item.is_symlink() or not item.is_file() or not item.resolve().is_relative_to(repository):
            raise FleetManagerError("Packaging did not generate the expected template and runtime")
    return template, runtime


def _remove_packaging_bucket(path):
    template = json.loads(path.read_bytes())
    resources = template["Resources"]
    packaging_resources = {
        "ServerlessDeploymentBucket": "AWS::S3::Bucket",
        "ServerlessDeploymentBucketPolicy": "AWS::S3::BucketPolicy",
    }
    for name, kind in packaging_resources.items():
        if name in resources and resources[name]["Type"] != kind:
            raise FleetManagerError("Serverless deployment bucket logical ID is already in use")
        resources.pop(name, None)
    template.get("Outputs", {}).pop("ServerlessDeploymentBucketName", None)
    retained = {**template, "Resources": {}}
    for name, resource in resources.items():
        properties = resource.get("Properties", {})
        # The portable exporter replaces this one remaining bucket reference.
        if resource["Type"] == "AWS::Lambda::Function" and "S3Key" in properties.get("Code", {}):
            properties = {key: value for key, value in properties.items() if key != "Code"}
            resource = {**resource, "Properties": properties}
        retained["Resources"][name] = resource
    if any(name in json.dumps(retained) for name in packaging_resources):
        raise FleetManagerError("The template uses the packaging bucket outside Lambda code")
    path.write_text(json.dumps(template))


def _verify_core_package_files(runtime, expected):
    """The stable Core build must ship the reviewed catalog and management handler."""
    try:
        with zipfile.ZipFile(runtime) as archive:
            names = archive.namelist()
            for name, content in expected.items():
                if (
                    names.count(name) != 1
                    or archive.getinfo(name).file_size != len(content)
                    or archive.read(name) != content
                ):
                    raise FleetManagerError(
                        f"Core runtime does not match the reviewed detection package file: {name}"
                    )
    except zipfile.BadZipFile:
        raise FleetManagerError("Cannot verify the Core detection package files") from None


def _private_cache(path):
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    entry = path.lstat()
    if not stat.S_ISDIR(entry.st_mode) or entry.st_uid != os.geteuid() or entry.st_mode & 0o077:
        raise FleetManagerError("Use an owner-only local release cache directory")
    return path.resolve()


def build_local_release(
    part,
    repository,
    *,
    profile,
    account_id,
    region,
    stage,
    cache_root=None,
    expected_snapshot_sha256=None,
    release_version=None,
):
    """Package the reviewed local snapshot without deploying or writing to its checkout."""
    if not all(
        isinstance(value, str) and re.fullmatch(pattern, value)
        for value, pattern in (
            (profile, PROFILE),
            (account_id, r"\d{12}"),
            (region, REGION),
            (stage, STAGE),
        )
    ):
        raise FleetManagerError("Select an exact AWS profile, account, Region and stage")
    cache_path = Path(cache_root or Path.home() / ".cache/opencdr-deploy/local-releases")
    try:
        cache = _private_cache(cache_path.expanduser())
        with tempfile.TemporaryDirectory(prefix=".build-", dir=cache) as temporary:
            output = Path(temporary)
            source = output / "source"
            source.mkdir()
            review = _snapshot(part, repository, source)
            if (
                expected_snapshot_sha256 is not None
                and review["snapshot_sha256"] != expected_snapshot_sha256
            ):
                raise FleetManagerError(
                    "The source changed after review. Review it again before building."
                )
            if release_version is not None and (
                not expected_snapshot_sha256
                or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", release_version)
                or review["dirty"]
                or review["project_version"] != release_version
            ):
                raise FleetManagerError("A stable build requires an exact clean release snapshot.")
            package_files = {}
            if release_version and part == "core":
                from .detection_packages import ASSET

                # Capture these before any commands run inside the build directory.
                package_files = {
                    path: (source / path).read_bytes()
                    for path in (ASSET, "src/handlers/detection_packages.py")
                }
            _verify_account(profile, account_id, region)
            version = release_version or review["version"]
            # The exporter substitutes the build stage throughout the template.
            # Keep the literal security profile distinct from that stage.
            build_stage = "ocdr-build" if part == "core" and stage == "hardened" else stage
            template, runtime = _package(
                part,
                source,
                profile=profile,
                account_id=account_id,
                region=region,
                stage=build_stage,
                version=version,
            )
            _remove_packaging_bucket(template)
            release = output / "release"
            result = export_release(
                template,
                runtime,
                release,
                product=review["product"],
                version=version,
                stage=build_stage,
                region=region,
                account_id=account_id,
            )
            pin = result["sha256"]
            _, portable = load_release(release, pin)
            if package_files:
                from .core_console_observer import verify_native_observer

                # load_release has already checked the feed guard against this runtime.
                feed = portable["Resources"].get("DetectionFeedTable", {})
                if feed.get("Type") != "AWS::DynamoDB::Table":
                    raise FleetManagerError("The Core release lacks detection activation.")
                verify_native_observer(portable)
                _verify_core_package_files(release / "runtime.zip", package_files)
            if release_version and part == "fleet":
                outputs = portable.get("Outputs", {})
                if not all(role in outputs for role in FLEET_READ_ROLES):
                    raise FleetManagerError(
                        "The Fleet release lacks the guided read-only role outputs."
                    )
            release.chmod(0o700)
            for item in release.iterdir():
                item.chmod(0o600)
            target = cache / pin
            try:
                release.rename(target)
            except OSError:
                if not target.is_dir():
                    raise
                _private_cache(target)
                load_release(target, pin)
            return str(target), pin, version
    except (OSError, ValueError, TypeError, KeyError):
        raise FleetManagerError("Could not build or verify the local portable release") from None

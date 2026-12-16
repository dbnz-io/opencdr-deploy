#!/usr/bin/env python3
"""Install and manage multiple named OpenCDR deployments from one computer."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import importlib.metadata
import json
import math
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from botocore.exceptions import BotoCoreError, ClientError

from . import __version__, artifacts
from .core_api import CoreAPI
from .fleet import FleetConfigError, load_fleet_config
from .fleet_api import FleetManagerError, endpoint
from .fleet_manager import configure_parser as configure_fleet_parser
from .fleet_manager import execute as execute_fleet
from .sources import (
    DEFAULT_CORE_REPOSITORY,
    DEFAULT_SOURCE_ROOT,
    SourceError,
    install_core_source,
    installed_versions,
)

DEFAULT_REGISTRY = Path(
    os.environ.get("OPENCDR_DEPLOY_REGISTRY", "~/.config/opencdr/deployments.json")
).expanduser()
DEFAULT_ARTIFACT_ROOT = Path(
    os.environ.get("OPENCDR_ARTIFACT_ROOT", "~/.cache/opencdr/artifacts")
).expanduser()
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SECRET_RE = re.compile(r"(secret|password|token|credential|api.?key)", re.IGNORECASE)
KNOWN_FEATURES = {
    "archiveEnabled": {"true", "false"},
    "xrayEnabled": {"true", "false"},
    "securityProfile": {"standard", "hardened"},
}
SCRIPT_CONTEXT: dict[str, list[tuple[str, str]]] = {
    "load_rules.sh": [("--stage", "stage"), ("--region", "region")],
    "test_deployed.sh": [("--stage", "stage"), ("--region", "region")],
    "cost_report.sh": [("--stage", "stage"), ("--region", "region")],
    "setup_region_forwarding.sh": [("--stage", "stage"), ("--home-region", "region")],
    "setup_org_forwarding.sh": [("--stage", "stage"), ("--central-region", "region")],
    "check_security_profile_transition.sh": [
        ("--stage", "stage"),
        ("--region", "region"),
        ("--target", "securityProfile"),
    ],
}
API_SCRIPTS = {"opencdr.py", "check_s3_ingestion.py"}
MCP_DISTRIBUTION = "opencdr-mcp"
MCP_EXECUTABLE = "opencdr-mcp"
MCP_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+!-]*$")


class DeployError(RuntimeError):
    """A user-facing deployment-manager error."""


class APIResponseError(DeployError):
    """A deployed OpenCDR API request returned an error."""


class _NoAPIRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # An API key must never follow a redirect to another endpoint.
        return None


urlopen = build_opener(_NoAPIRedirects()).open


def _path(value: str | Path) -> Path:
    return Path(value).expanduser().resolve()


class Registry(dict):
    """Keep the original snapshot so simultaneous CLI commands cannot overwrite it."""

    def __init__(self, data: dict[str, Any]):
        super().__init__(data)
        self.original = deepcopy(data)


def read_registry(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        return {"version": 1, "deployments": {}}
    except (OSError, json.JSONDecodeError) as exc:
        raise DeployError(f"Cannot read deployment registry {path}: {exc}") from exc
    if (
        not isinstance(data, dict)
        or data.get("version") != 1
        or not isinstance(data.get("deployments"), dict)
        or not isinstance(data.get("fleet_managers", {}), dict)
    ):
        raise DeployError(f"Unsupported deployment registry format in {path}")
    return data


def load_registry(path: Path) -> Registry:
    return Registry(read_registry(path))


def save_registry(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_name(path.name + ".lock")
    with os.fdopen(os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "wb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if isinstance(data, Registry) and read_registry(path) != data.original:
            raise DeployError(
                "The local deployment registry changed during this command. Recheck its current "
                "entries and any original AWS operation before trying again."
            )
        with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as file:
            temporary = Path(file.name)
            try:
                file.write(json.dumps(data, indent=2, sort_keys=True) + "\n")
                file.flush()
                os.fsync(file.fileno())
                file.close()
                temporary.replace(path)
            finally:
                temporary.unlink(missing_ok=True)
        if isinstance(data, Registry):
            data.original = deepcopy(dict(data))


def require_name(name: str) -> str:
    if not NAME_RE.fullmatch(name):
        raise DeployError(
            "Deployment names must be 1-64 letters, numbers, dots, underscores or hyphens"
        )
    return name


def validate_parameter(key: str, value: str) -> None:
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", key):
        raise DeployError(f"Invalid Serverless parameter name: {key!r}")
    if SECRET_RE.search(key):
        raise DeployError(
            f"Refusing to store potentially sensitive parameter {key!r}; use environment/SSM"
        )
    allowed = KNOWN_FEATURES.get(key)
    if allowed and value not in allowed:
        raise DeployError(f"{key} must be one of: {', '.join(sorted(allowed))}")
    if "\n" in value or "\r" in value:
        raise DeployError(f"Parameter {key!r} cannot contain newlines")


def parse_assignment(raw: str) -> tuple[str, str]:
    if "=" not in raw:
        raise DeployError(f"Expected NAME=VALUE, got {raw!r}")
    key, value = raw.split("=", 1)
    validate_parameter(key, value)
    return key, value


def validate_deployment(deployment: dict[str, Any], *, require_repository: bool = True) -> None:
    if "prebuilt" in deployment:
        validate_prebuilt_core(deployment)
        return
    for field in ("repository", "stage", "region"):
        if not isinstance(deployment.get(field), str) or not deployment[field].strip():
            raise DeployError(f"Deployment field {field!r} is required")
    if not NAME_RE.fullmatch(deployment["stage"]):
        raise DeployError("Stage must contain only letters, numbers, dots, underscores or hyphens")
    if not re.fullmatch(r"[a-z]{2}(?:-gov)?-[a-z]+-\d", deployment["region"]):
        raise DeployError(f"Invalid AWS region name: {deployment['region']!r}")
    if require_repository:
        repo = _path(deployment["repository"])
        if not (repo / "serverless.yml").is_file() or not (repo / "scripts").is_dir():
            raise DeployError(f"Not an OpenCDR repository: {repo}")
    expected_account_id = deployment.get("expected_account_id")
    if expected_account_id is not None and not re.fullmatch(r"\d{12}", expected_account_id):
        raise DeployError("expected_account_id must contain exactly 12 digits")
    parameters = deployment.setdefault("parameters", {})
    if not isinstance(parameters, dict):
        raise DeployError("Deployment parameters must be an object")
    for key, value in parameters.items():
        validate_parameter(key, str(value))


def validate_prebuilt_core(deployment: dict[str, Any]) -> None:
    reference = deployment.get("prebuilt")
    account = deployment.get("expected_account_id")
    stage = deployment.get("stage")
    region = deployment.get("region")
    profile = deployment.get("aws_profile")
    api_url = deployment.get("api_url")
    if (
        not isinstance(reference, dict)
        or set(reference) != {"plan_sha256", "release_sha256", "template_sha256", "stack_id"}
        or not all(
            isinstance(reference[key], str) and re.fullmatch(r"[a-f0-9]{64}", reference[key])
            for key in ("plan_sha256", "release_sha256", "template_sha256")
        )
        or not isinstance(account, str)
        or not re.fullmatch(r"\d{12}", account)
        or not isinstance(stage, str)
        or not re.fullmatch(r"[a-z][a-z0-9-]{0,17}", stage)
        or not isinstance(region, str)
        or not re.fullmatch(r"[a-z]{2}(?:-[a-z]+)+-\d+", region)
        or not isinstance(profile, str)
        or not profile.strip()
        or deployment.get("auth_mode") != "iam"
        or not isinstance(deployment.get("access"), str)
        or not isinstance(api_url, str)
        or not re.fullmatch(
            rf"arn:aws:cloudformation:{region}:{account}:stack/"
            rf"(?:opencdr-{stage}|StackSet-[A-Za-z0-9-]{{1,119}})/"
            r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}",
            str(reference["stack_id"]),
        )
    ):
        raise DeployError("Invalid adopted Core record. Adopt it again from the original plan.")
    endpoint(api_url, region, stage)


def require_deployment(registry: dict[str, Any], name: str) -> dict[str, Any]:
    try:
        deployment = registry["deployments"][name]
    except KeyError as exc:
        raise DeployError(f"Unknown deployment {name!r}; run 'installations list'") from exc
    validate_deployment(deployment)
    return deployment


def repository(deployment: dict[str, Any]) -> Path:
    if "prebuilt" in deployment:
        raise DeployError(
            "This command needs a Core source checkout. For an adopted Core, use 'status', "
            "'doctor', 'api request' or the reviewed prebuilt 'release' commands."
        )
    return _path(deployment["repository"])


def stack_name(deployment: dict[str, Any]) -> str:
    return f"opencdr-{deployment['stage']}"


def deployment_env(deployment: dict[str, Any]) -> dict[str, str]:
    env = os.environ.copy()
    profile = deployment.get("aws_profile")
    if profile:
        env["AWS_PROFILE"] = profile
        env["AWS_DEFAULT_PROFILE"] = profile
    env["AWS_REGION"] = deployment["region"]
    env["AWS_DEFAULT_REGION"] = deployment["region"]
    return env


def run(
    command: Sequence[str],
    *,
    cwd: Path,
    env: dict[str, str] | None = None,
    capture: bool = False,
    dry_run: bool = False,
    conceal_arguments: bool = False,
) -> subprocess.CompletedProcess[str]:
    printable = command[0] + " [arguments concealed]" if conceal_arguments else shlex.join(command)
    if dry_run:
        print(f"Would run in {cwd}: {printable}")
        return subprocess.CompletedProcess(command, 0, "", "")
    print(f"+ {printable}", flush=True)
    return subprocess.run(
        list(command), cwd=cwd, env=env, check=True, text=True, capture_output=capture
    )


def effective_parameters(deployment: dict[str, Any]) -> dict[str, str]:
    parameters = dict(deployment.get("parameters", {}))
    parameters.setdefault(
        "legacyApiEnabled", "false" if deployment.get("auth_mode") == "iam" else "true"
    )
    return parameters


def parameter_args(deployment: dict[str, Any]) -> list[str]:
    return [
        f"--param={key}={value}" for key, value in sorted(effective_parameters(deployment).items())
    ]


def git_revision(repo: Path) -> str:
    return run(["git", "rev-parse", "HEAD"], cwd=repo, capture=True).stdout.strip()


def git_status(repo: Path) -> str:
    return run(["git", "status", "--porcelain"], cwd=repo, capture=True).stdout


def hash_directory(path: Path) -> str:
    digest = hashlib.sha256()
    files = sorted(p for p in path.rglob("*") if p.is_file() and p.name != "manifest.json")
    for item in files:
        digest.update(item.relative_to(path).as_posix().encode())
        digest.update(b"\0")
        with item.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
    return digest.hexdigest()


def artifact_path(name: str, repo: Path, root: Path) -> Path:
    revision = git_revision(repo)[:12]
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return root / name / f"{stamp}-{revision}"


def package_deployment(
    name: str,
    deployment: dict[str, Any],
    destination: Path | None,
    artifact_root: Path,
    *,
    dry_run: bool = False,
    allow_dirty: bool = False,
) -> Path:
    repo = repository(deployment)
    source_status = "" if dry_run else git_status(repo)
    if source_status and not allow_dirty:
        raise DeployError(
            "Repository has uncommitted changes; commit them or use --allow-dirty for a "
            "development-only artifact"
        )
    if destination is None and dry_run:
        # A preview must work without invoking git in the selected checkout.
        destination = artifact_root / name / "<timestamp>-<revision>"
    output = _path(destination or artifact_path(name, repo, artifact_root))
    if output.exists() and any(output.iterdir()):
        raise DeployError(f"Artifact directory is not empty: {output}")
    if not dry_run:
        output.mkdir(parents=True, exist_ok=True)
        os.chmod(output, 0o700)
    command = [
        "npx",
        "serverless",
        "package",
        "--stage",
        deployment["stage"],
        "--region",
        deployment["region"],
        "--package",
        str(output),
        *parameter_args(deployment),
    ]
    run(
        command,
        cwd=repo,
        env=deployment_env(deployment),
        dry_run=dry_run,
        conceal_arguments=True,
    )
    if dry_run:
        return output
    if git_status(repo) != source_status:
        raise DeployError("Repository changed while packaging; refusing an inconsistent artifact")
    os.chmod(output, 0o700)
    manifest = {
        "schema": 1,
        "deployment": name,
        "repository": str(repo),
        "stage": deployment["stage"],
        "region": deployment["region"],
        "parameters": effective_parameters(deployment),
        "git_revision": git_revision(repo),
        "source_dirty": bool(source_status),
        "source_status_sha256": (
            hashlib.sha256(source_status.encode()).hexdigest() if source_status else None
        ),
        "created_at": datetime.now(UTC).isoformat(),
        "artifact_sha256": hash_directory(output),
    }
    manifest_path = output / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    os.chmod(manifest_path, 0o600)
    print(f"Packaged {name!r} as {output}")
    return output


def read_manifest(path: Path, name: str, deployment: dict[str, Any]) -> dict[str, Any]:
    manifest_path = path / "manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise DeployError(f"Invalid or missing artifact manifest: {manifest_path}") from exc
    expected = {
        "deployment": name,
        "stage": deployment["stage"],
        "region": deployment["region"],
        "parameters": effective_parameters(deployment),
    }
    for key, value in expected.items():
        if manifest.get(key) != value:
            raise DeployError(
                f"Artifact {key} does not match deployment registry: "
                f"{manifest.get(key)!r} != {value!r}"
            )
    if manifest.get("artifact_sha256") != hash_directory(path):
        raise DeployError("Artifact contents changed after packaging; refusing deployment")
    return manifest


def transition_check(
    deployment: dict[str, Any], *, allow_downgrade: bool, dry_run: bool = False
) -> None:
    repo = repository(deployment)
    target = deployment.get("parameters", {}).get("securityProfile", "standard")
    command = [
        str(repo / "scripts" / "check_security_profile_transition.sh"),
        "--stage",
        deployment["stage"],
        "--region",
        deployment["region"],
        "--target",
        target,
    ]
    if allow_downgrade:
        command.append("--allow-downgrade")
    run(command, cwd=repo, env=deployment_env(deployment), dry_run=dry_run)


def deploy_artifact(
    name: str,
    deployment: dict[str, Any],
    artifact: Path,
    *,
    allow_downgrade: bool,
    dry_run: bool,
) -> None:
    repo = repository(deployment)
    artifact = _path(artifact)
    if not dry_run:
        manifest = read_manifest(artifact, name, deployment)
        template = json.loads((artifact / "cloudformation-template-update-stack.json").read_text())
        if "DetectionFeedTable" in template.get("Resources", {}):
            raise DeployError(
                "Core detection storage requires guarded deployment: use release export, "
                "release plan and release execute, then a reviewed detection-activation plan"
            )
        import boto3

        from .ownership_contract import guard_legacy_deployment

        guard_legacy_deployment(
            boto3.Session(
                profile_name=deployment.get("aws_profile"), region_name=deployment["region"]
            ),
            stack_name(deployment),
        )
        print(
            f"Deploying immutable artifact for {manifest['git_revision'][:12]} "
            f"({manifest['artifact_sha256'][:12]})"
        )
    transition_check(deployment, allow_downgrade=allow_downgrade, dry_run=dry_run)
    run(
        [
            "npx",
            "serverless",
            "deploy",
            "--conceal",
            "--stage",
            deployment["stage"],
            "--region",
            deployment["region"],
            "--package",
            str(artifact),
        ],
        cwd=repo,
        env=deployment_env(deployment),
        dry_run=dry_run,
    )


def aws_json(deployment: dict[str, Any], arguments: list[str]) -> Any:
    result = run(
        ["aws", *arguments, "--region", deployment["region"], "--output", "json"],
        cwd=repository(deployment),
        env=deployment_env(deployment),
        capture=True,
    )
    return json.loads(result.stdout)


def verify_expected_account(deployment: dict[str, Any]) -> str:
    expected = deployment.get("expected_account_id")
    if not expected:
        return ""
    identity = aws_json(deployment, ["sts", "get-caller-identity"])
    actual = str(identity.get("Account", ""))
    if actual != expected:
        raise DeployError(
            f"AWS account mismatch for profile {deployment.get('aws_profile') or '<default>'}: "
            f"expected {expected}, got {actual or '<unknown>'}"
        )
    return actual


def prepare_deployment(
    deployment: dict[str, Any], *, runtime_only: bool, skip_submodules: bool, dry_run: bool
) -> None:
    repo = repository(deployment)
    if not skip_submodules:
        run(
            ["git", "submodule", "update", "--init", "--recursive"],
            cwd=repo,
            env=deployment_env(deployment),
            dry_run=dry_run,
        )
    run(["npm", "ci"], cwd=repo, env=deployment_env(deployment), dry_run=dry_run)
    python = shutil.which("python3.12")
    if not python:
        raise DeployError("Python 3.12 was not found")
    run([python, "-m", "venv", ".venv"], cwd=repo, dry_run=dry_run)
    requirements = "requirements.txt" if runtime_only else "requirements-dev.txt"
    run(
        [
            str(repo / ".venv" / "bin" / "pip"),
            "install",
            "--require-hashes",
            "-r",
            requirements,
        ],
        cwd=repo,
        dry_run=dry_run,
    )


def build_deployment(
    *,
    name: str,
    stage: str,
    region: str,
    aws_profile: str | None,
    expected_account_id: str | None,
    parameters: dict[str, str],
    local_repository: str | None,
    core_version: str | None,
    core_repository_url: str,
    source_root: Path,
    dry_run: bool,
) -> dict[str, Any]:
    if local_repository and core_version:
        raise DeployError("Choose either --repository or --core-version, not both")
    source = None
    if core_version:
        managed_path, source = install_core_source(
            name=name,
            version=core_version,
            repository_url=core_repository_url,
            root=source_root,
            runner=run,
            dry_run=dry_run,
        )
        source["root"] = str(source_root.expanduser().resolve())
        repo = managed_path
    else:
        repo = _path(local_repository or Path.cwd())
    item: dict[str, Any] = {
        "repository": str(repo),
        "auth_mode": "iam",
        "access": "operator",
        "stage": stage,
        "region": region,
        "parameters": parameters,
    }
    if aws_profile:
        item["aws_profile"] = aws_profile
    if expected_account_id:
        item["expected_account_id"] = expected_account_id
    if source:
        item["source"] = source
    validate_deployment(item, require_repository=not (dry_run and core_version is not None))
    return item


def deployment_status(name: str, deployment: dict[str, Any]) -> dict[str, Any]:
    if "prebuilt" in deployment:
        return {
            "deployment": name,
            "kind": "prebuilt",
            "account": deployment["expected_account_id"],
            "stage": deployment["stage"],
            "region": deployment["region"],
            "service_endpoint": deployment["api_url"],
            "adopted_installation": deployment["prebuilt"],
            "core_status": CoreAPI(prebuilt_core_connection(deployment)).verify(),
        }
    response = aws_json(
        deployment,
        ["cloudformation", "describe-stacks", "--stack-name", stack_name(deployment)],
    )
    stacks = response.get("Stacks", [])
    if not stacks:
        raise DeployError(f"Stack {stack_name(deployment)} was not found")
    stack = stacks[0]
    outputs = {item["OutputKey"]: item.get("OutputValue") for item in stack.get("Outputs", [])}
    return {
        "deployment": name,
        "account": aws_json(deployment, ["sts", "get-caller-identity"]).get("Account"),
        "stack": stack_name(deployment),
        "stack_status": stack.get("StackStatus"),
        "stage": deployment["stage"],
        "region": deployment["region"],
        "aws_profile": deployment.get("aws_profile"),
        "configured_parameters": deployment.get("parameters", {}),
        "deployed_core_version": outputs.get("CoreVersion"),
        "deployed_security_profile": outputs.get("CoreSecurityProfile"),
        "deployed_archive_enabled": (
            outputs["ArchiveEnabled"] == "true"
            if outputs.get("ArchiveEnabled") in {"true", "false"}
            else None
        ),
        "deployed_xray_enabled": (
            outputs["XRayEnabled"] == "true"
            if outputs.get("XRayEnabled") in {"true", "false"}
            else None
        ),
        "service_endpoint": outputs.get("ServiceEndpoint"),
    }


def script_command(repo: Path, script: Path) -> list[str]:
    if script.suffix == ".py":
        if script.name == "opencdr.py":
            # Management uses the installed CLI's IAM transport and dependencies,
            # independently of the Core build environment.
            return [sys.executable, str(script)]
        candidate = repo / ".venv" / "bin" / "python"
        return [str(candidate if candidate.exists() else Path(sys.executable)), str(script)]
    if script.suffix == ".sh":
        return ["bash", str(script)]
    raise DeployError("Only .py and .sh files inside the repository scripts directory are allowed")


def available_scripts(repo: Path) -> list[str]:
    return sorted(
        path.name for path in (repo / "scripts").iterdir() if path.suffix in {".py", ".sh"}
    )


def resolve_script(repo: Path, name: str) -> Path:
    candidate = (repo / "scripts" / Path(name).name).resolve()
    scripts_dir = (repo / "scripts").resolve()
    if candidate.parent != scripts_dir or not candidate.is_file():
        raise DeployError(f"Unknown operational script {name!r}; run 'scripts list'")
    return candidate


def context_arguments(script: str, deployment: dict[str, Any], arguments: list[str]) -> list[str]:
    injected: list[str] = []
    context = dict(deployment)
    context["securityProfile"] = deployment.get("parameters", {}).get("securityProfile", "standard")
    for option, field in SCRIPT_CONTEXT.get(script, []):
        if option not in arguments:
            injected.extend([option, str(context[field])])
    return [*injected, *arguments]


def child_arguments(arguments: list[str]) -> list[str]:
    """Remove argparse's optional separator before forwarding child arguments."""
    return arguments[1:] if arguments[:1] == ["--"] else arguments


def _command_index(values: Sequence[str]) -> int:
    """Find the root command without interpreting option values or script arguments."""
    index = 0
    while index < len(values):
        if values[index] in {"--registry", "--deployment"}:
            index += 2
        elif values[index].startswith(("--registry=", "--deployment=")):
            index += 1
        else:
            break
    return index


def normalize_operator_argv(argv: Sequence[str] | None) -> list[str]:
    """Keep leading help local and preserve explicit -- and all child arguments."""
    values = list(sys.argv[1:] if argv is None else argv)
    index = _command_index(values)
    if index >= len(values):
        return values
    command = values[index]
    if command in {"manage", "cost"}:
        separator = index + 1
    elif command in {"catalog", "test", "coverage", "ingestion"}:
        separator = index + 2
    else:
        return values
    if separator < len(values) and values[separator] not in {"--", "--help", "-h"}:
        values.insert(separator, "--")
    return values


def run_operational_workflow(
    deployment: dict[str, Any],
    script_name: str,
    arguments: list[str],
    *,
    prefix: Sequence[str] = (),
    needs_api: bool = False,
    verify_account: bool = True,
    dry_run: bool = False,
) -> int:
    """Run a version-coupled Core workflow behind the stable deployer CLI."""
    repo = repository(deployment)
    script = resolve_script(repo, script_name)
    forwarded = context_arguments(script.name, deployment, [*prefix, *child_arguments(arguments)])
    if verify_account and not dry_run:
        verify_expected_account(deployment)
    env = api_environment(deployment) if needs_api and not dry_run else deployment_env(deployment)
    env["OPENCDR_DEPLOY_WRAPPED"] = "1"
    run(
        [*script_command(repo, script), *forwarded],
        cwd=repo,
        env=env,
        dry_run=dry_run,
        conceal_arguments=True,
    )
    return 0


def api_environment(deployment: dict[str, Any]) -> dict[str, str]:
    env = deployment_env(deployment)
    iam = deployment.get("auth_mode", "legacy-api-key") == "iam"
    for suffix, variable, decrypt in (
        ("api-url", "OPENCDR_API_URL", False),
        ("api-key", "OPENCDR_API_KEY", True),
    ):
        if iam and suffix == "api-key":
            continue
        command = [
            "aws",
            "ssm",
            "get-parameter",
            "--name",
            f"/{stack_name(deployment)}/{suffix}",
            "--query",
            "Parameter.Value",
            "--output",
            "text",
            "--region",
            deployment["region"],
        ]
        if decrypt:
            command.append("--with-decryption")
        result = run(command, cwd=repository(deployment), env=env, capture=True)
        env[variable] = result.stdout.strip()
    if iam:
        env.pop("OPENCDR_API_KEY", None)
        env["OPENCDR_AUTH_MODE"] = "iam"
        env["OPENCDR_MANAGEMENT_ACCESS"] = deployment.get("access", "operator")
        env["OPENCDR_EXPECTED_ACCOUNT_ID"] = deployment.get("expected_account_id", "")
        env["OPENCDR_STAGE"] = deployment["stage"]
        env["OPENCDR_REGION"] = deployment["region"]
    return env


def _query_assignments(values: list[str]) -> list[tuple[str, str]]:
    result = []
    for value in values:
        if "=" not in value:
            raise DeployError(f"Invalid query parameter {value!r}; expected KEY=VALUE")
        key, item = value.split("=", 1)
        if not key:
            raise DeployError("Query parameter names cannot be empty")
        result.append((key, item))
    return result


def _request_body(args: argparse.Namespace) -> Any | None:
    source = args.data
    if args.file:
        try:
            source = sys.stdin.read() if args.file == "-" else Path(args.file).read_text()
        except OSError as exc:
            raise DeployError(f"Cannot read request body: {exc}") from exc
    if source is None:
        return None
    try:
        return json.loads(source)
    except json.JSONDecodeError as exc:
        raise DeployError(f"Request body is not valid JSON: {exc}") from exc


def api_connection(path: str) -> dict[str, Any]:
    """Explicit API-only connection; never mix it with AWS or environment secrets."""
    try:
        connection = json.loads(_path(path).read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise DeployError("Cannot read API connection file; expected a JSON object") from exc
    if not isinstance(connection, dict):
        raise DeployError("API connection file must contain a JSON object")
    if connection.get("auth_mode") == "iam":
        CoreAPI(connection)  # validate before requests
        return connection
    url, key = connection.get("url"), connection.get("key")
    if not isinstance(url, str) or not isinstance(key, str) or not key.strip():
        raise DeployError("API connection requires url and key strings")
    try:
        parsed = urlsplit(url)
        valid = (
            parsed.scheme == "https"
            and parsed.hostname
            and parsed.port != 0
            and not parsed.username
            and not parsed.password
            and not parsed.query
            and not parsed.fragment
            and not any(char.isspace() or ord(char) < 32 for char in url)
        )
    except ValueError:
        valid = False
    if not valid:
        raise DeployError("API connection url must be HTTPS without user info, query or fragment")
    if any(ord(char) < 32 or ord(char) == 127 for char in key):
        raise DeployError("API connection key contains invalid characters")
    identity = connection.get("deployment", {})
    if not isinstance(identity, dict) or set(identity) - {"account_id", "home_region", "stage"}:
        raise DeployError("Connection deployment accepts account_id, home_region and stage only")
    if any(not isinstance(value, str) or not value.strip() for value in identity.values()):
        raise DeployError("Connection deployment identity fields must be non-empty strings")
    if "account_id" in identity and not re.fullmatch(r"\d{12}", identity["account_id"]):
        raise DeployError("Connection account_id must contain exactly 12 digits")
    return {"url": url.rstrip("/"), "key": key, "deployment": identity}


def verify_api_identity(connection: dict[str, Any], timeout: float) -> None:
    """Compare expected identity with this Core agent before issuing an operation."""
    expected = connection["deployment"]
    if not expected:
        return
    request = Request(connection["url"] + "/status", headers={"x-api-key": connection["key"]})
    try:
        with urlopen(request, timeout=timeout) as response:
            status = json.loads(response.read())
    except (HTTPError, URLError, ValueError) as exc:
        raise APIResponseError("Cannot verify Core deployment identity; no operation sent") from exc
    identity = status.get("deployment") if isinstance(status, dict) else None
    if not isinstance(identity, dict) or any(identity.get(k) != v for k, v in expected.items()):
        raise APIResponseError(
            "Core deployment identity does not match connection; no operation sent"
        )


def prebuilt_core_connection(deployment: dict[str, Any]) -> dict[str, Any]:
    return {
        "url": deployment["api_url"],
        "aws_profile": deployment["aws_profile"],
        "access": deployment["access"],
        "deployment": {
            "account_id": deployment["expected_account_id"],
            "home_region": deployment["region"],
            "stage": deployment["stage"],
        },
    }


def iam_api_request(connection, method, path, body, *, timeout: float = 30.0) -> int:
    client = CoreAPI(connection, timeout=timeout)
    client.verify()
    code, result = client.request(method, path, body)
    print(json.dumps(result, indent=2, default=str))
    return 0 if 200 <= code < 300 else 1


def api_request(args: argparse.Namespace, deployment: dict[str, Any] | None = None) -> int:
    parsed = urlsplit(args.path)
    if (
        parsed.scheme
        or parsed.netloc
        or not parsed.path.startswith("/")
        or parsed.path.startswith("//")
    ):
        raise DeployError(
            "API path must be relative to the selected deployment and start with one '/'"
        )
    if parsed.fragment:
        raise DeployError("API paths cannot contain a fragment")
    query = [*parse_qsl(parsed.query, keep_blank_values=True), *_query_assignments(args.query)]
    path = urlunsplit(("", "", parsed.path, urlencode(query), ""))
    body = _request_body(args)
    if body is not None and args.method in {"GET", "DELETE"}:
        raise DeployError(f"{args.method} requests cannot include a JSON body")

    if not math.isfinite(args.timeout) or args.timeout <= 0:
        raise DeployError("API timeout must be a positive finite number")
    if deployment is not None and "prebuilt" in deployment:
        return iam_api_request(
            prebuilt_core_connection(deployment), args.method, path, body, timeout=args.timeout
        )
    if getattr(args, "connection", None):
        connection = api_connection(args.connection)
        if connection.get("auth_mode") == "iam":
            return iam_api_request(connection, args.method, path, body, timeout=args.timeout)
        verify_api_identity(connection, args.timeout)
        env = {"OPENCDR_API_URL": connection["url"], "OPENCDR_API_KEY": connection["key"]}
    else:
        if deployment is None:
            raise DeployError("API request requires --connection FILE or --deployment NAME")
        env = api_environment(deployment)
        if env.get("OPENCDR_AUTH_MODE") == "iam":
            return iam_api_request(
                {
                    "url": env["OPENCDR_API_URL"],
                    "aws_profile": deployment.get("aws_profile"),
                    "access": deployment.get("access", "operator"),
                    "deployment": {
                        "account_id": deployment.get("expected_account_id"),
                        "home_region": deployment["region"],
                        "stage": deployment["stage"],
                    },
                },
                args.method,
                path,
                body,
                timeout=args.timeout,
            )
    payload = json.dumps(body).encode() if body is not None else None
    request = Request(
        env["OPENCDR_API_URL"].rstrip("/") + path,
        data=payload,
        method=args.method,
        headers={"x-api-key": env["OPENCDR_API_KEY"], "Content-Type": "application/json"},
    )
    try:
        with urlopen(request, timeout=args.timeout) as response:
            raw = response.read().decode()
    except HTTPError as exc:
        raw = exc.read().decode(errors="replace")
        # Release conflicts can follow completed writes. Preserve the agent's
        # result instead of throwing away the per-rule completion evidence.
        raise APIResponseError(f"API HTTP {exc.code}: {raw}") from exc
    except URLError as exc:
        raise APIResponseError(f"API request failed: {exc.reason}") from exc

    if not raw:
        return 0
    try:
        print(json.dumps(json.loads(raw), indent=2, default=str))
    except json.JSONDecodeError:
        print(raw)
    return 0


def cmd_installations(args: argparse.Namespace, registry: dict[str, Any], path: Path) -> int:
    if args.installations_command == "list":
        rows = [
            {
                "name": name,
                "stage": item["stage"],
                "region": item["region"],
                "aws_profile": item.get("aws_profile"),
                "expected_account_id": item.get("expected_account_id"),
                "repository": item.get("repository"),
                "core_version": (item.get("source") or {}).get("version"),
                **({"kind": "prebuilt"} if "prebuilt" in item else {}),
            }
            for name, item in sorted(registry["deployments"].items())
        ]
        print(json.dumps(rows, indent=2))
        return 0
    if args.installations_command == "show":
        print(json.dumps(require_deployment(registry, args.name), indent=2, sort_keys=True))
        return 0
    if args.installations_command == "add":
        name = require_name(args.name)
        existing = registry["deployments"].get(name)
        if existing is not None:
            if "prebuilt" in existing:
                raise DeployError(f"{name!r} is an adopted prebuilt Core. Use a new name.")
            if not args.replace:
                raise DeployError(f"Deployment {name!r} already exists; use --replace to update it")
        parameters = dict(parse_assignment(item) for item in args.param)
        for key, value in (
            ("archiveEnabled", args.archive),
            ("xrayEnabled", args.xray),
            ("securityProfile", args.security_profile),
        ):
            if value is not None:
                validate_parameter(key, value)
                parameters[key] = value
        item = build_deployment(
            name=name,
            stage=args.stage,
            region=args.region,
            aws_profile=args.aws_profile,
            expected_account_id=args.expected_account_id,
            parameters=parameters,
            local_repository=args.repository,
            core_version=args.core_version,
            core_repository_url=args.core_repository_url,
            source_root=_path(args.source_root),
            dry_run=args.dry_run,
        )
        item["auth_mode"] = args.auth_mode
        item["access"] = args.access
        if args.auth_mode == "iam" and not item.get("expected_account_id"):
            raise DeployError("IAM management requires --expected-account-id")
        if not args.dry_run:
            registry["deployments"][name] = item
            save_registry(path, registry)
            print(f"Saved deployment {name!r} in {path}")
        else:
            print(json.dumps({"name": name, **item}, indent=2, sort_keys=True))
        return 0
    if args.installations_command == "versions":
        item = require_deployment(registry, args.name)
        repository(item)
        source = item.get("source") or {}
        root = _path(args.source_root or source.get("root") or DEFAULT_SOURCE_ROOT)
        versions = installed_versions(root, args.name)
        active = source.get("version")
        for version in versions:
            version["active"] = version["version"] == active
        print(json.dumps(versions, indent=2, sort_keys=True))
        return 0
    if args.installations_command == "upgrade":
        item = require_deployment(registry, args.name)
        repository(item)
        current_source = item.get("source")
        if not current_source:
            raise DeployError("A local-repository installation cannot be upgraded automatically")
        root = _path(args.source_root or current_source.get("root") or DEFAULT_SOURCE_ROOT)
        repo_url = args.core_repository_url or current_source["repository_url"]
        managed_path, source = install_core_source(
            name=args.name,
            version=args.core_version,
            repository_url=repo_url,
            root=root,
            runner=run,
            dry_run=args.dry_run,
        )
        source["root"] = str(root)
        updated = {**item, "repository": str(managed_path), "source": source}
        validate_deployment(updated, require_repository=not args.dry_run)
        if args.dry_run:
            print(json.dumps({"name": args.name, **updated}, indent=2, sort_keys=True))
            return 0
        if args.prepare:
            print(f"Preparing Core {args.core_version} before selecting it locally.")
            try:
                prepare_deployment(
                    updated, runtime_only=False, skip_submodules=False, dry_run=False
                )
                validate_deployment(updated)
            except (DeployError, OSError, subprocess.CalledProcessError, KeyboardInterrupt):
                print(
                    "Preparation did not finish. No new selection was saved. "
                    "Downloaded files may remain. AWS runtime was not checked.",
                    file=sys.stderr,
                )
                raise
        proposal = deepcopy(registry)
        proposal["deployments"][args.name] = updated
        save_registry(path, proposal)
        print(f"Selected Core {args.core_version} locally for {args.name!r}.")
        print("Previous versions retained. AWS runtime was not checked or updated.")
        return 0
    if args.installations_command == "remove":
        require_deployment(registry, args.name)
        if not args.yes:
            raise DeployError(
                "Removing a registry entry requires --yes; AWS resources are untouched"
            )
        del registry["deployments"][args.name]
        save_registry(path, registry)
        print(f"Removed local registry entry {args.name!r}; AWS resources were not changed")
        return 0
    raise DeployError("An installations command is required")


def check_fleet_registry_bindings(specs: list[dict[str, Any]], registry: dict[str, Any]) -> None:
    """Keep a copied fleet file from redirecting an existing local installation."""
    for spec in specs:
        name = require_name(spec["name"])
        existing = registry["deployments"].get(name)
        if existing:
            if "prebuilt" in existing:
                raise DeployError(f"{name!r} is an adopted prebuilt Core. Use a new name.")
            fields = ("stage", "region", "expected_account_id")
            if any(
                existing.get(key) is not None and existing[key] != spec.get(key) for key in fields
            ):
                raise DeployError(
                    f"Installation {name!r} already refers to a different AWS account, region "
                    "or stage. Correct the name/configuration before applying; no AWS "
                    "resources were changed."
                )
        account = spec.get("expected_account_id")
        if account:
            matches = [
                other_name
                for other_name, other in registry["deployments"].items()
                if other_name != name
                and other.get("expected_account_id") == account
                and other.get("region") == spec["region"]
                and other.get("stage") == spec["stage"]
            ]
            if matches:
                raise DeployError(
                    f"This AWS deployment is already registered as {', '.join(matches)!r}. "
                    "Use its existing name in the platform's Name in opencdr-deploy field "
                    "and download a new file."
                )


def cmd_apply(args: argparse.Namespace, registry: dict[str, Any], registry_path: Path) -> int:
    config_path = _path(args.file)
    specs = load_fleet_config(config_path)
    selected = set(args.select)
    available = {spec["name"] for spec in specs}
    missing = selected - available
    if missing:
        raise DeployError(f"Selected deployments not found in config: {', '.join(sorted(missing))}")
    if selected:
        specs = [spec for spec in specs if spec["name"] in selected]

    failures: list[tuple[str, str]] = []
    if args.deploy and not args.dry_run:
        unpinned = [spec["name"] for spec in specs if not spec["expected_account_id"]]
        if unpinned:
            message = "expected_account_id is required for apply --deploy"
            if not args.continue_on_error:
                raise DeployError(f"{message}: {', '.join(unpinned)}")
            for name in unpinned:
                failures.append((name, message))
                print(f"FAIL  {name}: {message}", file=sys.stderr)
            specs = [spec for spec in specs if spec["expected_account_id"]]

    if args.deploy and not getattr(args, "per_account", False) and len(specs) > 1:
        target_accounts = {spec["expected_account_id"] for spec in specs}
        if len(target_accounts) > 1 or None in target_accounts:
            raise DeployError(
                "Multi-account deployment defaults to service-managed StackSets. "
                "Prepare and apply an exact reviewed plan with 'ocdr stacksets'. "
                "Use --per-account for explicitly independent installations."
            )

    check_fleet_registry_bindings(specs, registry)

    resolved: list[tuple[str, dict[str, Any]]] = []
    for spec in specs:
        name = require_name(spec["name"])
        try:
            local_repository = spec["repository"]
            if local_repository and not Path(local_repository).expanduser().is_absolute():
                local_repository = str((config_path.parent / local_repository).resolve())
            source_root = spec["source_root"]
            if source_root and not Path(source_root).expanduser().is_absolute():
                source_root = str((config_path.parent / source_root).resolve())
            item = build_deployment(
                name=name,
                stage=spec["stage"],
                region=spec["region"],
                aws_profile=spec["aws_profile"],
                expected_account_id=spec["expected_account_id"],
                parameters=spec["parameters"],
                local_repository=local_repository,
                core_version=spec["core_version"],
                core_repository_url=spec["core_repository_url"] or DEFAULT_CORE_REPOSITORY,
                source_root=_path(source_root or DEFAULT_SOURCE_ROOT),
                dry_run=args.dry_run,
            )
            resolved.append((name, item))
        except (DeployError, SourceError, subprocess.CalledProcessError) as exc:
            failures.append((name, str(exc)))
            print(f"FAIL  {name}: {exc}", file=sys.stderr)
            if not args.continue_on_error:
                return 1

    if resolved and not args.dry_run:
        for name, item in resolved:
            registry["deployments"][name] = item
        save_registry(registry_path, registry)

    for name, item in resolved:
        try:
            if args.prepare:
                prepare_deployment(
                    item,
                    runtime_only=args.runtime_only,
                    skip_submodules=args.skip_submodules,
                    dry_run=args.dry_run,
                )
            if args.deploy:
                if not args.dry_run:
                    verify_expected_account(item)
                artifact = package_deployment(
                    name,
                    item,
                    None,
                    _path(args.artifact_root),
                    dry_run=args.dry_run,
                    allow_dirty=args.allow_dirty,
                )
                deploy_artifact(
                    name,
                    item,
                    artifact,
                    allow_downgrade=args.allow_protection_downgrade,
                    dry_run=args.dry_run,
                )
            print(f"PASS  {name}")
        except (DeployError, SourceError, subprocess.CalledProcessError) as exc:
            failures.append((name, str(exc)))
            print(f"FAIL  {name}: {exc}", file=sys.stderr)
            if not args.continue_on_error:
                return 1

    print(
        json.dumps(
            {
                "configured": [name for name, _item in resolved],
                "failed": [{"name": name, "error": error} for name, error in failures],
                "dry_run": args.dry_run,
            },
            indent=2,
        )
    )
    return 1 if failures else 0


def cmd_features(
    args: argparse.Namespace,
    registry: dict[str, Any],
    registry_path: Path,
    name: str,
    deployment: dict[str, Any],
) -> int:
    if args.features_command == "show":
        print(json.dumps(deployment.get("parameters", {}), indent=2, sort_keys=True))
        return 0
    # Preserve the registry's original snapshot and concurrent-update check.
    proposal = deepcopy(registry)
    candidate = proposal["deployments"][name]
    previous = deployment.get("parameters", {})
    updated = dict(previous)
    for assignment in args.assignments:
        key, value = parse_assignment(assignment)
        updated[key] = value
    candidate["parameters"] = updated
    validate_deployment(candidate)
    if args.dry_run:
        print(f"Preview for {name!r} · {candidate['region']} · {candidate['stage']}")
        changes = [key for key in sorted(updated) if updated[key] != previous.get(key)]
        if not changes:
            print("  No parameter changes.")
        for key in changes:
            # Only echo public, strictly enumerated values. Custom values can be sensitive.
            if key in KNOWN_FEATURES:
                print(f"  {key}  {previous.get(key, '(unset)')} -> {updated[key]}")
            else:
                print(f"  {key}  {'change' if key in previous else 'add'} (value hidden)")
        print("Nothing saved. AWS access and deployment have not been checked.")
    if args.deploy:
        if not args.dry_run:
            verify_expected_account(candidate)
        artifact = package_deployment(
            name,
            candidate,
            None,
            _path(args.artifact_root),
            dry_run=args.dry_run,
            allow_dirty=args.allow_dirty,
        )
        deploy_artifact(
            name,
            candidate,
            artifact,
            allow_downgrade=args.allow_protection_downgrade,
            dry_run=args.dry_run,
        )
    if not args.dry_run:
        try:
            save_registry(registry_path, proposal)
        except (OSError, DeployError):
            if args.deploy:
                print(
                    "Deploy returned success but the local save was not confirmed. "
                    "Check the deployment and local settings before retrying.",
                    file=sys.stderr,
                )
            raise
        print(f"Updated desired parameters for {name!r}")
    return 0


def cmd_local_doctor() -> int:
    """Inspect local prerequisites without resolving credentials or invoking tools."""
    import boto3
    from botocore.session import get_session

    from .terminal_ui import lines, style

    width = min(88, shutil.get_terminal_size().columns)

    def note(message):
        print("\n".join(lines(message, width)))

    print(style("OpenCDR / Local checks", "1;36"))
    note(f"ocdr {__version__} · Python {sys.version.split()[0]} · boto3 {boto3.__version__}")
    note("No AWS calls. Sign-in and permissions were not checked.")
    print()
    print(style("Prebuilt releases", "1"))
    try:
        # The SDK reads profile names from local settings. Do not load credentials,
        # invoke credential_process or open a client just to display a count.
        profiles = len(get_session().available_profiles)
    except (BotoCoreError, OSError, ValueError):
        profiles = None
        note("Could not read local AWS profiles. Check your AWS config and credentials files.")
    else:
        note(f"Configured AWS profiles · {profiles}")
        if not profiles:
            note("Set up an AWS profile before running the installer.")
    if shutil.which("aws"):
        note("AWS CLI found on PATH. Starting SSO sign-in requires AWS CLI v2.")
    else:
        note("AWS CLI missing from PATH. Install AWS CLI v2 to start SSO sign-in from ocdr.")

    print()
    print(style("Optional source builds", "1"))
    tools = ("git", "node", "npm", "npx", "python3.12", "docker", "jq")
    missing = [tool for tool in tools if not shutil.which(tool)]
    note("Missing from PATH · " + (", ".join(missing) if missing else "none"))
    note("Prebuilt releases do not require these build tools.")

    print()
    print(style("Next steps", "1"))
    note("Start or resume setup")
    print("  ocdr install")
    note("List local profiles and registered names")
    print("  ocdr install inspect")
    note("Check a named deployment in AWS")
    print("  ocdr --deployment NAME doctor")
    return 1 if profiles is None else 0


def cmd_doctor(deployment: dict[str, Any]) -> int:
    repo = repository(deployment)
    checks: list[tuple[str, bool, str]] = []
    for executable in ("git", "node", "npm", "npx", "python3.12", "docker", "aws", "jq"):
        found = shutil.which(executable)
        checks.append((executable, bool(found), found or "not found"))
    for required in ("serverless.yml", "package-lock.json", "requirements.txt"):
        exists = (repo / required).is_file()
        checks.append((required, exists, "present" if exists else "missing"))
    credentials_ok = False
    identity = "unavailable"
    if shutil.which("aws"):
        try:
            value = aws_json(deployment, ["sts", "get-caller-identity"])
            actual = str(value.get("Account", ""))
            expected = deployment.get("expected_account_id")
            credentials_ok = not expected or actual == expected
            identity = f"account={actual} arn={value.get('Arn')}"
            if expected:
                identity += f" expected_account={expected}"
        except (subprocess.CalledProcessError, json.JSONDecodeError):
            pass
    checks.append(("AWS credentials", credentials_ok, identity))
    for label, success, detail in checks:
        print(f"{'PASS' if success else 'FAIL'}  {label}: {detail}")
    print("INFO  Customer prerequisites such as CloudTrail are documented separately.")
    return 0 if all(success for _, success, _ in checks) else 1


def installed_mcp_version() -> str | None:
    """Return the installed companion MCP package version, if present."""
    try:
        return importlib.metadata.version(MCP_DISTRIBUTION)
    except importlib.metadata.PackageNotFoundError:
        return None


def mcp_executable() -> str | None:
    """Do not report an unrelated PATH installation next to this interpreter's version."""
    try:
        dist = importlib.metadata.distribution(MCP_DISTRIBUTION)
    except importlib.metadata.PackageNotFoundError:
        return None
    owned = {
        Path(dist.locate_file(entry)).resolve()
        for entry in dist.files or ()
        if entry.name == MCP_EXECUTABLE
    }
    adjacent = Path(sys.executable).parent / MCP_EXECUTABLE
    for item in (adjacent, shutil.which(MCP_EXECUTABLE)):
        if (
            item
            and Path(item).resolve() in owned
            and Path(item).is_file()
            and os.access(item, os.X_OK)
        ):
            return str(item)
    return None


def mcp_package_spec(version: str | None) -> str:
    if version is None:
        from .mcp_runtime import PACKAGE

        return PACKAGE
    if not MCP_VERSION_RE.fullmatch(version):
        raise DeployError("MCP version contains unsupported characters")
    # Older MCP releases install a distribution that owns the same files as ocdr.
    if not re.fullmatch(r"0\.4\.[1-9][0-9]*", version):
        raise DeployError(
            "Use opencdr-mcp 0.4.1 or a later 0.4.x release with ocdr 0.16. "
            "Keep older MCP versions in a separate environment."
        )
    return f"{MCP_DISTRIBUTION}=={version}"


def cmd_mcp(args: argparse.Namespace) -> int:
    if args.mcp_command == "status":
        version = installed_mcp_version()
        executable = mcp_executable() if version else None
        print(
            json.dumps(
                {
                    "installed": version is not None,
                    "version": version,
                    "executable": executable,
                    "python": sys.executable,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0 if version and executable else 1

    package = mcp_package_spec(args.version)
    if not args.dry_run:
        try:
            importlib.metadata.distribution("opencdr-deploy")
        except importlib.metadata.PackageNotFoundError:
            pass
        else:
            raise DeployError(
                "This environment contains opencdr-deploy. Install ocdr and MCP in a fresh "
                "environment to avoid overlapping CLI files."
            )
    command = [
        sys.executable,
        "-m",
        "pip",
        "install",
        "--disable-pip-version-check",
        "--no-input",
    ]
    if args.upgrade:
        command.append("--upgrade")
    command.append(package)
    run(command, cwd=Path.cwd(), dry_run=args.dry_run)
    if args.dry_run:
        return 0

    version = installed_mcp_version()
    if version is None:
        raise DeployError("pip completed but opencdr-mcp is not installed in this environment")
    executable = mcp_executable()
    if executable is None:
        raise DeployError(
            "opencdr-mcp is installed but its console script was not found; "
            f"ensure {Path(sys.executable).parent} is on PATH"
        )
    print(f"Installed {MCP_DISTRIBUTION} {version}: {executable}")
    return 0


class _TaskHelp(argparse.HelpFormatter):
    """Keep one task per line and still wrap descriptions on narrow terminals."""

    def _fill_text(self, text, width, indent):
        rows = []
        for line in text.splitlines():
            if line.startswith("ocdr ") and width < 64:
                command, task = line.split("  ", 1)
                rows.append(indent + command)
                rows.append(super()._fill_text(task.strip(), width - 2, indent + "  "))
            elif len(line) <= width:
                rows.append(indent + line)
            else:
                rows.append(super()._fill_text(line, width, indent))
        return "\n".join(rows)


def _workflow_parser(commands, name: str, description: str):
    command = commands.add_parser(
        name,
        help=description,
        description=description[0].upper() + description[1:] + ".",
        epilog=(
            "Select a local Core checkout with ocdr --deployment NAME before the command. "
            "Use -- --help for the underlying script. This can check AWS access."
        ),
    )
    command.add_argument("arguments", nargs=argparse.REMAINDER, help="options for the Core script")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        formatter_class=_TaskHelp,
        description=(
            "OpenCDR  /  An open-source project from Uninvited\n\n"
            "Start here\n"
            "ocdr install           Start or resume setup\n"
            "ocdr install fleet     Set up Fleet Manager\n"
            "ocdr install core      Monitor one or more AWS accounts\n"
            "ocdr install mcp       Connect an AI assistant to Fleet or Core\n"
            "ocdr install connect   Connect Fleet to the Control Plane\n"
            "ocdr configure         Review or change Core settings for one Core or a Fleet\n"
            "ocdr rules             Inspect, test and manage detection rules\n"
            "ocdr notifications     Set up or test alert destinations\n"
            "ocdr list              Show local records without checking AWS\n"
            "ocdr remove --help     Review removal options"
        ),
        epilog="Use ocdr COMMAND --help to explore a command before running it.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--registry", default=str(DEFAULT_REGISTRY), help="named deployment registry"
    )
    parser.add_argument("--deployment", help="named deployment to operate on")
    commands = parser.add_subparsers(
        dest="command", title="Commands", metavar="COMMAND", required=True
    )

    from . import core_config_cli, guided_install, installation_commands, notifications, rule_cli

    core_config_cli.configure(commands)
    rule_cli.configure(commands)
    notifications.configure(commands)
    guided_install.configure(commands)
    installation_commands.configure(commands)
    configure_fleet_parser(commands)
    from . import workflows

    workflows.configure(commands)
    from . import routing_runner

    routing_runner.configure(commands)
    from . import subscription

    subscription.configure(commands)
    from . import organizations

    organizations.configure(commands)
    from . import stacksets

    stacksets.configure(commands)
    from . import usage_telemetry

    usage_telemetry.configure(commands)
    from . import migration_archive

    migration_archive.configure(commands)
    from . import ownership_migration

    ownership_migration.configure(commands)

    installations = commands.add_parser("installations", help="manage named deployments")
    installation_commands = installations.add_subparsers(
        dest="installations_command", required=True
    )
    installation_commands.add_parser("list")
    show = installation_commands.add_parser("show")
    show.add_argument("name")
    add = installation_commands.add_parser("add")
    add.add_argument("name")
    source = add.add_mutually_exclusive_group()
    source.add_argument("--repository", help="existing local Core checkout")
    source.add_argument("--core-version", help="managed immutable Core tag, e.g. v1.3.1")
    add.add_argument("--core-repository-url", default=DEFAULT_CORE_REPOSITORY)
    add.add_argument("--source-root", default=str(DEFAULT_SOURCE_ROOT))
    add.add_argument("--stage", required=True)
    add.add_argument("--region", default="us-east-1")
    add.add_argument("--aws-profile")
    add.add_argument("--expected-account-id")
    add.add_argument("--auth-mode", choices=["iam", "legacy-api-key"], default="iam")
    add.add_argument(
        "--access",
        choices=[
            "observer",
            "delivery",
            "triage",
            "operator",
            "responder",
            "administrator",
            "integration",
        ],
        default="operator",
    )
    add.add_argument("--archive", choices=("true", "false"))
    add.add_argument("--xray", choices=("true", "false"))
    add.add_argument("--security-profile", choices=("standard", "hardened"))
    add.add_argument("--param", action="append", default=[], metavar="NAME=VALUE")
    add.add_argument("--replace", action="store_true")
    add.add_argument("--dry-run", action="store_true")
    versions = installation_commands.add_parser("versions")
    versions.add_argument("name")
    versions.add_argument("--source-root")
    upgrade = installation_commands.add_parser(
        "upgrade",
        help="select a managed Core version locally",
        description="Select a managed Core version locally. This does not deploy it to AWS.",
    )
    upgrade.add_argument("name")
    upgrade.add_argument("--core-version", required=True)
    upgrade.add_argument("--core-repository-url")
    upgrade.add_argument("--source-root")
    upgrade.add_argument(
        "--prepare", action="store_true", help="prepare dependencies before switching versions"
    )
    upgrade.add_argument("--dry-run", action="store_true")
    remove = installation_commands.add_parser("remove")
    remove.add_argument("name")
    remove.add_argument("--yes", action="store_true")

    apply = commands.add_parser("apply", help="reconcile one or more deployments from TOML")
    apply.add_argument("--file", required=True, type=Path)
    apply.add_argument("--select", action="append", default=[], metavar="NAME")
    apply.add_argument("--prepare", action="store_true")
    apply.add_argument("--deploy", action="store_true")
    apply.add_argument(
        "--per-account", action="store_true", help="explicitly deploy independent account stacks"
    )
    apply.add_argument("--runtime-only", action="store_true")
    apply.add_argument("--skip-submodules", action="store_true")
    apply.add_argument("--continue-on-error", action="store_true")
    apply.add_argument("--allow-protection-downgrade", action="store_true")
    apply.add_argument("--allow-dirty", action="store_true")
    apply.add_argument("--artifact-root", default=str(DEFAULT_ARTIFACT_ROOT))
    apply.add_argument("--dry-run", action="store_true")

    mcp = commands.add_parser(
        "mcp",
        help="manage AI client connections and the optional MCP server",
        description="Start with ocdr install mcp. Use ocdr list mcp to see saved connections.",
    )
    mcp_commands = mcp.add_subparsers(dest="mcp_command", required=True)
    mcp_install = mcp_commands.add_parser(
        "install", help="install opencdr-mcp into this Python environment"
    )
    mcp_install.add_argument(
        "--version", help="install an exact MCP version (0.4.1 or later in 0.4.x)"
    )
    mcp_install.add_argument("--upgrade", action="store_true", help="upgrade an existing install")
    mcp_install.add_argument("--dry-run", action="store_true")
    for task, label in (
        ("setup", "add a connection or change its profile and AI clients"),
        ("status", "check saved clients and deployment access, or show package status"),
        ("test", "start MCP over stdio and check tools and the selected deployment"),
    ):
        action = mcp_commands.add_parser(task, help=label)
        action.add_argument("--name", help="one connection from ocdr list mcp")

    artifacts.configure_parser(commands)

    commands.add_parser(
        "doctor",
        help="check local setup offline or check a named deployment in AWS",
        description=(
            "Run ocdr doctor to check local profiles and tools without calling AWS. "
            "To check an existing deployment in AWS, put the name before the command "
            "with ocdr --deployment NAME doctor."
        ),
    )
    prepare = commands.add_parser("prepare", help="install locked local dependencies")
    prepare.add_argument("--runtime-only", action="store_true")
    prepare.add_argument("--skip-submodules", action="store_true")
    prepare.add_argument("--dry-run", action="store_true")

    package = commands.add_parser("package", help="create an immutable deployment artifact")
    package.add_argument("--output", type=Path)
    package.add_argument("--artifact-root", default=str(DEFAULT_ARTIFACT_ROOT))
    package.add_argument("--allow-dirty", action="store_true")
    package.add_argument("--dry-run", action="store_true")

    deploy = commands.add_parser("deploy", help="deploy an exact packaged artifact")
    deploy.add_argument("--artifact", type=Path, help="existing artifact; otherwise package first")
    deploy.add_argument("--artifact-root", default=str(DEFAULT_ARTIFACT_ROOT))
    deploy.add_argument("--allow-protection-downgrade", action="store_true")
    deploy.add_argument("--allow-dirty", action="store_true")
    deploy.add_argument("--dry-run", action="store_true")
    commands.add_parser("status", help="show the selected live stack")

    features = commands.add_parser("features", help="inspect or update deployment parameters")
    feature_commands = features.add_subparsers(dest="features_command", required=True)
    feature_commands.add_parser("show")
    feature_set = feature_commands.add_parser(
        "set", description="Save local settings for the named Core deployment."
    )
    feature_set.add_argument("assignments", nargs="+", metavar="NAME=VALUE")
    feature_set.add_argument(
        "--deploy", action="store_true", help="package and deploy before saving the settings"
    )
    feature_set.add_argument("--artifact-root", default=str(DEFAULT_ARTIFACT_ROOT))
    feature_set.add_argument("--allow-protection-downgrade", action="store_true")
    feature_set.add_argument("--allow-dirty", action="store_true")
    feature_set.add_argument(
        "--dry-run", action="store_true", help="preview changes without saving or deploying"
    )

    _workflow_parser(
        commands, "manage", "manage rules, lists, settings, signals, logs and response actions"
    )

    catalog = commands.add_parser("catalog", help="manage the detection-rule catalog")
    catalog_commands = catalog.add_subparsers(dest="catalog_command", required=True)
    _workflow_parser(catalog_commands, "load", "load the selected Core rule catalog")

    test = commands.add_parser("test", help="run Core detection and deployment checks")
    test_commands = test.add_subparsers(dest="test_command", required=True)
    _workflow_parser(test_commands, "local", "evaluate catalog rules locally")
    _workflow_parser(test_commands, "deployed", "replay fixtures through the selected deployment")

    coverage = commands.add_parser("coverage", help="manage regional/account event coverage")
    coverage_commands = coverage.add_subparsers(dest="coverage_command", required=True)
    _workflow_parser(
        coverage_commands, "regions", "configure same-account regional event forwarding"
    )
    _workflow_parser(
        coverage_commands,
        "accounts",
        "configure the legacy centralized account-forwarding topology",
    )

    _workflow_parser(commands, "cost", "report tagged AWS spend for the selected stage")

    ingestion = commands.add_parser("ingestion", help="operate optional ingestion features")
    ingestion_commands = ingestion.add_subparsers(dest="ingestion_command", required=True)
    _workflow_parser(ingestion_commands, "canary", "run the S3 ingestion staging canary")

    scripts = commands.add_parser(
        "scripts", help="deprecated compatibility escape hatch for Core scripts"
    )
    script_commands = scripts.add_subparsers(dest="scripts_command", required=True)
    script_commands.add_parser("list")
    script_run = script_commands.add_parser("run")
    script_run.add_argument("--dry-run", action="store_true")
    script_run.add_argument("script")
    script_run.add_argument("arguments", nargs=argparse.REMAINDER)

    api = commands.add_parser("api", help="manage the selected deployment's complete REST API")
    api_commands = api.add_subparsers(dest="api_command", required=True)
    request = api_commands.add_parser("request", help="call any relative REST API route")
    request.add_argument("method", type=str.upper, choices=["GET", "POST", "PUT", "DELETE"])
    request.add_argument("path", help="relative path, for example /rules/schema")
    request.add_argument("--query", action="append", default=[], metavar="KEY=VALUE")
    request.add_argument("--file", help="JSON request body file, or - for stdin")
    request.add_argument("--data", help="inline JSON request body")
    request.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="HTTP timeout per request in seconds (default 30)",
    )
    request.add_argument(
        "--connection",
        metavar="FILE",
        help="Core JSON connection: IAM profile and identity, or an explicit legacy URL/key",
    )
    core_cli = api_commands.add_parser(
        "core-cli", help="deprecated alias for the top-level manage command"
    )
    core_cli.add_argument("arguments", nargs=argparse.REMAINDER)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    values = normalize_operator_argv(argv)
    index = _command_index(values)
    if index < len(values):
        if values[index] in {"uninstall", "uninstal", "un-install"}:
            parser.error("For removal options, run ocdr remove --help. Nothing was removed.")
        if values[index] == "upgrade":
            parser.error("For a named Core checkout, see ocdr installations upgrade --help.")
        if values[index] == "doctor" and any(
            value == "--deployment" or value.startswith("--deployment=")
            for value in values[index + 1 :]
        ):
            parser.error("To check a named deployment in AWS, run ocdr --deployment NAME doctor.")
    args = parser.parse_args(values)
    if args.command == "doctor" and args.deployment is None:
        return cmd_local_doctor()
    try:
        if (
            getattr(args, "install_command", None) == "mcp"
            or getattr(args, "mcp_command", None) == "setup"
        ) and Path(args.registry).expanduser().is_symlink():
            raise DeployError("Use a regular registry file for MCP discovery.")
        registry_path = _path(args.registry)
        if args.command == "mcp":
            if args.mcp_command == "install":
                return cmd_mcp(args)
            from . import mcp_setup

            return mcp_setup.run(args, registry_path)
        if args.command == "configure":
            from . import core_config_cli

            if Path(args.registry).expanduser().is_symlink():
                raise DeployError("Use a regular registry file for Core settings.")
            return core_config_cli.run(args, registry_path)
        if args.command == "rules":
            from . import rule_cli

            return rule_cli.run(args, registry_path)
        if args.command == "notifications":
            from . import notifications

            return notifications.run(args, registry_path)
        if args.command in {"list", "remove"}:
            from . import installation_commands

            return installation_commands.run(args, registry_path)
        if args.command == "install":
            from . import guided_install

            return guided_install.run(args, registry_path)
        if args.command == "ownership":
            from . import ownership_migration

            return ownership_migration.run(args)
        if args.command == "migration-archive":
            from . import migration_archive

            return migration_archive.run(args)
        if args.command == "usage-telemetry":
            from . import usage_telemetry

            return usage_telemetry.run(args)
        if args.command == "organizations":
            from . import organizations

            return organizations.run(args)
        if args.command == "stacksets":
            from . import stacksets

            return stacksets.run(args)
        if args.command == "subscription":
            from . import subscription

            return subscription.run(args)
        if args.command == "routing-runner":
            from . import routing_runner

            return routing_runner.run(args)
        if args.command == "workflow":
            from . import workflows

            return workflows.run(args)
        if args.command == "api" and args.api_command == "request" and args.connection:
            if args.deployment:
                raise DeployError("Choose --connection FILE or --deployment NAME, not both")
            if args.file and args.data:
                raise DeployError("--file and --data are mutually exclusive")
            return api_request(args)
        if args.command == "release" and args.release_command == "plan":
            from .stacksets import release_uses_stacksets

            if release_uses_stacksets(args):
                return artifacts.run(args)
        registry = load_registry(registry_path)
        if args.command == "fleet":
            if args.deployment:
                raise DeployError("Fleet commands use --fleet NAME; do not mix --deployment")
            if args.fleet_command in {"connect", "deploy", "package", "recover"}:
                existing = registry.get("fleet_managers", {}).get(args.name, {})
                if "prebuilt" in existing:
                    raise DeployError(
                        "This Fleet name is bound to an adopted prebuilt installation. "
                        "Use a reviewed prebuilt release or choose a new local name."
                    )
            return execute_fleet(
                args, registry, registry_path, runner=run, save_registry=save_registry
            )
        if args.command == "installations":
            return cmd_installations(args, registry, registry_path)
        if args.command == "apply":
            return cmd_apply(args, registry, registry_path)
        if args.command == "release":
            return artifacts.run(args)
        if not args.deployment:
            raise DeployError(f"{args.command!r} requires --deployment NAME")
        name = require_name(args.deployment)
        deployment = require_deployment(registry, name)
        if "prebuilt" in deployment:
            if args.command in {"doctor", "status"}:
                print(json.dumps(deployment_status(name, deployment), indent=2, sort_keys=True))
                return 0
            if args.command == "api" and args.api_command == "request":
                if args.file and args.data:
                    raise DeployError("--file and --data are mutually exclusive")
                return api_request(args, deployment)
        repo = repository(deployment)

        if args.command == "doctor":
            return cmd_doctor(deployment)
        if args.command == "prepare":
            prepare_deployment(
                deployment,
                runtime_only=args.runtime_only,
                skip_submodules=args.skip_submodules,
                dry_run=args.dry_run,
            )
            return 0
        if args.command == "package":
            package_deployment(
                name,
                deployment,
                args.output,
                _path(args.artifact_root),
                dry_run=args.dry_run,
                allow_dirty=args.allow_dirty,
            )
            return 0
        if args.command == "deploy":
            if not args.dry_run:
                verify_expected_account(deployment)
            artifact = args.artifact or package_deployment(
                name,
                deployment,
                None,
                _path(args.artifact_root),
                dry_run=args.dry_run,
                allow_dirty=args.allow_dirty,
            )
            deploy_artifact(
                name,
                deployment,
                artifact,
                allow_downgrade=args.allow_protection_downgrade,
                dry_run=args.dry_run,
            )
            return 0
        if args.command == "status":
            verify_expected_account(deployment)
            print(json.dumps(deployment_status(name, deployment), indent=2, sort_keys=True))
            return 0
        if args.command == "features":
            return cmd_features(args, registry, registry_path, name, deployment)
        if args.command == "manage":
            return run_operational_workflow(
                deployment,
                "opencdr.py",
                args.arguments,
                needs_api=True,
            )
        if args.command == "catalog":
            return run_operational_workflow(
                deployment, "opencdr.py", args.arguments, prefix=("rules", "load"), needs_api=True
            )
        if args.command == "test":
            if args.test_command == "local":
                return run_operational_workflow(
                    deployment,
                    "opencdr.py",
                    args.arguments,
                    prefix=("test", "local"),
                    verify_account=False,
                )
            return run_operational_workflow(deployment, "test_deployed.sh", args.arguments)
        if args.command == "coverage":
            if args.coverage_command == "accounts":
                print(
                    "LEGACY: central event forwarding. "
                    "For account-local agents use apply and fleet registration.",
                    file=sys.stderr,
                )
            script = (
                "setup_region_forwarding.sh"
                if args.coverage_command == "regions"
                else "setup_org_forwarding.sh"
            )
            return run_operational_workflow(deployment, script, args.arguments)
        if args.command == "cost":
            return run_operational_workflow(deployment, "cost_report.sh", args.arguments)
        if args.command == "ingestion":
            return run_operational_workflow(
                deployment,
                "check_s3_ingestion.py",
                args.arguments,
                needs_api=True,
            )
        if args.command == "scripts":
            if args.scripts_command == "list":
                print("\n".join(available_scripts(repo)))
                return 0
            script = resolve_script(repo, args.script)
            arguments = child_arguments(args.arguments)
            arguments = context_arguments(script.name, deployment, arguments)
            env = (
                api_environment(deployment)
                if script.name in API_SCRIPTS and not args.dry_run
                else deployment_env(deployment)
            )
            if not args.dry_run:
                verify_expected_account(deployment)
            run(
                [*script_command(repo, script), *arguments],
                cwd=repo,
                env=env,
                dry_run=args.dry_run,
                conceal_arguments=True,
            )
            return 0
        if args.command == "api":
            verify_expected_account(deployment)
            if args.api_command == "request":
                if args.file and args.data:
                    raise DeployError("--file and --data are mutually exclusive")
                return api_request(args, deployment)
            print(
                "WARNING: 'api core-cli' is deprecated; use 'manage' instead.",
                file=sys.stderr,
            )
            return run_operational_workflow(
                deployment,
                "opencdr.py",
                args.arguments,
                needs_api=True,
            )
        raise DeployError(f"Unsupported command: {args.command}")
    except (APIResponseError, FleetManagerError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except ClientError as exc:
        # Codes and operation names identify AWS validation/authorization failures
        # without dumping request bodies, credentials or service error details.
        operation = re.sub(r"[^A-Za-z0-9_-]", "", exc.operation_name)[:80]
        code = re.sub(
            r"[^A-Za-z0-9_-]", "", str(exc.response.get("Error", {}).get("Code", "unknown"))
        )[:80]
        print(
            f"ERROR: AWS {operation} failed ({code}). "
            "Inspect AWS state before repeating a mutation.",
            file=sys.stderr,
        )
        return 1
    except BotoCoreError:
        print(
            "ERROR: AWS request failed; check sign-in, network and permissions. "
            "Inspect AWS state before repeating a mutation.",
            file=sys.stderr,
        )
        return 1
    except (OSError, ValueError) as exc:
        print(f"ERROR: Invalid local input: {exc}", file=sys.stderr)
        return 1
    except (DeployError, FleetConfigError, SourceError) as exc:
        parser.error(str(exc))
    except subprocess.CalledProcessError as exc:
        return exc.returncode or 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

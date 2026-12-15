"""Select one IAM connection from local installation evidence for the MCP wizard."""

from __future__ import annotations

import re
from argparse import Namespace
from collections import defaultdict
from dataclasses import dataclass, field, replace
from pathlib import Path

from botocore.exceptions import BotoCoreError, ClientError
from botocore.session import get_session

from . import (
    cli,
    existing_core,
    fleet_installation,
    fleet_manager,
    installation_commands,
    installation_uninstall,
    regional_install,
    regional_preflight,
    sso_access,
)
from . import guided_install as guide
from . import installation_inventory as inventory
from .delegation import delegated_request
from .fleet_api import FleetManagerError
from .guided_install import matches, require

ACCESS = ("observer", "triage", "operator", "responder", "administrator")
_INVALID = "Check the AWS account, Region, stage and named AWS profile for this connection."
_ENDPOINT = "Use the regional HTTPS API Gateway URL including the exact deployment stage."
_REGISTRY = "Check the local ocdr registry and its file permissions."


def _profile(name):
    return matches(guide.PROFILE, name) and name == name.strip()


def profiles() -> list[str]:
    """Named profiles, including SSO, without resolving credentials or running helpers."""
    try:
        return sorted(
            name
            for name in get_session().available_profiles
            if _profile(name) and not sso_access.is_managed(name)
        )
    except (BotoCoreError, OSError, ValueError):
        raise FleetManagerError("Check your local AWS configuration and profile names.") from None


@dataclass(frozen=True)
class Target:
    mode: str
    account: str
    region: str
    stage: str
    url: str
    profile: str
    access: str | None = None
    identity: dict | None = field(default=None, repr=False, hash=False)
    stack_id: str | None = None
    template_sha256: str | None = None

    @property
    def label(self) -> str:
        service = "Fleet Manager" if self.mode == "fleet" else "Core"
        profile = sso_access.display_profile(self.profile)
        delegated = " · delegated" if self.identity else ""
        return f"{service} · {self.account} · {self.region} · {self.stage} · {profile}{delegated}"

    @property
    def allowed_access(self) -> tuple[str, ...]:
        if self.access is None:
            return ACCESS
        require(self.access in ACCESS, "Check the access saved for this connection.")
        return ACCESS[: ACCESS.index(self.access) + 1]

    def validate(self) -> None:
        require(
            self.mode in ("core", "fleet")
            and matches(r"[0-9]{12}", self.account)
            and matches(guide.REGION, self.region)
            and not self.region.endswith("-0")
            and fleet_manager.REGION.fullmatch(self.region)
            and isinstance(self.stage, str)
            and fleet_manager.STAGE.fullmatch(self.stage)
            and _profile(self.profile)
            and (self.access is None or self.access in ACCESS),
            _INVALID,
        )
        if sso_access.is_managed(self.profile):
            require(
                self.mode == "core"
                and self.profile.startswith(f"ocdr-sso-{self.account}-")
                and sso_access.role_name(self.profile),
                "Choose a named AWS profile or the saved Core account's SSO role.",
            )
        if self.identity is not None:
            try:
                delegated_request("GET", "/status", None, self.identity, {})
            except ValueError:
                raise FleetManagerError(
                    "Check the delegated identity on this connection."
                ) from None
        if self.stack_id is not None:
            try:
                inventory._physical_stack(
                    self.mode,
                    self.account,
                    self.region,
                    self.stage,
                    self.stack_id,
                    member=self.mode == "core" and "/StackSet-" in self.stack_id,
                )
            except (ValueError, TypeError):
                raise FleetManagerError("Check the original physical stack ID.") from None
        if self.template_sha256 is not None:
            require(
                self.stack_id and matches(guide.SHA, self.template_sha256),
                "Check the original deployment template receipt.",
            )
        if self.url == "":
            require(self.mode == "core" and self.stack_id and self.template_sha256, _ENDPOINT)
        else:
            require(
                isinstance(self.url, str)
                and len(self.url) <= 350
                and matches(
                    rf"https://[a-z0-9]+\.execute-api\.{re.escape(self.region)}"
                    rf"\.amazonaws\.com/{self.stage}/?",
                    self.url,
                ),
                _ENDPOINT,
            )


def connection(target: Target, access: str) -> dict:
    """Produce only the selected MCP IAM fields. Never copy arbitrary registry settings."""
    target.validate()
    require(target.url, "Verify the Core stack's API endpoint first.")
    require(access in target.allowed_access, "Choose an access level allowed by this connection.")
    fields = {"url": target.url.rstrip("/"), "aws_profile": target.profile, "access": access}
    if target.identity is not None:
        fields["identity"] = dict(target.identity)
    if target.mode == "fleet":
        fields.update(security_account_id=target.account, region=target.region, stage=target.stage)
        return {"mode": "fleet", "auth_mode": "iam", "fleet": fields}
    fields["deployment"] = {
        "account_id": target.account,
        "home_region": target.region,
        "stage": target.stage,
    }
    return {"mode": "core", "auth_mode": "iam", **fields}


def resolve(target: Target) -> Target:
    """Only after approval, look up a missing Core URL on the original physical stack."""
    target.validate()
    if target.url:
        return target
    message = (
        "Could not verify the original Core endpoint. Check the AWS profile and CloudFormation "
        "read access, or enter the verified Core URL manually."
    )
    try:
        scope = {
            "profile": target.profile,
            "account_id": target.account,
            "region": target.region,
            "stage": target.stage,
        }
        record = {"stack_id": target.stack_id, "template_sha256": target.template_sha256}
        cfn, stack, verified = guide.verify_stack(record, scope)
        require(verified, message)
        selected = existing_core._describe(stack, target.account, target.region)
        require(selected["stage"] == target.stage, message)
        existing_core._check_binding(cfn, selected, target.account, target.region, None)
        resolved = replace(target, url=selected["api_url"])
        resolved.validate()
        return resolved
    except (BotoCoreError, ClientError) as error:
        if regional_preflight.sign_in_expired(error):
            message = "AWS sign-in expired. Sign in again with the selected profile and retry."
        raise FleetManagerError(message) from None
    except inventory._INVALID:
        raise FleetManagerError(message) from None


def _named(row, data):
    if row.part == "fleet":
        saved = fleet_manager.selected(data, row.name)
        require(saved.get("auth_mode", "iam") == "iam", _INVALID)
    else:
        saved = data["deployments"][row.name]
        require(saved.get("auth_mode") == "iam", _INVALID)
        if "prebuilt" in saved:
            cli.validate_prebuilt_core(saved)
    require(
        inventory._named(row.path, row.part, row.name, saved) == row
        and saved.get("access") in ACCESS
        and ("identity" not in saved or isinstance(saved["identity"], dict)),
        _INVALID,
    )
    return Target(
        row.part,
        row.account_id,
        row.region,
        row.stage,
        saved["api_url"],
        row.profile,
        access=saved["access"],
        identity=saved.get("identity"),
        stack_id=row.stack_id,
    )


def _guided(row):
    plan = Namespace(plan=row.path, plan_sha256=row.plan_sha256)
    config = guide.read_plan(row.path, row.plan_sha256)
    if row.part == "fleet":
        if row.source == "reused":
            saved = config["fleet"]
        else:
            saved = fleet_installation.read_local(plan, config)["fleet"]
        require(saved["stack_id"] == row.stack_id, _INVALID)
        return Target(
            "fleet",
            row.account_id,
            row.region,
            row.stage,
            saved["api_url"],
            row.profile,
            stack_id=row.stack_id,
        )
    require(config["mode"] == "standalone", _INVALID)
    review = guide.read_review(plan, "core", config)
    require(review["stack_id"] == row.stack_id, _INVALID)
    # Activation evidence binds the physical stack. Console exports are not MCP connections.
    return Target(
        "core",
        row.account_id,
        row.region,
        row.stage,
        "",
        row.profile,
        stack_id=row.stack_id,
        template_sha256=review["template_sha256"],
    )


def _installed(summary, rows):
    """Match the completed wizard step, including regional plans, without AWS reads."""
    path = Path(summary["plan"]).expanduser().absolute()
    path = path.parent.resolve() / path.name
    pin = summary["plan_sha256"]
    require(matches(guide.SHA, pin), _INVALID)
    document, _ = inventory._read(path, pin)
    if document["schema"] == guide.PLAN_SCHEMA:
        return {row for row in rows if row.path == path and row.plan_sha256 == pin}
    plan = regional_install.validate(document, path.parent)
    fleet = plan["cohorts"][0]["config"].get("fleet")
    if fleet:
        require(all(c["config"].get("fleet") == fleet for c in plan["cohorts"]), _INVALID)
        return {
            row
            for row in rows
            if row.part == "fleet"
            and (
                row.stack_id == fleet["stack_id"]
                if fleet.get("stack_id")
                else row.parent_path == path
            )
        }
    active = {
        (item["account_id"], item["region"])
        for item in summary["targets"]
        if item["detection"] == "active" and item["deployment"] == "verified"
    }
    return {
        row
        for row in rows
        if row.part == "core" and row.parent_path == path and (row.account_id, row.region) in active
    }


def discover(registry: Path, *, summary=None) -> list[Target]:
    """List local installation routes without inferring an AWS permission or a live status."""
    try:
        path = Path(registry).expanduser().absolute()
        path = path.parent.resolve() / path.name
        try:
            data, _ = inventory._read(path, registry=True)
        except FileNotFoundError:
            data = {"version": 1, "deployments": {}}
        require(
            type(data.get("version")) is int
            and data["version"] == 1
            and isinstance(data.get("deployments"), dict)
            and isinstance(data.get("fleet_managers", {}), dict),
            _REGISTRY,
        )
        rows = installation_commands._visible(path, data)
        selected = _installed(summary, rows) if summary is not None else set(rows)
    except inventory._INVALID:
        raise FleetManagerError(
            "Check the original installation plan and local ocdr registry."
        ) from None

    # Treat conflicting endpoints as an ambiguous deployment, even across different profiles.
    groups = defaultdict(list)
    blocked = set()
    unavailable = set()
    endpoints = defaultdict(set)
    for row in rows:
        if not row.account_id or row.source == "retained":
            continue
        scope = (row.part, row.account_id, row.region, row.stage)
        if (
            row.status == "conflicting stack IDs"
            or row.stack_id
            and (
                installation_uninstall.pending(path, row)
                or installation_uninstall._file(path, row, "done.json").exists()
            )
        ):
            # A named alias can use a different AWS profile and omit the physical stack ID.
            unavailable.add(scope)
            continue
        if not row.profile or row.source == "stackset":
            continue
        key = (*scope, row.profile)
        if row.source != "registry" and row.status not in (
            "handoff recorded",
            "activation recorded",
            "existing reference",
        ):
            continue
        try:
            choice = _named(row, data) if row.source == "registry" else _guided(row)
            choice.validate()
        except inventory._INVALID:
            # Never route a broken delegated alias through the same direct install profile.
            blocked.add(key)
            continue
        groups[key].append((row, choice))
        if choice.url:
            endpoints[scope].add(choice.url.rstrip("/"))

    choices = []
    for key, records in groups.items():
        scope = key[:-1]
        if key in blocked or scope in unavailable or len(endpoints[scope]) > 1:
            continue
        if not any(row in selected for row, _ in records):
            continue
        named = [target for row, target in records if row.source == "registry"]
        first = named[0] if named else records[0][1]
        if all(item.identity == first.identity and item.access == first.access for item in named):
            choices.append(first)
    return choices

"""Local notification choices and their independently verified administrator sessions."""

from __future__ import annotations

from argparse import Namespace
from dataclasses import dataclass
from pathlib import Path

from botocore.exceptions import BotoCoreError, ClientError

from . import (
    fleet_installation,
    guided_fleet_reuse,
    guided_packages,
    installation_commands,
    installation_inventory,
    installation_uninstall,
    regional_preflight,
    sso_access,
)
from . import guided_install as guide
from .core_api import CoreAPI
from .fleet_api import FleetAPI, FleetManagerError, agent_id, aws_client, endpoint

_CHANGED = "The selected installation changed. Check ocdr list and select it again."


@dataclass(frozen=True)
class Target:
    registry: Path
    row: installation_inventory.Installation
    url: str | None = None

    @property
    def mode(self):
        return self.row.part

    @property
    def name(self):
        return self.row.name

    @property
    def account(self):
        return self.row.account_id

    @property
    def region(self):
        return self.row.region

    @property
    def stage(self):
        return self.row.stage

    @property
    def label(self):
        label = f"{self.account} · {self.region} · {self.stage}"
        if self.row.source == "registry":
            label = f"{self.name} · {label}"
        return f"{label} · {sso_access.display_profile(self.row.profile)}"

    def connect(self) -> CoreAPI | FleetAPI:
        """Recheck local bindings before using only the selected installation profile."""
        guide.require(self in discover(self.registry, name=self.name), _CHANGED)
        try:
            return self._verified_api()
        except (BotoCoreError, ClientError) as error:
            if regional_preflight.sign_in_expired(error):
                raise FleetManagerError(
                    "AWS sign-in expired. Sign in again with the selected profile."
                ) from None
            raise FleetManagerError(
                "Could not verify this installation. Check the profile and AWS read access."
            ) from None
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            raise FleetManagerError(_CHANGED) from None

    def _verified_api(self):
        if self.row.source == "registry":
            return self._named_api()

        plan = Namespace(plan=self.row.path, plan_sha256=self.row.plan_sha256)
        config = guide.read_plan(plan.plan, plan.plan_sha256)
        if self.mode == "core":
            # The regional receipt already binds this member to its approved profile.
            if self.row.parent_path:
                plan.approved_member_profiles = {self.account: self.row.profile}
            api, binding = guided_packages.Target(plan, config, self.account).connect()
            guide.require(binding["stack_id"] == self.row.stack_id, _CHANGED)
            return api

        if self.row.source == "reused":
            return guided_fleet_reuse.verify(config["fleet"])[2]
        saved = fleet_installation.read_local(plan, config)
        verified, _ = fleet_installation.verified_stack(plan, config)
        guide.require(
            saved == verified and saved["fleet"]["stack_id"] == self.row.stack_id, _CHANGED
        )
        return self._client(guide.own_session(saved["fleet"]), saved["fleet"]["api_url"])

    def _named_api(self):
        scope = {
            "profile": self.row.profile,
            "account_id": self.account,
            "region": self.region,
            "stage": self.stage,
        }
        session = guide.own_session(scope)
        url = self.url
        if self.row.stack_id:
            stack = guide.described_stack(aws_client(session, "cloudformation"), self.row.stack_id)
            guide.require(
                stack
                and stack.get("StackId") == self.row.stack_id
                and stack.get("StackStatus") in {"CREATE_COMPLETE", "UPDATE_COMPLETE"},
                _CHANGED,
            )
            if self.mode == "core":
                observed = guide.core_endpoint(stack, scope)
            else:
                values = [
                    item["OutputValue"]
                    for item in stack["Outputs"]
                    if item.get("OutputKey") == "FleetManagerApiUrl"
                ]
                guide.require(len(values) == 1, _CHANGED)
                observed = endpoint(values[0], self.region, self.stage)
            guide.require(observed and url in (None, observed), _CHANGED)
            url = observed
        elif self.mode == "core" and url is None:
            # Source-backed IAM deployments use this regional parameter for the URL.
            value = aws_client(session, "ssm").get_parameter(
                Name=f"/opencdr-{self.stage}/api-url", WithDecryption=False
            )
            url = value["Parameter"]["Value"]
        return self._client(session, url)

    def _client(self, session, url):
        config = {"access": "administrator", "aws_profile": self.row.profile}
        if self.mode == "fleet":
            config.update(
                api_url=url, security_account_id=self.account, region=self.region, stage=self.stage
            )
            api = FleetAPI(config, session)
        else:
            config.update(
                url=url,
                deployment={
                    "account_id": self.account,
                    "home_region": self.region,
                    "stage": self.stage,
                },
            )
            api = CoreAPI(config, session)
        api.verify()
        return api

    def actor(self, api) -> str:
        """Use the IAM principal ID, independent of the current SSO session name."""
        try:
            identity = aws_client(api.session, "sts").get_caller_identity()
            uid = identity["UserId"].split(":", 1)[0]
            guide.require(
                identity["Account"] == self.account
                and guide.matches(guided_fleet_reuse.PRINCIPAL_ID, uid),
                "Use the IAM user or role for this installation.",
            )
            return f"aws:{self.account}:{uid}"
        except (BotoCoreError, ClientError, OSError, AttributeError, KeyError, TypeError):
            raise FleetManagerError("Could not verify the IAM user or role for review.") from None


def _candidate(path, data, row):
    if not row.account_id or not row.profile or row.status == "conflicting stack IDs":
        return None
    if row.stack_id and (
        installation_uninstall.pending(path, row)
        or installation_uninstall._file(path, row, "done.json").exists()
    ):
        return None
    if row.source == "registry":
        collection = "fleet_managers" if row.part == "fleet" else "deployments"
        saved = data[collection][row.name]
        guide.require(
            installation_inventory._named(path, row.part, row.name, saved) == row, _CHANGED
        )
        if saved.get("access") != "administrator" or "identity" in saved:
            return None
        if row.part == "core" and saved.get("auth_mode") != "iam":
            return None
        url = saved.get("api_url")
        if url is not None or row.part == "fleet" or "prebuilt" in saved:
            url = endpoint(url, row.region, row.stage)
        return Target(path, row, url)
    if row.status in {"activation recorded", "handoff recorded", "existing reference"}:
        return Target(path, row)
    return None


def discover(
    registry_path: Path, *, name: str | None = None, for_install: bool = False
) -> list[Target]:
    """Enumerate local evidence only. Never query AWS or use a workspace observer."""
    path = Path(registry_path).expanduser().absolute()
    path = path.parent.resolve() / path.name
    try:
        data, _ = installation_inventory._read(path, registry=True)
    except FileNotFoundError:
        data = {}
    except installation_inventory._INVALID:
        raise FleetManagerError(
            "Check the local installation registry and its permissions."
        ) from None

    rows = installation_commands._visible(path, data)
    results = {}
    installations = []
    names = set()
    for row in sorted(rows, key=lambda item: item.source != "registry"):
        if name is not None and row.name != name:
            continue
        target = _candidate(path, data, row)
        if target is None:
            continue
        identity = (row.part, row.name)
        guide.require(identity not in names, "Ambiguous installation name. Review ocdr list -a.")
        names.add(identity)
        key = (row.part, row.account_id, row.region, row.stage)
        previous = results.get(key)
        if previous and previous.url and target.url and previous.url != target.url:
            raise FleetManagerError(
                "Saved endpoints disagree. Review ocdr list -a and specify one exact --name."
            )
        results.setdefault(key, target)
        installations.append(target)
    # A saved alias without a stack ID must never hide the exact installation
    # receipt in the last step. The ordinary picker still lists one row per scope.
    return installations if for_install else list(results.values())


def agents(api: FleetAPI) -> dict[str, str]:
    """Expose only unambiguous, enabled Fleet agents after reading every page."""
    result = {}
    seen = set()
    invalid = "Fleet Manager returned inconsistent account data. Refresh the agent list."
    page = api.agents()
    guide.require(
        isinstance(page, dict)
        and isinstance(page.get("items"), list)
        and page.get("next_token") is None,
        invalid,
    )
    for view in page["items"]:
        guide.require(isinstance(view, dict), invalid)
        item = view.get("agent")
        guide.require(isinstance(item, dict) and type(item.get("enabled")) is bool, invalid)
        key = agent_id(item.get("agent_id"))
        guide.require(key not in seen, invalid)
        seen.add(key)
        if not item["enabled"] or item.get("auth_mode") != "iam":
            continue
        account, region, stage = item.get("account_id"), item.get("region"), item.get("stage")
        name = item.get("name", key)
        guide.require(
            guide.matches(r"[0-9]{12}", account)
            and guide.matches(guide.REGION, region)
            and guide.matches(r"[a-z0-9][a-z0-9-]{0,31}", stage)
            and isinstance(name, str)
            and name.strip()
            and name.isprintable()
            and len(name) <= 100,
            invalid,
        )
        alias = f"{name} · " if name != key else ""
        result[key] = f"{alias}{account} · {region} · {stage} · {key}"
    return result

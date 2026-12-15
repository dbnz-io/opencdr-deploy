"""Bind rules to a saved IAM Core or to a current, revision-pinned Fleet member."""

from __future__ import annotations

from argparse import Namespace
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlencode, urlsplit

from botocore.exceptions import BotoCoreError, ClientError

from . import (
    artifacts,
    detection_packages,
    guided_collection,
    guided_packages,
    notification_api,
    sso_access,
)
from . import guided_install as guide
from . import notification_targets as saved
from .core_api import CoreAPI
from .detection_activation import digest
from .fleet_api import FleetAPI, FleetManagerError, agent_id, endpoint, relative_path

_CHANGED = "The saved Core or Fleet registration changed. Select the installation again."
_GROUP = "Fleet group membership could not be verified. Refresh the group and select it again."
_PROXY = "Fleet could not verify this Core read. Check Fleet observer access."
_DIRECT = "Choose a saved Core administrator profile for this exact deployment."


def _deployment(account, region, stage):
    return {"account_id": account, "home_region": region, "stage": stage}


def _scope(item):
    return item.account, item.region, item.stage


class _Observer(saved.Target):
    """Read the explicitly saved observer route without upgrading its access."""

    def connect(self):
        guide.require(self in _observers(self.registry), _CHANGED)
        try:
            return self._named_api()
        except (BotoCoreError, ClientError, OSError, ValueError, KeyError, TypeError):
            raise FleetManagerError("Check the saved observer profile and AWS sign-in.") from None

    def _client(self, session, url):
        config = {"access": "observer", "aws_profile": self.row.profile}
        if self.mode == "fleet":
            config.update(
                api_url=url, security_account_id=self.account, region=self.region, stage=self.stage
            )
            api = FleetAPI(config, session)
        else:
            config.update(url=url, deployment=_deployment(*_scope(self)))
            api = CoreAPI(config, session)
        api.verify()
        return api


def _observers(path):
    try:
        data, _ = saved.installation_inventory._read(path, registry=True)
    except FileNotFoundError:
        return []
    except saved.installation_inventory._INVALID:
        raise FleetManagerError(_CHANGED) from None
    result = []
    for row in saved.installation_commands._visible(path, data):
        if (
            row.source != "registry"
            or not row.account_id
            or not row.profile
            or row.status == "conflicting stack IDs"
        ):
            continue
        item = data["fleet_managers" if row.part == "fleet" else "deployments"][row.name]
        if item.get("access") != "observer" or "identity" in item:
            continue
        if row.part == "core" and item.get("auth_mode") != "iam":
            continue
        if row.stack_id and (
            saved.installation_uninstall.pending(path, row)
            or saved.installation_uninstall._file(path, row, "done.json").exists()
        ):
            continue
        guide.require(
            saved.installation_inventory._named(path, row.part, row.name, item) == row, _CHANGED
        )
        url = item.get("api_url")
        if url is not None or row.part == "fleet" or "prebuilt" in item:
            url = endpoint(url, row.region, row.stage)
        result.append(_Observer(path, row, url))
    return result


def discover(registry_path: Path, *, name: str | None = None) -> list[Target | Fleet]:
    """Local choices only. Reading a Fleet, a group or a Core requires a later selection."""
    path = Path(registry_path).expanduser().absolute()
    path = path.parent.resolve() / path.name
    choices = saved.discover(path, name=name, for_install=True)
    observers = [item for item in _observers(path) if name is None or item.name == name]
    candidates = [*choices, *observers]
    if name is not None and any(item.mode == "fleet" for item in candidates):
        # The alias limits the manager, not its independently authorized Core records.
        choices = saved.discover(path, for_install=True)
    cores = tuple(item for item in choices if item.mode == "core")
    result = {}
    for item in candidates:
        key = item.mode, *_scope(item)
        result.setdefault(key, Fleet(item, cores) if item.mode == "fleet" else Target(item))
    return list(result.values())


def _read(api, path, message, *, body=None):
    code, value = api.request("GET" if body is None else "POST", path, body)
    guide.require(code == 200 and isinstance(value, dict), message)
    return value


def _group(value):
    guide.require(isinstance(value, dict), _GROUP)
    names = value.get("agent_ids")
    guide.require(
        guide.matches(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}", value.get("group_id"))
        and value.get("kind") in ("group", "ring", "allocation")
        and isinstance(value.get("title"), str)
        and value["title"].isprintable()
        and 1 <= len(value["title"]) <= 160
        and type(value.get("enabled")) is bool
        and type(value.get("rev")) is int
        and value["rev"] > 0
        and isinstance(names, list)
        and 1 <= len(names) <= 100
        and len({agent_id(name) for name in names}) == len(names),
        _GROUP,
    )
    return value


@dataclass(frozen=True)
class Fleet:
    source: saved.Target
    _cores: tuple[saved.Target, ...] = field(repr=False)
    _groups: dict = field(default_factory=dict, init=False, compare=False, repr=False)
    mode = "fleet"

    @property
    def name(self):
        return self.source.name

    @property
    def account(self):
        return self.source.account

    @property
    def region(self):
        return self.source.region

    @property
    def stage(self):
        return self.source.stage

    @property
    def deployment(self):
        return _deployment(*_scope(self))

    @property
    def label(self):
        return self.source.label

    @property
    def profile(self):
        return sso_access.display_profile(self.source.row.profile)

    def notification_inventory(self):
        if isinstance(self.source, _Observer):
            return None
        api = self.source.connect()
        if api.verify().get("capabilities", {}).get("notifications") != "1.0.0":
            return None
        return notification_api.inventory(self, api)

    def groups(self):
        """Cache the exact revisions shown to the operator. Resolution never dispatches."""
        if isinstance(self.source, _Observer):
            return {}
        self._groups.clear()
        api = self.source.connect()
        result, seen, after = {}, set(), None
        for _ in range(100):
            query = urlencode({"limit": 50, **({"after": after} if after else {})})
            code, page = api.request("GET", f"/v1/groups?{query}")
            if code in (403, 404) and after is None:
                return {}
            guide.require(
                code == 200
                and isinstance(page, dict)
                and page.get("deployment") == self.deployment
                and isinstance(page.get("items"), list),
                _GROUP,
            )
            for item in page["items"]:
                row = _group(item)
                key = row["group_id"]
                guide.require(key not in result, _GROUP)
                result[key] = row
            after = page.get("next_after")
            if after is None:
                self._groups.update({k: v for k, v in result.items() if v["enabled"]})
                return {
                    key: f"{row['title']} · {key} · {len(row['agent_ids'])} members"
                    for key, row in self._groups.items()
                }
            guide.require(
                isinstance(after, str) and 0 < len(after) <= 4096 and after not in seen, _GROUP
            )
            seen.add(after)
        raise FleetManagerError(_GROUP)

    def _resolve(self, api, group, agents):
        if group not in self._groups:
            self.groups()
        row = self._groups.get(group)
        guide.require(row is not None, _GROUP)
        report = _read(
            api, f"/v1/groups/{group}/resolve", _GROUP, body={"expected_rev": row["rev"]}
        )
        targets = []
        for key in row["agent_ids"]:
            guide.require(key in agents, _GROUP)
            registration = agents[key]
            targets.append(
                {
                    "agent_id": key,
                    "registration_rev": registration["rev"],
                    "registration_sha256": digest(registration),
                    "enabled": True,
                    "allow_writes": registration["allow_writes"],
                }
            )
        selection = {"group_id": group, "group_rev": row["rev"], "targets": targets}
        if row["kind"] == "allocation":
            selection["desired"] = row.get("desired")
        guide.require(
            report.get("deployment") == self.deployment
            and report.get("dispatch_allowed") is False
            and digest({k: report.get(k) for k in selection})
            == digest(selection)
            == report.get("selection_sha256"),
            _GROUP,
        )
        return row

    def _linked(self, agent):
        options = [
            core
            for core in self._cores
            if _scope(core) == (agent["account_id"], agent["region"], agent["stage"])
            and core.url in (None, agent["api_url"])
        ]
        # Do not choose another account role or installation by ordering aliases.
        if len({item.row.profile for item in options}) != 1:
            return None
        return next(
            (item for item in options if item.row.source in ("guided", "stackset")), options[0]
        )

    def members(self, *, group=None):
        api = self.source.connect()
        page = api.agents()
        labels = saved.agents(SimpleNamespace(agents=lambda: page))
        registrations = {}
        for view in page["items"]:
            row = view["agent"]
            key = row["agent_id"]
            if key not in labels:
                continue
            guide.require(
                type(row.get("rev")) is int
                and row["rev"] > 0
                and type(row.get("allow_writes")) is bool
                and isinstance(row.get("api_url"), str)
                and endpoint(row["api_url"], row["region"], row["stage"]) == row["api_url"],
                _CHANGED,
            )
            registrations[key] = row
        selected = self._resolve(api, group, registrations) if group is not None else None
        names = selected["agent_ids"] if selected else registrations
        return [
            Target(
                self._linked(registrations[key]),
                self,
                registrations[key],
                labels[key],
                selected,
                api.config["api_url"],
            )
            for key in names
        ]


@dataclass(frozen=True)
class Target:
    source: saved.Target | None
    fleet: Fleet | None = None
    _agent: dict | None = field(default=None, repr=False)
    _label: str | None = None
    _group: dict | None = field(default=None, repr=False)
    _fleet_url: str | None = field(default=None, repr=False)

    @property
    def selection_sha256(self):
        """Pin the original manager, group and registration across a review resume."""
        if not self.fleet:
            return None
        return digest(
            {
                "fleet": self.fleet.deployment,
                "endpoint": self._fleet_url,
                "stack": self.fleet.source.row.stack_id,
                "agent": self._agent,
                "group": self._group,
            }
        )

    @property
    def mode(self):
        return "fleet" if self.fleet else "core"

    @property
    def name(self):
        return self._agent["agent_id"] if self.fleet else self.source.name

    @property
    def account(self):
        return self._agent["account_id"] if self.fleet else self.source.account

    @property
    def region(self):
        return self._agent["region"] if self.fleet else self.source.region

    @property
    def stage(self):
        return self._agent["stage"] if self.fleet else self.source.stage

    @property
    def deployment(self):
        return _deployment(*_scope(self))

    @property
    def label(self):
        return self._label or self.source.label

    @property
    def direct(self):
        """A separately saved administrator route, subject to fresh identity checks."""
        return self.source is not None and not isinstance(self.source, _Observer)

    @property
    def profile(self):
        return sso_access.display_profile(self.source.row.profile) if self.source else None

    def _registration(self, api):
        guide.require(api.config.get("api_url") == self._fleet_url, _CHANGED)
        current = _read(api, f"/v1/agents/{agent_id(self.name)}", _CHANGED)
        guide.require(digest(current.get("agent")) == digest(self._agent), _CHANGED)

    def _recheck(self):
        if not self.fleet:
            return None
        api = self.fleet.source.connect()
        if self._group:
            report = _read(api, f"/v1/groups/{self._group['group_id']}", _GROUP)
            guide.require(
                report.get("deployment") == self.fleet.deployment
                and digest(report.get("group")) == digest(self._group),
                _GROUP,
            )
        self._registration(api)
        return api

    def _verify_direct(self, api):
        guide.require(
            api.config.get("deployment") == self.deployment
            and api.access == ("administrator" if self.direct else "observer")
            and (not self.fleet or api.base == self._agent["api_url"]),
            _CHANGED,
        )

    def connect(self, *, write=False, direct=False):
        """Fleet reads default to its observer. Never retry them as a Core administrator."""
        if write or direct:
            guide.require(self.direct, _DIRECT)
        fleet = self._recheck()
        if self.fleet and not (write or direct):
            observer = FleetAPI({**fleet.config, "access": "observer"}, fleet.session)
            observer.verify()
            api = _Proxy(self, observer)
            api.verify()
            return api
        api = self.source.connect()
        self._verify_direct(api)
        if self.fleet:
            self._registration(fleet)
            return _Direct(self, api, write=write)
        return api

    def actor(self, api):
        guide.require(self.direct and not isinstance(api, _Proxy), _DIRECT)
        self._verify_direct(api)
        return self.source.actor(api)

    def package_target(self):
        """Use guided_packages' reviewed activation, stack and release binding for installs."""
        if not self.direct or self.source.row.source not in ("guided", "stackset"):
            return None
        source = self.source
        guide.require(source in saved.discover(source.registry, name=source.name), _CHANGED)
        row = source.row
        plan = Namespace(plan=row.path, plan_sha256=row.plan_sha256)
        if row.parent_path:
            plan.approved_member_profiles = {self.account: row.profile}
        config = guide.read_plan(plan.plan, plan.plan_sha256)
        if self.fleet and config["mode"] == "organization":
            expected = config["fleet"]
            guide.require(
                (expected["account_id"], expected["region"], expected["stage"])
                == _scope(self.fleet),
                _CHANGED,
            )
            if self.fleet.source.row.stack_id:
                guide.require(
                    expected.get("stack_id", self.fleet.source.row.stack_id)
                    == self.fleet.source.row.stack_id,
                    _CHANGED,
                )
            guide.require(expected.get("api_url", self._fleet_url) == self._fleet_url, _CHANGED)
            try:
                registration = guided_collection._registration(plan, config, self.account)
            except FileNotFoundError:
                return None
            except (OSError, KeyError, TypeError, ValueError):
                raise FleetManagerError(_CHANGED) from None
            guide.require(
                registration["agent_id"] == self.name
                and registration["api_url"] == self._agent["api_url"],
                _CHANGED,
            )
        return _Package(plan, config, self.account, self)

    def catalog(self):
        """Read only bytes bound to this activated Core. No AWS or downloads."""
        package = self.package_target()
        if not package:
            return None
        core = package.config["core"]
        try:
            release, _ = artifacts.load_release(core["release_directory"], core["release_sha256"])
            runtime = release["files"]["runtime.zip"]
            review = guide.read_json(
                guide.companion(package.plan.plan, "member", f"{self.account}.activation.json"),
                private=True,
            )
            guide.require(
                release["product"] == "opencdr"
                and runtime == review["snapshot"].get("runtime_sha256")
                and review["snapshot"]["stack_id"] == self.source.row.stack_id,
                _CHANGED,
            )
            return package.catalog(runtime)
        except FileNotFoundError:
            return None
        except FleetManagerError as error:
            if str(error) == detection_packages.UNSUPPORTED:
                return None
            raise
        except (OSError, KeyError, ValueError, TypeError):
            raise FleetManagerError(_CHANGED) from None


@dataclass(frozen=True)
class _Package(guided_packages.Target):
    owner: Target

    def connect(self):
        owner = self.owner
        guide.require(owner.package_target() == self, _CHANGED)
        fleet = owner._recheck()
        api, binding = super().connect()
        guide.require(binding.get("stack_id") == owner.source.row.stack_id, _CHANGED)
        owner._verify_direct(api)
        if owner.fleet:
            owner._registration(fleet)
            api = _Direct(owner, api, write=True)
        return api, binding


class _Direct:
    """Guard every mutating request against selection drift. Never forward a Fleet write."""

    def __init__(self, target, api, *, write):
        self._write = write
        self._target, self._api = target, api
        self.config, self.session = api.config, api.session
        self.base, self.access = api.base, api.access

    def verify(self):
        return self._api.verify()

    def request(self, method, path, body=None):
        if method != "GET":
            guide.require(
                self._write or (method == "POST" and path == "/rules/evaluate"),
                "Select and review a Core change first.",
            )
            source = self._target.source
            guide.require(source in saved.discover(source.registry, name=source.name), _CHANGED)
            self._target._recheck()
            self._target._verify_direct(self._api)
        return self._api.request(method, path, body)


class _Proxy(CoreAPI):
    """The read-only subset supported by Fleet's single-agent proxy."""

    def __init__(self, target, observer):
        self._target, self._observer = target, observer
        super().__init__(
            {
                "deployment": target.deployment,
                "access": "observer",
                "url": target._agent["api_url"],
            },
            observer.session,
        )

    def request(self, method, path, body=None):
        guide.require(
            method == "GET" and body is None, "This Fleet connection only reads Core rules."
        )
        relative_path(path, "/")
        route = urlsplit(path).path
        if route in ("/notifications", "/detection-packages"):
            return 404, {}
        guide.require(
            route in ("/status", "/rules", "/settings/global")
            or guide.matches(r"/rules/[A-Za-z0-9_.:-]{1,128}", route),
            _PROXY,
        )
        target = self._target
        target._registration(self._observer)
        code, result = self._observer.request("GET", f"/v1/agents/{target.name}/api{path}")
        guide.require(
            isinstance(result, dict)
            and result.get("agent_id") == target.name
            and result.get("status_code") == code
            and result.get("attempted") is True
            and not {"error_code", "outcome", "body_omitted"}.intersection(result)
            and isinstance(result.get("body"), dict)
            and result["body"].get("deployment", target.deployment) == target.deployment,
            _PROXY,
        )
        target._registration(self._observer)
        return code, result["body"]

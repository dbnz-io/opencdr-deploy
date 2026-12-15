"""Offline, owner-bound notification discovery and signed reads."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError
from test_guided_adoption import UUID, installation
from test_guided_install import (
    ACCOUNT,
    FLEET_ACCOUNT,
    PIN,
    REGION,
    disallow_session,
    standalone,
    target,
)
from test_installation_inventory import write

from opencdr_deploy import (
    core_api,
    detection_activation,
    fleet_api,
    fleet_installation,
    guided_packages,
    installation_commands,
    installation_uninstall,
    regional_install,
)
from opencdr_deploy import guided_install as guide
from opencdr_deploy import (
    notification_targets as notifications,
)
from opencdr_deploy.fleet_api import FleetManagerError

URL = f"https://example.execute-api.{REGION}.amazonaws.com/core"
FLEET_URL = f"https://demo.execute-api.{REGION}.amazonaws.com/fleet"
CORE = {
    "auth_mode": "iam",
    "access": "administrator",
    "aws_profile": "core-admin",
    "expected_account_id": ACCOUNT,
    "stage": "core",
    "region": REGION,
}
FLEET = {
    "access": "administrator",
    "aws_profile": "admin-fleet",
    "security_account_id": FLEET_ACCOUNT,
    "stage": "fleet",
    "api_url": FLEET_URL,
    "region": REGION,
}
ROLE_ID = "AROA" + "A" * 17


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr(guide.boto3, "Session", disallow_session)
    monkeypatch.setattr(guide, "own_session", disallow_session)
    monkeypatch.setattr(core_api, "open_request", disallow_session)
    monkeypatch.setattr(fleet_api, "open_request", disallow_session)


def registry(tmp_path, *, core=None, fleet=None):
    path = tmp_path / "deployments.json"
    write(path, {"version": 1, "deployments": core or {}, "fleet_managers": fleet or {}})
    return path


def activated(tmp_path, *, regional=False):
    config = standalone(tmp_path)
    plan, pin, stack = installation(tmp_path, config, "core")
    if regional:
        parent = tmp_path / "review.json"
        regional_install.write_plan(
            parent,
            topology="forward",
            requested=[REGION, "eu-central-1"],
            cohorts=[{"region": REGION, "config": config, "members": {ACCOUNT: "core"}}],
            forwarding=[{"account_id": ACCOUNT, "source_region": "eu-central-1"}],
            excluded=[],
        )
        child = guide.companion(parent, "region", REGION + ".json")
        for file in list(tmp_path.glob(plan.name + "*")):
            file.rename(tmp_path / file.name.replace(plan.name, child.name))
        plan = child
        write(
            child.with_suffix(".receipt.json"),
            {"sha256": pin, "parent_sha256": notifications.installation_inventory._read(parent)[1]},
        )
    activation = {
        "schema": detection_activation.SCHEMA,
        "action": "activate",
        "account_id": ACCOUNT,
        "region": REGION,
        "release_sha256": PIN,
        "stack": stack,
        "expected_revision": 1,
        "snapshot": {"stack_id": stack},
    }
    write(guide.companion(plan, "member", f"{ACCOUNT}.activation.json"), activation)
    write(
        guide.companion(plan, "member", f"{ACCOUNT}.activation-receipt.json"),
        {
            "action": "activate",
            "applied": True,
            "revision": 2,
            "activation_sha256": detection_activation.digest(activation),
        },
    )
    return plan, stack


@pytest.mark.parametrize("regional", [False, True])
def test_activated_core_reuses_original_physical_target(tmp_path, monkeypatch, regional):
    path = registry(tmp_path)
    plan, stack = activated(tmp_path, regional=regional)
    before = {p: p.read_bytes() for p in tmp_path.iterdir()}
    (choice,) = notifications.discover(path)
    assert before == {p: p.read_bytes() for p in tmp_path.iterdir()}
    assert (choice.mode, choice.account, choice.region, choice.stage) == (
        "core",
        ACCOUNT,
        REGION,
        "core",
    )
    api = object()

    def connect(binding):
        assert binding.plan.plan == plan
        if regional:
            assert binding.plan.approved_member_profiles == {ACCOUNT: "core"}
        assert binding.account == ACCOUNT
        return api, {"stack_id": stack}

    monkeypatch.setattr(guided_packages.Target, "connect", connect)
    assert choice.connect() is api
    monkeypatch.setattr(guided_packages.Target, "connect", lambda _: (api, {"stack_id": "changed"}))
    with pytest.raises(FleetManagerError, match="changed"):
        choice.connect()
    if regional:
        plan.with_suffix(".receipt.json").unlink()
    else:
        guide.companion(plan, "member", f"{ACCOUNT}.activation-receipt.json").unlink()
    assert notifications.discover(path) == []
    with pytest.raises(FleetManagerError, match="changed"):
        choice.connect()


@pytest.mark.parametrize("state", ["archived", "pending", "removed"])
def test_removed_and_pending_installations_are_hidden(tmp_path, state):
    activated(tmp_path)
    path = registry(tmp_path)
    (choice,) = notifications.discover(path)
    if state == "archived":
        path.unlink()
        write(
            path,
            {
                "version": 1,
                "deployments": {},
                installation_commands.ARCHIVED: [installation_commands._key(choice.row)],
            },
        )
    else:
        marker = "submit.json" if state == "pending" else "done.json"
        write(installation_uninstall._file(path, choice.row, marker), {})
    assert notifications.discover(path) == []
    with pytest.raises(FleetManagerError, match="changed"):
        choice.connect()


def test_guided_fleet_uses_verified_handoff_and_admin_iam(tmp_path, monkeypatch):
    path = registry(tmp_path)
    config = guide.validate_config(
        {"mode": "fleet", "fleet": target(FLEET_ACCOUNT, "fleet")}, tmp_path
    )
    plan, pin, stack = installation(tmp_path, config, "fleet")
    assert notifications.discover(path) == []
    saved = {
        "schema": fleet_installation.SCHEMA,
        "plan_sha256": pin,
        "fleet": {**guide.part_scope(config["fleet"]), "stack_id": stack, "api_url": FLEET_URL},
    }
    write(guide.companion(plan, "fleet", "installation.json"), saved)
    (choice,) = notifications.discover(path)
    assert choice.mode == "fleet" and choice.account == FLEET_ACCOUNT
    assert FLEET_URL not in choice.label
    monkeypatch.setattr(fleet_installation, "verified_stack", lambda *_: (saved, "CREATE_COMPLETE"))
    session = object()
    monkeypatch.setattr(guide, "own_session", lambda target: session)
    verify = Mock()
    monkeypatch.setattr(fleet_api.FleetAPI, "verify", verify)
    actual = choice.connect()
    assert actual.url == FLEET_URL + "/management/administrator"
    assert actual.session is session
    verify.assert_called_once()
    changed = {**saved, "fleet": {**saved["fleet"], "api_url": FLEET_URL.replace("demo", "other")}}
    monkeypatch.setattr(
        fleet_installation, "verified_stack", lambda *_: (changed, "UPDATE_COMPLETE")
    )
    with pytest.raises(FleetManagerError, match="changed"):
        choice.connect()


def test_aliases_never_inherit_admin_or_fall_back_to_default(tmp_path):
    path = registry(
        tmp_path,
        core={
            "old": {**CORE, "auth_mode": "legacy-api-key"},
            "operator": {**CORE, "access": "operator"},
            "other": {**CORE, "aws_profile": None},
            "legacy": {**CORE, "expected_account_id": None},
            "alias": CORE,
            "second": CORE,
        },
        fleet={
            "observer": {**FLEET, "access": "observer"},
            "other": {**FLEET, "identity": {"unknown": "unused"}},
            "central": FLEET,
        },
    )
    choices = notifications.discover(path)
    assert [(t.mode, t.name) for t in choices] == [("core", "alias"), ("fleet", "central")]
    assert notifications.discover(path, name="second")[0].name == "second"
    assert notifications.discover(path, name="observer") == []
    path.unlink()
    registry(tmp_path, fleet={"central": {**FLEET, "access": "observer"}})
    with pytest.raises(FleetManagerError, match="changed"):
        choices[-1].connect()


def test_named_core_resolves_only_one_scoped_ssm_parameter(tmp_path, monkeypatch):
    path = registry(tmp_path, core={"main": CORE})
    (choice,) = notifications.discover(path)
    calls = []
    identity = {"Account": ACCOUNT, "UserId": ROLE_ID + ":example"}

    def session(scope):
        assert scope == {
            "profile": "core-admin",
            "account_id": ACCOUNT,
            "region": REGION,
            "stage": "core",
        }

        def client(service, **_):
            if service == "sts":
                return SimpleNamespace(get_caller_identity=lambda: identity)
            assert service == "ssm"

            def parameter(**kwargs):
                calls.append(kwargs)
                return {"Parameter": {"Value": URL}}

            return SimpleNamespace(get_parameter=parameter)

        return SimpleNamespace(client=client)

    monkeypatch.setattr(guide, "own_session", session)
    verify = Mock()
    monkeypatch.setattr(core_api.CoreAPI, "verify", verify)
    api = choice.connect()
    assert calls == [{"Name": "/opencdr-core/api-url", "WithDecryption": False}]
    verify.assert_called_once()
    assert api.base == URL and api.access == "administrator"
    assert choice.actor(api) == f"aws:{ACCOUNT}:{ROLE_ID}"
    identity["Account"] = FLEET_ACCOUNT
    with pytest.raises(FleetManagerError, match="IAM user"):
        choice.actor(api)


def test_ambiguous_endpoint_and_changed_prebuilt_stack(tmp_path, monkeypatch):
    path = registry(
        tmp_path, fleet={"a": FLEET, "b": {**FLEET, "api_url": FLEET_URL.replace("demo", "new")}}
    )
    with pytest.raises(FleetManagerError, match="endpoints disagree"):
        notifications.discover(path)
    path.unlink()
    stack = (
        f"arn:aws:cloudformation:{REGION}:{FLEET_ACCOUNT}:stack/opencdr-fleet-manager-fleet/{UUID}"
    )
    registry(tmp_path, fleet={"a": {**FLEET, "observed_stack_id": stack}})
    (choice,) = notifications.discover(path)
    session = Mock()
    session.client.return_value.describe_stacks.return_value = {
        "Stacks": [
            {
                "StackId": stack,
                "StackStatus": "UPDATE_COMPLETE",
                "Outputs": [
                    {
                        "OutputKey": "FleetManagerApiUrl",
                        "OutputValue": FLEET_URL.replace("demo", "other"),
                    }
                ],
            }
        ]
    }
    monkeypatch.setattr(guide, "own_session", lambda *_: session)
    with pytest.raises(FleetManagerError, match="changed"):
        choice.connect()
    session.client.return_value.describe_stacks.assert_called_once_with(StackName=stack)

    # A named administrator can use the same physical Fleet after a reviewed update.
    stack_view = session.client.return_value.describe_stacks.return_value["Stacks"][0]
    stack_view["Outputs"][0]["OutputValue"] = FLEET_URL
    verify = Mock()
    monkeypatch.setattr(fleet_api.FleetAPI, "verify", verify)
    updated = choice.connect()
    assert updated.url == FLEET_URL + "/management/administrator"
    assert updated.session is session
    verify.assert_called_once()


def test_session_expiry_has_guidance_without_raw_provider_data(tmp_path, monkeypatch):
    path = registry(tmp_path, fleet={"boss": FLEET})
    (choice,) = notifications.discover(path)
    failure = ClientError(
        {"Error": {"Code": "ExpiredToken", "Message": "never-display"}}, "Example"
    )
    monkeypatch.setattr(guide, "own_session", Mock(side_effect=failure))
    with pytest.raises(FleetManagerError, match="sign-in expired") as info:
        choice.connect()
    assert "never-display" not in str(info.value)


AGENT = {
    "agent_id": "acme-1",
    "auth_mode": "iam",
    "enabled": True,
    "name": "Training",
    "region": REGION,
    "stage": "prod",
    "account_id": ACCOUNT,
}


def test_agents_require_all_pages_and_hide_disabled(monkeypatch):
    api = object.__new__(fleet_api.FleetAPI)
    responses = iter(
        [
            (200, {"items": [{"agent": AGENT}], "next_token": "one+"}),
            (
                200,
                {
                    "items": [
                        {"agent": entry}
                        for entry in [
                            {"agent_id": "disabled", "enabled": False},
                            {**AGENT, "agent_id": "legacy", "auth_mode": "legacy-api-key"},
                            {"agent_id": "unconfirmed", "enabled": True},
                        ]
                    ]
                },
            ),
        ]
    )
    calls = []

    def request(method, path):
        calls.append((method, path))
        return next(responses)

    monkeypatch.setattr(api, "request", request)
    assert notifications.agents(api) == {
        "acme-1": f"Training · {ACCOUNT} · {REGION} · prod · acme-1"
    }
    assert calls == [
        ("GET", "/v1/agents?limit=50"),
        ("GET", "/v1/agents?limit=50&next_token=one%2B"),
    ]


@pytest.mark.parametrize(
    "bad",
    [
        AGENT,
        {**AGENT, "agent_id": "other", "enabled": 1},
        {**AGENT, "agent_id": "other", "name": "bad\x1b[0m"},
        {**AGENT, "agent_id": "other", "account_id": "unknown"},
        {**AGENT, "agent_id": "other", "region": "unknown"},
        {**AGENT, "agent_id": "bad_id"},
    ],
)
def test_agents_never_offer_partial_or_ambiguous_results(bad):
    api = SimpleNamespace(agents=lambda: {"items": [{"agent": AGENT}, {"agent": bad}]})
    with pytest.raises(FleetManagerError):
        notifications.agents(api)


def test_last_step_does_not_lose_receipt_to_named_alias(tmp_path):
    from opencdr_deploy.notifications import _installed

    path = registry(tmp_path, core={"alias": CORE})
    activated(tmp_path, regional=True)
    parent = tmp_path / "review.json"
    summary = {
        "plan": str(parent),
        "plan_sha256": notifications.installation_inventory._read(parent)[1],
        "targets": [
            {
                "account_id": ACCOUNT,
                "region": REGION,
                "detection": "active",
                "deployment": "verified",
            }
        ],
    }
    assert notifications.discover(path)[0].name == "alias"
    (selected,) = _installed(path, summary, fleet=False)
    assert selected.row.parent_path == parent and selected.row.source == "guided"
    assert selected in notifications.discover(path, name=selected.name)

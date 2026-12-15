"""Exact selection, IAM transport and guided evidence, without AWS or external effects."""

import json
import zipfile
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from test_notification_targets import (
    ACCOUNT,
    CORE,
    FLEET,
    FLEET_ACCOUNT,
    REGION,
    URL,
    activated,
    offline,  # noqa: F401
    registry,
)

from opencdr_deploy import rule_targets as rules
from opencdr_deploy.detection_activation import digest
from opencdr_deploy.fleet_api import FleetManagerError

OWNER = {"account_id": ACCOUNT, "stage": "core", "home_region": REGION}
MANAGER = {**OWNER, "account_id": FLEET_ACCOUNT, "stage": "fleet"}
CORE_REPORT = {
    "deployment": OWNER,
    "product": "OpenCDR Core",
    "management_contract_version": "2.0.0",
    "capabilities": {"iam_management": True},
}
FLEET_REPORT = {
    "deployment": MANAGER,
    "product": "OpenCDR Fleet Manager",
    "fleet_contract_version": "1.0.0",
}
AGENT = {
    "agent_id": "one",
    "name": "Test",
    "region": REGION,
    "account_id": ACCOUNT,
    "stage": "core",
    "rev": 11,
    "api_url": URL,
    "enabled": True,
    "allow_writes": False,
    "auth_mode": "iam",
}
GROUP = {
    "kind": "group",
    "title": "Tests",
    "group_id": "pilot",
    "agent_ids": ["one"],
    "enabled": True,
    "rev": 3,
}


@pytest.fixture
def clients(monkeypatch):
    state = SimpleNamespace(
        agent=AGENT.copy(),
        calls=[],
        profiles=[],
        group=GROUP.copy(),
        override={},
        summary=FLEET_REPORT.copy(),
        manager=MANAGER.copy(),
        extra=[],
        dispatch=False,
    )

    def own(scope):
        state.profiles.append(scope["profile"])
        return object()

    monkeypatch.setattr(rules.guide, "own_session", own)

    def fleet(api, method, path, body=None):
        access = api.config["access"]
        state.calls.append((access, method, path, body))
        if path == "/v1/status":
            return 200, state.summary
        if path == "/v1/agents?limit=50":
            return 200, {"items": [{"agent": dict(state.agent)}], "next_token": "cursor"}
        if path == "/v1/agents?limit=50&next_token=cursor":
            return 200, {"items": [{"agent": row} for row in state.extra], "next_token": None}
        if path == "/v1/agents/one":
            return 200, {"agent": dict(state.agent)}
        if path.startswith("/v1/agents/one/api/"):
            assert method == "GET" and access == "observer" and body is None
            result = CORE_REPORT if path.endswith("/status") else {"items": []}
            if hasattr(state, "native"):
                route = path.removeprefix("/v1/agents/one/api")
                if route == "/status":
                    result = {**state.native.verify(), **CORE_REPORT}
                else:
                    code, result = state.native.request(method, route, body)
                    assert code == 200
            return 200, {
                "agent_id": "one",
                "attempted": True,
                "status_code": 200,
                "body": result,
                **state.override,
            }
        if path == "/v1/groups?limit=50":
            return 200, {"deployment": state.manager, "items": [], "next_after": "first"}
        if path == "/v1/groups?limit=50&after=first":
            return 200, {
                "deployment": state.manager,
                "items": [dict(state.group)],
                "next_after": None,
            }
        if path == "/v1/groups/pilot":
            return 200, {"deployment": state.manager, "group": dict(state.group)}
        if path == "/v1/groups/pilot/resolve":
            assert method == "POST" and body == {"expected_rev": 3}
            selection = {
                "group_id": "pilot",
                "group_rev": 3,
                "targets": [
                    {
                        "agent_id": "one",
                        "registration_rev": 11,
                        "registration_sha256": digest(AGENT),
                        "enabled": True,
                        "allow_writes": False,
                    }
                ],
            }
            return 200, {
                **selection,
                "selection_sha256": digest(selection),
                "deployment": state.manager,
                "dispatch_allowed": state.dispatch,
            }
        raise AssertionError(path)

    def core(api, method, path, body=None):
        state.calls.append(("core-" + api.access, method, path, body))
        return 200, CORE_REPORT if path == "/status" else {"ok": True}

    monkeypatch.setattr(rules.FleetAPI, "request", fleet)
    monkeypatch.setattr(rules.CoreAPI, "request", core)
    return state


def fleet(tmp_path, *, core=None):
    path = registry(
        tmp_path,
        core=core if core is not None else {"single": {**CORE, "api_url": URL}},
        fleet={"primary": FLEET},
    )
    (selected,) = rules.discover(path, name="primary")
    assert (selected.mode, selected.name, selected.deployment) == ("fleet", "primary", MANAGER)
    return selected


def test_saved_admin_and_observer_do_not_share_authority(tmp_path, clients):
    path = registry(
        tmp_path,
        core={
            "one": {**CORE, "api_url": URL},
            "two": {**CORE, "api_url": URL, "access": "observer"},
            "default": {**CORE, "aws_profile": None},
            "delegated": {**CORE, "identity": {"invalid": 1}},
        },
    )
    (single,) = rules.discover(path)
    (observer,) = rules.discover(path, name="two")
    assert clients.profiles == []
    assert (
        single.direct
        and single.deployment == OWNER
        and single.profile == "core-admin"
        and single.catalog() is None
    )
    assert single.connect(write=True).access == "administrator"
    assert not observer.direct and observer.connect().access == "observer"
    with pytest.raises(FleetManagerError, match="administrator"):
        observer.connect(write=True)
    assert rules.discover(path, name="default") == rules.discover(path, name="delegated") == []


def test_only_signed_observer_gets_and_no_inferred_admin_requests(tmp_path, clients):
    clients.extra = [
        {**AGENT, "enabled": False, "agent_id": "two"},
        {**AGENT, "agent_id": "old", "auth_mode": "legacy-api-key"},
    ]
    selected = fleet(tmp_path)
    assert not clients.calls
    (item,) = selected.members()
    assert (item.name, item.mode, item.deployment, item.profile) == (
        "one",
        "fleet",
        OWNER,
        "core-admin",
    )
    assert "Test" in item.label and item.direct
    api = item.connect()
    assert api.verify() == CORE_REPORT
    for path in (
        "/rules?rule_kind=signal&page_size=50&order=asc&next_token=abc%2B",
        "/rules/metrics",
        "/rules/runtime-status",
        "/settings/global",
    ):
        assert api.request("GET", path) == (200, {"items": []})
        assert ("observer", "GET", "/v1/agents/one/api" + path, None) in clients.calls
    before = list(clients.calls)
    for method, path in (
        ("POST", "/rules/evaluate"),
        ("GET", "/rules/.."),
        ("GET", "/agents"),
        ("GET", "/rules/%252e%252e"),
        ("GET", "//other.invalid"),
    ):
        with pytest.raises(FleetManagerError):
            api.request(method, path)
    assert api.request("GET", "/notifications") == (404, {})
    assert clients.calls == before and set(clients.profiles) == {"admin-fleet"}


@pytest.mark.parametrize(
    "override",
    [
        {"attempted": False},
        {"status_code": 201},
        {"agent_id": "other"},
        {"body_omitted": True},
        {"body": {**CORE_REPORT, "deployment": MANAGER}},
        {"body": {"product": "Other"}},
    ],
)
def test_proxy_identity_failure_never_retries_as_admin(tmp_path, clients, override):
    clients.override = override
    (item,) = fleet(tmp_path).members()
    with pytest.raises(FleetManagerError):
        item.connect()
    assert set(clients.profiles) == {"admin-fleet"}
    assert item.connect(direct=True).base == URL


def test_explicit_core_access_rechecks_member_before_every_change(tmp_path, clients):
    (item,) = fleet(tmp_path).members()
    api = item.connect(write=True)
    assert api.request("POST", "/rules/evaluate", {}) == (200, {"ok": True})
    assert clients.calls[-1] == ("core-administrator", "POST", "/rules/evaluate", {})
    clients.agent["rev"] += 1
    with pytest.raises(FleetManagerError, match="changed"):
        api.request("POST", "/reviews", {})
    assert all(call[2] != "/reviews" for call in clients.calls)
    with pytest.raises(FleetManagerError, match="changed"):
        item.connect(write=True)


@pytest.mark.parametrize(
    "profiles",
    [
        {},
        {"wrong": {**CORE, "api_url": URL.replace("example", "other")}},
        {"a": CORE, "b": {**CORE, "aws_profile": "different"}},
    ],
)
def test_missing_mismatched_or_ambiguous_direct_profile(tmp_path, clients, profiles):
    (item,) = fleet(tmp_path, core=profiles).members()
    assert not item.direct and item.profile is None
    with pytest.raises(FleetManagerError, match="administrator"):
        item.connect(direct=True)
    assert item.connect().verify() == CORE_REPORT and item.package_target() is None


def test_full_group_selection_is_pinned_and_never_dispatched(tmp_path, clients):
    selected = fleet(tmp_path)
    assert "Tests" in selected.groups()["pilot"]
    (item,) = selected.members(group="pilot")
    assert item.connect().verify() == CORE_REPORT
    assert [(c[2], c[3]) for c in clients.calls if c[1] == "POST"] == [
        ("/v1/groups/pilot/resolve", {"expected_rev": 3})
    ]
    clients.group["rev"] += 1
    with pytest.raises(FleetManagerError, match="group"):
        item.connect(write=True)
    assert "core-admin" not in clients.profiles


@pytest.mark.parametrize(
    "bad", ["digest", "manager", "dispatch", "disabled", "duplicate", "missing"]
)
def test_group_cannot_silently_shrink_or_change(tmp_path, clients, bad):
    selected = fleet(tmp_path)
    if bad == "digest":
        clients.agent["name"] = "Changed"
    elif bad == "manager":
        clients.manager["stage"] = "other"
    elif bad == "dispatch":
        clients.dispatch = True
    elif bad == "disabled":
        clients.agent["enabled"] = False
    elif bad == "duplicate":
        clients.extra = [AGENT]
    elif bad == "missing":
        clients.group["agent_ids"] = ["missing"]
    with pytest.raises(FleetManagerError):
        selected.members(group="pilot")


def test_fleet_notification_summary_requires_advertised_capability(tmp_path, clients, monkeypatch):
    selected = fleet(tmp_path)
    assert selected.notification_inventory() is None
    clients.summary["capabilities"] = {"notifications": "1.0.0"}
    inventory = Mock(return_value={"collection_enabled": True})
    monkeypatch.setattr(rules.notification_api, "inventory", inventory)
    assert selected.notification_inventory() == {"collection_enabled": True}
    inventory.assert_called_once()


@pytest.mark.parametrize("regional", [True, False])
def test_package_target_and_local_catalog_bound_to_installed_runtime(
    tmp_path, regional, monkeypatch, clients
):
    plan, stack = activated(tmp_path, regional=regional)
    path = registry(tmp_path, fleet={"primary": FLEET})
    local, selected = sorted(rules.discover(path), key=lambda item: item.mode)
    assert local.catalog() is None
    package = local.package_target()
    assert package.plan.plan == plan and package.deployment == OWNER
    if regional:
        assert package.plan.approved_member_profiles == {ACCOUNT: "core"}
    runtime = tmp_path / "core" / "runtime.zip"
    runtime.parent.mkdir()
    with zipfile.ZipFile(runtime, "w") as z:
        z.writestr(rules.detection_packages.ASSET, json.dumps({"rules": []}))
    pin = rules.artifacts.sha256(runtime.read_bytes())
    manifest = {"files": {"runtime.zip": pin}, "product": "opencdr"}
    monkeypatch.setattr(rules.artifacts, "load_release", lambda directory, expected: (manifest, {}))
    with pytest.raises(FleetManagerError, match="changed"):
        local.catalog()
    review = rules.guide.companion(plan, "member", f"{ACCOUNT}.activation.json")
    receipt = rules.guide.companion(plan, "member", f"{ACCOUNT}.activation-receipt.json")
    value = json.loads(review.read_bytes())
    value["snapshot"]["runtime_sha256"] = pin
    review.write_text(json.dumps(value))
    receipt.write_text(
        json.dumps({**json.loads(receipt.read_bytes()), "activation_sha256": digest(value)})
    )
    assert local.catalog() == {"rules": []} and not clients.calls
    (item,) = selected.members()
    direct = local.source._client(object(), URL)
    connect = Mock(return_value=(direct, {"stack_id": stack}))
    monkeypatch.setattr(rules.guided_packages.Target, "connect", connect)
    guided = item.package_target()
    assert guided.catalog(pin) == {"rules": []} and guided.connect()[0].base == URL
    clients.agent["rev"] += 1
    with pytest.raises(FleetManagerError, match="changed"):
        guided.connect()
    connect.assert_called_once()


def test_selection_is_bound_to_group_and_registration_for_resume(tmp_path, clients):
    selected = fleet(tmp_path)
    (base,) = selected.members()
    (grouped,) = selected.members(group="pilot")
    assert base.selection_sha256 != grouped.selection_sha256
    (repeated,) = selected.members(group="pilot")
    assert repeated.selection_sha256 == grouped.selection_sha256
    clients.agent["rev"] += 1
    (changed,) = selected.members()
    assert changed.selection_sha256 != base.selection_sha256


def test_direct_evaluation_does_not_authorize_changes(tmp_path, clients):
    (target,) = fleet(tmp_path).members()
    api = target.connect(direct=True)
    assert api.request("POST", "/rules/evaluate", {}) == (200, {"ok": True})
    with pytest.raises(FleetManagerError, match="review"):
        api.request("POST", "/reviews", {})
    assert all(call[2] != "/reviews" for call in clients.calls)


def test_proxy_uses_native_signed_fleet_observer_transport(tmp_path, monkeypatch):
    from botocore.credentials import Credentials
    from test_guided_fleet_reuse import Response

    from opencdr_deploy import fleet_api

    calls = []
    session = Mock()
    session.get_credentials.return_value = Credentials("AKIATESTONLY", "fixture-only")
    monkeypatch.setattr(rules.guide, "own_session", lambda scope: session)

    def send(request, **kwargs):
        assert request.get_method() == "GET" and request.data is None
        assert request.get_header("Authorization").startswith("AWS4-HMAC-SHA256 ")
        base = FLEET["api_url"] + "/management/observer"
        assert request.full_url.startswith(base)
        route = request.full_url.removeprefix(base)
        calls.append(route)
        if route == "/v1/status":
            return Response(200, FLEET_REPORT)
        if route == "/v1/agents?limit=50":
            return Response(200, {"items": [{"agent": AGENT}]})
        if route == "/v1/agents/one":
            return Response(200, {"agent": AGENT})
        assert route.startswith("/v1/agents/one/api/")
        return Response(
            200,
            {
                "agent_id": "one",
                "status_code": 200,
                "attempted": True,
                "body": CORE_REPORT if route.endswith("/status") else {"items": []},
            },
        )

    monkeypatch.setattr(fleet_api, "open_request", send)
    path = registry(tmp_path, fleet={"read": {**FLEET, "access": "observer"}})
    (selected,) = rules.discover(path)
    assert selected.groups() == {} and selected.notification_inventory() is None
    (target,) = selected.members()
    api = target.connect()
    assert api.request("GET", "/rules?next_token=a%2Bb%2F%3D") == (200, {"items": []})
    assert "/v1/agents/one/api/rules?next_token=a%2Bb%2F%3D" in calls
    assert not target.direct


def test_stackset_package_uses_only_original_member_and_registered_endpoint(tmp_path, clients):
    from test_guided_adoption import UUID, installation
    from test_guided_install import MEMBER_ACCOUNT, PIN, organization
    from test_installation_inventory import write

    from opencdr_deploy import detection_activation, guided_registration, stackset_deploy
    from opencdr_deploy import guided_install as guide

    config = organization(tmp_path)
    plan, pin, stack = installation(tmp_path, config, "core")
    roles = {key: f"arn:aws:iam::{FLEET_ACCOUNT}:role/{key}" for key in guide.FLEET_READ_ROLES}
    scope = stackset_deploy.scope_from(guide.scope_arguments(config, roles.values()))
    operation = "b" * 32
    native = write(
        guide.companion(plan, "core", "stackset.json"),
        {
            "schema": stackset_deploy.SCHEMA,
            "operation": "create",
            "scope": scope,
            "artifact": {"manifest_sha256": PIN},
            "plan_id": operation,
        },
    )
    review = guide.companion(plan, "core", "review.json")
    review.write_text(
        json.dumps(
            {
                **json.loads(review.read_bytes()),
                "native_plan_sha256": native,
                "fleet_core_read_roles": roles,
            }
        )
    )
    guide.companion(plan, "core", "apply-started.json").write_text(
        json.dumps(
            {"kind": "stackset", "review_sha256": rules.artifacts.sha256(review.read_bytes())}
        )
    )
    receipt = write(
        guide.companion(plan, "core", "stackset-receipt.json"),
        {
            "stack_set_arn": stackset_deploy.set_arn_prefix(scope)
            + scope["stack_set_name"]
            + ":"
            + UUID,
            "state": "succeeded",
            "deployment_verified": True,
            "runtime_verified": False,
            "operation_id": operation,
            "targets": [{"account_id": MEMBER_ACCOUNT, "region": REGION, "state": "succeeded"}],
        },
    )

    def member(suffix, body):
        write(guide.companion(plan, "member", MEMBER_ACCOUNT + "." + suffix + ".json"), body)

    member(
        "profile", {"account_id": MEMBER_ACCOUNT, "profile": "original-member", "plan_sha256": pin}
    )
    name = f"core-{MEMBER_ACCOUNT}-{REGION}-core"
    registration = {
        **AGENT,
        "name": name,
        "account_id": MEMBER_ACCOUNT,
        "agent_id": name,
        "allow_triage": False,
    }
    clients.agent = registration.copy()
    del registration["rev"]
    member(
        "registration",
        {
            "schema": guided_registration.SCHEMA,
            "registration": registration,
            "stack_id": stack,
            "plan_sha256": pin,
            "stackset_receipt_sha256": receipt,
        },
    )
    activation = {
        "schema": detection_activation.SCHEMA,
        "account_id": MEMBER_ACCOUNT,
        "region": REGION,
        "stack": stack,
        "stackset": {"receipt_sha256": receipt, "deployment_plan_sha256": native},
        "snapshot": {"stack_id": stack},
        "action": "activate",
        "expected_revision": 1,
        "release_sha256": PIN,
    }
    member("activation", activation)
    member(
        "activation-receipt",
        {
            "action": "activate",
            "applied": True,
            "revision": 2,
            "activation_sha256": digest(activation),
        },
    )
    selected = fleet(tmp_path, core={})
    (target,) = selected.members()
    assert target.profile == "original-member"
    package = target.package_target()
    assert package.plan.plan == plan and package.account == MEMBER_ACCOUNT
    clients.agent["api_url"] = URL.replace("example", "replacement")
    (changed,) = selected.members()
    with pytest.raises(FleetManagerError, match="changed"):
        changed.package_target()
    assert "original-member" not in clients.profiles


def test_original_profile_replacement_blocks_write(tmp_path, clients):
    selected = fleet(tmp_path)
    (target,) = selected.members()
    api = target.connect(write=True)
    path = tmp_path / "deployments.json"
    data = json.loads(path.read_bytes())
    data["deployments"]["single"]["aws_profile"] = "other"
    path.write_text(json.dumps(data))
    with pytest.raises(FleetManagerError, match="changed"):
        api.request("POST", "/reviews", {})
    assert all(call[2] != "/reviews" for call in clients.calls)


def test_rules_cli_reads_paginated_group_inventory_through_observer(tmp_path, clients, capsys):
    from test_rule_status import SECRET, Core

    from opencdr_deploy import cli

    clients.native = Core()
    clients.native.evidence["deployment"] = OWNER
    path = registry(tmp_path, fleet={"primary": FLEET})
    assert (
        cli.main(
            [
                "--registry",
                str(path),
                "rules",
                "list",
                "--name",
                "primary",
                "--group",
                "pilot",
                "--json",
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert SECRET not in out
    (target,) = json.loads(out)["targets"]
    assert target["name"] == "one" and target["deployment"] == OWNER
    assert target["inventory_state"] == "read" and target["rules"][0]["rule_id"] == "fixture"
    assert any(query.get("next_token") == ["page+/="] for query in clients.native.queries)
    assert set(clients.profiles) == {"admin-fleet"}

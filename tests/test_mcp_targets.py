"""Exercise installer receipts and IAM output without reading real AWS state."""

import json
from dataclasses import replace
from unittest.mock import Mock, call

import pytest
from botocore.exceptions import ClientError
from test_guided_adoption import TEMPLATE, TEMPLATE_PIN, UUID, installation
from test_guided_install import ACCOUNT, FLEET_ACCOUNT, PIN, REGION, disallow_session, target
from test_installation_inventory import write
from test_notification_targets import CORE, FLEET, FLEET_URL, URL, activated, registry

from opencdr_deploy import (
    fleet_installation,
    installation_commands,
    installation_inventory,
    installation_uninstall,
)
from opencdr_deploy import guided_install as guide
from opencdr_deploy import mcp_targets as mcp
from opencdr_deploy.fleet_api import FleetManagerError

IDENTITY = {"issuer": "issuer", "tenant": "test", "subject": "user"}
CORE_STACK = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/opencdr-core/{UUID}"
ADOPTED = {
    **CORE,
    "api_url": URL,
    "access": "operator",
    "prebuilt": {
        "stack_id": CORE_STACK,
        "plan_sha256": PIN,
        "template_sha256": TEMPLATE_PIN,
        "release_sha256": PIN,
    },
}


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr(guide.boto3, "Session", disallow_session)
    monkeypatch.setattr(guide, "open_session", disallow_session)
    monkeypatch.setattr(mcp.sso_access, "open_session", disallow_session)


def fleet_install(tmp_path):
    config = guide.validate_config(
        {"mode": "fleet", "fleet": target(FLEET_ACCOUNT, "fleet")}, tmp_path
    )
    plan, pin, stack = installation(tmp_path, config, "fleet")
    document = {
        "schema": fleet_installation.SCHEMA,
        "plan_sha256": pin,
        "fleet": {**guide.part_scope(config["fleet"]), "stack_id": stack, "api_url": FLEET_URL},
    }
    write(guide.companion(plan, "fleet", "installation.json"), document)
    return {"plan": str(plan), "plan_sha256": pin}, stack


def test_guided_fleet_needs_no_registry_and_never_exports_console_values(tmp_path):
    path = tmp_path / "deployments.json"
    summary, stack = fleet_install(tmp_path)
    write(guide.companion(summary["plan"], "fleet", "connection.json"), {"roleArn": "private"})
    before = {p: p.read_bytes() for p in tmp_path.iterdir()}
    (fleet,) = mcp.discover(path)
    assert fleet.stack_id == stack
    assert fleet.allowed_access == mcp.ACCESS
    assert mcp.discover(path, summary=summary) == [fleet]
    assert mcp.resolve(fleet) == fleet
    assert mcp.connection(fleet, "observer") == {
        "mode": "fleet",
        "auth_mode": "iam",
        "fleet": {
            "url": FLEET_URL,
            "aws_profile": "fleet",
            "access": "observer",
            "security_account_id": FLEET_ACCOUNT,
            "region": REGION,
            "stage": "fleet",
        },
    }
    assert "Fleet Manager" in fleet.label and FLEET_URL not in fleet.label
    assert before == {p: p.read_bytes() for p in tmp_path.iterdir()}
    with pytest.raises(FleetManagerError):
        mcp.discover(path, summary={**summary, "plan_sha256": "0" * 64})


@pytest.mark.parametrize("state", ["archived", "pending", "done", "tampered", "absent"])
def test_only_active_receipts(tmp_path, state):
    path = tmp_path / "deployments.json"
    fleet_install(tmp_path)
    (row,) = installation_inventory.inventory(path)
    if state == "archived":
        write(
            path,
            {
                "version": 1,
                "deployments": {},
                installation_commands.ARCHIVED: [installation_commands._key(row)],
            },
        )
    elif state in ("pending", "done"):
        marker = "submit.json" if state == "pending" else "done.json"
        write(installation_uninstall._file(path, row, marker), {})
    else:
        receipt = guide.companion(row.path, "fleet", "installation.json")
        if state == "tampered":
            receipt.write_bytes(receipt.read_bytes().replace(b"demo.", b"bad@demo."))
        else:
            receipt.unlink()
    assert mcp.discover(path) == []


def test_regional_core_is_limited_to_verified_active_home_region(tmp_path):
    path = registry(tmp_path, fleet={"saved": FLEET})
    activated(tmp_path, regional=True)
    parent = tmp_path / "review.json"
    item = {
        "account_id": ACCOUNT,
        "region": REGION,
        "deployment": "verified",
        "detection": "active",
    }
    summary = {
        "plan": str(parent),
        "plan_sha256": installation_inventory._read(parent)[1],
        "targets": [item],
    }
    assert len(mcp.discover(path)) == 2
    (core,) = mcp.discover(path, summary=summary)
    assert core.mode == "core" and core.stack_id == CORE_STACK and core.url == ""
    with pytest.raises(FleetManagerError, match="endpoint"):
        mcp.connection(core, "observer")
    for change in (
        {"account_id": FLEET_ACCOUNT},
        {"region": "eu-central-1"},
        {"detection": "unknown"},
        {"deployment": "unverified"},
    ):
        assert not mcp.discover(path, summary={**summary, "targets": [{**item, **change}]})


def core_reads(monkeypatch):
    sts = Mock(spec_set=["get_caller_identity"])
    sts.get_caller_identity.return_value = {"Account": ACCOUNT}
    cfn = Mock(spec_set=["describe_stacks", "get_template", "describe_stack_resource"])
    cfn.get_template.return_value = {"TemplateBody": json.dumps(TEMPLATE)}
    cfn.describe_stacks.return_value = {
        "Stacks": [
            {
                "StackName": "opencdr-core",
                "StackId": CORE_STACK,
                "StackStatus": "CREATE_COMPLETE",
                "Outputs": [
                    {"OutputKey": "CoreProduct", "OutputValue": "OpenCDR Core"},
                    {"OutputKey": "CoreAccountId", "OutputValue": ACCOUNT},
                    {"OutputKey": "CoreHomeRegion", "OutputValue": REGION},
                    {"OutputKey": "ServiceEndpoint", "OutputValue": URL},
                ],
            }
        ]
    }
    cfn.describe_stack_resource.return_value = {
        "StackResourceDetail": {
            "StackId": CORE_STACK,
            "LogicalResourceId": "ApiGatewayRestApi",
            "ResourceType": "AWS::ApiGateway::RestApi",
            "ResourceStatus": "CREATE_COMPLETE",
            "PhysicalResourceId": "example",
        }
    }
    session = Mock(spec_set=["client"])
    session.client.side_effect = lambda service, **_: {"cloudformation": cfn, "sts": sts}[service]
    opened = Mock(return_value=session)
    monkeypatch.setattr(guide, "open_session", opened)
    return opened, sts, cfn


def test_core_url_lookup_requires_explicit_resolve_only_reads_physical_stack(tmp_path, monkeypatch):
    activated(tmp_path)
    opened, sts, cfn = core_reads(monkeypatch)
    (core,) = mcp.discover(registry(tmp_path))
    opened.assert_not_called()
    resolved = mcp.resolve(core)
    opened.assert_called_once_with(profile_name="core", region_name=REGION)
    sts.get_caller_identity.assert_called_once_with()
    assert cfn.describe_stacks.call_args_list == [call(StackName=CORE_STACK)] * 2
    cfn.get_template.assert_called_once_with(StackName=CORE_STACK)
    cfn.describe_stack_resource.assert_called_once_with(
        StackName=CORE_STACK, LogicalResourceId="ApiGatewayRestApi"
    )
    assert mcp.connection(resolved, "triage") == {
        "mode": "core",
        "auth_mode": "iam",
        "url": URL,
        "aws_profile": "core",
        "access": "triage",
        "deployment": {"account_id": ACCOUNT, "home_region": REGION, "stage": "core"},
    }


@pytest.mark.parametrize("issue", ["account", "api", "stack", "outputs", "template", "expired"])
def test_unknown_or_unbound_stack_never_returns_url(tmp_path, monkeypatch, issue):
    activated(tmp_path)
    (core,) = mcp.discover(registry(tmp_path))
    _, sts, cfn = core_reads(monkeypatch)
    stack = cfn.describe_stacks.return_value["Stacks"][0]
    if issue == "account":
        sts.get_caller_identity.return_value["Account"] = FLEET_ACCOUNT
    elif issue == "api":
        cfn.describe_stack_resource.return_value["StackResourceDetail"]["PhysicalResourceId"] = "x"
    elif issue == "stack":
        stack["StackId"] = "different"
    elif issue == "outputs":
        stack["Outputs"].append({"OutputKey": "CoreApiUrl", "OutputValue": URL + "-other"})
    elif issue == "template":
        cfn.get_template.return_value = {"TemplateBody": "{}"}
    else:
        cfn.describe_stacks.side_effect = ClientError(
            {"Error": {"Code": "ExpiredToken", "Message": "private"}}, "DescribeStacks"
        )
    with pytest.raises(
        FleetManagerError, match="sign-in expired" if issue == "expired" else "manually"
    ) as error:
        mcp.resolve(core)
    assert "private" not in str(error.value)
    if issue == "account":
        cfn.describe_stacks.assert_not_called()


@pytest.mark.parametrize("service", ["core", "fleet"])
def test_saved_access_and_delegation_cannot_be_dropped_or_upgraded(tmp_path, service):
    saved = {
        **(ADOPTED if service == "core" else FLEET),
        "access": "operator",
        "identity": IDENTITY,
        "private_note": "never-copy",
    }
    path = registry(tmp_path, **{service: {"same": saved, "alias": saved}})
    (item,) = mcp.discover(path)
    assert item.allowed_access == ("observer", "triage", "operator")
    assert "delegated" in item.label and "issuer" not in item.label
    for role in item.allowed_access:
        value = mcp.connection(item, role)
        assert "never-copy" not in json.dumps(value)
        config = value.get("fleet", value)
        assert config["identity"] == IDENTITY and config["access"] == role
        assert config["aws_profile"] == saved["aws_profile"]
    for role in ("responder", "administrator", "integration", "", None):
        with pytest.raises(FleetManagerError):
            mcp.connection(item, role)


@pytest.mark.parametrize(
    "change",
    [
        {"access": "integration"},
        {"auth_mode": "legacy-api-key"},
        {"access": None},
        {"aws_profile": ""},
        {"identity": None},
        {"identity": {"issuer": "x"}},
        {"api_url": "not an endpoint"},
        {"prebuilt": {**ADOPTED["prebuilt"], "other": "bad"}},
    ],
)
def test_unsupported_named_core_is_skipped_without_affecting_other_installations(tmp_path, change):
    path = registry(tmp_path, core={"bad": {**ADOPTED, **change}}, fleet={"good": FLEET})
    (candidate,) = mcp.discover(path)
    assert candidate.mode == "fleet"


@pytest.mark.parametrize(
    "change",
    [
        {"access": "administrator"},
        {"identity": IDENTITY},
        {"identity": {"issuer": "broken"}},
        {"api_url": FLEET_URL.replace("demo", "other")},
    ],
)
def test_saved_alias_conflict_cannot_fall_back_to_guided_profile(tmp_path, change):
    summary, _ = fleet_install(tmp_path)
    saved = {**FLEET, "access": "observer", "aws_profile": "fleet"}
    path = registry(tmp_path, fleet={"first": saved, "second": {**saved, **change}})
    assert not mcp.discover(path)
    assert not mcp.discover(path, summary=summary)


def test_saved_observer_route_limits_same_guided_profile_after_install(tmp_path):
    summary, _ = fleet_install(tmp_path)
    saved = {**FLEET, "access": "observer", "aws_profile": "fleet", "identity": IDENTITY}
    path = registry(tmp_path, fleet={"existing": saved})
    (selected,) = mcp.discover(path, summary=summary)
    assert selected.allowed_access == ("observer",)
    assert mcp.connection(selected, "observer")["fleet"]["identity"] == IDENTITY


@pytest.mark.parametrize(
    "changes",
    [
        {"mode": "legacy"},
        {"mode": []},
        {"region": "us-east-2"},
        {"region": None},
        {"account": 111111111111},
        {"account": "1" * 11},
        {"stage": "wrong"},
        {"profile": ""},
        {"profile": "bad\ninjection"},
        {"profile": "ocdr-sso-invalid"},
        {"url": ""},
        {"url": URL + "?x=1"},
        {"url": URL + "#"},
        {"url": URL + "\n"},
        {"url": URL.replace("example", "@example")},
        {"url": URL.replace("https", "http")},
        {"url": URL.replace("amazonaws.com", "amazonaws.com:0")},
        {"url": {"bad": "format"}},
        {"identity": {"issuer": "bad"}},
        {"access": "bad"},
        {"stack_id": "just-a-name"},
    ],
)
def test_manual_and_persisted_fields_fail_closed(changes):
    item = mcp.Target("core", ACCOUNT, REGION, "core", URL, "profile")
    with pytest.raises(FleetManagerError):
        mcp.connection(replace(item, **changes), "observer")


def test_profiles_read_local_aws_config_without_resolving_credentials(monkeypatch, tmp_path):
    config = tmp_path / "config"
    config.write_text(
        "[profile account-sso]\nsso_session=demo\nsso_role_name=Role\n"
        "[profile script]\ncredential_process=will-not-be-run\n"
        "[profile ocdr-sso-unknown]\nregion=us-east-1\n"
    )
    credentials = tmp_path / "credentials"
    credentials.write_text("[default]\nregion=us-east-1\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(credentials))
    monkeypatch.setenv("BOTO_CONFIG", str(tmp_path / "no-boto"))
    assert mcp.profiles() == ["account-sso", "default", "script"]


def test_removal_blocks_an_alias_without_a_stack_id_even_under_another_profile(tmp_path):
    fleet_install(tmp_path)
    path = registry(tmp_path, fleet={"other-profile": FLEET})
    assert {t.profile for t in mcp.discover(path)} == {"fleet", "admin-fleet"}
    row = next(t for t in installation_inventory.inventory(path) if t.source == "guided")
    write(installation_uninstall._file(path, row, "submit.json"), {})
    assert not mcp.discover(path)


def test_registry_links_and_duplicate_keys_fail_closed_even_with_valid_guided_receipt(tmp_path):
    fleet_install(tmp_path)
    registry_path = registry(tmp_path)
    alias = tmp_path / "linked.json"
    alias.symlink_to(registry_path)
    with pytest.raises(FleetManagerError, match="registry"):
        mcp.discover(alias)
    registry_path.write_text('{"version": 1, "deployments": {}, "deployments": {}}')
    with pytest.raises(FleetManagerError, match="registry"):
        mcp.discover(registry_path)


def test_identity_center_alias_applies_only_to_its_bound_core_account():
    profile = f"ocdr-sso-{ACCOUNT}-{'a' * 32}-{b'CoreRead'.hex()}"
    item = mcp.Target("core", ACCOUNT, REGION, "core", URL, profile)
    assert mcp.connection(item, "observer")["aws_profile"] == profile
    assert "CoreRead" in item.label and profile not in item.label
    with pytest.raises(FleetManagerError, match="SSO"):
        replace(item, mode="fleet").validate()
    with pytest.raises(FleetManagerError, match="SSO"):
        replace(item, account=FLEET_ACCOUNT).validate()

import json
from argparse import Namespace
from unittest.mock import Mock

import pytest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from opencdr_deploy import guided_fleet_reuse as reuse
from opencdr_deploy import guided_install as guide
from opencdr_deploy import guided_registration as registration
from opencdr_deploy.fleet_api import FleetManagerError

FLEET_ACCOUNT = "111111111111"
CORE_ACCOUNT = "222222222222"
FLEET_REGION = "us-east-1"
CORE_REGION = "us-west-2"
FLEET_URL = "https://abcdefghij.execute-api.us-east-1.amazonaws.com/pilot"
FLEET_STACK = (
    "arn:aws:cloudformation:us-east-1:111111111111:stack/opencdr-fleet-manager-pilot/fleet-123"
)
CORE_STACK = "arn:aws:cloudformation:us-west-2:222222222222:stack/opencdr-pilot/member-123"
PRINCIPAL = "AROAABCDEFGHIJKLMNOPQ"
PIN = "a" * 64


class Response:
    def __init__(self, code, value):
        self.code = code
        self.value = value

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, _limit):
        return json.dumps(self.value).encode()


@pytest.fixture
def fleet(monkeypatch):
    services = {name: Mock(name=name) for name in ("sts", "cloudformation", "iam")}
    session = Mock()
    session.client.side_effect = lambda name, **_: services[name]
    session.get_credentials.return_value = Credentials("AKIATESTONLY", "fixture-only")
    monkeypatch.setattr(reuse.boto3, "Session", Mock(return_value=session))
    services["sts"].get_caller_identity.return_value = {
        "Account": FLEET_ACCOUNT,
        "Arn": f"arn:aws:sts::{FLEET_ACCOUNT}:assumed-role/FleetAdministrator/first-session",
        "UserId": PRINCIPAL + ":first-session",
    }
    names = {logical: logical + "Physical" for logical in reuse.LOGICAL_ROLE.values()}
    arns = {name: f"arn:aws:iam::{FLEET_ACCOUNT}:role/{name}" for name in names.values()}
    identities = {
        name: {"Arn": arns[name], "RoleId": f"AROA{'A' * 14}{i}"} for i, name in enumerate(arns)
    }
    outputs = {"FleetManagerApiUrl": FLEET_URL}
    outputs.update({field: arns[names[logical]] for field, logical in reuse.LOGICAL_ROLE.items()})
    cfn = services["cloudformation"]
    cfn.describe_stacks.return_value = {
        "Stacks": [
            {
                "StackId": FLEET_STACK,
                "StackName": "opencdr-fleet-manager-pilot",
                "StackStatus": "UPDATE_COMPLETE",
                "Outputs": [{"OutputKey": key, "OutputValue": val} for key, val in outputs.items()],
            }
        ]
    }
    cfn.describe_stack_resource.side_effect = lambda StackName, LogicalResourceId: {
        "StackResourceDetail": {
            "StackId": StackName,
            "LogicalResourceId": LogicalResourceId,
            "PhysicalResourceId": names.get(LogicalResourceId, "abcdefghij"),
            "ResourceType": (
                "AWS::ApiGateway::RestApi"
                if LogicalResourceId == "ApiGatewayRestApi"
                else "AWS::IAM::Role"
            ),
        }
    }
    services["iam"].get_role.side_effect = lambda RoleName: {"Role": identities[RoleName]}
    calls = []

    def transport(request, **_):
        assert request.get_method() == "GET"
        assert request.get_header("Authorization").startswith("AWS4-HMAC-SHA256")
        assert request.full_url.startswith(FLEET_URL + "/management/administrator/v1/")
        calls.append(request.full_url)
        if request.full_url.endswith("/status"):
            return Response(
                200,
                {
                    "product": "OpenCDR Fleet Manager",
                    "fleet_contract_version": "1.1.0",
                    "deployment": {
                        "account_id": FLEET_ACCOUNT,
                        "home_region": FLEET_REGION,
                        "stage": "pilot",
                    },
                },
            )
        return Response(200, {"items": []})

    monkeypatch.setattr("opencdr_deploy.fleet_api.open_request", transport)
    source = {
        "api_url": FLEET_URL,
        "security_account_id": FLEET_ACCOUNT,
        "region": FLEET_REGION,
        "stage": "pilot",
    }
    return source, services, identities, calls


def core_config(tmp_path, pin):
    return guide.validate_config(
        {
            "mode": "standalone",
            "core": {
                "profile": "core",
                "account_id": CORE_ACCOUNT,
                "region": CORE_REGION,
                "stage": "pilot",
                "release_directory": str(tmp_path),
                "release_sha256": PIN,
                "artifact_bucket": "core-1234-verified",
                "principal_arns": [],
            },
            "fleet": pin,
        },
        tmp_path,
    )


def test_reuse_pins_actual_stack_endpoint_roles_and_stable_principal(fleet):
    source, services, identities, calls = fleet
    initial = guide.reuse_fleet_target(source, "fleet-admin")
    assert initial["source"] == "existing"
    assert initial["stack_id"] == FLEET_STACK
    assert initial["api_url"] == FLEET_URL
    assert initial["principal_id"] == PRINCIPAL
    assert set(initial["read_roles"]) == set(guide.FLEET_READ_ROLES)
    assert set(initial["role_ids"].values()) == {v["RoleId"] for v in identities.values()}

    identity = services["sts"].get_caller_identity.return_value
    identity["Arn"] = identity["Arn"].replace("first-session", "renewed")
    identity["UserId"] = PRINCIPAL + ":renewed"
    assert reuse.verify(initial)[1]["StackId"] == FLEET_STACK
    assert len(calls) == 4

    some_role = next(iter(identities))
    identities[some_role]["RoleId"] = "AROA" + "2" * 14
    with pytest.raises(FleetManagerError, match="read roles changed"):
        reuse.verify(initial)
    assert len(calls) == 4
    identities[some_role]["RoleId"] = "AROA" + "A" * 14 + "0"
    services["cloudformation"].describe_stacks.reset_mock()
    identity["UserId"] = "AROA" + "X" * 14 + ":renewed"
    with pytest.raises(FleetManagerError, match="AWS principal.*changed"):
        reuse.verify(initial)
    services["cloudformation"].describe_stacks.assert_not_called()


def test_reuse_rejects_endpoint_from_another_stack(fleet):
    source, _, _, calls = fleet
    with pytest.raises(FleetManagerError, match="endpoint differs"):
        guide.reuse_fleet_target(
            {**source, "api_url": FLEET_URL.replace("abcdefghij", "wrongapi")}, "fleet-admin"
        )
    assert calls == []


def test_reuse_reports_the_exact_denied_permission(fleet):
    source, services, _, calls = fleet
    services["iam"].get_role.side_effect = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": "fixture explicit deny in a service control policy",
            }
        },
        "GetRole",
    )
    with pytest.raises(FleetManagerError, match="iam:GetRole.*service control policy denial"):
        guide.reuse_fleet_target(source, "fleet-admin")
    assert calls == []


def test_plan_reuse_needs_no_fleet_release_and_never_prepares_fleet(tmp_path, monkeypatch, fleet):
    source, _, _, _ = fleet
    config = core_config(tmp_path, guide.reuse_fleet_target(source, "fleet-admin"))

    def artifact(directory, sha):
        assert str(directory) == str(tmp_path) and sha == PIN
        return {"product": "opencdr", "version": "2.0.0"}, {"Parameters": {}, "Resources": {}}

    monkeypatch.setattr(guide.artifacts, "load_release", artifact)
    output = tmp_path / "plan.json"
    created = guide.plan(config, output)
    assert not created["cloud_writes"]
    assert set(guide.read_json(output)["releases"]) == {"core"}
    args = Namespace(plan=output, plan_sha256=created["plan_sha256"], part="fleet", output=None)
    assert guide.read_plan(output, args.plan_sha256) == config
    assert guide.status(args, config)["parts"]["fleet"]["state"] == "reused-verified"
    with pytest.raises(FleetManagerError, match="reuses Fleet Manager"):
        guide.prepare(args, config)
    with pytest.raises(FleetManagerError, match="no new deployment review"):
        guide.apply(Namespace(**vars(args), review_sha256=PIN), config)


def test_standalone_core_preparation_pins_only_verified_fleet_read_roles(
    tmp_path, monkeypatch, fleet
):
    source, _, _, _ = fleet
    binding = guide.reuse_fleet_target(source, "fleet-admin")
    config = core_config(tmp_path, binding)
    monkeypatch.setattr(guide, "fleet_verified", lambda *_: binding["read_roles"])
    monkeypatch.setattr(guide, "own_session", lambda _: None)
    monkeypatch.setattr(guide, "aws_client", lambda *_: None)
    monkeypatch.setattr(guide, "described_stack", lambda *_: None)
    monkeypatch.setattr(guide, "verify_change", lambda *_: (CORE_STACK, []))
    monkeypatch.setattr(
        guide.artifacts,
        "load_release",
        lambda *_: ({"product": "opencdr"}, {"Parameters": {}, "Resources": {}}),
    )
    prepare = Mock(return_value={"change_set_arn": "fixture", "deployment_template_sha256": PIN})
    execute = Mock()
    monkeypatch.setattr(guide.artifacts, "prepare_change", prepare)
    monkeypatch.setattr(guide.artifacts, "execute_change", execute)
    args = Namespace(plan=tmp_path / "plan.json", plan_sha256=PIN, part="core")
    prepared = guide.prepare(args, config)
    assert prepare.call_args.args[0].principal_arn == sorted(binding["read_roles"].values())
    assert guide.read_json(prepared["review"])["fleet_core_read_roles"] == binding["read_roles"]
    monkeypatch.setattr(guide, "fleet_verified", lambda *_: {"changed": "role"})
    with pytest.raises(FleetManagerError, match="roles changed"):
        guide.apply(Namespace(**vars(args), review_sha256=prepared["review_sha256"]), config)
    execute.assert_not_called()


def test_standalone_registration_verifies_native_core_and_sends_once(tmp_path, monkeypatch, fleet):
    source, _, _, _ = fleet
    config = core_config(tmp_path, guide.reuse_fleet_target(source, "fleet-admin"))
    template = {"Resources": {}}
    observed = {"StackId": CORE_STACK, "StackStatus": "CREATE_COMPLETE"}
    monkeypatch.setattr(
        registration,
        "read_review",
        lambda *_: {
            "stack_id": CORE_STACK,
            "template_sha256": guide.deployment_template.digest(template),
        },
    )
    monkeypatch.setattr(registration, "own_session", lambda _: None)
    monkeypatch.setattr(registration, "aws_client", lambda *_: None)
    monkeypatch.setattr(registration, "described_stack", lambda *_: observed)
    monkeypatch.setattr(registration, "template_body", lambda *_, **__: template)
    monkeypatch.setattr(
        registration,
        "core_endpoint",
        lambda *_: "https://member1234.execute-api.us-west-2.amazonaws.com/pilot",
    )
    core = Mock()
    core.request.return_value = (
        200,
        {
            "deployment": {
                "account_id": CORE_ACCOUNT,
                "home_region": CORE_REGION,
                "stage": "pilot",
            },
            "schema_version": "1.2.0",
            "items": [],
        },
    )
    monkeypatch.setattr(registration, "CoreAPI", Mock(return_value=core))
    remote = {}
    writes = []
    api = Mock()
    api.agents.return_value = {"items": []}

    def request(verb, _, body=None):
        if verb == "POST":
            remote.update(body)
            writes.append(body)
            return 201, {}
        if remote:
            return 200, {"agent": {**remote, "rev": 1}}
        return 404, {"code": "agent_not_found"}

    api.request.side_effect = request
    monkeypatch.setattr(registration, "fleet_api", lambda *_: api)
    review = tmp_path / "register.json"
    args = Namespace(
        plan=tmp_path / "plan.json",
        plan_sha256=PIN,
        output=review,
        target_account_id=None,
        profile=None,
        stackset_receipt=None,
        stackset_receipt_sha256=None,
    )
    draft = registration.plan(args, config)
    resume = Namespace(
        plan=args.plan,
        plan_sha256=PIN,
        registration_review=review,
        registration_sha256=draft["registration_sha256"],
    )
    assert registration.apply(resume, config)["state"] == "registered"
    assert registration.status(resume, config)["state"] == "registered"
    assert guide.read_json(review)["stackset_receipt"] is None
    with pytest.raises(FleetManagerError, match="already exists"):
        registration.apply(resume, config)
    assert len(writes) == 1 and writes[0]["allow_writes"] is False

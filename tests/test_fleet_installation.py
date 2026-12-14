import json
from argparse import Namespace
from unittest.mock import Mock

import pytest
from test_guided_install import FLEET_ACCOUNT, PIN, REGION, target
from test_guided_install import pinned_release as pinned_release_fixture

from opencdr_deploy import deployment_template, fleet_installation
from opencdr_deploy import guided_install as guide
from opencdr_deploy.fleet_api import FleetManagerError

pinned_release = pinned_release_fixture

STAGE = "fleet"
API_ID = "fleetapi12"
URL = f"https://{API_ID}.execute-api.{REGION}.amazonaws.com/{STAGE}"
STACK_ID = (
    f"arn:aws:cloudformation:{REGION}:{FLEET_ACCOUNT}:"
    f"stack/opencdr-fleet-manager-{STAGE}/original-fleet"
)
EXTERNAL_ID = "opencdr-v1-" + "a" * 64
SECRET_ARN = f"arn:aws:secretsmanager:{REGION}:{FLEET_ACCOUNT}:secret:fixture"
BOOTSTRAP = {
    "bootstrap_role_arn": "arn:aws:iam::999999999999:role/control-plane",
    "external_id": EXTERNAL_ID,
}
BUNDLE = {
    "version": 1,
    "endpoint": URL,
    "accountId": FLEET_ACCOUNT,
    "region": REGION,
    "stage": STAGE,
    "roleArn": f"arn:aws:iam::{FLEET_ACCOUNT}:role/observer",
    "externalId": EXTERNAL_ID,
}


@pytest.fixture
def installed(tmp_path, monkeypatch, pinned_release):
    def make(*, hosted=False):
        fleet = target(FLEET_ACCOUNT, STAGE)
        if hosted:
            path = guide.private_write(tmp_path / "bootstrap.json", BOOTSTRAP)
            fleet.update(
                platform_connection_file=str(path),
                platform_connection_sha256=guide.artifacts.sha256(path.read_bytes()),
            )
        config = guide.validate_config({"mode": "fleet", "fleet": fleet}, tmp_path)
        path = tmp_path / "fleet-plan.json"
        ref = guide.plan(config, path)
        args = Namespace(plan=path, plan_sha256=ref["plan_sha256"])
        _, template = guide.artifacts.load_release(config["fleet"]["release_directory"], PIN)
        guide.private_write(
            guide.companion(args.plan, "fleet", "review.json"),
            {
                "schema": guide.REVIEW_SCHEMA,
                "plan_sha256": args.plan_sha256,
                "part": "fleet",
                "target": guide.part_scope(config["fleet"]),
                "release_sha256": PIN,
                "kind": "changeset",
                "stack_id": STACK_ID,
                "change_set_name": guide.review_name(args.plan_sha256, "fleet"),
                "template_sha256": deployment_template.digest(template),
            },
        )

        stack = {
            "StackId": STACK_ID,
            "StackStatus": "CREATE_COMPLETE",
            "Outputs": [{"OutputKey": "FleetManagerApiUrl", "OutputValue": URL + "/"}],
        }
        if hosted:
            stack["Outputs"].append(
                {"OutputKey": "PlatformConnectionSecretArn", "OutputValue": SECRET_ARN}
            )
        cfn = Mock()
        cfn.describe_stacks.return_value = {"Stacks": [stack]}
        cfn.get_template.return_value = {"TemplateBody": template}
        resources = {
            "ApiGatewayRestApi": ("AWS::ApiGateway::RestApi", API_ID),
            "PlatformConnectionInvokeRole": ("AWS::IAM::Role", "observer"),
            "PlatformConnectionSecret": ("AWS::SecretsManager::Secret", SECRET_ARN),
        }

        def describe_resource(StackName, LogicalResourceId):
            assert StackName == STACK_ID
            kind, ident = resources[LogicalResourceId]
            return {
                "StackResourceDetail": {
                    "StackId": StackName,
                    "LogicalResourceId": LogicalResourceId,
                    "ResourceType": kind,
                    "PhysicalResourceId": ident,
                }
            }

        cfn.describe_stack_resource.side_effect = describe_resource
        secrets = Mock()
        secrets.get_secret_value.return_value = {
            "ARN": SECRET_ARN,
            "SecretString": json.dumps(BUNDLE),
        }
        session = Mock()
        session.client.return_value = cfn
        cfn.list_stack_sets.return_value = {"Summaries": []}
        cfn.describe_organizations_access.return_value = {"Status": "ENABLED"}
        monkeypatch.setattr(guide, "own_session", Mock(return_value=session))
        services = {"cloudformation": cfn, "secretsmanager": secrets}
        monkeypatch.setattr(guide, "aws_client", lambda _, name: services[name])
        return args, config, cfn, stack, secrets

    return make


def test_local_handoff_verifies_stack_and_exports_without_bootstrap(installed, monkeypatch):
    args, config, cfn, _, secrets = installed()
    observe = Mock()
    monkeypatch.setattr(fleet_installation.guided_fleet_reuse, "observe", observe)

    out = fleet_installation.local_path(args)
    assert fleet_installation.export_local(args, config) == str(out)
    original = out.read_bytes()
    stamp = out.stat().st_mtime_ns
    assert fleet_installation.export_local(args, config) == str(out)
    assert out.read_bytes() == original and out.stat().st_mtime_ns == stamp
    assert out.stat().st_mode & 0o777 == 0o600
    assert json.loads(original) == {
        "schema": "opencdr.fleet-installation/v1",
        "plan_sha256": args.plan_sha256,
        "fleet": {
            **guide.part_scope(config["fleet"]),
            "stack_id": STACK_ID,
            "api_url": URL,
        },
    }
    cfn.describe_stacks.assert_called_with(StackName=STACK_ID)
    cfn.describe_stack_resource.assert_called_with(
        StackName=STACK_ID, LogicalResourceId="ApiGatewayRestApi"
    )
    observe.assert_not_called()
    with pytest.raises(FleetManagerError, match="workspace bootstrap"):
        fleet_installation.export_hosted(args, config)
    secrets.get_secret_value.assert_not_called()


def test_local_handoff_rejects_changed_physical_stack_or_endpoint(installed):
    args, config, _, stack, _ = installed()
    stack["StackId"] = STACK_ID.replace("original-fleet", "other-fleet")
    with pytest.raises(FleetManagerError, match="original installation stack"):
        fleet_installation.export_local(args, config)
    stack["StackId"] = STACK_ID
    stack["Outputs"][0]["OutputValue"] = URL.replace(API_ID, "otherapi12")
    with pytest.raises(FleetManagerError, match="outside the original AWS stack"):
        fleet_installation.export_local(args, config)
    assert not fleet_installation.local_path(args).exists()


def test_hosted_handoff_uses_native_bundle_and_reconciles_exact_output(installed, capsys):
    args, config, _, _, secrets = installed(hosted=True)
    out = guide.companion(args.plan, "fleet", "connection.json")
    assert fleet_installation.export_hosted(args, config) == str(out)
    assert guide.read_json(out, private=True) == BUNDLE
    assert out.stat().st_mode & 0o777 == 0o600
    stamp = out.stat().st_mtime_ns
    assert fleet_installation.export_hosted(args, config) == str(out)
    assert out.stat().st_mtime_ns == stamp
    assert secrets.get_secret_value.call_count == 2
    assert EXTERNAL_ID not in capsys.readouterr().out

    out.write_text(json.dumps({**BUNDLE, "externalId": "tampered"}))
    with pytest.raises(FleetManagerError, match="differs from the verified configuration"):
        fleet_installation.export_hosted(args, config)
    assert guide.read_json(out, private=True)["externalId"] == "tampered"


@pytest.mark.parametrize("profile", [None, "fleet-registration-admin"])
def test_continue_core_binds_fleet_by_physical_stack(installed, monkeypatch, profile):
    args, config, _, _, _ = installed()
    fleet_installation.export_local(args, config)
    scope = guide.part_scope(config["fleet"])
    scope["profile"] = profile or scope["profile"]
    binding = {**scope, "source": "existing", "stack_id": STACK_ID, "api_url": URL}
    observe = Mock(return_value=(binding, None, None, None))
    monkeypatch.setattr(fleet_installation.guided_fleet_reuse, "observe", observe)
    original_profile = Mock(side_effect=AssertionError("Only the selected profile should be read"))
    monkeypatch.setattr(guide, "own_session", original_profile)

    assert fleet_installation.reuse(args, config, profile=profile) == binding
    observe.assert_called_once_with(scope, URL, expected_stack_id=STACK_ID)
    original_profile.assert_not_called()


@pytest.mark.parametrize("field", ["plan_sha256", "stack_id"])
def test_tampered_handoff_cannot_select_fleet(installed, monkeypatch, field):
    args, config, _, _, _ = installed()
    fleet_installation.export_local(args, config)
    out = fleet_installation.local_path(args)
    tampered = guide.read_json(out, private=True)
    (tampered if field == "plan_sha256" else tampered["fleet"])[field] = "different"
    out.write_text(json.dumps(tampered))
    observe = Mock()
    monkeypatch.setattr(fleet_installation.guided_fleet_reuse, "observe", observe)

    with pytest.raises(FleetManagerError, match="differs from the Fleet installation plan"):
        fleet_installation.reuse(args, config)
    observe.assert_not_called()


def test_live_status_from_menu_checks_original_fleet_each_time(installed, monkeypatch, capsys):
    from botocore.credentials import Credentials
    from test_guided_fleet_reuse import Response

    from opencdr_deploy import guided_wizard

    args, config, cfn, _, secrets = installed(hosted=True)
    session = guide.own_session(config["fleet"])
    session.get_credentials.return_value = Credentials("AKIATESTONLY", "fixture-only")
    responses = iter([200, 403, 200])

    def get(request, **_):
        assert request.get_method() == "GET"
        assert request.full_url == URL + "/management/observer/v1/status"
        assert request.get_header("Authorization").startswith("AWS4-HMAC-SHA256")
        return Response(
            next(responses),
            {
                "product": "OpenCDR Fleet Manager",
                "version": "0.2.0",
                "fleet_contract_version": "1.0.0",
                "deployment": {"account_id": FLEET_ACCOUNT, "home_region": REGION, "stage": STAGE},
                "ignored": EXTERNAL_ID,
            },
        )

    monkeypatch.setattr("opencdr_deploy.fleet_api.open_request", get)
    checks = iter(["Check Fleet Manager status"] * 3 + ["Finish for now"])
    monkeypatch.setenv("OCDR_SIMPLE_TERMINAL", "1")
    monkeypatch.setattr("builtins.input", lambda _: next(checks))
    result = {"plan": str(args.plan), "plan_sha256": args.plan_sha256, "deployment_verified": True}
    original = dict(result)
    assert guided_wizard.offer_core(args.plan.parent / "registry.json", result) == original
    assert next(checks, None) is None and next(responses, None) is None
    assert cfn.describe_stacks.call_count == 3
    assert all(
        call.kwargs == {"StackName": STACK_ID} for call in cfn.describe_stacks.call_args_list
    )
    output = " ".join(capsys.readouterr().out.split())
    assert output.count("Fleet Manager is installed and responding") == 2
    assert output.count("CREATE_COMPLETE") == 3 and "version 0.2.0" in output
    assert "The Fleet API check was inconclusive" in output and "execute-api:Invoke" in output
    assert FLEET_ACCOUNT in output and REGION in output and STAGE in output
    assert config["fleet"]["profile"] in output and EXTERNAL_ID not in output
    assert not fleet_installation.local_path(args).exists()
    secrets.get_secret_value.assert_not_called()
    cfn.create_change_set.assert_not_called()
    cfn.execute_change_set.assert_not_called()
    cfn.list_stack_sets.assert_not_called()


@pytest.mark.parametrize("fault", ["replaced", "rollback", "template", "endpoint", "identity"])
def test_status_never_confirms_an_unverified_fleet(installed, fault, monkeypatch, capsys):
    from opencdr_deploy import fleet_wizard

    args, _, cfn, stack, secrets = installed()
    request = Mock(
        return_value=(
            200,
            {
                "product": "OpenCDR Fleet Manager",
                "fleet_contract_version": "1.0.0",
                "deployment": {
                    "account_id": FLEET_ACCOUNT,
                    "home_region": REGION,
                    "stage": "other",
                },
            },
        )
    )
    monkeypatch.setattr("opencdr_deploy.fleet_api.FleetAPI.request", request)
    if fault == "replaced":
        stack["StackId"] = STACK_ID + "-new"
    elif fault == "rollback":
        stack["StackStatus"] = "ROLLBACK_COMPLETE"
    elif fault == "template":
        cfn.get_template.return_value["TemplateBody"]["Description"] = "changed"
    elif fault == "endpoint":
        stack["Outputs"][0]["OutputValue"] = URL.replace(API_ID, "otherapi12")

    fleet_wizard.check_status({"plan": str(args.plan), "plan_sha256": args.plan_sha256})
    output = " ".join(capsys.readouterr().out.split())
    assert "installed and responding" not in output
    if fault == "identity":
        request.assert_called_once_with("GET", "/v1/status")
        assert "Fleet identity or contract" in output and "Fleet is deployed" in output
    else:
        request.assert_not_called()
        assert "installation could not be verified" in output
        if fault == "rollback":
            assert "ROLLBACK_COMPLETE" in output
    secrets.get_secret_value.assert_not_called()


@pytest.mark.parametrize("changed", [False, True])
def test_saved_connection_can_be_shown_again_only_after_verification(
    installed, monkeypatch, capsys, changed
):
    from opencdr_deploy import guided_wizard

    args, config, _, stack, _ = installed(hosted=True)
    path = fleet_installation.export_hosted(args, config)
    if changed:
        stack["StackId"] = STACK_ID + "-replaced"
    answers = ["View Control Plane connection JSON"]
    if not changed:
        answers.append("Show private JSON to copy now")
    answers.append("Finish for now")
    monkeypatch.setattr(guided_wizard.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(guided_wizard.sys.stdout, "isatty", lambda: True)
    monkeypatch.setenv("OCDR_SIMPLE_TERMINAL", "1")
    monkeypatch.setattr("builtins.input", lambda _: answers.pop(0))
    result = {
        "plan": str(args.plan),
        "plan_sha256": args.plan_sha256,
        "deployment_verified": True,
        "connection": path,
    }
    guided_wizard.offer_core(args.plan.parent / "registry.json", result)
    output = capsys.readouterr().out
    assert not answers
    assert ("JSON could not be verified" in output) is changed
    assert output.count(EXTERNAL_ID) == (0 if changed else 1)
    assert "opencdr.fleet-installation/v1" not in output
    assert EXTERNAL_ID not in json.dumps(result)

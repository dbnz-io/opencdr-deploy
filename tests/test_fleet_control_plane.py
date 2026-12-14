import json
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import urlsplit

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from test_fleet_installation import BOOTSTRAP, BUNDLE, EXTERNAL_ID, SECRET_ARN, STACK_ID, STAGE
from test_fleet_installation import installed as installed_fixture
from test_fleet_installation import pinned_release as pinned_release_fixture
from test_guided_install import FLEET_ACCOUNT, REGION

from opencdr_deploy import core_console_observer, deployment_template, fleet_installation
from opencdr_deploy import fleet_control_plane as link
from opencdr_deploy import guided_install as guide
from opencdr_deploy import guided_wizard as wizard
from opencdr_deploy.fleet_api import FleetManagerError

installed = installed_fixture
pinned_release = pinned_release_fixture


def native_template():
    prefix = (
        "arn:${AWS::Partition}:execute-api:${AWS::Region}:${AWS::AccountId}:"
        "${ApiGatewayRestApi}/${Stage}/GET/management/observer/v1/"
    )

    def route(name):
        return {"Fn::Sub": [prefix + name, {"Stage": {"Ref": "Stage"}}]}

    native_secret = {
        "version": 1,
        "endpoint": (
            "https://${ApiGatewayRestApi}.execute-api.${AWS::Region}.${AWS::URLSuffix}/${Stage}"
        ),
        "accountId": "${AWS::AccountId}",
        "region": "${AWS::Region}",
        "stage": "${Stage}",
        "roleArn": "${PlatformConnectionInvokeRole.Arn}",
        "externalId": "${PlatformExternalId}",
    }
    return {
        "Parameters": {
            "Stage": {"Type": "String"},
            "ArtifactBucket": {"Type": "String"},
            "PlatformBootstrapRoleArn": {"Type": "String", "Default": ""},
            "PlatformExternalId": {"Type": "String", "Default": "", "NoEcho": True},
            "StackSetEvidenceObject": {"Type": "String", "Default": ""},
        },
        "Conditions": {
            "PlatformConnectionEnabled": {
                "Fn::And": [
                    {"Fn::Not": [{"Fn::Equals": [{"Ref": "PlatformBootstrapRoleArn"}, ""]}]},
                    {"Fn::Not": [{"Fn::Equals": [{"Ref": "PlatformExternalId"}, ""]}]},
                ]
            },
            "StackSetEvidenceEnabled": {
                "Fn::Not": [{"Fn::Equals": [{"Ref": "StackSetEvidenceObject"}, ""]}]
            },
        },
        "Resources": {
            "ApiGatewayRestApi": {"Type": "AWS::ApiGateway::RestApi"},
            "PlatformConnectionInvokeRole": {
                "Type": "AWS::IAM::Role",
                "Condition": "PlatformConnectionEnabled",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"AWS": {"Ref": "PlatformBootstrapRoleArn"}},
                                "Action": "sts:AssumeRole",
                                "Condition": {
                                    "StringEquals": {
                                        "sts:ExternalId": {"Ref": "PlatformExternalId"}
                                    }
                                },
                            }
                        ],
                    },
                    "Policies": [
                        {
                            "PolicyName": "ReadOpenCDRFleetInventory",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": "execute-api:Invoke",
                                        "Resource": [
                                            route("status"),
                                            route("agents"),
                                            route("detections"),
                                            route("detections/detail"),
                                            {
                                                "Fn::If": [
                                                    "StackSetEvidenceEnabled",
                                                    route("deployments/stackset"),
                                                    {"Ref": "AWS::NoValue"},
                                                ]
                                            },
                                        ],
                                    }
                                ],
                            },
                        }
                    ],
                },
            },
            "PlatformConnectionSecret": {
                "Type": "AWS::SecretsManager::Secret",
                "Condition": "PlatformConnectionEnabled",
                "DeletionPolicy": "Delete",
                "UpdateReplacePolicy": "Delete",
                "Properties": {
                    "Description": (
                        "OpenCDR hosted platform connection bundle for this Fleet deployment."
                    ),
                    "SecretString": {
                        "Fn::Sub": [
                            json.dumps(native_secret, separators=(",", ":")),
                            {"Stage": {"Ref": "Stage"}},
                        ]
                    },
                },
            },
        },
        "Outputs": {
            "PlatformConnectionSecretArn": {
                "Condition": "PlatformConnectionEnabled",
                "Value": {"Ref": "PlatformConnectionSecret"},
            }
        },
    }


def bootstrap_file(tmp_path, data=BOOTSTRAP, name="workspace.json"):
    path = guide.private_write(tmp_path / name, data)
    return {
        "platform_connection_file": str(path),
        "platform_connection_sha256": guide.artifacts.sha256(path.read_bytes()),
    }


def aws_error(code, operation):
    return ClientError({"Error": {"Code": code, "Message": "fixture error"}}, operation)


@pytest.fixture
def setup(installed, tmp_path, monkeypatch):
    args, config, cfn, stack, secrets = installed()
    stack.update(
        StackName=f"opencdr-fleet-manager-{STAGE}",
        CreationTime="2026-12-14T00:00Z",
        Parameters=[
            {"ParameterKey": "Stage", "ParameterValue": STAGE},
            {"ParameterKey": "ArtifactBucket", "ParameterValue": "original-artifacts"},
            {"ParameterKey": "PlatformBootstrapRoleArn", "ParameterValue": ""},
            {"ParameterKey": "PlatformExternalId", "ParameterValue": "****"},
            {"ParameterKey": "StackSetEvidenceObject", "ParameterValue": ""},
        ],
    )
    template = native_template()
    original_review = guide.companion(args.plan, "fleet", "review.json")
    review = guide.read_json(original_review, private=True)
    review["template_sha256"] = deployment_template.digest(template)
    original_review.write_bytes(guide.encode(review))
    cfn.get_template.return_value = {"TemplateBody": template}
    iam = Mock()
    iam.get_role.return_value = {
        "Role": {
            "Arn": BUNDLE["roleArn"],
            "AssumeRolePolicyDocument": core_console_observer._trust(
                BOOTSTRAP["bootstrap_role_arn"], EXTERNAL_ID
            ),
        }
    }
    iam.list_role_policies.return_value = {"PolicyNames": [link.POLICY]}
    iam.list_attached_role_policies.return_value = {"AttachedPolicies": []}
    api = urlsplit(BUNDLE["endpoint"]).hostname.split(".", 1)[0]
    prefix = (
        f"arn:aws:execute-api:{REGION}:{FLEET_ACCOUNT}:{api}/{STAGE}/GET/management/observer/v1/"
    )
    iam.get_role_policy.return_value = {
        "RoleName": BUNDLE["roleArn"].rsplit("/", 1)[-1],
        "PolicyName": link.POLICY,
        "PolicyDocument": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "execute-api:Invoke",
                    "Resource": [prefix + route for route in link.ROUTES],
                }
            ],
        },
    }
    services = {"cloudformation": cfn, "iam": iam, "secretsmanager": secrets}
    monkeypatch.setattr(link, "aws_client", lambda _, service: services[service])
    monkeypatch.setattr(guide, "aws_client", lambda _, service: services[service])
    monkeypatch.setattr(link, "require_unlocked", lambda *_: None)
    change = {}

    def create(**kwargs):
        name = kwargs["ChangeSetName"]
        arn = f"arn:aws:cloudformation:{REGION}:{FLEET_ACCOUNT}:changeSet/{name}/review-id"
        parameters = deepcopy(kwargs["Parameters"])
        for item in parameters:
            if item["ParameterKey"] == "PlatformExternalId":
                item["ParameterValue"] = "****"
        change.update(
            ChangeSetName=name,
            ChangeSetId=arn,
            StackId=STACK_ID,
            Status="CREATE_PENDING",
            ExecutionStatus="UNAVAILABLE",
            Parameters=parameters,
            Changes=[
                {"Type": "Resource", "ResourceChange": deepcopy(item)} for item in link.ADDITIONS
            ],
        )
        return {"Id": arn, "StackId": STACK_ID}

    def describe(ChangeSetName, StackName=STACK_ID, NextToken=None):
        assert StackName == STACK_ID
        if not change or ChangeSetName not in (change["ChangeSetId"], change["ChangeSetName"]):
            raise aws_error("ChangeSetNotFound", "DescribeChangeSet")
        if NextToken:
            assert NextToken == "second-page"
            return {"Changes": change["Changes"][1:]}
        return {**change, "Changes": change["Changes"][:1], "NextToken": "second-page"}

    def execute(**_):
        stack["StackStatus"] = "UPDATE_IN_PROGRESS"
        change["ExecutionStatus"] = "EXECUTE_IN_PROGRESS"

    cfn.create_change_set.side_effect = create
    cfn.describe_change_set.side_effect = describe
    cfn.execute_change_set.side_effect = execute

    def ready():
        change.update(Status="CREATE_COMPLETE", ExecutionStatus="AVAILABLE")
        return link.status(args, config)

    def complete():
        stack["StackStatus"] = "UPDATE_COMPLETE"
        stack["Parameters"][2]["ParameterValue"] = BOOTSTRAP["bootstrap_role_arn"]
        stack["Outputs"].append(
            {"OutputKey": "PlatformConnectionSecretArn", "OutputValue": SECRET_ARN}
        )

    return SimpleNamespace(
        args=args,
        config=config,
        cfn=cfn,
        secrets=secrets,
        iam=iam,
        change=change,
        stack=stack,
        template=template,
        workspace=bootstrap_file(tmp_path),
        original_review=original_review,
        create=create,
        execute=execute,
        ready=ready,
        complete=complete,
    )


def prepared(ctx):
    assert link.prepare(ctx.args, ctx.config, ctx.workspace)["state"] == "preparing"
    result = ctx.ready()
    assert result["state"] == "ready-to-apply"
    return result


def test_postinstall_connection_prepares_only_parameter_changes_and_exports(setup, tmp_path):
    ctx = setup
    installation = Path(fleet_installation.export_local(ctx.args, ctx.config))
    original_local = installation.read_bytes()
    original_review = ctx.original_review.read_bytes()
    assert link.status(ctx.args, ctx.config) == {"state": "ready-to-configure"}
    ctx.cfn.create_change_set.assert_not_called()
    ctx.cfn.execute_change_set.assert_not_called()
    result = prepared(ctx)

    request = ctx.cfn.create_change_set.call_args.kwargs
    assert request["StackName"] == STACK_ID
    assert request["ChangeSetType"] == "UPDATE"
    assert request["UsePreviousTemplate"] is True
    assert "TemplateBody" not in request and "TemplateURL" not in request
    assert request["ClientToken"] == request["ChangeSetName"]
    parameters = {row["ParameterKey"]: row for row in request["Parameters"]}
    assert parameters == {
        "PlatformBootstrapRoleArn": {
            "ParameterKey": "PlatformBootstrapRoleArn",
            "ParameterValue": BOOTSTRAP["bootstrap_role_arn"],
        },
        "PlatformExternalId": {"ParameterKey": "PlatformExternalId", "ParameterValue": EXTERNAL_ID},
        "ArtifactBucket": {"ParameterKey": "ArtifactBucket", "UsePreviousValue": True},
        "Stage": {"ParameterKey": "Stage", "UsePreviousValue": True},
        "StackSetEvidenceObject": {
            "ParameterKey": "StackSetEvidenceObject",
            "UsePreviousValue": True,
        },
    }
    review = guide.read_json(result["review"], result["review_sha256"], private=True)
    assert {(row["Action"], row["LogicalResourceId"]) for row in review["changes"]} == {
        ("Add", "PlatformConnectionInvokeRole"),
        ("Add", "PlatformConnectionSecret"),
    }
    assert link.status(ctx.args, ctx.config) == result
    ctx.cfn.create_change_set.assert_called_once()
    ctx.cfn.execute_change_set.assert_not_called()

    assert link.apply(ctx.args, ctx.config, result["review_sha256"])["state"] == "applying"
    ctx.cfn.execute_change_set.assert_called_once_with(
        StackName=STACK_ID,
        ChangeSetName=ctx.change["ChangeSetId"],
        ClientRequestToken=request["ClientToken"],
    )
    assert link.status(ctx.args, ctx.config)["state"] == "applying"
    ctx.complete()
    assert link.status(ctx.args, ctx.config)["state"] == "ready-to-export"
    assert all(
        EXTERNAL_ID not in path.read_text() for path in tmp_path.glob("*control-plane*.json")
    )
    out = Path(link.export_connection(ctx.args, ctx.config))
    assert guide.read_json(out, private=True) == BUNDLE
    assert out.stat().st_mode & 0o777 == 0o600
    previous = out.stat().st_mtime_ns
    assert link.export_connection(ctx.args, ctx.config) == str(out)
    assert out.stat().st_mtime_ns == previous
    assert installation.read_bytes() == original_local
    assert ctx.original_review.read_bytes() == original_review


@pytest.mark.parametrize("tamper", ["unexpected-add", "remove", "modify", "parameter", "workspace"])
def test_review_refuses_changes_outside_the_native_observer(setup, tamper):
    ctx = setup
    link.prepare(ctx.args, ctx.config, ctx.workspace)
    if tamper == "unexpected-add":
        ctx.change["Changes"].append(
            {
                "Type": "Resource",
                "ResourceChange": {
                    "Action": "Add",
                    "LogicalResourceId": "AnotherResource",
                    "ResourceType": "AWS::IAM::Role",
                },
            }
        )
    elif tamper == "remove":
        ctx.change["Changes"][1]["ResourceChange"]["Action"] = "Remove"
    elif tamper == "modify":
        ctx.change["Changes"][1]["ResourceChange"].update(Action="Modify", Replacement="True")
    elif tamper == "parameter":
        parameter = next(
            row for row in ctx.change["Parameters"] if row["ParameterKey"] == "ArtifactBucket"
        )
        parameter.update(UsePreviousValue=False, ParameterValue="unreviewed-bucket")
    else:
        parameter = next(
            row for row in ctx.change["Parameters"] if row["ParameterKey"] == "PlatformExternalId"
        )
        parameter["ParameterValue"] = "opencdr-v1-" + "f" * 64
    with pytest.raises(FleetManagerError):
        ctx.ready()
    ctx.cfn.execute_change_set.assert_not_called()


@pytest.mark.parametrize("drift", ["parameters", "template", "stack"])
def test_apply_rechecks_the_exact_review_and_original_stack(setup, drift):
    ctx = setup
    result = prepared(ctx)
    if drift == "parameters":
        ctx.stack["Parameters"][1]["ParameterValue"] = "changed-bucket"
    elif drift == "template":
        ctx.template["Resources"]["AnotherResource"] = {"Type": "AWS::IAM::Role"}
    else:
        ctx.stack["StackId"] += "-new"
    with pytest.raises(FleetManagerError):
        link.apply(ctx.args, ctx.config, result["review_sha256"])
    ctx.cfn.execute_change_set.assert_not_called()


@pytest.mark.parametrize("received", [True, False])
def test_lost_preparation_response_keeps_the_original_attempt(setup, tmp_path, received):
    ctx = setup

    def unavailable(**kwargs):
        if received:
            ctx.create(**kwargs)
        raise EndpointConnectionError(endpoint_url="https://fixture.invalid")

    ctx.cfn.create_change_set.side_effect = unavailable
    with pytest.raises(EndpointConnectionError):
        link.prepare(ctx.args, ctx.config, ctx.workspace)
    first = ctx.cfn.create_change_set.call_args.kwargs
    state = link.status(ctx.args, ctx.config)
    assert state["state"] == "preparing"
    assert state["retry_prepare"] is True

    wrong = bootstrap_file(
        tmp_path, {**BOOTSTRAP, "external_id": "opencdr-v1-" + "f" * 64}, "wrong.json"
    )
    with pytest.raises(FleetManagerError):
        link.prepare(ctx.args, ctx.config, wrong)
    ctx.cfn.create_change_set.assert_called_once()
    ctx.cfn.create_change_set.side_effect = ctx.create
    assert link.prepare(ctx.args, ctx.config, ctx.workspace)["state"] == "preparing"
    assert ctx.cfn.create_change_set.call_count == 2
    assert ctx.cfn.create_change_set.call_args.kwargs == first
    ctx.cfn.execute_change_set.assert_not_called()


@pytest.mark.parametrize("received", [True, False])
def test_lost_apply_response_cannot_replay_and_can_finish_readback(setup, received):
    ctx = setup
    result = prepared(ctx)

    def unavailable(**kwargs):
        if received:
            ctx.execute(**kwargs)
        raise EndpointConnectionError(endpoint_url="https://fixture.invalid")

    ctx.cfn.execute_change_set.side_effect = unavailable
    with pytest.raises(EndpointConnectionError):
        link.apply(ctx.args, ctx.config, result["review_sha256"])
    assert link.status(ctx.args, ctx.config)["state"] == (
        "applying" if received else "apply-unconfirmed"
    )
    with pytest.raises(FleetManagerError):
        link.apply(ctx.args, ctx.config, result["review_sha256"])
    ctx.cfn.execute_change_set.assert_called_once()
    ctx.complete()
    assert link.status(ctx.args, ctx.config)["state"] == "ready-to-export"
    assert guide.read_json(link.export_connection(ctx.args, ctx.config), private=True) == BUNDLE


@pytest.mark.parametrize("drift", ["secret", "trust", "additional-policy", "invoke-scope"])
def test_export_refuses_a_readback_for_a_different_workspace(setup, drift):
    ctx = setup
    result = prepared(ctx)
    link.apply(ctx.args, ctx.config, result["review_sha256"])
    ctx.complete()
    if drift == "secret":
        wrong = {**BUNDLE, "externalId": "opencdr-v1-" + "f" * 64}
        ctx.secrets.get_secret_value.return_value["SecretString"] = json.dumps(wrong)
    elif drift == "trust":
        role = ctx.iam.get_role.return_value["Role"]
        role["AssumeRolePolicyDocument"] = core_console_observer._trust(
            "arn:aws:iam::888888888888:role/unrelated", EXTERNAL_ID
        )
    elif drift == "additional-policy":
        ctx.iam.list_attached_role_policies.return_value["AttachedPolicies"] = [
            {"PolicyName": "Extra"}
        ]
    else:
        policy = ctx.iam.get_role_policy.return_value["PolicyDocument"]
        policy["Statement"][0]["Resource"] = ["*"]
    with pytest.raises(FleetManagerError):
        link.export_connection(ctx.args, ctx.config)
    assert not guide.companion(ctx.args.plan, "fleet", "connection.json").exists()
    ctx.args.output = ctx.args.plan.with_name("direct.json")
    with pytest.raises(FleetManagerError):
        guide.connection(ctx.args, ctx.config)
    assert not ctx.args.output.exists()


def test_already_connected_fleet_exports_without_preparing_an_update(setup):
    ctx = setup
    ctx.complete()
    assert link.status(ctx.args, ctx.config)["state"] == "ready-to-export"
    path = link.export_connection(ctx.args, ctx.config)
    assert guide.read_json(path, private=True) == BUNDLE
    ctx.cfn.create_change_set.assert_not_called()
    ctx.cfn.execute_change_set.assert_not_called()


def test_connect_callable_requires_review_and_can_reopen_saved_connection(
    setup, monkeypatch, capsys
):
    ctx = setup
    monkeypatch.setattr(wizard, "terminal", lambda: None)
    prompts = iter(
        [
            ("Path to the workspace installer input", ctx.workspace["platform_connection_file"]),
            ("Prepare the Control Plane change set", "yes"),
            ("Confirm this exact action", "yes"),
        ]
    )

    def answer(prompt):
        label, value = next(prompts)
        assert prompt.startswith(label)
        if label.startswith("Prepare"):
            ctx.cfn.create_change_set.assert_not_called()
        if label.startswith("Confirm"):
            ctx.cfn.execute_change_set.assert_not_called()
        return value() if callable(value) else value

    monkeypatch.setattr("builtins.input", answer)
    checks = iter([ctx.ready, ctx.complete])
    monkeypatch.setattr(link.time, "sleep", lambda seconds: next(checks)())
    plan = {"plan": str(ctx.args.plan), "plan_sha256": ctx.args.plan_sha256}
    result = link.connect(plan)
    assert next(prompts, None) is None
    assert result["control_plane"] == "connection-file-saved"
    assert guide.read_json(result["connection"], private=True) == BUNDLE
    output = capsys.readouterr().out
    assert "Control Plane connection file ready" in output
    assert EXTERNAL_ID not in output
    assert link.connect(plan) == result
    ctx.cfn.create_change_set.assert_called_once()
    ctx.cfn.execute_change_set.assert_called_once()


def test_reopen_deferred_export_keeps_original_fleet_without_new_change(setup, monkeypatch, capsys):
    from opencdr_deploy import fleet_wizard

    ctx = setup
    monkeypatch.setattr(wizard, "terminal", lambda: None)
    result = prepared(ctx)
    link.apply(ctx.args, ctx.config, result["review_sha256"])
    ctx.complete()
    path = link.export_connection(ctx.args, ctx.config)
    observed = guide.status(wizard.step_args(ctx.args, output=None), ctx.config)["parts"]["fleet"]
    assert observed["control_plane"] == "file-ready-to-import"
    resumed = fleet_wizard.resume(ctx.args, ctx.config)
    assert resumed["deployment_verified"] and resumed["connection"] == path
    assert guide.read_json(path, private=True) == BUNDLE
    assert EXTERNAL_ID not in capsys.readouterr().out
    ctx.iam.list_attached_role_policies.return_value["AttachedPolicies"] = [{"PolicyName": "Extra"}]
    unavailable = fleet_wizard.resume(ctx.args, ctx.config)
    assert unavailable["control_plane"] == "export-unverified"
    assert unavailable["deployment_verified"] and "connection" not in unavailable
    ctx.cfn.create_change_set.assert_called_once()
    ctx.cfn.execute_change_set.assert_called_once()


@pytest.mark.parametrize("input_method", ["file", "paste"])
def test_finish_connect_and_show_verified_json(setup, monkeypatch, capsys, input_method):
    from opencdr_deploy import fleet_wizard

    ctx = setup
    monkeypatch.setattr(wizard.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(wizard.sys.stdout, "isatty", lambda: True)
    monkeypatch.setenv("OCDR_SIMPLE_TERMINAL", "1")
    answers = iter(
        [
            "Connect to Control Plane",
            "/paste" if input_method == "paste" else ctx.workspace["platform_connection_file"],
            "yes",
            "yes",
            "Show private JSON to copy now",
            "Finish for now",
        ]
    )
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    values = iter([BOOTSTRAP["bootstrap_role_arn"], EXTERNAL_ID])
    monkeypatch.setattr(link.getpass, "getpass", lambda _: next(values))
    steps = iter([ctx.ready, ctx.complete])
    monkeypatch.setattr(link.time, "sleep", lambda _: next(steps)())
    result = fleet_wizard.resume(ctx.args, ctx.config)
    assert "connection" not in result
    saved = wizard.offer_core(ctx.args.plan.parent / "registry.json", result)
    out = capsys.readouterr()
    assert not out.err
    assert next(answers, None) is None
    path = Path(saved["connection"])
    assert path == guide.companion(ctx.args.plan, "fleet", "connection.json")
    assert path.stat().st_mode & 0o777 == 0o600
    assert json.loads(path.read_text()) == BUNDLE
    assert out.out.count(path.read_text()) == 1
    assert out.out.count(EXTERNAL_ID) == 1 and EXTERNAL_ID not in json.dumps(saved)
    assert "opencdr.fleet-installation/v1" not in out.out
    assert "Connect Fleet Manager" in out.out
    assert out.out.index(str(path)) < out.out.index(EXTERNAL_ID)
    assert ctx.cfn.create_change_set.call_count == ctx.cfn.execute_change_set.call_count == 1
    if input_method == "paste":
        assert next(values, None) is None


def test_fleet_resume_recovers_missing_export_without_another_update(setup, monkeypatch, capsys):
    from opencdr_deploy import fleet_wizard

    ctx = setup
    ctx.complete()
    monkeypatch.setattr(wizard, "terminal", lambda: None)
    resumed = fleet_wizard.resume(ctx.args, ctx.config)
    assert guide.read_json(resumed["connection"], private=True) == BUNDLE
    assert EXTERNAL_ID not in capsys.readouterr().out
    ctx.cfn.create_change_set.assert_not_called()
    ctx.cfn.execute_change_set.assert_not_called()


@pytest.mark.parametrize("action", ["show", "skip", "pause", "changed", "permissions", "redirect"])
def test_install_connect_copy_is_optional_and_bound_to_private_saved_bytes(
    setup, monkeypatch, capsys, action
):
    ctx = setup
    ctx.complete()
    reference = {"plan": str(ctx.args.plan), "plan_sha256": ctx.args.plan_sha256}
    path = guide.companion(ctx.args.plan, "fleet", "connection.json")
    monkeypatch.setattr(wizard.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(wizard.sys.stdout, "isatty", lambda: True)

    def choice(*_):
        assert guide.read_json(path, private=True) == BUNDLE
        if action == "pause":
            raise KeyboardInterrupt
        if action == "changed":
            path.write_text(json.dumps({**BUNDLE, "version": True}))
        if action == "permissions":
            path.chmod(0o644)
        if action == "redirect":
            monkeypatch.setattr(wizard.sys.stdout, "isatty", lambda: False)
        return "skip" if action == "skip" else "show"

    monkeypatch.setattr(wizard, "choose", choice)
    result = link.connect(reference)
    stdout = capsys.readouterr().out
    assert result["connection"] == str(path)
    assert EXTERNAL_ID not in json.dumps(result)
    assert (EXTERNAL_ID in stdout) == (action == "show")
    assert ("Do not import it" in " ".join(stdout.split())) == (
        action in {"changed", "permissions"}
    )
    if action == "changed":
        assert link.handoff_status(ctx.args, ctx.config) == "export-unverified"
        with pytest.raises(FleetManagerError):
            link.export_connection(ctx.args, ctx.config)
    ctx.cfn.create_change_set.assert_not_called()
    ctx.cfn.execute_change_set.assert_not_called()

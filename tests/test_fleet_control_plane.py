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


@pytest.mark.parametrize("width", [32, 36, 40, 80, 120])
def test_visible_workspace_fields_validate_independently(tmp_path, monkeypatch, capsys, width):
    monkeypatch.setenv("COLUMNS", str(width))
    monkeypatch.setenv("NO_COLOR", "1")
    role = BOOTSTRAP["bootstrap_role_arn"] + "-long" * 75
    wrong_role = "arn:aws:iam::123:role/incomplete"
    wrong_external = EXTERNAL_ID[:-2]
    answers = iter([wrong_role, role, wrong_external, EXTERNAL_ID])
    prompts = []

    def answer(prompt):
        prompts.append(prompt)
        return next(answers)

    monkeypatch.setattr("builtins.input", answer)
    monkeypatch.setattr(link.getpass, "getpass", lambda _: pytest.fail("Unexpected hidden input"))
    draft = Mock()
    with wizard.recording(draft):
        selected = link._workspace_input(wizard, tmp_path)
    draft.remember.assert_not_called()
    assert prompts == ["Role ARN: ", "Role ARN: ", "External ID: ", "External ID: "]
    path = Path(selected["platform_connection_file"])
    assert path.stat().st_mode & 0o777 == 0o600
    assert guide.platform_input_file(path, selected["platform_connection_sha256"])[0] == {
        "bootstrap_role_arn": role,
        "external_id": EXTERNAL_ID,
    }
    out = capsys.readouterr()
    assert not out.err and "\x1b" not in out.out
    output = " ".join(out.out.split())
    assert "Check Role ARN" in output and "Check External ID" in output
    for value in (role, wrong_role, wrong_external, EXTERNAL_ID):
        assert value not in out.out
        assert value not in json.dumps(selected)


@pytest.mark.parametrize("hidden", [True, False])
def test_workspace_back_replaces_the_role_without_reusing_old_values(tmp_path, monkeypatch, hidden):
    old_role = BOOTSTRAP["bootstrap_role_arn"] + "-wrong"
    answers = iter([old_role, "/back", BOOTSTRAP["bootstrap_role_arn"], "invalid", EXTERNAL_ID])
    if hidden:
        monkeypatch.setattr("builtins.input", lambda _: "/paste")
        monkeypatch.setattr(link.getpass, "getpass", lambda _: next(answers))
    else:
        monkeypatch.setattr("builtins.input", lambda _: next(answers))
    selected = link._workspace_input(wizard, tmp_path)
    assert guide.read_json(selected["platform_connection_file"], private=True) == BOOTSTRAP
    assert next(answers, None) is None


def test_workspace_file_errors_never_echo_the_input(tmp_path, monkeypatch, capsys):
    answers = iter([str(tmp_path / EXTERNAL_ID), ""])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    assert link._workspace_input(wizard, tmp_path) is None
    output = capsys.readouterr()
    assert "Check the private installer input file path" in " ".join(output.out.split())
    assert EXTERNAL_ID not in output.out + output.err
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "answers",
    [
        [""],
        ["/back"],
        [BOOTSTRAP["bootstrap_role_arn"], "/exit"],
        [BOOTSTRAP["bootstrap_role_arn"], ""],
        [BOOTSTRAP["bootstrap_role_arn"], EXTERNAL_ID, ""],
    ],
)
def test_workspace_pause_never_prepares_an_update(setup, monkeypatch, capsys, answers):
    ctx = setup
    monkeypatch.setattr(wizard, "terminal", lambda: None)
    monkeypatch.setenv("OCDR_SIMPLE_TERMINAL", "1")
    inputs = iter(answers)
    monkeypatch.setattr("builtins.input", lambda _: next(inputs))
    result = link.connect({"plan": str(ctx.args.plan), "plan_sha256": ctx.args.plan_sha256})
    assert result == {"control_plane": "setup-paused"}
    assert next(inputs, None) is None
    output = capsys.readouterr().out
    assert EXTERNAL_ID not in output and "ocdr install connect" in output
    assert not link._path(ctx.args, "attempt").exists()
    ctx.cfn.create_change_set.assert_not_called()
    ctx.cfn.execute_change_set.assert_not_called()
    ctx.secrets.get_secret_value.assert_not_called()


def test_workspace_back_at_prepare_rechecks_the_edited_scope(setup, monkeypatch):
    ctx = setup
    monkeypatch.setattr(wizard, "terminal", lambda: None)
    old_role = BOOTSTRAP["bootstrap_role_arn"] + "-other"
    inputs = iter(
        [old_role, "opencdr-v1-" + "b" * 64, BOOTSTRAP["bootstrap_role_arn"], EXTERNAL_ID]
    )
    monkeypatch.setattr("builtins.input", lambda _: next(inputs))
    confirm = Mock(side_effect=[wizard.Back, None])
    monkeypatch.setattr(wizard, "confirm", confirm)
    monkeypatch.setattr(link.time, "sleep", Mock(side_effect=KeyboardInterrupt))
    result = link.connect({"plan": str(ctx.args.plan), "plan_sha256": ctx.args.plan_sha256})
    assert result == {"control_plane": "setup-paused"}
    assert confirm.call_count == 2
    ctx.cfn.create_change_set.assert_called_once()
    attempt = link._read(ctx.args, "attempt")
    assert attempt["bootstrap_role_arn"] == BOOTSTRAP["bootstrap_role_arn"]
    assert attempt["workspace_sha256"] == link._workspace_digest(
        BOOTSTRAP["bootstrap_role_arn"], EXTERNAL_ID
    )
    ctx.cfn.execute_change_set.assert_not_called()


def test_workspace_decline_at_apply_keeps_the_exact_review(setup, monkeypatch, capsys):
    ctx = setup
    review = prepared(ctx)
    monkeypatch.setattr(wizard, "terminal", lambda: None)
    monkeypatch.setenv("OCDR_SIMPLE_TERMINAL", "1")
    answers = iter(["details", ""])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    result = link.connect({"plan": str(ctx.args.plan), "plan_sha256": ctx.args.plan_sha256})
    assert result == {"control_plane": "setup-paused"}
    output = capsys.readouterr().out
    compact = "".join(output.split())
    assert review["review_sha256"] in compact and ctx.change["ChangeSetName"] in compact
    assert BOOTSTRAP["bootstrap_role_arn"] in compact and EXTERNAL_ID not in compact
    assert "ocdr install connect" in " ".join(output.split())
    assert link.status(ctx.args, ctx.config) == review
    assert not link._path(ctx.args, "apply-started").exists()
    ctx.cfn.create_change_set.assert_called_once()
    ctx.cfn.execute_change_set.assert_not_called()


def test_workspace_interrupted_apply_reports_original_request_and_resumes_read_only(
    setup, monkeypatch, capsys
):
    ctx = setup
    review = prepared(ctx)
    monkeypatch.setattr(wizard, "terminal", lambda: None)
    monkeypatch.setenv("OCDR_SIMPLE_TERMINAL", "1")
    answers = iter(["yes"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))

    def interrupt(**request):
        ctx.execute(**request)
        raise KeyboardInterrupt

    ctx.cfn.execute_change_set.side_effect = interrupt
    plan = {"plan": str(ctx.args.plan), "plan_sha256": ctx.args.plan_sha256}
    assert link.connect(plan) == {"control_plane": "setup-paused"}
    output = capsys.readouterr().out
    assert "recorded an apply attempt" in " ".join(output.split())
    assert ctx.change["ChangeSetName"] in "".join(output.split())
    assert EXTERNAL_ID not in "".join(output.split())
    assert link._read(ctx.args, "apply-started")["review_sha256"] == review["review_sha256"]
    ctx.complete()
    resumed = link.connect(plan)
    assert guide.read_json(resumed["connection"], private=True) == BUNDLE
    assert EXTERNAL_ID not in capsys.readouterr().out
    ctx.cfn.create_change_set.assert_called_once()
    ctx.cfn.execute_change_set.assert_called_once()


def test_connect_callable_requires_review_and_can_reopen_saved_connection(
    setup, monkeypatch, capsys
):
    ctx = setup
    monkeypatch.setattr(wizard, "terminal", lambda: None)
    monkeypatch.setenv("OCDR_SIMPLE_TERMINAL", "1")
    proposal = {}
    confirm = Mock(wraps=wizard.confirm)
    monkeypatch.setattr(wizard, "confirm", confirm)
    prompts = iter(
        [
            ("Role ARN", ctx.workspace["platform_connection_file"]),
            ("Choose an action", "3"),
        ]
    )

    def answer(prompt):
        label, value = next(prompts)
        assert prompt.startswith(label)
        ctx.cfn.create_change_set.assert_not_called()
        ctx.cfn.execute_change_set.assert_not_called()
        if label == "Choose an action":
            path, pin, _ = confirm.call_args.args
            proposal.update(guide.read_json(path, pin, private=True))
            assert EXTERNAL_ID not in path.read_text()
        return value

    monkeypatch.setattr("builtins.input", answer)
    checks = iter([ctx.ready, ctx.complete])
    monkeypatch.setattr(link.time, "sleep", lambda seconds: next(checks)())
    plan = {"plan": str(ctx.args.plan), "plan_sha256": ctx.args.plan_sha256}
    result = link.connect(plan)
    assert next(prompts, None) is None
    assert result["control_plane"] == "connection-file-saved"
    assert guide.read_json(result["connection"], private=True) == BUNDLE
    output = capsys.readouterr().out
    assert "Control Plane connection file ready" in " ".join(output.split())
    assert EXTERNAL_ID not in output
    monkeypatch.setattr("builtins.input", lambda _: "1")
    assert link.connect(plan) == result
    confirm.assert_called_once()
    assert confirm.call_args.kwargs["action"] == "Create workspace connection"
    assert confirm.call_args.kwargs["show_review"] is False
    assert proposal["fleet"] == {"account_id": FLEET_ACCOUNT, "region": REGION, "stage": STAGE}
    assert proposal["changes"] == link.ADDITIONS
    assert proposal["attempt"] == link._read(ctx.args, "prepared")["attempt"]
    assert proposal["attempt"] == link._read(ctx.args, "review")["attempt"]
    assert not confirm.call_args.args[0].exists()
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


@pytest.mark.parametrize("input_method,width", [("visible", 32), ("file", 80), ("paste", 36)])
def test_finish_connect_and_show_verified_json(setup, monkeypatch, capsys, input_method, width):
    from opencdr_deploy import fleet_wizard

    ctx = setup
    monkeypatch.setenv("COLUMNS", str(width))
    monkeypatch.setattr(wizard.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(wizard.sys.stdout, "isatty", lambda: True)
    monkeypatch.setenv("OCDR_SIMPLE_TERMINAL", "1")
    inputs = {
        "visible": [BOOTSTRAP["bootstrap_role_arn"], EXTERNAL_ID],
        "file": [ctx.workspace["platform_connection_file"]],
        "paste": ["/paste"],
    }
    answers = iter(
        [
            "Connect to Control Plane",
            *inputs[input_method],
            "3",
            "2",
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
    assert "Connect Fleet Manager" in " ".join(out.out.split())
    assert out.out.index(str(path)) < out.out.index(EXTERNAL_ID)
    assert ctx.cfn.create_change_set.call_count == ctx.cfn.execute_change_set.call_count == 1
    if input_method == "paste":
        assert next(values, None) is None
    else:
        assert next(values) == BOOTSTRAP["bootstrap_role_arn"]
    output = " ".join(out.out.split())
    assert output.index("1 In the Control Plane website") < output.index("2 In this terminal")
    assert output.index("2 In this terminal") < output.index("3 Back in the Control Plane website")
    assert output.index(EXTERNAL_ID) < output.index("3 Back in the Control Plane website")
    assert output.index("PlatformBootstrapRoleArn") < output.index("PlatformExternalId")
    assert output.index("Paste Fleet connection JSON") < output.index(
        "select Connect Fleet Manager"
    )
    assert "cannot trigger response actions through this connection" in output
    assert "The website will check access to this Fleet" in output
    assert "scrollback may retain it" in output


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


@pytest.mark.parametrize("answer", ["", "no", "1", "/exit", "/back"])
def test_saved_export_reveal_requires_affirmative_input(setup, monkeypatch, capsys, answer):
    ctx = setup
    ctx.complete()
    monkeypatch.setattr(wizard.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(wizard.sys.stdout, "isatty", lambda: True)
    monkeypatch.setenv("OCDR_SIMPLE_TERMINAL", "1")
    replies = iter([answer])
    monkeypatch.setattr("builtins.input", lambda _: next(replies))
    result = link.connect({"plan": str(ctx.args.plan), "plan_sha256": ctx.args.plan_sha256})
    assert guide.read_json(result["connection"], private=True) == BUNDLE
    output = capsys.readouterr()
    assert EXTERNAL_ID not in output.out + output.err + json.dumps(result)
    assert "Keep private" in output.out and "Show private JSON" in output.out
    assert "In the Control Plane website" not in output.out
    assert "In this terminal" not in output.out
    assert next(replies, None) is None
    ctx.cfn.create_change_set.assert_not_called()
    ctx.cfn.execute_change_set.assert_not_called()


@pytest.mark.parametrize(
    "action", ["show", "skip", "pause", "changed", "changed-skip", "permissions", "redirect"]
)
def test_install_connect_copy_is_optional_and_bound_to_private_saved_bytes(
    setup, monkeypatch, capsys, action
):
    ctx = setup
    ctx.complete()
    reference = {"plan": str(ctx.args.plan), "plan_sha256": ctx.args.plan_sha256}
    path = guide.companion(ctx.args.plan, "fleet", "connection.json")
    monkeypatch.setattr(wizard.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(wizard.sys.stdout, "isatty", lambda: True)

    def choice(question, label, *, cancel):
        assert (question, label, cancel) == (
            "Show the private connection JSON here?",
            "Show private JSON",
            "Keep private",
        )
        assert guide.read_json(path, private=True) == BUNDLE
        if action == "pause":
            raise KeyboardInterrupt
        if action in {"changed", "changed-skip"}:
            path.write_text(json.dumps({**BUNDLE, "version": True}))
        if action == "permissions":
            path.chmod(0o644)
        if action == "redirect":
            monkeypatch.setattr(wizard.sys.stdout, "isatty", lambda: False)
        return action not in {"skip", "changed-skip"}

    monkeypatch.setattr(wizard, "decide", choice)
    result = link.connect(reference)
    stdout = capsys.readouterr().out
    assert result["connection"] == str(path)
    assert EXTERNAL_ID not in json.dumps(result)
    assert (EXTERNAL_ID in stdout) == (action == "show")
    assert ("Do not import it" in " ".join(stdout.split())) == (
        action in {"changed", "changed-skip", "permissions"}
    )
    if action in {"changed", "changed-skip"}:
        assert "Paste Fleet connection JSON" not in " ".join(stdout.split())
        assert link.handoff_status(ctx.args, ctx.config) == "export-unverified"
        with pytest.raises(FleetManagerError):
            link.export_connection(ctx.args, ctx.config)
    ctx.cfn.create_change_set.assert_not_called()
    ctx.cfn.execute_change_set.assert_not_called()


LEGACY_DEPLOYMENT = "ApiGatewayDeployment1797281524588"
LEGACY_DEPLOYMENT_ID = "live123"


def legacy_observer_template():
    resources = {
        "ApiGatewayRestApi": {
            "Type": "AWS::ApiGateway::RestApi",
            "Properties": {
                "EndpointConfiguration": {"Types": ["REGIONAL"]},
                "Policy": "",
            },
        },
        LEGACY_DEPLOYMENT: {
            "Type": "AWS::ApiGateway::Deployment",
            "Properties": {
                "RestApiId": {"Ref": "ApiGatewayRestApi"},
                "StageName": {"Ref": "Stage"},
            },
            "DependsOn": ["ApiGatewayMethodManagementObserverProxyVarAny"],
        },
        "ManagementObserverLambdaFunction": {
            "Type": "AWS::Lambda::Function",
            "Properties": {
                "Handler": "opencdr_fleet.handlers.api",
                "Environment": {"Variables": {"FLEET_MANAGEMENT_ACCESS": "observer"}},
            },
        },
    }
    parent = {"Fn::GetAtt": ["ApiGatewayRestApi", "RootResourceId"]}
    for suffix, path in (
        ("Management", "management"),
        ("ManagementObserver", "observer"),
        ("ManagementObserverProxyVar", "{proxy+}"),
    ):
        logical = "ApiGatewayResource" + suffix
        resources[logical] = {
            "Type": "AWS::ApiGateway::Resource",
            "Properties": {
                "RestApiId": {"Ref": "ApiGatewayRestApi"},
                "ParentId": parent,
                "PathPart": path,
            },
        }
        parent = {"Ref": logical}
    resources["ApiGatewayMethodManagementObserverProxyVarAny"] = {
        "Type": "AWS::ApiGateway::Method",
        "Properties": {
            "ApiKeyRequired": False,
            "AuthorizationType": "AWS_IAM",
            "HttpMethod": "ANY",
            "Integration": {
                "IntegrationHttpMethod": "POST",
                "Type": "AWS_PROXY",
                "Uri": {
                    "Fn::Join": [
                        "",
                        [
                            "arn:",
                            {"Ref": "AWS::Partition"},
                            ":apigateway:",
                            {"Ref": "AWS::Region"},
                            ":lambda:path/2015-03-31/functions/",
                            {"Fn::GetAtt": ["ManagementObserverLambdaFunction", "Arn"]},
                            "/invocations",
                        ],
                    ],
                },
            },
            "MethodResponses": [],
            "RequestParameters": {},
            "ResourceId": parent,
            "RestApiId": {"Ref": "ApiGatewayRestApi"},
        },
    }
    return {
        "Parameters": {
            "Stage": {"Type": "String"},
            "ArtifactBucket": {"Type": "String"},
        },
        "Resources": resources,
        "Outputs": {"FleetManagerApiUrl": {"Value": BUNDLE["endpoint"]}},
    }


@pytest.fixture
def legacy(setup, monkeypatch):
    ctx = setup
    ctx.template = legacy_observer_template()
    ctx.stack["Parameters"] = [
        row for row in ctx.stack["Parameters"] if row["ParameterKey"] in ctx.template["Parameters"]
    ]
    review = guide.read_json(ctx.original_review, private=True)
    review["template_sha256"] = deployment_template.digest(ctx.template)
    ctx.original_review.write_bytes(guide.encode(review))
    ctx.remote = {}
    ctx.companion_template = {}
    original_describe_resource = ctx.cfn.describe_stack_resource.side_effect
    original_client = link.aws_client
    api_id = urlsplit(BUNDLE["endpoint"]).hostname.split(".", 1)[0]
    ctx.gateway = Mock()
    ctx.gateway.get_rest_api.return_value = {
        "id": api_id,
        "endpointConfiguration": {"types": ["REGIONAL"]},
    }
    ctx.gateway.get_stage.return_value = {
        "stageName": STAGE,
        "deploymentId": LEGACY_DEPLOYMENT_ID,
    }
    ctx.gateway.get_deployment.return_value = {
        "id": LEGACY_DEPLOYMENT_ID,
        "apiSummary": {
            "/management/observer/{proxy+}": {
                "ANY": {"authorizationType": "AWS_IAM", "apiKeyRequired": False},
            }
        },
    }
    monkeypatch.setattr(
        link,
        "aws_client",
        lambda session, service: (
            ctx.gateway if service == "apigateway" else original_client(session, service)
        ),
    )

    def create(**request):
        stack_name = request["StackName"]
        assert request["ChangeSetType"] == "CREATE"
        assert stack_name not in {STACK_ID, ctx.stack["StackName"]}
        result = ctx.create(**request)
        stack_id = (
            f"arn:aws:cloudformation:{REGION}:{FLEET_ACCOUNT}:stack/{stack_name}/new-observer"
        )
        ctx.change["StackId"] = result["StackId"] = stack_id
        ctx.remote.update(
            StackName=stack_name,
            StackId=stack_id,
            StackStatus="REVIEW_IN_PROGRESS",
            CreationTime="2026-12-14T00:10Z",
            Parameters=deepcopy(ctx.change["Parameters"]),
            Outputs=[],
        )
        ctx.companion_template.update(json.loads(request["TemplateBody"]))
        return result

    def describe(StackName):
        if StackName in {STACK_ID, ctx.stack["StackName"]}:
            return {"Stacks": [ctx.stack]}
        if ctx.remote and StackName in {ctx.remote["StackId"], ctx.remote["StackName"]}:
            return {"Stacks": [ctx.remote]}
        raise ClientError(
            {
                "Error": {
                    "Code": "ValidationError",
                    "Message": f"Stack with id {StackName} does not exist",
                }
            },
            "DescribeStacks",
        )

    def describe_change(ChangeSetName, StackName=None, NextToken=None):
        if not ctx.change or ChangeSetName not in (
            ctx.change["ChangeSetId"],
            ctx.change["ChangeSetName"],
        ):
            raise aws_error("ChangeSetNotFound", "DescribeChangeSet")
        assert StackName is None or StackName in {
            ctx.remote["StackId"],
            ctx.remote["StackName"],
        }
        if NextToken:
            assert NextToken == "second-page"
            return {"Changes": ctx.change["Changes"][1:]}
        return {
            **ctx.change,
            "Changes": ctx.change["Changes"][:1],
            "NextToken": "second-page",
        }

    def get_template(*, StackName=None, ChangeSetName=None, **_):
        if StackName == STACK_ID:
            return {"TemplateBody": ctx.template}
        assert ctx.remote
        assert (
            StackName in {ctx.remote["StackId"], ctx.remote["StackName"]}
            or ChangeSetName == ctx.change["ChangeSetId"]
        )
        return {"TemplateBody": ctx.companion_template}

    def describe_resource(StackName, LogicalResourceId):
        if StackName == STACK_ID:
            if LogicalResourceId == "ApiGatewayRestApi":
                return original_describe_resource(StackName, LogicalResourceId)
            assert LogicalResourceId == LEGACY_DEPLOYMENT
            kind, ident = "AWS::ApiGateway::Deployment", LEGACY_DEPLOYMENT_ID
        else:
            assert StackName == ctx.remote["StackId"]
            kind, ident = {
                "PlatformConnectionInvokeRole": (
                    "AWS::IAM::Role",
                    BUNDLE["roleArn"].rsplit("/", 1)[-1],
                ),
                "PlatformConnectionSecret": ("AWS::SecretsManager::Secret", SECRET_ARN),
            }[LogicalResourceId]
        return {
            "StackResourceDetail": {
                "StackId": StackName,
                "LogicalResourceId": LogicalResourceId,
                "ResourceType": kind,
                "PhysicalResourceId": ident,
            }
        }

    def execute(**request):
        assert request["StackName"] == ctx.remote["StackId"]
        assert request["ChangeSetName"] == ctx.change["ChangeSetId"]
        ctx.remote["StackStatus"] = "CREATE_IN_PROGRESS"
        ctx.change["ExecutionStatus"] = "EXECUTE_IN_PROGRESS"

    def complete():
        ctx.remote["StackStatus"] = "CREATE_COMPLETE"
        ctx.change["ExecutionStatus"] = "EXECUTE_COMPLETE"
        ctx.remote["Outputs"] = [
            {"OutputKey": "PlatformConnectionSecretArn", "OutputValue": SECRET_ARN},
        ]

    ctx.cfn.create_change_set.side_effect = create
    ctx.cfn.describe_stacks.side_effect = describe
    ctx.cfn.describe_change_set.side_effect = describe_change
    ctx.cfn.get_template.side_effect = get_template
    ctx.cfn.describe_stack_resource.side_effect = describe_resource
    ctx.cfn.execute_change_set.side_effect = execute
    ctx.complete = complete
    return ctx


def test_legacy_observer_connects_without_changing_original_fleet(legacy, tmp_path):
    ctx = legacy
    installation = Path(fleet_installation.export_local(ctx.args, ctx.config))
    original_installation = installation.read_bytes()
    original_review = ctx.original_review.read_bytes()
    original_stack = deepcopy(ctx.stack)
    original_template = deepcopy(ctx.template)
    assert link.status(ctx.args, ctx.config)["state"] == "ready-to-configure"
    ctx.cfn.create_change_set.assert_not_called()
    assert not guide.companion(ctx.args.plan, "fleet", "connection.json").exists()

    result = prepared(ctx)
    request = ctx.cfn.create_change_set.call_args.kwargs
    assert request["ChangeSetType"] == "CREATE"
    assert "UsePreviousTemplate" not in request and "TemplateURL" not in request
    assert request["ClientToken"] == request["ChangeSetName"]
    name_pin = deployment_template.digest({"fleet_stack_id": STACK_ID})[:24]
    assert request["StackName"] == ctx.remote["StackName"] == f"opencdr-fleet-workspace-{name_pin}"
    ctx.gateway.get_rest_api.assert_called_with(
        restApiId=urlsplit(BUNDLE["endpoint"]).hostname.split(".", 1)[0]
    )
    ctx.gateway.get_stage.assert_called_with(
        restApiId=urlsplit(BUNDLE["endpoint"]).hostname.split(".", 1)[0],
        stageName=STAGE,
    )
    ctx.gateway.get_deployment.assert_called_with(
        restApiId=urlsplit(BUNDLE["endpoint"]).hostname.split(".", 1)[0],
        deploymentId=LEGACY_DEPLOYMENT_ID,
        embed=["apisummary"],
    )
    assert set(ctx.companion_template["Resources"]) == {
        "PlatformConnectionInvokeRole",
        "PlatformConnectionSecret",
    }
    role = ctx.companion_template["Resources"]["PlatformConnectionInvokeRole"]
    policy = role["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
    api = urlsplit(BUNDLE["endpoint"]).hostname.split(".", 1)[0]
    prefix = (
        f"arn:aws:execute-api:{REGION}:{FLEET_ACCOUNT}:{api}/{STAGE}/GET/management/observer/v1/"
    )
    assert policy == [
        {
            "Effect": "Allow",
            "Action": "execute-api:Invoke",
            "Resource": [
                prefix + route for route in ("status", "agents", "detections", "detections/detail")
            ],
        }
    ]
    assert ctx.companion_template["Parameters"]["PlatformExternalId"]["NoEcho"] is True
    assert EXTERNAL_ID not in request["TemplateBody"]
    assert {row["ParameterKey"]: row["ParameterValue"] for row in request["Parameters"]} == {
        "PlatformBootstrapRoleArn": BOOTSTRAP["bootstrap_role_arn"],
        "PlatformExternalId": EXTERNAL_ID,
    }
    ctx.cfn.execute_change_set.assert_not_called()
    ctx.secrets.get_secret_value.assert_not_called()

    assert link.apply(ctx.args, ctx.config, result["review_sha256"])["state"] == "applying"
    ctx.cfn.execute_change_set.assert_called_once_with(
        StackName=ctx.remote["StackId"],
        ChangeSetName=ctx.change["ChangeSetId"],
        ClientRequestToken=request["ClientToken"],
    )
    assert link.status(ctx.args, ctx.config)["state"] == "applying"
    assert not guide.companion(ctx.args.plan, "fleet", "connection.json").exists()
    ctx.complete()

    assert link.status(ctx.args, ctx.config)["state"] == "ready-to-export"
    assert all(
        EXTERNAL_ID not in record.read_text() for record in tmp_path.glob("*control-plane*.json")
    )
    exported = Path(link.export_connection(ctx.args, ctx.config))
    assert guide.read_json(exported, private=True) == BUNDLE
    assert exported.stat().st_mode & 0o777 == 0o600
    ctx.secrets.get_secret_value.assert_called_with(SecretId=SECRET_ARN)
    assert ctx.stack == original_stack
    assert ctx.template == original_template
    assert fleet_installation.export_local(ctx.args, ctx.config) == str(installation)
    assert installation.read_bytes() == original_installation
    assert ctx.original_review.read_bytes() == original_review
    ctx.cfn.create_change_set.assert_called_once()
    ctx.cfn.execute_change_set.assert_called_once()


def test_legacy_connection_reviews_the_separate_stack_before_apply(legacy, monkeypatch, capsys):
    ctx = legacy
    monkeypatch.setattr(wizard, "terminal", lambda: None)
    monkeypatch.setenv("OCDR_SIMPLE_TERMINAL", "1")
    replies = iter([BOOTSTRAP["bootstrap_role_arn"], EXTERNAL_ID, "2", "1"])
    name_pin = deployment_template.digest({"fleet_stack_id": STACK_ID})[:24]

    def answer(prompt):
        reply = next(replies)
        if reply in {"2", "1"}:
            assert prompt.startswith("Choose an action")
            ctx.cfn.create_change_set.assert_not_called()
            ctx.cfn.execute_change_set.assert_not_called()
        return reply

    monkeypatch.setattr("builtins.input", answer)
    result = link.connect({"plan": str(ctx.args.plan), "plan_sha256": ctx.args.plan_sha256})
    assert result == {"control_plane": "setup-paused"}
    assert next(replies, None) is None
    ctx.cfn.create_change_set.assert_not_called()
    ctx.cfn.execute_change_set.assert_not_called()
    assert not link._path(ctx.args, "attempt").exists()
    output = capsys.readouterr().out
    text = " ".join(output.split())
    assert "Review SHA-256" in text
    summary = text.split("Review SHA-256", 1)[0]
    assert summary.index("Pause setup") < summary.index("View details")
    assert summary.index("View details") < summary.index("Create workspace connection")
    assert "create a separate workspace stack" in summary
    assert "cannot trigger response actions" in summary
    assert "update the Fleet stack" not in summary
    compact = "".join(summary.split())
    assert compact.count(f"opencdr-fleet-workspace-{name_pin}") == 1
    assert compact.count(BOOTSTRAP["bootstrap_role_arn"]) == 1
    assert EXTERNAL_ID not in "".join(output.split())


def test_legacy_connection_screen_copies_only_explicitly_verified_bundle(
    legacy, monkeypatch, capsys
):
    ctx = legacy
    review = prepared(ctx)
    link.apply(ctx.args, ctx.config, review["review_sha256"])
    ctx.complete()
    monkeypatch.setattr(wizard, "terminal", lambda: None)
    monkeypatch.setattr(wizard.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(wizard.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(wizard, "decide", lambda *_, **kwargs: True)

    result = link.connect({"plan": str(ctx.args.plan), "plan_sha256": ctx.args.plan_sha256})

    output = capsys.readouterr().out
    assert result["control_plane"] == "connection-file-saved"
    assert result["companion_stack"] in {ctx.remote["StackName"], ctx.remote["StackId"]}
    assert EXTERNAL_ID not in json.dumps(result)
    assert output.count(guide.encode(BUNDLE).decode()) == 1
    assert "opencdr.fleet-installation/v1" not in output
    ctx.cfn.create_change_set.assert_called_once()
    ctx.cfn.execute_change_set.assert_called_once()


@pytest.mark.parametrize("unsupported", ["route-absent", "open-route", "writable-handler"])
def test_legacy_unsupported_observer_cannot_be_connected(legacy, unsupported):
    ctx = legacy
    method = "ApiGatewayMethodManagementObserverProxyVarAny"
    resources = ctx.template["Resources"]
    if unsupported == "route-absent":
        del resources[method]
    elif unsupported == "open-route":
        resources[method]["Properties"]["AuthorizationType"] = "NONE"
    else:
        variables = resources["ManagementObserverLambdaFunction"]["Properties"]["Environment"][
            "Variables"
        ]
        variables["FLEET_MANAGEMENT_ACCESS"] = "administrator"
    review = guide.read_json(ctx.original_review, private=True)
    review["template_sha256"] = deployment_template.digest(ctx.template)
    ctx.original_review.write_bytes(guide.encode(review))
    try:
        result = link.status(ctx.args, ctx.config)
    except FleetManagerError as error:
        assert "observer" in str(error).lower()
    else:
        assert result["state"] == "blocked"
        assert "observer" in result["message"].lower()
    with pytest.raises(FleetManagerError):
        link.prepare(ctx.args, ctx.config, ctx.workspace)
    with pytest.raises(FleetManagerError):
        link.export_connection(ctx.args, ctx.config)
    ctx.cfn.create_change_set.assert_not_called()
    ctx.cfn.execute_change_set.assert_not_called()
    ctx.secrets.get_secret_value.assert_not_called()


def test_legacy_preexisting_companion_cannot_be_adopted(legacy):
    ctx = legacy
    name_pin = deployment_template.digest({"fleet_stack_id": STACK_ID})[:24]
    name = "opencdr-fleet-workspace-" + name_pin
    ctx.remote.update(
        StackName=name,
        StackId=f"arn:aws:cloudformation:{REGION}:{FLEET_ACCOUNT}:stack/{name}/another-operation",
        StackStatus="CREATE_COMPLETE",
    )
    with pytest.raises(FleetManagerError, match="already occupies"):
        link.status(ctx.args, ctx.config)
    with pytest.raises(FleetManagerError, match="already occupies"):
        link.prepare(ctx.args, ctx.config, ctx.workspace)
    ctx.cfn.create_change_set.assert_not_called()
    ctx.cfn.execute_change_set.assert_not_called()
    ctx.secrets.get_secret_value.assert_not_called()


def test_legacy_failed_companion_review_cannot_be_applied(legacy):
    ctx = legacy
    assert link.prepare(ctx.args, ctx.config, ctx.workspace)["state"] == "preparing"
    ctx.change.update(Status="FAILED", ExecutionStatus="UNAVAILABLE")
    assert link.status(ctx.args, ctx.config)["state"] == "blocked"
    assert not guide.companion(ctx.args.plan, "fleet", "connection.json").exists()
    ctx.cfn.create_change_set.assert_called_once()
    ctx.cfn.execute_change_set.assert_not_called()
    ctx.secrets.get_secret_value.assert_not_called()


def test_legacy_lost_create_receipt_reconciles_without_repeating_the_request(legacy):
    ctx = legacy
    create = ctx.cfn.create_change_set.side_effect

    def lost_response(**request):
        create(**request)
        raise EndpointConnectionError(endpoint_url="https://fixture.invalid")

    ctx.cfn.create_change_set.side_effect = lost_response
    with pytest.raises(EndpointConnectionError):
        link.prepare(ctx.args, ctx.config, ctx.workspace)
    assert link.status(ctx.args, ctx.config)["state"] == "prepare-unconfirmed"
    assert link.prepare(ctx.args, ctx.config, ctx.workspace)["state"] == "prepare-unconfirmed"
    ctx.cfn.create_change_set.assert_called_once()
    ctx.cfn.execute_change_set.assert_not_called()

    review = ctx.ready()
    assert review["state"] == "ready-to-apply"
    assert link.status(ctx.args, ctx.config) == review
    assert link.apply(ctx.args, ctx.config, review["review_sha256"])["state"] == "applying"
    ctx.cfn.create_change_set.assert_called_once()
    ctx.cfn.execute_change_set.assert_called_once()


def test_legacy_lost_execute_receipt_reconciles_without_repeating_the_request(legacy):
    ctx = legacy
    review = prepared(ctx)
    execute = ctx.cfn.execute_change_set.side_effect

    def lost_response(**request):
        execute(**request)
        raise EndpointConnectionError(endpoint_url="https://fixture.invalid")

    ctx.cfn.execute_change_set.side_effect = lost_response
    with pytest.raises(EndpointConnectionError):
        link.apply(ctx.args, ctx.config, review["review_sha256"])
    assert link.status(ctx.args, ctx.config)["state"] == "applying"
    with pytest.raises(FleetManagerError, match="already applied"):
        link.apply(ctx.args, ctx.config, review["review_sha256"])
    ctx.cfn.execute_change_set.assert_called_once()
    ctx.secrets.get_secret_value.assert_not_called()

    ctx.complete()
    assert link.status(ctx.args, ctx.config)["state"] == "ready-to-export"
    assert guide.read_json(link.export_connection(ctx.args, ctx.config), private=True) == BUNDLE
    ctx.cfn.execute_change_set.assert_called_once()


@pytest.mark.parametrize("drift", ["open-method", "shadow-route", "wrong-deployment"])
def test_legacy_unverified_live_observer_cannot_be_connected(legacy, drift):
    ctx = legacy
    snapshot = ctx.gateway.get_deployment.return_value
    if drift == "open-method":
        snapshot["apiSummary"]["/management/observer/{proxy+}"]["ANY"]["authorizationType"] = "NONE"
    elif drift == "shadow-route":
        snapshot["apiSummary"]["/management/observer/v1/status"] = {
            "GET": {"authorizationType": "NONE", "apiKeyRequired": False},
        }
    else:
        ctx.gateway.get_stage.return_value["deploymentId"] = "foreign123"
        snapshot["id"] = "foreign123"
    try:
        result = link.status(ctx.args, ctx.config)
    except FleetManagerError as error:
        assert "observer" in str(error).lower() or "deployment" in str(error).lower()
    else:
        assert result["state"] == "blocked"
        assert "observer" in result["message"].lower()
    with pytest.raises(FleetManagerError):
        link.prepare(ctx.args, ctx.config, ctx.workspace)
    ctx.cfn.create_change_set.assert_not_called()
    ctx.cfn.execute_change_set.assert_not_called()


@pytest.mark.parametrize(
    "drift", ["stack", "extra-resource", "template", "live-route", "live-deployment"]
)
def test_legacy_companion_apply_fences_changed_review(legacy, drift):
    ctx = legacy
    result = prepared(ctx)
    if drift == "stack":
        ctx.change["StackId"] += "-wrong"
    elif drift == "extra-resource":
        ctx.change["Changes"].append(
            {
                "Type": "Resource",
                "ResourceChange": {
                    "Action": "Add",
                    "LogicalResourceId": "Extra",
                    "ResourceType": "AWS::IAM::Role",
                },
            }
        )
    elif drift == "template":
        role = ctx.companion_template["Resources"]["PlatformConnectionInvokeRole"]
        role["Properties"]["Path"] = "/unexpected/"
    elif drift == "live-route":
        summary = ctx.gateway.get_deployment.return_value["apiSummary"]
        summary["/management/observer/{proxy+}"]["ANY"]["authorizationType"] = "NONE"
    else:
        ctx.gateway.get_stage.return_value["deploymentId"] = "changed123"
        ctx.gateway.get_deployment.return_value["id"] = "changed123"
    with pytest.raises(FleetManagerError):
        link.apply(ctx.args, ctx.config, result["review_sha256"])
    ctx.cfn.execute_change_set.assert_not_called()
    ctx.secrets.get_secret_value.assert_not_called()

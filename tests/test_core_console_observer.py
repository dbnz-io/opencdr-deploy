import base64
import json
import stat
import zipfile
from argparse import Namespace
from copy import deepcopy
from datetime import UTC, datetime
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError
from test_detection_activation import head, prepare
from test_detection_activation import system as native_system

from opencdr_deploy import (
    artifacts,
    deployment_template,
    detection_activation,
    guided_install,
    guided_members,
    guided_wizard,
    ownership_contract,
    regional_wizard,
)
from opencdr_deploy import core_console_observer as observer
from opencdr_deploy.fleet_api import FleetManagerError

ACCOUNT = "111111111111"
REGION = "us-east-1"
STAGE = "ops-stg"
API_ID = "abcdefghij"
TARGET = {"account_id": ACCOUNT, "region": REGION, "stage": STAGE}
STACK = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/opencdr-{STAGE}/installation-id"
ROLE_NAME = f"opencdr-{STAGE}-{REGION}-console-observer"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/{ROLE_NAME}"
ENDPOINT = f"https://{API_ID}.execute-api.{REGION}.amazonaws.com/{STAGE}"
INVOKE = f"arn:aws:execute-api:{REGION}:{ACCOUNT}:{API_ID}/{STAGE}/GET/management/observer/status"
CHANGE = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:changeSet/opencdr-new/review-id"
BOOTSTRAP = {
    "bootstrap_role_arn": "arn:aws:iam::222222222222:role/console-bootstrap",
    "external_id": "opencdr-v1-" + "1" * 64,
}
METHOD = "ApiGatewayMethodManagementObserverProxyVarGet"
system = native_system
load_prebuilt_release = artifacts.load_release


@pytest.fixture
def template():
    api = observer.API
    root_path = {"Fn::GetAtt": [api, "RootResourceId"]}
    resources = {
        api: {
            "Type": "AWS::ApiGateway::RestApi",
            "Properties": {"EndpointConfiguration": {"Types": ["REGIONAL"]}},
        },
        METHOD: {
            "Type": "AWS::ApiGateway::Method",
            "Properties": {
                "ResourceId": {"Ref": "ApiGatewayResourceManagementObserverProxyVar"},
                "RestApiId": {"Ref": api},
                "AuthorizationType": "AWS_IAM",
                "ApiKeyRequired": False,
                "HttpMethod": "GET",
                "Integration": {
                    "Type": "AWS_PROXY",
                    "Uri": {
                        "Fn::Join": [
                            "",
                            [
                                "lambda/",
                                {"Fn::GetAtt": ["ManagementObserverLambdaFunction", "Arn"]},
                            ],
                        ]
                    },
                },
            },
        },
        "ManagementObserverLambdaFunction": {
            "Type": "AWS::Lambda::Function",
            "Properties": {
                "Handler": "src.handlers.api.lambda_handler",
                "Environment": {"Variables": {"OPENCDR_MANAGEMENT_ACCESS": "observer"}},
            },
        },
        "ApiKey": {"Type": "AWS::ApiGateway::ApiKey", "Properties": {"Enabled": True}},
    }
    for logical, parent, segment in (
        ("ApiGatewayResourceManagement", root_path, "management"),
        (
            "ApiGatewayResourceManagementObserver",
            {"Ref": "ApiGatewayResourceManagement"},
            "observer",
        ),
        (
            "ApiGatewayResourceManagementObserverProxyVar",
            {"Ref": "ApiGatewayResourceManagementObserver"},
            "{proxy+}",
        ),
    ):
        resources[logical] = {
            "Type": "AWS::ApiGateway::Resource",
            "Properties": {"RestApiId": {"Ref": api}, "ParentId": parent, "PathPart": segment},
        }
    return {
        "Resources": resources,
        "Outputs": {"ServiceEndpoint": {"Value": ENDPOINT}},
        "Parameters": {
            "LegacyApiEnabled": {"Type": "String", "Default": "false"},
            "Stage": {"Type": "String"},
            "ArtifactBucket": {"Type": "String"},
            "ArtifactKey": {"Type": "String"},
            "ManagementPrincipalArns": {"Type": "String", "Default": ""},
            "PreserveRoleNames": {"Type": "String", "Default": "false"},
        },
    }


@pytest.fixture
def config(tmp_path, template):
    (tmp_path / "template.json").write_text(json.dumps(template))
    with zipfile.ZipFile(tmp_path / "runtime.zip", "w") as archive:
        archive.writestr("fixture", "not a cloud runtime")
    metadata = {
        "schema": "opencdr.deployment/1",
        "product": "opencdr",
        "version": "1.4.0-test",
        "management_contract_major": 2,
        "files": {
            key: artifacts.sha256((tmp_path / key).read_bytes())
            for key in ("template.json", "runtime.zip")
        },
    }
    raw = json.dumps(metadata).encode()
    (tmp_path / "release.json").write_bytes(raw)
    path = tmp_path / "private-bootstrap.json"
    guided_install.private_write(path, BOOTSTRAP)
    return {
        "mode": "standalone",
        "core": {
            **TARGET,
            "profile": "local-core",
            "release_directory": str(tmp_path),
            "release_sha256": artifacts.sha256(raw),
            "artifact_bucket": "local-artifacts",
            "principal_arns": [],
            "platform_connection_file": str(path),
            "platform_connection_sha256": artifacts.sha256(path.read_bytes()),
        },
    }


def live():
    cfn, iam = Mock(), Mock()
    stack = {
        "StackId": STACK,
        "Parameters": [
            {"ParameterKey": "LegacyApiEnabled", "ParameterValue": "false"},
            {"ParameterKey": observer.BOOTSTRAP, "ParameterValue": BOOTSTRAP["bootstrap_role_arn"]},
            {"ParameterKey": observer.EXTERNAL, "ParameterValue": "****"},
        ],
        "Outputs": [
            {"OutputKey": observer.ROLE_OUTPUT, "OutputValue": ROLE_ARN},
            {"OutputKey": observer.ENDPOINT_OUTPUT, "OutputValue": ENDPOINT},
        ],
    }

    def describe(*, StackName, LogicalResourceId):
        assert StackName == STACK
        role = LogicalResourceId == observer.ROLE
        assert role or LogicalResourceId == observer.API
        return {
            "StackResourceDetail": {
                "LogicalResourceId": LogicalResourceId,
                "StackId": STACK,
                "ResourceType": "AWS::IAM::Role" if role else "AWS::ApiGateway::RestApi",
                "PhysicalResourceId": ROLE_NAME if role else API_ID,
            }
        }

    cfn.describe_stack_resource.side_effect = describe
    iam.get_role.return_value = {
        "Role": {
            "RoleName": ROLE_NAME,
            "Arn": ROLE_ARN,
            "AssumeRolePolicyDocument": observer._trust(
                BOOTSTRAP["bootstrap_role_arn"], BOOTSTRAP["external_id"]
            ),
        }
    }
    iam.list_role_policies.return_value = {"PolicyNames": [observer.POLICY], "IsTruncated": False}
    iam.list_attached_role_policies.return_value = {"AttachedPolicies": [], "IsTruncated": False}
    iam.get_role_policy.return_value = {
        "RoleName": ROLE_NAME,
        "PolicyName": observer.POLICY,
        "PolicyDocument": observer._policy(INVOKE),
    }
    return cfn, iam, stack


def test_materialized_graph_is_health_only_and_keeps_workspace_input_private(template):
    original = deepcopy(template)
    rendered, inputs = observer.materialize_native_observer(template, BOOTSTRAP)
    assert template == original
    assert set(rendered["Resources"]) - set(original["Resources"]) == {observer.ROLE}
    assert rendered["Resources"]["ApiKey"]["Properties"]["Enabled"] is False
    assert inputs["LegacyApiEnabled"] == "false"
    assert rendered["Parameters"][observer.EXTERNAL]["NoEcho"] is True
    assert BOOTSTRAP["external_id"] not in json.dumps(rendered)
    role = rendered["Resources"][observer.ROLE]["Properties"]
    assert role["RoleName"] == {"Fn::Sub": "opencdr-${Stage}-${AWS::Region}-console-observer"}
    assert role["AssumeRolePolicyDocument"] == observer._trust(
        {"Ref": observer.BOOTSTRAP}, {"Ref": observer.EXTERNAL}
    )
    rules = role["Policies"][0]["PolicyDocument"]["Statement"]
    assert rules[0]["Resource"]["Fn::Sub"].endswith("/${Stage}/GET/management/observer/status")
    assert rules[1] == {
        "Effect": "Deny",
        "Action": "execute-api:Invoke",
        "NotResource": rules[0]["Resource"],
    }


@pytest.mark.parametrize(
    "mutate",
    [
        lambda m: m.update(AuthorizationType="NONE"),
        lambda m: m.update(ApiKeyRequired=True),
        lambda m: m.update(HttpMethod="POST"),
        lambda m: m.update(ResourceId={"Ref": "Other"}),
        lambda m: m["Integration"].update(Type="OTHER"),
    ],
)
def test_other_observer_wiring_does_not_provision_a_role(template, mutate):
    mutate(template["Resources"][METHOD]["Properties"])
    with pytest.raises(FleetManagerError, match="supported IAM-only"):
        observer.materialize_native_observer(template, BOOTSTRAP)


def test_guided_plan_pins_exact_private_input_and_keeps_legacy_off(config, tmp_path):
    plan = tmp_path / "install.json"
    config = guided_install.validate_config(config, tmp_path)
    guided_install.plan(config, plan)
    value = json.loads(plan.read_text())
    assert value["core_console_iam_observer"]["observer_role_arn"] == ROLE_ARN
    assert value["direct_console_api_key"]["enabled"] is False
    assert BOOTSTRAP["external_id"] not in plan.read_text()
    config["core"][guided_install.DIRECT_KEY_OPTION] = True
    with pytest.raises(FleetManagerError, match="legacy API-key access"):
        guided_install.validate_config(config, tmp_path)


def test_prepare_creates_review_only_with_pinned_native_observer(config, tmp_path):
    core = config["core"]
    cfn, s3, sts, session = Mock(), Mock(), Mock(), Mock()
    session.client.side_effect = lambda service, **_: {"cloudformation": cfn, "s3": s3, "sts": sts}[
        service
    ]
    sts.get_caller_identity.return_value = {"Account": ACCOUNT}
    cfn.describe_stacks.side_effect = ClientError(
        {
            "Error": {
                "Code": "ValidationError",
                "Message": f"Stack with id opencdr-{STAGE} does not exist",
            }
        },
        "DescribeStacks",
    )
    cfn.create_change_set.return_value = {"Id": "review-only"}
    cfn.describe_change_set.return_value = {"Changes": []}
    result = artifacts.prepare_change(
        Namespace(
            **TARGET,
            directory=tmp_path,
            sha256=core["release_sha256"],
            profile=core["profile"],
            artifact_bucket=core["artifact_bucket"],
            legacy_api=False,
            principal_arn=[],
        ),
        session,
        create_only=True,
        platform_connection=BOOTSTRAP,
    )
    params = {
        row["ParameterKey"]: row["ParameterValue"]
        for row in cfn.create_change_set.call_args.kwargs["Parameters"]
    }
    assert params[observer.EXTERNAL] == BOOTSTRAP["external_id"]
    assert params["LegacyApiEnabled"] == "false"
    assert cfn.create_change_set.call_args.kwargs["ChangeSetType"] == "CREATE"
    assert result["executed"] is False
    assert BOOTSTRAP["external_id"] not in json.dumps(result)
    for upload in s3.put_object.call_args_list:
        assert BOOTSTRAP["external_id"].encode() not in upload.kwargs["Body"]
    cfn.execute_change_set.assert_not_called()


def test_generic_upgrade_cannot_remove_an_installed_observer(
    config, template, tmp_path, monkeypatch
):
    from opencdr_deploy import storage_quarantine

    core = config["core"]
    guided_template, _ = observer.materialize_native_observer(template, BOOTSTRAP)
    cfn, s3, sts, session = Mock(), Mock(), Mock(), Mock()
    session.client.side_effect = lambda service, **_: {"cloudformation": cfn, "s3": s3, "sts": sts}[
        service
    ]
    sts.get_caller_identity.return_value = {"Account": ACCOUNT}
    cfn.describe_stacks.return_value = {"Stacks": [{"StackId": STACK}]}
    cfn.get_template.return_value = {"TemplateBody": guided_template}
    monkeypatch.setattr(storage_quarantine, "require_unlocked", lambda *_: None)
    with pytest.raises(FleetManagerError, match="retains the reviewed observer"):
        artifacts.prepare_change(
            Namespace(
                **TARGET,
                directory=tmp_path,
                sha256=core["release_sha256"],
                profile=core["profile"],
                artifact_bucket=core["artifact_bucket"],
                legacy_api=False,
                principal_arn=[],
            ),
            session,
        )
    s3.put_object.assert_not_called()
    cfn.create_change_set.assert_not_called()


@pytest.fixture
def upgrade(tmp_path, config, template):
    cfn, iam, stack = live()
    s3, sts, session = Mock(), Mock(), Mock()
    services = {"cloudformation": cfn, "s3": s3, "sts": sts, "iam": iam}
    session.client.side_effect = lambda service, **_: services[service]
    sts.get_caller_identity.return_value = {"Account": ACCOUNT}
    stack.update(StackName=f"opencdr-{STAGE}", StackStatus="UPDATE_COMPLETE")
    stack["Parameters"].append({"ParameterKey": "Stage", "ParameterValue": STAGE})
    cfn.describe_stacks.return_value = {"Stacks": [stack]}
    previous, _ = observer.materialize_native_observer(template, BOOTSTRAP)
    review = {
        "Status": "CREATE_COMPLETE",
        "ExecutionStatus": "AVAILABLE",
        "StackId": STACK,
        "StackName": f"opencdr-{STAGE}",
        "Changes": [
            {
                "ResourceChange": {
                    "LogicalResourceId": observer.API,
                    "Action": "Modify",
                    "Replacement": "False",
                }
            }
        ],
    }

    def uploaded_template():
        return json.loads(s3.put_object.call_args.kwargs["Body"])

    def create_change_set(**request):
        review["Parameters"] = deepcopy(request["Parameters"])
        # DescribeChangeSet can redact NoEcho even when it reports a retained value.
        for row in review["Parameters"]:
            if row["ParameterKey"] == observer.EXTERNAL:
                row["ParameterValue"] = "****"
        return {"Id": CHANGE}

    cfn.describe_change_set.return_value = review
    cfn.create_change_set.side_effect = create_change_set
    cfn.get_template.side_effect = lambda **request: {
        "TemplateBody": uploaded_template() if "ChangeSetName" in request else previous
    }
    core = config["core"]
    args = Namespace(
        **TARGET,
        directory=tmp_path,
        sha256=core["release_sha256"],
        profile=core["profile"],
        artifact_bucket=core["artifact_bucket"],
        legacy_api=None,
        principal_arn=None,
        core_console_bootstrap=core["platform_connection_file"],
        core_console_bootstrap_sha256=core["platform_connection_sha256"],
        change_set_arn=CHANGE,
    )
    return args, session, services, stack, previous, uploaded_template, review


def test_reviewed_upgrade_preserves_observer_configuration_and_rechecks_before_apply(upgrade):
    args, session, services, _, previous, proposed, _ = upgrade
    cfn, iam, s3 = (services[service] for service in ("cloudformation", "iam", "s3"))
    result = artifacts.prepare_change(args, session)
    request = cfn.create_change_set.call_args.kwargs
    assert request["ChangeSetType"] == "UPDATE"
    parameters = {row["ParameterKey"]: row for row in request["Parameters"]}
    for name in (observer.BOOTSTRAP, observer.EXTERNAL):
        assert parameters[name] == {"ParameterKey": name, "UsePreviousValue": True}
    assert parameters["LegacyApiEnabled"]["ParameterValue"] == "false"
    assert proposed()["Resources"][observer.ROLE] == previous["Resources"][observer.ROLE]
    assert BOOTSTRAP["external_id"] not in json.dumps(result)
    for upload in s3.put_object.call_args_list:
        assert BOOTSTRAP["external_id"].encode() not in upload.kwargs["Body"]
    cfn.execute_change_set.assert_not_called()

    assert artifacts.execute_change(args, session)["status"] == "started"
    assert iam.get_role.call_count == 2
    cfn.execute_change_set.assert_called_once_with(ChangeSetName=CHANGE)


@pytest.mark.parametrize(
    ("drift", "message"),
    [
        ("template", "observer graph"),
        ("trust", "observer IAM trust"),
        ("hidden", "observer inputs"),
        ("legacy", "IAM-only Core"),
        ("digest", "digest mismatch"),
        ("stack", "upgrade target"),
    ],
)
def test_upgrade_fails_before_creating_a_review_or_upload_on_drift(upgrade, drift, message):
    args, session, services, stack, previous, _, _ = upgrade
    if drift == "template":
        previous["Resources"][observer.ROLE]["Properties"]["Policies"] = []
    elif drift == "trust":
        services["iam"].get_role.return_value["Role"]["AssumeRolePolicyDocument"] = {}
    elif drift == "hidden":
        stack["Parameters"][2]["ParameterValue"] = "opencdr-v1-" + "2" * 64
    elif drift == "legacy":
        args.legacy_api = True
    elif drift == "digest":
        args.core_console_bootstrap_sha256 = "a" * 64
    else:
        stack["StackStatus"] = "UPDATE_IN_PROGRESS"
    with pytest.raises(FleetManagerError, match=message):
        artifacts.prepare_change(args, session)
    services["s3"].put_object.assert_not_called()
    services["cloudformation"].create_change_set.assert_not_called()


@pytest.mark.parametrize(
    ("drift", "message"),
    [
        ("replacement", "replace its observer role or API endpoint"),
        ("use_previous", "retain the original workspace parameters"),
        ("trust", "observer IAM trust"),
        ("generic", "retains the reviewed observer"),
        ("activation", "Pause detection reads"),
    ],
)
def test_execute_rechecks_review_and_pause_before_cloudformation_effect(
    upgrade, monkeypatch, drift, message
):
    args, session, services, _, _, _, review = upgrade
    artifacts.prepare_change(args, session)
    if drift == "replacement":
        additional = {
            "Changes": [
                {"ResourceChange": {"LogicalResourceId": observer.ROLE, "Action": "Remove"}}
            ],
        }
        services["cloudformation"].describe_change_set.side_effect = [
            {**review, "NextToken": "more"},
            additional,
        ]
    elif drift == "use_previous":
        next(row for row in review["Parameters"] if row["ParameterKey"] == observer.EXTERNAL).pop(
            "UsePreviousValue"
        )
    elif drift == "trust":
        services["iam"].get_role.return_value["Role"]["AssumeRolePolicyDocument"] = {}
    elif drift == "generic":
        args.core_console_bootstrap = args.core_console_bootstrap_sha256 = None
    else:

        def revoked(*_):
            raise FleetManagerError("Pause detection reads")

        monkeypatch.setattr(detection_activation, "require_paused", revoked)
    with pytest.raises(FleetManagerError, match=message):
        artifacts.execute_change(args, session)
    services["cloudformation"].execute_change_set.assert_not_called()


def test_source_deploy_cannot_remove_a_workspace_observer(upgrade):
    _, session, services, _, previous, _, _ = upgrade
    # A partial observer graph is unsafe too.
    previous["Resources"].pop(observer.ROLE)
    with pytest.raises(FleetManagerError, match="reviewed prebuilt Core upgrade"):
        ownership_contract.guard_legacy_deployment(session, f"opencdr-{STAGE}")
    services["cloudformation"].create_change_set.assert_not_called()


def test_standalone_upgrade_keeps_observer_access_through_native_pause_and_reactivation(
    system, template, tmp_path, monkeypatch
):
    cfn, iam, stack = live()
    stack.update(
        StackName=f"opencdr-{STAGE}",
        StackStatus="UPDATE_COMPLETE",
        CreationTime=system.stack["CreationTime"],
    )
    stack["Parameters"].append({"ParameterKey": "Stage", "ParameterValue": STAGE})
    system.cfn.describe_stacks.return_value = {"Stacks": [stack]}
    system.cfn.describe_stack_resource.side_effect = cfn.describe_stack_resource.side_effect
    service = system.session.client.side_effect
    system.session.client.side_effect = lambda name, **kwargs: (
        iam if name == "iam" else service(name, **kwargs)
    )
    template["Resources"].update(system.template["Resources"])
    template["Resources"]["ApiGatewayDeployment"] = {"Type": "AWS::ApiGateway::Deployment"}
    function_name = "ManagementObserverLambdaFunction"
    observer_env = template["Resources"][function_name]["Properties"]["Environment"]["Variables"]
    observer_env.update(deepcopy(system.config["Environment"]["Variables"]))
    observer_lambda = {
        **system.config,
        "Handler": "src.handlers.api.lambda_handler",
        "Environment": {"Variables": observer_env},
    }
    system.lambdas.get_function_configuration.side_effect = lambda FunctionName: (
        observer_lambda if FunctionName == "observer-function" else system.config
    )
    system.cfn.list_stack_resources.return_value["StackResourceSummaries"].append(
        {"LogicalResourceId": function_name, "PhysicalResourceId": "observer-function"}
    )
    monkeypatch.setattr(
        artifacts,
        "load_release",
        lambda *_: ({"product": "opencdr", "files": {"runtime.zip": "a" * 64}}, template),
    )
    overlay, values = observer.materialize_native_observer(template, BOOTSTRAP)
    system.cfn.get_template.return_value = {
        "TemplateBody": deployment_template.materialize(overlay, {"Stage": STAGE, **values})
    }
    system.args.stack = f"opencdr-{STAGE}"
    with pytest.raises(FleetManagerError, match="retains the reviewed observer"):
        prepare(system)
    assert not system.args.output.exists()
    path = tmp_path / "workspace-bootstrap.json"
    guided_install.private_write(path, BOOTSTRAP)
    system.args.core_console_bootstrap = path
    system.args.core_console_bootstrap_sha256 = artifacts.sha256(path.read_bytes())
    # The local review must exclude the private input even if an AWS response reveals it.
    stack["Parameters"][2]["ParameterValue"] = BOOTSTRAP["external_id"]
    apply_args, plan = prepare(system)
    assert plan["review"]["core_console_observer"] == {
        "path": str(path),
        "sha256": system.args.core_console_bootstrap_sha256,
    }
    assert BOOTSTRAP["external_id"] not in system.args.output.read_text()
    iam.get_role.return_value["Role"]["AssumeRolePolicyDocument"] = {}
    with pytest.raises(FleetManagerError, match="observer IAM trust"):
        detection_activation.apply(apply_args, system.session)
    assert "activation" not in head(system)
    iam.get_role.return_value["Role"]["AssumeRolePolicyDocument"] = observer._trust(
        BOOTSTRAP["bootstrap_role_arn"], BOOTSTRAP["external_id"]
    )
    stack["Parameters"][2]["ParameterValue"] = "****"
    assert detection_activation.apply(apply_args, system.session)["applied"]
    assert head(system)["activation"]["plan_digest"] == plan["sha256"]

    release = tmp_path / "update"
    release.mkdir()
    runtime_path = release / "runtime.zip"
    with zipfile.ZipFile(runtime_path, "w") as runtime:
        runtime.writestr("fixture", "updated Core runtime")
    runtime_sha256 = artifacts.sha256(runtime_path.read_bytes())
    updated_source = deepcopy(template)
    for function in detection_activation.runtime_functions(updated_source).values():
        function["Environment"]["Variables"]["DETECTION_RUNTIME_ID"] = runtime_sha256
    (release / "template.json").write_text(json.dumps(updated_source))
    manifest = {
        "schema": "opencdr.deployment/1",
        "product": "opencdr",
        "version": "1.4.1-test",
        "management_contract_major": 2,
        "files": {
            name: artifacts.sha256((release / name).read_bytes())
            for name in ("template.json", "runtime.zip")
        },
    }
    raw_manifest = json.dumps(manifest).encode()
    (release / "release.json").write_bytes(raw_manifest)
    release_sha256 = artifacts.sha256(raw_manifest)
    monkeypatch.setattr(artifacts, "load_release", load_prebuilt_release)
    s3 = Mock()
    s3.get_object.side_effect = ClientError({"Error": {"Code": "NoSuchKey"}}, "GetObject")
    secondary_client = system.session.client.side_effect
    system.session.client.side_effect = lambda name, **kwargs: (
        s3 if name == "s3" else secondary_client(name, **kwargs)
    )
    update_args = Namespace(
        **TARGET,
        directory=release,
        sha256=release_sha256,
        profile="dev",
        artifact_bucket="fixture-artifacts",
        legacy_api=None,
        principal_arn=None,
        core_console_bootstrap=path,
        core_console_bootstrap_sha256=system.args.core_console_bootstrap_sha256,
        change_set_arn=CHANGE,
    )
    with pytest.raises(FleetManagerError, match="Pause detection reads"):
        artifacts.prepare_change(update_args, system.session)
    s3.put_object.assert_not_called()
    paused_args = Namespace(
        **{
            **vars(system.args),
            "action": "pause",
            "directory": None,
            "release_sha256": None,
            "core_console_bootstrap": None,
            "core_console_bootstrap_sha256": None,
            "output": tmp_path / "pause.json",
        }
    )
    paused = detection_activation.plan(paused_args, system.session)
    assert detection_activation.apply(
        Namespace(**{**vars(apply_args), "plan": paused_args.output, "sha256": paused["sha256"]}),
        system.session,
    )["applied"]
    assert "activation" not in head(system)

    def request_update(**kwargs):
        system.cfn.describe_change_set.return_value = {
            "Status": "CREATE_COMPLETE",
            "ExecutionStatus": "AVAILABLE",
            "StackId": STACK,
            "StackName": stack["StackName"],
            "Parameters": kwargs["Parameters"],
            "Changes": [],
        }
        return {"Id": CHANGE}

    system.cfn.create_change_set.side_effect = request_update
    artifacts.prepare_change(update_args, system.session)
    uploaded = json.loads(s3.put_object.call_args.kwargs["Body"])
    live_template = system.cfn.get_template.return_value["TemplateBody"]
    system.cfn.get_template.side_effect = lambda **kwargs: {
        "TemplateBody": uploaded if "ChangeSetName" in kwargs else live_template
    }
    artifacts.execute_change(update_args, system.session)
    system.cfn.execute_change_set.assert_called_once_with(ChangeSetName=CHANGE)
    assert head(system)["deployment_pending"] == CHANGE
    assert "activation" not in head(system)

    with pytest.raises(FleetManagerError, match="reviewed deployment has not completed"):
        detection_activation.observe(system.session, system.args.stack, "pause")
    stack["ChangeSetId"] = CHANGE
    live_template = uploaded
    previous = {row["ParameterKey"]: row["ParameterValue"] for row in stack["Parameters"]}
    stack["Parameters"] = [
        {
            "ParameterKey": row["ParameterKey"],
            "ParameterValue": (
                previous[row["ParameterKey"]]
                if row.get("UsePreviousValue")
                else row["ParameterValue"]
            ),
        }
        for row in system.cfn.describe_change_set.return_value["Parameters"]
    ]
    system.args.directory = release
    system.args.release_sha256 = release_sha256
    system.args.output = tmp_path / "reactivate.json"
    for config in (system.config, observer_lambda):
        config["CodeSha256"] = base64.b64encode(bytes.fromhex(runtime_sha256)).decode()
        config["Environment"]["Variables"]["DETECTION_RUNTIME_ID"] = runtime_sha256
        config["RevisionId"] = "updated"
    stack["LastUpdatedTime"] = datetime(2026, 1, 1, 1, 30, tzinfo=UTC)
    with pytest.raises(FleetManagerError, match="fresh backfill"):
        prepare(system)
    system.ddb.put_item(
        TableName="feed",
        Item=detection_activation.encode(
            {**system.job, "pk": "backfill#after-update", "created_at": "2026-01-01T02:00:00+00:00"}
        ),
    )
    system.args.backfill_id = "after-update"
    next_args, next_plan = prepare(system)
    assert detection_activation.apply(next_args, system.session)["applied"]
    final = head(system)
    assert "deployment_pending" not in final
    assert final["activation"]["plan_digest"] == next_plan["sha256"]
    assert final["activation"]["runtime_sha256"] == runtime_sha256


def test_wizard_does_not_offer_legacy_keys_with_a_workspace_bootstrap(
    config, tmp_path, monkeypatch
):
    core = dict(config["core"])
    workspace_input = {key: core.pop(key) for key in guided_install.PLATFORM_FIELDS}
    monkeypatch.setattr(guided_wizard, "terminal", lambda: None)
    choices = {
        "Installation scope": "standalone",
        "Fleet Manager": regional_wizard.INDEPENDENT,
        regional_wizard.CORE_LAYOUT_PROMPT: regional_wizard.REGIONAL,
    }
    monkeypatch.setattr(guided_wizard, "choose", lambda label, _: choices[label])
    monkeypatch.setattr(guided_wizard, "selected_profile", lambda _: core["profile"])
    monkeypatch.setattr(
        guided_wizard,
        "identity_input",
        lambda *_, **__: (
            Namespace(region_name=REGION),
            ACCOUNT,
        ),
    )
    monkeypatch.setattr(
        regional_wizard.regional_preflight,
        "discover",
        lambda *_: {
            "regions": [{"region": REGION, "state": "enabled"}],
        },
    )
    monkeypatch.setattr(
        regional_wizard.regional_preflight,
        "check",
        lambda *_, **__: {
            "regions": [{"region": REGION, "state": "available", "checks": []}],
        },
    )

    def standalone_release(part, target, *, stackset):
        assert part == "core" and not stackset
        return core["release_directory"], core["release_sha256"]

    monkeypatch.setattr(guided_wizard, "release", standalone_release)
    monkeypatch.setattr(guided_wizard, "deployment_input", lambda *_, **__: (core, None))
    monkeypatch.setattr(guided_install, "inspect_local", lambda _: {"profiles": ["local-core"]})
    monkeypatch.setattr(guided_wizard, "bootstrap_input", lambda product: workspace_input)
    path = tmp_path / "wizard.json"
    answers = {
        "Regions to monitor, separated by commas or spaces (or all-enabled)": REGION,
        guided_wizard.CORE_STAGE_PROMPT: STAGE,
        "Additional exact IAM role ARNs, separated by spaces (optional)": "",
        "New path for the private regional installation plan": str(path),
        "Review the first regional deployment now? Type yes": "no",
    }

    def ask(label, default=None):
        assert "legacy API-key" not in label
        return answers[label]

    monkeypatch.setattr(guided_wizard, "ask", ask)
    result = regional_wizard.start(tmp_path)
    reviewed = regional_wizard.regional_install.open_parent(
        Namespace(plan=path, plan_sha256=result["plan_sha256"])
    )[1]
    child, _ = regional_wizard.regional_install.receipt_for(
        Namespace(plan=path, plan_sha256=result["plan_sha256"]),
        reviewed,
        reviewed["cohorts"][0],
        create=True,
    )
    assert (
        guided_install.read_json(child.plan, child.plan_sha256)["direct_console_api_key"]["enabled"]
        is False
    )


def test_verified_export_uses_the_iam_bundle_and_private_local_custody(
    tmp_path, config, monkeypatch, capsys
):
    cfn, iam, stack = live()
    monkeypatch.setattr(
        guided_members, "activation_readback", lambda *_: {"active": True, "endpoint": ENDPOINT}
    )
    monkeypatch.setattr(guided_install, "read_review", lambda *_: {"stack_id": STACK})
    monkeypatch.setattr(guided_install, "verify_stack", lambda *_: (cfn, stack, True))
    session = object()
    monkeypatch.setattr(guided_install, "own_session", lambda *_: session)

    def client(ownership, service):
        assert ownership is session and service == "iam"
        return iam

    monkeypatch.setattr(guided_install, "aws_client", client)
    path = tmp_path / "connection.json"
    result = guided_install.connection(
        Namespace(plan=tmp_path / "install.json", plan_sha256="a" * 64, profile=None, output=path),
        config,
    )
    assert json.loads(path.read_text()) == {
        "schema": "opencdr.core-iam-connection/v1",
        "endpoint": ENDPOINT,
        "accountId": ACCOUNT,
        "region": REGION,
        "stage": STAGE,
        "roleArn": ROLE_ARN,
        "externalId": BOOTSTRAP["external_id"],
    }
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert result["console_api_key_route_enabled"] is False
    assert BOOTSTRAP["external_id"] not in json.dumps(result)
    assert BOOTSTRAP["external_id"] not in capsys.readouterr().out


@pytest.mark.parametrize(
    "mutate",
    [
        lambda iam, stack: stack["Outputs"][1].update(OutputValue="https://example.invalid"),
        lambda iam, stack: stack["Outputs"][0].update(OutputValue=ROLE_ARN + "-other"),
        lambda iam, stack: stack["Parameters"][0].update(ParameterValue="true"),
        lambda iam, stack: iam.get_role.return_value["Role"].update(AssumeRolePolicyDocument={}),
        lambda iam, stack: iam.list_role_policies.return_value["PolicyNames"].append("Unexpected"),
        lambda iam, stack: iam.get_role_policy.return_value.update(PolicyDocument={}),
    ],
)
def test_export_rejects_drift_in_live_scope_or_permissions(mutate):
    cfn, iam, stack = live()
    mutate(iam, stack)
    with pytest.raises(FleetManagerError, match="observer"):
        observer.connection_bundle(cfn, iam, stack, TARGET, BOOTSTRAP, ENDPOINT)

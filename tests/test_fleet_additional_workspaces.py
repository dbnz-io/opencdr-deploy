"""An already connected Fleet can add another read-only workspace independently."""

import json
from copy import deepcopy
from pathlib import Path

import pytest
from test_fleet_control_plane import (
    BOOTSTRAP,
    BUNDLE,
    SECRET_ARN,
    STACK_ID,
    bootstrap_file,
    native_template,
    prepared,
)
from test_fleet_control_plane import installed as installed_fixture
from test_fleet_control_plane import legacy as legacy_fixture
from test_fleet_control_plane import pinned_release as pinned_release_fixture
from test_fleet_control_plane import setup as setup_fixture

from opencdr_deploy import fleet_control_plane as link
from opencdr_deploy import fleet_workspace_companion as grants
from opencdr_deploy import guided_install as guide
from opencdr_deploy.fleet_api import FleetManagerError

installed = installed_fixture
legacy = legacy_fixture
pinned_release = pinned_release_fixture
setup = setup_fixture
SECOND = {**BOOTSTRAP, "external_id": "opencdr-v1-" + "b" * 64}
SECOND_SECRET = SECRET_ARN + "-second"
SECOND_BUNDLE = {
    **BUNDLE,
    "roleArn": BUNDLE["roleArn"] + "-second",
    "externalId": SECOND["external_id"],
}


def choose(ctx, pair=SECOND):
    return grants.additional_args(
        ctx.args, ctx.config, pair["bootstrap_role_arn"], pair["external_id"]
    )


def _native_parent(ctx):
    template = native_template()
    template["Resources"].update(ctx.template["Resources"])
    template["Outputs"].update(ctx.template["Outputs"])
    ctx.template = template
    ctx.stack["Parameters"].extend(
        [
            {"ParameterKey": link.BOOTSTRAP, "ParameterValue": BOOTSTRAP["bootstrap_role_arn"]},
            {"ParameterKey": link.EXTERNAL, "ParameterValue": "****"},
            {"ParameterKey": "StackSetEvidenceObject", "ParameterValue": ""},
        ]
    )
    ctx.stack["Outputs"].append({"OutputKey": link.OUTPUT, "OutputValue": SECRET_ARN})
    review = guide.read_json(ctx.original_review, private=True)
    review["template_sha256"] = link.digest(template)
    ctx.original_review.write_bytes(guide.encode(review))
    return ctx.stack


def _legacy_parent(ctx):
    review = prepared(ctx)
    link.apply(ctx.args, ctx.config, review["review_sha256"])
    ctx.complete()
    # Keep the first companion addressable while the fixture simulates a second CREATE.
    first = deepcopy(ctx.remote)
    template = deepcopy(ctx.companion_template)
    ctx.remote.clear()
    ctx.companion_template.clear()
    ctx.change.clear()
    describe = ctx.cfn.describe_stacks.side_effect
    get_template = ctx.cfn.get_template.side_effect

    def stacks(StackName):
        if StackName in {first["StackId"], first["StackName"]}:
            return {"Stacks": [first]}
        return describe(StackName)

    def templates(**kwargs):
        if kwargs.get("StackName") == first["StackId"]:
            return {"TemplateBody": template}
        return get_template(**kwargs)

    ctx.cfn.describe_stacks.side_effect = stacks
    ctx.cfn.get_template.side_effect = templates
    return first


@pytest.fixture(params=["legacy", "native"])
def connected(legacy, request, tmp_path):
    ctx = legacy
    first = _legacy_parent(ctx) if request.param == "legacy" else _native_parent(ctx)
    resource = ctx.cfn.describe_stack_resource.side_effect

    def resources(StackName, LogicalResourceId):
        if LogicalResourceId not in (link.ROLE, link.SECRET):
            return resource(StackName, LogicalResourceId)
        original = StackName == first["StackId"]
        assert original or StackName == ctx.remote["StackId"]
        kind, ident = {
            link.ROLE: ("AWS::IAM::Role", "observer" if original else "observer-second"),
            link.SECRET: ("AWS::SecretsManager::Secret", SECRET_ARN if original else SECOND_SECRET),
        }[LogicalResourceId]
        return {
            "StackResourceDetail": {
                "StackId": StackName,
                "LogicalResourceId": LogicalResourceId,
                "ResourceType": kind,
                "PhysicalResourceId": ident,
            }
        }

    def secret(SecretId):
        if SecretId == SECOND_SECRET:
            return {"ARN": SecretId, "SecretString": json.dumps(SECOND_BUNDLE)}
        assert SecretId == SECRET_ARN
        return ctx.secrets.get_secret_value.return_value

    def role(RoleName):
        if RoleName == "observer-second":
            return {
                "Role": {
                    "Arn": SECOND_BUNDLE["roleArn"],
                    "AssumeRolePolicyDocument": link._trust(
                        SECOND["bootstrap_role_arn"], SECOND["external_id"]
                    ),
                }
            }
        assert RoleName == "observer"
        return ctx.iam.get_role.return_value

    ctx.cfn.describe_stack_resource.side_effect = resources
    ctx.secrets.get_secret_value.side_effect = secret
    ctx.iam.get_role.side_effect = role
    ctx.iam.get_role_policy.side_effect = lambda **kw: {
        **ctx.iam.get_role_policy.return_value,
        "RoleName": kw["RoleName"],
    }
    ctx.first_file = Path(link.export_connection(ctx.args, ctx.config))
    assert guide.read_json(ctx.first_file, private=True) == BUNDLE
    ctx.second_input = bootstrap_file(tmp_path, SECOND, name="second.json")
    ctx.cfn.reset_mock()
    return ctx


def test_separate_workspace_creation_and_resumption(connected, tmp_path):
    ctx = connected
    original = {p: p.read_bytes() for p in tmp_path.glob(ctx.args.plan.name + "*")}
    fleet = deepcopy(ctx.stack)
    selected = choose(ctx)
    second_name = grants.companion_name(STACK_ID, selected.workspace_sha256)
    assert selected.plan == ctx.args.plan
    assert link.status(selected, ctx.config)["state"] == "ready-to-configure"
    assert link.prepare(selected, ctx.config, ctx.second_input)["state"] == "preparing"
    request = ctx.cfn.create_change_set.call_args.kwargs
    assert request["StackName"] == second_name != grants.companion_name(STACK_ID)
    assert request["ChangeSetType"] == "CREATE"
    assert set(ctx.companion_template["Resources"]) == {link.ROLE, link.SECRET}
    assert link.handoff_status(selected, ctx.config) == "setup-started"
    ctx.change.update(Status="CREATE_COMPLETE", ExecutionStatus="AVAILABLE")
    review = link.status(choose(ctx), ctx.config)
    assert review["state"] == "ready-to-apply"
    assert link.prepare(choose(ctx), ctx.config, ctx.second_input) == review
    assert link.apply(choose(ctx), ctx.config, review["review_sha256"])["state"] == "applying"
    ctx.complete()
    ctx.remote["Outputs"][0]["OutputValue"] = SECOND_SECRET
    assert link.status(choose(ctx), ctx.config)["state"] == "ready-to-export"
    assert all(
        SECOND["external_id"] not in p.read_text() for p in tmp_path.glob("*control-plane*.json")
    )
    saved = Path(link.export_connection(choose(ctx), ctx.config))
    assert saved != ctx.first_file and second_name in saved.name
    assert saved.stat().st_mode & 0o777 == 0o600
    assert guide.read_json(saved, private=True) == SECOND_BUNDLE
    assert link.handoff_status(choose(ctx), ctx.config) == "file-ready-to-import"
    assert link.export_connection(choose(ctx), ctx.config) == str(saved)
    assert link.export_connection(ctx.args, ctx.config) == str(ctx.first_file)
    assert ctx.stack == fleet
    assert all(path.read_bytes() == body for path, body in original.items())
    ctx.cfn.create_change_set.assert_called_once()
    ctx.cfn.execute_change_set.assert_called_once()
    ctx.cfn.update_stack.assert_not_called()
    ctx.cfn.delete_stack.assert_not_called()


def test_workspace_identity_requires_the_exact_pair_and_fleet(connected):
    ctx = connected
    with pytest.raises(FleetManagerError, match="already connected"):
        choose(ctx, BOOTSTRAP)
    selected = choose(ctx)
    other_role = {**BOOTSTRAP, "bootstrap_role_arn": BOOTSTRAP["bootstrap_role_arn"] + "-other"}
    assert grants.journal_plan(choose(ctx, other_role)) != grants.journal_plan(selected)
    with pytest.raises(FleetManagerError, match="same Role ARN"):
        link.prepare(selected, ctx.config, ctx.workspace)
    selected.workspace_stack_id = STACK_ID + "-replacement"
    with pytest.raises(FleetManagerError, match="another Fleet"):
        link.prepare(selected, ctx.config, ctx.second_input)
    ctx.cfn.create_change_set.assert_not_called()


@pytest.mark.parametrize("when", ["select", "prepare", "apply"])
def test_original_connection_is_verified_before_each_write(connected, when):
    ctx = connected
    if when != "select":
        selected = choose(ctx)
    if when == "apply":
        link.prepare(selected, ctx.config, ctx.second_input)
        ctx.change.update(Status="CREATE_COMPLETE", ExecutionStatus="AVAILABLE")
        review = link.status(selected, ctx.config)
    ctx.iam.get_role.return_value["Role"]["AssumeRolePolicyDocument"] = {}
    with pytest.raises(FleetManagerError):
        if when == "select":
            choose(ctx)
        elif when == "prepare":
            link.prepare(selected, ctx.config, ctx.second_input)
        else:
            link.apply(selected, ctx.config, review["review_sha256"])
    assert ctx.cfn.create_change_set.call_count == int(when == "apply")
    ctx.cfn.execute_change_set.assert_not_called()


def test_wrong_original_export_blocks_selection(connected):
    ctx = connected
    ctx.first_file.write_bytes(guide.encode(SECOND_BUNDLE))
    with pytest.raises(FleetManagerError, match="original workspace file"):
        choose(ctx)
    ctx.cfn.create_change_set.assert_not_called()


def test_unconnected_fleet_cannot_skip_first_workspace(legacy):
    with pytest.raises(FleetManagerError, match="Configure and verify"):
        choose(legacy)
    legacy.cfn.create_change_set.assert_not_called()


def test_uncertain_responses_resume_only_the_selected_operation(connected):
    ctx = connected
    create = ctx.cfn.create_change_set.side_effect
    execute = ctx.cfn.execute_change_set.side_effect

    def lost_create(**request):
        create(**request)
        raise TimeoutError

    def lost_execution(**request):
        execute(**request)
        raise TimeoutError

    ctx.cfn.create_change_set.side_effect = lost_create
    ctx.cfn.execute_change_set.side_effect = lost_execution
    with pytest.raises(TimeoutError):
        link.prepare(choose(ctx), ctx.config, ctx.second_input)
    assert link.prepare(choose(ctx), ctx.config, ctx.second_input)["state"] == "prepare-unconfirmed"
    assert link.handoff_status(ctx.args, ctx.config) == "file-ready-to-import"
    ctx.change.update(Status="CREATE_COMPLETE", ExecutionStatus="AVAILABLE")
    review = link.status(choose(ctx), ctx.config)
    assert review["state"] == "ready-to-apply"
    with pytest.raises(TimeoutError):
        link.apply(choose(ctx), ctx.config, review["review_sha256"])
    assert link.status(choose(ctx), ctx.config)["state"] == "applying"
    with pytest.raises(FleetManagerError, match="already applied"):
        link.apply(choose(ctx), ctx.config, review["review_sha256"])
    ctx.cfn.create_change_set.assert_called_once()
    ctx.cfn.execute_change_set.assert_called_once()


@pytest.mark.parametrize("field", ["workspace_sha256", "parent_sha256"])
def test_mismatched_journal_cannot_apply(connected, field):
    ctx = connected
    selected = choose(ctx)
    link.prepare(selected, ctx.config, ctx.second_input)
    ctx.change.update(Status="CREATE_COMPLETE", ExecutionStatus="AVAILABLE")
    review = link.status(selected, ctx.config)
    path = link._path(selected, "attempt")
    attempt = guide.read_json(path, private=True)
    record = attempt if field == "workspace_sha256" else attempt["companion"]
    record[field] = "0" * 64
    path.write_bytes(guide.encode(attempt))
    with pytest.raises(FleetManagerError, match="saved workspace review differs"):
        link.apply(choose(ctx), ctx.config, review["review_sha256"])
    ctx.cfn.execute_change_set.assert_not_called()
    assert link.handoff_status(ctx.args, ctx.config) == "file-ready-to-import"

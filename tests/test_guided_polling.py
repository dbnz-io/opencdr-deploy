"""Exercise the wizard, on-disk receipts, AWS request shape and both approvals."""

from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from test_artifacts import fleet_notifications
from test_guided_collection import NAME, ROUTE, _paused, saved  # noqa: F401
from test_guided_fleet_reuse import (
    FLEET_STACK,
    FLEET_URL,
    Response,
    fleet,  # noqa: F401
)
from test_guided_install import PIN, pinned_release  # noqa: F401

from opencdr_deploy import fleet_api, fleet_installation, fleet_wizard, guided_packages
from opencdr_deploy import guided_install as guide
from opencdr_deploy import guided_polling as poll
from opencdr_deploy import guided_wizard as wizard
from opencdr_deploy.deployment_template import digest

LAMBDA = "DetectionPollLambdaFunction"
SCHEDULE = "DetectionScheduleLambdaFunction"


def _template():
    function = {
        "Type": poll.FUNCTION,
        "Properties": {
            "Environment": {"Variables": {"DETECTION_POLLING_ENABLED": {"Ref": poll.SETTING}}}
        },
    }
    return {
        "Conditions": {poll.SETTING: {"Fn::Equals": [{"Ref": poll.SETTING}, "true"]}},
        "Resources": {
            poll.RULE: {
                "Type": poll.RULE_TYPE,
                "Properties": {"State": {"Fn::If": [poll.SETTING, "ENABLED", "DISABLED"]}},
            },
            SCHEDULE: function,
            LAMBDA: function,
        },
    }


@pytest.fixture
def setup(fleet, saved, monkeypatch, tmp_path, request):  # noqa: F811
    _, services, _, _ = fleet
    target = {
        **guide.part_scope(saved.config["fleet"]),
        "principal_arns": [],
        "artifact_bucket": "test-artifacts",
        "release_directory": str(tmp_path / "fleet"),
        "release_sha256": PIN,
    }
    config = guide.validate_config({"mode": "fleet", "fleet": target}, tmp_path)
    reference = guide.plan(config, tmp_path / "fleet.json")
    args = fleet_wizard.plan_args(reference)
    template = _template()
    settings = None
    if getattr(request, "param", None) == "notifications":
        template["Resources"].update(delivery_resources())
        settings = {
            "deployment": {
                "account_id": target["account_id"],
                "home_region": target["region"],
                "stage": target["stage"],
            },
            "version": 1,
            "supported": ["slack"],
            "revision": 1,
            "owner_review_required": False,
            "collection_enabled": False,
            "channels": [{"channel": "slack", "agents": ["*"], "severities": ["HIGH"]}],
        }
    guide.private_write(
        guide.companion(args.plan, "fleet", "review.json"),
        {
            "schema": guide.REVIEW_SCHEMA,
            "kind": "changeset",
            "target": guide.part_scope(target),
            "plan_sha256": args.plan_sha256,
            "release_sha256": PIN,
            "part": "fleet",
            "change_set_name": guide.review_name(args.plan_sha256, "fleet"),
            "stack_id": FLEET_STACK,
            "template_sha256": digest(template),
        },
    )
    guide.private_write(
        fleet_installation.local_path(args),
        fleet_installation._installation(args, target, FLEET_STACK, FLEET_URL),
    )
    initial = dict(saved.status)
    _paused(saved)
    saved.agent["rev"] = 1
    saved.stack["Parameters"].append(
        {"ParameterKey": "PlatformExternalId", "ParameterValue": "****"}
    )
    api = fleet_api.open_request
    context = {
        "agent_id": NAME,
        "expected_registration_rev": 1,
        "expected_generation": 0,
        "previous_consumer_id": None,
        "previous_checkpoint": {
            "sequence": 0,
            "principal": None,
            "receipt_id": None,
            "cursor": None,
        },
    }

    def get(request, **kwargs):
        assert request.get_method() == "GET"
        if request.full_url.endswith("/v1/notifications"):
            assert settings is not None
            return Response(200, settings)
        if request.full_url.endswith(ROUTE + "/detections/recover"):
            return Response(200, context)
        return api(request, **kwargs)

    monkeypatch.setattr(fleet_api, "open_request", get)
    services["dynamodb"] = ddb = Mock()
    registry = {"id": {"S": "AGENT#" + NAME}, "agent_id": {"S": NAME}, "rev": {"N": "1"}}
    ddb.scan.return_value = {"Items": [registry]}
    cfn = services["cloudformation"]
    resource = cfn.describe_stack_resource.side_effect

    def describe(StackName, LogicalResourceId):
        if LogicalResourceId == "RegistryTable":
            return {
                "StackResourceDetail": {
                    "StackId": StackName,
                    "LogicalResourceId": LogicalResourceId,
                    "PhysicalResourceId": "registry",
                    "ResourceType": "AWS::DynamoDB::Table",
                }
            }
        return resource(StackName, LogicalResourceId)

    cfn.describe_stack_resource.side_effect = describe
    cfn.get_template.return_value = {"TemplateBody": template}
    proof = Mock(return_value={"stack_id": "physical-core", "consumer": "original"})
    monkeypatch.setattr(poll.guided_consumer, "verify_fresh", proof)
    monkeypatch.setattr(poll.time, "sleep", lambda *_: None)
    change = {}

    def create(**kwargs):
        arn = FLEET_STACK.split(":stack/")[0] + ":changeSet/" + kwargs["ChangeSetName"] + "/123"
        change.update(
            StackId=FLEET_STACK,
            ChangeSetId=arn,
            ChangeSetName=kwargs["ChangeSetName"],
            Description=kwargs["Description"],
            Status="CREATE_COMPLETE",
            ExecutionStatus="AVAILABLE",
            Parameters=deepcopy(kwargs["Parameters"]),
            Changes=[
                {
                    "Type": "Resource",
                    "ResourceChange": {
                        "Action": "Modify",
                        "LogicalResourceId": name,
                        "ResourceType": kind,
                        "Replacement": "False",
                        "Scope": ["Properties"],
                        "Details": [
                            {
                                "Target": {
                                    "Name": {
                                        poll.RULE: "State",
                                        poll.NOTIFICATION_MAPPING: "Enabled",
                                    }.get(name, "Environment")
                                }
                            }
                        ],
                    },
                }
                for name, kind in poll._resources(template).items()
            ],
        )
        return {"StackId": FLEET_STACK, "Id": arn}

    def execute(**kwargs):
        assert kwargs["ChangeSetName"] == change["ChangeSetId"]
        assert kwargs["StackName"] == FLEET_STACK
        assert kwargs["ClientRequestToken"] == change["ChangeSetName"]
        saved.stack["Parameters"][0]["ParameterValue"] = "true"
        saved.stack["ChangeSetId"] = change["ChangeSetId"]
        change["ExecutionStatus"] = "EXECUTE_COMPLETE"
        saved.status.update(initial, registration_rev=1, verified_registration_rev=1)

    cfn.create_change_set.side_effect = create
    cfn.describe_change_set.side_effect = lambda **kwargs: deepcopy(change)
    cfn.execute_change_set.side_effect = execute

    packages = Mock()
    monkeypatch.setattr(guided_packages, "offer", packages)

    def run(*answers):
        prompts = []
        values = iter(answers)

        def read(label):
            prompts.append(label)
            value = next(values)
            return value() if callable(value) else value

        monkeypatch.setattr("builtins.input", read)
        wizard._after_core(saved.summary, fleet_reference=reference)
        return prompts

    return SimpleNamespace(
        cfn=cfn,
        packages=packages,
        ddb=ddb,
        data=saved,
        run=run,
        change=change,
        proof=proof,
        registry=registry,
        context=context,
        settings=settings,
        reference=reference,
        template=template,
    )


def test_from_installer_to_verified_collection(setup, capsys):
    s = setup
    assert len(s.run("yes", "details", "yes")) == 3
    assert s.proof.call_count == 2
    assert s.ddb.scan.call_args.kwargs["ConsistentRead"] is True
    cfn = s.cfn
    cfn.create_change_set.assert_called_once()
    cfn.execute_change_set.assert_called_once()
    params = cfn.create_change_set.call_args.kwargs
    assert params["StackName"] == FLEET_STACK
    assert params["UsePreviousTemplate"] is True
    assert params["Parameters"] == [
        {"ParameterKey": poll.SETTING, "ParameterValue": "true"},
        {"ParameterKey": "PlatformExternalId", "UsePreviousValue": True},
    ]
    assert s.data.summary["fleet_polling"] == "enabled"
    assert s.data.summary["targets"][0]["collection"] == "verified"
    s.packages.assert_called_once_with(s.data.summary)
    output = " ".join(capsys.readouterr().out.split())
    assert "future enabled IAM agents" in output and "Fleet collection verified" in output
    assert "****" not in output
    assert s.run() == []
    cfn.execute_change_set.assert_called_once()


@pytest.mark.parametrize("answer", ["no", ""])
def test_decline_skips_polling_but_still_offers_detection_packages(setup, answer):
    assert len(setup.run(answer)) == 1
    setup.cfn.create_change_set.assert_not_called()
    setup.cfn.execute_change_set.assert_not_called()
    assert setup.data.summary["setup"] == "complete"
    setup.packages.assert_called_once_with(setup.data.summary)


@pytest.mark.parametrize("answer", ["/exit", "/back", EOFError, KeyboardInterrupt])
def test_leaving_collection_stops_before_detection_packages(setup, answer):
    reply = Mock(side_effect=answer) if isinstance(answer, type) else answer
    assert len(setup.run(reply)) == 1
    setup.cfn.create_change_set.assert_not_called()
    setup.cfn.execute_change_set.assert_not_called()
    setup.packages.assert_not_called()
    assert setup.data.summary["setup"] == "paused"


def test_interrupting_existing_collection_monitor_pauses_before_packages(setup, monkeypatch):
    setup.data.stack["Parameters"][0]["ParameterValue"] = "true"
    setup.data.status.update(enabled=True, state="catching_up")
    wait = Mock(side_effect=KeyboardInterrupt)
    monkeypatch.setattr(poll, "_wait_for_collection", wait)
    assert setup.run() == []
    wait.assert_called_once_with(setup.data.summary)
    setup.packages.assert_not_called()
    assert setup.data.summary["setup"] == "paused"
    assert setup.data.summary["fleet_polling"] == "enabled"


def test_resume_after_declining_execution(setup):
    setup.run("yes", "no")
    setup.packages.assert_called_once_with(setup.data.summary)
    setup.cfn.execute_change_set.assert_not_called()
    assert len(setup.run("yes")) == 1
    setup.cfn.create_change_set.assert_called_once()
    setup.cfn.execute_change_set.assert_called_once()


@pytest.mark.parametrize(
    "change",
    [
        "secret",
        "resource",
        "replace",
        "new-page",
        "parameter",
        "scope",
        "agent",
        "consumer",
        "shared",
        "checkpoint",
        "lease",
        "raw-table",
        "template",
        "changed-type",
    ],
)
def test_drift_at_final_approval_blocks_execution(setup, change):
    s = setup

    def answer():
        changes = s.change["Changes"]
        row = changes[0]["ResourceChange"]
        if change == "secret":
            s.change["Parameters"][1] = {
                "ParameterKey": "PlatformExternalId",
                "ParameterValue": "X",
            }
        elif change == "resource":
            row["Action"] = "Remove"
        elif change == "replace":
            row["Replacement"] = "Conditional"
        elif change == "new-page":
            s.change["NextToken"] = "bad"
        elif change == "parameter":
            s.change["Parameters"][0]["ParameterValue"] = "false"
        elif change == "scope":
            row["Details"][0]["Target"]["Name"] = "Role"
        elif change == "agent":
            s.data.agent["rev"] = 2
        elif change == "consumer":
            s.proof.return_value = {"consumer": "other"}
        elif change == "shared":
            s.data.rows.append({"agent": {"agent_id": "unrelated"}})
        elif change == "checkpoint":
            s.context["previous_checkpoint"]["receipt_id"] = "pending"
        elif change == "lease":
            s.registry["detection_token"] = {"S": "pending"}
        elif change == "raw-table":
            s.ddb.scan.return_value["Items"].append(
                {"id": {"S": "AGENT#new"}, "agent_id": {"S": "new"}, "rev": {"N": "1"}}
            )
        elif change == "template":
            s.template["Resources"][poll.RULE]["Properties"]["State"] = "ENABLED"
        elif change == "changed-type":
            row["ResourceType"] = "AWS::IAM::Role"
        return "yes"

    s.run("yes", answer)
    s.cfn.create_change_set.assert_called_once()
    s.cfn.execute_change_set.assert_not_called()
    assert s.data.summary["targets"][0]["collection"] == "paused"


def test_unknown_apply_only_checks_original(setup, capsys):
    setup.cfn.execute_change_set.side_effect = TimeoutError("lost reply")
    setup.run("yes", "yes")
    assert setup.run() == []
    setup.cfn.execute_change_set.assert_called_once()
    setup.cfn.create_change_set.assert_called_once()
    assert "outcome is unknown" in " ".join(capsys.readouterr().out.split())
    assert setup.data.summary["targets"][0]["collection"] == "paused"


def test_lost_preparation_attaches_to_same_change(setup):
    create = setup.cfn.create_change_set.side_effect

    def lost(**kwargs):
        create(**kwargs)
        raise TimeoutError("lost reply")

    setup.cfn.create_change_set.side_effect = lost
    setup.run("yes")
    setup.run("yes")
    setup.cfn.create_change_set.assert_called_once()
    setup.cfn.execute_change_set.assert_called_once()


def test_enabled_and_unconfirmed_collection_are_distinct(setup, capsys):
    execute = setup.cfn.execute_change_set.side_effect

    def pending(**kwargs):
        execute(**kwargs)
        setup.data.status.update(receipt_pending=True)

    setup.cfn.execute_change_set.side_effect = pending
    setup.run("yes", "yes")
    assert setup.data.summary["fleet_polling"] == "enabled"
    assert setup.data.summary["targets"][0]["collection"] == "receipt pending"
    assert "Fleet collection verified" not in capsys.readouterr().out


@pytest.mark.parametrize("lost", ["executed", "unrelated", "wrong-review", "wrong-principal"])
def test_resumed_update_before_fresh_checks(setup, lost, monkeypatch):
    s = setup
    execute = s.cfn.execute_change_set.side_effect

    def interrupted(**kwargs):
        execute(**kwargs)
        raise KeyboardInterrupt

    s.cfn.execute_change_set.side_effect = interrupted
    s.run("yes", "yes")
    s.packages.assert_not_called()
    assert s.data.summary["setup"] == "paused"
    s.proof.side_effect = AssertionError("Do not require a fresh consumer after execution")
    assert not poll._path(s.data.summary, "verified").exists()
    if lost == "unrelated":
        s.data.stack["ChangeSetId"] += "-wrong"
    if lost == "wrong-review":
        poll._path(s.data.summary, "review").write_text("{}")
    if lost == "wrong-principal":
        monkeypatch.setattr(poll.guided_fleet_reuse, "caller", lambda *_: "other")

    if lost == "executed":
        assert poll.reconcile(s.data.summary) is True
        assert poll._path(s.data.summary, "verified").exists()
    else:
        with pytest.raises(poll.FleetManagerError):
            poll.reconcile(s.data.summary)
    s.cfn.create_change_set.assert_called_once()
    s.cfn.execute_change_set.assert_called_once()


def test_stack_without_change_set_id_needs_matching_original_execution(setup):
    s = setup
    execute = s.cfn.execute_change_set.side_effect

    def completed(**kwargs):
        execute(**kwargs)
        del s.data.stack["ChangeSetId"]

    s.cfn.execute_change_set.side_effect = completed
    s.run("yes", "yes")
    assert s.data.summary["fleet_polling"] == "enabled"
    assert s.cfn.execute_change_set.call_count == 1


def test_refused_prepare_reuses_token_only_after_permission_is_fixed(setup):
    from botocore.exceptions import ClientError

    s = setup
    create = s.cfn.create_change_set.side_effect
    s.cfn.create_change_set.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied"}}, "CreateChangeSet"
    )
    s.run("yes")
    s.cfn.create_change_set.side_effect = create

    def describe(**_):
        if not s.change:
            raise ClientError({"Error": {"Code": "ChangeSetNotFound"}}, "DescribeChangeSet")
        return deepcopy(s.change)

    s.cfn.describe_change_set.side_effect = describe
    s.packages.reset_mock()
    s.run("no")
    s.packages.assert_called_once_with(s.data.summary)
    s.cfn.create_change_set.assert_called_once()
    s.run("yes", "yes")
    first, second = s.cfn.create_change_set.call_args_list
    assert first == second
    s.cfn.execute_change_set.assert_called_once()


@pytest.mark.parametrize("drift", ["other_parameter", "output"])
def test_readback_fails_closed_on_unrelated_drift(setup, drift):
    s = setup
    execute = s.cfn.execute_change_set.side_effect

    def changed(**kwargs):
        execute(**kwargs)
        if drift == "other_parameter":
            s.data.stack["Parameters"][1]["ParameterValue"] = "drift"
        else:
            s.data.stack["Outputs"].append({"OutputKey": "Unexpected", "OutputValue": "new"})

    s.cfn.execute_change_set.side_effect = changed
    s.run("yes", "yes")
    assert "fleet_polling" not in s.data.summary
    assert not poll._path(s.data.summary, "verified").exists()


def delivery_resources():
    extra = fleet_notifications()
    extra[poll.NOTIFICATION_MAPPING]["Properties"]["Enabled"] = {
        "Fn::If": [poll.SETTING, True, False]
    }
    worker = extra["NotificationDeliveryLambdaFunction"]
    worker["Properties"]["Environment"]["Variables"]["DETECTION_POLLING_ENABLED"] = {
        "Ref": poll.SETTING
    }
    return extra


@pytest.mark.parametrize("setup", ["notifications"], indirect=True)
@pytest.mark.parametrize(
    "drift", [None, "revision", "selection", "mapping", "denied", "enabled", "skip"]
)
def test_notification_delivery_only_enabled_for_reviewed_settings(setup, drift, capsys):
    def answer():
        if drift == "revision":
            setup.settings["revision"] += 1
        elif drift == "selection":
            setup.settings["channels"][0]["severities"] = ["LOW"]
        elif drift == "enabled":
            setup.settings["collection_enabled"] = True
        elif drift == "denied":
            setup.settings.clear()
        elif drift == "mapping":
            row = next(
                item["ResourceChange"]
                for item in setup.change["Changes"]
                if item["ResourceChange"]["LogicalResourceId"] == poll.NOTIFICATION_MAPPING
            )
            row["Details"][0]["Target"]["Name"] = "FunctionName"
        return "" if drift == "skip" else "yes"

    setup.run("yes", answer)
    output = " ".join(capsys.readouterr().out.split())
    assert "slack · HIGH · all enabled agents" in output
    assert "notification delivery" in output
    if drift:
        setup.cfn.execute_change_set.assert_not_called()
    else:
        setup.cfn.execute_change_set.assert_called_once()
        assert setup.data.summary["fleet_polling"] == "enabled"


@pytest.mark.parametrize(
    "field", ["Enabled", "FilterCriteria", "FunctionName", "StartingPosition", "EventSourceArn"]
)
def test_rejects_unbound_notification_delivery(field):
    template = _template()
    extra = delivery_resources()
    extra[poll.NOTIFICATION_MAPPING]["Properties"][field] = True
    template["Resources"].update(extra)
    with pytest.raises(fleet_api.FleetManagerError, match="notification delivery"):
        poll._resources(template)

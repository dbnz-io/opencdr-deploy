import json
from unittest.mock import Mock

import boto3
import pytest
from botocore.exceptions import ClientError, EndpointConnectionError

from opencdr_deploy import (
    cli,
    deployment_template,
    guided_members,
    guided_wizard,
    regional_install,
    regional_preflight,
)
from opencdr_deploy import guided_install as guide
from opencdr_deploy import regional_forwarding as forwarding

ACCOUNT = "111122223333"
HOME_REGION = "us-east-1"
SOURCE_REGION = "eu-west-1"
STAGE = "stage"
UUID = "12345678-1111-2222-3333-123456789012"
HOME = f"arn:aws:cloudformation:{HOME_REGION}:{ACCOUNT}:stack/opencdr-{STAGE}/{UUID}"
STACKSET_HOME = f"arn:aws:cloudformation:{HOME_REGION}:{ACCOUNT}:stack/StackSet-fleet-1/{UUID}"
NAME = f"opencdr-{STAGE}-region-forwarder"
FORWARDER = f"arn:aws:cloudformation:{SOURCE_REGION}:{ACCOUNT}:stack/{NAME}/{UUID}"
BUS = f"arn:aws:events:{HOME_REGION}:{ACCOUNT}:event-bus/default"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/generated-forwarding-role"
RULE = f"arn:aws:events:{SOURCE_REGION}:{ACCOUNT}:rule/{NAME}"
DLQ = f"arn:aws:sqs:{SOURCE_REGION}:{ACCOUNT}:{NAME}-dlq"


def errors(code, method, message="fixture request"):
    return ClientError({"Error": {"Code": code, "Message": message}}, method)


def output_rows(values):
    return [{"OutputKey": key, "OutputValue": value} for key, value in values.items()]


def parameter_rows(values):
    return [{"ParameterKey": key, "ParameterValue": value} for key, value in values.items()]


def home_template(pin=forwarding.LEGACY_FORWARDER):
    # Derive the two portable home rules separately from the regional union.
    # The independent processor digests in Deploy detect any mismatch with Core.
    props = forwarding._template(pin)["Resources"]["ForwardingRule"]["Properties"]
    trail = props["EventPattern"]
    if pin == forwarding.FORWARDER:
        findings = trail["$or"].pop(0)
    else:
        findings = {
            "source": [trail["source"].pop(0)],
            "detail-type": [trail["detail-type"].pop(0)],
        }
    processor = "opencdr-${Stage}-processor"
    resources = {
        "ProcessorLambdaFunction": {
            "Type": "AWS::Lambda::Function",
            "Properties": {"FunctionName": {"Fn::Sub": processor}},
        }
    }
    for index, pattern in enumerate((findings, trail), 1):
        name = f"{processor}-rule-{index}"
        resources[f"Opencdrdevprocessorrule{index}EventBridgeRule"] = {
            "Type": "AWS::Events::Rule",
            "Properties": {
                "Name": {"Fn::Sub": name},
                "State": props["State"] if index == 2 else "ENABLED",
                "EventPattern": pattern,
                "Targets": [
                    {
                        "Arn": {"Fn::GetAtt": ["ProcessorLambdaFunction", "Arn"]},
                        "Id": {"Fn::Sub": name + "-target"},
                    }
                ],
            },
        }
    return {"Resources": resources, "Parameters": {}}


@pytest.fixture
def native(monkeypatch):
    scope = {
        "profile": "fixture-profile",
        "account_id": ACCOUNT,
        "home_region": HOME_REGION,
        "source_region": SOURCE_REGION,
        "stage": STAGE,
    }
    sts, home, source, home_events, source_events, iam = [Mock() for _ in range(6)]
    session = Mock()
    session.client.side_effect = lambda service, region_name=None, **_: {
        ("sts", None): sts,
        ("cloudformation", None): home,
        ("cloudformation", HOME_REGION): home,
        ("cloudformation", SOURCE_REGION): source,
        ("events", HOME_REGION): home_events,
        ("events", SOURCE_REGION): source_events,
        ("iam", None): iam,
    }[(service, region_name)]
    factory = Mock(return_value=session)
    monkeypatch.setattr(boto3, "Session", factory)
    sts.get_caller_identity.return_value = {
        "Account": ACCOUNT,
        "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/deployment/test",
        "UserId": "AROAFIXTURE111111:test",
    }
    home.describe_stacks.return_value = {
        "Stacks": [
            {
                "StackId": HOME,
                "StackName": f"opencdr-{STAGE}",
                "StackStatus": "CREATE_COMPLETE",
                "Parameters": parameter_rows({"Stage": STAGE}),
                "Outputs": output_rows({"DefaultEventBusArn": BUS, "RegionForwarderRoleArn": ROLE}),
            }
        ],
    }
    home.describe_stack_resource.return_value = {
        "StackResourceDetail": {
            "ResourceType": "AWS::IAM::Role",
            "PhysicalResourceId": "generated-forwarding-role",
        }
    }
    iam.get_role.return_value = {
        "Role": {
            "Arn": ROLE,
            "AssumeRolePolicyDocument": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "events.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                        "Condition": {
                            "StringEquals": {"aws:SourceAccount": ACCOUNT},
                            "ArnLike": {"aws:SourceArn": f"arn:aws:events:*:{ACCOUNT}:rule/{NAME}"},
                        },
                    }
                ]
            },
        }
    }
    iam.get_role_policy.return_value = {
        "PolicyDocument": {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["events:PutEvents"],
                    "Resource": [BUS],
                }
            ]
        }
    }
    home_events.describe_event_bus.return_value = {
        "Arn": BUS,
        "Policy": json.dumps(
            {
                "Statement": [
                    {
                        "Sid": f"opencdr-{STAGE}-allow-region-forwarding",
                        "Effect": "Allow",
                        "Principal": {"AWS": ROLE},
                        "Action": "events:PutEvents",
                        "Resource": BUS,
                    }
                ]
            }
        ),
    }
    params = {
        "ServiceName": "opencdr",
        "Stage": STAGE,
        "HomeEventBusArn": BUS,
        "HomeForwarderRoleArn": ROLE,
    }
    template = forwarding._template(forwarding.LEGACY_FORWARDER)
    state = {"prepared": False, "applied": False, "template": template}

    def describe_stack(StackName):
        assert StackName in {NAME, FORWARDER}
        if not state["prepared"] and not state["applied"]:
            raise errors(
                "ValidationError", "DescribeStacks", f"Stack with id {StackName} does not exist"
            )
        return {
            "Stacks": [
                {
                    "StackId": FORWARDER,
                    "StackName": NAME,
                    "StackStatus": "CREATE_COMPLETE" if state["applied"] else "REVIEW_IN_PROGRESS",
                    "Parameters": parameter_rows(params),
                    "Outputs": output_rows(
                        {"ForwardingRuleArn": RULE, "ForwardingDeadLetterQueueArn": DLQ}
                    ),
                }
            ]
        }

    def create(**kwargs):
        state["request"] = kwargs["ChangeSetName"]
        assert kwargs["ClientToken"] == state["request"]
        assert kwargs["ChangeSetType"] == "CREATE"
        assert kwargs["OnStackFailure"] == "ROLLBACK"
        assert kwargs["Parameters"] == parameter_rows(params)
        assert json.loads(kwargs["TemplateBody"]) == state["template"]
        state["prepared"] = True
        return {}

    def change(ChangeSetName, StackName):
        assert StackName == NAME
        if not state["prepared"]:
            raise errors("ChangeSetNotFound", "DescribeChangeSet")
        assert ChangeSetName == state["request"]
        identifier = (
            f"arn:aws:cloudformation:{SOURCE_REGION}:{ACCOUNT}:changeSet/{ChangeSetName}/{UUID}"
        )
        return {
            "ChangeSetId": identifier,
            "ChangeSetName": ChangeSetName,
            "StackName": NAME,
            "StackId": FORWARDER,
            "Status": "CREATE_COMPLETE",
            "ExecutionStatus": "AVAILABLE",
            "Parameters": parameter_rows(state.get("drift", params)),
            "Changes": [
                {
                    "Type": "Resource",
                    "ResourceChange": {
                        "Action": "Add",
                        "LogicalResourceId": key,
                        "ResourceType": item["Type"],
                    },
                }
                for key, item in state["template"]["Resources"].items()
            ],
        }

    def execute(ChangeSetName, ClientRequestToken):
        assert ChangeSetName == change(state["request"], NAME)["ChangeSetId"]
        assert ClientRequestToken == state["request"]
        state["applied"] = True

    source.describe_stacks.side_effect = describe_stack
    source.create_change_set.side_effect = create
    source.describe_change_set.side_effect = change
    source.get_template.return_value = {"TemplateBody": json.dumps(template)}
    source.execute_change_set.side_effect = execute
    source_events.describe_rule.return_value = {
        "Arn": RULE,
        "State": "ENABLED",
        "EventPattern": json.dumps(
            template["Resources"]["ForwardingRule"]["Properties"]["EventPattern"]
        ),
    }
    source_events.list_targets_by_rule.return_value = {
        "Targets": [
            {
                "Id": "HomeRegionBus",
                "Arn": BUS,
                "RoleArn": ROLE,
                "DeadLetterConfig": {"Arn": DLQ},
                "RetryPolicy": {"MaximumEventAgeInSeconds": 86400, "MaximumRetryAttempts": 185},
            }
        ]
    }
    return scope, state, source, home, source_events, iam


def reviewed_home(native, *, current):
    target, state, source, home, events, _ = native
    pin = forwarding.FORWARDER if current else forwarding.LEGACY_FORWARDER
    template = home_template(pin)
    home.get_template.return_value = {"TemplateBody": template}
    target.update(home_stack_id=HOME, home_template_sha256=deployment_template.digest(template))
    state["template"] = source.get_template.return_value["TemplateBody"] = forwarding._template(pin)
    props = state["template"]["Resources"]["ForwardingRule"]["Properties"]
    events.describe_rule.return_value.update(
        State=props["State"], EventPattern=json.dumps(props["EventPattern"])
    )
    receiver = boto3.Session.return_value.client("events", region_name=HOME_REGION)
    rules, targets = {}, {}
    processor = f"arn:aws:lambda:{HOME_REGION}:{ACCOUNT}:function:opencdr-{STAGE}-processor"
    for index in (1, 2):
        row = template["Resources"][f"Opencdrdevprocessorrule{index}EventBridgeRule"]["Properties"]
        name = f"opencdr-{STAGE}-processor-rule-{index}"
        rules[name] = {
            "Arn": f"arn:aws:events:{HOME_REGION}:{ACCOUNT}:rule/{name}",
            "State": row["State"],
            "EventPattern": json.dumps(row["EventPattern"]),
        }
        targets[name] = {"Targets": [{"Id": name + "-target", "Arn": processor}]}
    receiver.describe_rule.side_effect = lambda Name, EventBusName: rules[Name]
    receiver.list_targets_by_rule.side_effect = lambda Rule, EventBusName: targets[Rule]
    return receiver, rules, targets


@pytest.mark.parametrize("member", [False, True])
def test_selected_management_events_require_exact_reviewed_receiver(native, tmp_path, member):
    target, _, source, home, _, _ = native
    receiver, _, _ = reviewed_home(native, current=True)
    if member:
        target["home_stack_id"] = STACKSET_HOME
        home.describe_stacks.return_value["Stacks"][0].update(
            StackName="StackSet-fleet-1", StackId=STACKSET_HOME
        )
    receipt = tmp_path / "region.json"
    plan = forwarding.prepare(target, receipt)
    assert plan["state"] == "ready-to-apply"
    assert plan["review"]["home_core"]["template_sha256"] == target["home_template_sha256"]
    assert plan["review"]["template_sha256"] == forwarding.FORWARDER
    sent = json.loads(source.create_change_set.call_args.kwargs["TemplateBody"])
    rule = sent["Resources"]["ForwardingRule"]["Properties"]
    assert rule["State"] == "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"
    pattern = rule["EventPattern"]
    assert len(json.dumps(pattern, separators=(",", ":"))) <= 2048
    assert len(json.dumps(pattern)) <= 2048
    assert set(pattern) == {"$or"}
    assert all(branch["source"] and branch["detail-type"] for branch in pattern["$or"])
    assert not any(
        item["Type"].startswith("AWS::CloudTrail::") for item in sent["Resources"].values()
    )
    home.get_template.assert_called_once_with(StackName=target["home_stack_id"])
    assert receiver.describe_rule.call_count == receiver.list_targets_by_rule.call_count == 2
    outcome = forwarding.apply(target, receipt, expected_review_sha256=plan["review_sha256"])
    assert outcome["state"] == "verified" and outcome["event_delivery"] == "not-observed"
    source.execute_change_set.assert_called_once()


@pytest.mark.parametrize("drift", ["none", "bad-substitution", "unresolved-live"])
def test_portable_cloudtrail_source_substitutions_only_in_home_template(native, tmp_path, drift):
    target, _, source, home, _, _ = native
    _, rules, _ = reviewed_home(native, current=True)
    template = home.get_template.return_value["TemplateBody"]
    props = template["Resources"]["Opencdrdevprocessorrule2EventBridgeRule"]["Properties"]
    pattern = props["EventPattern"]
    sources = [
        branch["detail"]["eventSource"]
        for branch in pattern["$or"]
        if "eventSource" in branch.get("detail", {})
    ]
    assert len(sources) == 5
    for row in sources:
        row[0] = {"Fn::Sub": row[0].replace("amazonaws.com", "${AWS::URLSuffix}")}
    assert deployment_template.digest(pattern) == forwarding.PORTABLE_TRAIL_PATTERN
    if drift == "bad-substitution":
        sources[0][0] = {"Fn::Sub": "other.${AWS::URLSuffix}"}
    elif drift == "unresolved-live":
        rules[f"opencdr-{STAGE}-processor-rule-2"]["EventPattern"] = json.dumps(pattern)
    target["home_template_sha256"] = deployment_template.digest(template)
    result = forwarding.prepare(target, tmp_path / "region.json")
    if drift == "none":
        assert result["state"] == "ready-to-apply"
        assert result["review"]["template_sha256"] == forwarding.FORWARDER
    else:
        assert result["state"] == "unavailable"
        source.create_change_set.assert_not_called()


def test_legacy_plan_and_approval_unchanged_after_home_pin_check(native, tmp_path):
    target, _, source, _, events, _ = native
    receipt = tmp_path / "region.json"
    original = {**target, "home_stack_id": HOME}
    plan = forwarding.prepare(original, receipt)
    assert plan["review"]["template_sha256"] == forwarding.LEGACY_FORWARDER
    receiver, _, _ = reviewed_home(native, current=False)
    assert forwarding.status(target, receipt) == plan
    assert (
        forwarding.apply(target, receipt, expected_review_sha256=plan["review_sha256"])["state"]
        == "verified"
    )
    receiver.describe_rule.assert_not_called()
    receiver.list_targets_by_rule.assert_not_called()
    source.execute_change_set.assert_called_once()
    events.describe_rule.return_value["State"] = forwarding.READ_MANAGEMENT
    assert forwarding.status(target, receipt)["state"] == "unavailable"


@pytest.mark.parametrize("current", [True, False])
def test_receiver_version_change_never_reuses_original_approval(native, tmp_path, current):
    target, _, source, *_ = native
    reviewed_home(native, current=current)
    receipt = tmp_path / "region.json"
    plan = forwarding.prepare(target, receipt)
    reviewed_home(native, current=not current)
    result = forwarding.apply(target, receipt, expected_review_sha256=plan["review_sha256"])
    assert result["state"] == "unavailable" and "plan changed" in result["detail"]
    source.create_change_set.assert_called_once()
    source.execute_change_set.assert_not_called()


@pytest.mark.parametrize(
    "drift",
    ["template", "unreviewed", "permission", "state", "filter", "finding", "target", "page"],
)
def test_incompatible_home_fences_new_forwarding(native, tmp_path, drift):
    target, _, source, home, _, _ = native
    receiver, rules, targets = reviewed_home(native, current=True)
    trail = f"opencdr-{STAGE}-processor-rule-2"
    if drift in ("template", "unreviewed"):
        template = home.get_template.return_value["TemplateBody"]
        props = template["Resources"]["Opencdrdevprocessorrule2EventBridgeRule"]["Properties"]
        props["State"] = "ENABLED"
        if drift == "unreviewed":
            target["home_template_sha256"] = deployment_template.digest(template)
    elif drift == "permission":
        receiver.describe_rule.side_effect = errors("AccessDenied", "DescribeRule")
    elif drift == "state":
        rules[trail]["State"] = "ENABLED"
    elif drift == "filter":
        rules[trail]["EventPattern"] = json.dumps({"source": ["aws.dynamodb"]})
    elif drift == "finding":
        rules[f"opencdr-{STAGE}-processor-rule-1"]["State"] = "DISABLED"
    elif drift == "target":
        targets[trail]["Targets"][0]["Arn"] += ":old"
    else:
        targets[trail]["NextToken"] = "unknown"
    receipt = tmp_path / "region.json"
    result = forwarding.prepare(target, receipt)
    assert result["state"] == ("blocked" if drift == "permission" else "unavailable")
    assert not receipt.exists()
    source.create_change_set.assert_not_called()


@pytest.mark.parametrize("drift", ["state", "filter", "template", "mixed"])
def test_source_must_match_pinned_contract(native, tmp_path, drift):
    target, state, source, _, events, _ = native
    reviewed_home(native, current=True)
    state["applied"] = True
    live = events.describe_rule.return_value
    if drift == "state":
        live["State"] = "ENABLED"
    elif drift == "filter":
        live["EventPattern"] = json.dumps({"source": ["aws.dynamodb"]})
    elif drift == "template":
        source.get_template.return_value["TemplateBody"] = forwarding._template(
            forwarding.LEGACY_FORWARDER
        )
    else:
        # A changed live template and matching broad rule still cannot substitute for the bundle.
        props = state["template"]["Resources"]["ForwardingRule"]["Properties"]
        props["EventPattern"] = {"source": ["aws.dynamodb"]}
        live["EventPattern"] = json.dumps(props["EventPattern"])
    assert forwarding.status(target, tmp_path / "region.json")["state"] == "unavailable"
    source.create_change_set.assert_not_called()
    source.execute_change_set.assert_not_called()


def test_forwarding_review_approval_and_observed_routing(tmp_path, native):
    target, _, cfn, _, _, _ = native
    receipt = tmp_path / "region.json"
    ready = forwarding.status(target, receipt)
    assert ready["state"] == "ready-to-prepare"
    assert ready["review"]["home_core"] == {
        "stack_id": HOME,
        "event_bus_arn": BUS,
        "role_arn": ROLE,
    }
    assert "AWS::IAM::Role" not in ready["review"]["resources"].values()
    cfn.create_change_set.assert_not_called()
    prepared = forwarding.prepare(target, receipt)
    assert prepared["state"] == "ready-to-apply"
    assert receipt.stat().st_mode & 0o777 == 0o600
    first = guide.read_json(receipt, private=True)
    assert first["request"] == prepared["review"]["request"]
    assert forwarding.prepare(target, receipt) == prepared
    cfn.create_change_set.assert_called_once()
    assert forwarding.apply(target, receipt, expected_review_sha256="x")["state"] == "unavailable"
    cfn.execute_change_set.assert_not_called()
    applied = forwarding.apply(target, receipt, expected_review_sha256=prepared["review_sha256"])
    assert applied["state"] == "verified"
    assert applied["configuration_verified"] is True
    assert applied["event_delivery"] == "not-observed"
    assert (
        forwarding.apply(target, receipt, expected_review_sha256=prepared["review_sha256"])
        == applied
    )
    cfn.execute_change_set.assert_called_once()


def test_lost_prepare_and_apply_are_reconciled_without_resend(tmp_path, native):
    target, _, cfn, _, _, _ = native
    receipt = tmp_path / "region.json"
    original_create = cfn.create_change_set.side_effect
    original_execute = cfn.execute_change_set.side_effect

    def lost_create(**kwargs):
        original_create(**kwargs)
        raise EndpointConnectionError(endpoint_url="https://cloudformation.example.test")

    def lost_execute(**kwargs):
        original_execute(**kwargs)
        raise EndpointConnectionError(endpoint_url="https://cloudformation.example.test")

    cfn.create_change_set.side_effect = lost_create
    cfn.execute_change_set.side_effect = lost_execute
    assert forwarding.prepare(target, receipt)["state"] == "preparation-unconfirmed"
    current = forwarding.status(target, receipt)
    assert current["state"] == "ready-to-apply"
    assert (
        forwarding.apply(
            target,
            receipt,
            expected_review_sha256=current["review_sha256"],
        )["state"]
        == "apply-unconfirmed"
    )
    assert forwarding.status(target, receipt)["state"] == "verified"
    assert (
        forwarding.apply(
            target,
            receipt,
            expected_review_sha256=current["review_sha256"],
        )["state"]
        == "verified"
    )
    cfn.create_change_set.assert_called_once()
    cfn.execute_change_set.assert_called_once()


def test_unknown_apply_stays_fenced_and_never_retries(tmp_path, native):
    target, _, cfn, _, _, _ = native
    receipt = tmp_path / "region.json"
    plan = forwarding.prepare(target, receipt)
    cfn.execute_change_set.side_effect = EndpointConnectionError(
        endpoint_url="https://example.test"
    )
    assert forwarding.apply(target, receipt, expected_review_sha256=plan["review_sha256"])[
        "state"
    ] == ("apply-unconfirmed")
    assert forwarding.apply(target, receipt, expected_review_sha256=plan["review_sha256"])[
        "state"
    ] == ("apply-unconfirmed")
    cfn.execute_change_set.assert_called_once()


def test_missing_permissions_and_drift_fence_this_region(tmp_path, native):
    target, state, cfn, _, _, iam = native
    receipt = tmp_path / "region.json"
    plan = forwarding.prepare(target, receipt)
    state["drift"] = dict(plan["review"]["parameters"], HomeEventBusArn="wrong")
    assert forwarding.apply(target, receipt, expected_review_sha256=plan["review_sha256"])[
        "state"
    ] == ("unavailable")
    cfn.execute_change_set.assert_not_called()
    iam.get_role.side_effect = errors("AccessDenied", "GetRole")
    blocked = forwarding.status(target, receipt)
    assert blocked["state"] == "blocked" and blocked["aws_action"] == "iam:GetRole"
    cfn.execute_change_set.assert_not_called()


def test_stackset_uses_reviewed_physical_stack_and_current_stage(tmp_path, native):
    target, _, cfn, home, _, _ = native
    reviewed = {**target, "home_stack_id": STACKSET_HOME}
    stack = home.describe_stacks.return_value["Stacks"][0]
    stack.update(StackName="StackSet-fleet-1", StackId=STACKSET_HOME)
    receipt = tmp_path / "region.json"
    assert forwarding.status(reviewed, receipt)["state"] == "ready-to-prepare"
    home.describe_stacks.assert_called_once_with(StackName=STACKSET_HOME)
    stack["Parameters"] = parameter_rows({"Stage": "other"})
    assert forwarding.status(reviewed, receipt)["state"] == "unavailable"
    cfn.create_change_set.assert_not_called()


def test_existing_stack_requires_live_exact_rule_and_destination(tmp_path, native):
    target, aws_state, cfn, _, events, _ = native
    aws_state["applied"] = True
    receipt = tmp_path / "region.json"
    assert forwarding.status(target, receipt)["state"] == "verified"
    events.list_targets_by_rule.return_value["Targets"][0]["Arn"] = BUS.replace(
        ACCOUNT, "999999999999"
    )
    outcome = forwarding.prepare(target, receipt)
    assert outcome["state"] == "unavailable" and "live forwarding target" in outcome["detail"]
    cfn.create_change_set.assert_not_called()


def test_regional_cli_continues_to_available_forwarder_after_blocked_source(
    tmp_path,
    native,
    monkeypatch,
):
    base_target, _, cfn, home, _, _ = native
    blocked = "eu-west-2"
    denied_cfn = Mock()
    denied_events = Mock()
    denied_name = f"Stack with id {NAME} does not exist"
    denied_cfn.describe_stacks.side_effect = errors(
        "ValidationError", "DescribeStacks", denied_name
    )
    client = boto3.Session.return_value.client
    original_client = client.side_effect

    def aws_client(service, region_name=None, **kwargs):
        if region_name == blocked:
            return {"cloudformation": denied_cfn, "events": denied_events}[service]
        return original_client(service, region_name=region_name, **kwargs)

    client.side_effect = aws_client
    endpoint = f"https://fixtureabc.execute-api.{HOME_REGION}.amazonaws.com/{STAGE}"
    outputs = home.describe_stacks.return_value["Stacks"][0]["Outputs"]
    outputs.extend(output_rows({"CoreApiUrl": endpoint}))
    core_template = home_template()
    runtime = "a" * 64
    home.get_template.return_value = {"TemplateBody": json.dumps(core_template)}
    monkeypatch.setattr(
        guide.artifacts,
        "load_release",
        lambda *_: (
            {"product": "opencdr", "version": "1.4.0", "files": {"runtime.zip": runtime}},
            core_template,
        ),
    )
    core = {
        "profile": base_target["profile"],
        "account_id": ACCOUNT,
        "region": HOME_REGION,
        "stage": STAGE,
        "release_sha256": "b" * 64,
        "release_directory": str(tmp_path),
        "artifact_bucket": "fixture-home-core-artifacts",
        "principal_arns": [],
    }
    config = {"mode": "standalone", "core": core}
    cohort = {"config": config, "region": HOME_REGION, "members": {ACCOUNT: core["profile"]}}
    rows = [{"account_id": ACCOUNT, "source_region": region} for region in (blocked, SOURCE_REGION)]
    parent_path = tmp_path / "parent.json"
    parent = regional_install.write_plan(
        parent_path,
        topology="forward",
        requested=[HOME_REGION, blocked, SOURCE_REGION],
        cohorts=[cohort],
        forwarding=rows,
        excluded=[],
    )
    plan_pin = parent["plan_sha256"]
    child_path = guide.companion(parent_path, "region", f"{HOME_REGION}.json")
    child_pin = guide.plan(config, child_path)["plan_sha256"]
    guide.private_write(
        child_path.with_suffix(".receipt.json"),
        {"parent_sha256": plan_pin, "sha256": child_pin},
    )
    guide.private_write(
        guide.companion(child_path, "core", "review.json"),
        {
            "schema": guide.REVIEW_SCHEMA,
            "plan_sha256": child_pin,
            "part": "core",
            "target": guide.part_scope(core),
            "release_sha256": core["release_sha256"],
            "kind": "changeset",
            "stack_id": HOME,
            "change_set_name": guide.review_name(child_pin, "core"),
            "template_sha256": deployment_template.digest(core_template),
        },
    )
    api = Mock()
    deployment = {"account_id": ACCOUNT, "home_region": HOME_REGION, "stage": STAGE}
    api.config, api.base = {"deployment": deployment}, endpoint
    ready = False
    api.request.side_effect = lambda *_: (
        (200, {"schema_version": "1.2.0", "deployment": deployment, "items": []})
        if ready
        else (409, {"code": "feed_not_active"})
    )
    monkeypatch.setattr(guided_members, "CoreAPI", Mock(return_value=api))
    preflight = Mock(
        side_effect=lambda _profile, _account, regions, **_: {
            "regions": [
                {
                    "region": regions[0],
                    "state": "blocked" if regions[0] == blocked else "available",
                    "checks": [],
                    "missing_permissions": [],
                }
            ]
        }
    )
    monkeypatch.setattr(regional_preflight, "check", preflight)
    monkeypatch.setattr(guided_wizard, "terminal", lambda: None)

    def confirm(*_):
        nonlocal ready
        if approvals.call_count == 1:
            ready = False
        return "yes"

    approvals = Mock(side_effect=confirm)
    monkeypatch.setattr(guided_wizard, "ask", approvals)
    observed = []
    monkeypatch.setattr(guided_wizard, "display", observed.append)
    allowed_option = f"Forward {SOURCE_REGION} for {ACCOUNT}"
    blocked_option = f"Forward {blocked} for {ACCOUNT}"
    options = iter(
        [
            allowed_option,
            blocked_option,
            allowed_option,
            allowed_option,
            allowed_option,
            "Exit",
        ]
    )

    def choose(_label, available):
        nonlocal ready
        selected = next(options)
        assert selected in available
        if selected == blocked_option or approvals.call_count:
            ready = True
        return selected

    monkeypatch.setattr(guided_wizard, "choose", choose)
    assert (
        cli.main(
            [
                "--registry",
                str(tmp_path / "registry.json"),
                "install",
                "resume",
                "--plan",
                str(parent_path),
                "--plan-sha256",
                plan_pin,
            ]
        )
        == 0
    )
    assert observed[0] == {
        "state": "unavailable",
        "message": "The reviewed home Core is not active",
    }
    assert observed[1]["target"]["source_region"] == blocked
    assert (
        observed[2]["state"] == "unavailable"
        and "Other Regions can continue" in observed[2]["message"]
    )
    assert observed[4] == {
        "state": "unavailable",
        "message": "The reviewed home Core is not active",
    }
    assert observed[-1]["state"] == "verified"
    assert observed[-1]["home_core"]["stack_id"] == HOME
    assert observed[-1]["event_delivery"] == "not-observed"
    assert approvals.call_count == 3
    assert {tuple(call.args[2]) for call in preflight.call_args_list} == {
        (SOURCE_REGION,),
        (blocked,),
    }
    cfn.create_change_set.assert_called_once()
    cfn.execute_change_set.assert_called_once()
    denied_cfn.create_change_set.assert_not_called()
    denied_cfn.execute_change_set.assert_not_called()

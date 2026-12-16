"""Source settings must match in the plan, both regional stacks and the live rules."""

import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from test_regional_forwarding import (
    ACCOUNT,
    BUS,
    HOME,
    HOME_REGION,
    ROLE,
    SOURCE_REGION,
    STACKSET_HOME,
    STAGE,
    output_rows,
    parameter_rows,
    reviewed_home,
)
from test_regional_forwarding import native as native

from opencdr_deploy import deployment_template, guided_members, guided_wizard, regional_install
from opencdr_deploy import regional_forwarding as forwarding

TRAIL = "CloudTrailEnabled"
FINDINGS = "GuardDutyFindingsEnabled"
VERSION = "CoreConfigurationVersion"
PIN = "b08e4ad24469b8f8f86160548470064af23f742966319a79cc60ed6a00005a35"


def configurable(native, *, trail=True, findings=True, defaults=False):
    target, state, source, home, events, _ = native
    _, rules, targets = reviewed_home(native, current=True)
    switches = {TRAIL: str(trail).lower(), FINDINGS: str(findings).lower()}
    if not defaults:
        target["source_settings"] = switches
    template = home.get_template.return_value["TemplateBody"]
    template["Outputs"] = {VERSION: {"Value": "1"}}
    template["Conditions"] = {}
    stack = home.describe_stacks.return_value["Stacks"][0]
    stack["Parameters"].extend(parameter_rows(switches))
    stack["Outputs"].extend(output_rows({VERSION: "1"}))
    for index, key in enumerate((FINDINGS, TRAIL), 1):
        template["Parameters"][key] = {
            "Type": "String",
            "AllowedValues": ["true", "false"],
            "Default": "true",
        }
        condition = "Core" + key
        template["Conditions"][condition] = {"Fn::Equals": [{"Ref": key}, "true"]}
        row = template["Resources"][f"Opencdrdevprocessorrule{index}EventBridgeRule"]["Properties"]
        row["State"] = {"Fn::If": [condition, row["State"], "DISABLED"]}
        if switches[key] == "false":
            rules[f"opencdr-{STAGE}-processor-rule-{index}"]["State"] = "DISABLED"
    target["home_template_sha256"] = deployment_template.digest(template)

    # Simulate the resolved source rule independently of Deploy's verification.
    live = events.describe_rule.return_value
    branches = json.loads(live["EventPattern"])["$or"]
    if not trail:
        live.update(
            State="ENABLED" if findings else "DISABLED", EventPattern=json.dumps(branches[0])
        )
    elif not findings:
        live["EventPattern"] = json.dumps({"$or": branches[1:]})
    state["template"] = source.get_template.return_value["TemplateBody"] = forwarding._template(PIN)
    expected = {
        "ServiceName": "opencdr",
        "Stage": STAGE,
        "HomeEventBusArn": BUS,
        "HomeForwarderRoleArn": ROLE,
        **switches,
    }
    state["drift"] = expected
    original = source.describe_stacks.side_effect

    def stack_with_sources(**kwargs):
        result = original(**kwargs)
        result["Stacks"][0]["Parameters"] = parameter_rows(expected)
        return result

    def create(**kwargs):
        assert kwargs["Parameters"] == parameter_rows(expected)
        assert deployment_template.digest(json.loads(kwargs["TemplateBody"])) == PIN
        state.update(request=kwargs["ChangeSetName"], prepared=True)
        return {}

    source.describe_stacks.side_effect = stack_with_sources
    source.create_change_set.side_effect = create
    return rules, targets, template, stack


@pytest.mark.parametrize("member", [True, False])
@pytest.mark.parametrize(
    "trail,findings,defaults",
    [
        (True, True, True),
        (True, True, False),
        (False, True, False),
        (True, False, False),
        (False, False, False),
    ],
)
def test_source_switches_review_and_readback(native, tmp_path, member, trail, findings, defaults):
    target, _, source, _, events, _ = native
    _, _, _, stack = configurable(native, trail=trail, findings=findings, defaults=defaults)
    if member:
        target["home_stack_id"] = STACKSET_HOME
        stack.update(StackName="StackSet-fleet-1", StackId=STACKSET_HOME)
    receipt = tmp_path / "region.json"
    plan = forwarding.prepare(target, receipt)
    assert plan["state"] == "ready-to-apply"
    assert plan["review"]["template_sha256"] == PIN
    assert plan["review"]["home_core"]["source_settings"] == {
        TRAIL: str(trail).lower(),
        FINDINGS: str(findings).lower(),
    }
    source.execute_change_set.assert_not_called()
    outcome = forwarding.apply(target, receipt, expected_review_sha256=plan["review_sha256"])
    assert outcome["state"] == "verified"
    assert outcome["event_delivery"] == "not-observed"
    source.execute_change_set.assert_called_once()
    assert len(events.describe_rule.return_value["EventPattern"]) <= 2048


@pytest.mark.parametrize(
    "drift",
    [
        "missing-pin",
        "output",
        "missing-switch",
        "missing-value",
        "duplicate-switch",
        "missing-stage",
        "default",
        "reference",
        "condition",
        "state",
        "target",
        "unchecked-switch",
        "legacy",
    ],
)
def test_drift_blocks_prepare_including_defaults(native, tmp_path, drift):
    target, _, source, *_ = native
    rules, targets, template, stack = configurable(native, defaults=True)
    name = f"opencdr-{STAGE}-processor-rule-1"
    if drift == "output":
        stack["Outputs"].pop()
    elif drift == "missing-switch":
        stack["Parameters"].pop()
    elif drift == "missing-value":
        del stack["Parameters"][-1]["ParameterValue"]
    elif drift == "duplicate-switch":
        stack["Parameters"].append(stack["Parameters"][-1])
    elif drift == "missing-stage":
        stack["Parameters"].pop(0)
    elif drift == "default":
        template["Parameters"][TRAIL]["Default"] = "false"
    elif drift == "reference":
        template["Resources"]["Opencdrdevprocessorrule1EventBridgeRule"]["Properties"]["State"][
            "Fn::If"
        ][0] = "CoreCloudTrailEnabled"
    elif drift == "condition":
        template["Conditions"]["CoreCloudTrailEnabled"]["Fn::Equals"][1] = "false"
    elif drift == "state":
        rules[name]["State"] = "DISABLED"
    elif drift == "target":
        targets[name]["Targets"][0]["Arn"] += ":stale"
    elif drift == "unchecked-switch":
        stack["Parameters"][-1]["ParameterValue"] = "false"
    elif drift == "legacy":
        template["Outputs"] = {}
        template["Parameters"] = {}
    target["home_template_sha256"] = deployment_template.digest(template)
    if drift == "missing-pin":
        del target["home_template_sha256"]
    receipt = tmp_path / "region.json"
    assert forwarding.prepare(target, receipt)["state"] == "unavailable"
    source.create_change_set.assert_not_called()
    assert not receipt.exists()


@pytest.mark.parametrize("drift", ["receiver", "source", "change"])
def test_source_switch_changes_block_apply(native, tmp_path, drift):
    target, state, source, *_ = native
    rules, _, _, stack = configurable(native, trail=False)
    receipt = tmp_path / "region.json"
    plan = forwarding.prepare(target, receipt)
    if drift == "receiver":
        rules[f"opencdr-{STAGE}-processor-rule-2"]["State"] = forwarding.READ_MANAGEMENT
    elif drift == "source":
        target["source_settings"][TRAIL] = "true"
        stack["Parameters"][-2]["ParameterValue"] = "true"
        rules[f"opencdr-{STAGE}-processor-rule-2"]["State"] = forwarding.READ_MANAGEMENT
    else:
        state["drift"][TRAIL] = "true"
    result = forwarding.apply(target, receipt, expected_review_sha256=plan["review_sha256"])
    assert result["state"] == "unavailable"
    source.execute_change_set.assert_not_called()


@pytest.mark.parametrize("drift", ["pattern", "state", "target", "parameters"])
def test_live_source_drift_blocks_verification(native, tmp_path, drift):
    target, state, source, _, events, _ = native
    configurable(native, findings=False)
    state["applied"] = True
    if drift == "pattern":
        events.describe_rule.return_value["EventPattern"] = json.dumps(
            forwarding._template()["Resources"]["ForwardingRule"]["Properties"]["EventPattern"]
        )
    elif drift == "state":
        events.describe_rule.return_value["State"] = "ENABLED"
    elif drift == "target":
        events.list_targets_by_rule.return_value["Targets"][0]["RoleArn"] += "other"
    else:
        state["drift"][FINDINGS] = "true"
    assert forwarding.status(target, tmp_path / "region.json")["state"] == "unavailable"
    source.create_change_set.assert_not_called()


@pytest.mark.parametrize(
    "settings, expected",
    [
        ({}, None),
        ({"disabled_sources": ["aws.iam"]}, None),
        ({"cloudtrail": False}, {TRAIL: "false", FINDINGS: "true"}),
        ({"guardduty": False}, {TRAIL: "true", FINDINGS: "false"}),
    ],
)
def test_forward_target_preserves_reviewed_switches_only(monkeypatch, tmp_path, settings, expected):
    profile = "workshop"
    config = {"core": {"stage": STAGE, "region": HOME_REGION, "configuration": settings}}
    plan = {"cohorts": [{"members": {ACCOUNT: profile}}]}
    row = {"account_id": ACCOUNT, "source_region": SOURCE_REGION}
    monkeypatch.setattr(regional_install, "receipt_for", lambda *a, **k: (Mock(), config))
    monkeypatch.setattr(guided_wizard, "member_fields", lambda *a, **k: {"profile": profile})
    monkeypatch.setattr(guided_wizard, "step_args", lambda *a, **k: Mock())
    monkeypatch.setattr(
        guided_members, "verified_core_api", lambda *a: (Mock(), HOME, "a" * 64, None)
    )
    monkeypatch.setattr(guided_members, "active_feed", lambda api: True)
    target, _ = regional_install.forward_target(
        SimpleNamespace(plan=tmp_path / "plan.json"), plan, row
    )
    assert forwarding._scope(target).get("source_settings") == expected


def test_native_short_form_switches_match_compiled_document():
    stack = Mock()
    stack.get_template.return_value = {
        "TemplateBody": (
            "Conditions: {ForwardCloudTrail: !Equals [!Ref CloudTrailEnabled, 'true']}\n"
            "State: !If [ForwardCloudTrail, ENABLED, DISABLED]\n"
        )
    }
    result = forwarding._template_body(stack, StackName=HOME)
    template = forwarding._template(PIN)
    assert result["Conditions"]["ForwardCloudTrail"] == template["Conditions"]["ForwardCloudTrail"]
    assert result["State"] == {"Fn::If": ["ForwardCloudTrail", "ENABLED", "DISABLED"]}

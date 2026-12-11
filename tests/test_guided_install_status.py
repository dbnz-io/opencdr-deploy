from argparse import Namespace
from datetime import datetime
from types import SimpleNamespace

import pytest
from botocore.exceptions import ClientError
from test_detection_activation import head
from test_detection_activation import system as native_system
from test_guided_install import MEMBER_ACCOUNT, PIN, REGION, organization, standalone

from opencdr_deploy import (
    artifacts,
    deployment_template,
    detection_activation,
    guided_registration,
    stackset_deploy,
)
from opencdr_deploy import guided_install as guide
from opencdr_deploy.fleet_api import FleetManagerError

system = native_system


def test_standalone_guided_activation_binds_exact_stack_and_reports_historical_receipt(
    tmp_path, system, monkeypatch
):
    config = standalone(tmp_path)
    core = {**config["core"], "stage": "dev"}
    config["core"] = core
    args = Namespace(
        plan=tmp_path / "plan.json",
        plan_sha256=PIN,
        target_account_id=None,
        profile=None,
        stackset_receipt=None,
        stackset_receipt_sha256=None,
        backfill_id="history",
        reason="Native standalone setup",
        output=None,
    )
    original_id = system.stack["StackId"]
    guide.private_write(
        guide.companion(args.plan, "core", "review.json"),
        {
            "schema": guide.REVIEW_SCHEMA,
            "plan_sha256": args.plan_sha256,
            "part": "core",
            "target": guide.part_scope(core),
            "release_sha256": core["release_sha256"],
            "kind": "changeset",
            "stack_id": original_id,
            "change_set_name": guide.review_name(args.plan_sha256, "core"),
            "template_sha256": deployment_template.digest(system.template),
        },
    )
    monkeypatch.setattr(guide, "own_session", lambda _: system.session)
    before = guide.status(args, config)
    assert before["parts"]["core"]["deployment_verified"] is True
    assert before["parts"]["core"]["runtime_activation"] == "not-verified"

    activation_path = guide.companion(args.plan, "member", f"{core['account_id']}.activation.json")
    plan_args = Namespace(**{**vars(args), "output": activation_path})
    replacement = {**system.stack, "StackId": original_id.replace("/test", "/other")}
    system.cfn.describe_stacks.side_effect = lambda *, StackName: {
        "Stacks": [system.stack if StackName == original_id else replacement]
    }
    with pytest.raises(FleetManagerError, match="physical Core stack"):
        guide.activation_plan(plan_args, config)
    assert not activation_path.exists()
    system.cfn.describe_stacks.side_effect = None
    result = guide.activation_plan(plan_args, config)
    review = guide.read_json(activation_path, private=True)
    assert review["stack"] == "opencdr-dev"
    assert review["snapshot"]["stack_id"] == original_id
    assert "stackset" not in review
    assert "activation" not in head(system)

    applied = guide.activate(
        Namespace(
            **vars(args),
            activation_review=activation_path,
            activation_sha256=result["activation_sha256"],
        ),
        config,
    )
    assert applied["applied"] is True and applied["revision"] == 1
    assert head(system)["activation"]["plan_digest"] == result["activation_sha256"]
    receipt = guide.companion(args.plan, "member", f"{core['account_id']}.activation-receipt.json")
    guide.private_write(receipt, {**applied, "activation_sha256": result["activation_sha256"]})
    verified = guide.status(args, config)["parts"]["core"]
    assert verified["runtime_activation"] == "historically-applied"
    assert verified["activation_evidence"]["source"] == "private-local-receipt"
    assert datetime.fromisoformat(verified["activation_evidence"]["read_at"]).tzinfo

    system.cfn.describe_stacks.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "test request"}}, "DescribeStacks"
    )
    stale = guide.status(args, config)["parts"]["core"]
    assert stale["runtime_activation"] == "not-verified"
    assert "activation_evidence" not in stale


def test_organization_status_keeps_unobserved_auto_setting_and_member_evidence_unknown(
    tmp_path, monkeypatch
):
    config = organization(tmp_path)
    args = Namespace(plan=tmp_path / "plan.json", plan_sha256=PIN, output=None)
    initial = guide.status(args, config)
    assert initial["future_enrollment"]["desired_mode"] == "review-first"
    assert initial["future_enrollment"]["stackset_auto_deploy"] is None
    assert initial["parts"]["core"]["targets"][0]["state"] == "unknown"

    guide.companion(args.plan, "core", "review.json").touch()
    monkeypatch.setattr(guide, "read_review", lambda *args: {"kind": "stackset"})
    native = Namespace(plan=tmp_path / "native.json", plan_sha256=PIN, profile="core")
    monkeypatch.setattr(guide, "native_args", lambda *args: native)
    stack_set = (
        f"arn:aws:cloudformation:{REGION}:111111111111:stackset/reviewed-organization-core:id"
    )
    target = {"account_id": MEMBER_ACCOUNT, "region": REGION, "state": "succeeded"}
    observed = {
        "stack_set_arn": stack_set,
        "operation_id": "1" * 32,
        "state": "succeeded",
        "deployment_verified": True,
        "runtime_verified": False,
        "targets": [target],
    }
    observed_at = "2026-12-10T18:00:00+00:00"
    monkeypatch.setattr(
        stackset_deploy,
        "observe",
        lambda args, *, include_auto_deploy: {
            **observed,
            "targets": [dict(target)],
            "stackset_auto_deploy": True,
            "stackset_auto_deploy_observed_at": observed_at,
        },
    )
    member = (
        f"arn:aws:cloudformation:{REGION}:{MEMBER_ACCOUNT}:stack/"
        "StackSet-reviewed-organization-core-abc/22222222-2222-4222-8222-222222222222"
    )
    scope = {"region": REGION, "call_as": "self"}
    parent = config["organization"]["organizational_unit_ids"][0]
    member_state = {
        "Account": MEMBER_ACCOUNT,
        "Region": REGION,
        "Status": "CURRENT",
        "StackInstanceStatus": {"DetailedStatus": "SUCCEEDED"},
        "StackSetId": stack_set.rsplit("/", 1)[-1],
        "OrganizationalUnitId": parent,
        "StackId": member,
    }

    def describe_stack_instance(**kwargs):
        assert kwargs == {
            "StackSetName": member_state["StackSetId"],
            "CallAs": "SELF",
            "StackInstanceAccount": MEMBER_ACCOUNT,
            "StackInstanceRegion": REGION,
        }
        return {"StackInstance": member_state}

    monkeypatch.setattr(
        stackset_deploy,
        "read_plan",
        lambda *_: {"scope": scope, "organizational_parents": {MEMBER_ACCOUNT: parent}},
    )
    monkeypatch.setattr(
        stackset_deploy,
        "client_session",
        lambda *_: SimpleNamespace(
            client=lambda *args, **kwargs: SimpleNamespace(
                describe_stack_instance=describe_stack_instance,
            )
        ),
    )
    receipt_path = tmp_path / "receipt.json"
    guide.private_write(receipt_path, observed)
    receipt_pin = artifacts.sha256(receipt_path.read_bytes())
    registration_path = guide.companion(args.plan, "member", f"{MEMBER_ACCOUNT}.registration.json")
    activation_path = guide.companion(args.plan, "member", f"{MEMBER_ACCOUNT}.activation.json")
    activation_receipt_path = guide.companion(
        args.plan, "member", f"{MEMBER_ACCOUNT}.activation-receipt.json"
    )
    core = config["core"]
    stage = core["stage"]
    activation = {
        "schema": detection_activation.SCHEMA,
        "action": "activate",
        "stack": member,
        "account_id": MEMBER_ACCOUNT,
        "region": REGION,
        "release_sha256": core["release_sha256"],
        "expected_revision": 0,
        "snapshot": {"stack_id": member},
        "stackset": {
            "deployment_plan": str(native.plan.absolute()),
            "deployment_plan_sha256": native.plan_sha256,
            "receipt": str(receipt_path),
            "receipt_sha256": receipt_pin,
        },
    }
    guide.private_write(activation_path, activation)
    guide.private_write(
        activation_receipt_path,
        {
            "applied": True,
            "action": "activate",
            "revision": 1,
            "activation_sha256": detection_activation.digest(activation),
        },
    )
    identity = f"core-{MEMBER_ACCOUNT}-{REGION}-{stage}"
    registration = {
        "schema": guided_registration.SCHEMA,
        "plan_sha256": args.plan_sha256,
        "stack_id": member,
        "stackset_receipt": str(receipt_path),
        "stackset_receipt_sha256": receipt_pin,
        "registration": {
            "agent_id": identity,
            "name": identity,
            "account_id": MEMBER_ACCOUNT,
            "region": REGION,
            "stage": stage,
            "api_url": f"https://abc123.execute-api.{REGION}.amazonaws.com/{stage}",
            "auth_mode": "iam",
            "allow_writes": False,
            "allow_triage": False,
            "enabled": True,
        },
    }
    guide.private_write(registration_path, registration)

    def fleet_read(method, path):
        assert (method, path) == ("GET", f"/v1/agents/{identity}")
        return 200, {"agent": {**registration["registration"], "rev": 2}}

    monkeypatch.setattr(
        guided_registration,
        "fleet_api",
        lambda *args: SimpleNamespace(
            request=fleet_read,
        ),
    )
    result = guide.status(args, config)
    assert result["future_enrollment"]["stackset_auto_deploy"] is True
    assert result["future_enrollment"]["stackset_auto_deploy_observed_at"] == observed_at
    [member_result] = result["parts"]["core"]["targets"]
    assert member_result["runtime_activation"] == "historically-applied"
    assert member_result["fleet_registration"] == "registered"
    assert member_result["registration_evidence"]["revision"] == 2

    member_state["StackId"] = member.replace("StackSet-reviewed", "StackSet-replacement")
    [replacement] = guide.status(args, config)["parts"]["core"]["targets"]
    assert replacement["runtime_activation"] == "not-verified"
    assert replacement["fleet_registration"] == "not-verified"
    member_state["StackId"] = member

    foreign_receipt = tmp_path / "foreign.json"
    guide.private_write(foreign_receipt, {**observed, "operation_id": "2" * 32})
    refs = {
        "receipt": str(foreign_receipt),
        "receipt_sha256": artifacts.sha256(foreign_receipt.read_bytes()),
    }
    activation["stackset"].update(refs)
    activation_path.write_bytes(guide.encode(activation))
    activation_receipt_path.write_bytes(
        guide.encode(
            {
                "applied": True,
                "action": "activate",
                "revision": 1,
                "activation_sha256": detection_activation.digest(activation),
            }
        )
    )
    registration.update(
        stackset_receipt=refs["receipt"], stackset_receipt_sha256=refs["receipt_sha256"]
    )
    registration_path.write_bytes(guide.encode(registration))
    [unknown] = guide.status(args, config)["parts"]["core"]["targets"]
    assert unknown["runtime_activation"] == "not-verified"
    assert unknown["fleet_registration"] == "not-verified"
    assert "activation_evidence" not in unknown
    assert "registration_evidence" not in unknown

import json
from argparse import Namespace

import pytest
from test_guided_fleet_reuse import FLEET_ACCOUNT, FLEET_REGION, FLEET_URL
from test_guided_fleet_reuse import fleet as verified_fleet_fixture
from test_guided_install import disallow_session, organization
from test_guided_install import pinned_release as pinned_release_fixture

from opencdr_deploy import guided_install as guide
from opencdr_deploy import guided_wizard as wizard
from opencdr_deploy.fleet_api import FleetManagerError

pinned_release = pinned_release_fixture
verified_fleet = verified_fleet_fixture


def reviewed(tmp_path, *, mode="review-first"):
    config = organization(tmp_path)
    config["organization"]["enrollment_mode"] = mode
    config["core"]["region"] = "us-west-2"
    path = tmp_path / "plan.json"
    plan = guide.plan(config, path)
    return Namespace(plan=path, plan_sha256=plan["plan_sha256"]), config


def connection_value(config):
    fleet = config["fleet"]
    return {
        "version": 1,
        "endpoint": f"https://abcdefghij.execute-api.{fleet['region']}.amazonaws.com/{fleet['stage']}",
        "accountId": fleet["account_id"],
        "region": fleet["region"],
        "stage": fleet["stage"],
        "roleArn": f"arn:aws:iam::{fleet['account_id']}:role/opencdr-fleet-observer",
        "externalId": "opencdr-v1-" + "b" * 64,
    }


def complete_native_work(monkeypatch, args, config):
    def status(*_):
        return {
            "parts": {"core": {"deployment_verified": True}, "fleet": {"deployment_verified": True}}
        }

    monkeypatch.setattr(guide, "status", status)
    monkeypatch.setattr(wizard, "member_fields", lambda *_: {})
    monkeypatch.setattr(wizard, "completed_status", lambda *_: None)
    guide.private_write(guide.companion(args.plan, "core", "stackset-receipt.json"), {})
    for member in config["organization"]["target_account_ids"]:
        guide.private_write(
            guide.companion(args.plan, "member", f"{member}.backfill-receipt.json"),
            {"job_id": "done"},
        )


@pytest.mark.parametrize("mode", ["review-first", "automatic"])
def test_export_fleet_connection_immediately_hands_off_exact_policy(
    tmp_path, pinned_release, monkeypatch, mode
):
    args, config = reviewed(tmp_path, mode=mode)
    monkeypatch.setattr(guide.boto3, "Session", disallow_session)

    def native_export(approved, actual):
        assert approved.plan_sha256 == args.plan_sha256
        guide.private_write(approved.output, connection_value(actual))
        return {"connection": str(approved.output), "scope_verified": True}

    monkeypatch.setattr(guide, "connection", native_export)
    result = wizard.installation_step(args, config, "export Fleet connection", {})
    policy = {
        "mode": mode,
        "scope": {
            "organization_id": config["organization"]["organization_id"],
            "target_ids": config["organization"]["organizational_unit_ids"],
            "regions": [config["core"]["region"]],
        },
        "retain_stacks_on_account_removal": True,
    }
    intent = guide.companion(args.plan, "fleet", "enrollment-intent.json")
    assert json.loads(intent.read_text()) == {
        "schema": "opencdr.enrollment-intent/v1",
        "policy": policy,
        "plan_sha256": args.plan_sha256,
    }
    assert result["enrollment_intent"] == str(intent)
    assert result["cloud_writes"] is False
    assert result["requested_enrollment_mode"] == mode
    assert "Enrollment policy" in result["next"][1]
    assert args.plan_sha256 not in json.dumps(result)
    assert connection_value(config)["externalId"] not in intent.read_text() + json.dumps(result)
    assert intent.stat().st_mode & 0o777 == 0o600


def test_resume_recovers_original_intent_and_reuses_exact_export_without_rewriting(
    tmp_path, pinned_release, monkeypatch, capsys
):
    args, config = reviewed(tmp_path)
    complete_native_work(monkeypatch, args, config)
    assert wizard.workflow(args, config)[0] == "export Fleet connection"
    connection = guide.companion(args.plan, "fleet", "connection.json")
    guide.private_write(connection, connection_value(config))
    assert wizard.workflow(args, config)[0] == "export enrollment intent"
    monkeypatch.setattr(guide, "connection", disallow_session)
    result = wizard.installation_step(args, config, "export enrollment intent", {})
    intent = guide.companion(args.plan, "fleet", "enrollment-intent.json")
    original = intent.read_bytes()
    modified = intent.stat().st_mtime_ns
    assert result["connection"] == str(connection)
    monkeypatch.setattr(guide, "enrollment_intent", disallow_session)
    monkeypatch.setattr(wizard, "terminal", lambda: None)
    choices = iter(["status", "exit"])
    monkeypatch.setattr(wizard, "choose", lambda *args: next(choices))
    resumed = wizard.resume(args, config)
    output = capsys.readouterr().out
    assert output.count("Open the connected Fleet's Enrollment policy") == 1
    assert connection_value(config)["externalId"] not in output
    assert resumed["enrollment_intent"] == str(intent)
    assert intent.read_bytes() == original
    assert intent.stat().st_mtime_ns == modified


def test_original_plan_conflict_or_wrong_fleet_file_never_gets_an_intent(tmp_path, pinned_release):
    args, config = reviewed(tmp_path)
    connection = guide.companion(args.plan, "fleet", "connection.json")
    intent = guide.companion(args.plan, "fleet", "enrollment-intent.json")
    document = connection_value(config)
    guide.private_write(connection, {**document, "accountId": "100000000000"})
    with pytest.raises(FleetManagerError, match="reviewed Fleet"):
        wizard.fleet_handoff(args, config, export_intent=True)
    assert not intent.exists()
    connection.write_bytes(guide.encode(document))
    wizard.fleet_handoff(args, config, export_intent=True)
    document = guide.read_json(intent)
    document["policy"]["mode"] = "automatic"
    original = guide.encode(document)
    intent.write_bytes(original)
    with pytest.raises(FleetManagerError, match="differs from the reviewed plan"):
        wizard.fleet_handoff(args, config, export_intent=True)
    assert intent.read_bytes() == original


def test_fleet_prepare_does_not_offer_early_enrollment_intent(
    tmp_path, pinned_release, monkeypatch
):
    args, config = reviewed(tmp_path)
    monkeypatch.setattr(
        guide,
        "status",
        lambda *args: {
            "parts": {
                "core": {"state": "not-prepared", "deployment_verified": False},
                "fleet": {"deployment_verified": True},
            }
        },
    )
    monkeypatch.setattr(wizard, "delegated_next", lambda *_: "prepare Core")
    assert wizard.workflow(args, config) == ("prepare Core", {}, [])
    assert not guide.companion(args.plan, "fleet", "enrollment-intent.json").exists()


def test_completed_organization_core_exports_policy_using_already_installed_fleet(
    tmp_path, pinned_release, verified_fleet, monkeypatch
):
    config = organization(tmp_path)
    config["fleet"] = guide.reuse_fleet_target(
        {
            "api_url": FLEET_URL,
            "security_account_id": FLEET_ACCOUNT,
            "region": FLEET_REGION,
            "stage": "pilot",
        },
        "fleet-admin",
    )
    config = guide.validate_config(config, tmp_path)
    path = tmp_path / "core-plan.json"
    args = Namespace(plan=path, plan_sha256=guide.plan(config, path)["plan_sha256"])
    complete_native_work(monkeypatch, args, config)
    monkeypatch.setattr(guide, "connection", disallow_session)
    assert wizard.workflow(args, config)[0] == "export enrollment intent"

    result = wizard.installation_step(args, config, "export enrollment intent", {})
    assert guide.read_json(result["enrollment_intent"], private=True)["policy"] == (
        guide.enrollment_policy(config)
    )
    assert "connection" not in result
    assert wizard.workflow(args, config)[1]["fleet_handoff"] == result
    args.skip_enrollment_handoff = True
    assert wizard.workflow(args, config)[1] == {}

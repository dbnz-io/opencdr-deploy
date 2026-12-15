"""Exercise the guided ZIP grant boundary using a synthetic StackSet provider."""

import json
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from test_guided_install import organization
from test_stackset_deploy import ADMIN, NAME, OU, REGION, Provider, _members, release

from opencdr_deploy import artifacts, guided_review
from opencdr_deploy import guided_install as guide
from opencdr_deploy import stackset_deploy as deploy
from opencdr_deploy.deployment_template import digest
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.stackset_runtime_access import guided_runtime_policy


@pytest.mark.parametrize("grant", [True, False], ids=["reviewed-grant", "no-grant-in-review"])
def test_guided_runtime_grant_precedes_rollout_claim(tmp_path, monkeypatch, capsys, grant):
    from opencdr_deploy import guided_runtime_access

    aws = Provider()
    members = _members(aws, 2)
    directory, pin = release(tmp_path / "core")
    config = organization(tmp_path)
    bucket = f"opencdr-artifacts-{ADMIN}-{REGION}"
    config["core"].update(
        artifact_bucket=bucket, release_directory=str(directory), release_sha256=pin
    )
    config["organization"].update(
        stack_set_name=NAME, organizational_unit_ids=[OU], target_account_ids=members
    )
    fleet = config["fleet"]["account_id"]
    roles = {key: f"arn:aws:iam::{fleet}:role/{key}" for key in guide.FLEET_READ_ROLES}
    monkeypatch.setattr(guide, "fleet_verified", lambda *_: roles)
    monkeypatch.setattr("boto3.Session", lambda **_: aws.session)
    args = SimpleNamespace(part="core", plan=tmp_path / "plan.json", plan_sha256="a" * 64)
    claim = guide.companion(args.plan, "core", "apply-started.json")
    template = artifacts.artifact_bucket_template(ADMIN, REGION)
    policy = template["Resources"]["ArtifactBucketPolicy"]["Properties"]["PolicyDocument"]
    live = deepcopy(policy)
    arn = f"arn:aws:s3:::{bucket}"
    live["Statement"][0]["Resource"] = [arn, arn + "/*"]
    for row in live["Statement"][1:]:
        row["Resource"] = f"{arn}/{deploy.PREFIX}*"
    aws.s3.get_bucket_policy.return_value = {"Policy": json.dumps(live)}

    def prepare(native, profile):
        assert profile == config["core"]["profile"]
        if not grant:
            return None
        before = digest(template)
        proposed = guided_runtime_policy(policy, native["scope"], native["artifact"])
        policy.update(proposed)
        return {
            "stack_id": (
                f"arn:aws:cloudformation:{REGION}:{ADMIN}:stack/opencdr-artifacts-{REGION}/"
                "3f3a3fbe-c937-4eb3-a87d-e36a0af3f663"
            ),
            "before_sha256": before,
            "after_sha256": digest(template),
            "statement": proposed["Statement"][-1],
        }

    ensure = Mock(side_effect=FleetManagerError("policy update pending"))
    monkeypatch.setattr(guided_runtime_access, "prepare", prepare)
    monkeypatch.setattr(guided_runtime_access, "ensure", ensure)
    check_readers = deploy.check_guided_readers

    def before_claim(native):
        assert not claim.exists()
        return check_readers(native)

    readers = Mock(side_effect=before_claim)
    monkeypatch.setattr(deploy, "check_guided_readers", readers)
    result = guide.prepare(args, config)
    record = guide.read_review(args, "core", config, result["review_sha256"])
    native_args = guide.native_args(args, config, record)
    native = deploy.read_plan(native_args.plan, native_args.plan_sha256)
    guided_review.summarize(record, native)
    output = capsys.readouterr().out
    ensure.assert_not_called()
    args.review_sha256 = result["review_sha256"]
    if not grant:
        assert "runtime_access" not in record
        assert "s3:GetObject" not in output
        with pytest.raises(FleetManagerError, match="s3:GetObject"):
            guide.apply(args, config)
        ensure.assert_not_called()
        readers.assert_called_once_with(native_args)
        assert not claim.exists()
        return

    assert all(text in output for text in ("s3:GetObject", *members, "runtime.zip"))
    assert native["artifact"]["runtime_key"] in output
    intent = record["runtime_access"]
    assert intent["statement"] == policy["Statement"][-1]
    legacy = {k: v for k, v in record.items() if k != "runtime_access"}
    args.review_sha256 = artifacts.sha256(guide.encode(legacy))
    with pytest.raises(FleetManagerError, match="digest mismatch"):
        guide.apply(args, config)
    ensure.assert_not_called()
    args.review_sha256 = result["review_sha256"]
    with pytest.raises(FleetManagerError, match="policy update pending"):
        guide.apply(args, config)
    ensure.assert_called_once_with(args, native_args, intent)
    readers.assert_not_called()
    assert not claim.exists()
    aws.s3.put_object.assert_not_called()
    aws.cfn.create_stack_set.assert_not_called()

    def complete(*_):
        assert not claim.exists()
        live["Statement"].append(intent["statement"])
        aws.s3.get_bucket_policy.return_value = {"Policy": json.dumps(live)}

    ensure.side_effect = complete
    receipt = guide.apply(args, config)
    assert receipt["operation_id"] == native["plan_id"]
    assert guide.read_json(claim, private=True)["review_sha256"] == args.review_sha256
    assert guide.apply(args, config) == receipt
    assert ensure.call_count == 2
    readers.assert_called_once_with(native_args)
    aws.cfn.create_stack_instances.assert_called_once()

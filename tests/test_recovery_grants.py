"""Exercise reviewed recovery grants against the synthetic managed bucket and member profiles."""

import json
from base64 import b64encode
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError
from test_guided_runtime_access import ACCOUNT, ADMIN, BUCKET, REGION, ROLE_NAME
from test_guided_runtime_access import aws as aws

from opencdr_deploy import guided_recovery as recovery
from opencdr_deploy import guided_runtime_access as access
from opencdr_deploy import recovery_reader
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.stackset_runtime_access import (
    guided_runtime_policy,
    require_runtime_readers,
)

SSO_PATH = "/aws-reserved/sso.amazonaws.com/eu-west-1/"
ROLE = "AWSReservedSSO_Recovery_0123456789abcdef"


def _arn(account):
    return f"arn:aws:iam::{account}:role{SSO_PATH}{ROLE}"


def _temporary(aws, accounts):
    return recovery_reader.statement(
        aws.native["scope"],
        aws.native["artifact"],
        {a: _arn(a) for a in accounts},
        (datetime.now(UTC) + timedelta(hours=23)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )


def _ensure(aws, failed, intent, extra):
    access.recovery_ensure(
        aws.outer,
        aws.native,
        "synthetic",
        failed,
        ROLE_NAME,
        intent,
        lambda: None,
        temporary=extra,
    )


def _member(account, head):
    role_id = "AROA123456789ABCDEF12"
    clients = {"sts": Mock(), "iam": Mock(), "s3": Mock()}
    clients["sts"].get_caller_identity.return_value = {
        "Account": account,
        "Arn": f"arn:aws:sts::{account}:assumed-role/{ROLE}/test",
        "UserId": f"{role_id}:test",
    }
    clients["iam"].get_role.return_value = {
        "Role": {"RoleId": role_id, "RoleName": ROLE, "Path": SSO_PATH, "Arn": _arn(account)}
    }
    clients["s3"].head_object.side_effect = head
    return SimpleNamespace(region_name=REGION, client=lambda name, **kw: clients[name])


@pytest.fixture
def flow(aws, monkeypatch):
    # Isolate the grant and artifact checks from unrelated StackSet and storage lookups.
    r = recovery.Recovery.__new__(recovery.Recovery)
    r.base, r.native, r.plan = aws.outer.plan, aws.args, aws.native
    r.scope, r.region, r.failed = r.plan["scope"], REGION, aws.members
    r.admin, r.cfn, r.template = aws.session, aws.cfn, {}
    r.arn, r.identities = "synthetic-stackset", {}
    r.child, r.claim = SimpleNamespace(plan_sha256="a" * 64), {"review_sha256": "b" * 64}
    r._live = Mock(return_value={"ExecutionRoleName": ROLE_NAME})
    r._healthy, r._roles, r._pinned = (
        Mock(),
        Mock(return_value=dict.fromkeys(r.failed, "AROA12345678901234567")),
        Mock(),
    )
    r.targets = dict.fromkeys(r.failed)
    r.journals = {a: recovery.path(r.base, "member-" + a) for a in r.failed}
    r.sizes = {"runtime": 1073, "template": 345}
    stacks = {a: "original-" + a for a in [ADMIN, *r.failed]}
    monkeypatch.setattr(recovery.recovery, "baseline", Mock(return_value=stacks))
    monkeypatch.setattr(recovery.deploy, "require_unlocked", Mock())
    monkeypatch.setattr(recovery.restore, "imported_stack", Mock(return_value=None))
    monkeypatch.setattr(
        recovery,
        "_owned",
        Mock(
            return_value=[
                {
                    "logical_id": "Data",
                    "type": "AWS::S3::Bucket",
                    "name": "example-bucket",
                    "fixed": False,
                    "exists": True,
                    "identity": "example-bucket",
                    "tags": "match",
                }
            ]
        ),
    )
    art = r.plan["artifact"]

    def head(**kw):
        assert kw["Bucket"] == BUCKET and kw["ExpectedBucketOwner"] == ADMIN
        assert kw["ChecksumMode"] == "ENABLED"
        name = next(k for k in r.sizes if art[k + "_key"] == kw["Key"])
        return {
            "ChecksumSHA256": b64encode(bytes.fromhex(art[name + "_sha256"])).decode(),
            "ServerSideEncryption": "AES256",
            "ContentLength": r.sizes[name],
            "VersionId": "v-" + name,
        }

    def denied_template(**kw):
        if kw["Key"] == art["template_key"] and not aws.cfn.execute_change_set.called:
            raise ClientError({"Error": {"Code": "403"}}, "HeadObject")
        return head(**kw)

    aws.s3.head_object.side_effect = head
    r.sessions = {
        ACCOUNT: _member(ACCOUNT, denied_template),
        r.failed[1]: _member(r.failed[1], head),
    }
    return r


def _review(flow):
    flow.review = review = flow._review()
    flow.pin = recovery.deploy.sha256(recovery.guide.encode(review))
    flow.approval = SimpleNamespace(plan=flow.base, review_sha256=flow.pin)
    access.recovery_validate(
        flow.plan,
        flow.failed,
        ROLE_NAME,
        review["zip_access"],
        temporary=review["temporary_reader"],
    )
    return review


@pytest.mark.parametrize("existing_execution", [0, 1, 2])
def test_mixed_member_access_proposes_only_missing_grants_and_pins_readback(
    aws, flow, existing_execution
):
    policy = access._policy(aws.template)
    if existing_execution:
        scope = flow.scope | {"target_account_id": flow.failed[:existing_execution]}
        policy.update(guided_runtime_policy(policy, scope, flow.plan["artifact"]))
        aws.publish()
    before = deepcopy(aws.template)
    review = _review(flow)
    assert review["readers"] == {ACCOUNT: _arn(ACCOUNT)}
    extra = review["temporary_reader"]
    assert extra == review["zip_access"]["temporary_reader"]
    assert extra["Principal"]["AWS"] == [f"arn:aws:iam::{ACCOUNT}:root"]
    assert extra["Condition"]["ArnEquals"]["aws:PrincipalArn"] == [_arn(ACCOUNT)]
    assert extra["Condition"]["DateLessThan"]["aws:CurrentTime"] == review["expires"]
    assert extra["Resource"] == [
        f"arn:aws:s3:::{BUCKET}/" + flow.plan["artifact"][key]
        for key in ("runtime_key", "template_key")
    ]
    execution = review["zip_access"]["statement"]
    if existing_execution == len(flow.failed):
        assert execution is None
    else:
        assert execution["Condition"]["ArnEquals"]["aws:PrincipalArn"] == [
            f"arn:aws:iam::{a}:role/{ROLE_NAME}" for a in flow.failed[existing_execution:]
        ]
        access._policy(before)["Statement"].append(execution)
    access._policy(before)["Statement"].append(extra)
    aws.cfn.create_change_set.assert_not_called()
    flow._access()
    assert aws.template == before
    assert recovery.path(flow.base, "access").is_file()
    for session in flow.sessions.values():
        calls = session.client("s3").head_object.call_args_list
        assert [c.kwargs["Key"] for c in calls[-2:]] == [
            flow.plan["artifact"][key] for key in ("runtime_key", "template_key")
        ]
    flow._access()
    aws.cfn.create_change_set.assert_called_once()
    aws.cfn.execute_change_set.assert_called_once()
    aws.cfn.create_stack_instances.assert_not_called()
    aws.s3.put_bucket_policy.assert_not_called()
    aws.s3.put_object.assert_not_called()


@pytest.mark.parametrize("drift", ["denied", "checksum", "version"])
def test_member_must_read_both_reviewed_versions_after_update_before_marker(aws, flow, drift):
    _review(flow)
    s3 = flow.sessions[ACCOUNT].client("s3")
    original = s3.head_object.side_effect

    def changed(**kw):
        answer = original(**kw)
        if kw["Key"] == flow.plan["artifact"]["template_key"]:
            if drift == "denied":
                raise ClientError({"Error": {"Code": "AccessDenied"}}, "HeadObject")
            answer["VersionId" if drift == "version" else "ChecksumSHA256"] = "changed"
        return answer

    s3.head_object.side_effect = changed
    with pytest.raises(FleetManagerError):
        flow._access()
    assert not recovery.path(flow.base, "access").exists()
    s3.head_object.side_effect = original
    flow._access()
    assert recovery.path(flow.base, "access").is_file()
    aws.cfn.execute_change_set.assert_called_once()
    aws.cfn.create_change_set.assert_called_once()


@pytest.mark.parametrize("drift", ["role", "expiry"])
def test_active_approval_rechecked_before_policy_write(aws, flow, drift, monkeypatch):
    _review(flow)
    if drift == "role":
        flow.sessions[ACCOUNT].client("iam").get_role.return_value["Role"]["RoleId"] += "X"
    else:
        clock = Mock(wraps=datetime)
        clock.now.return_value = datetime.now(UTC) + timedelta(hours=25)
        monkeypatch.setattr(recovery, "datetime", clock)
    with pytest.raises(FleetManagerError):
        flow._access()
    aws.cfn.create_change_set.assert_not_called()
    aws.cfn.execute_change_set.assert_not_called()


@pytest.mark.parametrize("drift", ["other-member", "other-release", "swap", "omit", "broaden"])
def test_temporary_grant_cannot_be_swapped_or_used_as_execution_grant(aws, drift):
    failed = [ACCOUNT]
    extra = _temporary(aws, failed)
    intent = access.recovery_prepare(aws.native, "synthetic", failed, ROLE_NAME, temporary=extra)
    if drift == "other-member":
        extra = _temporary(aws, [aws.members[1]])
        intent["temporary_reader"] = extra
    elif drift == "other-release":
        manifest = aws.native["artifact"]["manifest_sha256"]
        extra["Resource"] = [r.replace(manifest, "0" * 64) for r in extra["Resource"]]
    elif drift == "swap":
        intent["statement"] = extra
    elif drift == "omit":
        intent = None
    else:
        extra["Resource"].append(f"arn:aws:s3:::{BUCKET}/*")
    with pytest.raises(FleetManagerError):
        _ensure(aws, failed, intent, extra)
    aws.cfn.create_change_set.assert_not_called()
    aws.cfn.execute_change_set.assert_not_called()


def test_expired_caller_grant_preserved_and_cannot_supply_execution_role(aws):
    previous = _temporary(aws, [ACCOUNT])
    previous["Condition"]["DateLessThan"]["aws:CurrentTime"] = "2000-01-01T00:00:00Z"
    access._policy(aws.template)["Statement"].append(previous)
    aws.publish()
    with pytest.raises(FleetManagerError):
        require_runtime_readers(
            access._policy(aws.template),
            aws.native["scope"] | {"target_account_id": [ACCOUNT]},
            aws.native["artifact"],
        )
    extra = _temporary(aws, [ACCOUNT])
    intent = access.recovery_prepare(aws.native, "synthetic", [ACCOUNT], ROLE_NAME, temporary=extra)
    assert intent["statement"] is not None
    _ensure(aws, [ACCOUNT], intent, extra)
    assert access._policy(aws.template)["Statement"][3:] == [previous, intent["statement"], extra]


def test_matching_change_set_but_missing_live_expiry_stops_before_access_marker(aws, flow):
    _review(flow)

    def changed(**kwargs):
        result = aws.execute(**kwargs)
        live = json.loads(aws.s3.get_bucket_policy.return_value["Policy"])
        del live["Statement"][-1]["Condition"]["DateLessThan"]
        aws.s3.get_bucket_policy.return_value = {"Policy": json.dumps(live)}
        return result

    aws.cfn.execute_change_set.side_effect = changed
    with pytest.raises(FleetManagerError, match="differs"):
        flow._access()
    assert not recovery.path(flow.base, "access").exists()
    aws.publish()
    flow._access()
    aws.cfn.execute_change_set.assert_called_once()
    aws.cfn.create_change_set.assert_called_once()

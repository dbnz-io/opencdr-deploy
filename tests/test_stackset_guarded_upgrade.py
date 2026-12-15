import base64
import io
import json
import zipfile
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from test_detection_activation import (
    ADMIN_ACCOUNT,
    BUCKET,
    MEMBER_ACCOUNT,
    MEMBER_ARN,
    SET_ARN,
    SET_ID,
    head,
    prepare_stackset,
    stackset_error,
    use_delegated_administrator,
    write_document,
)
from test_detection_activation import stackset_system as stackset_system
from test_detection_activation import system as system

from opencdr_deploy import detection_activation as activation
from opencdr_deploy import stackset_deploy as deploy
from opencdr_deploy import stackset_upgrade as upgrade
from opencdr_deploy.fleet_api import FleetManagerError

pytestmark = pytest.mark.usefixtures("system", "stackset_system")


def build_release(env, path):
    path.mkdir()
    template = json.loads((env.args.directory / "template.json").read_text())
    with zipfile.ZipFile(path / "runtime.zip", "w") as archive:
        archive.writestr("src/synthetic.py", "# updated synthetic Core package")
    runtime = deploy.sha256((path / "runtime.zip").read_bytes())
    config = template["Resources"]["ProcessorLambdaFunction"]["Properties"]
    config["Environment"]["Variables"]["DETECTION_RUNTIME_ID"] = runtime
    template_sha256 = write_document(path / "template.json", template)
    release_sha256 = write_document(
        path / "release.json",
        {
            "schema": "opencdr.deployment/1",
            "product": "opencdr",
            "version": "1.2.4",
            "management_contract_major": 2,
            "files": {"template.json": template_sha256, "runtime.zip": runtime},
        },
    )
    return path, release_sha256, runtime


def configure_provider(env, monkeypatch):
    env.session.client("sts").get_caller_identity.return_value["UserId"] = "AROAMEMBER:session"
    env.org.describe_organization.return_value = {
        "Organization": {
            "Id": env.reviewed["scope"]["organization_id"],
            "MasterAccountId": ADMIN_ACCOUNT,
            "FeatureSet": "ALL",
        }
    }
    env.org.list_aws_service_access_for_organization.return_value = {
        "EnabledServicePrincipals": [
            {
                "ServicePrincipal": "member.org.stacksets.cloudformation.amazonaws.com",
            }
        ]
    }
    env.s3.get_bucket_versioning.return_value = {"Status": "Enabled"}
    env.s3.get_bucket_lifecycle_configuration.side_effect = stackset_error(
        "NoSuchLifecycleConfiguration"
    )
    policy = {
        "Effect": "Deny",
        "Principal": "*",
        "Resource": f"arn:aws:s3:::{BUCKET}/{deploy.PREFIX}*",
    }
    env.s3.get_bucket_policy.return_value = {
        "Policy": json.dumps(
            {
                "Statement": [
                    policy
                    | {
                        "Action": "s3:PutObject",
                        "Condition": {"Null": {"s3:if-none-match": "true"}},
                    },
                    policy | {"Action": ["s3:DeleteObject", "s3:DeleteObjectVersion"]},
                    {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": policy["Resource"] + "/runtime.zip",
                        "Principal": {"AWS": f"arn:aws:iam::{MEMBER_ACCOUNT}:root"},
                    },
                ]
            }
        )
    }
    writes = {}

    def put(**kwargs):
        key = kwargs["Key"]
        assert kwargs["ExpectedBucketOwner"] == env.reviewed["scope"]["artifact_bucket_owner"]
        assert kwargs["IfNoneMatch"] == "*"
        if key in writes:
            raise stackset_error("PreconditionFailed")
        writes[key] = kwargs
        return {"VersionId": "retained-version"}

    def describe_object(Key, **_):
        if Key not in writes:
            raise stackset_error("NotFound")
        stored = writes[Key]
        return {
            "ContentLength": len(stored["Body"]),
            "VersionId": "retained-version",
            "ChecksumSHA256": stored["ChecksumSHA256"],
            "ServerSideEncryption": stored["ServerSideEncryption"],
        }

    env.s3.put_object.side_effect = put
    env.s3.head_object.side_effect = describe_object

    def get(Key, **_):
        if Key not in writes:
            raise stackset_error("NoSuchKey")
        return {"Body": io.BytesIO(writes[Key]["Body"]), "VersionId": "retained-version"}

    env.s3.get_object.side_effect = get
    env.admin_cfn.list_stack_instances.return_value = {"Summaries": [env.instance]}
    monkeypatch.setattr(
        "boto3.Session",
        lambda profile_name, region_name: (
            env.session if profile_name == env.args.profile else env.admin
        ),
    )
    return writes


def test_guarded_upgrade_accepts_delegated_member_role_and_still_pins_it(
    stackset_system, monkeypatch, tmp_path
):
    env = stackset_system
    use_delegated_administrator(env)
    initial, _ = prepare_stackset(env)
    assert activation.apply(initial, env.session)["applied"]
    writes = configure_provider(env, monkeypatch)
    release_dir, release_sha256, _ = build_release(env, tmp_path / "next-release")
    args = SimpleNamespace(
        **(env.reviewed["scope"] | {"stack_set_arn": SET_ARN}),
        profile=env.args.stackset_admin_profile,
        directory=release_dir,
        sha256=release_sha256,
    )
    member_profiles = {MEMBER_ACCOUNT: args.profile}
    review = deploy.plan(args, env.admin, member_profiles=member_profiles)
    barrier = review["member_barrier"]
    assert (
        barrier["administrator"] == barrier["members"][MEMBER_ACCOUNT]["principal"] == "AROAMEMBER"
    )
    args.plan = tmp_path / "reviewed-upgrade.json"
    args.plan_sha256 = write_document(args.plan, review)
    actor = env.session.client("sts").get_caller_identity.return_value
    actor["UserId"] = "AROAOTHER:session"
    with pytest.raises(FleetManagerError, match="principal changed"):
        deploy.apply(args, env.admin, member_profiles=member_profiles)
    assert head(env)["activation_revision"] == 1
    actor["UserId"] = "AROAMEMBER:new-session"
    assert deploy.apply(args, env.admin, member_profiles=member_profiles)["state"] == (
        "paused-waiting-drain"
    )
    assert head(env)["activation_revision"] == 2
    assert not writes


def test_guarded_upgrade_rejects_admin_profile_for_another_account(stackset_system):
    env = stackset_system
    with pytest.raises(FleetManagerError, match="one profile per target"):
        upgrade.prepare_barrier(env.reviewed, "admin", env.admin, {}, {MEMBER_ACCOUNT: "admin"})
    env.admin_cfn.describe_stack_instance.assert_not_called()


@pytest.mark.parametrize("outcome", ["success", "lost-committed", "lost-unknown"])
def test_guarded_update_uses_original_cross_account_barrier(
    stackset_system, monkeypatch, tmp_path, outcome
):
    env = stackset_system
    initial_activation, _ = prepare_stackset(env)
    assert activation.apply(initial_activation, env.session)["applied"]
    writes = configure_provider(env, monkeypatch)
    release_dir, release_sha256, runtime = build_release(env, tmp_path / "next-release")
    args = SimpleNamespace(
        **(env.reviewed["scope"] | {"stack_set_arn": SET_ARN}),
        profile=env.args.stackset_admin_profile,
        directory=release_dir,
        sha256=release_sha256,
    )
    member_profiles = {MEMBER_ACCOUNT: env.args.profile}
    review = deploy.plan(args, env.admin, member_profiles=member_profiles)
    args.plan = tmp_path / "reviewed-upgrade.json"
    args.plan_sha256 = write_document(args.plan, review)
    assert head(env)["activation_revision"] == 1
    assert review["member_barrier"]["members"][MEMBER_ACCOUNT]["revision"] == 1
    with pytest.raises(FleetManagerError, match="uses upgrade-apply"):
        deploy.apply(args, env.admin)
    first = deploy.apply(args, env.admin, member_profiles=member_profiles)
    assert first["state"] == "paused-waiting-drain"
    assert head(env)["activation_revision"] == 2
    assert "activation" not in head(env)
    assert head(env)["deployment_pending"] == upgrade.operation_barrier(review)
    assert not writes
    env.admin_cfn.update_stack_set.assert_not_called()
    assert deploy.apply(args, env.admin, member_profiles=member_profiles) == first
    assert head(env)["activation_revision"] == 2
    monkeypatch.setattr(activation, "DRAIN_SECONDS", 0)
    real_claim = upgrade.read_claim

    def elapsed(*arguments):
        receipt = real_claim(*arguments)
        return upgrade.PauseClaim(receipt.observed_at, receipt.aws_now + 1)

    monkeypatch.setattr(upgrade, "read_claim", elapsed)
    current = env.admin_cfn.describe_stack_set.return_value["StackSet"]
    artifact, template, _, _ = deploy.source_template(release_dir, release_sha256, review["scope"])
    previous = env.admin_cfn.describe_stack_set_operation.return_value["StackSetOperation"]
    operation = {
        "Action": "UPDATE",
        "OperationId": review["plan_id"],
        "StackSetId": SET_ID,
        "Status": "RUNNING",
    }

    def update(**kwargs):
        assert kwargs["OperationId"] == review["plan_id"]
        assert kwargs["DeploymentTargets"]["Accounts"] == [MEMBER_ACCOUNT]
        if outcome != "lost-unknown":
            current.update(
                TemplateBody=json.dumps(template),
                Parameters=kwargs["Parameters"],
                Tags=kwargs["Tags"],
            )
            env.admin_cfn.describe_stack_set_operation.return_value = {
                "StackSetOperation": operation
            }
            env.admin_cfn.list_stack_set_operations.return_value = {
                "Summaries": [previous, operation]
            }
        if outcome.startswith("lost"):
            raise stackset_error("RequestTimeout")
        return {"OperationId": review["plan_id"]}

    env.admin_cfn.update_stack_set.side_effect = update
    if outcome.startswith("lost"):
        with pytest.raises(FleetManagerError, match="observe this same plan"):
            deploy.apply(args, env.admin, member_profiles=member_profiles)
    else:
        assert (
            deploy.apply(args, env.admin, member_profiles=member_profiles)["state"] == "submitted"
        )
    if outcome == "lost-unknown":
        with pytest.raises(FleetManagerError, match="already claimed"):
            deploy.apply(args, env.admin, member_profiles=member_profiles)
        assert env.admin_cfn.update_stack_set.call_count == 1
        assert "activation" not in head(env)
        return
    assert deploy.apply(args, env.admin, member_profiles=member_profiles)["state"] == "submitted"
    assert env.admin_cfn.update_stack_set.call_count == 1
    assert deploy.observe(args, env.admin)["deployment_verified"] is False
    operation["Status"] = "SUCCEEDED"
    env.instance["LastOperationId"] = review["plan_id"]
    receipt = deploy.observe(args, env.admin)
    assert receipt["deployment_verified"] is True
    env.stack.update(
        StackStatus="UPDATE_COMPLETE",
        Parameters=deploy.parameters_from(template, artifact),
        LastUpdatedTime=datetime(2026, 1, 2, tzinfo=UTC),
    )
    env.cfn.get_template.return_value = {"TemplateBody": template}
    env.config["CodeSha256"] = base64.b64encode(bytes.fromhex(runtime)).decode()
    env.config["Environment"]["Variables"]["DETECTION_RUNTIME_ID"] = runtime
    env.config["RevisionId"] = "upgraded-runtime"
    env.args.directory, env.args.release_sha256 = release_dir, release_sha256
    env.args.stackset_plan, env.args.stackset_plan_sha256 = args.plan, args.plan_sha256
    env.args.stackset_receipt = tmp_path / "upgrade-receipt.json"
    env.args.stackset_receipt_sha256 = write_document(env.args.stackset_receipt, receipt)
    env.args.output = tmp_path / "new-activation.json"
    with pytest.raises(FleetManagerError, match="Create a fresh backfill"):
        activation.plan(env.args, env.session)
    env.ddb.put_item(
        TableName="feed",
        Item=activation.encode(env.job | {"created_at": "2026-01-02T02:00:00+00:00"}),
    )
    new_activation, _ = prepare_stackset(env)
    assert activation.apply(new_activation, env.session)["revision"] == 3
    assert activation.apply(new_activation, env.session)["duplicate"]
    assert head(env)["activation"]["runtime_sha256"] == runtime
    assert "deployment_pending" not in head(env)


def test_member_pause_phase_revalidates_every_generation_before_any_member_write(monkeypatch):
    first, second = MEMBER_ACCOUNT, "333333333333"
    epoch = "reviewed-epoch"
    context = SimpleNamespace(stack_id=MEMBER_ARN)
    snapshot = {
        "tables": {
            "DetectionFeedTable": {"id": "old-feed"},
            "SignalsTableV2": {"id": "old-source"},
        },
        "epoch": epoch,
        "runtime_sha256": "a" * 64,
        "deployment_pending": None,
    }
    member = (context, "AROAMEMBER", snapshot, {"activation_revision": 3})
    expected = upgrade._paused_facts(*member)
    members = {account: expected for account in (first, second)}
    plan = {"plan_id": "a" * 32}
    monkeypatch.setattr(upgrade, "validate_barrier", lambda _: {"members": members})
    monkeypatch.setattr(
        upgrade,
        "_members",
        lambda *_: (
            "AROAADMIN",
            {
                first: member,
                second: (context, "AROAMEMBER", snapshot, {"activation_revision": 4}),
            },
        ),
    )
    monkeypatch.setattr(
        upgrade,
        "_claim_member",
        lambda *_: pytest.fail("partial stale review was allowed to write"),
    )
    with pytest.raises(FleetManagerError, match="member changed after review"):
        upgrade.pause_barrier(plan, "f" * 64, "admin", None, {}, {})


def test_partial_member_pause_resumes_original_claim_without_writing_first_member_twice(
    system, monkeypatch
):
    first, second = MEMBER_ACCOUNT, "333333333333"
    epoch = "reviewed-epoch"
    plans = {}
    ddb = system.ddb
    tables = {first: "feed", second: "second-feed"}
    ddb.create_table(
        TableName="second-feed",
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sequence", "AttributeType": "N"},
        ],
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sequence", "KeyType": "RANGE"},
        ],
    )
    plan = {
        "plan_id": "b" * 32,
        "scope": {"target_account_id": [first, second]},
    }
    for account, table in tables.items():
        ddb.put_item(
            TableName=table,
            Item=activation.encode(
                {
                    "pk": "detections",
                    "sequence": 0,
                    "activation_revision": 8,
                    "table_id": "physical-" + table,
                    "epoch": epoch,
                }
            ),
        )
        context = SimpleNamespace(
            stack_id=f"{MEMBER_ARN}/{account}",
            actor=f"arn:aws:iam::{account}:role/operator",
            client=lambda _: ddb,
            recheck_member=lambda: None,
        )
        template = {
            "epoch": epoch,
            "runtime_sha256": "a" * 64,
            "tables": {
                "DetectionFeedTable": {"id": "physical-" + table, "name": table},
                "SignalsTableV2": {"id": "physical-source"},
            },
        }
        plans[account] = (context, template)

    def members(*_):
        result = {}
        for account, table in tables.items():
            current = activation.decode(
                ddb.get_item(TableName=table, Key=activation.HEAD, ConsistentRead=True)["Item"]
            )
            context, template = plans[account]
            snapshot = template | {"deployment_pending": current.get("deployment_pending")}
            result[account] = (context, f"principal{account}", snapshot, current)
        return "admin", result

    barrier = {account: upgrade._paused_facts(*data) for account, data in members()[1].items()}
    monkeypatch.setattr(upgrade, "_members", members)
    monkeypatch.setattr(upgrade, "validate_barrier", lambda _: {"members": barrier})
    transaction = ddb.transact_write_items
    attempts = []

    def fail_second_once(**kwargs):
        table = kwargs["TransactItems"][0]["Update"]["TableName"]
        attempts.append(table)
        if attempts == ["feed", "second-feed"]:
            raise stackset_error("RequestTimeout")
        return transaction(**kwargs)

    monkeypatch.setattr(ddb, "transact_write_items", fail_second_once)
    current = {"StackSetARN": SET_ARN}
    with pytest.raises(type(stackset_error("RequestTimeout"))):
        upgrade.pause_barrier(plan, "e" * 64, "admin", None, current, {})
    assert members()[1][first][-1]["activation_revision"] == 9
    assert members()[1][second][-1]["activation_revision"] == 8
    with pytest.raises(FleetManagerError, match="Every reviewed member"):
        upgrade.verify_paused(plan, "e" * 64, "admin", None, current, {})
    assert upgrade.pause_barrier(plan, "e" * 64, "admin", None, current, {})["state"] == (
        "paused-waiting-drain"
    )
    assert members()[1][first][-1]["activation_revision"] == 9
    assert members()[1][second][-1]["activation_revision"] == 9
    assert attempts == ["feed", "second-feed", "second-feed"]

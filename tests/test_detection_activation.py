import base64
import json
import zipfile
from copy import deepcopy
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import Mock

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from opencdr_deploy import artifacts, stackset_activation, stackset_deploy
from opencdr_deploy import detection_activation as activation
from opencdr_deploy.fleet_api import FleetManagerError


@pytest.fixture
def system(tmp_path, monkeypatch):
    with mock_aws():
        ddb = boto3.client("dynamodb", region_name="us-east-1")
        describe = ddb.describe_table

        def with_identity(**kwargs):
            # Moto omits TableId. Model distinct physical identities explicitly;
            # conditions and transactions still execute through Moto's engine.
            result = describe(**kwargs)
            result["Table"]["TableId"] = "physical-" + kwargs["TableName"]
            return result

        monkeypatch.setattr(ddb, "describe_table", with_identity)
        for name in ("feed", "signals"):
            ddb.create_table(
                TableName=name,
                BillingMode="PAY_PER_REQUEST",
                AttributeDefinitions=[
                    {"AttributeName": k, "AttributeType": "N" if k == "sequence" else "S"}
                    for k in ("pk", "sequence", "day", "order")
                ],
                KeySchema=[
                    {"AttributeName": "pk", "KeyType": "HASH"},
                    {"AttributeName": "sequence", "KeyType": "RANGE"},
                ],
                GlobalSecondaryIndexes=[
                    {
                        "IndexName": "by-day",
                        "KeySchema": [
                            {"AttributeName": "day", "KeyType": "HASH"},
                            {"AttributeName": "order", "KeyType": "RANGE"},
                        ],
                        "Projection": {"ProjectionType": "ALL"},
                    }
                ],
            )
        ids = {
            "DetectionFeedTable": "feed",
            "SignalsTableV2": "signals",
            "ProcessorLambdaFunction": "opencdr-dev-processor",
        }
        table_ids = {
            name: ddb.describe_table(TableName=name)["Table"]["TableId"]
            for name in ("feed", "signals")
        }
        ddb.put_item(
            TableName="feed",
            Item=activation.encode(
                {
                    "pk": "detections",
                    "sequence": 0,
                    "epoch": "e" * 32,
                    "table_id": table_ids["feed"],
                    "last_sequence": 3,
                }
            ),
        )
        job = {
            "pk": "backfill#history",
            "sequence": 0,
            "state": "completed",
            "retained_source_scan_complete": True,
            "epoch": "e" * 32,
            "feed_table_id": table_ids["feed"],
            "source_table_id": table_ids["signals"],
            "plan_digest": "b" * 64,
            "rev": 2,
            "counts": {"published": 3, "expired": 1, "invalid": 0, "conflict": 0},
            "created_at": "2026-01-01T01:00:00+00:00",
        }
        ddb.put_item(TableName="feed", Item=activation.encode(job))
        env = {
            "DETECTION_ACTIVATION_REQUIRED": "true",
            "DETECTION_RUNTIME_ID": "a" * 64,
            "DETECTION_FEED_TABLE_NAME": "feed",
            "SIGNALS_TABLE_NAME": "signals",
        }
        template = {
            "Resources": {
                "ProcessorLambdaFunction": {
                    "Type": "AWS::Lambda::Function",
                    "Properties": {
                        "Handler": "src.handlers.processor.lambda_handler",
                        "Environment": {"Variables": deepcopy(env)},
                    },
                },
                "DetectionFeedTable": {"Type": "AWS::DynamoDB::Table"},
                "SignalsTableV2": {"Type": "AWS::DynamoDB::Table"},
            }
        }
        cfn, lambdas, sts, events, session = (Mock() for _ in range(5))
        stack = {
            "StackId": "arn:aws:cloudformation:us-east-1:111111111111:stack/opencdr-dev/test",
            "StackStatus": "UPDATE_COMPLETE",
            "CreationTime": datetime(2026, 1, 1, tzinfo=UTC),
            "Parameters": [],
        }
        cfn.describe_stacks.return_value = {"Stacks": [stack]}
        cfn.get_template.return_value = {"TemplateBody": template}
        cfn.list_stack_resources.return_value = {
            "StackResourceSummaries": [
                {"LogicalResourceId": k, "PhysicalResourceId": v} for k, v in ids.items()
            ]
        }
        config = {
            "FunctionArn": "arn:aws:lambda:us-east-1:111111111111:function:opencdr-dev-processor",
            "State": "Active",
            "LastUpdateStatus": "Successful",
            "Handler": "src.handlers.processor.lambda_handler",
            "Environment": {"Variables": env},
            "CodeSha256": base64.b64encode(bytes.fromhex("a" * 64)).decode(),
            "RevisionId": "revision-1",
            "LastModified": "2026-01-01T00:00:00+0000",
            "Timeout": 30,
        }
        lambdas.get_function_configuration.return_value = config
        lambdas.list_aliases.return_value = {"Aliases": []}
        lambdas.get_paginator.return_value.paginate.return_value = [
            {"EventSourceMappings": [{"FunctionArn": config["FunctionArn"]}]}
        ]
        sts.get_caller_identity.return_value = {
            "Account": "111111111111",
            "Arn": "arn:aws:iam::111111111111:role/operator",
        }
        session.client.side_effect = lambda service, **kwargs: {
            "dynamodb": ddb,
            "cloudformation": cfn,
            "lambda": lambdas,
            "events": events,
            "sts": sts,
        }[service]
        release = ({"product": "opencdr", "files": {"runtime.zip": "a" * 64}}, deepcopy(template))
        monkeypatch.setattr(artifacts, "load_release", lambda *args: release)
        args = SimpleNamespace(
            stack="opencdr-dev",
            action="activate",
            directory=tmp_path / "release",
            release_sha256="c" * 64,
            backfill_id="history",
            reason="Retained findings reviewed; unavailable history accepted",
            output=tmp_path / "activation.json",
            account_id="111111111111",
            region="us-east-1",
            profile="dev",
        )
        yield SimpleNamespace(
            ddb=ddb,
            cfn=cfn,
            lambdas=lambdas,
            config=config,
            events=events,
            session=session,
            args=args,
            template=template,
            job=job,
            stack=stack,
        )


def prepare(system):
    result = activation.plan(system.args, system.session)
    return SimpleNamespace(
        plan=system.args.output,
        sha256=result["sha256"],
        account_id=system.args.account_id,
        region=system.args.region,
    ), result


def head(system):
    return activation.decode(
        system.ddb.get_item(TableName="feed", Key=activation.HEAD, ConsistentRead=True)["Item"]
    )


ADMIN_ACCOUNT = "222222222222"
MEMBER_ACCOUNT = "111111111111"
REGION = "us-east-1"
BUCKET = "approved-shared-core-artifacts"
OU = "ou-abcd-abcdefgh"
CREATE_OPERATION = "a" * 32
SET_NAME = "opencdr-core-staging"
SET_ID = f"{SET_NAME}:11111111-1111-4111-8111-111111111111"
SET_ARN = f"arn:aws:cloudformation:{REGION}:{ADMIN_ACCOUNT}:stackset/{SET_ID}"
MEMBER_NAME = "StackSet-opencdr-core-staging-abcdef07"
MEMBER_ARN = (
    f"arn:aws:cloudformation:{REGION}:{MEMBER_ACCOUNT}:stack/"
    f"{MEMBER_NAME}/22222222-2222-4222-8222-222222222222"
)


def stackset_error(code):
    return ClientError(
        {"Error": {"Code": code, "Message": "private internal auth details"}}, "Read"
    )


def write_document(path, body):
    raw = (json.dumps(body, indent=2) + "\n").encode()
    path.write_bytes(raw)
    return artifacts.sha256(raw)


@pytest.fixture
def stackset_system(system, monkeypatch, tmp_path, request):
    admin, admin_sts, admin_cfn, org, s3 = (Mock() for _ in range(5))
    admin.client.side_effect = lambda service, **_: {
        "sts": admin_sts,
        "cloudformation": admin_cfn,
        "organizations": org,
        "s3": s3,
    }[service]
    admin_sts.get_caller_identity.return_value = {
        "Account": ADMIN_ACCOUNT,
        "Arn": f"arn:aws:sts::{ADMIN_ACCOUNT}:assumed-role/stackset-read/session",
        "UserId": "AROAADMIN:session",
    }
    scope = stackset_deploy.scope_from(
        {
            "account_id": ADMIN_ACCOUNT,
            "region": REGION,
            "organization_id": "o-abcdefghij",
            "management_account_id": ADMIN_ACCOUNT,
            "stack_set_name": SET_NAME,
            "stack_set_arn": None,
            "stage": "staging",
            "artifact_bucket": BUCKET,
            "artifact_bucket_owner": ADMIN_ACCOUNT,
            "organizational_unit_id": [OU],
            "target_account_id": [MEMBER_ACCOUNT],
            "call_as": "self",
            "principal_arn": [],
        }
    )
    directory = tmp_path / "stackset-release"
    directory.mkdir()
    runtime = directory / "runtime.zip"
    with zipfile.ZipFile(runtime, "w") as archive:
        archive.writestr("src/synthetic.py", "# synthetic tested Core package")
    runtime_sha = artifacts.sha256(runtime.read_bytes())
    system.config["CodeSha256"] = base64.b64encode(bytes.fromhex(runtime_sha)).decode()
    system.config["Environment"]["Variables"]["DETECTION_RUNTIME_ID"] = runtime_sha
    template = deepcopy(system.template)
    if hasattr(request, "param"):
        template["Resources"]["CoreEventRule"] = {
            "Type": "AWS::Events::Rule",
            "Properties": request.param,
        }
        system.cfn.list_stack_resources.return_value["StackResourceSummaries"].append(
            {"LogicalResourceId": "CoreEventRule", "PhysicalResourceId": "reviewed-core-rule"}
        )
        system.events.list_targets_by_rule.return_value = {"Targets": []}
    template["Parameters"] = {
        key: {"Type": "String"}
        for key in (
            "Stage",
            "ArtifactBucket",
            "ArtifactKey",
            "LegacyApiEnabled",
            "ManagementPrincipalArns",
            "PreserveRoleNames",
        )
    }
    function = template["Resources"]["ProcessorLambdaFunction"]["Properties"]
    function["Code"] = {"S3Bucket": {"Ref": "ArtifactBucket"}, "S3Key": {"Ref": "ArtifactKey"}}
    function["Environment"]["Variables"]["DETECTION_RUNTIME_ID"] = runtime_sha
    for name in ("DetectionFeedTable", "SignalsTableV2"):
        template["Resources"][name].update(DeletionPolicy="Retain", UpdateReplacePolicy="Retain")
    template_sha = write_document(directory / "template.json", template)
    release_pin = write_document(
        directory / "release.json",
        {
            "schema": "opencdr.deployment/1",
            "product": "opencdr",
            "version": "1.2.3",
            "management_contract_major": 2,
            "files": {"template.json": template_sha, "runtime.zip": runtime_sha},
        },
    )
    artifact, deployed, _, _ = stackset_deploy.source_template(directory, release_pin, scope)
    params = stackset_deploy.parameters_from(deployed, artifact)
    reviewed = {
        "schema": stackset_deploy.SCHEMA,
        "created_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "plan_id": CREATE_OPERATION,
        "operation": "create",
        "scope": scope,
        "artifact": artifact,
        "organizational_parents": {MEMBER_ACCOUNT: OU},
        "baseline": None,
    }
    plan_path = tmp_path / "stackset-plan.json"
    plan_pin = write_document(plan_path, reviewed)
    receipt = {
        "stack_set_arn": SET_ARN,
        "operation_id": CREATE_OPERATION,
        "state": "succeeded",
        "deployment_verified": True,
        "runtime_verified": False,
        "targets": [{"account_id": MEMBER_ACCOUNT, "region": REGION, "state": "succeeded"}],
    }
    receipt_path = tmp_path / "stackset-observation.json"
    receipt_pin = write_document(receipt_path, receipt)
    core = {
        "StackSetARN": SET_ARN,
        "StackSetId": SET_ID,
        "StackSetName": SET_NAME,
        "Status": "ACTIVE",
        "PermissionModel": "SERVICE_MANAGED",
        "AutoDeployment": {"Enabled": False},
        "ManagedExecution": {"Active": False},
        "TemplateBody": json.dumps(deployed),
        "Parameters": params,
        "Tags": [
            {"Key": key, "Value": value}
            for key, value in stackset_deploy.owned_tags(
                artifact, scope, CREATE_OPERATION, CREATE_OPERATION
            ).items()
        ],
    }
    instance = {
        "Account": MEMBER_ACCOUNT,
        "Region": REGION,
        "OrganizationalUnitId": OU,
        "StackSetId": SET_ID,
        "StackId": MEMBER_ARN,
        "Status": "CURRENT",
        "StackInstanceStatus": {"DetailedStatus": "SUCCEEDED"},
        "LastOperationId": CREATE_OPERATION,
        "ParameterOverrides": [],
    }
    admin_cfn.describe_stack_set.return_value = {"StackSet": core}
    admin_cfn.describe_stack_instance.return_value = {"StackInstance": instance}
    op = {
        "Action": "CREATE",
        "OperationId": CREATE_OPERATION,
        "StackSetId": SET_ID,
        "Status": "SUCCEEDED",
    }
    admin_cfn.describe_stack_set_operation.return_value = {"StackSetOperation": op}
    admin_cfn.list_stack_set_operation_results.return_value = {
        "Summaries": [{"Account": MEMBER_ACCOUNT, "Region": REGION, "Status": "SUCCEEDED"}],
    }
    admin_cfn.list_stack_set_operations.return_value = {"Summaries": [op]}
    org.describe_account.return_value = {"Account": {"Id": MEMBER_ACCOUNT, "State": "ACTIVE"}}
    org.list_parents.return_value = {"Parents": [{"Id": OU, "Type": "ORGANIZATIONAL_UNIT"}]}
    s3.get_bucket_location.return_value = {"LocationConstraint": None}
    s3.get_object.side_effect = stackset_error("NoSuchKey")
    monkeypatch.setattr(stackset_activation.boto3, "Session", Mock(return_value=admin))
    system.stack.update(
        StackId=MEMBER_ARN,
        StackName=MEMBER_NAME,
        StackStatus="CREATE_COMPLETE",
        Parameters=deepcopy(params),
    )
    system.cfn.get_template.return_value = {"TemplateBody": deployed}
    system.args.stack = MEMBER_ARN
    system.args.directory = directory
    system.args.release_sha256 = release_pin
    system.args.stackset_plan = plan_path
    system.args.stackset_plan_sha256 = plan_pin
    system.args.stackset_receipt = receipt_path
    system.args.stackset_receipt_sha256 = receipt_pin
    system.args.stackset_admin_profile = "stackset-reviewer"
    return SimpleNamespace(
        **vars(system),
        admin=admin,
        admin_cfn=admin_cfn,
        org=org,
        s3=s3,
        instance=instance,
        reviewed=reviewed,
        receipt=receipt,
    )


def use_delegated_administrator(env):
    """Model the Fleet account deploying and activating its own StackSet instance."""
    scope = env.reviewed["scope"]
    scope.update(
        account_id=MEMBER_ACCOUNT, artifact_bucket_owner=MEMBER_ACCOUNT, call_as="delegated-admin"
    )
    env.args.stackset_plan_sha256 = write_document(env.args.stackset_plan, env.reviewed)
    stackset = env.admin_cfn.describe_stack_set.return_value["StackSet"]
    tags = stackset_deploy.owned_tags(
        env.reviewed["artifact"], scope, CREATE_OPERATION, CREATE_OPERATION
    )
    stackset["Tags"] = [{"Key": key, "Value": val} for key, val in tags.items()]
    env.org.list_delegated_administrators.return_value = {
        "DelegatedAdministrators": [{"Id": MEMBER_ACCOUNT, "State": "ACTIVE"}]
    }
    actor = env.session.client("sts").get_caller_identity.return_value
    actor["UserId"] = "AROAMEMBER:session"
    env.admin.client("sts").get_caller_identity.return_value = actor.copy()
    env.args.stackset_admin_profile = env.args.profile


def prepare_stackset(system):
    args, result = prepare(system)
    args.profile = system.args.profile
    args.stackset_admin_profile = system.args.stackset_admin_profile
    return args, result


@pytest.mark.parametrize("alias", [False, True])
def test_delegated_account_activates_with_one_principal(stackset_system, alias):
    env = stackset_system
    use_delegated_administrator(env)
    if alias:
        env.args.profile = "alias-of-operator"
    args, _ = prepare_stackset(env)
    assert activation.apply(args, env.session)["revision"] == 1
    assert activation.apply(args, env.session)["duplicate"]
    assert head(env)["activation"]["approved_by"].endswith("role/operator")
    assert env.admin_cfn.describe_stack_instance.call_args.kwargs["CallAs"] == "DELEGATED_ADMIN"
    assert env.s3.get_object.call_args.kwargs["ExpectedBucketOwner"] == MEMBER_ACCOUNT


def test_cross_account_activation_rejects_reused_profile(stackset_system):
    env = stackset_system
    env.args.profile = env.args.stackset_admin_profile
    with pytest.raises(FleetManagerError, match="target AWS account"):
        prepare_stackset(env)
    assert "activation" not in head(env)


@pytest.mark.parametrize("change", ["admin_account", "member_account", "missing_id"])
def test_shared_profile_rechecks_both_aws_identities(stackset_system, change):
    env = stackset_system
    use_delegated_administrator(env)
    args, _ = prepare_stackset(env)
    session = env.admin if change == "admin_account" else env.session
    actor = session.client("sts").get_caller_identity.return_value
    if change == "missing_id":
        del actor["UserId"]
    else:
        actor.update(Account=ADMIN_ACCOUNT, Arn=f"arn:aws:iam::{ADMIN_ACCOUNT}:role/operator")
    with pytest.raises(FleetManagerError):
        activation.apply(args, env.session)
    assert "activation" not in head(env)


def test_verified_stackset_activation_keeps_original_drain_and_audit(stackset_system):
    env = stackset_system
    args, result = prepare_stackset(env)
    assert result["review"]["stack"] == MEMBER_ARN
    assert result["review"]["stackset"]["receipt_sha256"] == env.args.stackset_receipt_sha256
    assert "activation" not in head(env)
    assert (
        result["review"]["snapshot"]["runtime_sha256"] == env.reviewed["artifact"]["runtime_sha256"]
    )
    assert activation.apply(args, env.session)["revision"] == 1
    assert activation.apply(args, env.session)["duplicate"] is True
    assert head(env)["activation"]["approved_by"].endswith("role/operator")
    assert head(env)["activation"]["plan_digest"] == args.sha256
    assert all(
        item.kwargs["ExpectedBucketOwner"] == ADMIN_ACCOUNT and item.kwargs["Bucket"] == BUCKET
        for item in env.s3.get_object.call_args_list
    )
    assert all(
        item.kwargs["Key"]
        == "opencdr-recovery/locks/" + artifacts.sha256(MEMBER_ARN.encode()) + ".json"
        for item in env.s3.get_object.call_args_list
    )
    assert "stackset-reviewer" not in json.dumps(result["review"])
    assert env.cfn.describe_stacks.call_args.kwargs["StackName"] == MEMBER_ARN


@pytest.mark.parametrize(
    "change",
    [
        "receipt",
        "member",
        "account_move",
        "deployment",
        "member_params",
        "runtime",
        "unreviewed_code",
        "lock",
        "denied",
        "backfill",
    ],
)
def test_stackset_activation_rechecks_every_authority_at_apply(stackset_system, change):
    env = stackset_system
    args, _ = prepare_stackset(env)
    if change == "receipt":
        env.args.stackset_receipt.write_bytes(env.args.stackset_receipt.read_bytes() + b" ")
    elif change == "member":
        env.instance["StackId"] = MEMBER_ARN.replace(
            "22222222-2222-4222-8222-222222222222", "1" * 36
        )
    elif change == "account_move":
        env.org.list_parents.return_value["Parents"][0]["Id"] = "ou-dcba-abcdefgh"
    elif change == "deployment":
        env.admin_cfn.list_stack_set_operations.return_value["Summaries"].append(
            {
                "Action": "UPDATE",
                "OperationId": "later-write",
                "Status": "RUNNING",
            }
        )
    elif change == "member_params":
        env.stack["Parameters"][0]["ParameterValue"] = "unreviewed-bucket"
    elif change == "runtime":
        env.config["RevisionId"] = "new-revision"
    elif change == "unreviewed_code":
        env.config["CodeSha256"] = base64.b64encode(bytes.fromhex("b" * 64)).decode()
        env.config["Environment"]["Variables"]["DETECTION_RUNTIME_ID"] = "b" * 64
    elif change == "lock":
        from io import BytesIO

        env.s3.get_object.side_effect = lambda **_: {"Body": BytesIO(b'{"unreleased":"active"}')}
    elif change == "denied":
        env.s3.get_object.side_effect = stackset_error("AccessDenied")
    elif change == "backfill":
        env.job["created_at"] = "2026-01-01T00:15:59Z"
        env.ddb.put_item(TableName="feed", Item=activation.encode(env.job))
    with pytest.raises(FleetManagerError):
        activation.apply(args, env.session)
    assert "activation" not in head(env)


def test_readonly_drift_can_follow_create_but_unknown_operational_receipt_cannot(stackset_system):
    env = stackset_system
    env.admin_cfn.list_stack_set_operations.return_value["Summaries"].append(
        {
            "Action": "DETECT_DRIFT",
            "OperationId": "read-only-drift",
            "Status": "SUCCEEDED",
        }
    )
    env.instance["LastOperationId"] = "read-only-drift"
    _, result = prepare_stackset(env)
    assert result["review"]["stack"] == MEMBER_ARN
    env.instance["LastOperationId"] = "unknown-operation"
    env.args.output = env.args.output.with_name("second.json")
    with pytest.raises(FleetManagerError, match="rollout identity"):
        activation.plan(env.args, env.session)


def test_generated_stack_has_no_standalone_activation_fallback(stackset_system):
    env = stackset_system
    args, result = prepare_stackset(env)
    forged = deepcopy(result["review"])
    del forged["stackset"]
    write_document(args.plan, forged)
    args.sha256 = activation.digest(forged)
    args.stackset_admin_profile = None
    with pytest.raises(FleetManagerError, match="exact Core stack"):
        activation.apply(args, env.session)
    assert "activation" not in head(env)


def test_new_recovery_lock_blocks_at_the_final_prewrite_check(stackset_system):
    from io import BytesIO

    env = stackset_system
    args, _ = prepare_stackset(env)
    env.s3.get_object.side_effect = [
        stackset_error("NoSuchKey"),
        {"Body": BytesIO(b'{"active":"new-recovery"}')},
    ]
    with pytest.raises(FleetManagerError, match="storage recovery owns"):
        activation.apply(args, env.session)
    assert "activation" not in head(env)


def test_stackset_activation_cannot_consume_an_existing_deployment_barrier(stackset_system):
    env = stackset_system
    pending = "arn:aws:cloudformation:us-east-1:111111111111:changeSet/old-plan"
    env.stack["ChangeSetId"] = pending
    env.ddb.update_item(
        TableName="feed",
        Key=activation.HEAD,
        UpdateExpression="SET deployment_pending = :pending",
        ExpressionAttributeValues={":pending": {"S": pending}},
    )
    with pytest.raises(FleetManagerError, match="reviewed deployment has not completed"):
        activation.plan(env.args, env.session)
    assert head(env)["deployment_pending"] == pending


@pytest.mark.parametrize(
    "stackset_system",
    [
        {},
        {"EventBusName": "default"},
        {"EventBusName": f"arn:aws:events:{REGION}:{MEMBER_ACCOUNT}:event-bus/default"},
    ],
    indirect=True,
)
def test_stackset_activation_reads_reviewed_default_bus_rules(stackset_system):
    env = stackset_system
    prepare_stackset(env)
    env.events.list_targets_by_rule.assert_called_once_with(Rule="reviewed-core-rule")


@pytest.mark.parametrize(
    "stackset_system",
    [
        {"EventBusName": "approved-custom-bus"},
        {"EventBusName": {"Ref": "CustomBus"}},
        {"EventBusName": f"arn:aws:events:{REGION}:{ADMIN_ACCOUNT}:event-bus/default"},
    ],
    indirect=True,
)
def test_digest_approved_nonmember_default_bus_is_blocked_before_writes(
    stackset_system, monkeypatch
):
    env = stackset_system
    transact = Mock()
    monkeypatch.setattr(env.ddb, "transact_write_items", transact)
    with pytest.raises(FleetManagerError, match="member default bus"):
        activation.plan(env.args, env.session)
    env.admin_cfn.describe_stack_instance.assert_called_once()
    env.events.list_targets_by_rule.assert_not_called()
    transact.assert_not_called()
    assert not env.args.output.exists() and "activation" not in head(env)


def test_review_apply_retry_and_pause_preserve_head_and_keep_history_unverified(system):
    args, result = prepare(system)
    assert not result["applied"] and "activation" not in head(system)
    assert result["review"]["snapshot"]["backfill"]["counts"]["expired"] == 1
    assert not result["review"]["history_complete"]
    assert activation.apply(args, system.session)["revision"] == 1
    assert activation.apply(args, system.session)["duplicate"]
    assert head(system)["activation"]["approved_by"].endswith("role/operator")
    system.args.action = "pause"
    system.args.directory = None
    system.args.output = system.args.output.with_name("pause.json")
    pause, _ = prepare(system)
    activation.apply(pause, system.session)
    assert head(system)["last_sequence"] == 3 and "activation" not in head(system)
    assert head(system)["activation_revision"] == 2
    with pytest.raises(FleetManagerError, match="superseded"):
        activation.apply(args, system.session)


@pytest.mark.parametrize(
    "change", ["runtime", "source", "backfill", "revision", "account", "digest"]
)
def test_stale_or_wrong_plans_cannot_activate(system, change):
    args, _ = prepare(system)
    if change == "runtime":
        system.config["RevisionId"] = "changed-after-review"
    elif change in {"source", "backfill"}:
        system.job["source_table_id" if change == "source" else "created_at"] = (
            "another-table" if change == "source" else "2026-01-01T00:01:00+00:00"
        )
        system.ddb.put_item(TableName="feed", Item=activation.encode(system.job))
    elif change == "revision":
        system.ddb.update_item(
            TableName="feed",
            Key=activation.HEAD,
            UpdateExpression="SET activation_revision = :r",
            ExpressionAttributeValues={":r": {"N": "1"}},
        )
    elif change == "account":
        args.account_id = "222222222222"
    else:
        args.sha256 = "f" * 64
    with pytest.raises(FleetManagerError):
        activation.apply(args, system.session)
    assert "activation" not in head(system)


@pytest.mark.parametrize(
    "change", ["alias", "mapping", "code", "guard", "template", "in_progress", "managed"]
)
def test_unqualified_settled_pinned_runtime_is_required(system, change):
    if change == "alias":
        system.lambdas.list_aliases.return_value = {"Aliases": [{"Name": "old"}]}
    elif change == "mapping":
        system.lambdas.get_paginator.return_value.paginate.return_value = [
            {"EventSourceMappings": [{"FunctionArn": system.config["FunctionArn"] + ":1"}]}
        ]
    elif change == "code":
        system.config["CodeSha256"] = base64.b64encode(bytes.fromhex("b" * 64)).decode()
    elif change == "guard":
        system.config["Environment"]["Variables"]["DETECTION_ACTIVATION_REQUIRED"] = "false"
    elif change == "template":
        system.template["Description"] = "unreviewed change"
    elif change == "managed":
        system.config["CapacityProviderConfig"] = {
            "LambdaManagedInstancesCapacityProviderConfig": {"CapacityProviderArn": "managed"}
        }
    else:
        system.stack["StackStatus"] = "UPDATE_IN_PROGRESS"
    with pytest.raises(FleetManagerError):
        prepare(system)
    assert not system.args.output.exists()


def test_pending_deployment_blocks_activation_until_exact_changeset_completes(system):
    activation.claim_deployment(system.session, "opencdr-dev", system.template, "change-123")
    assert head(system)["deployment_pending"] == "change-123"
    with pytest.raises(FleetManagerError, match="not completed"):
        prepare(system)
    system.stack["ChangeSetId"] = "change-123"
    args, _ = prepare(system)
    assert activation.apply(args, system.session)["applied"]
    assert "deployment_pending" not in head(system)
    assert activation.apply(args, system.session)["duplicate"]


def test_uncertain_deployment_retry_preserves_the_original_claim(system):
    activation.claim_deployment(system.session, "opencdr-dev", system.template, "change-123")
    before = head(system)
    activation.claim_deployment(system.session, "opencdr-dev", system.template, "change-123")
    assert head(system) == before


def test_second_change_set_cannot_steal_an_unexecuted_deployment_claim(system):
    activation.claim_deployment(system.session, "opencdr-dev", system.template, "change-123")
    before = head(system)
    with pytest.raises(FleetManagerError, match="owns the deployment barrier"):
        activation.claim_deployment(system.session, "opencdr-dev", system.template, "change-456")
    assert head(system) == before
    system.cfn.execute_change_set.assert_not_called()


@pytest.mark.parametrize("status", ["UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"])
def test_settled_claim_can_be_superseded_by_a_reviewed_deployment(system, status):
    activation.claim_deployment(system.session, "opencdr-dev", system.template, "change-123")
    system.stack.update(StackStatus=status, ChangeSetId="change-123")
    activation.claim_deployment(system.session, "opencdr-dev", system.template, "change-456")
    assert head(system)["deployment_pending"] == "change-456"
    assert head(system)["activation_revision"] == 2


def test_deployment_claim_loses_race_to_activation_without_starting_update(system, monkeypatch):
    update = system.ddb.update_item

    def race(**kwargs):
        update(
            TableName="feed",
            Key=activation.HEAD,
            UpdateExpression="SET activation = :a",
            ExpressionAttributeValues={":a": {"M": {"runtime_sha256": {"S": "a" * 64}}}},
        )
        return update(**kwargs)

    monkeypatch.setattr(system.ddb, "update_item", race)
    with pytest.raises(FleetManagerError, match="raced"):
        activation.claim_deployment(system.session, "opencdr-dev", system.template, "change-123")
    assert "deployment_pending" not in head(system)
    system.cfn.execute_change_set.assert_not_called()


def test_release_execution_rechecks_pause_after_review(system, monkeypatch):
    args, _ = prepare(system)
    activation.apply(args, system.session)
    monkeypatch.setattr(artifacts.boto3, "Session", lambda **kwargs: system.session)
    system.cfn.describe_change_set.return_value = {
        "StackName": "opencdr-dev",
        "StackId": system.stack["StackId"],
        "Status": "CREATE_COMPLETE",
        "ExecutionStatus": "AVAILABLE",
    }
    args = SimpleNamespace(
        release_command="execute",
        profile="dev",
        account_id="111111111111",
        region="us-east-1",
        change_set_arn="arn:aws:cloudformation:us-east-1:111111111111:changeSet/opencdr-test/id",
    )
    with pytest.raises(FleetManagerError, match="Pause detection reads"):
        artifacts.run(args)
    system.cfn.execute_change_set.assert_not_called()


def test_plan_files_are_not_silently_overwritten(system):
    prepare(system)
    original = system.args.output.read_text()
    with pytest.raises(FileExistsError):
        prepare(system)
    assert system.args.output.read_text() == original
    assert json.loads(original)["schema"] == activation.SCHEMA

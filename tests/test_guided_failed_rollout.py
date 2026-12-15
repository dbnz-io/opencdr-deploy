"""Read-only diagnosis of an original, partially failed delegated StackSet rollout."""

import json
from copy import deepcopy
from types import SimpleNamespace

import pytest
from test_guided_install import organization
from test_stackset_deploy import (
    ADMIN,
    NAME,
    OU,
    REGION,
    SET_ID,
    Provider,
    _members,
    cf_error,
    release,
)
from test_stackset_managed_roles import ADMIN_ROLE, EXEC_ROLE

from opencdr_deploy import guided_failed_rollout, guided_runtime_access
from opencdr_deploy import guided_install as guide
from opencdr_deploy import stackset_deploy as deploy
from opencdr_deploy.stackset_runtime_access import runtime_reader_statement

MANAGEMENT = "555555555555"
BUCKET = f"opencdr-artifacts-{ADMIN}-{REGION}"
RETAINED = {"retained_tables": 14, "retained_buckets": 4, "fixed_names": 16}


def _resources(template):
    resources = template["Resources"]
    table = resources.pop("Data")
    for i in range(14):
        resources[f"Table{i}"] = table | {"Properties": {"TableName": f"synthetic-table-{i}"}}
    for i in range(4):
        resources[f"Bucket{i}"] = {
            "Type": "AWS::S3::Bucket",
            "DeletionPolicy": "Retain",
            "UpdateReplacePolicy": "Retain",
            "Properties": {"BucketName": f"synthetic-bucket-{i}"} if i < 2 else {},
        }


def _instance(admin, host, account, operation, template):
    succeeded = account == ADMIN
    name = f"StackSet-{NAME}-{account}"
    stack_id = f"arn:aws:cloudformation:{REGION}:{account}:stack/{name}/{SET_ID.split(':')[1]}"
    result = {
        "Account": account,
        "Region": REGION,
        "Status": "SUCCEEDED" if succeeded else "FAILED",
    }
    if not succeeded:
        result["StatusReason"] = "GetObject S3 AccessDenied private detail"
    admin.results.append(result)
    admin.instances.append(
        {
            "Account": account,
            "Region": REGION,
            "StackSetId": SET_ID,
            "StackId": stack_id,
            "LastOperationId": operation,
            "OrganizationalUnitId": OU,
            "Status": "CURRENT" if succeeded else "OUTDATED",
            "StackInstanceStatus": {"DetailedStatus": result["Status"]},
        }
    )
    host.sts.get_caller_identity.return_value = {
        "Account": account,
        "Arn": f"arn:aws:sts::{account}:assumed-role/test-reader/session",
    }
    host.cfn.describe_stacks.return_value = {
        "Stacks": [
            {
                "StackId": stack_id,
                "StackName": name,
                "StackStatus": "CREATE_COMPLETE" if succeeded else "DELETE_COMPLETE",
                "Tags": admin.current["Tags"],
                "Parameters": admin.current["Parameters"],
            }
        ]
    }
    rows = [
        {
            "LogicalResourceId": logical,
            "ResourceType": item["Type"],
            "PhysicalResourceId": item["Properties"].get("TableName")
            or item["Properties"].get("BucketName")
            or f"generated-{logical}",
            "ResourceStatus": "DELETE_SKIPPED" if item.get("DeletionPolicy") else "DELETE_COMPLETE",
        }
        for logical, item in template["Resources"].items()
    ]

    def resources(*, StackName, NextToken=None, **kwargs):
        assert StackName == stack_id and not succeeded
        if NextToken is None:
            return {"StackResourceSummaries": rows[:10], "NextToken": "remaining"}
        assert NextToken == "remaining"
        return {"StackResourceSummaries": rows[10:]}

    host.cfn.list_stack_resources.side_effect = resources


@pytest.fixture
def rollout(tmp_path, monkeypatch):
    admin = Provider()
    first, second = _members(admin, 2)
    members = {ADMIN: "core", first: "first-member", second: "second-member"}
    providers = {ADMIN: admin, first: Provider(), second: Provider()}
    sessions = {profile: providers[a].session for a, profile in members.items()}
    monkeypatch.setattr(
        "boto3.Session", lambda *, profile_name, region_name: sessions[profile_name]
    )
    admin.org.describe_organization.return_value["Organization"]["MasterAccountId"] = MANAGEMENT
    admin.org.list_delegated_administrators.return_value = {
        "DelegatedAdministrators": [{"Id": ADMIN, "State": "ACTIVE"}]
    }
    policy = json.loads(admin.s3.get_bucket_policy.return_value["Policy"])
    policy["Statement"] = [row for row in policy["Statement"] if row["Effect"] == "Deny"]
    for row in policy["Statement"]:
        row["Resource"] = f"arn:aws:s3:::{BUCKET}/{deploy.PREFIX}*"
    admin.s3.get_bucket_policy.return_value = {"Policy": json.dumps(policy)}

    config = organization(tmp_path)
    _, pin = release(tmp_path / "core", mutate=_resources)
    config["core"].update(artifact_bucket=BUCKET, release_sha256=pin)
    config["organization"].update(
        management_account_id=MANAGEMENT,
        call_as="delegated-admin",
        stack_set_name=NAME,
        target_account_ids=list(members),
        organizational_unit_ids=[OU],
    )
    plan = guide.private_write(
        tmp_path / "plan.json", {"schema": guide.PLAN_SCHEMA, "config": config}
    )
    child = SimpleNamespace(
        plan=plan,
        plan_sha256=deploy.sha256(plan.read_bytes()),
        approved_member_profiles=members,
        part="core",
        output=None,
    )
    config = guide.read_plan(plan, child.plan_sha256)
    for account, profile in members.items():
        guide.private_write(
            guide.companion(plan, "member", f"{account}.profile.json"),
            {"account_id": account, "plan_sha256": child.plan_sha256, "profile": profile},
        )

    # The old guided review predates ZIP grant preparation. No Apply is performed.
    fleet = config["fleet"]["account_id"]
    roles = {key: f"arn:aws:iam::{fleet}:role/{key}" for key in guide.FLEET_READ_ROLES}
    with monkeypatch.context() as setup:
        setup.setattr(guide, "fleet_verified", lambda *_: roles)
        setup.setattr(guided_runtime_access, "prepare", lambda *_: None)
        review = guide.prepare(child, config)
    claim = guide.private_write(
        guide.companion(plan, "core", "apply-started.json"),
        {"review_sha256": review["review_sha256"], "kind": "stackset"},
    )
    record = guide.read_review(child, "core", config, review["review_sha256"])
    native_args = guide.native_args(child, config, record)
    native = deploy.read_plan(native_args.plan, native_args.plan_sha256)
    scope, artifact, op = native["scope"], native["artifact"], native["plan_id"]
    _, template, _, body = deploy.source_template(native_args.directory, pin, scope)
    admin.current = {
        "StackSetId": SET_ID,
        "StackSetName": NAME,
        "StackSetARN": deploy.set_arn_prefix(scope) + SET_ID,
        "PermissionModel": "SERVICE_MANAGED",
        "Status": "ACTIVE",
        "AdministrationRoleARN": ADMIN_ROLE.replace(ADMIN, MANAGEMENT),
        "ExecutionRoleName": EXEC_ROLE,
        "AutoDeployment": {"Enabled": False},
        "ManagedExecution": {"Active": False},
        "TemplateBody": body.decode(),
        "Parameters": deploy.parameters_from(template, artifact),
        "Tags": [
            {"Key": k, "Value": v} for k, v in deploy.owned_tags(artifact, scope, op, op).items()
        ],
    }
    prefs = native["operation_preferences"].copy()
    prefs.pop("ConcurrencyMode")
    admin.operations[op] = {
        "OperationId": op,
        "StackSetId": SET_ID,
        "Status": "FAILED",
        "Action": "CREATE",
        "OperationPreferences": prefs,
    }
    for account, host in providers.items():
        _instance(admin, host, account, op, template)
    current = guide.status(child, config)["parts"]["core"]
    assert current["state"] == "failed" and not current["deployment_verified"]
    assert [r.get("failure") for r in current["targets"]] == [
        None,
        "s3-get-object-denied",
        "s3-get-object-denied",
    ]

    def inspect():
        snapshot = deepcopy(current)
        files = {p: p.read_bytes() for p in tmp_path.glob("plan.json*")}
        result = guided_failed_rollout.inspect(child, config, members, current)
        assert current == snapshot
        assert {p: p.read_bytes() for p in tmp_path.glob("plan.json*")} == files
        assert not guide.companion(plan, "core", "stackset-receipt.json").exists()
        assert "private detail" not in json.dumps(result)
        return result

    yield SimpleNamespace(
        inspect=inspect,
        admin=admin,
        first=providers[first],
        first_id=first,
        second_id=second,
        current=current,
        claim=claim,
        native=native,
        policy=policy,
        plan=plan,
    )
    for host in providers.values():
        for service in (host.org, host.sts, host.s3, host.cfn):
            for method, _, _ in service.method_calls:
                assert method.startswith(("list_", "get_", "describe_"))
                assert method not in {"get_object", "get_object_attributes"}


def test_failed_create_reports_retained_metadata_without_advancing(rollout):
    result = rollout.inspect()
    assert result["operation_id"] == rollout.native["plan_id"]
    assert result["legacy_review"] is True and result["zip_access"] == "missing"
    assert result["members"][ADMIN] == {"instance": "CURRENT", "stack": "CREATE_COMPLETE"}
    rollout.admin.cfn.list_stack_resources.assert_not_called()
    for account in (rollout.first_id, rollout.second_id):
        assert result["members"][account] == {
            "instance": "OUTDATED",
            "stack": "DELETE_COMPLETE",
            **RETAINED,
        }


def test_global_table_is_reported_as_a_table():
    table = "AWS::DynamoDB::GlobalTable"
    model = {"Resources": {"Global": {"Type": table, "Properties": {"TableName": "a"}}}}
    cfn = Provider().cfn
    cfn.list_stack_resources.return_value = {
        "StackResourceSummaries": [
            {
                "LogicalResourceId": "Global",
                "PhysicalResourceId": "a",
                "ResourceType": table,
                "ResourceStatus": "DELETE_SKIPPED",
            }
        ]
    }
    assert guided_failed_rollout._retained(cfn, "stack", model) == {
        "retained_tables": 1,
        "retained_buckets": 0,
        "fixed_names": 1,
    }


def test_later_zip_grant_changes_only_current_policy_evidence(rollout):
    native = rollout.native
    roles = {a: f"arn:aws:iam::{a}:role/{EXEC_ROLE}" for a in (rollout.first_id, rollout.second_id)}
    grant = runtime_reader_statement(native["scope"], native["artifact"], execution_role=roles)
    rollout.policy["Statement"].append(grant)
    rollout.admin.s3.get_bucket_policy.return_value = {"Policy": json.dumps(rollout.policy)}
    result = rollout.inspect()
    assert result["zip_access"] == "candidate" and result["legacy_review"] is True
    assert result["members"][rollout.second_id]["stack"] == "DELETE_COMPLETE"
    assert rollout.current["state"] == "failed"


@pytest.mark.parametrize(
    "case",
    [
        "claim",
        "review",
        "sts",
        "membership",
        "operation",
        "extra",
        "tags",
        "template",
        "parameters",
    ],
)
def test_global_mismatch_suppresses_diagnosis(rollout, case):
    aws = rollout.admin
    if case == "claim":
        rollout.claim.write_text("{}")
    elif case == "review":
        with guide.companion(rollout.plan, "core", "review.json").open("ab") as file:
            file.write(b" ")
    elif case == "sts":
        aws.sts.get_caller_identity.return_value["Account"] = MANAGEMENT
    elif case == "membership":
        aws.org.list_parents.return_value["Parents"] = []
    elif case == "operation":
        rollout.current["operation_id"] = "f" * 32
    elif case == "extra":
        aws.operations["unrelated"] = {"OperationId": "unrelated", "Status": "SUCCEEDED"}
    elif case == "tags":
        aws.current["Tags"][0]["Value"] = "different"
    elif case == "template":
        aws.current["TemplateBody"] = "{}"
    else:
        aws.current["Parameters"][0]["ParameterValue"] = "changed"
    assert rollout.inspect() is None
    rollout.first.cfn.describe_stacks.assert_not_called()


@pytest.mark.parametrize(
    "case", ["wrong-identity", "profile", "stack", "wrong-stack", "resources", "duplicate"]
)
def test_member_error_does_not_fabricate_zeroes(rollout, case):
    host = rollout.first
    if case == "wrong-identity":
        host.sts.get_caller_identity.return_value["Account"] = ADMIN
    elif case == "profile":
        path = guide.companion(rollout.plan, "member", f"{rollout.first_id}.profile.json")
        path.write_text("{}")
    elif case == "wrong-stack":
        host.cfn.describe_stacks.return_value["Stacks"][0]["StackId"] = "foreign"
    elif case == "duplicate":
        read = host.cfn.list_stack_resources.side_effect

        def duplicated(**kw):
            result = read(**kw)
            if "NextToken" in kw:
                rows = result["StackResourceSummaries"]
                rows.append(deepcopy(rows[-1]))
            return result

        host.cfn.list_stack_resources.side_effect = duplicated
    elif case == "stack":
        host.cfn.describe_stacks.side_effect = cf_error("AccessDenied")
    else:
        host.cfn.list_stack_resources.side_effect = cf_error("AccessDenied")
    rows = rollout.inspect()["members"]
    first = rows[rollout.first_id]
    assert all(key not in first for key in RETAINED)
    if case not in ("resources", "duplicate"):
        assert first["stack"] == "unknown"
        host.cfn.list_stack_resources.assert_not_called()
    assert rows[rollout.second_id]["retained_tables"] == 14


def test_bucket_access_denied_keeps_grant_unknown(rollout):
    rollout.admin.s3.get_bucket_policy.side_effect = cf_error("AccessDenied")
    assert rollout.inspect()["zip_access"] == "unknown"


@pytest.mark.parametrize(
    "field", ["StackSetId", "Account", "LastOperationId", "Region", "OrganizationalUnitId"]
)
def test_wrong_member_binding_stops_member_reads(rollout, field):
    rollout.admin.instances[1][field] = "different"
    assert rollout.inspect() is None
    rollout.first.cfn.describe_stacks.assert_not_called()


def test_missing_execution_role_does_not_diagnose_policy(rollout):
    rollout.admin.current.pop("ExecutionRoleName")
    rollout.admin.current.pop("AdministrationRoleARN")
    assert rollout.inspect()["zip_access"] == "unknown"

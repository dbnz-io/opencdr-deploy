import base64
import json
from datetime import UTC, datetime, timedelta

import pytest
from test_detection_activation import (
    ADMIN_ACCOUNT,
    CREATE_OPERATION,
    MEMBER_ACCOUNT,
    OU,
    REGION,
    SET_ARN,
    SET_ID,
    head,
    prepare_stackset,
    use_delegated_administrator,
    write_document,
)
from test_detection_activation import (
    stackset_system as initial_fixture,
)
from test_detection_activation import (
    system as runtime_fixture,
)

from opencdr_deploy import detection_activation as activation
from opencdr_deploy import enrollment_stackset_evidence as evidence
from opencdr_deploy import stackset_deploy as deploy
from opencdr_deploy.deployment_template import digest
from opencdr_deploy.fleet_api import FleetManagerError

stackset_system, system = initial_fixture, runtime_fixture
ORIGINAL = "333333333333"
LATER = "later-verified-create"
ROOT = "r-abcd"


@pytest.fixture
def later_member(stackset_system):
    env = stackset_system
    now = datetime.now(UTC)
    scope = env.reviewed["scope"]
    scope["target_account_id"] = [ORIGINAL]
    env.reviewed["organizational_parents"] = {ORIGINAL: OU}
    env.args.stackset_plan_sha256 = write_document(env.args.stackset_plan, env.reviewed)
    artifact, template, runtime, template_bytes = deploy.source_template(
        env.args.directory,
        env.args.release_sha256,
        scope,
    )
    current = env.admin_cfn.describe_stack_set.return_value["StackSet"]
    current.update(
        AutoDeployment={"Enabled": True, "RetainStacksOnAccountRemoval": True},
        OrganizationalUnitIds=[OU],
        Regions=[REGION],
    )
    env.instance["LastOperationId"] = LATER
    old = {
        "StackSetId": SET_ID,
        "OperationId": CREATE_OPERATION,
        "Action": "CREATE",
        "Status": "SUCCEEDED",
        "CreationTimestamp": now - timedelta(days=2),
        "EndTimestamp": now - timedelta(days=2) + timedelta(hours=1),
        "DeploymentTargets": {"OrganizationalUnitIds": [OU]},
    }
    new = {
        **old,
        "OperationId": LATER,
        "CreationTimestamp": now - timedelta(hours=2),
        "EndTimestamp": now - timedelta(hours=1),
    }
    env.admin_cfn.describe_stack_set_operation.side_effect = lambda **kwargs: {
        "StackSetOperation": old if kwargs["OperationId"] == CREATE_OPERATION else new,
    }
    env.admin_cfn.list_stack_set_operation_results.side_effect = lambda **kwargs: {
        "Summaries": [
            {
                "Account": ORIGINAL
                if kwargs["OperationId"] == CREATE_OPERATION
                else MEMBER_ACCOUNT,
                "Region": REGION,
                "Status": "SUCCEEDED",
                "OrganizationalUnitId": OU,
            }
        ],
    }
    env.org.describe_organization.return_value = {
        "Organization": {
            "Id": scope["organization_id"],
            "MasterAccountId": ADMIN_ACCOUNT,
            "FeatureSet": "ALL",
        }
    }
    env.org.list_roots.return_value = {"Roots": [{"Id": ROOT}]}
    env.org.describe_account.return_value = {
        "Account": {
            "Id": MEMBER_ACCOUNT,
            "State": "ACTIVE",
            "Arn": (
                f"arn:aws:organizations::{ADMIN_ACCOUNT}:"
                f"account/{scope['organization_id']}/{MEMBER_ACCOUNT}"
            ),
        }
    }
    env.org.list_parents.side_effect = lambda ChildId: {
        "Parents": [{"Id": OU, "Type": "ORGANIZATIONAL_UNIT"}]
        if ChildId == MEMBER_ACCOUNT
        else [{"Id": ROOT, "Type": "ROOT"}],
    }
    env.s3.get_bucket_versioning.return_value = {"Status": "Enabled"}
    resource = f"arn:aws:s3:::{scope['artifact_bucket']}/opencdr-stacksets/*"
    env.s3.get_bucket_policy.return_value = {
        "Policy": json.dumps(
            {
                "Statement": [
                    {
                        "Effect": "Deny",
                        "Principal": "*",
                        "Resource": resource,
                        "Action": "s3:PutObject",
                        "Condition": {"Null": {"s3:if-none-match": "true"}},
                    },
                    {
                        "Effect": "Deny",
                        "Principal": "*",
                        "Resource": resource,
                        "Action": ["s3:DeleteObject", "s3:DeleteObjectVersion"],
                    },
                ]
            }
        )
    }
    env.s3.get_bucket_lifecycle_configuration.return_value = {"Rules": []}
    blobs = {
        artifact["runtime_key"]: (artifact["runtime_sha256"], runtime),
        artifact["template_key"]: (artifact["template_sha256"], template_bytes),
    }

    def artifact_head(Key, **_kwargs):
        sha, content = blobs[Key]
        return {
            "VersionId": "verified-v1",
            "ChecksumSHA256": base64.b64encode(bytes.fromhex(sha)).decode(),
            "ContentLength": len(content),
            "ServerSideEncryption": "AES256",
        }

    env.s3.head_object.side_effect = artifact_head
    standing = {
        "schema": evidence.SCOPE_SCHEMA,
        "organization_id": scope["organization_id"],
        "management_account_id": ADMIN_ACCOUNT,
        "organization_root_id": ROOT,
        "target_ids": [OU],
        "regions": [REGION],
        "reader_account_id": ADMIN_ACCOUNT,
        "call_as": "SELF",
        "stack_set_arn": SET_ARN,
        "initial_create_operation_id": CREATE_OPERATION,
        "stage": scope["stage"],
        "release_manifest_sha256": env.args.release_sha256,
        "template_sha256": artifact["template_sha256"],
        "parameters_sha256": digest(deploy.expected_parameters(template, artifact)),
        "effective_at": (now - timedelta(days=1)).isoformat().replace("+00:00", "Z"),
        "expires_at": (now + timedelta(days=1)).isoformat().replace("+00:00", "Z"),
    }
    env.args.later_stackset_scope = env.args.output.with_name("later-scope.json")
    write_document(env.args.later_stackset_scope, standing)
    env.args.later_stackset_scope_sha256 = digest(standing)
    env.args.later_stackset_operation_id = LATER
    env.args.stackset_receipt = env.args.stackset_receipt_sha256 = None
    return env


def test_later_member_activation_uses_exact_native_effect_and_is_idempotent(later_member):
    args, result = prepare_stackset(later_member)
    observed = result["review"]["later_member_evidence"]
    assert observed["operation_id"] == LATER
    assert observed["stackset_deployment_verified"]
    assert observed["operation_origin"] == "unknown"
    assert not observed["fleet_registration_verified"]
    assert activation.apply(args, later_member.session)["applied"]
    assert head(later_member)["activation"]["plan_digest"] == args.sha256
    assert activation.apply(args, later_member.session)["duplicate"]
    later_member.s3.put_object.assert_not_called()


def test_later_member_can_use_same_delegated_profile(later_member):
    env = later_member
    use_delegated_administrator(env)
    standing = json.loads(env.args.later_stackset_scope.read_text())
    standing.update(reader_account_id=MEMBER_ACCOUNT, call_as="DELEGATED_ADMIN")
    write_document(env.args.later_stackset_scope, standing)
    env.args.later_stackset_scope_sha256 = digest(standing)
    args, _ = prepare_stackset(env)
    assert activation.apply(args, env.session)["applied"]
    assert head(env)["activation"]["approved_by"].endswith("role/operator")


def test_later_member_rejects_cross_account_profile_reuse(later_member):
    later_member.args.profile = later_member.args.stackset_admin_profile
    with pytest.raises(FleetManagerError, match="target AWS account"):
        prepare_stackset(later_member)
    assert "activation" not in head(later_member)


def test_later_member_movement_at_the_final_check_cannot_activate(later_member):
    args, _result = prepare_stackset(later_member)
    member = later_member.admin_cfn.describe_stack_instance.return_value
    changed = {"StackInstance": {**later_member.instance, "LastOperationId": "another-operation"}}
    later_member.admin_cfn.describe_stack_instance.side_effect = [member, member, changed]
    with pytest.raises(FleetManagerError, match="does not match the completed later member"):
        activation.apply(args, later_member.session)
    assert "activation" not in head(later_member)


def test_later_member_requires_current_immutable_artifacts(later_member):
    args, _result = prepare_stackset(later_member)
    later_member.s3.head_object.side_effect = None
    later_member.s3.head_object.return_value = {"VersionId": "null"}
    with pytest.raises(FleetManagerError, match="does not match the reviewed artifact"):
        activation.apply(args, later_member.session)
    assert "activation" not in head(later_member)

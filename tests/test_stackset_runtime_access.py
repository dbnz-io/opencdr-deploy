from copy import deepcopy

import pytest

from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.stackset_runtime_access import require_runtime_readers, runtime_reader_statement

OWNER = "111111111111"
FIRST = "222222222222"
SECOND = "333333333333"
SCOPE = {
    "target_account_id": [OWNER, FIRST, SECOND],
    "region": "us-east-1",
    "artifact_bucket": "approved-artifacts",
    "artifact_bucket_owner": OWNER,
    "organization_id": "o-abcdefghij",
}
KEY = f"opencdr-stacksets/opencdr/1.3.1/{'e' * 64}/runtime.zip"
ARTIFACT = {"runtime_key": KEY}
ZIP = f"arn:aws:s3:::approved-artifacts/{KEY}"
ROLE = f"arn:aws:iam::{FIRST}:role/stacksets-exec-" + "ab23" * 8
SINGLE = SCOPE | {"target_account_id": [FIRST]}
STARTER = {
    "Effect": "Allow",
    "Principal": {"AWS": [f"arn:aws:iam::{a}:root" for a in (FIRST, SECOND)]},
    "Action": ["s3:GetObject", "s3:GetObjectVersion"],
    "Resource": ZIP,
    "Condition": {
        "StringEquals": {"aws:PrincipalOrgID": "o-abcdefghij"},
        "ArnLike": {
            "aws:PrincipalArn": [f"arn:aws:iam::{a}:role/stacksets-exec-*" for a in (FIRST, SECOND)]
        },
        "Bool": {"aws:SecureTransport": "true"},
    },
}


def test_same_account_needs_no_bucket_grant():
    require_runtime_readers({}, SCOPE | {"target_account_id": [OWNER]}, ARTIFACT)


def test_bootstrap_denies_do_not_grant_other_accounts_access():
    from opencdr_deploy.artifacts import artifact_bucket_template

    template = artifact_bucket_template(OWNER, SCOPE["region"])
    policy = template["Resources"]["ArtifactBucketPolicy"]["Properties"]["PolicyDocument"]
    with pytest.raises(FleetManagerError, match=f"{FIRST}, {SECOND}"):
        require_runtime_readers(policy, SCOPE, ARTIFACT)


def test_starter_policy_read_only_and_missing_target():
    policy = {"Statement": [deepcopy(STARTER)]}
    original = deepcopy(policy)
    require_runtime_readers(policy, SCOPE, ARTIFACT)
    roles = {FIRST: ROLE, OWNER: ROLE.replace(FIRST, OWNER)}
    require_runtime_readers(policy, SCOPE, ARTIFACT, execution_role=roles)
    assert policy == original
    policy["Statement"][0]["Condition"]["ArnLike"]["aws:PrincipalArn"] = ROLE
    require_runtime_readers(policy, SINGLE, ARTIFACT)
    with pytest.raises(FleetManagerError, match=SECOND) as error:
        require_runtime_readers(policy, SCOPE, ARTIFACT)
    assert FIRST not in str(error.value)


@pytest.mark.parametrize(
    "change",
    [
        {"Effect": "Deny", "Principal": "*"},
        {"Principal": {"AWS": f"arn:aws:iam::{SECOND}:root"}},
        {"Principal": {"AWS": ROLE.replace("stacksets-exec-ab23", "LambdaRuntime")}},
        {"Principal": {"Service": "lambda.amazonaws.com"}},
        {"Principal": "*", "Condition": {}},
        {"Action": "s3:GetObjectVersion"},
        {"Resource": ZIP.replace("runtime.zip", "template.json")},
        {"Resource": ZIP.replace("1.3.1", "1.3.2")},
        {"Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-otherorgxx"}}},
        {"Condition": {"ArnEquals": {"aws:PrincipalArn": ROLE + "different"}}},
        {"Condition": {"Bool": {"aws:SecureTransport": "false"}}},
    ],
)
def test_missing_member_zip_read_is_actionable_without_disclosing_policy(change):
    row = STARTER | change | {"Sid": "sensitive-value"}
    with pytest.raises(FleetManagerError, match="s3:GetObject") as error:
        require_runtime_readers({"Statement": row}, SINGLE, ARTIFACT, execution_role={FIRST: ROLE})
    assert FIRST in str(error.value)
    assert "sensitive-value" not in str(error.value)


def test_proposal_only_names_observed_roles_and_current_zip():
    grant = runtime_reader_statement(SCOPE, ARTIFACT, execution_role={FIRST: ROLE})
    assert grant == {
        "Effect": "Allow",
        "Action": "s3:GetObject",
        "Resource": ZIP,
        "Principal": {"AWS": [f"arn:aws:iam::{FIRST}:root"]},
        "Condition": {
            "StringEquals": {"aws:PrincipalOrgID": "o-abcdefghij"},
            "ArnEquals": {"aws:PrincipalArn": [ROLE]},
            "Bool": {"aws:SecureTransport": "true"},
        },
    }
    require_runtime_readers({"Statement": grant}, SINGLE, ARTIFACT)
    second = {
        "Principal": {"AWS": ROLE.replace(FIRST, SECOND)},
        "Resource": [ZIP],
        "Action": "s3:Get*",
        "Condition": {},
    }
    require_runtime_readers({"Statement": [grant, grant | second]}, SCOPE, ARTIFACT)
    with pytest.raises(FleetManagerError, match=SECOND):
        require_runtime_readers({"Statement": [grant]}, SCOPE, ARTIFACT)


@pytest.mark.parametrize(
    "roles",
    [
        {},
        {SECOND: ROLE},
        {FIRST: ROLE[:-1]},
        {FIRST: ROLE.replace(":iam:", ":sts:") + "/session"},
        {FIRST: ROLE.replace("ab23", "*")},
        {FIRST: ROLE.replace("ab23" * 8, "custom-other")},
        {FIRST: ROLE.replace(":aws:", ":aws-cn:")},
        {OWNER: ROLE.replace(FIRST, OWNER)},
    ],
)
def test_proposal_never_guesses_or_widens_roles(roles):
    with pytest.raises(FleetManagerError):
        runtime_reader_statement(SCOPE, ARTIFACT, execution_role=roles)


def test_proposal_refuses_key_wildcards():
    with pytest.raises(FleetManagerError):
        runtime_reader_statement(SCOPE, {"runtime_key": KEY + "*"}, execution_role={FIRST: ROLE})

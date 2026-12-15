import json
from copy import deepcopy
from fnmatch import fnmatchcase

import pytest

from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.stackset_runtime_access import (
    guided_runtime_policy,
    is_guided_grant,
    require_runtime_readers,
    runtime_reader_statement,
)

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


def _bootstrap():
    from opencdr_deploy.artifacts import artifact_bucket_template

    template = artifact_bucket_template(OWNER, SCOPE["region"])
    policy = template["Resources"]["ArtifactBucketPolicy"]["Properties"]["PolicyDocument"]
    bucket = "arn:aws:s3:::approved-artifacts"
    policy["Statement"][0]["Resource"] = [bucket, bucket + "/*"]
    for statement in policy["Statement"][1:]:
        statement["Resource"] = bucket + "/opencdr-stacksets/*"
    return policy


def test_guided_policy_preserves_bootstrap_and_matches_roles_before_and_after_creation():
    policy = _bootstrap()
    proposed = guided_runtime_policy(policy, SCOPE, ARTIFACT)
    assert policy == _bootstrap()
    assert proposed["Statement"][:-1] == policy["Statement"]
    assert guided_runtime_policy(policy, SCOPE | {"target_account_id": [OWNER]}, ARTIFACT) == policy
    assert guided_runtime_policy(proposed, SCOPE, ARTIFACT) == proposed
    grant = proposed["Statement"][-1]
    assert is_guided_grant(grant, SCOPE)
    assert grant["Effect"] == "Allow"
    assert grant["Action"] == "s3:GetObject"
    assert grant["Resource"] == ZIP
    assert grant["Principal"] == STARTER["Principal"]
    conditions = grant["Condition"]
    assert conditions["Bool"] == {"aws:SecureTransport": "true"}
    assert conditions["StringEquals"] == {"aws:PrincipalOrgID": SCOPE["organization_id"]}
    positive = conditions["ArnLike"]["aws:PrincipalArn"]
    negative = conditions["ArnNotLike"]["aws:PrincipalArn"]
    assert positive == [
        f"arn:aws:iam::{a}:role/stacksets-exec-" + "?" * 32 for a in (FIRST, SECOND)
    ]
    assert fnmatchcase(ROLE, positive[0]) and not any(fnmatchcase(ROLE, p) for p in negative)
    for suffix in ("custom-" + "a" * 25, "path/" + "a" * 27):
        role = ROLE[:-32] + suffix
        assert fnmatchcase(role, positive[0]) and any(fnmatchcase(role, p) for p in negative)
    require_runtime_readers(proposed, SCOPE, ARTIFACT)
    roles = {a: ROLE.replace(FIRST, a) for a in (FIRST, SECOND)}
    require_runtime_readers(proposed, SCOPE, ARTIFACT, execution_role=roles)


def test_prior_guided_grants_stay_bound_to_original_keys_and_members():
    previous = guided_runtime_policy(_bootstrap(), SINGLE, ARTIFACT)
    next_key = {"runtime_key": KEY.replace("1.3.1", "1.3.2").replace("e" * 64, "f" * 64)}
    other = SCOPE | {"target_account_id": [SECOND]}
    next_policy = guided_runtime_policy(previous, other, next_key)
    assert next_policy["Statement"][:-1] == previous["Statement"]
    assert is_guided_grant(next_policy["Statement"][-1], SINGLE)
    with pytest.raises(FleetManagerError, match=FIRST):
        require_runtime_readers(next_policy, SCOPE, next_key)
    with pytest.raises(FleetManagerError, match=SECOND):
        require_runtime_readers(next_policy, SCOPE, ARTIFACT)
    expanded = guided_runtime_policy(next_policy, SCOPE, ARTIFACT)
    assert expanded["Statement"][-1]["Principal"]["AWS"] == [f"arn:aws:iam::{SECOND}:root"]
    assert guided_runtime_policy(expanded, SINGLE, ARTIFACT) == expanded


def test_guided_policy_refuses_noncanonical_grants():
    policy = guided_runtime_policy(_bootstrap(), SINGLE, ARTIFACT)
    grant = policy["Statement"][-1]
    conditions = grant["Condition"]
    for invalid in (
        STARTER,
        grant | {"Action": "s3:*"},
        grant | {"Resource": ZIP.replace("runtime.zip", "*")},
        grant | {"Resource": ZIP.replace("approved-artifacts", "other")},
        grant | {"Resource": ZIP.replace("1.3.1", "..")},
        grant | {"NotPrincipal": "*"},
        grant | {"Principal": {"AWS": ["*"]}},
        grant | {"Principal": {"AWS": [f"arn:aws:iam::{SECOND}:root"]}},
        grant
        | {"Condition": conditions | {"StringEquals": {"aws:PrincipalOrgID": "o-otherorgxx"}}},
        grant | {"Condition": conditions | {"ArnLike": {"aws:PrincipalArn": ROLE[:-32] + "*"}}},
        grant | {"Condition": conditions | {"ArnNotLike": {}}},
        grant | {"Condition": conditions | {"Bool": {}}},
    ):
        assert not is_guided_grant(invalid, SCOPE)
        with pytest.raises(FleetManagerError, match="unrecognized"):
            guided_runtime_policy({"Statement": [invalid]}, SCOPE, ARTIFACT)


def test_maximum_cohort_and_policy_size_limit():
    accounts = [f"{i:012d}" for i in range(1, 51)]
    scope = SCOPE | {"target_account_id": accounts}
    policy = guided_runtime_policy(_bootstrap(), scope, ARTIFACT)
    assert len(json.dumps(policy).encode()) < 20 * 1024
    assert is_guided_grant(policy["Statement"][-1], scope)
    reversed_scope = scope | {"target_account_id": accounts[::-1]}
    assert guided_runtime_policy(_bootstrap(), reversed_scope, ARTIFACT) == policy
    require_runtime_readers(policy, scope, ARTIFACT)
    policy["Statement"][0]["Sid"] = "a" * (20 * 1024)
    with pytest.raises(FleetManagerError, match="20 KiB"):
        guided_runtime_policy(policy, scope, ARTIFACT)


def test_recovery_retains_previous_exact_and_family_grants_without_assuming_old_role():
    earlier = {FIRST: ROLE[:-32] + "1" * 32}
    policy = guided_runtime_policy(_bootstrap(), SINGLE, ARTIFACT, execution_role=earlier)
    exact = policy["Statement"][-1]
    assert is_guided_grant(exact, SCOPE | {"target_account_id": [SECOND]})
    assert guided_runtime_policy(policy, SINGLE, ARTIFACT, execution_role=earlier) == policy
    fresh = guided_runtime_policy(policy, SINGLE, ARTIFACT)
    assert fresh["Statement"][:-1] == policy["Statement"]
    assert "ArnLike" in fresh["Statement"][-1]["Condition"]
    family = guided_runtime_policy(policy, SCOPE | {"target_account_id": [SECOND]}, ARTIFACT)
    observed = {a: ROLE.replace(FIRST, a) for a in (FIRST, SECOND)}
    updated = guided_runtime_policy(family, SCOPE, ARTIFACT, execution_role=observed)
    assert updated["Statement"][:-1] == family["Statement"]
    assert updated["Statement"][-1] == runtime_reader_statement(
        SINGLE, ARTIFACT, execution_role={FIRST: ROLE}
    )
    require_runtime_readers(updated, SCOPE, ARTIFACT, execution_role=observed)
    assert guided_runtime_policy(updated, SCOPE, ARTIFACT, execution_role=observed) == updated


def test_recovery_never_accepts_incomplete_or_widened_exact_grants():
    for roles in ({}, {FIRST: ROLE}):
        with pytest.raises(FleetManagerError):
            guided_runtime_policy(_bootstrap(), SCOPE, ARTIFACT, execution_role=roles)
    grant = runtime_reader_statement(SINGLE, ARTIFACT, execution_role={FIRST: ROLE})
    conditions = grant["Condition"]
    for invalid in (
        grant | {"Principal": {"AWS": [f"arn:aws:iam::{OWNER}:root"]}},
        grant | {"Action": "s3:*"},
        grant | {"Resource": ZIP + "*"},
        grant | {"Condition": conditions | {"Bool": {}}},
        grant | {"Condition": conditions | {"ArnEquals": {"aws:PrincipalArn": [ROLE + "*"]}}},
        grant
        | {
            "Condition": conditions
            | {"ArnEquals": {"aws:PrincipalArn": [ROLE.replace(FIRST, SECOND)]}}
        },
        grant | {"Condition": conditions | {"ArnLike": {"aws:PrincipalArn": "*"}}},
        grant | {"Condition": None},
    ):
        assert not is_guided_grant(invalid, SCOPE)
        with pytest.raises(FleetManagerError, match="unrecognized"):
            guided_runtime_policy(
                {"Statement": [invalid]}, SINGLE, ARTIFACT, execution_role={FIRST: ROLE}
            )

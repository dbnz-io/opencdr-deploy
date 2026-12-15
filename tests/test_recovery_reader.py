"""Temporary ZIP/template grants are derived from the exact reviewed role and release."""

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError

from opencdr_deploy import recovery_reader as reader
from opencdr_deploy.fleet_api import FleetManagerError

OWNER = "111111111111"
FIRST = "222222222222"
SECOND = "333333333333"
MANAGEMENT = "444444444444"
REGION = "us-east-1"
BUCKET = f"opencdr-artifacts-{OWNER}-{REGION}"
ORG = "o-abcdefghij"
SCOPE = {
    "region": REGION,
    "account_id": OWNER,
    "artifact_bucket": BUCKET,
    "artifact_bucket_owner": OWNER,
    "management_account_id": MANAGEMENT,
    "organization_id": ORG,
    "target_account_id": [OWNER, FIRST, SECOND],
}
PATH = "/aws-reserved/sso.amazonaws.com/eu-west-1/"
NAME = "AWSReservedSSO_RecoveryRole_af12345678123456"
ROLE_ID = "AROA123456789ABCDEF12"
ASSUMED = f"arn:aws:sts::{FIRST}:assumed-role/{NAME}/test@example.org"
FIRST_ARN = f"arn:aws:iam::{FIRST}:role{PATH}{NAME}"
SECOND_ARN = f"arn:aws:iam::{SECOND}:role/Reader"
ROLES = {SECOND: SECOND_ARN, FIRST: FIRST_ARN}
MANIFEST = "a" * 64
TEMPLATE = "b" * 64
ROOT = f"opencdr-stacksets/opencdr/1.3.1/{MANIFEST}"
ARTIFACT = {
    "version": "1.3.1",
    "manifest_sha256": MANIFEST,
    "template_sha256": TEMPLATE,
    "runtime_key": f"{ROOT}/runtime.zip",
    "template_key": f"{ROOT}/templates/{TEMPLATE}.json",
}
NOW = datetime(2026, 12, 15, 13, 0, 0, tzinfo=UTC)
EXPIRY = "2026-12-16T13:00:00Z"


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    class Clock(datetime):
        @classmethod
        def now(cls, tz):
            return NOW.astimezone(tz)

    monkeypatch.setattr(reader, "datetime", Clock)


@pytest.fixture
def aws():
    sts, iam = Mock(spec_set=["get_caller_identity"]), Mock(spec_set=["get_role"])
    identity = {"Account": FIRST, "Arn": ASSUMED, "UserId": f"{ROLE_ID}:test@example.org"}
    role = {"RoleId": ROLE_ID, "RoleName": NAME, "Arn": FIRST_ARN, "Path": PATH}
    sts.get_caller_identity.return_value = identity
    iam.get_role.return_value = {"Role": role}
    clients = {"sts": sts, "iam": iam}
    return SimpleNamespace(
        iam=iam,
        sts=sts,
        session=SimpleNamespace(
            region_name=REGION, client=lambda service, config: clients[service]
        ),
        identity=identity,
        role=role,
    )


@pytest.mark.parametrize("path", [PATH, "/aws-reserved/sso.amazonaws.com/", "/"])
def test_role_returns_verified_path(aws, path):
    arn = f"arn:aws:iam::{FIRST}:role{path}{NAME}"
    aws.role.update(Arn=arn, Path=path)
    assert reader.role(aws.session, FIRST, REGION) == arn
    aws.sts.get_caller_identity.assert_called_once_with()
    aws.iam.get_role.assert_called_once_with(RoleName=NAME)


@pytest.mark.parametrize(
    "change",
    [
        {"Account": SECOND},
        {"Arn": ASSUMED.replace(FIRST, SECOND)},
        {"Arn": ASSUMED.replace(":aws:", ":aws-cn:")},
        {"Arn": f"arn:aws:iam::{FIRST}:user/alice"},
        {"Arn": f"arn:aws:iam::{FIRST}:root"},
        {"Arn": FIRST_ARN},
        {"Arn": ASSUMED.replace(NAME, "*")},
        {"Arn": ASSUMED.replace(NAME, "name/path")},
        {"Arn": ASSUMED + "/extra"},
        {"UserId": f"{ROLE_ID}:unrelated"},
        {"UserId": f"{ROLE_ID}:"},
        {"UserId": f"{ROLE_ID}"},
        {"UserId": "AIDA123456789ABCDEF12:test@example.org"},
        {"UserId": None},
    ],
)
def test_non_role_or_unbound_sts_caller_blocks_before_iam(aws, change):
    aws.identity.update(change)
    with pytest.raises(FleetManagerError):
        reader.role(aws.session, FIRST, REGION)
    aws.iam.get_role.assert_not_called()


@pytest.mark.parametrize(
    "change",
    [
        {"RoleId": ROLE_ID + "X"},
        {"RoleName": "wrong"},
        {"Arn": FIRST_ARN.replace(FIRST, SECOND)},
        {"Arn": FIRST_ARN.replace(":aws:", ":aws-cn:")},
        {"Arn": FIRST_ARN.replace(NAME, "other")},
        {"Path": "/other/"},
        {"Path": "/*/", "Arn": FIRST_ARN.replace(PATH, "/*/")},
        {"Path": "/../", "Arn": FIRST_ARN.replace(PATH, "/../")},
        {"Path": "/a//b/", "Arn": FIRST_ARN.replace(PATH, "/a//b/")},
        {"Path": "/a", "Arn": FIRST_ARN.replace(PATH, "/a")},
    ],
)
def test_role_replacement_or_unsafe_iam_arn(aws, change):
    aws.role.update(change)
    with pytest.raises(FleetManagerError):
        reader.role(aws.session, FIRST, REGION)


def test_denial_does_not_disclose_aws_response(aws):
    aws.iam.get_role.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "private failure"}}, "GetRole"
    )
    with pytest.raises(FleetManagerError) as error:
        reader.role(aws.session, FIRST, REGION)
    assert "private failure" not in str(error.value)
    assert NAME not in str(error.value)


def test_exact_statement_and_expired_entry_recognition():
    grant = reader.statement(SCOPE, ARTIFACT, ROLES, EXPIRY)
    assert grant == {
        "Effect": "Allow",
        "Principal": {"AWS": [f"arn:aws:iam::{a}:root" for a in [FIRST, SECOND]]},
        "Action": "s3:GetObject",
        "Resource": [
            f"arn:aws:s3:::{BUCKET}/{ARTIFACT[k]}" for k in ["runtime_key", "template_key"]
        ],
        "Condition": {
            "StringEquals": {"aws:PrincipalOrgID": ORG},
            "Bool": {"aws:SecureTransport": "true"},
            "ArnEquals": {"aws:PrincipalArn": [FIRST_ARN, SECOND_ARN]},
            "DateLessThan": {"aws:CurrentTime": EXPIRY},
        },
    }
    assert reader.matches(grant, SCOPE)
    grant["Condition"]["DateLessThan"]["aws:CurrentTime"] = "2026-09-30T12:05:00Z"
    assert reader.matches(grant, SCOPE | {"target_account_id": ["999999999999"]})
    assert not reader.matches(grant, SCOPE | {"organization_id": "o-aabbccddee"})
    assert not reader.matches(grant, SCOPE | {"artifact_bucket": "other-bucket"})
    assert not reader.matches(grant, SCOPE | {"management_account_id": FIRST})


@pytest.mark.parametrize(
    "expires",
    [
        None,
        "2026-12-15T12:59:59Z",
        "2026-12-15T13:00:00Z",
        "2026-12-16T13:00:01Z",
        "2026-12-15T15:00:00+00:00",
        "2026-12-15T15:00:00.1Z",
        "2026-12-15 15:00:00Z",
        "2026-12-15T15:00:60Z",
        "2026-12-15T15:00:00Z\n",
    ],
)
def test_new_grant_requires_canonical_next_24_hours(expires):
    with pytest.raises(FleetManagerError):
        reader.statement(SCOPE, ARTIFACT, ROLES, expires)


@pytest.mark.parametrize(
    "roles",
    [
        {},
        {SECOND: FIRST_ARN},
        {OWNER: FIRST_ARN.replace(FIRST, OWNER)},
        {MANAGEMENT: FIRST_ARN.replace(FIRST, MANAGEMENT)},
        {"555555555555": FIRST_ARN.replace(FIRST, "555555555555")},
        {FIRST: ASSUMED},
        {FIRST: FIRST_ARN + "*"},
        {FIRST: FIRST_ARN.replace(PATH, "/roles?/")},
        {FIRST: FIRST_ARN.replace(NAME, "name/${aws:userid}")},
    ],
)
def test_roles_outside_review_are_rejected(roles):
    with pytest.raises(FleetManagerError):
        reader.statement(
            SCOPE | {"target_account_id": [FIRST, OWNER, SECOND, MANAGEMENT]},
            ARTIFACT,
            roles,
            EXPIRY,
        )


@pytest.mark.parametrize(
    "update",
    [
        {"manifest_sha256": "f" * 64},
        {"template_sha256": "f" * 64},
        {"version": "1.3.2"},
        {"runtime_key": f"{ROOT}/runtime.zip*"},
        {"template_key": f"{ROOT}/templates/{TEMPLATE}.json/other"},
        {"template_key": f"{ROOT.replace(MANIFEST, 'e' * 64)}/templates/{TEMPLATE}.json"},
    ],
)
def test_runtime_and_template_are_pinned_to_one_release(update):
    with pytest.raises(FleetManagerError):
        reader.statement(SCOPE, ARTIFACT | update, ROLES, EXPIRY)


@pytest.mark.parametrize(
    "change",
    [
        lambda p: p.update(Action="s3:Get*"),
        lambda p: p.update(Effect="Deny"),
        lambda p: p.update(Sid="extra"),
        lambda p: p.update(Resource="*"),
        lambda p: p["Resource"].reverse(),
        lambda p: p["Resource"].append("*"),
        lambda p: p["Resource"].__setitem__(1, p["Resource"][1].replace(MANIFEST, "e" * 64)),
        lambda p: p["Resource"].__setitem__(
            0, p["Resource"][0].replace("opencdr-stacksets", "other")
        ),
        lambda p: p["Principal"].update(AWS="*"),
        lambda p: p["Principal"]["AWS"].reverse(),
        lambda p: p["Condition"].pop("DateLessThan"),
        lambda p: p["Condition"]["DateLessThan"].update(
            {"aws:CurrentTime": "2026-12-15T13:30:00+00:00"}
        ),
        lambda p: p["Condition"]["DateLessThan"].update(
            {"aws:CurrentTime": "2029-12-15T13:30:00Z"}
        ),
        lambda p: p["Condition"]["ArnEquals"]["aws:PrincipalArn"].append(FIRST_ARN),
        lambda p: p["Condition"]["ArnEquals"].update(
            {"aws:PrincipalArn": [FIRST_ARN + "*", SECOND_ARN]}
        ),
        lambda p: p["Condition"]["ArnEquals"].update(
            {"aws:PrincipalArn": [FIRST_ARN, SECOND_ARN + "?"]}
        ),
        lambda p: p["Condition"]["Bool"].update({"aws:SecureTransport": "false"}),
        lambda p: p["Condition"].pop("StringEquals"),
        lambda p: p["Condition"].update(ArnLike={"aws:PrincipalArn": "*"}),
    ],
)
def test_only_exact_canonical_grants_are_recognized(change):
    grant = reader.statement(SCOPE, ARTIFACT, ROLES, EXPIRY)
    change(grant)
    assert not reader.matches(grant, SCOPE)


@pytest.mark.parametrize(
    "bad", [None, True, {}, [], {"Condition": {"ArnEquals": {"aws:PrincipalArn": [None]}}}]
)
def test_malformed_statements_fail_closed(bad):
    assert not reader.matches(bad, SCOPE)

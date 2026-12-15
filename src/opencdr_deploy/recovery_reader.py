"""Exact, temporary member-role reads for the reviewed Core recovery artifacts.

The caller pins the affected account set, caller identities, release and expiry.
Recognition of an earlier policy entry never establishes effective access.
"""

import re
from datetime import UTC, datetime, timedelta

from botocore.exceptions import BotoCoreError, ClientError

from . import stackset_deploy as deploy
from .fleet_api import FleetManagerError

_ROLE = r"[A-Za-z0-9_+=,.@-]{1,64}"
_SESSION = r"[A-Za-z0-9_+=,.@-]{2,64}"
_VERSION = r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?"
_TIMESTAMP = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"
_CALLER = "Verify the assumed member role with STS and IAM GetRole before recovery."
_INVALID = "Use verified member roles, exact Core release objects and a reviewed UTC expiry."
_SHAPE_ERRORS = (AttributeError, KeyError, TypeError, ValueError, IndexError, OverflowError)


def _partition(region):
    deploy.require(deploy.matches(deploy.REGION, region), _INVALID)
    return deploy.partition(region)


def _role_arn(arn, family, account):
    prefix = f"arn:{family}:iam::{account}:role/"
    if not isinstance(arn, str) or not arn.startswith(prefix):
        return False
    path, _, name = arn.removeprefix(prefix).rpartition("/")
    return (
        deploy.matches(_ROLE, name)
        and name not in {".", ".."}
        and "//" not in arn
        and len(path) <= 510
        and all(
            part not in {".", ".."} and deploy.matches(r"[A-Za-z0-9_+=,.@-]+", part)
            for part in (path.split("/") if path else [])
        )
    )


def role(session, account, region):
    """Resolve the current assumed caller to IAM's exact role ARN, including SSO paths."""
    try:
        family = _partition(region)
        deploy.require(
            deploy.matches(deploy.ACCOUNT, account) and session.region_name == region, _CALLER
        )
        caller = session.client("sts", config=deploy.CONFIG).get_caller_identity()
        match = re.fullmatch(
            rf"arn:{family}:sts::{account}:assumed-role/({_ROLE})/({_SESSION})",
            caller["Arn"],
        )
        deploy.require(match and caller["Account"] == account, _CALLER)
        name, suffix = match.groups()
        principal, _, session_name = caller["UserId"].partition(":")
        deploy.require(
            deploy.matches(r"AROA[A-Z0-9]{12,64}", principal) and session_name == suffix, _CALLER
        )
        found = session.client("iam", config=deploy.CONFIG).get_role(RoleName=name)["Role"]
        arn, path = found["Arn"], found["Path"]
        deploy.require(
            found["RoleId"] == principal
            and found["RoleName"] == name
            and isinstance(path, str)
            and path.startswith("/")
            and path.endswith("/")
            and _role_arn(arn, family, account)
            and arn == f"arn:{family}:iam::{account}:role{path}{name}",
            _CALLER,
        )
        return arn
    except (BotoCoreError, ClientError, OSError, *_SHAPE_ERRORS):
        raise FleetManagerError(_CALLER) from None


def _grant(scope, artifact, roles, expires, *, historic):
    family = _partition(scope["region"])
    owner, management = scope["artifact_bucket_owner"], scope["management_account_id"]
    bucket, org = scope["artifact_bucket"], scope["organization_id"]
    deploy.require(
        deploy.matches(deploy.ACCOUNT, owner)
        and deploy.matches(deploy.ACCOUNT, management)
        and scope.get("account_id", owner) == owner
        and deploy.matches(deploy.BUCKET, bucket)
        and deploy.matches(r"o-[a-z0-9]{10,32}", org)
        and isinstance(roles, dict)
        and 1 <= len(roles) <= deploy.MAX_ACCOUNTS
        and all(
            deploy.matches(deploy.ACCOUNT, a)
            and a not in (owner, management)
            and _role_arn(arn, family, a)
            for a, arn in roles.items()
        ),
        _INVALID,
    )
    if not historic:
        targets = deploy.sorted_strings(
            scope["target_account_id"], deploy.ACCOUNT, 1, deploy.MAX_ACCOUNTS
        )
        deploy.require(roles.keys() <= set(targets), _INVALID)

    version = artifact["version"]
    manifest, template = artifact["manifest_sha256"], artifact["template_sha256"]
    root = f"{deploy.PREFIX}opencdr/{version}/{manifest}"
    runtime_key, template_key = f"{root}/runtime.zip", f"{root}/templates/{template}.json"
    deploy.require(
        deploy.matches(_VERSION, version)
        and deploy.matches(deploy.HASH, manifest)
        and deploy.matches(deploy.HASH, template)
        and runtime_key == artifact["runtime_key"]
        and template_key == artifact["template_key"]
        and len(template_key) <= 1024
        and deploy.matches(_TIMESTAMP, expires),
        _INVALID,
    )
    now, end = datetime.now(UTC), datetime.fromisoformat(expires)
    deploy.require((historic or now < end) and end <= now + timedelta(hours=24), _INVALID)
    accounts = sorted(roles)
    prefix = f"arn:{family}:s3:::{bucket}/"
    return {
        "Effect": "Allow",
        "Principal": {"AWS": [f"arn:{family}:iam::{a}:root" for a in accounts]},
        "Action": "s3:GetObject",
        "Resource": [prefix + runtime_key, prefix + template_key],
        "Condition": {
            "StringEquals": {"aws:PrincipalOrgID": org},
            "ArnEquals": {"aws:PrincipalArn": [roles[a] for a in accounts]},
            "Bool": {"aws:SecureTransport": "true"},
            "DateLessThan": {"aws:CurrentTime": expires},
        },
    }


def statement(scope, artifact, roles, expires):
    """Build an active grant for the reviewed failed members, lasting at most 24 hours."""
    try:
        return _grant(scope, artifact, roles, expires, historic=False)
    except _SHAPE_ERRORS:
        raise FleetManagerError(_INVALID) from None


def matches(statement, scope):
    """Recognize only canonical entries, including expired grants for earlier cohorts."""
    try:
        condition = statement["Condition"]
        arns = condition["ArnEquals"]["aws:PrincipalArn"]
        if not isinstance(arns, list) or not 1 <= len(arns) <= deploy.MAX_ACCOUNTS:
            return False
        roles = {arn.split(":")[4]: arn for arn in arns}
        runtime, template = statement["Resource"]
        runtime_key = runtime.split("/", 1)[1]
        template_key = template.split("/", 1)[1]
        artifact = {
            "version": runtime_key.split("/")[2],
            "manifest_sha256": runtime_key.split("/")[3],
            "template_sha256": template_key.rsplit("/", 1)[1].removesuffix(".json"),
            "runtime_key": runtime_key,
            "template_key": template_key,
        }
        expires = condition["DateLessThan"]["aws:CurrentTime"]
        return statement == _grant(scope, artifact, roles, expires, historic=True)
    except (FleetManagerError, *_SHAPE_ERRORS):
        return False

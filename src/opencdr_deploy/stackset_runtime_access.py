"""Read-only preflight for the cross-account StackSets runtime ZIP grant.

A candidate Allow cannot establish effective access. AWS evaluates identity policies,
explicit denies, additional conditions and the actual role selected at deployment.
"""

import re
from fnmatch import fnmatchcase

from .fleet_api import FleetManagerError


def _values(value):
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return value
    return []


def _inputs(scope, artifact, roles):
    from . import stackset_deploy as deploy

    partition = deploy.partition(scope["region"])
    bucket, key = scope["artifact_bucket"], artifact["runtime_key"]
    accounts = sorted(set(scope["target_account_id"]) - {scope["artifact_bucket_owner"]})
    runtime = rf"{deploy.PREFIX}opencdr/[0-9A-Za-z.-]+/{deploy.HASH}/runtime\.zip"
    deploy.require(
        deploy.matches(deploy.BUCKET, bucket)
        and deploy.matches(r"o-[a-z0-9]{10,32}", scope["organization_id"])
        and deploy.matches(runtime, key)
        and all(deploy.matches(deploy.ACCOUNT, account) for account in accounts),
        "Use the reviewed StackSet scope and exact runtime ZIP key.",
    )
    prefixes = {a: f"arn:{partition}:iam::{a}:role/stacksets-exec-" for a in accounts}
    deploy.require(
        isinstance(roles, dict)
        and all(
            a in prefixes and deploy.matches(prefixes[a] + r"[0-9a-f]{32}", arn)
            for a, arn in roles.items()
        ),
        "Verify each generated StackSet execution role IAM ARN against its target account.",
    )
    return f"arn:{partition}:s3:::{bucket}/{key}", prefixes


def _account_arn(role):
    return role.partition(":role/")[0] + ":root"


def runtime_reader_statement(scope, artifact, *, execution_role):
    """Propose access only for observed account/role pairs. Does not apply it."""
    resource, _ = _inputs(scope, artifact, execution_role)
    if not execution_role:
        raise FleetManagerError("Supply a verified member StackSet execution role IAM ARN.")
    arns = sorted(execution_role.values())
    # The role name may be reported before the member role exists in IAM.
    return {
        "Effect": "Allow",
        "Action": "s3:GetObject",
        "Resource": resource,
        "Principal": {"AWS": [_account_arn(arn) for arn in arns]},
        "Condition": {
            "StringEquals": {"aws:PrincipalOrgID": scope["organization_id"]},
            "ArnEquals": {"aws:PrincipalArn": arns},
            "Bool": {"aws:SecureTransport": "true"},
        },
    }


def _candidate(row, account, prefix, observed, resource, organization):
    if not isinstance(row, dict) or row.get("Effect") != "Allow":
        return False
    if not any(fnmatchcase("s3:getobject", a.lower()) for a in _values(row.get("Action"))):
        return False
    if not any(fnmatchcase(resource, r) for r in _values(row.get("Resource"))):
        return False

    def role_matches(arn):
        if observed:
            return arn == observed
        return re.fullmatch(re.escape(prefix) + r"(?!custom-)[a-zA-Z0-9_-]{1,49}", arn)

    principal = row.get("Principal")
    principals = _values(principal.get("AWS") if isinstance(principal, dict) else principal)
    root = _account_arn(prefix)
    scoped = any(p in (account, root) or role_matches(p) for p in principals)
    if not scoped and "*" not in principals:
        return False

    # Recognize the starter's account + role family and direct customer role grants.
    conditions = row.get("Condition", {})
    if not isinstance(conditions, dict):
        return False
    for operator, clauses in conditions.items():
        if operator not in ("ArnEquals", "ArnLike", "StringEquals", "StringLike", "Bool"):
            return False
        if not isinstance(clauses, dict):
            return False
        for key, value in clauses.items():
            options = _values(value)
            key = str(key).lower()
            if key == "aws:principalarn":
                family = operator in ("ArnLike", "StringLike") and prefix + "*" in options
                if not family and not any(role_matches(arn) for arn in options):
                    return False
                scoped = True
            if key == "aws:principalorgid" and organization not in options:
                return False
            if key == "aws:principalaccount" and account not in options:
                return False
            if key == "aws:securetransport" and "true" not in options and value is not True:
                return False
    return scoped


def require_runtime_readers(policy, scope, artifact, *, execution_role=None):
    """Reject missing candidate member grants without modifying the bucket policy."""
    roles = {} if execution_role is None else execution_role
    if isinstance(roles, dict):
        roles = {a: arn for a, arn in roles.items() if a != scope["artifact_bucket_owner"]}
    resource, prefixes = _inputs(scope, artifact, roles)
    statements = policy.get("Statement", []) if isinstance(policy, dict) else []
    if not isinstance(statements, list):
        statements = [statements]
    missing = [
        account
        for account, prefix in prefixes.items()
        if not any(
            _candidate(row, account, prefix, roles.get(account), resource, scope["organization_id"])
            for row in statements
        )
    ]
    if missing:
        raise FleetManagerError(
            "Could not verify a bucket policy Allow for s3:GetObject on the reviewed runtime ZIP "
            f"for member accounts {', '.join(missing)}. Ask the bucket owner to check the "
            "StackSet execution roles and exact object. See "
            "docs/stacksets-implementation-guidelines.md."
        )

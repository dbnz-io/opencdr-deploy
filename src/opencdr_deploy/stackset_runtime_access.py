"""Read-only preflight for the cross-account StackSets runtime ZIP grant.

A candidate Allow cannot establish effective access. AWS evaluates identity policies,
explicit denies, additional conditions and the actual role selected at deployment.
"""

import json
import re
from copy import deepcopy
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
    version = r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?"
    runtime = rf"{deploy.PREFIX}opencdr/{version}/{deploy.HASH}/runtime\.zip"
    deploy.require(
        deploy.matches(deploy.BUCKET, bucket)
        and deploy.matches(r"o-[a-z0-9]{10,32}", scope["organization_id"])
        and deploy.matches(runtime, key)
        and len(accounts) <= deploy.MAX_ACCOUNTS
        and scope.get("management_account_id") not in accounts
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


_ROLE_SUFFIX = "?" * 32


def _exclusions(partition):
    # '?' matches any character. Exclude custom StackSets roles and IAM paths.
    prefix = f"arn:{partition}:iam::*:role/stacksets-exec-"
    return {"aws:PrincipalArn": [prefix + "custom-*", prefix + "*/*"]}


def _guided_grant(resource, prefixes, organization):
    return {
        "Effect": "Allow",
        "Action": "s3:GetObject",
        "Resource": resource,
        "Principal": {"AWS": [_account_arn(p) for p in prefixes.values()]},
        "Condition": {
            "StringEquals": {"aws:PrincipalOrgID": organization},
            "ArnLike": {"aws:PrincipalArn": [p + _ROLE_SUFFIX for p in prefixes.values()]},
            "ArnNotLike": _exclusions(resource.split(":")[1]),
            "Bool": {"aws:SecureTransport": "true"},
        },
    }


def is_guided_grant(statement, scope):
    """Recognize only our canonical grant, including for earlier releases or members."""
    from . import recovery_reader
    from .stackset_deploy import MAX_ACCOUNTS

    if not isinstance(statement, dict):
        return False
    if isinstance(statement.get("Resource"), list):
        return recovery_reader.matches(statement, scope)
    principal, resource = statement.get("Principal"), statement.get("Resource")
    if not isinstance(principal, dict) or not isinstance(resource, str):
        return False
    roots = _values(principal.get("AWS"))
    if not 1 <= len(roots) <= MAX_ACCOUNTS:
        return False
    accounts = [root.partition("::")[2].partition(":")[0] for root in roots]
    previous = scope | {"target_account_id": accounts}
    try:
        artifact = {"runtime_key": resource.partition("/")[2]}
        arn, prefixes = _inputs(previous, artifact, {})
        if statement == _guided_grant(arn, prefixes, scope["organization_id"]):
            return True
        roles = _values(statement["Condition"]["ArnEquals"]["aws:PrincipalArn"])
        if len(roles) != len(prefixes):
            return False
        return statement == runtime_reader_statement(
            previous, artifact, execution_role=dict(zip(prefixes, roles, strict=True))
        )
    except (FleetManagerError, KeyError, TypeError):
        return False


def guided_runtime_policy(policy, scope, artifact, *, execution_role=None):
    """Extend a managed bucket policy for a new rollout or exact observed recovery roles."""
    roles = {} if execution_role is None else execution_role
    resource, missing = _inputs(scope, artifact, roles)
    if execution_role is not None and roles.keys() != missing.keys():
        raise FleetManagerError("Verify the exact execution role of each failed member.")
    proposed = deepcopy(policy)
    rows = proposed.get("Statement") if isinstance(proposed, dict) else None
    if not isinstance(rows, list) or not rows:
        raise FleetManagerError("Verify the original managed bucket policy before setup.")
    for row in rows:
        if isinstance(row, dict) and row.get("Effect") == "Deny":
            continue
        if not is_guided_grant(row, scope):
            raise FleetManagerError("An unrecognized bucket grant needs bucket owner review.")
        if row["Resource"] == resource:
            # A previous exact grant cannot cover a different or not-yet-known role.
            exact = row["Condition"].get("ArnEquals")
            for root in row["Principal"]["AWS"]:
                account = root.split(":")[4]
                if not exact or roles.get(account) in exact["aws:PrincipalArn"]:
                    missing.pop(account, None)
    if missing:
        if execution_role is None:
            rows.append(_guided_grant(resource, missing, scope["organization_id"]))
        else:
            rows.append(
                runtime_reader_statement(
                    scope, artifact, execution_role={a: roles[a] for a in missing}
                )
            )
    if len(json.dumps(proposed, separators=(",", ":")).encode()) > 20 * 1024:
        raise FleetManagerError(
            "The proposed S3 bucket policy exceeds 20 KiB. Review existing grants with the owner."
        )
    return proposed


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
        if operator == "ArnNotLike" and isinstance(clauses, dict):
            excluded = _values(clauses.get("aws:PrincipalArn"))
            expected = _exclusions(prefix.split(":")[1])["aws:PrincipalArn"]
            if len(clauses) == 1 and set(excluded) == set(expected):
                continue
            return False
        if operator not in ("ArnEquals", "ArnLike", "StringEquals", "StringLike", "Bool"):
            return False
        if not isinstance(clauses, dict):
            return False
        for key, value in clauses.items():
            options = _values(value)
            key = str(key).lower()
            if key == "aws:principalarn":
                family = operator in ("ArnLike", "StringLike") and (
                    prefix + "*" in options or prefix + _ROLE_SUFFIX in options
                )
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

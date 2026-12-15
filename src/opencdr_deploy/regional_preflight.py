"""Read-only AWS Region and permission evidence for the guided installer."""

from __future__ import annotations

import re
from datetime import UTC, datetime

from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    ConnectionError,
    NoCredentialsError,
    PartialCredentialsError,
    ProfileNotFound,
    ReadTimeoutError,
    SSOTokenLoadError,
    TokenRetrievalError,
    UnauthorizedSSOTokenError,
)

from .fleet_api import FleetManagerError
from .sso_access import display_profile, open_session
from .stacksets import STACK_SET_NOT_FOUND_CODES

SCHEMA = "opencdr.regional-preflight/v1"
AWS_CONFIG = Config(
    connect_timeout=3,
    read_timeout=5,
    retries={"total_max_attempts": 1},
    ignore_configured_endpoint_urls=True,
)
PROFILE = re.compile(r"[A-Za-z0-9_.@+/-][ A-Za-z0-9_.@+/-]{0,127}")
ACCOUNT = re.compile(r"[0-9]{12}")
REGION = re.compile(r"(?:af|ap|ca|eu|il|me|mx|sa|us)(?:-[a-z]+)+-[1-9][0-9]{0,2}")
STAGE = re.compile(r"[a-z][a-z0-9-]{0,17}")
BUCKET = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")
STACKSET = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,127}")
ASSUMED = re.compile(r"arn:aws:sts::[0-9]{12}:assumed-role/([A-Za-z0-9+=,.@_-]+)/[^/]+")
OPT_IN = {
    "opt-in-not-required": "enabled",
    "opted-in": "enabled",
    "not-opted-in": "disabled",
    "ENABLED": "enabled",
    "ENABLED_BY_DEFAULT": "enabled",
    "DISABLED": "disabled",
    "ENABLING": "disabled",
    "DISABLING": "disabled",
}
DENIED_CODES = {
    "AccessDenied",
    "AccessDeniedException",
    "AuthorizationError",
    "Forbidden",
    "ForbiddenException",
    "NotAuthorizedException",
    "Unauthorized",
    "UnauthorizedException",
    "UnauthorizedOperation",
    "Client.UnauthorizedOperation",
}
STACKSET_BUCKET_ACTIONS = {
    "GetBucketLocation": "s3:GetBucketLocation",
    "GetBucketVersioning": "s3:GetBucketVersioning",
    "GetBucketPolicy": "s3:GetBucketPolicy",
    "GetBucketLifecycleConfiguration": "s3:GetLifecycleConfiguration",
}
CORE_ACTIONS = ("cloudformation:CreateChangeSet", "cloudformation:ExecuteChangeSet")
STACKSET_ACTIONS = ("cloudformation:CreateStackSet", "cloudformation:CreateStackInstances")
WRITE_ACTIONS = {
    "core": (*CORE_ACTIONS, "s3:PutObject"),
    "fleet": (*CORE_ACTIONS, "s3:PutObject"),
    "forwarding": CORE_ACTIONS,
    "stackset-admin": (*STACKSET_ACTIONS, "s3:PutObject"),
    "stackset-artifact": ("s3:PutObject",),
    "member": (
        "dynamodb:UpdateItem",
        "dynamodb:PutItem",
        "dynamodb:ConditionCheckItem",
        "execute-api:Invoke",
    ),
    "fleet-existing": (),
}


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _valid_region(value):
    return (
        _matches(REGION, value)
        and not value.startswith("us-gov-")
        and all(not part.startswith("iso") for part in value.split("-")[1:])
    )


def _client(session, service, region):
    return session.client(service, region_name=region, config=AWS_CONFIG)


def sign_in_expired(error):
    """Recognize expired sign-in separately from a regional STS or permissions failure."""
    if isinstance(error, ClientError):
        return error.response.get("Error", {}).get("Code") in (
            "ExpiredToken",
            "ExpiredTokenException",
        )
    return isinstance(error, (SSOTokenLoadError, UnauthorizedSSOTokenError)) or (
        isinstance(error, TokenRetrievalError) and error.kwargs.get("provider") == "sso"
    )


def identity_message(error, profile):
    """Explain an identity read using only classified causes, never provider payloads."""
    name = display_profile(profile) if _matches(PROFILE, profile) else "the selected profile"
    prefix = f"Identity check · {name} · sts:GetCallerIdentity. "
    code = error.response.get("Error", {}).get("Code") if isinstance(error, ClientError) else ""
    if sign_in_expired(error):
        reason = "AWS sign-in is missing or expired. Sign in again, then repeat this check."
    elif code in DENIED_CODES:
        reason = "AWS denied the identity check. Check access for this profile and role."
    elif code in {
        "Throttling",
        "ThrottlingException",
        "TooManyRequestsException",
        "RequestLimitExceeded",
    }:
        reason = "AWS limited requests. Wait a moment, then repeat this check."
    elif code in {"InvalidClientTokenId", "UnrecognizedClientException", "InvalidToken"}:
        reason = "AWS rejected the session token. Check the credentials for this profile."
    elif code in {"SignatureDoesNotMatch", "InvalidSignatureException", "RequestTimeTooSkewed"}:
        reason = "AWS could not verify the signature. Check the clock and signing credentials."
    elif isinstance(error, ProfileNotFound):
        reason = "This profile was not found. Choose a configured AWS profile."
    elif isinstance(error, (NoCredentialsError, PartialCredentialsError)):
        reason = "AWS credentials are missing or incomplete. Check the profile's source."
    elif isinstance(error, (ConnectionError, ReadTimeoutError)):
        reason = "Could not reach AWS. Check the network and Region, then repeat this check."
    else:
        reason = "AWS identity is unverified. Check the profile and Region before continuing."
    return prefix + reason


def _identity(profile, account_id, seed_region, fallback_regions=()):
    if (
        not _matches(PROFILE, profile)
        or (account_id is not None and not _matches(ACCOUNT, account_id))
        or not _valid_region(seed_region)
    ):
        raise FleetManagerError("Use a named AWS profile, valid account and commercial seed Region")
    try:
        session = open_session(profile_name=profile)
    except (BotoCoreError, ClientError) as exc:
        if sign_in_expired(exc):
            raise
        raise FleetManagerError(identity_message(exc, profile)) from None
    seeds = tuple(
        dict.fromkeys(
            region
            for region in (seed_region, session.region_name, *fallback_regions)
            if _valid_region(region)
        )
    )
    last_error = None
    for active_seed in seeds:
        try:
            identity = _client(session, "sts", active_seed).get_caller_identity()
        except (BotoCoreError, ClientError) as exc:
            if sign_in_expired(exc):
                raise
            last_error = exc
            continue
        break
    else:
        raise FleetManagerError(identity_message(last_error, profile)) from None
    observed_account = identity.get("Account")
    arn = identity.get("Arn")
    if (
        not _matches(ACCOUNT, observed_account)
        or not isinstance(arn, str)
        or not any(
            arn.startswith(f"arn:aws:{service}::{observed_account}:") for service in ("sts", "iam")
        )
    ):
        raise FleetManagerError("AWS returned an unexpected identity for the selected profile")
    if account_id is not None and observed_account != account_id:
        raise FleetManagerError("The AWS profile resolved to a different account than requested")
    return (
        session,
        {
            "account_id": observed_account,
            "principal_arn": arn,
        },
        identity.get("UserId"),
        (active_seed, *(region for region in seeds if region != active_seed)),
    )


def _observation(action, state, **details):
    return {"action": action, "state": state, **details}


def _err(action, error, *, ambiguous_head=False):
    if not isinstance(error, ClientError):
        return _observation(action, "unverified", code=type(error).__name__)
    data = error.response.get("Error", {})
    raw_code = data.get("Code", "")
    code = (
        raw_code
        if isinstance(raw_code, str) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,70}", raw_code)
        else "unknown"
    )
    message = str(data.get("Message", "")).lower()
    if ambiguous_head and code in {"400", "403", "404", "Forbidden", "NotFound", "NoSuchBucket"}:
        return _observation(action, "unverified", code="bucket-access-or-owner-unverified")
    if code not in DENIED_CODES:
        return _observation(action, "unverified", code=code)
    policy = "unknown"
    if re.search(r"(?:deny in (?:an? |one or more )?|no )service control polic(?:y|ies)", message):
        policy = "scp"
    elif re.search(r"(?:deny in (?:an? )?|no )identity-based polic(?:y|ies)", message):
        policy = "identity"
    elif "permissions boundary" in message:
        policy = "permissions-boundary"
    return _observation(action, "denied", code=code, policy=policy)


def _region_rows(rows, name_field, status_field):
    if not isinstance(rows, list) or not rows:
        return None
    output = {}
    for item in rows:
        if not isinstance(item, dict):
            return None
        region, status = item.get(name_field), item.get(status_field)
        if (
            not _valid_region(region)
            or region in output
            or (status is not None and not isinstance(status, str))
        ):
            return None
        output[region] = {
            "region": region,
            "state": OPT_IN.get(status, "unverified"),
            "opt_in_status": status if status in OPT_IN else None,
        }
    return [output[region] for region in sorted(output)]


def _account_region_pages(session, seed_region):
    client = _client(session, "account", seed_region)
    observed, used = [], set()
    cursor = None
    for _ in range(10):
        params = {"NextToken": cursor} if cursor is not None else {}
        response = client.list_regions(MaxResults=50, **params)
        rows = response.get("Regions")
        if not isinstance(rows, list) or len(rows) > 50:
            return None
        observed.extend(rows)
        cursor = response.get("NextToken")
        if cursor is None:
            return _region_rows(observed, "RegionName", "RegionOptStatus")
        if not isinstance(cursor, str) or not 0 < len(cursor) <= 1000 or cursor in used:
            return None
        used.add(cursor)
    return None


def _inventory(session, seeds):
    ec2_action = "ec2:DescribeRegions"
    observed = []
    for seed in seeds:
        try:
            response = _client(session, "ec2", seed).describe_regions(AllRegions=True)
            rows = _region_rows(response.get("Regions"), "RegionName", "OptInStatus")
            if rows is not None:
                return (
                    rows,
                    ec2_action,
                    [*observed, _observation(ec2_action, "allowed", region=seed)],
                )
            check = _observation(ec2_action, "unverified", code="invalid-response")
        except (BotoCoreError, ClientError) as exc:
            check = _err(ec2_action, exc)
        observed.append({**check, "region": seed})
    account_action = "account:ListRegions"
    try:
        rows = _account_region_pages(session, seeds[0])
        if rows is not None:
            return rows, account_action, [*observed, _observation(account_action, "allowed")]
        observed.append(_observation(account_action, "unverified", code="invalid-response"))
    except (BotoCoreError, ClientError) as exc:
        observed.append(_err(account_action, exc))
    return [], None, observed


def _inventory_result(session, identity, seeds):
    rows, source, checks = _inventory(session, seeds)
    state = "complete" if rows else "unavailable"
    if any(row["state"] == "unverified" for row in rows):
        state = "partial"
    return {
        "schema": SCHEMA,
        "state": state,
        "identity": identity,
        "inventory_source": source,
        "regions": rows,
        "checks": checks,
        "observed_at": datetime.now(UTC).isoformat(),
    }


def discover(profile, expected_account=None, seed_region="us-east-1"):
    """List the selected profile's Region opt-in status without changing AWS resources."""
    session, identity, _, seeds = _identity(profile, expected_account, seed_region)
    return _inventory_result(session, identity, seeds)


def _stack_name(kind, stage):
    if stage is None:
        return None
    if kind.startswith("fleet"):
        return f"opencdr-fleet-manager-{stage}"
    if kind == "forwarding":
        return f"opencdr-{stage}-region-forwarder"
    return f"opencdr-{stage}"


def _stack_read(session, region, kind, stage, call_as, stack_set_name):
    exact_name = _stack_name(kind, stage)
    if kind == "stackset-admin":
        method = "DescribeStackSet" if stack_set_name else "ListStackSets"
    else:
        method = "DescribeStacks" if exact_name else "ListStacks"
    action = f"cloudformation:{method}"
    present = None
    try:
        client = _client(session, "cloudformation", region)
        if method == "DescribeStackSet":
            response = client.describe_stack_set(StackSetName=stack_set_name, CallAs=call_as)
            stack_set = response.get("StackSet")
            if isinstance(stack_set, dict) and stack_set.get("StackSetName") == stack_set_name:
                present = stack_set.get("Status")
        elif method == "ListStackSets":
            client.list_stack_sets(Status="ACTIVE", MaxResults=1, CallAs=call_as)
        elif method == "DescribeStacks":
            rows = client.describe_stacks(StackName=exact_name).get("Stacks")
            if (
                isinstance(rows, list)
                and len(rows) == 1
                and isinstance(rows[0], dict)
                and rows[0].get("StackName") == exact_name
            ):
                present = rows[0].get("StackStatus")
        else:
            client.list_stacks(StackStatusFilter=["CREATE_COMPLETE", "UPDATE_COMPLETE"])
    except (BotoCoreError, ClientError) as exc:
        if isinstance(exc, ClientError):
            error = exc.response.get("Error", {})
            exact_missing = (
                method == "DescribeStacks"
                and error.get("Code") == "ValidationError"
                and error.get("Message") == f"Stack with id {exact_name} does not exist"
            )
            stackset_missing = (
                method == "DescribeStackSet" and error.get("Code") in STACK_SET_NOT_FOUND_CODES
            )
            if exact_missing or stackset_missing:
                return _observation(action, "allowed", resource_state="absent")
        return _err(action, exc)
    if method in {"DescribeStackSet", "DescribeStacks"}:
        if not isinstance(present, str) or not re.fullmatch(r"[A-Z_]{1,64}", present):
            return _observation(action, "unverified", code="stack-identity-unverified")
        return _observation(action, "allowed", resource_state="present", resource_status=present)
    return _observation(action, "allowed")


def _event_read(session, region, account):
    action = "events:DescribeEventBus"
    try:
        bus = _client(session, "events", region).describe_event_bus(Name="default")
    except (BotoCoreError, ClientError) as exc:
        return _err(action, exc)
    if bus.get("Arn") != f"arn:aws:events:{region}:{account}:event-bus/default":
        return _observation(action, "unverified", code="event-bus-identity-mismatch")
    return _observation(action, "allowed")


def _forwarding_rule_reads(session, region, stage):
    name = _stack_name("forwarding", stage)
    for action, method, params in (
        ("events:DescribeRule", "describe_rule", {"Name": name}),
        ("events:ListTargetsByRule", "list_targets_by_rule", {"Rule": name, "Limit": 1}),
    ):
        try:
            getattr(_client(session, "events", region), method)(**params)
        except (BotoCoreError, ClientError) as exc:
            if isinstance(exc, ClientError) and (
                exc.response.get("Error", {}).get("Code") == "ResourceNotFoundException"
            ):
                yield _observation(action, "allowed", resource_state="absent")
            else:
                yield _err(action, exc)
        else:
            yield _observation(action, "allowed", resource_state="present")


def _bucket_read(session, region, account, bucket):
    action = "s3:ListBucket"
    try:
        response = _client(session, "s3", region).head_bucket(
            Bucket=bucket,
            ExpectedBucketOwner=account,
        )
    except (BotoCoreError, ClientError) as exc:
        # HEAD responses are intentionally generic and cannot diagnose policy causation.
        return _err(action, exc, ambiguous_head=True)
    observed = response.get("BucketRegion") or response.get("ResponseMetadata", {}).get(
        "HTTPHeaders",
        {},
    ).get("x-amz-bucket-region")
    if region != observed:
        return _observation(action, "unverified", code="bucket-region-unverified")
    return _observation(action, "allowed")


def _stackset_bucket_read(session, region, account, bucket):
    from .stackset_deploy import verify_bucket

    try:
        verify_bucket(
            _client(session, "s3", region),
            {
                "artifact_bucket": bucket,
                "artifact_bucket_owner": account,
                "region": region,
            },
        )
    except ClientError as exc:
        return _err(STACKSET_BUCKET_ACTIONS.get(exc.operation_name, "artifact-bucket-policy"), exc)
    except (BotoCoreError, FleetManagerError, ValueError, KeyError):
        return _observation(
            "artifact-bucket-policy", "unverified", code="stackset-bucket-policy-unverified"
        )
    return _observation("artifact-bucket-policy", "allowed")


def _policy_principal(session, identity, user_id, seed_region):
    arn = identity["principal_arn"]
    account = identity["account_id"]
    if arn.startswith(f"arn:aws:iam::{account}:user/"):
        return arn, None
    match = ASSUMED.fullmatch(arn)
    if not match or not isinstance(user_id, str) or ":" not in user_id:
        return None, "principal-not-resolved"
    name = match.group(1)
    try:
        role = _client(session, "iam", seed_region).get_role(RoleName=name).get("Role", {})
    except (BotoCoreError, ClientError) as exc:
        return None, _err("iam:GetRole", exc)
    role_arn = role.get("Arn")
    if (
        not isinstance(role_arn, str)
        or not role_arn.startswith(f"arn:aws:iam::{account}:role/")
        or not role_arn.endswith(f"/{name}")
        or role.get("RoleName") != name
        or role.get("RoleId") != user_id.partition(":")[0]
    ):
        return None, "principal-not-resolved"
    return role_arn, None


def _simulate(session, principal, seed_region, region, actions):
    context = {
        "PolicySourceArn": principal,
        "ActionNames": list(actions),
        "ContextEntries": [
            {
                "ContextKeyName": "aws:RequestedRegion",
                "ContextKeyValues": [region],
                "ContextKeyType": "string",
            }
        ],
        "MaxItems": len(actions),
    }
    action = "iam:SimulatePrincipalPolicy"
    try:
        result = _client(session, "iam", seed_region).simulate_principal_policy(**context)
    except (BotoCoreError, ClientError) as exc:
        return {}, _err(action, exc)
    rows = result.get("EvaluationResults")
    if result.get("IsTruncated") or not isinstance(rows, list):
        return {}, _observation(action, "unverified", code="invalid-or-truncated-response")
    decisions = {}
    for row in rows:
        if not isinstance(row, dict):
            return {}, _observation(action, "unverified", code="invalid-response")
        evaluated = row.get("EvalActionName")
        if evaluated not in actions or evaluated in decisions:
            return {}, _observation(action, "unverified", code="invalid-response")
        decision = row.get("EvalDecision")
        if row.get("MissingContextValues"):
            decisions[evaluated] = _observation(evaluated, "unverified", code="missing-context")
        elif decision in {"allowed", "explicitDeny", "implicitDeny"}:
            org_policy = row.get("OrganizationsDecisionDetail") or {}
            details = {"policy": "scp"} if org_policy.get("AllowedByOrganizations") is False else {}
            decisions[evaluated] = _observation(evaluated, "simulated-" + decision, **details)
    return decisions, _observation(action, "allowed")


def _regional_status(opt_in, live, simulated):
    if opt_in["state"] == "disabled" or any(check["state"] == "denied" for check in live):
        return "blocked"
    # The simulation uses no concrete resource ARN. Only a reported SCP decision is a
    # reason to exclude a Region. Resource-scoped IAM results are guidance for review.
    if any(
        check["state"] == "simulated-explicitDeny" and check.get("policy") == "scp"
        for check in simulated
    ):
        return "blocked"
    if opt_in["state"] == "enabled" and live and all(c["state"] == "allowed" for c in live):
        return "available"
    return "unverified"


def _probe_region(session, identity, kind, stage, region, opt_in, bucket, call_as, stack_set_name):
    if opt_in["state"] == "disabled":
        return []
    checks = []
    if kind != "stackset-artifact":
        checks.append(_stack_read(session, region, kind, stage, call_as, stack_set_name))
    if kind in {"core", "member", "forwarding"}:
        checks.append(_event_read(session, region, identity["account_id"]))
    if kind == "forwarding" and stage is not None:
        checks.extend(_forwarding_rule_reads(session, region, stage))
    if bucket is not None:
        account = identity["account_id"]
        checks.append(_bucket_read(session, region, account, bucket))
        if kind in {"stackset-admin", "stackset-artifact"} and checks[-1]["state"] == "allowed":
            checks.append(_stackset_bucket_read(session, region, account, bucket))
    return checks


def check(
    profile,
    account_id,
    regions,
    *,
    kind="core",
    artifact_buckets=None,
    seed_region="us-east-1",
    stage=None,
    simulate=True,
    call_as="self",
    stack_set_name=None,
):
    """Observe each target independently. Available is not a deployment permission guarantee."""
    if (
        kind not in WRITE_ACTIONS
        or not _matches(ACCOUNT, account_id)
        or not isinstance(regions, (list, tuple))
        or not 1 <= len(regions) <= 40
        or not all(_valid_region(region) for region in regions)
        or len(set(regions)) != len(regions)
        or (stage is not None and not _matches(STAGE, stage))
        or call_as not in {"self", "delegated-admin", "SELF", "DELEGATED_ADMIN"}
        or (stack_set_name is not None and not _matches(STACKSET, stack_set_name))
    ):
        raise FleetManagerError("Use an exact AWS account and distinct, supported Regions")
    if artifact_buckets is None:
        artifact_buckets = {}
    if not isinstance(artifact_buckets, dict) or any(
        region not in regions or not _matches(BUCKET, bucket)
        for region, bucket in artifact_buckets.items()
    ):
        raise FleetManagerError("Artifact buckets must be bound to selected Regions")
    if kind == "stackset-artifact" and set(artifact_buckets) != set(regions):
        raise FleetManagerError("Provide the chosen StackSet artifact bucket for each Region")
    session, identity, user_id, seeds = _identity(profile, account_id, seed_region, regions[:2])
    inventory = _inventory_result(session, identity, seeds)
    opt_ins = {row["region"]: row for row in inventory["regions"]}
    actions = WRITE_ACTIONS[kind]
    principal, resolution = (
        _policy_principal(session, identity, user_id, seeds[0])
        if actions and simulate
        else (None, "not-requested")
    )
    observations = []
    for region in regions:
        opt_in = opt_ins.get(region, {"state": "unverified", "opt_in_status": None})
        live = _probe_region(
            session,
            identity,
            kind,
            stage,
            region,
            opt_in,
            artifact_buckets.get(region),
            call_as.upper().replace("-", "_"),
            stack_set_name,
        )
        # In a pending delegated setup a management reader may inspect StackSets,
        # while the future delegate owns artifact writes. Keep the roles distinct.
        regional_actions = (
            actions
            if (kind != "stackset-admin" or region in artifact_buckets)
            else STACKSET_ACTIONS
        )
        if principal and opt_in["state"] != "disabled":
            simulated, diagnostic = _simulate(
                session, principal, seeds[0], region, regional_actions
            )
        else:
            simulated, diagnostic = {}, resolution
        permissions = [
            simulated.get(action, _observation(action, "unverified")) for action in regional_actions
        ]
        denied = {entry["action"] for entry in live if entry["state"] == "denied"}
        denied.update(
            entry["action"]
            for entry in permissions
            if entry["state"] == "simulated-explicitDeny" and entry.get("policy") == "scp"
        )
        observations.append(
            {
                "region": region,
                "opt_in_status": opt_in["opt_in_status"],
                "state": _regional_status(opt_in, live, permissions),
                "checks": live,
                "missing_permissions": sorted(denied),
                "write_permissions": permissions,
                "simulation": diagnostic,
            }
        )
    states = {row["state"] for row in observations}
    return {
        "schema": SCHEMA,
        "identity": identity,
        "kind": kind,
        "discovery": inventory,
        "state": "complete"
        if states == {"available"}
        else "partial"
        if "available" in states
        else "unavailable",
        "regions": observations,
        "write_verification": "advisory-only",
    }

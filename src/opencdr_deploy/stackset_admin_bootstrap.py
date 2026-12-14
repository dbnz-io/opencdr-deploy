"""Review and reconcile the two management-account writes for StackSets delegation."""

from __future__ import annotations

import json
import os
import tempfile
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from . import stackset_deploy as deploy
from .fleet_api import FleetManagerError

PLAN_SCHEMA = "opencdr.stackset-admin-bootstrap-plan/v1"
STATE_SCHEMA = "opencdr.stackset-admin-bootstrap-state/v1"
ACTIVATE = "activate_trusted_access"
REGISTER = "register_delegated_administrator"
TRUST_PRINCIPAL = deploy.STACKSETS_SERVICE_PRINCIPAL
DELEGATE_PRINCIPAL = TRUST_PRINCIPAL
LEGACY_TRUST_PRINCIPAL = "stacksets.cloudformation.amazonaws.com"
PLAN_TTL = timedelta(hours=24)
LIMIT = 5
SCOPE_FIELDS = {
    "management_profile",
    "fleet_profile",
    "organization_id",
    "management_account_id",
    "fleet_account_id",
    "region",
}
DENIED = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "UnauthorizedException"}


class _Blocked(Exception):
    def __init__(self, state, reason):
        self.state = state
        self.reason = reason


def _now():
    return datetime.now(UTC)


def _scope(**scope):
    deploy.require(
        set(scope) == SCOPE_FIELDS
        and all(
            isinstance(scope[field], str)
            and 1 <= len(scope[field]) <= 128
            and scope[field] == scope[field].strip()
            and scope[field].isprintable()
            for field in ("management_profile", "fleet_profile")
        )
        and scope["management_profile"] != scope["fleet_profile"]
        and deploy.matches(r"o-[a-z0-9]{10,32}", scope["organization_id"])
        and deploy.matches(deploy.ACCOUNT, scope["management_account_id"])
        and deploy.matches(deploy.ACCOUNT, scope["fleet_account_id"])
        and scope["management_account_id"] != scope["fleet_account_id"]
        and deploy.matches(deploy.REGION, scope["region"])
        and len(scope["region"]) <= 32,
        "Use distinct named management and delegated profiles, exact accounts, Org ID and Region",
    )
    deploy.partition(scope["region"])
    return scope


def _client(session, scope, service):
    return session.client(service, region_name=scope["region"], config=deploy.CONFIG)


def _identity(session, scope, account):
    identity = _client(session, scope, "sts").get_caller_identity()
    arn = identity.get("Arn", "")
    user = identity.get("UserId")
    parts = arn.split(":", 5)
    if (
        identity.get("Account") != account
        or len(parts) != 6
        or parts[:2] != ["arn", deploy.partition(scope["region"])]
        or parts[2] not in ("sts", "iam")
        or parts[3] != ""
        or parts[4] != account
        or not parts[5]
        or not isinstance(user, str)
        or not user
    ):
        raise _Blocked("stale", "aws_identity_mismatch")
    if parts[5].startswith("assumed-role/"):
        role = parts[5].split("/")
        if len(role) != 3 or not all(role) or ":" not in user or not user.split(":", 1)[0]:
            raise _Blocked("unknown", "invalid_role_identity")
        return {"arn": arn.rsplit("/", 1)[0], "id": user.split(":", 1)[0]}
    return {"arn": arn, "id": user}


def _step(scope, key):
    if key == ACTIVATE:
        return {
            "id": ACTIVATE,
            "api": "cloudformation:ActivateOrganizationsAccess",
            "parameters": {},
            "service_principal": TRUST_PRINCIPAL,
            "required_management_permissions": [
                "cloudformation:ActivateOrganizationsAccess",
                "organizations:EnableAWSServiceAccess",
                "iam:GetRole",
                "iam:CreateServiceLinkedRole",
            ],
            "effect": (
                "Enable StackSets trusted access for the entire AWS Organization and let AWS "
                "manage the corresponding service-linked roles."
            ),
        }
    return {
        "id": REGISTER,
        "api": "organizations:RegisterDelegatedAdministrator",
        "parameters": {
            "AccountId": scope["fleet_account_id"],
            "ServicePrincipal": DELEGATE_PRINCIPAL,
        },
        "required_management_permissions": ["organizations:RegisterDelegatedAdministrator"],
        "effect": (
            "Designate the selected account as a StackSets delegated administrator across the "
            "AWS Organization. AWS does not restrict this delegation to specific OUs."
        ),
    }


def _steps(scope, baseline):
    return [
        _step(scope, key)
        for key, already in ((ACTIVATE, "enabled"), (REGISTER, "registered"))
        if baseline["trust" if key == ACTIVATE else "delegate"] != already
    ]


def _access_error(error):
    return isinstance(error, ClientError) and deploy.error_code(error) in DENIED


class _Aws:
    def __init__(self, scope, management_session, fleet_session):
        self.scope = scope
        self.management = management_session or boto3.Session(
            profile_name=scope["management_profile"], region_name=scope["region"]
        )
        self.fleet = fleet_session or boto3.Session(
            profile_name=scope["fleet_profile"], region_name=scope["region"]
        )
        self.cfn = _client(self.management, scope, "cloudformation")
        self.org = _client(self.management, scope, "organizations")

    def observe(self, pinned=None):
        scope = self.scope
        management, fleet = scope["management_account_id"], scope["fleet_account_id"]
        identities = {
            "management": _identity(self.management, scope, management),
            "fleet": _identity(self.fleet, scope, fleet),
        }
        if pinned is not None and identities != pinned:
            raise _Blocked("stale", "reviewed_principal_changed")
        org = self.org.describe_organization()["Organization"]
        if (
            org.get("Id") != scope["organization_id"]
            or (org.get("ManagementAccountId") or org.get("MasterAccountId")) != management
            or org.get("MasterAccountId", management) != management
            or org.get("FeatureSet") != "ALL"
        ):
            raise _Blocked("stale", "organization_identity_or_features_changed")
        member_arn = (
            f"arn:{deploy.partition(scope['region'])}:organizations::{management}:"
            f"account/{scope['organization_id']}/{fleet}"
        )
        account = self.org.describe_account(AccountId=fleet)["Account"]
        if (
            account.get("Id") != fleet
            or account.get("Arn") != member_arn
            or account.get("State", account.get("Status")) != "ACTIVE"
        ):
            raise _Blocked("stale", "selected_account_not_verified_active")
        status = self.cfn.describe_organizations_access(CallAs="SELF").get("Status")
        trust = deploy.pages(
            self.org.list_aws_service_access_for_organization, "EnabledServicePrincipals"
        )
        count = sum(row.get("ServicePrincipal") == TRUST_PRINCIPAL for row in trust)
        if count > 1 or status not in ("ENABLED", "DISABLED", "DISABLED_PERMANENTLY"):
            raise _Blocked("unknown", "invalid_trusted_access_readback")
        if status == "DISABLED_PERMANENTLY":
            raise _Blocked("denied", "stacksets_trusted_access_permanently_disabled")
        trust_state = status.lower() if bool(count) == (status == "ENABLED") else "pending"
        rows = deploy.pages(
            self.org.list_delegated_administrators,
            "DelegatedAdministrators",
            ServicePrincipal=DELEGATE_PRINCIPAL,
        )
        accounts = [row.get("Id") for row in rows]
        if not all(deploy.matches(deploy.ACCOUNT, account_id) for account_id in accounts) or len(
            set(accounts)
        ) != len(accounts):
            raise _Blocked("unknown", "invalid_delegation_readback")
        selected = next((row for row in rows if row["Id"] == fleet), None)
        if selected is not None and (
            selected.get("Arn") != member_arn
            or selected.get("State", selected.get("Status")) != "ACTIVE"
        ):
            raise _Blocked("unknown", "selected_delegation_unverified")
        delegate_state = "registered" if selected else "missing"
        profile_state = "not_verified"
        if trust_state == "enabled" and selected:
            profile_state = self.delegated_read()
        return identities, {
            "trust": trust_state,
            "delegate": delegate_state,
            "delegated_profile": profile_state,
            "delegate_count": len(rows),
        }

    def delegated_read(self):
        try:
            cfn = _client(self.fleet, self.scope, "cloudformation")
            status = cfn.describe_organizations_access(CallAs="DELEGATED_ADMIN").get("Status")
            if status == "DISABLED":
                return "pending"
            if status != "ENABLED":
                return "unknown"
            result = cfn.list_stack_sets(CallAs="DELEGATED_ADMIN", Status="ACTIVE", MaxResults=1)
            if not isinstance(result.get("Summaries", []), list):
                return "unknown"
            return "verified"
        except ClientError as error:
            if _access_error(error):
                return "denied"
            code = deploy.error_code(error)
            message = error.response.get("Error", {}).get("Message", "")
            if code in ("InvalidOperation", "InvalidOperationException") or (
                code == "ValidationError"
                and isinstance(message, str)
                and message.strip().rstrip(".").lower()
                == "account used is not a delegated administrator"
            ):
                # Organizations already confirmed this account's exact registration.
                return "pending"
            return "unknown"
        except BotoCoreError:
            return "unknown"

    def apply(self, step):
        key = step["id"]
        try:
            if key == ACTIVATE:
                self.cfn.activate_organizations_access()
            else:
                self.org.register_delegated_administrator(**step["parameters"])
            return "accepted"
        except (BotoCoreError, ClientError) as error:
            return "denied" if _access_error(error) else "unknown"


def _status(scope, snapshot, steps, attempts=(), pin=None, blocked=None):
    state, blockers = "prepared", []
    trust, delegate, profile = (
        snapshot.get(key, "unknown") for key in ("trust", "delegate", "delegated_profile")
    )
    if blocked is not None:
        state, reason = blocked.state, blocked.reason
        blockers.append(reason)
    elif trust == "enabled" and delegate == "registered":
        state = {"verified": "ready", "denied": "denied", "pending": "pending"}.get(
            profile, "unknown"
        )
        if state != "ready":
            blockers.append("delegated_profile_" + profile)
    elif trust == "pending":
        activation = next((attempt for attempt in attempts if attempt["step"] == ACTIVATE), None)
        if activation is None:
            state, blockers = "pending", ["trusted_access_readback_mismatch"]
        elif activation["receipt"] == "accepted":
            state, blockers = "pending", ["trusted_access_propagating"]
        else:
            state = "denied" if activation["receipt"] == "denied" else "unknown"
            blockers.append(ACTIVATE + "_outcome_unconfirmed")
    elif delegate == "missing" and snapshot["delegate_count"] >= LIMIT:
        state, blockers = "denied", ["delegated_administrator_limit_reached"]
    else:
        for attempt in attempts:
            matched = (
                trust == "enabled" if attempt["step"] == ACTIVATE else delegate == "registered"
            )
            if not matched:
                state = {"accepted": "pending", "denied": "denied"}.get(
                    attempt["receipt"], "unknown"
                )
                blockers.append(attempt["step"] + "_outcome_unconfirmed")
                break
    return {
        "schema": STATE_SCHEMA,
        "state": state,
        "scope": scope,
        "trust": trust,
        "delegate": delegate,
        "delegated_profile": profile,
        "steps": steps,
        "attempts": list(attempts),
        "blockers": blockers,
        "observed_at": _now().isoformat(),
        **({"plan_sha256": pin} if pin is not None else {}),
    }


def _error_status(error):
    if isinstance(error, _Blocked):
        return error
    if _access_error(error):
        return _Blocked("denied", "management_or_fleet_read_denied")
    return _Blocked("unknown", "aws_bootstrap_observation_unavailable")


READ_ERRORS = (
    _Blocked,
    BotoCoreError,
    ClientError,
    KeyError,
    ValueError,
    TypeError,
    AttributeError,
)


def _inspect(scope, management_session, fleet_session):
    try:
        identities, snapshot = _Aws(scope, management_session, fleet_session).observe()
    except READ_ERRORS as error:
        return {}, {}, _status(scope, {}, [], blocked=_error_status(error))
    steps = _steps(scope, snapshot) if snapshot["trust"] != "pending" else []
    return identities, snapshot, _status(scope, snapshot, steps)


def inspect_stackset_admin(
    *,
    management_profile,
    fleet_profile,
    organization_id,
    management_account_id,
    fleet_account_id,
    region,
    management_session=None,
    fleet_session=None,
):
    """Discover the exact missing setup using AWS reads only."""
    scope = _scope(
        management_profile=management_profile,
        fleet_profile=fleet_profile,
        organization_id=organization_id,
        management_account_id=management_account_id,
        fleet_account_id=fleet_account_id,
        region=region,
    )
    return _inspect(scope, management_session, fleet_session)[2]


def _local_path(value):
    path = Path(value).expanduser()
    deploy.require(
        not path.is_symlink() and path.parent.is_dir(), "Use a regular local review path"
    )
    return path.resolve()


def _publish(path, value):
    """Create a complete 0600 file without replacing a previous local claim."""
    raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    with tempfile.NamedTemporaryFile(
        dir=path.parent, prefix=".stackset-admin-", delete=False
    ) as file:
        temporary = Path(file.name)
        try:
            file.write(raw)
            file.flush()
            os.fsync(file.fileno())
            os.link(temporary, path)
            folder = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(folder)
            finally:
                os.close(folder)
        finally:
            temporary.unlink(missing_ok=True)
    return deploy.sha256(raw)


def plan_stackset_admin(
    *,
    management_profile,
    fleet_profile,
    organization_id,
    management_account_id,
    fleet_account_id,
    region,
    output,
    management_session=None,
    fleet_session=None,
):
    """Save the exact AWS observations and missing writes for independent approval."""
    scope = _scope(
        management_profile=management_profile,
        fleet_profile=fleet_profile,
        organization_id=organization_id,
        management_account_id=management_account_id,
        fleet_account_id=fleet_account_id,
        region=region,
    )
    output = _local_path(output)
    deploy.require(not output.exists(), "Preserve the existing bootstrap review file")
    identities, snapshot, result = _inspect(scope, management_session, fleet_session)
    if result["state"] not in ("prepared", "ready"):
        return result
    created = _now()
    value = {
        "schema": PLAN_SCHEMA,
        "plan_id": uuid.uuid4().hex,
        "created_at": created.isoformat(),
        "expires_at": (created + PLAN_TTL).isoformat(),
        "path": str(output),
        "scope": scope,
        "identities": identities,
        "baseline": {name: snapshot[name] for name in ("trust", "delegate")},
        "steps": result["steps"],
    }
    try:
        pin = _publish(output, value)
    except OSError:
        raise FleetManagerError("Could not save the private bootstrap review file") from None
    return {**result, "plan_sha256": pin, "plan_id": value["plan_id"], "plan": str(output)}


def _read_file(path, pin=None):
    deploy.require(path.is_file() and not path.is_symlink(), "Use the original regular review file")
    try:
        with path.open("rb") as stream:
            raw = stream.read(64_001)
        deploy.require(
            len(raw) <= 64_000 and (pin is None or deploy.sha256(raw) == pin),
            "Bootstrap file or reviewed digest does not match",
        )
        return json.loads(raw, object_pairs_hook=deploy.unique_fields)
    except (OSError, ValueError, RecursionError):
        raise FleetManagerError("Could not read the private bootstrap review file") from None


def _load(plan, pin, management_profile, fleet_profile):
    path = _local_path(plan)
    deploy.require(deploy.matches(deploy.HASH, pin), "Use the approved bootstrap file SHA-256")
    value = _read_file(path, pin)
    deploy.require(
        isinstance(value, dict)
        and set(value)
        == {
            "schema",
            "plan_id",
            "path",
            "scope",
            "identities",
            "baseline",
            "steps",
            "created_at",
            "expires_at",
        }
        and value["schema"] == PLAN_SCHEMA
        and deploy.matches(r"[0-9a-f]{32}", value["plan_id"])
        and value["path"] == str(path)
        and isinstance(value["scope"], dict)
        and isinstance(value["identities"], dict)
        and set(value["identities"]) == {"management", "fleet"}
        and isinstance(value["baseline"], dict)
        and set(value["baseline"]) == {"trust", "delegate"}
        and value["baseline"]["trust"] in ("enabled", "disabled")
        and value["baseline"]["delegate"] in ("registered", "missing"),
        "Invalid bootstrap review or local custody path",
    )
    scope = _scope(**value["scope"])
    expected_steps = _steps(scope, value["baseline"])
    legacy_steps = [
        {**step, "service_principal": LEGACY_TRUST_PRINCIPAL} if step["id"] == ACTIVATE else step
        for step in expected_steps
    ]
    deploy.require(
        (management_profile, fleet_profile) == (scope["management_profile"], scope["fleet_profile"])
        and value["steps"] in (expected_steps, legacy_steps),
        "Reviewed bootstrap operations or profiles changed",
    )
    try:
        created = datetime.fromisoformat(value["created_at"])
        expires = datetime.fromisoformat(value["expires_at"])
        deploy.require(
            created.utcoffset() == timedelta()
            and expires - created == PLAN_TTL
            and created <= _now(),
            "Invalid bootstrap review lifetime",
        )
    except (TypeError, ValueError):
        raise FleetManagerError("Invalid bootstrap review lifetime") from None
    return path, value, expires, value["steps"] != expected_steps


def _journal_paths(path, key):
    return path.with_name(path.name + f".{key}.attempt"), path.with_name(
        path.name + f".{key}.receipt"
    )


def _attempts(path, value, pin):
    attempts = []
    for step in value["steps"]:
        key = step["id"]
        claim, receipt = _journal_paths(path, key)
        if not claim.exists() and not claim.is_symlink():
            deploy.require(
                not receipt.exists() and not receipt.is_symlink(), "Bootstrap journal is incomplete"
            )
            continue
        reference = f"{value['plan_id']}-{key}"
        reference_data = {"plan_sha256": pin, "step": key, "reference": reference}
        deploy.require(
            _read_file(claim) == reference_data, "Bootstrap attempt belongs to another review"
        )
        status = "unknown"
        if receipt.exists() or receipt.is_symlink():
            result = _read_file(receipt)
            deploy.require(
                isinstance(result, dict)
                and set(result) == {"reference", "status"}
                and result["reference"] == reference
                and result["status"] in ("accepted", "denied", "unknown"),
                "Bootstrap receipt cannot be associated with its attempt",
            )
            status = result["status"]
        attempts.append({"step": key, "reference": reference, "receipt": status})
    return attempts


def _changed_baseline(review, snapshot, attempts):
    dispatched = {attempt["step"] for attempt in attempts}
    for field, key, desired in (
        ("trust", ACTIVATE, "enabled"),
        ("delegate", REGISTER, "registered"),
    ):
        if review["baseline"][field] != snapshot[field] and not (
            key in dispatched and snapshot[field] in (desired, "pending")
        ):
            return True
    return False


def _run(plan, pin, management_profile, fleet_profile, management_session, fleet_session, *, apply):
    path, value, expires, legacy_review = _load(plan, pin, management_profile, fleet_profile)
    scope, steps = value["scope"], value["steps"]
    try:
        aws = _Aws(scope, management_session, fleet_session)
    except READ_ERRORS as error:
        return _status(scope, {}, steps, _attempts(path, value, pin), pin, _error_status(error))
    while True:
        attempts = _attempts(path, value, pin)
        try:
            _, snapshot = aws.observe(value["identities"])
        except READ_ERRORS as error:
            blocked = _error_status(error)
            if attempts and blocked.state == "denied":
                blocked = _Blocked("unknown", "attempt_readback_denied")
            return _status(scope, {}, steps, attempts, pin, blocked)
        status = _status(scope, snapshot, steps, attempts, pin)
        if _changed_baseline(value, snapshot, attempts):
            return _status(
                scope,
                snapshot,
                steps,
                attempts,
                pin,
                _Blocked("stale", "reviewed_aws_state_changed"),
            )
        if status["state"] != "prepared":
            return status
        if legacy_review:
            # Keep the original attempt readable, but require a current review for any new write.
            return _status(
                scope,
                snapshot,
                steps,
                attempts,
                pin,
                _Blocked("stale", "reviewed_trusted_access_principal_changed"),
            )
        if _now() >= expires:
            return _status(
                scope, snapshot, steps, attempts, pin, _Blocked("stale", "review_expired")
            )
        if not apply:
            return status
        key = ACTIVATE if snapshot["trust"] == "disabled" else REGISTER
        step = next((step for step in steps if step["id"] == key), None)
        if step is None:
            return _status(
                scope,
                snapshot,
                steps,
                attempts,
                pin,
                _Blocked("stale", "operation_was_not_reviewed"),
            )
        claim, receipt = _journal_paths(path, key)
        ref = f"{value['plan_id']}-{key}"
        try:
            _publish(claim, {"plan_sha256": pin, "step": key, "reference": ref})
        except FileExistsError:
            return _status(
                scope,
                snapshot,
                steps,
                _attempts(path, value, pin),
                pin,
                _Blocked("unknown", "attempt_already_claimed"),
            )
        except OSError:
            return _status(
                scope,
                snapshot,
                steps,
                _attempts(path, value, pin),
                pin,
                _Blocked("unknown", "attempt_custody_unavailable"),
            )
        write_result = aws.apply(step)
        try:
            _publish(receipt, {"reference": ref, "status": write_result})
        except OSError:
            # The already-persisted claim still fences a replay after an acknowledgement is lost.
            return _status(
                scope,
                snapshot,
                steps,
                _attempts(path, value, pin),
                pin,
                _Blocked("unknown", "attempt_receipt_unavailable"),
            )


def apply_stackset_admin(
    *,
    plan,
    plan_sha256,
    management_profile,
    fleet_profile,
    management_session=None,
    fleet_session=None,
):
    """Execute only the missing reviewed writes and verify each before advancing."""
    return _run(
        plan,
        plan_sha256,
        management_profile,
        fleet_profile,
        management_session,
        fleet_session,
        apply=True,
    )


def observe_stackset_admin(
    *,
    plan,
    plan_sha256,
    management_profile,
    fleet_profile,
    management_session=None,
    fleet_session=None,
):
    """Reconcile the original plan and any recorded attempts without any AWS write."""
    return _run(
        plan,
        plan_sha256,
        management_profile,
        fleet_profile,
        management_session,
        fleet_session,
        apply=False,
    )

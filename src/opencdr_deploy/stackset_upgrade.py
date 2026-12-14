"""Review, pause and drain every guarded member before one StackSet update."""

import base64
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from email.utils import parsedate_to_datetime

from botocore.exceptions import BotoCoreError, ClientError

from . import detection_activation as activation
from . import stackset_deploy as deploy
from .artifacts import sha256
from .fleet_api import FleetManagerError
from .sso_access import open_session
from .stackset_activation import (
    STACK_ID,
    MemberRuntime,
    caller_identity,
    require,
    verify_member_recovery,
)

BARRIER_SCHEMA = "opencdr.stackset-member-barrier/v1"


def operation_barrier(plan):
    return "stackset-upgrade#" + plan["plan_id"]


def principal(identity):
    identifier = identity.get("UserId", "")
    result = identifier.split(":", 1)[0] if isinstance(identifier, str) else ""
    require(deploy.matches(r"[A-Za-z0-9]{2,128}", result), "AWS caller has no stable principal ID")
    return result


def parse_profiles(values):
    profiles = {}
    for value in values:
        account, _, profile = value.partition("=")
        require(
            deploy.matches(deploy.ACCOUNT, account)
            and deploy.matches(r"[A-Za-z0-9_.@+-]{1,128}", profile)
            and account not in profiles,
            "Use exactly one --member-profile ACCOUNT=PROFILE per member",
        )
        profiles[account] = profile
    return profiles


def validate_barrier(plan):
    scope = plan["scope"]
    barrier = plan["member_barrier"]
    require(
        plan["operation"] == "update"
        and isinstance(barrier, dict)
        and set(barrier) == {"schema", "administrator", "members"}
        and barrier["schema"] == BARRIER_SCHEMA
        and deploy.matches(r"[A-Za-z0-9]{2,128}", barrier["administrator"])
        and isinstance(barrier["members"], dict)
        and set(barrier["members"]) == set(scope["target_account_id"]),
        "The guarded upgrade must pin every exact reviewed scope member",
    )
    for account, member in barrier["members"].items():
        expected_prefix = (
            f"arn:{deploy.partition(scope['region'])}:cloudformation:"
            f"{scope['region']}:{account}:stack/"
        )
        require(
            isinstance(member, dict)
            and set(member)
            == {
                "stack_id",
                "principal",
                "snapshot_sha256",
                "feed",
                "source",
                "epoch",
                "activation_sha256",
                "revision",
            }
            and isinstance(member["stack_id"], str)
            and member["stack_id"].startswith(expected_prefix + "StackSet-")
            and deploy.matches(r"[A-Za-z0-9]{2,128}", member["principal"])
            and deploy.matches(deploy.HASH, member["snapshot_sha256"])
            and (
                member["activation_sha256"] is None
                or deploy.matches(deploy.HASH, member["activation_sha256"])
            )
            and all(
                isinstance(member[key], str) and 0 < len(member[key]) <= 128
                for key in ("feed", "source", "epoch")
            )
            and type(member["revision"]) is int
            and member["revision"] >= 0,
            "Invalid reviewed physical member pause snapshot",
        )
    return barrier


@dataclass(frozen=True)
class UpgradeMemberRuntime(MemberRuntime):
    admin_session: object
    scope: dict
    pending_deployment: str

    allow_updated = True

    def verify_unlocked(self):
        verify_member_recovery(self.admin_session, self.scope, self.stack_id)


def _members(plan, admin_profile, admin_session, current, profiles, *, reviewing=False):
    scope = plan["scope"]
    require(
        isinstance(profiles, dict)
        and set(profiles) == set(scope["target_account_id"])
        and admin_profile not in profiles.values()
        and len(profiles) == len(set(profiles.values())),
        "Use one distinct explicit member profile per target, separate from administration",
    )
    admin = caller_identity(admin_session, scope["account_id"], scope["region"])
    admin_id = principal(admin)
    barrier = None if reviewing else validate_barrier(plan)
    require(
        barrier is None or barrier["administrator"] == admin_id,
        "The AWS StackSet administrator principal changed after review",
    )
    template, parameters, tags = deploy.current_definition(current)
    old_runtimes = {
        row["Environment"]["Variables"].get("DETECTION_RUNTIME_ID")
        for row in activation.runtime_functions(template).values()
    }
    old_runtime = next(iter(old_runtimes)) if len(old_runtimes) == 1 else None
    require(
        deploy.matches(deploy.HASH, old_runtime)
        and old_runtime != plan["artifact"]["runtime_sha256"],
        "The existing guarded StackSet needs a distinct, pinned runtime to upgrade",
    )
    cfn = admin_session.client("cloudformation", config=deploy.CONFIG)
    members = {}
    for account, profile in sorted(profiles.items()):
        detail = cfn.describe_stack_instance(
            **deploy.client_request(scope, current["StackSetARN"]),
            StackInstanceAccount=account,
            StackInstanceRegion=scope["region"],
        )["StackInstance"]
        stack_id = detail.get("StackId")
        require(
            isinstance(stack_id, str)
            and stack_id.split("/")[0]
            == (
                f"arn:{deploy.partition(scope['region'])}:cloudformation:"
                f"{scope['region']}:{account}:stack"
            )
            and deploy.matches(STACK_ID, stack_id.partition("/")[2])
            and detail.get("Account") == account
            and detail.get("Region") == scope["region"]
            and detail.get("StackSetId") == current["StackSetId"]
            and detail.get("OrganizationalUnitId") == plan["organizational_parents"][account]
            and detail.get("LastOperationId") == tags["opencdr:last-plan"]
            and detail.get("Status") == "CURRENT"
            and detail.get("StackInstanceStatus", {}).get("DetailedStatus") == "SUCCEEDED"
            and detail.get("ParameterOverrides", []) == [],
            "Member instance no longer matches the prior exact StackSet deployment",
        )
        session = open_session(profile_name=profile, region_name=scope["region"])
        actor = caller_identity(session, account, scope["region"])
        actor_id = principal(actor)
        require(
            account != scope["account_id"] or actor_id != admin_id,
            "StackSet administration and same-account member writes need separate principals",
        )
        expected = barrier["members"][account] if barrier else None
        require(
            expected is None
            or (stack_id, actor_id) == (expected["stack_id"], expected["principal"]),
            "Member physical stack or scoped AWS principal changed after review",
        )
        context = UpgradeMemberRuntime(
            stack_id=stack_id,
            account_id=account,
            region=scope["region"],
            session=session,
            actor=actor["Arn"],
            template=template,
            artifact={
                "parameters": parameters,
                "template_sha256": tags["opencdr:template-sha256"],
                "runtime_sha256": old_runtime,
            },
            admin_session=admin_session,
            scope=scope,
            pending_deployment=operation_barrier(plan),
        )
        snapshot, head = activation.observe(session, stack_id, "pause", stackset=context)
        members[account] = (context, actor_id, snapshot, head)
    return admin_id, members


def _paused_facts(context, actor_id, snapshot, head):
    revision = head.get("activation_revision", 0)
    active = head.get("activation")
    require(
        not active
        or (
            isinstance(active, dict)
            and active.get("runtime_sha256") == snapshot["runtime_sha256"]
            and active.get("epoch") == snapshot["epoch"]
            and active.get("table_id") == snapshot["tables"]["DetectionFeedTable"]["id"]
        ),
        "Member has an unverified activation generation",
    )
    return {
        "stack_id": context.stack_id,
        "principal": actor_id,
        "snapshot_sha256": activation.digest(snapshot | {"deployment_pending": None}),
        "feed": snapshot["tables"]["DetectionFeedTable"]["id"],
        "source": snapshot["tables"]["SignalsTableV2"]["id"],
        "epoch": snapshot["epoch"],
        "activation_sha256": activation.digest(active) if active else None,
        "revision": int(revision),
    }


def prepare_barrier(plan, admin_profile, admin_session, current, profiles):
    try:
        admin, members = _members(
            plan, admin_profile, admin_session, current, profiles, reviewing=True
        )
        result = {}
        for account, member in members.items():
            require(
                "deployment_pending" not in member[-1],
                "A prior member upgrade owns the deployment barrier; inspect its original plan",
            )
            result[account] = _paused_facts(*member)
        barrier = {"schema": BARRIER_SCHEMA, "administrator": admin, "members": result}
        validate_barrier(plan | {"member_barrier": barrier})
        return barrier
    except (BotoCoreError, ClientError, KeyError, TypeError, ValueError):
        raise FleetManagerError("Could not verify the exact member upgrade snapshot") from None


def _audit_fields(plan, plan_sha256, expected):
    return {
        "pk": operation_barrier(plan),
        "sequence": 0,
        "plan_sha256": plan_sha256,
        "stack_id": expected["stack_id"],
        "epoch": expected["epoch"],
        "table_id": expected["feed"],
        "snapshot_sha256": expected["snapshot_sha256"],
        "activation_revision": expected["revision"] + 1,
    }


@dataclass(frozen=True)
class PauseClaim:
    observed_at: int | None
    aws_now: int


def read_claim(context, snapshot, plan, plan_sha256, expected):
    fields = _audit_fields(plan, plan_sha256, expected)
    response = context.client("dynamodb").get_item(
        TableName=snapshot["tables"]["DetectionFeedTable"]["name"],
        Key=activation.encode({"pk": fields["pk"], "sequence": 0}),
        ConsistentRead=True,
    )
    record = activation.decode(response.get("Item", {}))
    require(
        all(record.get(key) == value for key, value in fields.items())
        and isinstance(record.get("paused_at"), str),
        "The original member pause claim could not be verified",
    )
    headers = response.get("ResponseMetadata", {}).get("HTTPHeaders", {})
    try:
        response_at = int(activation.timestamp(parsedate_to_datetime(headers["date"])))
    except (KeyError, TypeError, ValueError):
        raise FleetManagerError("AWS did not confirm the member's drain clock") from None
    value = record.get("drain_observed_at")
    require(
        value is None
        or (
            isinstance(value, Decimal)
            and value.is_finite()
            and int(value) == value
            and 0 < value <= response_at
        ),
        "AWS reported an invalid prior pause observation",
    )
    return PauseClaim(None if value is None else int(value), response_at)


def _attest_pause(plan, pin, member, expected, when):
    """Start the drain after a consistent AWS read of the completed member transaction."""
    context, _, snapshot, _ = member
    fields = _audit_fields(plan, pin, expected)
    try:
        context.client("dynamodb").update_item(
            TableName=snapshot["tables"]["DetectionFeedTable"]["name"],
            Key=activation.encode({"pk": fields["pk"], "sequence": 0}),
            UpdateExpression="SET drain_observed_at = :observed",
            ConditionExpression=(
                "plan_sha256 = :plan AND stack_id = :stack AND activation_revision = :revision "
                "AND attribute_not_exists(drain_observed_at)"
            ),
            ExpressionAttributeValues=activation.encode(
                {
                    ":plan": pin,
                    ":stack": fields["stack_id"],
                    ":revision": fields["activation_revision"],
                    ":observed": when.aws_now,
                }
            ),
        )
    except ClientError as exc:
        if deploy.error_code(exc) != "ConditionalCheckFailedException":
            raise
        # Read back the exact winner below. A collision never grants authority.


def _member_phase(plan, pin, member, expected):
    context, _, snapshot, head = member
    facts = _paused_facts(*member)
    if head.get("deployment_pending") == operation_barrier(plan):
        require(
            facts == expected | {"activation_sha256": None, "revision": expected["revision"] + 1}
            and "activation" not in head,
            "A paused member changed after the original guarded claim",
        )
        return read_claim(context, snapshot, plan, pin, expected)
    require(
        "deployment_pending" not in head and facts == expected,
        "A member changed after review; no StackSet update was sent",
    )
    return None


def _claim_member(plan, pin, member, expected):
    context, _, snapshot, head = member
    table = snapshot["tables"]["DetectionFeedTable"]["name"]
    names = {
        ":epoch": expected["epoch"],
        ":table": expected["feed"],
        ":new": expected["revision"] + 1,
        ":pending": operation_barrier(plan),
    }
    condition = "epoch = :epoch AND table_id = :table AND attribute_not_exists(deployment_pending)"
    if "activation_revision" in head:
        condition += " AND activation_revision = :old"
        names[":old"] = expected["revision"]
    else:
        condition += " AND attribute_not_exists(activation_revision)"
    if "activation" in head:
        condition += " AND activation = :active"
        names[":active"] = head["activation"]
    else:
        condition += " AND attribute_not_exists(activation)"
    claim = _audit_fields(plan, pin, expected) | {
        "paused_at": datetime.now(UTC).isoformat(),
        "paused_by": context.actor,
    }
    context.recheck_member()
    context.client("dynamodb").transact_write_items(
        TransactItems=[
            {
                "Update": {
                    "TableName": table,
                    "Key": activation.HEAD,
                    "UpdateExpression": (
                        "SET activation_revision = :new, deployment_pending = :pending "
                        "REMOVE activation"
                    ),
                    "ConditionExpression": condition,
                    "ExpressionAttributeValues": activation.encode(names),
                }
            },
            {
                "Put": {
                    "TableName": table,
                    "Item": activation.encode(claim),
                    "ConditionExpression": "attribute_not_exists(pk)",
                }
            },
        ]
    )


def _phases(plan, pin, admin_profile, admin_session, current, profiles, *, claim):
    barrier = validate_barrier(plan)["members"]
    _, members = _members(plan, admin_profile, admin_session, current, profiles)
    # Validate all members before attempting the first member write.
    observed = {
        account: _member_phase(plan, pin, data, barrier[account])
        for account, data in members.items()
    }
    if claim:
        for account, when in observed.items():
            if when is None:
                _claim_member(plan, pin, members[account], barrier[account])
        if any(when is None for when in observed.values()):
            # Verify every pause before recording each provider's observed drain start.
            _, members = _members(plan, admin_profile, admin_session, current, profiles)
            observed = {
                account: _member_phase(plan, pin, data, barrier[account])
                for account, data in members.items()
            }
    require(
        all(when is not None for when in observed.values()),
        "Every reviewed member must have an exact original pause claim",
    )
    if claim and any(when.observed_at is None for when in observed.values()):
        for account, when in observed.items():
            if when.observed_at is None:
                _attest_pause(plan, pin, members[account], barrier[account], when)
        return _phases(plan, pin, admin_profile, admin_session, current, profiles, claim=False)
    require(
        all(when.observed_at is not None for when in observed.values()),
        "Every paused member needs an AWS observation before the drain",
    )
    return (
        min(when.aws_now for when in observed.values()),
        max(when.observed_at for when in observed.values()) + activation.DRAIN_SECONDS + 1,
    )


def pause_barrier(plan, pin, admin_profile, admin_session, current, profiles):
    provider_time, drained_at = _phases(
        plan, pin, admin_profile, admin_session, current, profiles, claim=True
    )
    if provider_time < drained_at:
        return {
            "stack_set_arn": current["StackSetARN"],
            "operation_id": plan["plan_id"],
            "state": "paused-waiting-drain",
            "paused_members": len(plan["scope"]["target_account_id"]),
            "resume_not_before": datetime.fromtimestamp(drained_at, UTC).isoformat(),
        }
    return None


def verify_paused(plan, pin, admin_profile, admin_session, current, profiles):
    provider_time, drained_at = _phases(
        plan, pin, admin_profile, admin_session, current, profiles, claim=False
    )
    require(
        provider_time >= drained_at,
        "The reviewed Core members have not completed the deployment drain",
    )


def claim_submission(s3, plan, pin):
    """Allow only one CloudFormation dispatch after an original durable local pause."""
    body = (pin + "\n").encode()
    key = _submission_key(plan)
    try:
        result = s3.put_object(
            **deploy.bucket_request(plan["scope"]),
            Key=key,
            Body=body,
            IfNoneMatch="*",
            ChecksumSHA256=base64.b64encode(bytes.fromhex(sha256(body))).decode(),
            Metadata={"sha256": sha256(body)},
            ServerSideEncryption="AES256",
        )
    except ClientError as exc:
        if deploy.error_code(exc) in {
            "PreconditionFailed",
            "412",
            "ConditionalRequestConflict",
            "409",
        }:
            raise FleetManagerError(
                "The original StackSet dispatch is already claimed; observe it without resending"
            ) from None
        raise
    require(
        result.get("VersionId") not in (None, "", "null"),
        "The original dispatch claim lacks immutable version evidence; inspect without resending",
    )


def _submission_key(plan):
    return deploy.PREFIX + "upgrade-dispatch/" + plan["plan_id"]


def verify_submission(s3, plan, pin):
    response = s3.get_object(
        **deploy.bucket_request(plan["scope"]),
        Key=_submission_key(plan),
    )
    with closing(response["Body"]) as body:
        raw = body.read(66)
    require(
        raw == (pin + "\n").encode() and response.get("VersionId") not in (None, "", "null"),
        "The completed AWS operation lacks the original immutable dispatch receipt",
    )


def backfill(args):
    """Operate the original completed update's guarded native backfill for one member."""
    from .core_api import CoreAPI
    from .fleet_api import endpoint
    from .guided_backfill import guided_backfill_step
    from .stackset_activation import verify_activation, verify_deployment

    refs = {
        "deployment_plan": str(args.plan),
        "deployment_plan_sha256": args.plan_sha256,
        "receipt": str(args.receipt),
        "receipt_sha256": args.receipt_sha256,
    }
    deployment = verify_deployment(**refs, admin_profile=args.profile)
    require("member_barrier" in deployment.plan, "Use the original guarded update plan")
    scope = deployment.scope
    stack_id = deployment.member_arn(args.target_account_id, scope["region"])
    session = open_session(profile_name=args.member_profile, region_name=scope["region"])
    context = verify_activation(
        refs=refs,
        directory=args.directory,
        release_sha256=deployment.plan["artifact"]["manifest_sha256"],
        stack_id=stack_id,
        account_id=args.target_account_id,
        region=scope["region"],
        profile=args.member_profile,
        admin_profile=args.profile,
        member_session=session,
    )
    snapshot, _ = activation.observe(session, stack_id, "pause", stackset=context)
    require(
        snapshot["deployment_pending"] == context.pending_deployment,
        "Use the guarded update's original backfill",
    )
    cfn = context.client("cloudformation")
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    endpoints = {
        endpoint(row["OutputValue"], scope["region"], scope["stage"])
        for row in stack.get("Outputs", [])
        if row.get("OutputKey") in {"CoreApiUrl", "ServiceEndpoint", "ApiGatewayRestApiUrl"}
    }
    require(len(endpoints) == 1, "The exact completed Core member has no verified API endpoint")
    api = CoreAPI(
        {
            "url": endpoints.pop(),
            "access": "administrator",
            "deployment": {
                "account_id": args.target_account_id,
                "home_region": scope["region"],
                "stage": scope["stage"],
            },
        },
        session,
    )
    return guided_backfill_step(
        api,
        stack_arn=stack_id,
        plan_sha256=args.plan_sha256,
        template_sha256=context.artifact["template_sha256"],
        runtime_sha256=context.artifact["runtime_sha256"],
        allow_mutation=args.apply,
    )

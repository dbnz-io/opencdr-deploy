"""Collect bounded, read-only CloudFormation StackSet inventory for an approved scope."""

from __future__ import annotations

import hashlib
import json
import re
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

TARGET_SCHEMA = "opencdr.stackset-targets/v1"
REPORT_SCHEMA = "opencdr.stackset-inventory/v1"
# AWS has returned both spellings for a StackSet that does not exist.
STACK_SET_NOT_FOUND_CODES = ("StackSetNotFound", "StackSetNotFoundException")
MAX_TARGETS = 1000
MAX_MANIFEST_BYTES = 128 * 1024
MAX_PAGES = 100
PAGE_SIZE = 100
LIST_BUDGET_SECONDS = 90

ACCOUNT = re.compile(r"[0-9]{12}")
REGION = re.compile(r"[a-z]{2,5}(?:-[a-z0-9]+)+-[1-9][0-9]{0,2}")
STACK_SET_ARN = re.compile(
    r"arn:(?P<partition>aws(?:-[a-z0-9]+)*):cloudformation:"
    r"(?P<region>[^:]+):(?P<account>[0-9]{12}):stackset/"
    r"(?P<id>[A-Za-z][A-Za-z0-9-]{0,127}:"
    r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12})"
)
STACK_STATES = {"CURRENT": "current", "OUTDATED": "outdated", "INOPERABLE": "inoperable"}
DRIFT_STATES = {"IN_SYNC": "in_sync", "DRIFTED": "drifted", "NOT_CHECKED": "not_checked"}
AWS_CONFIG = Config(
    connect_timeout=5,
    read_timeout=20,
    retries={"total_max_attempts": 1},
    ignore_configured_endpoint_urls=True,
)


class ScopeInputError(ValueError):
    """Local input is invalid and no AWS reads should run."""


def add_read_scope(parser):
    parser.add_argument("--profile", required=True, help="AWS administrator reader profile")
    parser.add_argument("--account-id", required=True, help="expected STS caller account")
    parser.add_argument("--region", required=True, help="StackSet administration Region")
    parser.add_argument("--stack-set-arn", required=True, help="exact StackSet ARN")
    parser.add_argument("--targets", required=True, type=Path, help="approved target manifest")
    parser.add_argument("--targets-sha256", required=True, help="approved manifest byte digest")
    parser.add_argument("--call-as", choices=["self", "delegated-admin"], default="self")


def add_rollout_scope(parser, *, common=False):
    if not common:
        parser.add_argument("directory", type=Path)
        parser.add_argument("--sha256", required=True, help="reviewed Core release manifest digest")
        parser.add_argument("--profile", required=True)
        parser.add_argument(
            "--account-id", required=True, help="expected STS administrator account"
        )
        parser.add_argument("--region", required=True)
        parser.add_argument("--stage", required=True)
        parser.add_argument("--artifact-bucket", required=True)
        parser.add_argument("--principal-arn", action="append")
    parser.add_argument("--organization-id", required=not common)
    parser.add_argument("--management-account-id", required=not common)
    parser.add_argument("--stack-set-name", required=not common)
    parser.add_argument("--stack-set-arn")
    parser.add_argument("--organizational-unit-id", action="append", required=not common)
    parser.add_argument("--target-account-id", action="append", required=not common)
    parser.add_argument("--artifact-bucket-owner", required=not common)
    parser.add_argument("--call-as", choices=["self", "delegated-admin"], default="self")


def release_uses_stacksets(args):
    return (
        any(
            getattr(args, name, None)
            for name in (
                "organization_id",
                "management_account_id",
                "stack_set_name",
                "stack_set_arn",
                "organizational_unit_id",
                "target_account_id",
                "artifact_bucket_owner",
            )
        )
        or getattr(args, "call_as", "self") == "delegated-admin"
    )


def plan_release(args):
    required = (
        "organization_id",
        "management_account_id",
        "stack_set_name",
        "organizational_unit_id",
        "target_account_id",
        "artifact_bucket_owner",
    )
    if any(not getattr(args, name, None) for name in required):
        raise ScopeInputError(
            "A StackSet release requires the Organization, management account, StackSet name, "
            "exact OUs, target accounts and artifact bucket owner. "
            "See 'ocdr stacksets plan --help'."
        )
    direct_options = (
        "legacy_api",
        "poll_interval_minutes",
        "full_refresh_minutes",
        "detection_poll_interval_minutes",
        "detection_retention_days",
        "detection_poll_concurrency",
        "detection_polling_enabled",
        "detection_replay_days",
        "stackset_evidence_object",
    )
    if getattr(args, "deployment", None) or any(
        getattr(args, name, None) is not None for name in direct_options
    ):
        raise ScopeInputError(
            "A StackSet release uses its reviewed targets and pinned Core release defaults. "
            "Remove single-stack selectors and overrides."
        )
    return run_rollout(args, "plan")


def configure(commands):
    parser = commands.add_parser("stacksets", help="deploy and inspect Core in AWS Organizations")
    actions = parser.add_subparsers(dest="stacksets_command", required=True)
    plan = actions.add_parser("plan", help="prepare a reviewed Core rollout without deploying")
    add_rollout_scope(plan)
    guarded = actions.add_parser("upgrade-plan", help="review a guarded upgrade of existing Cores")
    add_rollout_scope(guarded)
    guarded.add_argument(
        "--member-profile", action="append", required=True, metavar="ACCOUNT=PROFILE"
    )
    guarded = actions.add_parser("upgrade-apply", help="pause, drain and submit an exact upgrade")
    guarded.add_argument("--plan", type=Path, required=True)
    guarded.add_argument("--plan-sha256", required=True)
    guarded.add_argument("--directory", type=Path, required=True)
    guarded.add_argument("--profile", required=True)
    guarded.add_argument(
        "--member-profile", action="append", required=True, metavar="ACCOUNT=PROFILE"
    )
    backfill = actions.add_parser(
        "upgrade-backfill", help="resume one upgraded Core's native backfill"
    )
    backfill.add_argument("--plan", type=Path, required=True)
    backfill.add_argument("--plan-sha256", required=True)
    backfill.add_argument("--directory", type=Path, required=True)
    backfill.add_argument("--profile", required=True, help="StackSet administrator reader profile")
    backfill.add_argument("--receipt", type=Path, required=True)
    backfill.add_argument("--receipt-sha256", required=True)
    backfill.add_argument("--target-account-id", required=True)
    backfill.add_argument("--member-profile", required=True)
    backfill.add_argument("--apply", action="store_true", help="advance one native backfill batch")
    for command, help_text in (
        ("apply", "execute an exact reviewed StackSet plan"),
        ("observe", "observe a reviewed StackSet rollout"),
    ):
        action = actions.add_parser(command, help=help_text)
        action.add_argument("--plan", type=Path, required=True)
        action.add_argument("--plan-sha256", required=True)
        action.add_argument("--profile", required=True)
        if command == "apply":
            action.add_argument("--directory", type=Path, required=True)
    member = actions.add_parser("member", help="resolve one verified new Core stack instance")
    member.add_argument("--plan", type=Path, required=True)
    member.add_argument("--plan-sha256", required=True)
    member.add_argument("--receipt", type=Path, required=True, help="successful observe JSON")
    member.add_argument("--receipt-sha256", required=True)
    member.add_argument("--profile", required=True, help="StackSet administrator reader profile")
    member.add_argument("--target-account-id", required=True)
    member.add_argument("--region", required=True, help="reviewed member Region")
    for command, help_text in (
        ("inventory", "read rollout and recorded drift evidence"),
        ("start-drift", "start an AWS drift check on an exact approved StackSet"),
        ("drift-status", "read the status of an exact AWS drift check"),
    ):
        action = actions.add_parser(command, help=help_text)
        add_read_scope(action)
        if command != "inventory":
            action.add_argument("--operation-id", required=True)


def unique_object(items):
    value = dict(items)
    if len(value) != len(items):
        raise ScopeInputError("Target manifest contains a duplicate JSON key")
    return value


def target_pair(account, region):
    if (
        isinstance(account, str)
        and ACCOUNT.fullmatch(account)
        and isinstance(region, str)
        and len(region) <= 32
        and REGION.fullmatch(region)
    ):
        return account, region
    return None


def load_scope(args):
    arn = STACK_SET_ARN.fullmatch(args.stack_set_arn) if len(args.stack_set_arn) <= 256 else None
    if (
        not arn
        or arn["region"] != args.region
        or not target_pair(arn["account"], args.region)
        or not ACCOUNT.fullmatch(args.account_id)
        or (args.call_as == "self" and args.account_id != arn["account"])
    ):
        raise ScopeInputError("Use an exact StackSet ARN, administration Region and caller account")
    if not re.fullmatch(r"[0-9a-f]{64}", args.targets_sha256):
        raise ScopeInputError("Use a lowercase SHA-256 digest for the approved target manifest")
    if not args.targets.is_file():
        raise ScopeInputError("Target manifest must be a regular file")
    try:
        with args.targets.open("rb") as stream:
            data = stream.read(MAX_MANIFEST_BYTES + 1)
    except OSError:
        raise ScopeInputError("Could not read the target manifest") from None
    if len(data) > MAX_MANIFEST_BYTES or hashlib.sha256(data).hexdigest() != args.targets_sha256:
        raise ScopeInputError("Target manifest exceeds the size limit or does not match its digest")
    try:
        body = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise ScopeInputError("Target manifest must contain a UTF-8 JSON object") from None

    fields = {"schema", "stack_set_arn", "stage", "management", "targets"}
    if (
        not isinstance(body, dict)
        or set(body) - fields - {"release_version"}
        or not fields <= set(body)
        or body["schema"] != TARGET_SCHEMA
        or body["stack_set_arn"] != args.stack_set_arn
        or not isinstance(body["stage"], str)
        or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", body["stage"])
        or body["management"] not in ("gitops", "cli")
        or not isinstance(body["targets"], list)
        or not 1 <= len(body["targets"]) <= MAX_TARGETS
    ):
        raise ScopeInputError("Invalid target manifest for the selected StackSet")
    scope = {
        "sha256": args.targets_sha256,
        "expected_count": len(body["targets"]),
        "stage": body["stage"],
        "management": body["management"],
    }
    if "release_version" in body:
        version = body["release_version"]
        if not isinstance(version, str) or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", version
        ):
            raise ScopeInputError("Invalid desired release version in target manifest")
        scope["release_version"] = version

    approved = set()
    for target in body["targets"]:
        if not isinstance(target, dict) or set(target) != {"account_id", "region"}:
            raise ScopeInputError("Each target must contain only an AWS account and Region")
        pair = target_pair(target["account_id"], target["region"])
        if pair is None or pair in approved:
            raise ScopeInputError("Invalid or duplicate account and Region in target manifest")
        approved.add(pair)
    return arn, scope, approved


def utc_timestamp(value):
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def instance_status(summary, observed_at):
    state = summary.get("Status")
    drift = summary.get("DriftStatus")
    status = {
        "state": STACK_STATES.get(state, "other") if isinstance(state, str) else "other",
        "drift": DRIFT_STATES.get(drift, "unknown") if isinstance(drift, str) else "unknown",
    }
    if status["drift"] in ("in_sync", "drifted"):
        checked = summary.get("LastDriftCheckTimestamp")
        if (
            isinstance(checked, datetime)
            and checked.utcoffset() is not None
            and checked <= observed_at
        ):
            status["drift_checked_at"] = utc_timestamp(checked)
        else:
            status["drift"] = "unknown"
    return status


def read_page(page, stack_set_id, seen, approved, observed_at):
    summaries = page.get("Summaries") if isinstance(page, dict) else None
    if not isinstance(summaries, list) or len(summaries) > PAGE_SIZE:
        return None
    pairs = set()
    statuses = {}
    for summary in summaries:
        if not isinstance(summary, dict) or summary.get("StackSetId", stack_set_id) != stack_set_id:
            return None
        target = target_pair(summary.get("Account"), summary.get("Region"))
        if target is None or target in pairs or target in seen:
            return None
        pairs.add(target)
        if target in approved:
            statuses[target] = instance_status(summary, observed_at)
    return pairs, statuses


def aws_error_code(exc):
    if isinstance(exc, ClientError):
        code = exc.response.get("Error", {}).get("Code")
        if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
            return "access_denied"
        if code in STACK_SET_NOT_FOUND_CODES:
            return "stack_set_not_found"
    return "request_failed"


class StackSetReadError(ValueError):
    pass


def pinned_stack_set(args, arn):
    try:
        session = boto3.Session(profile_name=args.profile, region_name=args.region)
        if session.get_partition_for_region(args.region) != arn["partition"]:
            raise StackSetReadError("stack_set_mismatch")
        identity = session.client("sts", config=AWS_CONFIG).get_caller_identity()
        caller_arn = identity.get("Arn") if isinstance(identity, dict) else None
        if not isinstance(caller_arn, str):
            raise StackSetReadError("invalid_response")
        caller = caller_arn.split(":", 5)
        if (
            identity.get("Account") != args.account_id
            or len(caller) != 6
            or caller[0] != "arn"
            or caller[1] != arn["partition"]
            or caller[2] not in ("sts", "iam")
            or caller[3] != ""
            or caller[4] != args.account_id
            or not caller[5]
        ):
            raise StackSetReadError("caller_mismatch")

        client = session.client("cloudformation", config=AWS_CONFIG)
        call_as = "SELF" if args.call_as == "self" else "DELEGATED_ADMIN"
        request = {"StackSetName": arn["id"], "CallAs": call_as}
        response = client.describe_stack_set(**request)
    except (BotoCoreError, ClientError) as exc:
        raise StackSetReadError(aws_error_code(exc)) from None

    stack_set = response.get("StackSet") if isinstance(response, dict) else None
    if not isinstance(stack_set, dict):
        raise StackSetReadError("invalid_response")
    if (
        stack_set.get("StackSetARN") != args.stack_set_arn
        or stack_set.get("StackSetId") != arn["id"]
        or stack_set.get("Status") != "ACTIVE"
        or (call_as == "DELEGATED_ADMIN" and stack_set.get("PermissionModel") != "SERVICE_MANAGED")
    ):
        raise StackSetReadError("stack_set_mismatch")

    return client, request


def collect_instances(client, request, arn, approved, seen, statuses):
    """Return a coarse outcome and accumulate only pages accepted in full."""
    deadline = time.monotonic() + LIST_BUDGET_SECONDS
    tokens = set()
    token = None
    for index in range(MAX_PAGES):
        incomplete = "partial" if index else "unavailable"
        if time.monotonic() >= deadline:
            return incomplete, "limit_exceeded"
        try:
            page = client.list_stack_instances(
                **request, MaxResults=PAGE_SIZE, **({"NextToken": token} if token else {})
            )
        except (BotoCoreError, ClientError) as exc:
            return incomplete, aws_error_code(exc)
        parsed = read_page(page, arn["id"], seen, approved, datetime.now(UTC))
        if parsed is None:
            return incomplete, "invalid_response"
        token = page.get("NextToken")
        if token is not None and (
            not isinstance(token, str) or not 1 <= len(token) <= 1024 or token in tokens
        ):
            return incomplete, "invalid_response"
        pairs, page_statuses = parsed
        seen.update(pairs)
        statuses.update(page_statuses)
        if token is None:
            return "complete", None
        tokens.add(token)
    return "partial", "limit_exceeded"


def collect(args, arn, approved, seen, statuses):
    try:
        client, request = pinned_stack_set(args, arn)
    except StackSetReadError as exc:
        return "unavailable", str(exc)
    return collect_instances(client, request, arn, approved, seen, statuses)


def drift_operation(args, arn, approved):
    operation_id = args.operation_id
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,127}", operation_id):
        raise ScopeInputError("Use an exact AWS-compatible drift operation ID")
    client, request = pinned_stack_set(args, arn)
    if args.stacksets_command == "start-drift":
        seen = set()
        state, _ = collect_instances(client, request, arn, approved, seen, {})
        if state != "complete" or seen != approved:
            raise StackSetReadError(
                "Drift scans the whole StackSet. "
                "Its live targets must exactly match the reviewed manifest."
            )
        try:
            response = client.detect_stack_set_drift(
                **request,
                OperationId=operation_id,
                OperationPreferences={
                    "FailureToleranceCount": 0,
                    "MaxConcurrentCount": 1,
                    "RegionConcurrencyType": "SEQUENTIAL",
                },
            )
        except (BotoCoreError, ClientError) as exc:
            raise StackSetReadError(
                f"Drift start could not be verified ({aws_error_code(exc)}). "
                "Check the exact operation ID before retrying."
            ) from None
        if response.get("OperationId") != operation_id:
            raise StackSetReadError("AWS did not confirm the exact drift operation ID")
        result = {"operation_id": operation_id, "state": "submitted"}
    else:
        try:
            response = client.describe_stack_set_operation(**request, OperationId=operation_id)
        except (BotoCoreError, ClientError) as exc:
            raise StackSetReadError(aws_error_code(exc)) from None
        operation = response.get("StackSetOperation", {})
        state = operation.get("Status", "")
        if (
            operation.get("StackSetId") != arn["id"]
            or operation.get("OperationId") != operation_id
            or operation.get("Action") != "DETECT_DRIFT"
            or state not in {"RUNNING", "QUEUED", "STOPPING", "STOPPED", "FAILED", "SUCCEEDED"}
        ):
            raise StackSetReadError(
                "AWS did not return a verified drift operation for this StackSet"
            )
        result = {"operation_id": operation_id, "state": state.lower()}
    print(json.dumps(result, separators=(",", ":")))
    return 1 if result["state"] in {"failed", "stopped"} else 0


def run_rollout(args, command):
    from . import stackset_deploy

    if command in {"upgrade-plan", "upgrade-apply", "upgrade-backfill"}:
        from . import stackset_upgrade

        if command == "upgrade-backfill":
            result = stackset_upgrade.backfill(args)
        else:
            action = stackset_deploy.plan if command == "upgrade-plan" else stackset_deploy.apply
            result = action(
                args, member_profiles=stackset_upgrade.parse_profiles(args.member_profile)
            )
    else:
        result = getattr(stackset_deploy, command)(args)
    print(json.dumps(result, indent=2, sort_keys=True))
    if command == "observe" and (
        result.get("state") in {"failed", "stopped"}
        or (result.get("state") == "succeeded" and result.get("deployment_verified") is not True)
    ):
        return 1
    return 0


def identify_member(args):
    if target_pair(args.target_account_id, args.region) is None:
        raise ScopeInputError("Use the exact member account ID and Region")
    from .stackset_activation import verify_deployment

    deployment = verify_deployment(
        deployment_plan=args.plan,
        deployment_plan_sha256=args.plan_sha256,
        receipt=args.receipt,
        receipt_sha256=args.receipt_sha256,
        admin_profile=args.profile,
    )
    print(deployment.member_arn(args.target_account_id, args.region))
    return 0


def run(args):
    if args.stacksets_command in {
        "plan",
        "apply",
        "observe",
        "upgrade-plan",
        "upgrade-apply",
        "upgrade-backfill",
    }:
        if args.deployment:
            raise ScopeInputError("StackSet rollout uses explicit scope, without --deployment")
        return run_rollout(args, args.stacksets_command)
    try:
        if args.deployment:
            raise ScopeInputError("StackSet reporting uses explicit scope, without --deployment")
        if args.stacksets_command == "member":
            return identify_member(args)
        arn, scope, approved = load_scope(args)
        if args.stacksets_command != "inventory":
            return drift_operation(args, arn, approved)
    except (ScopeInputError, StackSetReadError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2 if isinstance(exc, ScopeInputError) else 1

    seen = set()
    statuses = {}
    state, error_code = collect(args, arn, approved, seen, statuses)
    absent = "missing" if state == "complete" else "unavailable"
    rows = [
        {
            "account_id": account,
            "region": region,
            **statuses.get((account, region), {"state": absent, "drift": "unknown"}),
        }
        for account, region in sorted(approved)
    ]
    report = {
        "schema": REPORT_SCHEMA,
        "collected_at": utc_timestamp(datetime.now(UTC)),
        "source": {
            "provider": "aws-cloudformation-stacksets",
            "stack_set_arn": args.stack_set_arn,
            "administration_account_id": arn["account"],
            "region": args.region,
        },
        "scope": scope,
        "state": state,
        "targets": rows,
    }
    if error_code is not None:
        report["error_code"] = error_code
    else:
        report["unexpected_count"] = len(seen - approved)
    print(json.dumps(report, separators=(",", ":")))
    return 0 if state == "complete" else 1

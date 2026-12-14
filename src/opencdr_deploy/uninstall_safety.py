"""Read-only checks for one independently verified OpenCDR stack.

Call again under the uninstall fence just before submission. A consistent scan is
not an atomic table snapshot, and SQS depth is approximate. The caller must stop
producers, workers and external consumers and review dependencies outside AWS.
"""

from __future__ import annotations

import re
import time

from botocore.exceptions import BotoCoreError, ClientError

from .fleet_api import FleetManagerError, aws_client
from .stackset_activation import STACK_ID as MEMBER_STACK_ID
from .stackset_deploy import partition
from .storage_bindings import METADATA_KEY
from .storage_quarantine import require_unlocked

_TABLE = "AWS::DynamoDB::Table"
_BUCKET = "AWS::S3::Bucket"
_QUEUE = "AWS::SQS::Queue"
_DEPTH = (
    "ApproximateNumberOfMessages",
    "ApproximateNumberOfMessagesNotVisible",
    "ApproximateNumberOfMessagesDelayed",
)
# A stack containing an unfamiliar writer, custom resource, nested stack or
# storage service requires an independent teardown review.
_RUNTIME = {
    "AWS::" + kind
    for kind in [
        "ApiGateway::ApiKey",
        "ApiGateway::Deployment",
        "ApiGateway::GatewayResponse",
        "ApiGateway::Method",
        "ApiGateway::Resource",
        "ApiGateway::RestApi",
        "ApiGateway::Stage",
        "ApiGateway::UsagePlan",
        "ApiGateway::UsagePlanKey",
        "Budgets::Budget",
        "CloudWatch::Alarm",
        "CloudWatch::Dashboard",
        "Events::EventBusPolicy",
        "Events::Rule",
        "Glue::Database",
        "Glue::Table",
        "IAM::Policy",
        "IAM::Role",
        "KinesisFirehose::DeliveryStream",
        "Lambda::EventSourceMapping",
        "Lambda::Function",
        "Lambda::Permission",
        "Lambda::Version",
        "Lambda::EventInvokeConfig",
        "Logs::LogGroup",
        "SNS::Subscription",
        "SNS::Topic",
        "SNS::TopicPolicy",
        "SQS::QueuePolicy",
        "S3::BucketPolicy",
    ]
}
_COMPLETE = {"CREATE_COMPLETE", "UPDATE_COMPLETE", "IMPORT_COMPLETE"}
_READ_FAILURES = (
    BotoCoreError,
    ClientError,
    KeyError,
    TypeError,
    ValueError,
    AttributeError,
    IndexError,
    RecursionError,
)


def _require(ok, text):
    if not ok:
        raise FleetManagerError(text)


def _active_resources(stack, template):
    """Resolve the condition subset emitted by the native Core/Fleet releases."""
    params = {}
    for param in stack.get("Parameters", []):
        key = param["ParameterKey"]
        _require(key not in params, "Duplicate deployment parameter.")
        params[key] = param["ParameterValue"]
    conditions = template.get("Conditions", {})
    error = "Cannot verify a conditional CloudFormation resource."

    def scalar(value):
        if isinstance(value, dict) and set(value) == {"Ref"}:
            key = value["Ref"]
            value = params.get(key, template.get("Parameters", {}).get(key, {}).get("Default"))
            # A masked NoEcho value cannot decide a condition. For the Fleet
            # pair, the nonsecret bootstrap ARN and mandatory pair rule decide.
            if isinstance(value, str) and re.fullmatch(r"\*+", value):
                _require(
                    key == "PlatformExternalId"
                    and "PlatformConnectionInputPair" in template.get("Rules", {})
                    and "PlatformBootstrapRoleArn" in params,
                    error,
                )
                return "paired" if params["PlatformBootstrapRoleArn"] else ""
        _require(type(value) in (str, int, float, bool), error)
        return str(value)

    def evaluate(expression, seen):
        _require(isinstance(expression, dict) and len(expression) == 1, error)
        op, args = next(iter(expression.items()))
        if op == "Condition":
            _require(args not in seen and len(seen) < 32, error)
            return evaluate(conditions[args], seen | {args})
        _require(isinstance(args, list), error)
        if op == "Fn::Equals" and len(args) == 2:
            return scalar(args[0]) == scalar(args[1])
        if op == "Fn::Not" and len(args) == 1:
            return not evaluate(args[0], seen)
        if op in ("Fn::And", "Fn::Or") and 2 <= len(args) <= 10:
            values = [evaluate(arg, seen) for arg in args]
            return all(values) if op == "Fn::And" else any(values)
        raise FleetManagerError(error)

    return {
        name: spec
        for name, spec in template["Resources"].items()
        if "Condition" not in spec or evaluate({"Condition": spec["Condition"]}, set())
    }


def _inventory(cfn, stack, template, part):
    expected = _active_resources(stack, template)
    rows, physical, tokens = {}, set(), set()
    request = {"StackName": stack["StackId"]}
    error = "Incomplete or ambiguous CloudFormation resource inventory."
    for _ in range(100):
        page = cfn.list_stack_resources(**request)
        for item in page["StackResourceSummaries"]:
            logical, name = item["LogicalResourceId"], item["PhysicalResourceId"]
            kind = item["ResourceType"]
            _require(
                logical in expected
                and logical not in rows
                and expected[logical]["Type"] == kind
                and item["ResourceStatus"] in _COMPLETE
                and isinstance(name, str)
                and name.strip()
                and (kind, name) not in physical,
                error,
            )
            policy = expected[logical].get("DeletionPolicy", "Delete")
            _require(
                policy in ("Delete", "Retain")
                and (
                    kind in _RUNTIME | {_TABLE, _BUCKET, _QUEUE}
                    or (
                        kind == "AWS::SecretsManager::Secret"
                        and logical == "PlatformConnectionSecret"
                        and part == "fleet"
                        and expected.get("PlatformConnectionInvokeRole", {}).get("Type")
                        == "AWS::IAM::Role"
                    )
                ),
                f"Unsupported teardown policy or resource for {logical}. Review it separately.",
            )
            rows[logical] = {
                "logical_id": logical,
                "physical_id": name,
                "type": kind,
                "action": policy.lower(),
            }
            physical.add((kind, name))
        if page.get("NextToken") is None:
            _require(rows and rows.keys() == expected.keys(), error)
            return [rows[key] for key in sorted(rows)]
        token = page["NextToken"]
        _require(isinstance(token, str) and token and token not in tokens, error)
        tokens.add(token)
        request["NextToken"] = token
    raise FleetManagerError(error)


# Project only the lifecycle markers needed for each engine. Never include a
# provider body, principal, customer record, or queue message in the plan.
_FIELDS = {
    "RegistryTable": "id record_type enabled lease_until poll_token detection_lease_until "
    "detection_token",
    "RolloutTable": "sk state",
    "OutboxTable": "status",
    "DeliveryStateTable": "status",
    "IngestionTable": "sk enabled status",
    "irActionsTable": "rollback_status",
    "DetectionFeedTable": "pending deployment_pending lease_token state",
    "DetectionTable": "consumer_receipt_id handoff_pending_request reconciliation_pending_request",
    "CaseTable": "pk sk state attempt_id case_id effect_id expires_at",
}


def _scan(ddb, name, logical):
    fields = {f"#f{i}": key for i, key in enumerate(_FIELDS[logical].split())}
    args = {
        "TableName": name,
        "ConsistentRead": True,
        "ProjectionExpression": ", ".join(fields),
        "ExpressionAttributeNames": fields,
    }
    seen = set()
    for _ in range(1000):
        page = ddb.scan(**args)
        _require(isinstance(page["Items"], list), "Missing DynamoDB scan results.")
        yield from page["Items"]
        key = page.get("LastEvaluatedKey")
        if key is None or key == {}:
            return
        _require(isinstance(key, dict) and key, "Incomplete DynamoDB scan.")
        marker = repr(sorted(key.items()))
        _require(marker not in seen, "Incomplete DynamoDB scan.")
        seen.add(marker)
        args["ExclusiveStartKey"] = key
    raise FleetManagerError(f"Inventory limit reached for {logical}. Review it separately.")


def _check_work(ddb, name, logical):
    claims, results = {}, {}
    for row in _scan(ddb, name, logical):
        status = row.get("status", {}).get("S")
        state = row.get("state", {}).get("S")
        sk = row.get("sk", {}).get("S", "")
        message = f"Reconcile active or uncertain work in {logical} before uninstalling."
        if logical == "RegistryTable":
            identifier = row["id"]["S"]
            if identifier.startswith("IDENTITY#") and "record_type" not in row:
                continue
            _require(
                identifier.startswith("AGENT#")
                and row.get("record_type") == {"S": "AGENT"}
                and row.get("enabled") == {"BOOL": False}
                and not row.keys()
                & {"lease_until", "poll_token", "detection_lease_until", "detection_token"},
                "Disable registered Fleet agents and drain their polling leases first.",
            )
        elif logical == "RolloutTable" and sk.startswith("TARGET#"):
            _require(state in {"succeeded", "failed", "cancelled", "not_sent"}, message)
        elif logical == "OutboxTable":
            _require(status == "SENT", message)
        elif logical == "DeliveryStateTable":
            _require(status == "DONE", message)
        elif logical == "IngestionTable":
            _require(
                (sk != "CONFIG" or row.get("enabled") == {"BOOL": False})
                and status != "PROCESSING",
                message,
            )
        elif logical == "irActionsTable":
            _require(row.get("rollback_status") != {"S": "pending"}, message)
        elif logical == "DetectionTable":
            # A checkpoint with an explicitly null receipt has no outstanding page.
            _require(all(value == {"NULL": True} for value in row.values()), message)
        elif logical == "DetectionFeedTable":
            _require(
                state not in {"running", "pending", "queued"}
                and not row.keys() & {"pending", "deployment_pending", "lease_token"},
                message,
            )
        elif logical == "CaseTable":
            pk = row["pk"]["S"]
            if pk.startswith("PROVIDER_REQUEST#"):
                # Even an unclaimed, unexpired authorization can create new work.
                _require(int(row["expires_at"]["N"]) <= time.time(), message)
            if pk.startswith("REVIEW_EXECUTION#") and sk == "META":
                _require(state in {"succeeded", "failed", "cancelled"}, message)
            if pk.startswith("EFFECT#"):
                identity = tuple(row[k]["S"] for k in ("attempt_id", "case_id", "effect_id"))
                if sk == "CLAIM":
                    _require(pk not in claims, message)
                    claims[pk] = identity
                else:
                    _require(
                        sk == "RESULT"
                        and state in {"completed", "failed", "cancelled"}
                        and pk not in results,
                        message,
                    )
                    results[pk] = identity
    _require(claims == results, "Reconcile provider claims with their original results first.")


def _table(session, row, account, *, retained_only):
    ddb = aws_client(session, "dynamodb")
    name, logical = row["physical_id"], row["logical_id"]
    table = ddb.describe_table(TableName=name)["Table"]
    arn = table["TableArn"].split(":")
    _require(
        table["TableName"] == name
        and table["TableStatus"] == "ACTIVE"
        and len(arn) == 6
        and arn[:2] == ["arn", partition(session.region_name)]
        and arn[2:] == ["dynamodb", session.region_name, account, "table/" + name]
        and not table.get("Replicas"),
        f"Cannot verify regional table {logical}.",
    )
    if row["action"] == "delete":
        depth = ddb.scan(TableName=name, ConsistentRead=True, Limit=1, Select="COUNT")
        _require(
            table.get("DeletionProtectionEnabled", False) is False
            and depth["Count"] == 0
            and not depth.get("LastEvaluatedKey"),
            f"{logical} is protected or contains data. Upgrade to a reviewed release "
            "with DeletionPolicy Retain before uninstalling.",
        )
    elif not retained_only and logical in _FIELDS:
        _check_work(ddb, name, logical)


def _empty_bucket(s3, request, logical):
    message = (
        f"{logical} is protected or contains data. Upgrade to a reviewed release "
        "with DeletionPolicy Retain before uninstalling."
    )
    _require(s3.get_bucket_versioning(**request).get("MFADelete") != "Enabled", message)
    try:
        lock = s3.get_object_lock_configuration(**request)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ObjectLockConfigurationNotFoundError":
            raise
    else:
        _require(lock == {}, message)
    versions = s3.list_object_versions(**request, MaxKeys=1)
    uploads = s3.list_multipart_uploads(**request, MaxUploads=1)
    _require(
        versions["IsTruncated"] is False
        and uploads["IsTruncated"] is False
        and not (
            versions.get("Versions") or versions.get("DeleteMarkers") or uploads.get("Uploads")
        ),
        message,
    )


def _check_storage(session, row, account, *, retained_only=False):
    name, kind = row["physical_id"], row["type"]
    if kind == _TABLE:
        _table(session, row, account, retained_only=retained_only)
    elif kind == _BUCKET:
        s3 = aws_client(session, "s3")
        request = {"Bucket": name, "ExpectedBucketOwner": account}
        s3.head_bucket(**request)
        if row["action"] == "delete":
            _empty_bucket(s3, request, row["logical_id"])
    elif kind == _QUEUE:
        suffix = r"\.cn" if partition(session.region_name) == "aws-cn" else ""
        path = rf"https://sqs\.{re.escape(session.region_name)}\.amazonaws\.com{suffix}/{account}/"
        _require(
            re.fullmatch(path + r"[a-zA-Z0-9_-]+(?:\.fifo)?", name),
            "SQS queue identity is outside the selected account or Region.",
        )
        attributes = aws_client(session, "sqs").get_queue_attributes(
            QueueUrl=name, AttributeNames=list(_DEPTH)
        )["Attributes"]
        _require(
            all(attributes[key] == "0" for key in _DEPTH),
            f"Drain and reconcile {row['logical_id']} including delayed and in-flight messages.",
        )


def _require_unused_export(cfn, export_name):
    _require(
        isinstance(export_name, str) and export_name.strip(), "Invalid CloudFormation export name."
    )
    try:
        page = cfn.list_imports(ExportName=export_name)
    except ClientError as exc:
        details = exc.response.get("Error", {})
        code = details.get("Code")
        # CloudFormation reports an unused export as a validation error.
        if (
            exc.operation_name == "ListImports"
            and code == "ValidationError"
            and details.get("Message") == f"Export '{export_name}' is not imported by any stack."
        ):
            return
        if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
            raise FleetManagerError(
                "CloudFormation denied ListImports. Check cloudformation:ListImports "
                "permission for the selected AWS profile."
            ) from None
        raise FleetManagerError(
            "CloudFormation ListImports failed. Verify the export in the selected AWS "
            "account and Region before retrying."
        ) from None
    except BotoCoreError:
        raise FleetManagerError(
            "Could not complete CloudFormation ListImports. Check AWS sign-in and "
            "connectivity, then retry."
        ) from None
    _require(
        isinstance(page, dict)
        and isinstance(page.get("Imports"), list)
        and page.get("NextToken") is None,
        "CloudFormation returned an incomplete import inventory. Verify dependencies first.",
    )
    _require(
        not page["Imports"],
        "An exported value is in use by another stack. Review its dependencies.",
    )


def inspect_resources(session, cfn, stack, template, part, *, stackset_recovery_verified=False):
    """Return all live resources of one reviewed stack, failing closed on ambiguity."""
    try:
        _require(part in ("core", "fleet"), "Select a Core or Fleet stack.")
        _require(
            METADATA_KEY not in template.get("Metadata", {}) and "Transform" not in template,
            "Custom storage recovery bindings and transforms require separate review.",
        )
        account = stack["StackId"].split(":")[4]
        region = session.region_name
        prefix = f"arn:{partition(region)}:cloudformation:{region}:{account}:stack/"
        _require(
            re.fullmatch(r"\d{12}", account) and stack["StackId"].startswith(prefix),
            "Malformed stack account or Region.",
        )
        # StackSet artifacts normally belong to the administrator account.
        # The caller verifies their lock via stackset_activation.verify_member_recovery.
        identity = stack["StackId"].removeprefix(prefix)
        if identity.startswith("StackSet-"):
            _require(
                part == "core"
                and stackset_recovery_verified is True
                and re.fullmatch(MEMBER_STACK_ID, identity),
                "Verify the exact Core member recovery lock with the StackSet administrator.",
            )
        else:
            _require(stackset_recovery_verified is False, "Expected a Core StackSet instance.")
            require_unlocked(session, stack)
        outputs = stack.get("Outputs", [])
        _require(
            isinstance(outputs, list) and all(isinstance(item, dict) for item in outputs),
            "Cannot verify CloudFormation stack outputs. Check the original stack and retry.",
        )
        for output in outputs:
            if "ExportName" in output:
                _require_unused_export(cfn, output["ExportName"])
        resources = _inventory(cfn, stack, template, part)
        for row in resources:
            _check_storage(session, row, account)
        return resources
    except _READ_FAILURES as exc:
        raise FleetManagerError(
            "Cannot verify uninstall inventory or activity. Check read permissions and retry."
        ) from exc


def verify_retained(session, resources, account_id):
    """Read back retained storage without issuing any write or scanning its contents."""
    try:
        for row in resources:
            if row["action"] == "retain":
                _check_storage(session, row, account_id, retained_only=True)
    except _READ_FAILURES as exc:
        raise FleetManagerError(
            "Could not verify retained storage. Check the original stack."
        ) from exc

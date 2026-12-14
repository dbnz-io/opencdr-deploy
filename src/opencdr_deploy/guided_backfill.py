"""Resume one native detection backfill for an already verified installation."""

import base64
import re
from datetime import UTC, datetime

from . import detection_activation as activation
from .core_api import CoreAPI
from .fleet_api import FleetManagerError, aws_client, endpoint, verify_account


def observe_target(core, stack_arn, template_sha256, runtime_sha256):
    identity = core.config["deployment"]
    verify_account(core.session, identity["account_id"])
    cfn = aws_client(core.session, "cloudformation")
    lambdas = aws_client(core.session, "lambda")
    ddb = aws_client(core.session, "dynamodb")
    stacks = cfn.describe_stacks(StackName=stack_arn).get("Stacks", [])
    if (
        len(stacks) != 1
        or stacks[0].get("StackId") != stack_arn
        or stacks[0].get("StackStatus")
        not in {
            "CREATE_COMPLETE",
            "UPDATE_COMPLETE",
        }
    ):
        raise FleetManagerError("The reviewed Core stack has not settled")
    stack = stacks[0]
    urls = {
        endpoint(row["OutputValue"], identity["home_region"], identity["stage"])
        for row in stack.get("Outputs", [])
        if row.get("OutputKey") in {"CoreApiUrl", "ServiceEndpoint", "ApiGatewayRestApiUrl"}
    }
    if urls != {core.base}:
        raise FleetManagerError("The settled Core stack endpoint differs from the reviewed target")
    template = activation.template_body(cfn, StackName=stack_arn)
    if activation.digest(template) != template_sha256 or not activation.guarded(template):
        raise FleetManagerError("The Core stack template or activation guard differs from review")
    ids = activation.resource_ids(cfn, stack_arn, template)
    tables = {}
    for logical in ("DetectionFeedTable", "SignalsTableV2"):
        table = ddb.describe_table(TableName=ids[logical]).get("Table", {})
        if table.get("TableStatus") != "ACTIVE" or not table.get("TableId"):
            raise FleetManagerError("The reviewed Core detection tables have not settled")
        tables[logical] = table["TableId"]
    latest = activation.timestamp(stack.get("LastUpdatedTime") or stack["CreationTime"])
    expected_code = base64.b64encode(bytes.fromhex(runtime_sha256)).decode()
    for name, expected in activation.runtime_functions(template).items():
        config = lambdas.get_function_configuration(FunctionName=ids[name])
        env = config.get("Environment", {}).get("Variables", {})
        if (
            config.get("State") != "Active"
            or config.get("LastUpdateStatus") != "Successful"
            or config.get("CodeSha256") != expected_code
            or config.get("Handler") != expected["Handler"]
            or env.get("DETECTION_RUNTIME_ID") != runtime_sha256
            or env.get("DETECTION_ACTIVATION_REQUIRED") != "true"
            or env.get("DETECTION_FEED_TABLE_NAME") != ids["DetectionFeedTable"]
            or env.get("SIGNALS_TABLE_NAME") != ids["SignalsTableV2"]
            or config.get("CapacityProviderConfig")
            or config.get("DurableConfig")
            or config.get("Timeout", 901) > 900
        ):
            raise FleetManagerError("The Core runtime or physical feed binding differs from review")
        latest = max(latest, activation.timestamp(config["LastModified"]))
    return tables, latest + activation.DRAIN_SECONDS


def guided_backfill_step(
    core: CoreAPI,
    *,
    stack_arn,
    plan_sha256,
    template_sha256,
    runtime_sha256,
    allow_mutation=False,
    approved_job=None,
    approved_revision=None,
):
    """Use one original native job and at most one explicitly approved bounded write."""
    identity = core.config["deployment"]
    target = f"cloudformation:{identity['home_region']}:{identity['account_id']}:stack/"
    if (
        core.access != "administrator"
        or not isinstance(stack_arn, str)
        or not stack_arn.startswith(
            f"arn:aws:{target}",
        )
        or not all(
            isinstance(pin, str) and re.fullmatch(r"[a-f0-9]{64}", pin)
            for pin in (plan_sha256, template_sha256, runtime_sha256)
        )
    ):
        raise FleetManagerError(
            "Use reviewed Core release pins and an authorized member administrator"
        )
    if core.verify().get("capabilities", {}).get("detection_backfill") != "1.0.0":
        raise FleetManagerError("The reviewed Core does not offer native retained-source backfill")
    tables, earliest = observe_target(core, stack_arn, template_sha256, runtime_sha256)
    job_id = "first-install-" + activation.digest([plan_sha256, stack_arn, runtime_sha256])[:32]
    if (approved_job is not None or approved_revision is not None) and (
        approved_job != job_id
        or type(approved_revision) is not int
        or approved_revision < 0
        or not allow_mutation
    ):
        raise FleetManagerError("The reviewed historical scan changed. Check its original job.")
    reason = f"Initial retained-source backfill for reviewed installation {job_id}"
    path = f"/detections/backfills/{job_id}"
    result = {"job_id": job_id, "deployment": identity, "history_complete": False}

    def observed(job):
        if (
            not isinstance(job, dict)
            or job.get("job_id") != job_id
            or job.get("deployment") != identity
            or job.get("reason") != reason
            or job.get("feed_table_id") != tables["DetectionFeedTable"]
            or job.get("source_table_id") != tables["SignalsTableV2"]
            or type(job.get("rev")) is not int
            or job["rev"] < 1
            or not re.fullmatch(r"[a-f0-9]{64}", str(job.get("plan_digest")))
            or job.get("state") not in {"planned", "running", "completed"}
        ):
            raise FleetManagerError(
                "Native backfill evidence differs from the reviewed target and job"
            )
        try:
            job_started = activation.timestamp(job["created_at"])
        except (AttributeError, KeyError, TypeError, ValueError):
            raise FleetManagerError("Core did not return a valid backfill start time") from None
        if job_started < earliest:
            raise FleetManagerError("Backfill began before the reviewed runtime drain completed")
        complete = job["state"] == "completed"
        if complete and job.get("retained_source_scan_complete") is not True:
            raise FleetManagerError("Core did not confirm the retained-source scan completed")
        return {
            **result,
            "state": job["state"],
            "revision": job["rev"],
            "retained_scan_verified": complete,
        }

    status, body = core.request("GET", path)
    if status == 404 and body == {"code": "backfill_not_found"}:
        if datetime.now(UTC).timestamp() < earliest:
            return {
                **result,
                "state": "waiting",
                "earliest_start": datetime.fromtimestamp(earliest, UTC).isoformat(),
            }
        if not allow_mutation:
            return {**result, "state": "ready-to-start"}
        if approved_revision not in (None, 0):
            raise FleetManagerError("The original historical scan is missing. Check its status.")
        action, request = path, {"reason": reason}
    elif status == 200:
        current = observed(body)
        if current["retained_scan_verified"] or not allow_mutation:
            return current
        if approved_revision is not None and approved_revision != current["revision"]:
            raise FleetManagerError("The historical scan advanced elsewhere. Check its status.")
        action = path + "/step"
        request = {"expected_rev": body["rev"], "plan_digest": body["plan_digest"], "limit": 10}
    else:
        raise FleetManagerError("The original native backfill receipt is unavailable")

    try:
        status, body = core.request("POST", action, request)
    except FleetManagerError:
        return {**result, "state": "unconfirmed"}
    if status == 200:
        return observed(body)
    if status == 409 or status >= 500:
        return {**result, "state": "unconfirmed"}
    raise FleetManagerError("Core rejected the guided backfill action")

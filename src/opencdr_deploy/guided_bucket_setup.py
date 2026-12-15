"""Verify, provision and resume required package storage within the authorized install."""

import json
import re
import time
import uuid
from argparse import Namespace

from botocore.exceptions import BotoCoreError, ClientError

from . import artifacts, guided_releases
from . import guided_install as guide
from . import guided_wizard as wizard
from .deployment_template import digest
from .detection_activation import template_body
from .fleet_api import aws_client
from .stackset_deploy import partition

NAME = r"opencdr-bootstrap-[0-9a-f]{32}"
PENDING_REVIEW = {"CREATE_PENDING", "CREATE_IN_PROGRESS"}
PENDING_STACK = {
    "CREATE_IN_PROGRESS",
    "UPDATE_IN_PROGRESS",
    "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS",
    "ROLLBACK_IN_PROGRESS",
    "UPDATE_ROLLBACK_IN_PROGRESS",
    "UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS",
}
COMPLETE_STACK = {"CREATE_COMPLETE", "UPDATE_COMPLETE"}
RESOURCE_TYPES = {
    "ArtifactBucket": "AWS::S3::Bucket",
    "ArtifactBucketPolicy": "AWS::S3::BucketPolicy",
}


def access_denied(error):
    return error.response.get("Error", {}).get("Code") in {"AccessDenied", "AccessDeniedException"}


def _arn(target, resource, name, identifier):
    prefix = (
        f"arn:{partition(target.region)}:cloudformation:{target.region}:"
        f"{target.account_id}:{resource}/{name}/"
    )
    return guide.matches(re.escape(prefix) + r"[0-9a-f-]{36}", identifier)


def _stack(cfn, target, expected=None):
    stack = guide.described_stack(cfn, target.stack)
    if stack is not None:
        identifier = stack.get("StackId")
        guide.require(
            stack.get("StackName") == target.stack
            and _arn(target, "stack", target.stack, identifier)
            and (expected is None or expected == identifier),
            "AWS returned a different artifact bucket stack",
        )
    return stack or {}


def _review_status(cfn, target, operation):
    reference = operation["arn"] or operation["name"]
    try:
        change = cfn.describe_change_set(ChangeSetName=reference, StackName=target.stack)
    except ClientError as error:
        detail = error.response.get("Error", {})
        if detail.get("Code") in {"ChangeSetNotFound", "ChangeSetNotFoundException"}:
            return {}
        # DescribeChangeSet uses brackets for a missing stack in a new Region.
        # DescribeStacks uses "with id". Neither permits a partial name match.
        if error.operation_name == "DescribeChangeSet" and detail.get("Code") == "ValidationError":
            if detail.get("Message") in (
                f"Stack with id {target.stack} does not exist",
                f"Stack [{target.stack}] does not exist",
            ):
                return {}
            raise guide.FleetManagerError(
                f"CloudFormation could not verify the bucket change set for {target.stack}. "
                "Check that stack in the selected account and Region before retrying."
            ) from None
        raise
    guide.require(
        _arn(target, "changeSet", operation["name"], change.get("ChangeSetId"))
        and _arn(target, "stack", target.stack, change.get("StackId"))
        and change.get("StackName") == target.stack
        and change.get("ChangeSetName") == operation["name"]
        and (not operation["arn"] or operation["arn"] == change.get("ChangeSetId"))
        and (not operation["stack_id"] or operation["stack_id"] == change.get("StackId")),
        "AWS returned a different artifact bucket change set",
    )
    return change


def _active_changes(cfn, target):
    active = []
    options = {"StackName": target.stack}
    for _ in range(8):
        page = cfn.list_change_sets(**options)
        for row in page.get("Summaries", []):
            if row.get("Status") in PENDING_REVIEW or (
                row.get("Status") == "CREATE_COMPLETE" and row.get("ExecutionStatus") == "AVAILABLE"
            ):
                active.append(row)
        if not page.get("NextToken"):
            break
        options["NextToken"] = page["NextToken"]
    else:
        guide.require(False, "Could not check all existing bucket change sets")
    return active


def _active_change_set(cfn, target):
    active = _active_changes(cfn, target)
    if active:
        guide.require(
            len(active) == 1 and guide.matches(NAME, active[0].get("ChangeSetName")),
            "AWS has another change set for this bucket stack. Resolve it before setting up S3.",
        )
        return active[0]["ChangeSetName"]
    return None


def _operation(raw, template_digest):
    try:
        operation = json.loads(raw)
    except ValueError:
        operation = None
    guide.require(
        isinstance(operation, dict)
        and set(operation) == {"name", "upgrade", "template_sha256", "arn", "stack_id", "applying"}
        and guide.matches(NAME, operation["name"])
        and isinstance(operation["upgrade"], bool)
        and isinstance(operation["applying"], bool)
        and (not operation["applying"] or operation["arn"] is not None)
        and operation["template_sha256"] == template_digest
        and (
            (operation["arn"] is None and operation["stack_id"] is None)
            or all(isinstance(operation[field], str) for field in ("arn", "stack_id"))
        ),
        "The saved bucket operation cannot be verified with this build",
    )
    return operation


def _bind_operation(draft, key, target, operation, arn, stack_id, *, applying=False):
    guide.require(
        _arn(target, "changeSet", operation["name"], arn)
        and _arn(target, "stack", target.stack, stack_id)
        and operation["arn"] in {None, arn}
        and operation["stack_id"] in {None, stack_id},
        "AWS returned a different identity for the bucket operation",
    )
    record = {
        **operation,
        "arn": arn,
        "stack_id": stack_id,
        "applying": applying or operation["applying"],
    }
    draft.remember(key, json.dumps(record))
    return record


def _wait(observe, status_key, pending, label):
    previous = None
    for attempt in range(45):
        observed = observe()
        status = observed.get(status_key)
        if status != previous or attempt % 5 == 0:
            wizard.print_wrapped(f"{label}: {status or 'waiting for AWS readback'}", indent="  ")
        if status not in pending:
            return observed
        previous = status
        if attempt < 44:
            time.sleep(3)
    wizard.print_wrapped("AWS is still working on deployment storage.")
    return observed


def _ready_or_missing(session, target, stackset):
    """A failed lookup is not enough evidence to create a bucket."""
    try:
        guided_releases.verify_artifact_bucket(
            session, target.bucket, target.account_id, target.region, stackset=stackset
        )
    except ClientError as error:
        if error.operation_name == "HeadBucket" and error.response.get("Error", {}).get("Code") in {
            "404",
            "NoSuchBucket",
            "NotFound",
        }:
            return False
    except (BotoCoreError, guide.FleetManagerError, ValueError):
        pass
    else:
        return True
    raise guide.FleetManagerError(
        f"Could not verify the deployment bucket {target.bucket}. "
        f"Check account {target.account_id}, Region {target.region}, and s3:ListBucket access "
        f"for profile {target.profile} before resuming."
    ) from None


def _verified_bucket(session, target, stackset):
    bucket = guided_releases.verified_default_artifact_bucket(
        session, target.account_id, target.region, stackset=stackset
    )
    guide.require(
        bucket == target.bucket, "The bucket is still unverified for the selected profile"
    )
    wizard.print_wrapped(f"Verified {bucket}. Continuing installation setup.", color="32")
    return bucket


def _wait_for_bucket(cfn, session, target, stack_id, stackset):
    readback = "Bucket stack is complete. Verifying access"
    checks = 0

    def observe():
        nonlocal checks
        stack = _stack(cfn, target, stack_id)
        if stack.get("StackStatus") not in COMPLETE_STACK:
            return stack
        bucket = guided_releases.verified_default_artifact_bucket(
            session, target.account_id, target.region, stackset=stackset
        )
        if bucket == target.bucket:
            return {**stack, "verified_bucket": bucket}
        checks += 1
        return {**stack, "StackStatus": readback if checks < 3 else "Bucket access unverified"}

    pending = PENDING_STACK | {"REVIEW_IN_PROGRESS", readback, None}
    stack = _wait(observe, "StackStatus", pending, "Bucket stack status")
    status = stack.get("StackStatus")
    if status in pending:
        return None
    guide.require(
        stack.get("verified_bucket") == target.bucket,
        "The bucket is not ready for this profile. "
        "Check the stack status and this profile's S3 permissions before resuming.",
    )
    wizard.print_wrapped(f"Verified {target.bucket}. Continuing installation setup.", color="32")
    return target.bucket


def _review(cfn, target, operation, change, expected_template):
    identifier = change["ChangeSetId"]
    stack = _stack(cfn, target, change["StackId"])
    status = stack.get("StackStatus")
    upgrade = operation["upgrade"]
    guide.require(
        (upgrade and status in COMPLETE_STACK | {"UPDATE_ROLLBACK_COMPLETE"})
        or (not upgrade and status == "REVIEW_IN_PROGRESS"),
        "The bucket stack state changed. Check its status before applying anything.",
    )
    guide.require(
        not change.get("NextToken")
        and not change.get("Parameters")
        and not change.get("Capabilities")
        and not change.get("RoleARN")
        and not stack.get("RoleARN")
        and not change.get("NotificationARNs")
        and not change.get("Tags")
        and template_body(cfn, ChangeSetName=identifier) == expected_template,
        "The AWS change set differs from the expected OpenCDR bucket template",
    )
    changes = change.get("Changes", [])
    resources = {}
    for item in changes:
        resource = item.get("ResourceChange", {})
        name = resource.get("LogicalResourceId")
        resource_type = resource.get("ResourceType")
        guide.require(
            item.get("Type") == "Resource"
            and RESOURCE_TYPES.get(name) == resource_type
            and name not in resources,
            "The bucket change set contains an unexpected resource",
        )
        resources[name] = (
            resource.get("Action"),
            resource_type,
            resource.get("Replacement"),
        )
    expected_changes = (
        {"ArtifactBucketPolicy": ("Modify", "AWS::S3::BucketPolicy")}
        if upgrade
        else {name: ("Add", kind) for name, kind in RESOURCE_TYPES.items()}
    )
    guide.require(
        all(replacement in {None, "False"} for _, _, replacement in resources.values())
        and {name: values[:2] for name, values in resources.items()} == expected_changes,
        "The bucket change set contains an unexpected action or replacement",
    )
    return expected_changes


def _apply(cfn, session, target, draft, key, operation, change, template, stackset):
    changes = _review(cfn, target, operation, change, template)
    if operation["upgrade"]:
        guide.require(
            artifacts.bootstrap_upgrade_status(session, target.account_id, target.region)
            == "upgrade",
            "The bucket policy changed after preparation. Check the live bucket before continuing.",
        )
    wizard.heading("Verified deployment storage changes")
    wizard.print_wrapped(f"Change set {change['ChangeSetName']} · AWS account {target.account_id}")
    for name, (action, resource) in changes.items():
        wizard.print_wrapped(f"{action} {resource} ({name})")
    fresh = _review_status(cfn, target, operation)
    guide.require(
        fresh.get("ChangeSetId") == change["ChangeSetId"]
        and fresh.get("Status") == "CREATE_COMPLETE"
        and fresh.get("ExecutionStatus") == "AVAILABLE"
        and _review(cfn, target, operation, fresh, template) == changes,
        "The AWS bucket review changed before it could be applied",
    )
    if operation["upgrade"]:
        guide.require(
            artifacts.bootstrap_upgrade_status(session, target.account_id, target.region)
            == "upgrade",
            "The bucket policy changed before the change set could be applied",
        )
    record = _bind_operation(
        draft, key, target, operation, fresh["ChangeSetId"], fresh["StackId"], applying=True
    )
    target.change_set_arn = record["arn"]
    wizard.heading("Applying the AWS bucket changes")
    try:
        artifacts.execute_change(
            target,
            session,
            create_only=not operation["upgrade"],
            request_token=operation["name"].removeprefix("opencdr-bootstrap-"),
        )
    except ClientError as error:
        if access_denied(error):
            # AWS explicitly refused the pre-execution read or ExecuteChangeSet.
            # Keep the exact prepared change set for a later authorized resume.
            # Any uncertain acknowledgment keeps the read-only recovery marker.
            draft.remember(key, json.dumps(operation))
        raise
    return _wait_for_bucket(
        cfn, session, target, record["stack_id"], stackset or operation["upgrade"]
    )


def run(profile, account, region, *, stackset, draft, key):
    receipt = f"deployment-storage/{account}/{region}"
    result = _setup(profile, account, region, stackset=stackset, draft=draft, key=key)
    if result and receipt in draft.answers:
        draft.remember(receipt, "verified")
    return result


def _setup(profile, account, region, *, stackset, draft, key):
    """Use only the authorized install scope and its original storage operation."""
    guide.require(draft is not None, "Run the guided installer to track the bucket operation")
    guide.require(
        wizard.storage_setup_authorized(profile, account),
        "Resume the installation with deployment storage enabled for this profile and account.",
    )
    target = Namespace(
        profile=profile,
        account_id=account,
        region=region,
        stack=f"opencdr-artifacts-{region}",
        bucket=f"opencdr-artifacts-{account}-{region}",
    )
    session = guide.own_session(vars(target))
    cfn = aws_client(session, "cloudformation")
    template = artifacts.artifact_bucket_template(account, region)
    template_digest = digest(template)
    raw = draft.answers.get(key)
    operation = _operation(raw, template_digest) if raw else None
    stack = _stack(cfn, target, operation["stack_id"] if operation else None)
    status = stack.get("StackStatus")
    if operation and operation["applying"]:
        # An earlier execution may have lost its acknowledgment, even if AWS
        # still reports the change set as AVAILABLE. Never execute it again.
        return _wait_for_bucket(
            cfn, session, target, operation["stack_id"], stackset or operation["upgrade"]
        )
    if status in PENDING_STACK:
        wizard.heading("Waiting for the AWS bucket stack")
        verify_stackset = stackset or bool(operation and operation["upgrade"])
        return _wait_for_bucket(cfn, session, target, stack["StackId"], verify_stackset)

    if operation is None:
        upgrade = bool(stack and status != "REVIEW_IN_PROGRESS")
        if upgrade and not stackset:
            return _verified_bucket(session, target, stackset)
        if (
            upgrade
            and artifacts.bootstrap_upgrade_status(session, account, region) == "already-protected"
        ):
            return _verified_bucket(session, target, stackset)
        existing = _active_change_set(cfn, target) if stack else None
        guide.require(
            status != "REVIEW_IN_PROGRESS" or existing,
            "AWS shows a bucket stack awaiting review, but its original change set is unavailable",
        )
        if existing:
            wizard.print_wrapped("Found an existing AWS bucket change set. Checking its contents.")
        operation = {
            "name": existing or "opencdr-bootstrap-" + uuid.uuid4().hex,
            "upgrade": upgrade,
            "template_sha256": template_digest,
            "arn": None,
            "stack_id": None,
            "applying": False,
        }
        draft.remember(key, json.dumps(operation))

    change = _review_status(cfn, target, operation)
    verify_stackset = stackset or operation["upgrade"]
    if not change and operation["arn"]:
        wizard.print_wrapped(
            "AWS has not returned the prepared change set. Resume setup to check it again.",
            color="33",
        )
        return None
    prepared_here = False
    if not change:
        guide.require(
            not stack or operation["upgrade"],
            "The bucket stack exists, but its original change set could not be verified. "
            "Check CloudFormation before continuing.",
        )
        if not stack and not operation["upgrade"] and _ready_or_missing(session, target, stackset):
            wizard.print_wrapped(
                f"Verified {target.bucket}. Continuing installation setup.", color="32"
            )
            return target.bucket
        if raw:
            wizard.print_wrapped("Resuming preparation with the original request token.")
        wizard.review_storage(target, upgrade=operation["upgrade"])
        draft.remember(f"deployment-storage/{account}/{region}", "unconfirmed")
        prepared_here = True
        wizard.heading("Preparing the AWS bucket change set")
        target.upgrade_existing = operation["upgrade"]
        result = artifacts.prepare_bootstrap(
            target,
            session,
            request_token=operation["name"].removeprefix("opencdr-bootstrap-"),
            wait=False,
        )
        if result.get("state") == "already-protected":
            return _verified_bucket(session, target, stackset)
        operation = _bind_operation(
            draft, key, target, operation, result["change_set_arn"], result["stack_id"]
        )
    else:
        operation = _bind_operation(
            draft, key, target, operation, change["ChangeSetId"], change["StackId"]
        )

    change = _wait(
        lambda: _review_status(cfn, target, operation),
        "Status",
        PENDING_REVIEW | {None},
        "Bucket change set status",
    )
    if change.get("Status") in PENDING_REVIEW or not change:
        return None
    if change.get("ExecutionStatus") in {"EXECUTE_IN_PROGRESS", "EXECUTE_COMPLETE"}:
        return _wait_for_bucket(cfn, session, target, change["StackId"], verify_stackset)
    guide.require(
        change.get("Status") == "CREATE_COMPLETE" and change.get("ExecutionStatus") == "AVAILABLE",
        "AWS could not prepare or apply the bucket change set. "
        f"Check {target.stack} in {region} before resuming the installation.",
    )
    if not prepared_here:
        # Never ask for permission on an unverified, foreign change set.
        _review(cfn, target, operation, change, template)
        wizard.review_storage(target, upgrade=operation["upgrade"])
        draft.remember(f"deployment-storage/{account}/{region}", "unconfirmed")
    return _apply(cfn, session, target, draft, key, operation, change, template, stackset)

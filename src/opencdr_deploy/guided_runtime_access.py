"""Prepare narrowly reviewed Core ZIP access on an OpenCDR-owned bucket stack."""

import json
from argparse import Namespace
from copy import deepcopy

from botocore.exceptions import BotoCoreError, ClientError

from . import artifacts
from . import guided_bucket_setup as bucket
from . import guided_install as guide
from . import stackset_deploy as deploy
from .deployment_template import digest
from .detection_activation import template_body
from .fleet_api import FleetManagerError
from .stackset_runtime_access import guided_runtime_policy, is_guided_grant, require_runtime_readers

DRIFT = (
    "The deployment bucket or its policy differs from the reviewed OpenCDR stack. "
    "Ask the bucket owner to review ZIP access before deploying Core."
)
PENDING = (
    "Core ZIP access is unconfirmed. Check the original bucket change set in CloudFormation "
    "and resume this installation. Core deployment has not started."
)


def _target(scope):
    account, region = scope["artifact_bucket_owner"], scope["region"]
    name = artifacts._artifact_bucket_name(account, region)
    guide.require(
        scope["account_id"] == account and scope["artifact_bucket"] == name,
        "Only the original OpenCDR deployment bucket can receive guided ZIP access.",
    )
    return Namespace(
        account_id=account, region=region, bucket=name, stack=f"opencdr-artifacts-{region}"
    )


def reviewed_grant(native, access):
    """Validate the exact review used for both the approval screen and execution."""
    scope = native["scope"]
    target = _target(scope)
    statement = access.get("statement") if isinstance(access, dict) else None
    guide.require(
        native["operation"] == "create"
        and isinstance(access, dict)
        and set(access) == {"stack_id", "before_sha256", "after_sha256", "statement"}
        and bucket._arn(target, "stack", target.stack, access["stack_id"])
        and all(guide.matches(guide.SHA, access[k]) for k in ("before_sha256", "after_sha256"))
        and is_guided_grant(statement, scope)
        and statement["Resource"].partition("/")[2] == native["artifact"]["runtime_key"]
        and all(
            root.split(":")[4] in scope["target_account_id"]
            for root in statement["Principal"]["AWS"]
        ),
        "The Core ZIP access review does not match the selected accounts and package.",
    )
    return statement


def _policy(template):
    return template["Resources"]["ArtifactBucketPolicy"]["Properties"]["PolicyDocument"]


def _render(template, scope):
    policy = deepcopy(_policy(template))
    arn = f"arn:{deploy.partition(scope['region'])}:s3:::{scope['artifact_bucket']}"
    statements = policy["Statement"]
    statements[0]["Resource"] = [arn, arn + "/*"]
    for row in statements[1:3]:
        row["Resource"] = f"{arn}/{deploy.PREFIX}*"
    return policy


def _normalized(value):
    # S3 can reorder arrays and return a single principal/action as a scalar.
    if isinstance(value, dict):
        return {key: _normalized(v) for key, v in value.items()}
    if isinstance(value, list):
        if len(value) == 1 and isinstance(value[0], str):
            return value[0]
        return sorted((_normalized(v) for v in value), key=digest)
    return value


def _snapshot(cfn, s3, scope, target, stack, live):
    """Identify the physical bucket and reconstruct every allowed template byte."""
    stack_id = stack["StackId"]
    guide.require(
        stack.get("StackStatus") in bucket.COMPLETE_STACK
        and not any(stack.get(k) for k in ("RoleARN", "Parameters", "Tags", "NotificationARNs"))
        and any(
            r.get("OutputKey") == "ArtifactBucketName" and r.get("OutputValue") == target.bucket
            for r in stack.get("Outputs", [])
        ),
        DRIFT,
    )
    resource = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="ArtifactBucket")[
        "StackResourceDetail"
    ]
    guide.require(
        resource.get("StackId") == stack_id
        and resource.get("LogicalResourceId") == "ArtifactBucket"
        and resource.get("ResourceType") == "AWS::S3::Bucket"
        and resource.get("PhysicalResourceId") == target.bucket,
        DRIFT,
    )
    template = template_body(cfn, StackName=stack_id, TemplateStage="Original")
    expected = artifacts.artifact_bucket_template(target.account_id, target.region)
    try:
        rows = _policy(template)["Statement"]
    except (KeyError, TypeError):
        raise FleetManagerError(DRIFT) from None
    guide.require(
        isinstance(rows, list) and all(is_guided_grant(r, scope) for r in rows[3:]), DRIFT
    )
    _policy(expected)["Statement"].extend(rows[3:])
    guide.require(digest(template) == digest(expected), DRIFT)
    protections = expected["Resources"]["ArtifactBucket"]["Properties"]
    public = s3.get_public_access_block(**deploy.bucket_request(scope))
    guide.require(
        public.get("PublicAccessBlockConfiguration")
        == protections["PublicAccessBlockConfiguration"]
        and _normalized(live) == _normalized(_render(expected, scope)),
        DRIFT,
    )
    return expected


def _proposal(cfn, s3, native, target, live, expected_stack=None):
    scope, artifact = native["scope"], native["artifact"]
    stack = bucket._stack(cfn, target, expected_stack)
    guide.require(bool(stack), DRIFT)
    template = _snapshot(cfn, s3, scope, target, stack, live)
    before = digest(template)
    rendered = _render(template, scope)
    updated = guided_runtime_policy(rendered, scope, artifact)
    guide.require(updated != rendered, DRIFT)
    grant = updated["Statement"][-1]
    _policy(template)["Statement"].append(grant)
    require_runtime_readers(updated, scope, artifact)
    return {
        "stack_id": stack["StackId"],
        "before_sha256": before,
        "after_sha256": digest(template),
        "statement": grant,
    }, template


def _aws_error(error, target):
    operation = getattr(error, "operation_name", "the AWS request")
    return FleetManagerError(
        f"AWS could not confirm {operation} for {target.stack} in {target.region}. "
        "Check the deployment profile's CloudFormation and bucket policy permissions, "
        "then resume the original plan. Core deployment has not started."
    )


def prepare(native, profile):
    """Read-only. The subsequent Core review explicitly includes any additional grant."""
    scope = native["scope"]
    if set(scope["target_account_id"]) == {scope["artifact_bucket_owner"]}:
        return None
    target = _target(scope)
    try:
        session = deploy.client_session(profile, scope, None)
        s3 = session.client("s3", config=deploy.CONFIG)
        live = deploy.verify_bucket(s3, scope)
        try:
            require_runtime_readers(live, scope, native["artifact"])
        except FleetManagerError:
            pass
        else:
            return None
        cfn = session.client("cloudformation", config=deploy.CONFIG)
        return _proposal(cfn, s3, native, target, live)[0]
    except (BotoCoreError, ClientError) as error:
        raise _aws_error(error, target) from None


def _recheck(session, cfn, args, native):
    scope = native["scope"]
    guide.require(
        deploy.read_plan(args.plan, args.plan_sha256, applying=True) == native
        and deploy.source_template(args.directory, native["artifact"]["manifest_sha256"], scope)[0]
        == native["artifact"],
        "Core release or approved StackSet plan changed. Check the original installation.",
    )
    org = session.client("organizations", config=deploy.CONFIG)
    guide.require(
        deploy.verify_organization(org, scope) == native["organizational_parents"]
        and deploy.describe_set(cfn, scope) is None,
        "Organization membership or StackSet state changed before Core ZIP access was verified.",
    )


def _submit_once(path, marker, submit):
    """Record intent before dispatch. Never repeat a request with an uncertain outcome."""
    try:
        guide.private_write(path, marker)
    except FileExistsError:
        guide.require(guide.read_json(path, private=True) == marker, PENDING)
        return None
    try:
        return submit()
    except ClientError as error:
        # AWS explicitly rejected this request, so a corrected profile may retry.
        if bucket.access_denied(error) and guide.read_json(path, private=True) == marker:
            path.unlink()
        raise


def _terminal(target, state):
    raise FleetManagerError(
        f"The Core ZIP policy update for {target.stack} stopped ({state}). "
        "Core deployment has not started. Have the bucket owner check the change set and "
        "stack events before preparing a new review. Resuming will not retry this update."
    )


def _update(args, target, access, cfn, verify_original):
    token = args.review_sha256
    name = "opencdr-core-zip-" + token
    stack_id = access["stack_id"]
    operation = {"stack_id": stack_id, "name": name, "upgrade": True, "arn": None}
    prepare_path = guide.companion(args.plan, "core", "zip-prepare.json")
    change_path = guide.companion(args.plan, "core", "zip-change.json")
    execute_path = guide.companion(args.plan, "core", "zip-execute.json")
    marker = {"stack_id": stack_id, "review_sha256": token, "name": name}

    if execute_path.exists():
        saved = guide.read_json(execute_path, private=True)
        guide.require(
            saved == {**marker, "arn": saved.get("arn")}
            and bucket._arn(target, "changeSet", name, saved.get("arn")),
            PENDING,
        )
        return saved["arn"]

    template = verify_original()
    if not prepare_path.exists():
        guide.require(
            not bucket._active_changes(cfn, target) and not change_path.exists(),
            "Resolve the existing deployment bucket change set before updating Core ZIP access.",
        )
    result = _submit_once(
        prepare_path,
        marker,
        lambda: cfn.create_change_set(
            StackName=stack_id,
            ChangeSetName=name,
            ChangeSetType="UPDATE",
            ClientToken=token,
            Description="Allow selected StackSets roles to read one reviewed OpenCDR Core ZIP",
            TemplateBody=json.dumps(template, separators=(",", ":")),
        ),
    )
    if result is not None:
        guide.require(
            result.get("StackId") == stack_id
            and bucket._arn(target, "changeSet", name, result.get("Id")),
            PENDING,
        )
        guide.private_write(change_path, {**marker, "arn": result["Id"]})
    # A change set name is reusable. Never adopt a same-name replacement, even
    # when its visible template matches and our original creation response was lost.
    guide.require(
        change_path.exists(),
        f"The original change set ID for {target.stack} is missing. Have the bucket owner "
        "check the pending review in CloudFormation. Core deployment has not started. "
        "This installation cannot execute an unidentified change set.",
    )
    saved = guide.read_json(change_path, private=True)
    arn = operation["arn"] = saved.get("arn")
    guide.require(
        saved == {**marker, "arn": arn} and bucket._arn(target, "changeSet", name, arn), PENDING
    )
    change = bucket._wait(
        lambda: bucket._review_status(cfn, target, operation),
        "Status",
        bucket.PENDING_REVIEW | {None},
        "Preparing Core ZIP access",
    )
    if change.get("Status") in {"FAILED", "DELETE_COMPLETE", "DELETE_FAILED"}:
        _terminal(target, change["Status"])
    guide.require(
        change.get("Status") == "CREATE_COMPLETE" and change.get("ExecutionStatus") == "AVAILABLE",
        PENDING,
    )
    bucket._review(cfn, target, operation, change, template)
    original = template_body(cfn, ChangeSetName=arn, TemplateStage="Original")
    guide.require(digest(original) == access["after_sha256"], DRIFT)
    verify_original()
    # Executing an update invalidates the other reviews for the same stack.
    active = bucket._active_changes(cfn, target)
    guide.require(
        len(active) == 1
        and active[0].get("ChangeSetId") == arn
        and active[0].get("ExecutionStatus") == "AVAILABLE",
        "The bucket change sets changed. Check the original Core ZIP review and resolve "
        "any other pending reviews before resuming.",
    )
    _submit_once(
        execute_path,
        {**marker, "arn": arn},
        lambda: cfn.execute_change_set(ChangeSetName=arn, ClientRequestToken=token),
    )
    return arn


def _readback(cfn, s3, native, target, access, arn):
    scope = native["scope"]

    def observe():
        stack = bucket._stack(cfn, target, access["stack_id"])
        state = stack.get("StackStatus")
        if state in {
            "UPDATE_FAILED",
            "UPDATE_ROLLBACK_COMPLETE",
            "UPDATE_ROLLBACK_FAILED",
            "ROLLBACK_COMPLETE",
            "ROLLBACK_FAILED",
        }:
            _terminal(target, state)
        guide.require(state in bucket.PENDING_STACK | bucket.COMPLETE_STACK, PENDING)
        # Immediately after Execute, AWS can still show the previous complete stack.
        if state != "UPDATE_COMPLETE" or stack.get("ChangeSetId") not in (None, arn):
            return {"state": "waiting for the approved update"}
        if not stack.get("ChangeSetId"):
            operation = {
                "name": arn.split("/")[-2],
                "arn": arn,
                "stack_id": access["stack_id"],
            }
            change = bucket._review_status(cfn, target, operation)
            if change.get("ExecutionStatus") != "EXECUTE_COMPLETE":
                return {"state": "waiting for execution confirmation"}
        live = deploy.verify_bucket(s3, scope)
        template = _snapshot(cfn, s3, scope, target, stack, live)
        if digest(template) == access["before_sha256"]:
            return {"state": "waiting for updated policy"}
        guide.require(digest(template) == access["after_sha256"], DRIFT)
        grant = _policy(template)["Statement"].pop()
        guide.require(
            grant == access["statement"] and digest(template) == access["before_sha256"], DRIFT
        )
        require_runtime_readers(live, scope, native["artifact"])
        return {"state": "bucket policy verified"}

    result = bucket._wait(
        observe,
        "state",
        {
            "waiting for the approved update",
            "waiting for execution confirmation",
            "waiting for updated policy",
        },
        "Checking Core ZIP access",
    )
    guide.require(result.get("state") == "bucket policy verified", PENDING)


def ensure(args, native_args, access):
    """Apply only the approved policy delta, ahead of the StackSet submission claim."""
    native = deploy.read_plan(native_args.plan, native_args.plan_sha256, applying=True)
    reviewed_grant(native, access)
    scope = native["scope"]
    target = _target(scope)
    try:
        session = deploy.client_session(native_args.profile, scope, None)
        s3 = session.client("s3", config=deploy.CONFIG)
        cfn = session.client("cloudformation", config=deploy.CONFIG)

        def verify_original():
            _recheck(session, cfn, native_args, native)
            observed, template = _proposal(
                cfn, s3, native, target, deploy.verify_bucket(s3, scope), access["stack_id"]
            )
            guide.require(observed == access, DRIFT)
            return template

        arn = _update(args, target, access, cfn, verify_original)
        _readback(cfn, s3, native, target, access, arn)
        _recheck(session, cfn, native_args, native)
    except (ClientError, BotoCoreError) as error:
        raise _aws_error(error, target) from None

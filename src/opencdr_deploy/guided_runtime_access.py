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
    "and resume the original review."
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


def reviewed_grant(native, access, *, execution_role=None):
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
        and access["before_sha256"] != access["after_sha256"]
        and is_guided_grant(statement, scope)
        and isinstance(statement["Resource"], str)
        and statement["Resource"].partition("/")[2] == native["artifact"]["runtime_key"]
        and all(
            root.split(":")[4] in scope["target_account_id"]
            for root in statement["Principal"]["AWS"]
        )
        and (
            "ArnLike" in statement["Condition"]
            if execution_role is None
            else statement["Condition"].get("ArnEquals")
            == {
                "aws:PrincipalArn": [
                    execution_role.get(root.split(":")[4]) for root in statement["Principal"]["AWS"]
                ]
            }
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


def _proposal(cfn, s3, native, target, live, expected_stack=None, *, execution_role=None):
    scope, artifact = native["scope"], native["artifact"]
    stack = bucket._stack(cfn, target, expected_stack)
    guide.require(bool(stack), DRIFT)
    template = _snapshot(cfn, s3, scope, target, stack, live)
    before = digest(template)
    rendered = _render(template, scope)
    updated = guided_runtime_policy(rendered, scope, artifact, execution_role=execution_role)
    grant = updated["Statement"][-1] if updated != rendered else None
    if grant:
        _policy(template)["Statement"].append(grant)
    extra = native.get("temporary_reader")
    if extra:
        guide.require(execution_role and is_guided_grant(extra, scope), DRIFT)
        _policy(template)["Statement"].append(extra)
        guide.require(
            len(json.dumps(_render(template, scope), separators=(",", ":")).encode()) <= 20480,
            "The reviewed recovery grants exceed the S3 policy size limit.",
        )
    guide.require(grant or extra, DRIFT)
    require_runtime_readers(updated, scope, artifact, execution_role=execution_role)
    return {
        "stack_id": stack["StackId"],
        "before_sha256": before,
        "after_sha256": digest(template),
        "statement": grant,
        **({"temporary_reader": extra} if extra else {}),
    }, template


def _aws_error(error, scope):
    operation = getattr(error, "operation_name", "the AWS request")
    return FleetManagerError(
        f"AWS could not confirm {operation} for {scope['artifact_bucket']} in {scope['region']}. "
        "Check the deployment profile's CloudFormation and bucket policy permissions, "
        "then resume the original review."
    )


def prepare(native, profile):
    """Read-only. The subsequent Core review explicitly includes any additional grant."""
    return _prepare(native, profile, execution_role=None)


def _prepare(native, profile, *, execution_role):
    scope = native["scope"]
    if not set(scope["target_account_id"]) - {scope["artifact_bucket_owner"]}:
        return None
    target = _target(scope) if execution_role is None else None
    try:
        session = deploy.client_session(profile, scope, None)
        s3 = session.client("s3", config=deploy.CONFIG)
        live = deploy.verify_bucket(s3, scope)
        candidates = live
        if execution_role is None:
            # A previous recovery grant cannot vouch for a future StackSet's role.
            candidates = {
                "Statement": [
                    row
                    for row in live["Statement"]
                    if isinstance(row, dict)
                    and isinstance(row.get("Condition", {}), dict)
                    and "ArnEquals" not in row.get("Condition", {})
                ]
            }
        try:
            require_runtime_readers(
                candidates, scope, native["artifact"], execution_role=execution_role
            )
        except FleetManagerError:
            pass
        else:
            if not native.get("temporary_reader"):
                return None
        target = target or _target(scope)
        cfn = session.client("cloudformation", config=deploy.CONFIG)
        return _proposal(cfn, s3, native, target, live, execution_role=execution_role)[0]
    except (BotoCoreError, ClientError) as error:
        raise _aws_error(error, scope) from None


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
        "Have the bucket owner check the change set and "
        "stack events before preparing a new review. Resuming will not retry this update."
    )


def _update(args, target, access, cfn, verify_original, *, recovery=False):
    token = args.review_sha256
    name = ("opencdr-recovery-zip-" if recovery else "opencdr-core-zip-") + token
    stack_id = access["stack_id"]
    operation = {"stack_id": stack_id, "name": name, "upgrade": True, "arn": None}
    prefix = "recovery-zip" if recovery else "zip"
    prepare_path = guide.companion(args.plan, "core", f"{prefix}-prepare.json")
    change_path = guide.companion(args.plan, "core", f"{prefix}-change.json")
    execute_path = guide.companion(args.plan, "core", f"{prefix}-execute.json")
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
            Description=(
                "Review Core package access including temporary recovery ZIP and template reads"
                if access.get("temporary_reader")
                else "Allow selected StackSets roles to read one reviewed OpenCDR Core ZIP"
            ),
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
        "check the pending review in CloudFormation. "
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


def _readback(cfn, s3, native, target, access, arn, *, execution_role=None):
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
        for key in ("temporary_reader", "statement"):
            if access.get(key):
                guide.require(_policy(template)["Statement"].pop() == access[key], DRIFT)
        guide.require(digest(template) == access["before_sha256"], DRIFT)
        require_runtime_readers(live, scope, native["artifact"], execution_role=execution_role)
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

    def recheck(session, cfn):
        _recheck(session, cfn, native_args, native)

    _ensure(args, native, native_args.profile, access, recheck, execution_role=None)


def _ensure(args, native, profile, access, recheck, *, execution_role, admin_session=None):
    scope = native["scope"]
    try:
        session = deploy.client_session(profile, scope, admin_session)
        s3 = session.client("s3", config=deploy.CONFIG)
        cfn = session.client("cloudformation", config=deploy.CONFIG)
        if access is None:
            # An approval for already-existing access never authorizes an update.
            recheck(session, cfn)
            if execution_role:
                require_runtime_readers(
                    deploy.verify_bucket(s3, scope),
                    scope,
                    native["artifact"],
                    execution_role=execution_role,
                )
            recheck(session, cfn)
            return
        target = _target(scope)

        def verify_original():
            recheck(session, cfn)
            observed, template = _proposal(
                cfn,
                s3,
                native,
                target,
                deploy.verify_bucket(s3, scope),
                access["stack_id"],
                execution_role=execution_role,
            )
            guide.require(observed == access, DRIFT)
            return template

        arn = _update(
            args, target, access, cfn, verify_original, recovery=execution_role is not None
        )
        _readback(cfn, s3, native, target, access, arn, execution_role=execution_role)
        recheck(session, cfn)
    except (ClientError, BotoCoreError) as error:
        raise _aws_error(error, scope) from None


def _recovery_inputs(native, failed, role_name, access=None, temporary=None):
    scope = native["scope"]
    guide.require(
        native["operation"] == "create"
        and isinstance(failed, list)
        and failed
        and all(deploy.matches(deploy.ACCOUNT, a) for a in failed)
        and len(set(failed)) == len(failed)
        and set(failed).issubset(scope["target_account_id"])
        and deploy.matches(r"stacksets-exec-[0-9a-f]{32}", role_name),
        "Check the original failed StackSet members and generated execution role before recovery.",
    )
    members = sorted(set(failed) - {scope["artifact_bucket_owner"]})
    partition = deploy.partition(scope["region"])
    roles = {a: f"arn:{partition}:iam::{a}:role/{role_name}" for a in members}
    # This narrowed scope is only for ZIP policy evaluation, never StackSet submission.
    narrowed = native | {"scope": scope | {"target_account_id": members}}
    if temporary is not None:
        from . import recovery_reader

        guide.require(
            recovery_reader.matches(temporary, scope)
            and set(temporary["Principal"]["AWS"])
            <= {f"arn:{partition}:iam::{a}:root" for a in members}
            and set(temporary["Resource"])
            == {
                f"arn:{partition}:s3:::{scope['artifact_bucket']}/{native['artifact'][key]}"
                for key in ("runtime_key", "template_key")
            },
            DRIFT,
        )
        narrowed["temporary_reader"] = temporary
    if access is not None:
        guide.require(
            isinstance(access, dict) and access.get("temporary_reader") == temporary, DRIFT
        )
        if not temporary or access.get("statement") is not None:
            reviewed_grant(
                narrowed,
                {k: v for k, v in access.items() if k != "temporary_reader"},
                execution_role=roles,
            )
        else:
            target = _target(scope)
            guide.require(
                set(access)
                == {"stack_id", "before_sha256", "after_sha256", "statement", "temporary_reader"}
                and bucket._arn(target, "stack", target.stack, access["stack_id"])
                and all(
                    guide.matches(guide.SHA, access[k]) for k in ("before_sha256", "after_sha256")
                )
                and access["before_sha256"] != access["after_sha256"],
                DRIFT,
            )
    return narrowed, roles


def recovery_validate(native, failed, role_name, access, *, temporary=None):
    """Offline review of the proposed grant against the original members, role and ZIP."""
    _recovery_inputs(native, failed, role_name, access, temporary)


def recovery_prepare(native, profile, failed, role_name, *, temporary=None):
    """Read-only. Existing access on any verified bucket needs no policy delta."""
    narrowed, roles = _recovery_inputs(native, failed, role_name, temporary=temporary)
    return _prepare(narrowed, profile, execution_role=roles)


def recovery_ensure(
    args, native, profile, failed, role_name, access, recheck, *, temporary=None, admin_session=None
):
    """Use the current recovery approval and recheck the original failed StackSet."""
    guide.require(guide.matches(guide.SHA, args.review_sha256), "Check the recovery review digest.")
    guide.require(temporary is None or access is not None, DRIFT)
    narrowed, roles = _recovery_inputs(native, failed, role_name, access, temporary)

    def verify(_session, _cfn):
        guide.require(recheck() is not False, "The original failed StackSet changed.")

    _ensure(
        args, narrowed, profile, access, verify, execution_role=roles, admin_session=admin_session
    )

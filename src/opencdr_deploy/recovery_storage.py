"""Read-only evidence for retained Core storage after a failed StackSet rollout.

The caller pins the template, StackSet membership and STS identity. A historical
name or tag match never authorizes reading data, importing, or removing storage.
"""

from datetime import datetime

from botocore.exceptions import BotoCoreError, ClientError

from . import recovery_provenance, uninstall_safety
from . import stackset_deploy as deploy
from .detection_activation import template_body
from .fleet_api import FleetManagerError
from .stackset_activation import STACK_ID

_TABLE = "AWS::DynamoDB::Table"
_BUCKET = "AWS::S3::Bucket"
_NAMES = {_TABLE: "TableName", _BUCKET: "BucketName"}
_UUID = r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"
_UNVERIFIED = "Could not verify the original Core storage metadata. Review the failed stack."
_MISSING = "Original Core storage is missing or incomplete. Stop and review the failed stack."
_UNOWNED = "CloudFormation ownership is unconfirmed. Do not reuse the retained storage."
_ERRORS = (BotoCoreError, ClientError, KeyError, TypeError, ValueError, OSError, AttributeError)


def _require(ok):
    if not ok:
        raise FleetManagerError(_UNVERIFIED)


def _valid_name(kind, name):
    if kind == _TABLE:
        return deploy.matches(r"[a-zA-Z0-9_.-]{3,255}", name)
    return (
        deploy.matches(deploy.BUCKET, name)
        and not name.startswith(("opencdr-artifacts-", "xn--", "sthree-"))
        and not name.endswith(("-s3alias", "--ol-s3", "--x-s3", "--table-s3"))
    )


def _storage(session, account, region, template, stage):
    """Resolve only direct names and the pinned Core template's Fn::Sub variables."""
    _require(
        deploy.matches(deploy.ACCOUNT, account)
        and deploy.matches(deploy.REGION, region)
        and session.region_name == region
        and deploy.matches(deploy.STAGE, stage)
    )
    variables = {"Stage": stage, "AWS::AccountId": account, "AWS::Region": region}
    storage, fixed = {}, set()
    for logical, resource in template["Resources"].items():
        kind = resource["Type"]
        _require(kind != "AWS::DynamoDB::GlobalTable")
        if kind not in _NAMES:
            continue
        _require(
            deploy.matches(r"[A-Za-z][A-Za-z0-9]{0,254}", logical)
            and "Condition" not in resource
            and resource.get("DeletionPolicy") == resource.get("UpdateReplacePolicy") == "Retain"
        )
        props, field = resource.get("Properties", {}), _NAMES[kind]
        _require(isinstance(props, dict))
        name = None
        if field in props:
            name = props[field]
            if isinstance(name, dict):
                _require(set(name) == {"Fn::Sub"} and isinstance(name["Fn::Sub"], str))
                name = name["Fn::Sub"]
                for key, value in variables.items():
                    name = name.replace("${" + key + "}", value)
            _require(_valid_name(kind, name) and (kind, name) not in fixed)
            fixed.add((kind, name))
        storage[logical] = (kind, name)
    _require(storage)
    return storage


def _stack_name(stack_id, account, region):
    prefix = f"arn:{deploy.partition(region)}:cloudformation:{region}:{account}:stack/"
    _require(
        isinstance(stack_id, str)
        and stack_id.startswith(prefix)
        and deploy.matches(STACK_ID, stack_id.removeprefix(prefix))
    )
    return stack_id.split("/")[1]


def _mapping(cfn, account, region, stack_id, template, stage, storage, *, attached, rollback=False):
    stack_name = _stack_name(stack_id, account, region)
    response = cfn.describe_stacks(StackName=stack_id)
    stacks = response["Stacks"]
    _require(isinstance(stacks, list) and len(stacks) == 1 and response.get("NextToken") is None)
    stack = stacks[0]
    _require(
        stack["StackId"] == stack_id
        and stack["StackName"] == stack_name
        and not stack.get("ParentId")
        and not stack.get("RootId")
        and [p["ParameterValue"] for p in stack["Parameters"] if p["ParameterKey"] == "Stage"]
        == [stage]
    )
    if not attached:
        _require(stack["StackStatus"] == ("ROLLBACK_COMPLETE" if rollback else "DELETE_COMPLETE"))
        if rollback:
            _require(stack.get("EnableTerminationProtection") is False and not stack.get("RoleARN"))
        expected = template["Resources"]
        states = {"DELETE_SKIPPED"}
    elif stack["StackStatus"] == "IMPORT_COMPLETE":
        expected = {k: template["Resources"][k] for k in storage}
        states = {"IMPORT_COMPLETE"}
    else:
        _require(stack["StackStatus"] == "UPDATE_COMPLETE")
        expected = uninstall_safety._active_resources(stack, template)
        states = {"IMPORT_COMPLETE", "UPDATE_COMPLETE"}
    rows = deploy.pages(cfn.list_stack_resources, "StackResourceSummaries", StackName=stack_id)
    seen, physical, retained = set(), set(), {}
    for row in rows:
        logical, kind = row["LogicalResourceId"], row["ResourceType"]
        _require(
            logical not in seen
            and row.get("StackId", stack_id) == stack_id
            and row.get("StackName", stack_name) == stack_name
            and expected[logical]["Type"] == kind
        )
        seen.add(logical)
        if logical not in storage:
            if attached:
                _require(row["ResourceStatus"] in {"CREATE_COMPLETE", "UPDATE_COMPLETE"})
            else:
                _require(row["ResourceStatus"] in {"DELETE_COMPLETE", "CREATE_FAILED"})
                if rollback and row["ResourceStatus"] == "CREATE_FAILED":
                    _require(not row.get("PhysicalResourceId"))
            continue
        name, fixed = row["PhysicalResourceId"], storage[logical][1]
        _require(
            row["ResourceStatus"] in states
            and _valid_name(kind, name)
            and (fixed is None or name == fixed)
            and (kind, name) not in physical
        )
        physical.add((kind, name))
        retained[logical] = name
    _require(retained.keys() == storage.keys() and (not attached or seen == expected.keys()))
    return retained, stack


def _tag_map(tags):
    """Keep the three reserved tags together. Never combine two stacks' evidence."""
    _require(isinstance(tags, list))
    observed = {}
    for tag in tags:
        key, value = tag["Key"], tag["Value"]
        _require(isinstance(key, str) and isinstance(value, str) and key not in observed)
        observed[key] = value
    return observed


def _deployment(tags):
    return {k: v for k, v in _tag_map(tags).items() if k.lower().startswith("opencdr:")}


def _lineage(tags, stack_ids, logical):
    observed = _tag_map(tags)
    for stack_id in stack_ids:
        expected = {
            "aws:cloudformation:stack-id": stack_id,
            "aws:cloudformation:stack-name": stack_id.split("/")[1],
            "aws:cloudformation:logical-id": logical,
        }
        if all(k not in observed or observed[k] == v for k, v in expected.items()):
            return "match" if expected.keys() <= observed.keys() else "unconfirmed"
    raise FleetManagerError(_UNOWNED)


def _probe(client, kind, account, name):
    """Only a typed absence on the exact metadata call establishes a missing resource."""
    try:
        if kind == _TABLE:
            table = client.describe_table(TableName=name)["Table"]
            _require(isinstance(table, dict))
            return table
        tags = client.get_bucket_tagging(Bucket=name, ExpectedBucketOwner=account)["TagSet"]
        _require(isinstance(tags, list))
        return tags
    except ClientError as error:
        code = deploy.error_code(error)
        status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        if (
            kind == _TABLE
            and error.operation_name == "DescribeTable"
            and code == "ResourceNotFoundException"
            and status in (None, 400, 404)
        ):
            return None
        if kind == _BUCKET and error.operation_name == "GetBucketTagging" and status in (None, 404):
            if code == "NoSuchBucket":
                return None
            if code == "NoSuchTagSet":
                return []
        raise


def _evidence(client, kind, account, region, name, stack_ids, logical):
    value = _probe(client, kind, account, name)
    if value is None:
        return "", "unconfirmed", {}
    if kind == _TABLE:
        arn = f"arn:{deploy.partition(region)}:dynamodb:{region}:{account}:table/{name}"
        _require(
            value["TableName"] == name
            and value["TableArn"] == arn
            and value["TableStatus"] == "ACTIVE"
            and deploy.matches(_UUID, value["TableId"])
            and value.get("Replicas", []) == []
            and "GlobalTableVersion" not in value
        )
        tags = deploy.pages(client.list_tags_of_resource, "Tags", ResourceArn=arn)
        return value["TableId"], _lineage(tags, stack_ids, logical), _deployment(tags)

    response = client.get_bucket_location(Bucket=name, ExpectedBucketOwner=account)
    _require(
        "LocationConstraint" in response
        or response.get("ResponseMetadata", {}).get("HTTPStatusCode") == 200
    )
    location = response.get("LocationConstraint")
    resolved = "us-east-1" if location in (None, "") else location
    _require(("eu-west-1" if resolved == "EU" else resolved) == region)
    # These bucket-scoped reads expose no creation date or stable generation ID.
    return name, _lineage(value, stack_ids, logical), _deployment(value)


def _clients(session, storage):
    services = {_TABLE: "dynamodb", _BUCKET: "s3"}
    return {
        kind: session.client(services[kind], config=deploy.CONFIG)
        for kind in {kind for kind, _ in storage.values()}
    }


def _original(cfn, stack, template, account, region, stage, plan):
    scope, artifact = plan["scope"], plan["artifact"]
    expected = deploy.owned_tags(artifact, scope, plan["plan_id"], plan["plan_id"])
    values = {p["ParameterKey"]: p["ParameterValue"] for p in stack["Parameters"]}
    _require(
        plan["operation"] == "create"
        and account in scope["target_account_id"]
        and region == scope["region"]
        and stage == scope["stage"] == "prod"
        and _tag_map(stack["Tags"]) == expected
        and len(values) == len(stack["Parameters"])
        and values == deploy.expected_parameters(template, artifact)
        and deploy.digest(template_body(cfn, StackName=stack["StackId"], TemplateStage="Original"))
        == deploy.digest(template)
        == artifact["template_sha256"]
    )
    return expected


def _read(
    session,
    account,
    region,
    stack_id,
    template,
    stage,
    original_stack_id=None,
    *,
    origin=None,
    approved=None,
    only=None,
    rollback=False,
):
    try:
        stack_ids = [stack_id]
        if original_stack_id is not None:
            _stack_name(original_stack_id, account, region)
            _require(original_stack_id != stack_id)
            stack_ids.append(original_stack_id)
        storage = _storage(session, account, region, template, stage)
        cfn = session.client("cloudformation", config=deploy.CONFIG)
        names, stack = _mapping(
            cfn,
            account,
            region,
            stack_id,
            template,
            stage,
            storage,
            attached=original_stack_id is not None,
            rollback=rollback,
        )
        expected = None
        if origin:
            plan, role_name, role_id = origin
            expected = _original(cfn, stack, template, account, region, stage, plan)
        if only is not None:
            _require(origin and only in names)
            names = {only: names[only]}
        clients = _clients(session, storage)
        results = []
        for logical, name in sorted(names.items()):
            kind, fixed = storage[logical]
            identity, tags, deployment = _evidence(
                clients[kind], kind, account, region, name, stack_ids, logical
            )
            if expected and identity and deployment != expected:
                raise FleetManagerError(
                    f"{logical} · OpenCDR deployment tags differ from the saved plan. "
                    "Keep the resource and check the original deployment."
                )
            results.append(
                {
                    "logical_id": logical,
                    "type": kind,
                    "name": name,
                    "fixed": fixed is not None,
                    "exists": bool(identity),
                    "identity": identity,
                    "tags": tags,
                }
            )
            if approved and (proof := approved[logical].get("proof")):
                # The original AWS event need not remain in CloudTrail forever.
                # A new stack must independently map the same physical IDs.
                _require(identity and deploy.digest(deployment) == proof["tag_sha256"])
                if kind == _BUCKET and tags != "match":
                    stamp = recovery_provenance.bucket_stamp(clients[kind], name, region)
                    _require(stamp.isoformat() == proof["bucket_stamp"])
                results[-1].update(tags="history", proof=proof)
        if expected and all(row["exists"] for row in results):
            stamps = {}
            events = recovery_provenance.verify(
                session,
                account=account,
                region=region,
                stack_id=stack_id,
                rows=results,
                role_name=role_name,
                role_id=role_id,
                stamps=stamps,
            )
            for row in results:
                logical = row["logical_id"]
                row.update(
                    tags="history",
                    proof={
                        "event_id": events[logical],
                        "tag_sha256": deploy.digest(expected),
                        "bucket_stamp": stamps.get(logical),
                    },
                )
        return results
    except _ERRORS:
        raise FleetManagerError(_UNVERIFIED) from None


def inventory(
    session, *, account, region, stack_id, template, stage, origin=None, only=None, rollback=False
):
    """Return the failed stack's complete retention history and current metadata."""
    return _read(
        session,
        account,
        region,
        stack_id,
        template,
        stage,
        origin=origin,
        only=only,
        rollback=rollback,
    )


def _proof(row):
    if row["tags"] == "match":
        return "proof" not in row
    proof = row.get("proof")
    if not (
        row["tags"] == "history"
        and isinstance(proof, dict)
        and set(proof) == {"event_id", "tag_sha256", "bucket_stamp"}
        and deploy.matches(_UUID, proof["event_id"])
        and deploy.matches(deploy.HASH, proof["tag_sha256"])
    ):
        return False
    if row["type"] == _TABLE:
        return proof["bucket_stamp"] is None
    try:
        return datetime.fromisoformat(proof["bucket_stamp"]).utcoffset() is not None
    except (ValueError, TypeError):
        return False


def require_ownership(rows):
    """Require the complete fresh inventory, including generated names, before review.

    Never use persisted rows as authorization. The caller must re-read under the
    approved stack identity and compare the entire inventory to its original pin.
    """
    if not isinstance(rows, list) or not rows:
        raise FleetManagerError(_MISSING)
    fields = {"logical_id", "type", "name", "fixed", "exists", "identity", "tags"}
    if any(
        not isinstance(row, dict)
        or set(row) not in (fields, fields | {"proof"})
        or row["exists"] is not True
        for row in rows
    ):
        raise FleetManagerError(_MISSING)
    logicals, physical, identities = set(), set(), set()
    for row in rows:
        logical, kind, name = row["logical_id"], row["type"], row["name"]
        identity = row["identity"]
        if not (
            _proof(row)
            and type(row["fixed"]) is bool
            and deploy.matches(r"[A-Za-z][A-Za-z0-9]{0,254}", logical)
            and logical not in logicals
            and kind in (_TABLE, _BUCKET)
            and _valid_name(kind, name)
            and (kind, name) not in physical
            and (deploy.matches(_UUID, identity) if kind == _TABLE else identity == name)
            and (kind, identity) not in identities
        ):
            raise FleetManagerError(_UNOWNED)
        logicals.add(logical)
        physical.add((kind, name))
        identities.add((kind, identity))


def verify_attached(
    session, *, account, region, stack_id, template, stage, rows, original_stack_id
):
    """Recheck imported storage against the reviewed rows and original full template.

    The caller verifies the expected phase and the live template independently.
    Both import and update must keep every reviewed physical storage identity.
    """
    require_ownership(rows)
    _require(original_stack_id is not None)
    actual = _read(
        session,
        account,
        region,
        stack_id,
        template,
        stage,
        original_stack_id,
        approved={r["logical_id"]: r for r in rows},
    )
    require_ownership(actual)
    _require(actual == rows)

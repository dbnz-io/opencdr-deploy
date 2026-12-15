"""Recover one failed Core member through import, then an exact runtime update.

The guided caller opens the original pinned plan and materialized template and
checks the reviewer, roster, source ownership and artifact access at each write.
Neither a local journal entry nor a matching stack name authorizes a retry.
"""

from __future__ import annotations

import json
from copy import deepcopy
from datetime import datetime
from pathlib import Path

from botocore.exceptions import ClientError

from . import guided_install as guide
from . import recovery_storage, stackset_activation, uninstall_safety
from . import stackset_deploy as deploy
from .deployment_template import digest
from .detection_activation import template_body
from .fleet_api import FleetManagerError

RELEASE = "f7b106486b9250e89c29b011a69876a8ce6fab6be50b232144b633079ed6a379"
_TABLE = "AWS::DynamoDB::Table"
_BUCKET = "AWS::S3::Bucket"
_IDS = {_TABLE: "TableName", _BUCKET: "BucketName"}
_UUID = r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"
_CONFLICT = "Recovery evidence changed. Keep the original plan and inspect this member."
_ROUTE = "Review the ingestion bucket notification and original queue before recovery."
_UNKNOWN = (
    "Original CreateChangeSet response missing. Stop and review the original change set. "
    "Do not retry or execute it by name."
)


def _check(condition, message=_CONFLICT):
    if not condition:
        raise FleetManagerError(message)


def _import_template(template):
    # Retain the original parameter references and generated-name resources.
    # No queue or policy exists yet. Only the pinned UPDATE may introduce them.
    resources = {
        key: deepcopy(row) for key, row in template["Resources"].items() if row["Type"] in _IDS
    }
    _check(
        sum(row["Type"] == _TABLE for row in resources.values()) == 14
        and len(resources) == 18
        and all(
            row.get("DeletionPolicy") == row.get("UpdateReplacePolicy") == "Retain"
            and "Condition" not in row
            for row in resources.values()
        )
        and "IngestionBucket" in resources
    )
    ingestion = resources["IngestionBucket"]
    _check(ingestion.pop("DependsOn", None) == ["IngestionQueuePolicy"])
    _check(
        ingestion["Properties"].pop("NotificationConfiguration", None)
        == {
            "QueueConfigurations": [
                {
                    "Event": "s3:ObjectCreated:*",
                    "Queue": {"Fn::GetAtt": ["IngestionQueue", "Arn"]},
                    "Filter": {"S3Key": {"Rules": [{"Name": "prefix", "Value": "ingest/"}]}},
                }
            ]
        }
    )
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Stage": template["Parameters"]["Stage"]},
        "Resources": resources,
    }


def spec(*, plan, account, stack_id, inventory, template, review_sha256):
    """Derive a deterministic target from the original failed stack and approved evidence."""
    scope, artifact = plan["scope"], plan["artifact"]
    region = scope["region"]
    prefix = f"arn:aws:cloudformation:{region}:{account}:stack/"
    _check(
        plan["operation"] == "create"
        and account in scope["target_account_id"]
        and deploy.matches(deploy.ACCOUNT, account)
        and deploy.matches(deploy.REGION, region)
        and deploy.partition(region) == "aws"
        and deploy.matches(deploy.HASH, review_sha256)
        and isinstance(stack_id, str)
        and stack_id.startswith(prefix)
        and deploy.matches(stackset_activation.STACK_ID, stack_id.removeprefix(prefix))
        and scope["stage"] == artifact["parameters"]["Stage"] == "prod"
        and artifact["manifest_sha256"] == RELEASE
        and digest(template) == artifact["template_sha256"]
        and deploy.matches(deploy.BUCKET, scope["artifact_bucket"])
        and artifact["parameters"]["ArtifactBucket"] == scope["artifact_bucket"]
        and artifact["template_key"]
        == f"{deploy.PREFIX}opencdr/1.3.1/{RELEASE}/templates/{digest(template)}.json"
    )
    recovery_storage.require_ownership(inventory)
    imports = _import_template(template)
    _check(
        {row["logical_id"]: row["type"] for row in inventory}
        == {key: item["Type"] for key, item in imports["Resources"].items()}
    )
    target = {
        "review_sha256": review_sha256,
        "native_sha256": digest(plan),
        "source_stack_id": stack_id,
        "account_id": account,
        "region": region,
        "stage": scope["stage"],
        "inventory": deepcopy(inventory),
        "template_sha256": artifact["template_sha256"],
        "import_sha256": digest(imports),
        "template_url": deploy.template_url(scope, artifact["template_key"]),
        "parameters": deploy.expected_parameters(template, artifact),
    }
    name = f"StackSet-{scope['stack_set_name']}-recovery-{digest(target)[:16]}"
    _check(deploy.matches(deploy.STACK_NAME, name) and name != stack_id.split("/")[1])
    return {**target, "stack_name": name}


def _path(journal, phase, step):
    return Path(f"{journal}.{phase}.{step}.json")


def _load(journal, target, phase, step):
    try:
        data = guide.read_json(_path(journal, phase, step), private=True)
    except FileNotFoundError:
        return None
    _check(data.get("spec_sha256") == digest(target) and data.get("phase") == phase)
    return data


def _save(journal, target, phase, step, data):
    # O_EXCL and fsync precede transport. A lost acknowledgment is read-only on resume.
    guide.private_write(
        _path(journal, phase, step),
        {**data, "phase": phase, "spec_sha256": digest(target)},
    )


def _name(target, phase):
    return f"opencdr-recovery-{phase}-{digest(target)[:32]}"


def _ids(target, phase, stack_id, change_id):
    prefix = f"arn:aws:cloudformation:{target['region']}:{target['account_id']}:"
    _check(
        deploy.matches(f"{prefix}stack/{target['stack_name']}/{_UUID}", stack_id)
        and deploy.matches(f"{prefix}changeSet/{_name(target, phase)}/{_UUID}", change_id)
        and stack_id != target["source_stack_id"]
    )
    return {"stack_id": stack_id, "change_set_id": change_id}


def _completed(journal, target, phase):
    saved = _load(journal, target, phase, "verified")
    if saved is None:
        return None
    prepared = _load(journal, target, phase, "prepared")
    executed = _load(journal, target, phase, "execute")
    claimed = _load(journal, target, phase, "create")
    stamp = saved.get("last_updated")
    if phase == "update":
        try:
            _check(datetime.fromisoformat(stamp).tzinfo is not None)
        except (ValueError, TypeError):
            raise FleetManagerError(_CONFLICT) from None
    else:
        _check(stamp is None)
    ids = _ids(target, phase, saved.get("stack_id"), saved.get("change_set_id"))
    pin = {"spec_sha256": digest(target), "phase": phase}
    _check(
        claimed
        and deploy.matches(deploy.HASH, claimed.get("request_sha256"))
        and prepared == {**pin, **ids}
        and deploy.matches(deploy.HASH, saved.get("changes_sha256"))
        and executed == {**prepared, "changes_sha256": saved["changes_sha256"]}
        and saved == {**executed, "last_updated": stamp}
    )
    return saved["stack_id"]


def imported_stack(journal, spec):
    """Return a local historical ID only after the import and storage readback succeeded."""
    return _completed(journal, spec, "import")


def updated_stack(journal, spec):
    """Return a local historical ID only for the same imported and updated stack."""
    stack_id = _completed(journal, spec, "update")
    _check(stack_id is None or stack_id == imported_stack(journal, spec))
    return stack_id


def _storage(target):
    return {row["logical_id"]: row["name"] for row in target["inventory"]}


def _queue_arn(cfn, target, stack_id, state):
    detail = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="IngestionQueue")[
        "StackResourceDetail"
    ]
    region, account = target["region"], target["account_id"]
    prefix = f"https://sqs.{region}.amazonaws.com/{account}/"
    url = detail.get("PhysicalResourceId")
    _check(
        detail["StackId"] == stack_id
        and detail["LogicalResourceId"] == "IngestionQueue"
        and detail["ResourceType"] == "AWS::SQS::Queue"
        and detail["ResourceStatus"] == state
        and isinstance(url, str)
        and url.startswith(prefix)
        and deploy.matches(r"[A-Za-z0-9_-]{1,80}", url.removeprefix(prefix)),
        _ROUTE,
    )
    return f"arn:aws:sqs:{region}:{account}:{url.removeprefix(prefix)}"


def _notifications(session, cfn, target, *, updated=None):
    """Never overwrite a new bucket policy, a live queue or any other notification route."""
    s3 = session.client("s3", config=deploy.CONFIG)
    account = target["account_id"]
    if not updated:
        for row in target["inventory"]:
            if row["type"] == _BUCKET:
                try:
                    s3.get_bucket_policy(Bucket=row["name"], ExpectedBucketOwner=account)
                except ClientError as error:
                    if deploy.error_code(error) == "NoSuchBucketPolicy":
                        continue
                    raise
                raise FleetManagerError("Resolve the existing bucket policy before recovery.")
    result = s3.get_bucket_notification_configuration(
        Bucket=_storage(target)["IngestionBucket"], ExpectedBucketOwner=account
    )
    _check(result.get("ResponseMetadata", {}).get("HTTPStatusCode") == 200, _ROUTE)
    routes = {key: value for key, value in result.items() if key != "ResponseMetadata"}
    if not routes and not updated:
        return
    _check(
        set(routes) == {"QueueConfigurations"} and len(routes["QueueConfigurations"]) == 1, _ROUTE
    )
    entry = routes["QueueConfigurations"][0]
    queue = _queue_arn(
        cfn,
        target,
        updated or target["source_stack_id"],
        "CREATE_COMPLETE" if updated else "DELETE_COMPLETE",
    )
    _check(
        set(entry) <= {"Id", "QueueArn", "Events", "Filter"}
        and entry.get("QueueArn") == queue
        and entry.get("Events") == ["s3:ObjectCreated:*"]
        and any(
            entry.get("Filter") == {"Key": {"FilterRules": [{"Name": prefix, "Value": value}]}}
            for prefix in ("Prefix", "prefix")
            for value in ("ingest/", "ingest%2F", "ingest%2f")
        ),
        _ROUTE,
    )
    if not updated:
        # A missing GetQueueUrl result alone may also indicate missing permission.
        name = queue.rsplit(":", 1)[1]
        sqs = session.client("sqs", config=deploy.CONFIG)
        result = sqs.list_queues(QueueNamePrefix=name, MaxResults=1000)
        _check(
            result.get("ResponseMetadata", {}).get("HTTPStatusCode") == 200
            and not result.get("NextToken")
            and result.get("QueueUrls", []) == [],
            _ROUTE,
        )


def _parameters(rows):
    values = {row["ParameterKey"]: row["ParameterValue"] for row in rows}
    _check(len(values) == len(rows) and all(not row.get("UsePreviousValue") for row in rows))
    return values


def _clean(stack):
    _check(
        not any(
            stack.get(key)
            for key in (
                "RoleARN",
                "NotificationARNs",
                "ParentId",
                "RootId",
                "Tags",
                "ParentChangeSetId",
                "IncludeNestedStacks",
                "ImportExistingResources",
                "DeploymentMode",
                "DeploymentConfig",
                "RetainExceptOnCreate",
            )
        )
        and stack.get("OnStackFailure") in (None, "ROLLBACK")
        and not stack.get("RollbackConfiguration", {}).get("RollbackTriggers")
    )


def _attachment(session, cfn, target, template, phase, ids):
    stack_id = ids["stack_id"]
    stack = guide.described_stack(cfn, stack_id)
    _check(
        stack
        and stack["StackId"] == stack_id
        and stack["StackName"] == target["stack_name"]
        and stack["StackStatus"] == phase.upper() + "_COMPLETE"
        and stack.get("ChangeSetId") == ids["change_set_id"]
        and _parameters(stack["Parameters"]) == _values(target, phase)
        and digest(template_body(cfn, StackName=stack_id, TemplateStage="Original"))
        == _pin(target, phase)
    )
    _clean(stack)
    recovery_storage.verify_attached(
        session,
        account=target["account_id"],
        region=target["region"],
        stack_id=stack_id,
        stage=target["stage"],
        rows=target["inventory"],
        template=template,
        original_stack_id=target["source_stack_id"],
    )
    for item in target["inventory"]:
        logical = item["logical_id"]
        drift = cfn.detect_stack_resource_drift(StackName=stack_id, LogicalResourceId=logical)[
            "StackResourceDrift"
        ]
        _check(
            drift["StackId"] == stack_id
            and drift["ResourceType"] == item["type"]
            and drift["LogicalResourceId"] == logical
            and drift["PhysicalResourceId"] == item["name"]
            and drift["StackResourceDriftStatus"] == "IN_SYNC"
            and not drift.get("PropertyDifferences"),
            "Imported storage drift or identity mismatch. Stop and review before continuing.",
        )
    _notifications(session, cfn, target, updated=stack_id if phase == "update" else None)
    # Drift inspection itself can refresh the last-checked timestamp.
    after = guide.described_stack(cfn, stack_id)
    _check(after is not None)
    for record in (stack, after):
        record.pop("DriftInformation", None)
    _check(after == stack)
    return stack["LastUpdatedTime"].isoformat() if phase == "update" else None


def _pin(target, phase):
    return target["import_sha256" if phase == "import" else "template_sha256"]


def _values(target, phase):
    return {"Stage": target["stage"]} if phase == "import" else target["parameters"]


def _client(session, target, template):
    _check(
        session.region_name == target["region"]
        and digest(template) == target["template_sha256"]
        and digest(_import_template(template)) == target["import_sha256"]
    )
    stackset_activation.caller_identity(session, target["account_id"], target["region"])
    return session.client("cloudformation", config=deploy.CONFIG)


def verify_updated(session, spec, *, template, journal):
    """Recheck the exact completed runtime, resource inventory and storage before rejoin."""
    cfn = _client(session, spec, template)
    stack = updated_stack(journal, spec)
    _check(stack is not None)
    saved = _load(journal, spec, "update", "verified")
    _check(_attachment(session, cfn, spec, template, "update", saved) == saved["last_updated"])
    return stack


def updated_at(journal, spec):
    if updated_stack(journal, spec) is None:
        return None
    return _load(journal, spec, "update", "verified")["last_updated"]


def _request(target, template, phase, stack_id):
    request = {
        "StackName": stack_id or target["stack_name"],
        "ChangeSetName": _name(target, phase),
        "ChangeSetType": phase.upper(),
        "Description": f"OpenCDR {phase} {digest(target)}",
        "ClientToken": digest([target, phase, "prepare"]),
        "Parameters": [
            {"ParameterKey": key, "ParameterValue": value}
            for key, value in sorted(_values(target, phase).items())
        ],
    }
    if phase == "import":
        body = json.dumps(_import_template(template), sort_keys=True, separators=(",", ":"))
        _check(len(body.encode()) <= 51_200)
        request.update(
            TemplateBody=body,
            ResourcesToImport=[
                {
                    "LogicalResourceId": row["logical_id"],
                    "ResourceType": row["type"],
                    "ResourceIdentifier": {_IDS[row["type"]]: row["name"]},
                }
                for row in target["inventory"]
            ],
        )
    else:
        request.update(TemplateURL=target["template_url"], Capabilities=["CAPABILITY_NAMED_IAM"])
    return request


def _changes(target, template, request, rows):
    """Everything imported must keep its identity. Reject even conditional replacement."""
    names = _storage(target)
    importing = request["ChangeSetType"] == "IMPORT"
    desired = uninstall_safety._active_resources(request, template)
    expected = set(names) if importing else (set(desired) - set(names)) | {"IngestionBucket"}
    seen = set()
    for change in rows:
        row = change["ResourceChange"]
        key = row["LogicalResourceId"]
        _check(
            change["Type"] == "Resource"
            and key in expected
            and key not in seen
            and row["ResourceType"] == desired[key]["Type"]
            and row.get("Replacement") in (None, "False")
            and row.get("PolicyAction") is None
            and not row.get("ChangeSetId"),
            "Refusing a recovery change that could replace or remove existing resources.",
        )
        seen.add(key)
        if importing:
            _check(row["Action"] == "Import" and row.get("PhysicalResourceId") == names[key])
        elif key == "IngestionBucket":
            _check(
                row["Action"] == "Modify"
                and row.get("PhysicalResourceId") == names[key]
                and row.get("Scope") == ["Properties"]
                and row.get("Replacement") == "False"
                and row.get("Details")
                and all(
                    detail["Target"].get("Attribute") == "Properties"
                    and detail["Target"].get("Name") == "NotificationConfiguration"
                    and detail["Target"].get("RequiresRecreation") == "Never"
                    for detail in row["Details"]
                ),
                _ROUTE,
            )
        else:
            _check(row["Action"] == "Add" and not row.get("PhysicalResourceId"))
    _check(seen == expected)
    return digest(rows)


def _available(cfn, target, template, request, ids):
    """Return the exact change digest, or None while its creation is pending."""
    phase = request["ChangeSetType"].lower()
    query = {"StackName": ids["stack_id"], "ChangeSetName": ids["change_set_id"]}
    rows, tokens = [], set()
    while True:
        page = cfn.describe_change_set(**query)
        _check(
            page["StackId"] == ids["stack_id"]
            and page["StackName"] == target["stack_name"]
            and page["ChangeSetId"] == ids["change_set_id"]
            and page["ChangeSetName"] == request["ChangeSetName"]
            and page["Description"] == request["Description"]
        )
        if not tokens and page["Status"] in {"CREATE_PENDING", "CREATE_IN_PROGRESS"}:
            return None
        _clean(page)
        _check(
            page["Status"] == "CREATE_COMPLETE"
            and page["ExecutionStatus"] == "AVAILABLE"
            and _parameters(page["Parameters"]) == _values(target, phase)
            and page.get("Capabilities", []) == request.get("Capabilities", [])
        )
        rows.extend(page["Changes"])
        token = page.get("NextToken")
        if token is None:
            break
        _check(isinstance(token, str) and token and token not in tokens and len(tokens) < 30)
        tokens.add(token)
        query["NextToken"] = token
    query.pop("NextToken", None)
    _check(digest(template_body(cfn, TemplateStage="Original", **query)) == _pin(target, phase))
    return _changes(target, template, request, rows)


def _ready(session, cfn, target, template, journal, phase, ids):
    """Repeat the preconditions after approval, before claiming a write."""
    if phase == "import":
        stack = guide.described_stack(cfn, target["stack_name"])
        if ids:
            _check(
                stack
                and stack["StackId"] == ids["stack_id"]
                and stack["StackStatus"] == "REVIEW_IN_PROGRESS"
            )
            _clean(stack)
        else:
            _check(stack is None, "A stack already uses the recovery name. Do not reuse it.")
        _notifications(session, cfn, target)
        if not ids:
            return
        stack_id = ids["stack_id"]
    else:
        prior = _load(journal, target, "import", "verified")
        _check(prior and prior["stack_id"] == imported_stack(journal, target))
        _attachment(session, cfn, target, template, "import", prior)
        stack_id = prior["stack_id"]
    changes = deploy.pages(cfn.list_change_sets, "Summaries", StackName=stack_id)
    active = [
        row["ChangeSetId"]
        for row in changes
        if row["ExecutionStatus"] not in {"EXECUTE_COMPLETE", "OBSOLETE"}
    ]
    _check(
        active == ([ids["change_set_id"]] if ids else []),
        "Another change set or incomplete operation blocks recovery.",
    )


def _approve(approve, target, phase, stack_id, ids, changes=None):
    review = {
        "action": "execute" if ids else "prepare",
        "phase": phase,
        "account_id": target["account_id"],
        "region": target["region"],
        "stage": target["stage"],
        "stack_name": target["stack_name"],
        "stack_id": ids["stack_id"] if ids else stack_id,
        "change_set_name": _name(target, phase),
        "change_set_id": ids["change_set_id"] if ids else None,
        "template_sha256": _pin(target, phase),
        "review_sha256": target["review_sha256"],
        "storage": deepcopy(target["inventory"]),
        "effect": (
            "Import 14 retained tables and 4 buckets into a new prod stack. No runtime yet."
            if phase == "import"
            else "Add the reviewed Core runtime, IAM roles and bucket policies. Restore only the "
            "ingest/ queue notification. This can start processing events and incur charges."
        ),
    }
    if changes:
        review["changes_sha256"] = changes
    _check(approve(review) is True, "No approval recorded for this step")


def _pending(phase, stack_id=None):
    return {"state": "pending", "phase": phase, "stack_id": stack_id}


def _advance(session, target, template, journal, approve, recheck):
    cfn = _client(session, target, template)
    stack_id = imported_stack(journal, target)
    if updated_stack(journal, target):
        verify_updated(session, target, template=template, journal=journal)
        return {
            "state": "verified",
            "phase": "update",
            "stack_id": stack_id,
            "last_updated": updated_at(journal, target),
        }
    phase = "update" if stack_id else "import"
    request = _request(target, template, phase, stack_id)
    claim = _load(journal, target, phase, "create")
    prepared = _load(journal, target, phase, "prepared")
    executed = _load(journal, target, phase, "execute")
    if claim is None:
        _check(not prepared and not executed)
        _ready(session, cfn, target, template, journal, phase, None)
        _approve(approve, target, phase, stack_id, None)
        _check(recheck() is not False)
        _ready(session, cfn, target, template, journal, phase, None)
        _save(journal, target, phase, "create", {"request_sha256": digest(request)})
        response = cfn.create_change_set(**request)
        ids = _ids(target, phase, response["StackId"], response["Id"])
        _check(stack_id in (None, ids["stack_id"]))
        _save(journal, target, phase, "prepared", ids)
        return _pending(phase, ids["stack_id"])
    _check(claim.get("request_sha256") == digest(request))
    if prepared is None:
        # DescribeChangeSet cannot prove the original client token or execution role.
        # Never adopt an operation by name, even if its visible contents match.
        raise FleetManagerError(_UNKNOWN)
    ids = _ids(target, phase, prepared["stack_id"], prepared["change_set_id"])
    _check(stack_id in (None, ids["stack_id"]))
    stack_id = ids["stack_id"]
    if executed is None:
        changes = _available(cfn, target, template, request, ids)
        if changes is None:
            return _pending(phase, stack_id)
        _ready(session, cfn, target, template, journal, phase, ids)
        _approve(approve, target, phase, stack_id, ids, changes)
        _check(recheck() is not False)
        _ready(session, cfn, target, template, journal, phase, ids)
        _check(_available(cfn, target, template, request, ids) == changes)
        execution = {**ids, "changes_sha256": changes}
        _save(journal, target, phase, "execute", execution)
        cfn.execute_change_set(
            StackName=stack_id,
            ChangeSetName=ids["change_set_id"],
            ClientRequestToken=digest([target, phase, execution]),
        )
        return _pending(phase, stack_id)
    _check(all(executed.get(key) == value for key, value in ids.items()))
    stack = guide.described_stack(cfn, stack_id)
    _check(stack and stack["StackId"] == stack_id)
    status = stack["StackStatus"]
    if status in {
        "REVIEW_IN_PROGRESS" if phase == "import" else "IMPORT_COMPLETE",
        phase.upper() + "_IN_PROGRESS",
        "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS",
    }:
        return _pending(phase, stack_id)
    _check(
        status == phase.upper() + "_COMPLETE",
        "Recovery did not complete. Inspect the original stack and keep its storage.",
    )
    updated = _attachment(session, cfn, target, template, phase, ids)
    _save(journal, target, phase, "verified", {**executed, "last_updated": updated})
    if phase == "import":
        return _pending("update", stack_id)
    return {"state": "verified", "phase": phase, "stack_id": stack_id, "last_updated": updated}


def advance(session, spec, *, template, journal, approve, recheck):
    """Perform at most one approved write. Never resubmit an unconfirmed call."""
    try:
        return _advance(session, deepcopy(spec), deepcopy(template), journal, approve, recheck)
    except (KeyError, ValueError, TypeError, AttributeError, IndexError):
        raise FleetManagerError(_CONFLICT) from None

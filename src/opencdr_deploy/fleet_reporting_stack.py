"""Plan, approve and resume a workspace's deterministic Fleet reporting stack."""

import json
import re
import time
from pathlib import Path
from uuid import uuid4

from botocore.exceptions import BotoCoreError, ClientError

from . import guided_install as guide
from .core_console_observer import _trust
from .deployment_template import digest
from .detection_activation import template_body
from .fleet_api import FleetManagerError, aws_client, verify_account
from .fleet_control_plane import _outputs
from .fleet_reporting import from_template, merge_manifest
from .fleet_reporting_template import build

_STABLE = {"CREATE_COMPLETE", "UPDATE_COMPLETE"}
_RUNNING = {"CREATE_IN_PROGRESS", "UPDATE_IN_PROGRESS", "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS"}
_CHANGED = "Fleet reporting changed or belongs to another workspace. Review the original stack."
_UNSAFE = "The AWS change set differs from the approved Fleet reporting plan. Nothing was applied."
_UNKNOWN = "Could not verify Fleet reporting. Check the original AWS operation and saved receipt."
_UUID = r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}"


def reporting_stack_name(observer_arn, external_id):
    guide.require(
        guide.matches(guide.CONSOLE_ROLE, observer_arn)
        and guide.matches(guide.CONSOLE_EXTERNAL_ID, external_id),
        "Use the verified Fleet workspace role and external ID.",
    )
    return "opencdr-fleet-report-" + digest([observer_arn, external_id])[:40]


class _Workspace:
    def __init__(self, target, observer, bootstrap, external, journal, session):
        self.name = reporting_stack_name(observer, external)
        self.bucket = "ocdr-report-" + self.name[-40:]
        self.prefix = f"{journal}.{self.name[-40:]}.report"
        self.owner = {
            "account_id": target["account_id"],
            "home_region": target["region"],
            "stage": target["stage"],
        }
        guide.require(
            guide.matches(guide.CONSOLE_ROLE, bootstrap)
            and observer.split(":")[4] == target["account_id"]
            and guide.matches(guide.CONSOLE_REGION, target["region"])
            and guide.matches(guide.CONSOLE_STAGE, target["stage"]),
            _CHANGED,
        )
        self.observer, self.bootstrap, self.external = observer, bootstrap, external
        if session is None:
            session = guide.own_session(target)
        else:
            verify_account(session, target["account_id"])
        guide.require(session.region_name == target["region"], _CHANGED)
        self.cfn, self.iam = aws_client(session, "cloudformation"), aws_client(session, "iam")
        self.arn = f"arn:aws:cloudformation:{target['region']}:{target['account_id']}:"
        self.binding = digest([self.owner, observer, bootstrap, external, self.live_observer()])

    def live_observer(self):
        name = self.observer.rsplit("/", 1)[-1]
        role = self.iam.get_role(RoleName=name)["Role"]
        guide.require(
            role.get("Arn") == self.observer
            and role.get("RoleId")
            and role.get("AssumeRolePolicyDocument") == _trust(self.bootstrap, self.external),
            "The Fleet observer trust does not match this workspace. Verify the connection first.",
        )
        return role["RoleId"]

    def read(self, key):
        path = Path(f"{self.prefix}.{key}.json")
        if path.exists() or path.is_symlink():
            return guide.read_json(path, private=True)
        return None

    def reserve(self, key, value):
        # Exclusive, immutable receipts fence concurrent and interrupted writes.
        guide.private_write(f"{self.prefix}.{key}.json", value)

    def verify_template(self, template):
        resources = template["Resources"]
        env = resources["Collector"]["Properties"]["Environment"]["Variables"]
        manifest = from_template(template)
        expected = build(
            manifest,
            self.bootstrap,
            self.observer,
            self.external,
            drift_enabled=env["DRIFT_ENABLED"] == "true",
        )
        guide.require(
            manifest["deployment"] == self.owner
            and resources["ReportBucket"]["Properties"]["BucketName"] == self.bucket
            and not template.get("Parameters")
            and digest(template) == digest(expected),
            _CHANGED,
        )
        return manifest

    def check_id(self, stack_id):
        prefix = self.arn + "stack/" + self.name + "/"
        guide.require(guide.matches(re.escape(prefix) + _UUID, stack_id), _CHANGED)

    def inspect(self):
        guide.require(
            self.binding
            == digest(
                [self.owner, self.observer, self.bootstrap, self.external, self.live_observer()]
            ),
            _CHANGED,
        )
        stack = guide.described_stack(self.cfn, self.name)
        anchor = self.read("stack")
        if stack is None:
            guide.require(anchor is None, _CHANGED)
            return None, None
        self.check_id(stack["StackId"])
        guide.require(
            anchor == {"binding": self.binding, "stack_id": stack["StackId"]}
            and stack["StackName"] == self.name
            and not stack.get("RoleARN")
            and not stack.get("Parameters"),
            _CHANGED,
        )
        status = stack["StackStatus"]
        if status in _RUNNING or status == "REVIEW_IN_PROGRESS":
            return stack, None
        guide.require(status in _STABLE, _UNKNOWN)
        template = template_body(self.cfn, StackName=stack["StackId"], TemplateStage="Original")
        self.verify_template(template)
        receipt = self.read(digest(template) + ".execute")
        guide.require(
            receipt
            and receipt.get("stack_id") == stack["StackId"]
            and receipt.get("binding") == self.binding
            and receipt.get("template_sha256") == digest(template)
            and stack.get("ChangeSetId", receipt["change_set_arn"]) == receipt["change_set_arn"],
            _CHANGED,
        )
        outputs = _outputs(stack)
        rows = self.cfn.describe_stack_resources(StackName=stack["StackId"])["StackResources"]
        ids = {r["LogicalResourceId"]: r["PhysicalResourceId"] for r in rows}
        resources = template["Resources"]
        guide.require(
            len(rows) == len(ids)
            and ids.keys() == resources.keys()
            and all(
                r["StackId"] == stack["StackId"]
                and r["ResourceStatus"] in _STABLE
                and r["ResourceType"] == resources[r["LogicalResourceId"]]["Type"]
                for r in rows
            )
            and ids["ReportBucket"] == self.bucket
            and guide.matches(r"[a-zA-Z0-9_-]{1,64}", ids["Collector"])
            and outputs
            == {
                "CollectorName": ids["Collector"],
                "BucketName": self.bucket,
                "FleetObserverArn": self.observer,
            },
            _CHANGED,
        )
        return stack, template


def _snapshot(stack, template):
    if template is None:
        return "create"
    return digest(
        {
            "stack_id": stack["StackId"],
            "updated": str(stack.get("LastUpdatedTime") or stack["CreationTime"]),
            "template": digest(template),
            "outputs": _outputs(stack),
        }
    )


def _changes(previous, template):
    before = previous["Resources"] if previous else {}
    after = template["Resources"]
    guide.require(before.keys() <= after.keys(), "Reporting cannot remove an existing resource.")
    changes = {}
    for key, resource in after.items():
        if key not in before:
            changes[key] = "Add"
        elif before[key] != resource:
            guide.require(key in {"CollectorRole", "Collector"}, _UNSAFE)
            changes[key] = "Modify"
    guide.require(changes, _UNSAFE)
    return changes


def _check_change(info, ack, expected, template):
    guide.require(
        info.get("StackId") == ack["stack_id"]
        and info.get("ChangeSetId") == ack["change_set_arn"]
        and info.get("ChangeSetName") == ack["name"]
        and info.get("Status") == "CREATE_COMPLETE"
        and info.get("ExecutionStatus") == "AVAILABLE"
        and info.get("Capabilities") == ["CAPABILITY_IAM"]
        and not any(
            info.get(k)
            for k in (
                "NextToken",
                "Parameters",
                "RoleARN",
                "Tags",
                "NotificationARNs",
                "ImportExistingResources",
                "IncludeNestedStacks",
            )
        ),
        _UNSAFE,
    )
    seen = set()
    for row in info["Changes"]:
        change = row["ResourceChange"]
        name = change["LogicalResourceId"]
        action = change["Action"]
        guide.require(
            row["Type"] == "Resource"
            and name in expected
            and name not in seen
            and change["ResourceType"] == template["Resources"][name]["Type"]
            and action == expected[name]
            and (
                change.get("Replacement") == "False"
                if action == "Modify"
                else change.get("Replacement") in (None, "False")
            ),
            _UNSAFE,
        )
        seen.add(name)
    guide.require(seen == expected.keys(), _UNSAFE)


def _run(scope, template, approve, dry_run):
    manifest = scope.verify_template(template)
    stack, previous = scope.inspect()
    result = {"stack_name": scope.name}
    if stack:
        result["stack_id"] = stack["StackId"]
        if stack["StackStatus"] in _RUNNING:
            return dict(result, state="applying")
        if previous == template:
            return dict(result, state="ready", outputs=_outputs(stack))
    if previous:
        prior = scope.verify_template(previous)
        guide.require(
            merge_manifest(prior, manifest) == manifest,
            "Keep every previously reviewed StackSet and its targets in this reporting plan.",
        )
    expected = _changes(previous, template)
    snapshot = _snapshot(stack, previous)
    review = {
        "stack_name": scope.name,
        "action": "UPDATE" if previous else "CREATE",
        "template_sha256": digest(template),
        "account_id": scope.owner["account_id"],
        "region": scope.owner["home_region"],
        "observer_arn": scope.observer,
        "bucket_name": scope.bucket,
        "drift_enabled": "Drift" in template["Resources"],
        "stack_set_arns": [spec["arn"] for spec in manifest["sets"]],
    }
    if dry_run:
        return dict(result, state="planned", review=review)
    # Keep the original approval discoverable even if the stack was touched
    # between invocations. A different timestamp must not create a new attempt.
    lane = digest(previous) if previous else "create"
    attempt = scope.read(lane)
    ack = scope.read(lane + ".prepared")
    execute_key = review["template_sha256"] + ".execute"
    if scope.read(execute_key) or (attempt and not ack):
        return dict(result, state="unconfirmed")
    if attempt is None:
        guide.require(ack is None and (previous or not stack), _CHANGED)
    else:
        guide.require(
            attempt.get("binding") == scope.binding
            and attempt.get("review") == review
            and attempt.get("snapshot") == snapshot
            and stack
            and ack.get("stack_id") == stack["StackId"]
            and ack.get("name") == attempt["name"]
            and guide.matches(r"ocdr-report-[a-f0-9]{32}", attempt["name"]),
            _CHANGED,
        )
    if not callable(approve) or approve(json.loads(json.dumps(review))) is not True:
        return dict(result, state="paused")
    guide.require(_snapshot(*scope.inspect()) == snapshot, _CHANGED)
    if not attempt:
        name = "ocdr-report-" + uuid4().hex
        attempt = {"binding": scope.binding, "review": review, "name": name, "snapshot": snapshot}
        scope.reserve(lane, attempt)
        response = scope.cfn.create_change_set(
            StackName=stack["StackId"] if stack else scope.name,
            ChangeSetName=name,
            ChangeSetType=review["action"],
            ClientToken=name,
            Capabilities=["CAPABILITY_IAM"],
            TemplateBody=json.dumps(template, sort_keys=True, separators=(",", ":")),
        )
        scope.check_id(response["StackId"])
        guide.require(not stack or stack["StackId"] == response["StackId"], _CHANGED)
        ack = {"name": name, "stack_id": response["StackId"], "change_set_arn": response["Id"]}
        if previous is None:
            scope.reserve("stack", {"binding": scope.binding, "stack_id": ack["stack_id"]})
        scope.reserve(lane + ".prepared", ack)
    arn = ack["change_set_arn"]
    result["stack_id"] = ack["stack_id"]
    prefix = scope.arn + "changeSet/" + attempt["name"] + "/"
    guide.require(guide.matches(re.escape(prefix) + _UUID, arn), _CHANGED)
    for _ in range(15):
        info = scope.cfn.describe_change_set(ChangeSetName=arn)
        if info["Status"] not in {"CREATE_PENDING", "CREATE_IN_PROGRESS"}:
            break
        time.sleep(2)
    else:
        return dict(result, state="preparing")
    _check_change(info, ack, expected, template)
    proposed = template_body(scope.cfn, ChangeSetName=arn, TemplateStage="Original")
    guide.require(digest(proposed) == review["template_sha256"], _UNSAFE)
    latest, live = scope.inspect()
    guide.require(
        latest
        and latest["StackId"] == ack["stack_id"]
        and _snapshot(latest, live) == snapshot
        and (bool(previous) or latest["StackStatus"] == "REVIEW_IN_PROGRESS"),
        _CHANGED,
    )
    scope.reserve(
        execute_key,
        {
            **ack,
            "binding": scope.binding,
            "template_sha256": review["template_sha256"],
        },
    )
    scope.cfn.execute_change_set(
        ChangeSetName=arn, StackName=ack["stack_id"], ClientRequestToken=attempt["name"]
    )
    return dict(result, state="applying")


def existing_manifest(target, observer_arn, bootstrap_arn, external_id, journal, *, session=None):
    """Read only an installer-owned, fully verified stack. A pending CREATE has no live manifest."""
    try:
        scope = _Workspace(target, observer_arn, bootstrap_arn, external_id, journal, session)
        stack, template = scope.inspect()
        guide.require(
            not stack or stack["StackStatus"] not in _RUNNING,
            "AWS is applying Fleet reporting. Check the original operation shortly.",
        )
        return scope.verify_template(template) if template else None
    except (BotoCoreError, ClientError, OSError, ValueError, KeyError, TypeError, AttributeError):
        raise FleetManagerError(_UNKNOWN) from None


def run_reporting_stack(
    target,
    template,
    external_id,
    journal,
    *,
    bootstrap_arn,
    approve=None,
    dry_run=False,
    session=None,
):
    """Approve preparation and execution together. Never retry an uncertain AWS write."""
    try:
        template = json.loads(json.dumps(template))
        observer = template["Outputs"]["FleetObserverArn"]["Value"]
        scope = _Workspace(target, observer, bootstrap_arn, external_id, journal, session)
        return _run(scope, template, approve, dry_run)
    except (BotoCoreError, ClientError, OSError, ValueError, KeyError, TypeError, AttributeError):
        raise FleetManagerError(_UNKNOWN) from None

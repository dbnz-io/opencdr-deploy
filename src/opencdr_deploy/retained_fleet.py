"""Locate completed Fleet removals and verify the original CloudFormation inventory.

Local receipts are only discovery evidence. Purging storage additionally requires
a live match here and separate checks of the current tables and buckets.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from botocore.exceptions import BotoCoreError, ClientError

from . import guided_install as guide
from . import installation_inventory as inventory
from . import installation_uninstall as uninstall
from . import stackset_deploy as native
from .deployment_template import digest
from .fleet_api import FleetManagerError, aws_client

_INVALID = "Cannot verify the original Fleet uninstall receipts. Keep the retained data."
_HISTORY = (
    "Cannot verify the original Fleet deletion and retained resources in CloudFormation. "
    "Check read access and the deleted stack's history. Keep the retained data."
)
_STORAGE = {"AWS::DynamoDB::Table", "AWS::S3::Bucket"}


def _original(review, path):
    plan = review["plan"]
    original = inventory.Installation(**plan["identity"], path=path, status="retained data")
    guide.require(
        review["schema"] == uninstall.SCHEMA
        and guide.matches(r"ocdr-remove-[0-9a-f]{32}", review["token"])
        and plan["identity"] == uninstall._identity(original)
        and original.part == "fleet"
        and original.source in ("guided", "registry")
        and guide.matches(inventory._NAME, original.name)
        and guide.matches(native.ACCOUNT, original.account_id)
        and guide.matches(native.REGION, original.region)
        and guide.matches(guide.STAGE, original.stage)
        and guide.matches(guide.PROFILE, original.profile)
        and guide.matches(guide.SHA, original.plan_sha256)
        and guide.matches(guide.SHA, plan["template_sha256"])
        and guide.matches(guide.SHA, plan["stack_sha256"])
        and plan["member"] is None
        and isinstance(plan["workers"], list)
        and plan["workers"],
        _INVALID,
    )
    inventory._physical_stack(
        original.part, original.account_id, original.region, original.stage, original.stack_id
    )
    return original


def _resources(plan):
    expected, physical = {}, set()
    for item in plan["resources"]:
        logical, name = item["logical_id"], item["physical_id"]
        kind, action = item["type"], item["action"]
        guide.require(
            guide.matches(r"[A-Za-z0-9]{1,255}", logical)
            and logical not in expected
            and isinstance(name, str)
            and name.strip()
            and isinstance(kind, str)
            and (kind, name) not in physical
            and action in ("delete", "retain")
            and (action != "retain" or kind in _STORAGE),
            _INVALID,
        )
        physical.add((kind, name))
        status = "DELETE_SKIPPED" if action == "retain" else "DELETE_COMPLETE"
        expected[logical] = (kind, name, status)
    guide.require(
        expected["RegistryTable"][0] == "AWS::DynamoDB::Table"
        and expected["RegistryTable"][2] == "DELETE_SKIPPED",
        _INVALID,
    )
    return expected


def _load(path, review_path):
    review, _ = inventory._read(review_path)
    original = _original(review, review_path)
    guide.require(review_path == uninstall._file(path, original, "review.json"), _INVALID)
    _resources(review["plan"])
    binding = {"review_sha256": digest(review)}
    submit, _ = inventory._read(uninstall._file(path, original, "submit.json"))
    done, _ = inventory._read(uninstall._file(path, original, "done.json"))
    guide.require(
        submit == binding
        and done == {**binding, "stack_id": original.stack_id, "token": review["token"]},
        _INVALID,
    )
    try:
        purged, _ = inventory._read(uninstall._file(path, original, "purged.json"))
    except FileNotFoundError:
        pass
    else:
        guide.require(
            purged
            == {**binding, "stack_id": original.stack_id, "schema": "opencdr.fleet-purge-done/v1"},
            _INVALID,
        )
        return None
    row = replace(original, source="retained", name=f"retained-{digest(original.stack_id)[:12]}")
    return row, review


def _registry(registry_path):
    path = Path(registry_path).expanduser().absolute()
    guide.require(not path.is_symlink(), _INVALID)
    return path.parent.resolve() / path.name


def records(registry_path) -> list[inventory.Installation]:
    """Discover completed removals independently of subsequently archived plans."""
    result = []
    try:
        path = _registry(registry_path)
        for review_path in sorted(path.parent.glob(".ocdr-remove-*.review.json")):
            try:
                saved = _load(path, review_path)
            except inventory._INVALID:
                # Core, incomplete or invalid journals cannot authorize Fleet cleanup.
                continue
            if saved is not None:
                result.append(saved[0])
    except inventory._INVALID:
        return []
    return result


def read(registry_path, row):
    """Recheck the exact selected record, never a path supplied by a receipt."""
    try:
        path = _registry(registry_path)
        saved = _load(path, uninstall._file(path, row, "review.json"))
        guide.require(saved is not None, _INVALID)
        retained, review = saved
        guide.require(
            row == retained or uninstall._identity(row) == review["plan"]["identity"], _INVALID
        )
        return review
    except inventory._INVALID:
        raise FleetManagerError(_INVALID) from None


def _mapping(resource):
    return resource["ResourceType"], resource["PhysicalResourceId"], resource["ResourceStatus"]


def _verify_events(cfn, stack_id, token, expected):
    completed, skipped = 0, set()
    # CloudFormation returns newest events first. Earlier updates may have
    # skipped deletions of their own, unrelated to the final uninstall.
    older_history = False
    for event in native.pages(cfn.describe_stack_events, "StackEvents", StackName=stack_id):
        guide.require(event["StackId"] == stack_id, _HISTORY)
        if event["ResourceType"] == "AWS::CloudFormation::Stack":
            status = event["ResourceStatus"]
            if status == "DELETE_COMPLETE" or (
                status == "DELETE_IN_PROGRESS" and not older_history
            ):
                guide.require(
                    event["PhysicalResourceId"] == stack_id
                    and event["ClientRequestToken"] == token,
                    _HISTORY,
                )
                if status == "DELETE_COMPLETE":
                    completed += 1
                else:
                    older_history = True
        elif event["ResourceStatus"] == "DELETE_SKIPPED" and not older_history:
            logical = event["LogicalResourceId"]
            guide.require(
                event["ClientRequestToken"] == token
                and logical not in skipped
                and _mapping(event) == expected[logical],
                _HISTORY,
            )
            skipped.add(logical)
    guide.require(completed == 1, _HISTORY)


def verify_deleted(session, review):
    """Revalidate the exact deletion against the account-checked removal session."""
    try:
        original = _original(review, None)
        guide.require(session.region_name == original.region, _HISTORY)
        expected = _resources(review["plan"])
        cfn = aws_client(session, "cloudformation")
        stack_id = original.stack_id
        stacks = native.pages(cfn.describe_stacks, "Stacks", StackName=stack_id)
        guide.require(
            len(stacks) == 1
            and stacks[0]["StackId"] == stack_id
            and stacks[0]["StackName"] == stack_id.split("/")[-2]
            and stacks[0]["StackStatus"] == "DELETE_COMPLETE"
            and not stacks[0].get("ParentId")
            and not stacks[0].get("RootId"),
            _HISTORY,
        )
        _verify_events(cfn, stack_id, review["token"], expected)
        # A deleted stack may no longer list deleted runtime resources. Every
        # retained resource must occur exactly once, with the reviewed identity.
        for resource in native.pages(
            cfn.list_stack_resources, "StackResourceSummaries", StackName=stack_id
        ):
            guide.require(
                expected.pop(resource["LogicalResourceId"]) == _mapping(resource), _HISTORY
            )
        guide.require(
            all(status == "DELETE_COMPLETE" for _, _, status in expected.values()), _HISTORY
        )
    except (BotoCoreError, ClientError, *inventory._INVALID):
        raise FleetManagerError(_HISTORY) from None

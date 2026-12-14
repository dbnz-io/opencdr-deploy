"""A separate destructive review for data retained by a verified Fleet uninstall."""

from __future__ import annotations

from contextlib import nullcontext
from datetime import UTC, datetime

from botocore.exceptions import BotoCoreError, ClientError

from . import failed_fleet_review, fleet_data_removal, retained_fleet
from . import guided_install as guide
from . import guided_wizard as wizard
from . import installation_uninstall as uninstall
from . import stackset_deploy as native
from .deployment_template import digest
from .fleet_api import FleetManagerError, aws_client
from .terminal_ui import clean

CHANGED = (
    "The Fleet data or its removal evidence changed. Stop and review this installation "
    "before doing anything else."
)
HISTORY = (
    "Could not confirm when CloudFormation created the original Fleet storage. "
    "Check access to the stack events and the original installation history."
)
SCHEMA = "opencdr.fleet-purge/v1"
require = guide.require


def _time(event):
    when = event["Timestamp"]
    require(isinstance(when, datetime) and when.utcoffset() is not None, HISTORY)
    return when.astimezone(UTC)


def _lineage(session, plan, token=None):
    """Bind each original physical target to its creation interval, even after retention."""
    identity = dict(plan["identity"])
    stack_id = identity["stack_id"]
    resources = [r for r in plan["resources"] if r["action"] == "retain"]
    require(resources and identity["part"] == "fleet", HISTORY)
    cfn = aws_client(session, "cloudformation")
    events = native.pages(cfn.describe_stack_events, "StackEvents", StackName=stack_id)
    require(all(e["StackId"] == stack_id for e in events), HISTORY)
    deleted = []
    if token is not None:
        deleted = [
            _time(e)
            for e in events
            if e["ResourceType"] == "AWS::CloudFormation::Stack"
            and e["ResourceStatus"] == "DELETE_COMPLETE"
            and e.get("PhysicalResourceId") == stack_id
            and e.get("ClientRequestToken") == token
        ]
        require(len(deleted) == 1, HISTORY)
        identity["deleted_at"] = deleted[0].isoformat()

    bound = []
    for resource in resources:
        matched = [
            e
            for e in events
            if e["LogicalResourceId"] == resource["logical_id"]
            and e["ResourceType"] == resource["type"]
        ]
        completed = [
            e
            for e in matched
            if e["ResourceStatus"] == "CREATE_COMPLETE"
            and e.get("PhysicalResourceId") == resource["physical_id"]
        ]
        require(len(completed) == 1, HISTORY)
        end = _time(completed[0])
        # CloudFormation may first issue an event without a physical ID, then
        # another with the ID after creation has already started.
        starts = [
            _time(e)
            for e in matched
            if e["ResourceStatus"] == "CREATE_IN_PROGRESS"
            and e.get("ClientRequestToken") == completed[0].get("ClientRequestToken")
            and e.get("PhysicalResourceId") in (None, "", resource["physical_id"])
            and _time(e) <= end
        ]
        require(starts and (token is None or end <= deleted[0]), HISTORY)
        bound.append(
            {
                **resource,
                "creation_started_at": min(starts).isoformat(),
                "creation_completed_at": end.isoformat(),
            }
        )
    return identity, bound


def _pins(session, identity, resources):
    items = fleet_data_removal.inventory(session, identity, resources)
    _match(items, resources)
    return items


def _match(items, resources):
    expected = {r["logical_id"]: r for r in resources}
    require(len(items) == len(expected) == len(resources), CHANGED)
    for item in items:
        resource = expected.pop(item["logical_id"], None)
        require(resource and all(item[key] == value for key, value in resource.items()), CHANGED)


def _display(items, *, cleared=(), placeholder=None):
    wizard.heading("Permanent Fleet data deletion")
    if placeholder:
        wizard.print_wrapped("Clear the failed, empty installation review first.")
        wizard.print_wrapped(clean(placeholder["stack_id"]))
        wizard.print_wrapped(clean(placeholder["change_set_arn"]))
    for item in items:
        action = "Already absent" if item["logical_id"] in cleared else "Delete"
        wizard.print_wrapped(f"{action} · {item['logical_id']} · {clean(item['physical_id'])}")
    wizard.print_wrapped(
        "This permanently erases Fleet tables, all objects, versions, delete markers and "
        "unfinished uploads in its data buckets. Stop other deployments and all writers. "
        "Back up anything you need before continuing.",
        color="1;31",
    )
    wizard.print_wrapped(
        "Separate deployment package buckets, backups and Core installations stay in place. "
        "Unexpected AWS errors can leave some data removed. Keep the receipts for recovery."
    )


class Preflight:
    """Check data eligibility before the normal uninstall can pause a single worker."""

    items = None

    def __call__(self, session, plan):
        identity, resources = _lineage(session, plan)
        self.items = _pins(session, identity, resources)
        _display(self.items)
        wizard.print_wrapped(
            "CloudFormation removes the Fleet stack first. Permanent data deletion "
            "requires a separate confirmation after the stack is gone.",
            color="33",
        )


def _read(path):
    try:
        return guide.read_json(path, private=True)
    except FileNotFoundError:
        return None


def _marker(path, row, name, phase):
    return uninstall._file(path, row, f"purge-{name}.{phase}.json")


def _progress(path, row, name, pin):
    started = _read(_marker(path, row, name, "started"))
    done = _read(_marker(path, row, name, "done"))
    require(started is None or started == pin, CHANGED)
    require(done is None or done == started == pin, CHANGED)
    return started is not None, done is not None


def _resume(path, row, session, identity, resources, saved, current):
    """Accept missing resources only after a matching durable removal claim."""
    items = saved["items"]
    _match(items, resources)
    pin = {"purge_sha256": digest(saved)}
    started, done = _progress(path, row, "review", pin)
    original = saved["placeholder"]
    if original:
        require((current is None and started) or (current == original and not done), CHANGED)
    else:
        require(current is None and not started, CHANGED)
    cleared = set()
    for item in items:
        name = item["logical_id"]
        started, done = _progress(path, row, name, pin)
        if started:
            require(current is None, CHANGED)
            if fleet_data_removal.absent(session, identity, item):
                cleared.add(name)
            else:
                require(not done, CHANGED)
    pending = [r for r in resources if r["logical_id"] not in cleared]
    if pending:
        require(
            _pins(session, identity, pending)
            == [item for item in items if item["logical_id"] not in cleared],
            CHANGED,
        )
    return cleared


def _run(path, row, recheck, dry_run, expected):
    recheck()
    review = retained_fleet.read(path, row)
    session = uninstall._RemovalSession(row)
    wizard.print_wrapped("Verifying the original deletion, Fleet storage and current stack name…")
    retained_fleet.verify_deleted(session, review)
    identity, resources = _lineage(session, review["plan"], review["token"])
    current = failed_fleet_review.inspect(session, identity, path.parent)
    journal = uninstall._file(path, row, "purge.json")
    saved = _read(journal)
    binding = {"schema": SCHEMA, "review_sha256": digest(review), "identity": identity}
    if saved is None:
        items = _pins(session, identity, resources)
        plan = {**binding, "items": items, "placeholder": current}
        cleared = set()
        for key in ["review", *(r["logical_id"] for r in items)]:
            require(_progress(path, row, key, {}) == (False, False), CHANGED)
    else:
        require(
            saved == {**binding, "items": saved["items"], "placeholder": saved["placeholder"]},
            CHANGED,
        )
        cleared = _resume(path, row, session, identity, resources, saved, current)
        plan = saved
        items = plan["items"]
    require(expected is None or items == expected, CHANGED)
    _display(items, cleared=cleared, placeholder=current)
    wizard.print_wrapped(f"To return to this data review, run ocdr remove fleet --name {row.name}.")
    if dry_run:
        wizard.print_wrapped("Review only. No changes requested.")
        return 0

    phrase = f"delete fleet data {row.account_id} {row.region} {row.stage} {row.name}"
    wizard.print_wrapped(
        "Type exactly to erase the listed data, or press Enter to stop.", color="1"
    )
    wizard.print_wrapped(phrase, indent="    ", color="1;36")
    if wizard.ask("Confirmation") != phrase:
        wizard.print_wrapped("Stopped. No further data deletion requested.")
        return 1
    recheck()
    # The customer may leave the terminal open for hours. Re-check every
    # remaining item before the very first change, including the empty review.
    require(failed_fleet_review.inspect(session, identity, path.parent) == current, CHANGED)
    require(_resume(path, row, session, identity, resources, plan, current) == cleared, CHANGED)
    if saved is None:
        guide.private_write(journal, plan)
    pin = {"purge_sha256": digest(plan)}

    def verify(allowed=None):
        recheck()
        require(_read(journal) == plan and retained_fleet.read(path, row) == review, CHANGED)
        retained_fleet.verify_deleted(session, review)
        require(failed_fleet_review.inspect(session, identity, path.parent) == allowed, CHANGED)

    if plan["placeholder"]:
        verify(current)
        started, done = _progress(path, row, "review", pin)
        if current:
            if not started:
                guide.private_write(_marker(path, row, "review", "started"), pin)
            else:
                wizard.print_wrapped(
                    "Retrying the approved empty review with the same request token."
                )
            failed_fleet_review.clear(session, identity, path.parent, current)
        if not done:
            guide.private_write(_marker(path, row, "review", "done"), pin)
    for index, item in enumerate(items, 1):
        name = item["logical_id"]
        wizard.print_wrapped(f"Fleet storage {index} of {len(items)} · {name}")
        verify()
        started, done = _progress(path, row, name, pin)
        if not started:
            guide.private_write(_marker(path, row, name, "started"), pin)
        if name not in cleared:
            require(not done, CHANGED)
            fleet_data_removal.remove(session, identity, item)
        require(fleet_data_removal.absent(session, identity, item), CHANGED)
        if not done:
            guide.private_write(_marker(path, row, name, "done"), pin)
    for item in items:
        require(fleet_data_removal.absent(session, identity, item), CHANGED)
    verify()
    guide.private_write(
        uninstall._file(path, row, "purged.json"),
        {
            "schema": "opencdr.fleet-purge-done/v1",
            "stack_id": row.stack_id,
            "review_sha256": digest(review),
        },
    )
    wizard.print_wrapped(
        f"Fleet data deletion verified. Run ocdr install fleet to start fresh in {row.region} "
        f"with environment {row.stage}. If a previous attempt is saved, choose Start over.",
        color="32",
    )
    return 0


def run(path, row, recheck, *, dry_run, expected=None):
    require(row.part == "fleet" and row.source == "retained", CHANGED)
    if not dry_run:
        wizard.terminal()
    try:
        with nullcontext() if dry_run else uninstall._lock(path, row):
            return _run(path, row, recheck, dry_run, expected)
    except (
        BotoCoreError,
        ClientError,
        OSError,
        KeyError,
        IndexError,
        TypeError,
        ValueError,
        AttributeError,
    ):
        raise FleetManagerError(
            "Could not confirm Fleet storage cleanup. Check AWS access and retain the removal "
            "receipts. Reopen the same Fleet data entry to check progress."
        ) from None

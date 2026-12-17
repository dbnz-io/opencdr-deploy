"""Review, quiesce and remove one original deployment. No name-only deletion."""

from __future__ import annotations

import fcntl
import os
import shlex
import stat
import time
from argparse import Namespace
from collections import Counter
from contextlib import contextmanager
from uuid import uuid4

from botocore.exceptions import BotoCoreError, ClientError

from . import cli, guided_adoption, guided_registration, uninstall_safety, uninstall_stackset
from . import guided_install as guide
from . import guided_wizard as wizard
from . import uninstall_workers as workers
from .deployment_template import digest
from .detection_activation import template_body
from .fleet_api import FleetManagerError, aws_client
from .fleet_control_plane import _snapshot
from .stackset_deploy import CONFIG, client_session
from .terminal_ui import clean

require = guide.require
SCHEMA = "opencdr.uninstall/v1"
_OBSERVATION_ERRORS = (
    BotoCoreError,
    ClientError,
    FleetManagerError,
    OSError,
    KeyError,
    IndexError,
    ValueError,
    TypeError,
    AttributeError,
    RecursionError,
    KeyboardInterrupt,
)
CHANGED = "The selected deployment changed. Stop and review the original operation."
UNBOUND = (
    "AWS uninstall needs an original, verified physical stack ID and template. "
    "Select the guided install with its original receipts. A name or endpoint alone is unsafe."
)


def _file(path, row, suffix):
    # Key by the physical target so aliases in this directory share a single operation.
    return path.parent / f".ocdr-remove-{digest(row.stack_id)}.{suffix}"


def _claimed(path, row):
    marker = _file(path, row, "submit.json")
    return marker.exists() or marker.is_symlink()


def pending(path, row):
    if not row.stack_id:
        return False
    # Never forget an operation just because the matching review became unreadable.
    started = _claimed(path, row) or _file(path, row, "review.json").exists()
    return started and not _file(path, row, "done.json").exists()


@contextmanager
def _lock(path, row):
    info = path.parent.stat()
    require(
        info.st_uid == os.geteuid() and not info.st_mode & 0o022,
        "Use a private installer directory for uninstall receipts.",
    )
    fd = os.open(_file(path, row, "lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "rb+") as stream:
        info = os.fstat(stream.fileno())
        require(
            stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077,
            "Use a private uninstall lock.",
        )
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise FleetManagerError("Another uninstall is checking this stack.") from None
        yield


def _identity(row):
    return {
        "part": row.part,
        "account_id": row.account_id,
        "region": row.region,
        "stage": row.stage,
        "profile": row.profile,
        "stack_id": row.stack_id,
        "plan_sha256": row.plan_sha256,
        "source": row.source,
        "name": row.name,
    }


class _RemovalSession:
    """Use the same AWS endpoints for identity, preflight, pause and deletion."""

    def __init__(self, row):
        self.region_name = row.region
        self._aws = client_session(row.profile, _identity(row), None)

    def client(self, name, *, config):
        return self._aws.client(name, config=CONFIG)


def _source(row):
    require(row.stack_id and row.account_id and row.profile and row.plan_sha256, UNBOUND)
    if row.source == "registry":
        # A Core alias alone does not identify Fleet and forwarding dependencies.
        require(row.part == "fleet", UNBOUND)
        original = cli.read_registry(row.path)["fleet_managers"][row.name].get("prebuilt", {})
        require(
            original.get("plan_sha256") == row.plan_sha256
            and original.get("stack_id") == row.stack_id
            and "/StackSet-" not in row.stack_id,
            UNBOUND,
        )
        return None, {}, original
    require(row.source in {"guided", "stackset"}, UNBOUND)
    args = Namespace(
        plan=row.path,
        plan_sha256=row.plan_sha256,
        part=row.part,
        account_id=row.account_id,
        target_account_id=row.account_id,
    )
    guide.read_pinned_json(row.path, row.plan_sha256, private=True)
    config = guide.read_plan(row.path, row.plan_sha256)
    review = guided_adoption.original_review(args, config)
    if row.source == "guided":
        require(
            review.get("kind") == "changeset"
            and review.get("stack_id") == row.stack_id
            and guide.part_scope(config[row.part]) == guide.part_scope(_identity(row)),
            UNBOUND,
        )
    else:
        require(row.part == "core" and review.get("kind") == "stackset", UNBOUND)
    return args, config, review


def _read_removal_review(review_path, row):
    review = guide.read_json(review_path, private=True)
    require(
        review["schema"] == SCHEMA
        and review["plan"]["identity"] == _identity(row)
        and guide.matches(r"ocdr-remove-[0-9a-f]{32}", review["token"]),
        "Check the original AWS uninstall using its original installation record.",
    )
    return review


def aws_review_blocker(path, row):
    """Check only local evidence. Revalidate it and the live target during AWS review."""
    try:
        if row.stack_id and _file(path, row, "done.json").exists():
            return "This stack already has a completed removal receipt."
        source = _source(row)
        if row.source == "stackset":
            uninstall_stackset.local_review(row, *source)
        if pending(path, row):
            _read_removal_review(_file(path, row, "review.json"), row)
    except (
        FleetManagerError,
        OSError,
        KeyError,
        TypeError,
        IndexError,
        AttributeError,
        ValueError,
        RecursionError,
    ):
        return (
            "This entry lacks verified installation evidence. "
            "For AWS removal, select the original installation with its deployment receipts."
        )
    return None


def _dependents(row, args, config):
    if row.part != "core":
        return
    if "fleet" in config:
        agents = guided_registration.fleet_api(args, config).agents()
        require(
            agents.get("next_token") is None and isinstance(agents.get("items"), list),
            "Check the complete Fleet inventory before uninstalling.",
        )
        for item in agents["items"]:
            agent = item["agent"]
            identity = (agent["account_id"], agent["region"], agent["stage"])
            if identity == (row.account_id, row.region, row.stage):
                require(
                    agent.get("enabled") is False,
                    "Disable this Core registration in Fleet Manager and drain it "
                    "before uninstalling.",
                )
    if row.parent_path:
        parent = guide.read_json(row.parent_path, private=True)
        for route in parent["forwarding"]:
            if route["account_id"] == row.account_id:
                region = route["source_region"]
                session = client_session(row.profile, {**_identity(row), "region": region}, None)
                live = guide.described_stack(
                    session.client("cloudformation", config=CONFIG),
                    f"opencdr-{row.stage}-region-forwarder",
                )
                require(live is None, f"Remove the dependent regional forwarder in {region} first.")


def _inspect(row, session, cfn, source):
    args, config, record = source
    member = None
    if row.source == "stackset":
        member = uninstall_stackset.inspect_member(row, *source)
        require(member["stack_id"] == row.stack_id, CHANGED)
    _dependents(row, args, config)
    stack = guide.described_stack(cfn, row.stack_id)
    name = row.stack_id.split("/")[-2]
    require(
        stack
        and stack["StackId"] == row.stack_id
        and stack["StackName"] == name
        and not stack.get("ParentId")
        and not stack.get("RootId")
        and (member or name == f"{guide.PRODUCTS[row.part]}-{row.stage}")
        and stack["StackStatus"] in {"CREATE_COMPLETE", "UPDATE_COMPLETE"},
        "The original stack must be present, independent and stable to uninstall.",
    )
    require(
        not stack.get("EnableTerminationProtection"),
        "AWS termination protection is enabled. Review it with the stack owner.",
    )
    template = template_body(cfn, StackName=row.stack_id)
    pin = (member or record)["template_sha256"]
    marker = "RegistryTable" if row.part == "fleet" else "DetectionFeedTable"
    require(
        guide.matches(guide.SHA, pin)
        and digest(template) == pin
        and template["Resources"][marker]["Type"] == "AWS::DynamoDB::Table"
        and any(
            p["ParameterKey"] == "Stage" and p["ParameterValue"] == row.stage
            for p in stack["Parameters"]
        ),
        CHANGED,
    )
    resources = uninstall_safety.inspect_resources(
        session, cfn, stack, template, row.part, stackset_recovery_verified=member is not None
    )
    functions = workers.inspect_workers(session, resources, row.account_id, row.region)
    require(resources and functions, "Cannot identify the original stack resources and workers.")
    return {
        "identity": _identity(row),
        "stack_sha256": _snapshot(stack),
        "service_role": stack.get("RoleARN"),
        "template_sha256": pin,
        "member": member,
        "resources": resources,
        "workers": functions,
    }


def _unchanged(approved, fresh, *, paused=False):
    if paused:
        approved = {**approved, "workers": [{**w, "concurrency": 0} for w in approved["workers"]]}
    require(digest(approved) == digest(fresh), CHANGED)


def _workspace_warning():
    wizard.print_wrapped(
        "This uninstall leaves any separate workspace stacks, their IAM roles and "
        "connection secrets in AWS. Review them separately.",
        color="33",
    )
    wizard.print_wrapped(
        "Even without local records, look for the opencdr-fleet-workspace- prefix in "
        "CloudFormation. Match Metadata.OpenCDR.FleetStackId in each template to the "
        "Fleet stack ID above."
    )


def _summarize(plan):
    target = plan["identity"]
    wizard.heading("Review AWS uninstall")
    wizard.print_wrapped(clean(target["stack_id"]))
    if plan["service_role"]:
        wizard.print_wrapped("CloudFormation execution role · " + clean(plan["service_role"]))
    if member := plan["member"]:
        wizard.print_wrapped(
            f"Single StackSet member · {member['organizational_unit_id']} · "
            f"admin profile {member['admin_profile']}. Other members and the StackSet stay."
        )
    resources = plan["resources"]
    deletes = Counter(r["type"] for r in resources if r["action"] == "delete")
    wizard.print_wrapped(
        f"Delete {sum(deletes.values())} resources · "
        + ", ".join(
            f"{count} {kind.removeprefix('AWS::')}" for kind, count in sorted(deletes.items())
        )
    )
    for item in resources:
        if item["action"] == "retain":
            wizard.print_wrapped(f"Retain · {item['logical_id']} · {clean(item['physical_id'])}")
    if target["part"] == "fleet" and any(
        r["action"] == "retain" and r["type"] == "AWS::DynamoDB::Table" for r in resources
    ):
        wizard.print_wrapped(
            f"Fleet data stays in AWS. Retained table names can block a fresh install of "
            f"{target['stage']} in {target['region']}. To start fresh, use ocdr remove fleet "
            "and select the retained data for a separate deletion review.",
            color="33",
        )
    if target["part"] == "fleet":
        from .fleet_workspace_companion import companion_name

        actions = {r["logical_id"]: r["action"] for r in resources}
        for logical, label in (
            ("PlatformConnectionInvokeRole", "Control Plane observer role"),
            ("PlatformConnectionSecret", "Control Plane connection secret"),
        ):
            if logical in actions:
                wizard.print_wrapped(
                    f"{actions[logical].capitalize()} · Fleet stack · {label}", color="33"
                )
        if "PlatformConnectionSecret" not in actions:
            wizard.print_wrapped(
                "Possible first workspace stack · " + companion_name(target["stack_id"])
            )
        _workspace_warning()
    wizard.print_wrapped(
        "Stop external traffic and jobs. Disconnect integrations, reconcile outstanding "
        "work and back up data first. Logs and bucket policies marked for deletion will "
        "be lost. Retained storage and separate artifact buckets can still incur charges.",
        color="33",
    )
    wizard.print_wrapped(
        f"Approval pauses {len(plan['workers'])} Lambda functions, waits "
        f"{workers.drain_seconds(plan['workers'])} seconds, then rechecks and requests deletion. "
        "An interruption may leave workers paused. Keep other deployments stopped."
    )


def _approve(row, plan):
    phrase = f"uninstall {row.account_id} {row.region} {row.stage} {row.part}"
    while True:
        wizard.print_wrapped("Confirm dependencies are disconnected and work is drained.")
        wizard.confirmation_instructions(phrase, details="inspect every resource", cancel="cancel")
        reply = wizard.ask("Confirmation")
        if reply != "details":
            return reply == phrase
        for item in plan["resources"]:
            wizard.print_wrapped(
                f"{item['action'].upper()} · {item['logical_id']} · "
                f"{item['type']} · {clean(item['physical_id'])}"
            )


def _exact_event(cfn, row, token, status="DELETE_COMPLETE"):
    request = {"StackName": row.stack_id}
    for _ in range(100):
        page = cfn.describe_stack_events(**request)
        for event in page["StackEvents"]:
            if (
                event.get("StackId") == event.get("PhysicalResourceId") == row.stack_id
                and event.get("ResourceType") == "AWS::CloudFormation::Stack"
                and event.get("ResourceStatus") == status
                and event.get("ClientRequestToken") == token
            ):
                return True
        if not page.get("NextToken"):
            return False
        request["NextToken"] = page["NextToken"]
    return False


def _outcome(row, source, cfn, plan, token):
    if member := plan["member"]:
        state = uninstall_stackset.member_status(row, *source, member, token)
        if state != "complete":
            return state
    stack = guide.described_stack(cfn, row.stack_id)
    if not stack:
        return "complete" if member or _exact_event(cfn, row, token) else "unknown"
    require(stack["StackId"] == row.stack_id, CHANGED)
    state = stack["StackStatus"]
    if state == "DELETE_COMPLETE":
        return "complete" if member or _exact_event(cfn, row, token) else "unknown"
    if state == "DELETE_FAILED":
        return "failed" if not member and _exact_event(cfn, row, token, state) else "unknown"
    return "pending" if state == "DELETE_IN_PROGRESS" else "unknown"


def _unresolved(path, row, token, message):
    # Keep the exact command copyable. Quote even a non-default registry path safely.
    command = ["ocdr", "--registry", str(path), "remove", row.part, "--name", row.name]
    check = shlex.join([*command, "--aws", "--dry-run"])
    if clean(check) != check:
        check = f"Use remove {row.part} --name {row.name} --aws --dry-run with this registry."
    return FleetManagerError(
        f"{message}\nOriginal stack · {clean(row.stack_id)}\nOriginal operation · {token}\n"
        "Workers may be paused. Keep the original review and worker settings. "
        "No new deletion will be submitted.\nCheck without changes\n" + check
    )


def _observe(path, row, source, session, cfn, review, *, submitted=False, dry_run=False):
    plan, token = review["plan"], review["token"]
    try:
        for n in range(61 if submitted else 1):
            outcome = _outcome(row, source, cfn, plan, token)
            if outcome != "pending" and not (submitted and outcome == "unknown" and n < 2):
                break
            if n == 60 or not submitted:
                break
            if n % 6 == 0:
                wizard.print_wrapped("Waiting for AWS. Next check in 10s. Ctrl+C pauses checks.")
            time.sleep(10)
    except _OBSERVATION_ERRORS:
        outcome = "unknown"
    if outcome != "complete":
        message = {
            "unknown": "AWS removal outcome unknown. The original request is unconfirmed.",
            "pending": "AWS reports deletion in progress. The final outcome is unconfirmed.",
            "failed": "AWS reported that the original removal failed. Review it with the owner.",
        }[outcome]
        raise _unresolved(path, row, token, message)
    try:
        uninstall_safety.verify_retained(session, plan["resources"], row.account_id)
    except _OBSERVATION_ERRORS:
        raise _unresolved(
            path, row, token, "AWS confirmed stack deletion. Retained storage is unverified."
        ) from None
    if dry_run:
        wizard.print_wrapped("AWS confirmed the original removal. Retained storage was checked.")
        wizard.print_wrapped(
            "Read-only check. Reopen this removal without --dry-run to finish the local record."
        )
        return False
    receipt = {"review_sha256": digest(review), "token": token, "stack_id": row.stack_id}
    done = _file(path, row, "done.json")
    try:
        guide.private_write(done, receipt)
    except FileExistsError:
        require(guide.read_json(done, private=True) == receipt, CHANGED)
    wizard.print_wrapped(
        "✓ AWS confirmed the original removal. Retained storage was checked.", color="32"
    )
    return True


def _check_claim(path, row, *, dry_run):
    """Once claimed, only inspect the same physical stack and operation."""
    review = _read_removal_review(_file(path, row, "review.json"), row)
    require(
        guide.read_json(_file(path, row, "submit.json"), private=True)
        == {"review_sha256": digest(review)},
        CHANGED,
    )
    wizard.print_wrapped(f"Checking original operation · {review['token']}")
    wizard.print_wrapped(f"Original stack · {clean(row.stack_id)}")
    if row.part == "fleet":
        _workspace_warning()
    try:
        source = _source(row)
        session = _RemovalSession(row)
        cfn = aws_client(session, "cloudformation")
    except _OBSERVATION_ERRORS:
        raise _unresolved(
            path, row, review["token"], "AWS removal outcome unknown. Check the original access."
        ) from None
    return _observe(path, row, source, session, cfn, review, dry_run=dry_run)


def _execute(path, row, recheck, review_data):
    if _claimed(path, row):
        return _check_claim(path, row, dry_run=False)
    source = _source(row)
    session = _RemovalSession(row)
    cfn = aws_client(session, "cloudformation")
    review_path = _file(path, row, "review.json")
    submitted = _file(path, row, "submit.json")
    existing = review_path.exists()
    if existing:
        review = _read_removal_review(review_path, row)
    else:
        require(not submitted.exists() and not _file(path, row, "done.json").exists(), CHANGED)
    fresh = _inspect(row, session, cfn, source)
    if existing:
        # On an interrupted pause only a switch to zero concurrency is admissible.
        plan = review["plan"]
        require(len(plan["workers"]) == len(fresh["workers"]), CHANGED)
        for old, current in zip(plan["workers"], fresh["workers"], strict=True):
            require(current["concurrency"] in (old["concurrency"], 0), CHANGED)
        _unchanged(
            plan,
            {
                **fresh,
                "workers": [
                    {**current, "concurrency": old["concurrency"]}
                    for old, current in zip(plan["workers"], fresh["workers"], strict=True)
                ],
            },
        )
        wizard.print_wrapped("An earlier uninstall paused before submission. Review to resume.")
    else:
        plan = fresh
        review = {"schema": SCHEMA, "plan": plan, "token": "ocdr-remove-" + uuid4().hex}
    _summarize(plan)
    if review_data:
        review_data(session, plan)
    if not _approve(row, plan):
        wizard.print_wrapped("Cancelled. No new AWS changes requested.")
        return False
    recheck()
    _unchanged(fresh, _inspect(row, session, cfn, _source(row)))
    if not existing:
        guide.private_write(review_path, review)
    token = review["token"]
    wizard.print_wrapped(f"Keep the original review and worker settings · {review_path}")
    wizard.print_wrapped(f"Removal operation · {token}")
    try:
        workers.fence(session, plan["workers"])
        remaining = workers.drain_seconds(plan["workers"])
        while remaining > 0:
            wizard.print_wrapped(f"Waiting for in-flight workers · {remaining}s left")
            time.sleep(min(remaining, 30))
            remaining -= 30
        recheck()
        workers.verify_fenced(session, plan["workers"])
        _unchanged(plan, _inspect(row, session, cfn, _source(row)), paused=True)
        require(digest(guide.read_json(review_path, private=True)) == digest(review), CHANGED)

        def mark_submitted():
            # All authority checks must finish before we fence off a second submission.
            recheck()
            require(digest(guide.read_json(review_path, private=True)) == digest(review), CHANGED)
            guide.private_write(submitted, {"review_sha256": digest(review)})

        if plan["member"]:
            uninstall_stackset.start_member(
                row, *source, plan["member"], token, before_submit=mark_submitted
            )
        else:
            mark_submitted()
            cfn.delete_stack(StackName=row.stack_id, ClientRequestToken=token)
    except (Exception, KeyboardInterrupt) as error:
        if _claimed(path, row) and isinstance(error, _OBSERVATION_ERRORS):
            # The durable claim precedes transport. It cannot prove AWS received the request.
            raise _unresolved(
                path,
                row,
                token,
                "AWS removal outcome unknown. Submission attempt recorded locally. "
                "AWS has not confirmed receipt.",
            ) from None
        if not _claimed(path, row):
            wizard.print_wrapped(
                "Stack deletion was not submitted. Resume with the original review for approval.",
                color="33",
            )
        wizard.print_wrapped(
            "Workers may be paused. Keep the review file. Check the original operation "
            "before restoring worker settings or attempting further changes.",
            color="33",
        )
        raise
    return _observe(path, row, source, session, cfn, review, submitted=True)


def run(path, row, recheck, *, dry_run, review_data=None):
    """A review may be noninteractive. Any AWS change requires a terminal and exact phrase."""
    try:
        if dry_run:
            if _claimed(path, row):
                return _check_claim(path, row, dry_run=True)
            source = _source(row)
            session = _RemovalSession(row)
            plan = _inspect(row, session, aws_client(session, "cloudformation"), source)
            _summarize(plan)
            if review_data:
                review_data(session, plan)
            wizard.print_wrapped("Review only. No changes requested.")
            return False
        wizard.terminal()
        require(row.stack_id, UNBOUND)
        with _lock(path, row):
            return _execute(path, row, recheck, review_data)
    except (KeyError, TypeError, IndexError, AttributeError, ValueError, RecursionError):
        raise FleetManagerError(
            "Cannot verify complete uninstall evidence. Check the saved review and AWS state."
        ) from None

"""Drive interactive regional Core installation using the original approvals and receipts."""

from __future__ import annotations

import math
import sys
import time
from datetime import datetime

from . import guided_install as guide
from . import guided_members, guided_organization, terminal_ui
from . import guided_wizard as wizard
from . import regional_install as regional
from .detection_activation import DRAIN_SECONDS

POLL_SECONDS = 10
MAX_POLLS = 180
MAX_BATCHES = 100
RECHECKS = 3


def _wait_for_runtime(earliest):
    """Wait locally, then require the native gate again before any scan write."""
    end = datetime.fromisoformat(earliest)
    guide.require(end.tzinfo is not None, "The Core runtime wait has no time zone.")
    seconds = max(0, math.ceil(end.timestamp() - time.time()))
    guide.require(seconds <= DRAIN_SECONDS, "Check the original deployment time and local clock.")
    if not seconds:
        return
    wizard.print_wrapped(
        "Waiting for older Core functions to finish before checking retained events. "
        "The safety window lasts 16 minutes from the most recent update. "
        "The installer will continue automatically. Press Ctrl+C to pause."
    )
    remaining = f"{seconds // 60:02}:{seconds % 60:02}"
    if not sys.stdout.isatty():
        print(f"  {remaining} remaining")
        time.sleep(seconds)
        return
    try:
        for left in range(seconds, 0, -1):
            print(f"\r  {left // 60:02}:{left % 60:02} remaining", end="", flush=True)
            time.sleep(1)
    finally:
        print()


def _poll(label, attempt):
    guide.require(
        attempt < MAX_POLLS,
        f"{label} is still pending. Resume to check the original operation.",
    )
    if attempt % 6 == 0:
        wizard.print_wrapped(
            f"{label} · Checking automatically every {POLL_SECONDS}s. Press Ctrl+C to pause."
        )
    time.sleep(POLL_SECONDS)


def _delegation(args, config):
    org = config["organization"]
    if org["call_as"] == "delegated-admin" and not org.get("management_profile"):
        # Core's native read-only preparation verifies existing delegation.
        return
    native, review = guided_organization.refs(args)
    attempted = set()
    polls = 0
    while True:
        if review.exists():
            result = guided_organization.status(
                wizard.step_args(args, review_sha256=wizard.existing_pin(review)), config
            )
        else:
            result = guided_organization.inspect(args, config)
        state = result.get("state")
        if state == "ready":
            return
        if state == "pending":
            _poll("AWS Organizations is updating access", polls)
            polls += 1
            continue
        guide.require(
            state == "prepared" and org["call_as"] == "delegated-admin",
            result.get("next")
            or f"StackSets access is {state}. Check the original Organization and administrator.",
        )
        key = (review.exists(), result.get("trust"), result.get("delegate"))
        guide.require(
            key not in attempted,
            "AWS has not confirmed the original StackSets administration change.",
        )
        attempted.add(key)
        if review.exists():
            guide.require(native.is_file(), "Keep the original AWS Organizations review.")
            step = "apply original AWS Trust and delegation"
        else:
            step = "prepare AWS Trust and delegation"
        wizard.infrastructure_step(args, config, step)


class _StackSetStopped(guide.FleetManagerError):
    def __init__(self, current):
        self.targets = current["targets"]
        super().__init__(f"Core StackSet {current['state']}. Check the account results below.")


def _deploy(args, config):
    """Apply an exact change once. Repeated checks never resubmit a write."""
    attempted = set()
    polls = 0
    rechecks = 0
    while True:
        parts = guide.status(wizard.step_args(args, output=None), config)["parts"]
        part = (
            "fleet"
            if "fleet" in config and not parts["fleet"].get("deployment_verified")
            else "core"
        )
        current = parts[part]
        if current.get("deployment_verified"):
            return
        state = current.get("state", "unconfirmed")
        if part == "fleet" and state == "UPDATE_ROLLBACK_COMPLETE":
            from .guided_fleet_reuse import FleetRollbackError, rollback_message

            raise FleetRollbackError(rollback_message(config["fleet"]))
        if (
            state in {"apply-unconfirmed", "unconfirmed"}
            and (current.get("local_apply_recorded") or f"apply {part.title()}" in attempted)
            and rechecks < RECHECKS
        ):
            # The first read after acceptance can precede the AWS operation record.
            _poll(f"Checking the original {part.title()} operation", rechecks)
            rechecks += 1
            continue
        if state in {
            "CREATE_IN_PROGRESS",
            "UPDATE_IN_PROGRESS",
            "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS",
            "running",
            "queued",
        }:
            _poll(f"AWS is deploying {part.title()} in {config[part]['region']}", polls)
            polls += 1
            continue
        if part == "core" and config["mode"] == "organization" and state in {"failed", "stopped"}:
            raise _StackSetStopped(current)
        step = wizard.infrastructure_next(part, current)
        guide.require(
            step and step not in attempted,
            f"{part.title()} deployment is {state}. Check the original operation.",
        )
        if step == "prepare Core" and config["mode"] == "organization":
            _delegation(args, config)
        attempted.add(step)
        wizard.infrastructure_step(args, config, step)
        polls = rechecks = 0


def _backfill(args, config, context):
    account, member = context["account"], context["member"]
    retained = guide.companion(args.plan, "member", f"{account}.backfill-receipt.json")
    if retained.exists():
        observed = guide.read_json(retained, private=True)
        guide.require(
            observed.get("retained_scan_verified") is True
            and observed.get("state") == "completed"
            and isinstance(observed.get("job_id"), str)
            and observed["job_id"],
            "The retained event scan needs verification.",
        )
        return observed["job_id"]

    def inspect():
        return guided_members.backfill(wizard.step_args(args, **member, apply=False), config)

    observed = inspect()
    job = observed["job_id"]
    if observed["state"] == "waiting":
        _wait_for_runtime(observed["earliest_start"])
        observed = inspect()
    writes = 0
    previous = -1
    while True:
        guide.require(
            observed.get("job_id") == job,
            "The original historical scan changed. Check the existing job.",
        )
        if observed.get("retained_scan_verified") is True and observed["state"] == "completed":
            guide.private_write(retained, observed)
            wizard.print_wrapped("✓ Retained events checked", color="32")
            return job
        state = observed.get("state")
        revision = 0 if state == "ready-to-start" else observed.get("revision")
        guide.require(
            state in {"ready-to-start", "planned", "running"}
            and type(revision) is int
            and revision > previous,
            "Core did not confirm progress. Resume to check the original historical scan.",
        )
        if not writes:
            wizard.print_wrapped(
                f"Core will check retained events in {account} · {config['core']['region']}. "
                f"Your approval will cover this job only, up to {MAX_BATCHES} calls, "
                "processing at most 10 items per batch."
            )
            wizard.confirm(
                args.plan,
                args.plan_sha256,
                "Start or continue this historical scan",
                show_review=False,
            )
        guide.require(
            writes < MAX_BATCHES,
            "The approved scan limit was reached. Resume to approve another set of batches.",
        )
        if writes % 10 == 0:
            wizard.print_wrapped(f"Checking retained events · batch {writes + 1}")
        previous = revision
        observed = wizard.members_step(
            args,
            config,
            "advance native Core backfill",
            {**context, "approved_job": job, "approved_revision": revision},
        )
        writes += 1


def _check_member_files(args, account, member, job):
    """Companion files for two valid accounts in one StackSet aren't interchangeable."""
    activation = guide.companion(args.plan, "member", f"{account}.activation.json")
    if activation.exists():
        review = guide.read_json(activation, private=True)
        snapshot = review.get("snapshot")
        guide.require(
            review.get("account_id") == account
            and isinstance(snapshot, dict)
            and isinstance(snapshot.get("backfill"), dict)
            and snapshot["backfill"].get("id") == job,
            "The activation review belongs to a different account or historical scan.",
        )
    registration = guide.companion(args.plan, "member", f"{account}.registration.json")
    if registration.exists():
        record = guide.read_json(registration, private=True)
        agent = record.get("registration")
        guide.require(
            isinstance(agent, dict)
            and agent.get("account_id") == account
            and record.get("profile") == member["profile"]
            and record.get("stackset_receipt_sha256") == member["stackset_receipt_sha256"],
            "Fleet registration does not match the approved Core member.",
        )


def _member(args, config, row):
    account = row["account_id"]
    member = wizard.member_fields(args, config, account)
    guide.require(member is not None, f"Restore the reviewed profile for {account}.")
    context = {"account": account, "member": member}
    wizard.heading(f"Core · {account} · {row['region']}")
    context["backfill_id"] = _backfill(args, config, context)
    attempted = set()
    while True:
        _check_member_files(args, account, member, context["backfill_id"])
        step = wizard.completed_status(args, config, account, member)
        if row["detection"] != "active" and step not in {"prepare activation", "apply activation"}:
            # completed_status requires a new authenticated feed read after activation.
            row["detection"] = "active"
            wizard.print_wrapped("✓ Core detection feed verified", color="32")
        if step is None:
            break
        guide.require(
            step not in attempted and step != "check Core registration",
            "Check the original Core activation or registration before retrying.",
        )
        attempted.add(step)
        wizard.members_step(args, config, step, context)
    if "fleet" in config:
        from .guided_collection import observe_collection

        row["fleet_registration"] = "registered"
        wizard.print_wrapped("✓ Fleet registration verified", color="32")
        row["collection"] = observe_collection(args, config, account)


def _forward(args, plan, row):
    polls = 0
    rechecks = 0
    attempted = set()
    while True:
        result = regional._resume_forward(args, plan, row, attempted=attempted)
        state = result["state"]
        if state == "verified":
            return
        if state == "apply-unconfirmed" and rechecks < RECHECKS:
            _poll("Checking the original forwarding change", rechecks)
            rechecks += 1
            continue
        if state == "ready-to-apply" and polls < MAX_POLLS:
            polls += 1
            continue
        guide.require(
            state in {"preparation-pending", "applying"},
            f"Event forwarding is {state}. Check the original forwarding operation.",
        )
        _poll("AWS is preparing event forwarding", polls)
        polls += 1


def _issue(label, error):
    if str(error) == "No approval recorded for this step":
        raise EOFError from error
    wizard.print_wrapped(
        f"Needs attention · {label} · {terminal_ui.clean(wizard._setup_error(error))}", color="33"
    )


def _table(plan):
    for cohort in plan["cohorts"]:
        linked = "fleet" in cohort["config"]
        for account in cohort["members"]:
            yield {
                "account_id": account,
                "region": cohort["region"],
                "deployment": "unverified",
                "detection": "unverified",
                "fleet_registration": "unverified" if linked else "not used",
                "collection": "unverified" if linked else "not used",
            }


def _summary(data):
    ready = data["setup"] == "complete"
    title = {
        "complete": "Core infrastructure verified",
        "paused": "Core installation paused",
        "partial": "Core installation needs attention",
    }[data["setup"]]
    wizard.heading(title)
    active = sum(row["detection"] == "active" for row in data["targets"])
    wizard.print_wrapped(
        f"Verified Core detection feeds · {active} of {len(data['targets'])} planned",
        color="32" if ready else "33",
    )
    for row in data["targets"]:
        wizard.print_wrapped(f"{row['account_id']} · {row['region']}", color="36")
        if "stackset_result" in row:
            wizard.print_wrapped(
                f"StackSet instance · {row['stackset_result']} · Feed activation blocked",
                indent="    ",
            )
            if row.get("failure") == "s3-get-object-denied":
                wizard.print_wrapped(
                    "S3 denied GetObject. Check this account's StackSets execution role "
                    "and the bucket policy for the Core runtime ZIP.",
                    indent="    ",
                    color="33",
                )
            continue
        wizard.print_wrapped(
            f"Deployment {row['deployment']} · Detection feed {row['detection']}", indent="    "
        )
        if row["fleet_registration"] != "not used":
            wizard.print_wrapped(
                f"Fleet registration {row['fleet_registration']} · Collection {row['collection']}",
                indent="    ",
            )
    for route in data["forwarding"]:
        wizard.print_wrapped(
            f"{route['account_id']} · {route['source_region']} · "
            f"Forwarding {route['state']} · Event delivery not observed"
        )
    for missed in data["excluded"]:
        wizard.print_wrapped(f"Excluded · {missed['account_id']} · {missed['region']}", color="33")
    if any(
        "stackset_result" not in row and row["collection"] not in {"not used", "verified"}
        for row in data["targets"]
    ):
        wizard.print_wrapped("Fleet detection collection still needs verification.", color="33")
    wizard.print_wrapped(f"Private installation plan saved at {terminal_ui.clean(data['plan'])}")
    if any("stackset_result" in row for row in data["targets"]):
        wizard.print_wrapped(
            "Keep this plan. Review the failed or stopped StackSet and any retained resources "
            "before recovery. Resuming checks the original operation and cannot retry it.",
            color="33",
        )
    elif not ready and (
        active < len(data["targets"])
        or any(row["fleet_registration"] == "unverified" for row in data["targets"])
        or any(route["state"] != "verified" for route in data["forwarding"])
    ):
        wizard.print_wrapped("Run ocdr install core to resume the original plan.")
    if data["excluded"]:
        wizard.print_wrapped(
            "Fix the access issues and create a separate plan for excluded targets."
        )


def run(args, plan):
    data = {
        "plan": str(args.plan),
        "plan_sha256": args.plan_sha256,
        "targets": list(_table(plan)),
        "excluded": plan["excluded"],
        "forwarding": [{**route, "state": "unverified"} for route in plan["forwarding"]],
        "setup": "partial" if plan["excluded"] else "complete",
    }
    wizard.heading("Install and verify OpenCDR Core")
    wizard.print_wrapped("Press Ctrl+C at any time to pause and keep the original plan.")
    try:
        for cohort in plan["cohorts"]:
            region = cohort["region"]
            rows = [row for row in data["targets"] if row["region"] == region]
            wizard.heading(f"Checking Core deployment · {region}")
            try:
                child, config = regional.checked_cohort(args, plan, cohort)
                _deploy(child, config)
                if config["mode"] == "organization":
                    receipt = guide.companion(child.plan, "core", "stackset-receipt.json")
                    if not receipt.exists():
                        wizard.installation_step(child, config, "observe StackSet receipt", {})
            except regional.REGIONAL_FAILURES as error:
                if isinstance(error, _StackSetStopped):
                    outcomes = {item["account_id"]: item for item in error.targets}
                    for row in rows:
                        item = outcomes.get(row["account_id"], {})
                        row["stackset_result"] = item.get("state", "unknown")
                        if item.get("failure") == "s3-get-object-denied":
                            row["failure"] = item["failure"]
                _issue(region, error)
                data["setup"] = "partial"
                continue
            for row in rows:
                row["deployment"] = "verified"
            wizard.print_wrapped(f"✓ Core deployment verified in {region}", color="32")
            for row in rows:
                try:
                    _member(child, config, row)
                except regional.REGIONAL_FAILURES as error:
                    _issue(row["account_id"], error)
                    data["setup"] = "partial"
        for route, row in zip(plan["forwarding"], data["forwarding"], strict=True):
            try:
                guide.require(
                    any(
                        item["account_id"] == route["account_id"] and item["detection"] == "active"
                        for item in data["targets"]
                    ),
                    "Verify this account's home Core before setting up forwarding.",
                )
                _forward(args, plan, route)
                row["state"] = "verified"
            except regional.REGIONAL_FAILURES as error:
                _issue(route["source_region"], error)
                data["setup"] = "partial"
    except (wizard.Back, KeyboardInterrupt, EOFError):
        data["setup"] = "paused"
    _summary(data)
    return data

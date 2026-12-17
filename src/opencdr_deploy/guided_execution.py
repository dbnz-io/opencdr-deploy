"""Drive interactive regional Core installation using the original approvals and receipts."""

from __future__ import annotations

import math
import time
from datetime import UTC, datetime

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
        "Earlier Core jobs may still be saving detections. "
        f"The safety window lasts {DRAIN_SECONDS // 60} minutes from the last update. "
        "Core will index retained detections without replaying past events."
    )
    wizard.print_wrapped(
        f"Next check at {end.astimezone(UTC):%H:%M:%S} UTC, when the window ends. "
        "Press Ctrl+C to pause and keep this plan."
    )
    remaining = f"{seconds // 60:02}:{seconds % 60:02}"
    if not terminal_ui.interactive():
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
        wizard.print_wrapped(f"{label} · Next check in {POLL_SECONDS}s. Press Ctrl+C to pause.")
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
        self.current = current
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
        if part == "core" and config.get("organization"):
            from . import cohort_scope

            if cohort_scope.separate(
                {
                    "stage": config["core"]["stage"],
                    "stack_set_name": config["organization"]["stack_set_name"],
                }
            ):
                wizard.print_wrapped(
                    "Checking the separate StackSet, member stacks, storage names and Fleet "
                    "registrations. These checks can take a few minutes."
                )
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
            "Check the retained detection indexing receipt.",
        )
        if guide.companion(args.plan, "core", "recovery-approved.json").exists():
            live = guided_members.backfill(wizard.step_args(args, **member, apply=False), config)
            guide.require(
                live.get("retained_scan_verified") is True
                and live.get("state") == "completed"
                and live.get("job_id") == observed["job_id"]
                and live.get("deployment") == observed.get("deployment"),
                "Recheck detection indexing on the recovered physical stack.",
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
            "The indexing job changed. Check the original job.",
        )
        if observed.get("retained_scan_verified") is True and observed["state"] == "completed":
            guide.private_write(retained, observed)
            wizard.print_wrapped("Retained detection indexing complete", color="32")
            return job
        state = observed.get("state")
        revision = 0 if state == "ready-to-start" else observed.get("revision")
        guide.require(
            state in {"ready-to-start", "planned", "running"}
            and type(revision) is int
            and revision > previous,
            "Core did not confirm progress. Resume to check the original indexing job.",
        )
        if not writes:
            wizard.print_wrapped(
                f"Core will index retained detections in {account} · {config['core']['region']}. "
                "This makes existing detections searchable without replaying past events."
            )
            wizard.print_wrapped(
                f"Job · {terminal_ui.clean(job)} · up to {MAX_BATCHES} calls, "
                "at most 10 items per batch."
            )
            wizard.confirm(
                args.plan,
                args.plan_sha256,
                "Start or continue indexing retained detections?",
                show_review=False,
                action="Index retained detections",
            )
        guide.require(
            writes < MAX_BATCHES,
            "The approved scan limit was reached. Resume to approve another set of batches.",
        )
        if writes % 10 == 0:
            wizard.print_wrapped(f"Indexing retained detections · batch {writes + 1}")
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
            "The activation review belongs to a different account or indexing job.",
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
    row["indexing"] = "completed"
    attempted = set()
    while True:
        _check_member_files(args, account, member, context["backfill_id"])
        step = wizard.activation_step(args, config, account, member)
        if step is None:
            if row["detection"] != "active":
                row["detection"] = "active"
                wizard.print_wrapped("✓ Core detection feed verified", color="32")
                if "fleet" in config:
                    wizard.print_wrapped("Checking whether Fleet Manager knows this Core…")
            step = wizard.registration_step(args, config, account)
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


def _inspect_rollout(child, config, cohort, current, data, rows):
    """Keep read-only diagnostics separate from deployment and activation evidence."""
    if not current.get("operation_id") or not current.get("stack_set_arn"):
        return
    from . import guided_failed_rollout

    region = cohort["region"]
    wizard.print_wrapped("Checking current ZIP access and member stacks (read-only)…")
    try:
        report = guided_failed_rollout.inspect(child, config, cohort["members"], current)
    except regional.REGIONAL_FAILURES:
        report = None
    if not report or report.get("operation_id") != current["operation_id"]:
        wizard.print_wrapped(f"{region} · Read-only rollout inspection unavailable.", color="33")
        return
    data.setdefault("recovery", {})[region] = {k: v for k, v in report.items() if k != "members"}
    for row in rows:
        row["recovery"] = report["members"].get(row["account_id"], {})


def _rollout_summary(region, report):
    operation = terminal_ui.clean(report["operation_id"])
    wizard.print_wrapped(f"{region} · Original StackSet operation {operation}", color="36")
    if report["legacy_review"]:
        wizard.print_wrapped("The original approval cannot grant new ZIP permissions.")
    if report["zip_access"] == "missing":
        wizard.print_wrapped(
            "Could not match a ZIP read grant. Ask the bucket owner to review s3:GetObject for the "
            "affected StackSets execution roles on the exact Core runtime ZIP.",
            color="33",
        )
    elif report["zip_access"] == "candidate":
        wizard.print_wrapped("Possible ZIP read grant found. Effective access remains unverified.")
    else:
        wizard.print_wrapped("ZIP read access could not be checked.")


def _member_recovery(detail):
    instance = terminal_ui.clean(detail.get("instance", "unknown"))
    stack = terminal_ui.clean(detail.get("stack", "unknown"))
    wizard.print_wrapped(f"Current instance · {instance} · Stack · {stack}", indent="    ")
    for logical, label in (
        ("ArchiveBucket", "Archive bucket"),
        ("OpsDashboard", "CloudWatch dashboard"),
    ):
        if logical in detail.get("name_conflicts", []):
            wizard.print_wrapped(
                f"{label} name already in use during creation.", indent="    ", color="33"
            )
    counts = [detail.get(k) for k in ("retained_tables", "retained_buckets", "fixed_names")]
    if counts == [0, 0, 0]:
        wizard.print_wrapped(
            "No retained storage IDs in the stack history. Current storage unverified.",
            indent="    ",
        )
        return
    if all(type(n) is int and n >= 0 for n in counts):
        tables, buckets, fixed = counts
        wizard.print_wrapped(
            f"CloudFormation retention history · {tables} tables · {buckets} buckets · "
            f"{fixed} fixed names. Current existence and contents are unverified.",
            indent="    ",
        )
    elif (instance, stack) != ("CURRENT", "CREATE_COMPLETE"):
        wizard.print_wrapped("Retained resources unverified.", indent="    ")


def _package_summary(package):
    from .guided_packages import evaluator_status

    name = package.get("package_id", "")
    state = package.get("state")
    label = {
        "attention": "needs attention",
        "pending": "waiting for approval",
        "deferred": "deferred · no rules added",
        "stored": "stored",
    }.get(state, "status unverified")
    if state == "stored" and (count := package.get("rule_count")):
        label += f" · {count} {'rule' if count == 1 else 'rules'}"
    wizard.print_wrapped(
        f"Detection package · {name + ' · ' if name else ''}{label}", indent="    "
    )
    if state == "pending":
        wizard.print_wrapped(
            f"Owner review · {terminal_ui.clean(package['approval_id'])}", indent="    "
        )
    if state == "attention" and package.get("reason"):
        wizard.print_wrapped(terminal_ui.clean(package["reason"]), indent="    ", color="33")
    wizard.print_wrapped(evaluator_status(package), indent="    ")


def print_summary(data):
    ready = data["setup"] == "complete"
    packages = {
        (item["account_id"], item["home_region"]): item
        for item in data.get("detection_packages", [])
    }
    collection_pending = any(
        "stackset_result" not in row and row["collection"] not in {"not used", "verified"}
        for row in data["targets"]
    )
    title = {
        "complete": "Core infrastructure verified",
        "paused": "Core installation paused",
        "partial": "Core installation needs attention",
    }[data["setup"]]
    if ready and collection_pending:
        title = "Core installed · Fleet collection needs verification"
    wizard.heading(title)
    if started := data.get("checks_started_at"):
        wizard.print_wrapped(f"Checks · {started} to {datetime.now(UTC):%Y-%m-%d %H:%M} UTC")
    active = sum(row["detection"] == "active" for row in data["targets"])
    wizard.print_wrapped(
        f"Verified Core detection feeds · {active} of {len(data['targets'])} planned",
        color="32" if ready else "33",
    )
    for region, report in data.get("recovery", {}).items():
        _rollout_summary(region, report)
    for row in data["targets"]:
        wizard.print_wrapped(f"{row['account_id']} · {row['region']}", color="36")
        if "recovery_region" in data and "original_result" in row:
            message = (
                "Original deployment succeeded · Excluded from recovery"
                if row["original_result"] == "succeeded"
                else "Original deployment failed · Recovery incomplete"
            )
            wizard.print_wrapped(message, indent="    ")
            continue
        if "stackset_result" in row:
            wizard.print_wrapped(
                f"Original StackSet instance · {row['stackset_result']} · Feed activation blocked",
                indent="    ",
            )
            if "recovery" in row:
                _member_recovery(row["recovery"])
            if row.get("failure") == "s3-get-object-denied":
                denial = "S3 denied GetObject during the original deployment."
                if "recovery" not in row:
                    denial += " Check the StackSets execution role and Core ZIP bucket policy."
                wizard.print_wrapped(denial, indent="    ", color="33")
            continue
        wizard.print_wrapped(
            f"Deployment {row['deployment']} · Detection feed {row['detection']}", indent="    "
        )
        wizard.print_wrapped(
            f"Retained detection indexing · {row.get('indexing', 'unverified')}", indent="    "
        )
        registration = row["fleet_registration"]
        if registration != "not used":
            registered = registration == "registered"
            wizard.print_wrapped(
                f"Fleet registration {'verified' if registered else registration} · "
                f"Collection {row['collection']}",
                indent="    ",
                color="32" if registered and row["collection"] == "verified" else "33",
            )
            if not registered and row["detection"] == "active":
                wizard.print_wrapped(
                    "Core is active. Fleet registration still needs confirmation.",
                    indent="    ",
                    color="33",
                )
        _package_summary(packages.get((row["account_id"], row["region"]), {}))
    if active:
        wizard.print_wrapped(
            "New detection match · unverified · Notification delivery · unverified"
        )
        if any(row["fleet_registration"] != "not used" for row in data["targets"]):
            wizard.print_wrapped("Control Plane synchronization · unverified")
    for route in data["forwarding"]:
        wizard.print_wrapped(
            f"{route['account_id']} · {route['source_region']} · "
            f"Forwarding {route['state']} · Event delivery not observed"
        )
    for missed in data["excluded"]:
        wizard.print_wrapped(f"Excluded · {missed['account_id']} · {missed['region']}", color="33")
    if "recovery_region" not in data and collection_pending and not ready:
        wizard.print_wrapped("Fleet detection collection still needs verification.", color="33")
    wizard.print_wrapped(f"Private installation plan saved at {terminal_ui.clean(data['plan'])}")
    if "recovery_region" in data:
        wizard.print_wrapped(
            "Core recovery is incomplete. Keep your data and use ocdr install core to "
            "resume this saved plan. Do not start over or delete retained resources.",
            color="33",
        )
    elif any(
        "ArchiveBucket" in row.get("recovery", {}).get("name_conflicts", [])
        for row in data["targets"]
    ):
        wizard.print_wrapped(
            "An archive bucket name was already in use. Keep that bucket. "
            "Run ocdr remove core and select this unfinished rollout to check the "
            "failed accounts. After verified cleanup, start a new plan with ocdr install core. "
            "Resuming the old plan cannot change the names.",
            color="33",
        )
    elif any("stackset_result" in row for row in data["targets"]):
        wizard.print_wrapped(
            "Feed activation requires every member in the region to succeed. Resume checks "
            "the original operation without retrying it. Keep this plan and successful members. "
            "Review retained resources and name conflicts before any retry or cleanup.",
            color="33",
        )
    elif any(
        row["detection"] == "active" and row["fleet_registration"] == "unverified"
        for row in data["targets"]
    ):
        wizard.print_wrapped(
            "Run ocdr install core and choose Continue setup. "
            "The installer checks the original registration before asking to add an agent.",
            color="33",
        )
    elif any(item["state"] == "pending" for item in packages.values()):
        wizard.print_wrapped(
            "Ask the Core owner to review the listed IDs. After approval, "
            "run ocdr install core and continue this plan."
        )
    elif ready and collection_pending:
        wizard.print_wrapped(
            "Run ocdr install core and choose Continue setup to recheck collection."
        )
    elif not ready and (
        active < len(data["targets"])
        or any(route["state"] != "verified" for route in data["forwarding"])
    ):
        wizard.print_wrapped("Run ocdr install core to resume the original plan.")
    elif any(item["state"] == "deferred" for item in packages.values()):
        wizard.print_wrapped("Run ocdr install core and continue this plan to add rules later.")
    elif not ready and active:
        wizard.print_wrapped("Run ocdr install core to check the original package review.")
    elif any(item["state"] == "stored" for item in packages.values()):
        wizard.print_wrapped(
            "Check one authorized test event against an enabled rule. "
            "Verify the new match in Core and any alert at its destination."
        )
    if data["excluded"]:
        wizard.print_wrapped(
            "Fix the access issues and create a separate plan for excluded targets."
        )


def run(args, plan):
    reporting = []
    data = {
        "plan": str(args.plan),
        "checks_started_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M"),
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
                try:
                    _deploy(child, config)
                except _StackSetStopped as stopped:
                    from . import guided_recovery

                    if not guided_recovery.eligible(child, plan, stopped.current):
                        raise
                    data["recovery_region"] = region
                    outcomes = {item["account_id"]: item for item in stopped.targets}
                    for row in rows:
                        row["original_result"] = outcomes[row["account_id"]]["state"]
                    guided_recovery.run(child, config, cohort["members"], stopped.current, _poll)
                    verified = guide.status(child, config)["parts"]["core"]
                    guide.require(
                        verified.get("deployment_verified") and verified.get("recovery"),
                        "Recheck the saved recovery before continuing detection setup.",
                    )
                    del data["recovery_region"]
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
                    _inspect_rollout(child, config, cohort, error.current, data, rows)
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
            if (
                config["mode"] == "organization"
                and rows
                and all(row["fleet_registration"] == "registered" for row in rows)
            ):
                reporting.append((child, config))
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
    if reporting and data["setup"] != "paused":
        from . import fleet_reporting_setup

        # A reporting review is independent of the verified Core operations.
        try:
            fleet_reporting_setup.after_rollout(args, reporting)
        except (wizard.Back, KeyboardInterrupt, EOFError):
            wizard.print_wrapped("Fleet reporting paused. Your Core installations are unchanged.")
        except regional.REGIONAL_FAILURES as error:
            wizard.print_wrapped(
                "Fleet reporting needs attention. Your Core installations are unchanged.",
                color="33",
            )
            if isinstance(error, guide.FleetManagerError):
                wizard.print_wrapped(terminal_ui.clean(str(error)), color="33")
    # The interactive wizard can still update collection and package outcomes.
    if getattr(args, "defer_summary", False) and data["setup"] != "paused":
        data["summary_pending"] = True
    else:
        print_summary(data)
    return data

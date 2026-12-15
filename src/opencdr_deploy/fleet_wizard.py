"""Install and verify Fleet Manager before collecting any Core deployment settings."""

import time
from argparse import Namespace
from pathlib import Path
from uuid import uuid4

from . import __version__, fleet_installation, regional_install, regional_wizard
from . import guided_install as guide
from . import guided_wizard as wizard
from .wizard_draft import Draft


def plan_args(plan):
    return Namespace(plan=Path(plan["plan"]), plan_sha256=plan["plan_sha256"], output=None)


def last_installation(registry_path):
    plan = Draft.saved_plan(registry_path, fleet=True)
    if plan and fleet_installation.local_path(plan_args(plan)).is_file():
        return plan
    return None


def _plan(registry_path):
    wizard.heading("1 of 3 · Choose where Fleet Manager will run")
    fleet = regional_wizard._new_fleet(guide.inspect_local(registry_path)["profiles"])
    config = guide.validate_config({"mode": "fleet", "fleet": fleet}, Path.cwd())
    registry = Path(registry_path).expanduser().resolve()
    default = registry.with_name(
        f"fleet-{fleet['account_id']}-{fleet['region']}-{fleet['stage']}.plan.json"
    )
    # Even if a plan was moved, never attach its preparation or deployment
    # receipts to a new attempt at the same account, Region and stage.
    if not any(registry.parent.glob(f"{default.name}.fleet.*")):
        try:
            return guide.plan(config, default)
        except FileExistsError:
            pass
    return guide.plan(
        config,
        default.with_name(f"{default.stem.removesuffix('.plan')}-{uuid4().hex[:12]}.plan.json"),
    )


def start(registry_path, *, resume_saved=False):
    wizard.heading(f"Fleet Manager installation (ocdr {__version__})")
    wizard.print_wrapped(
        "Fleet Manager manages your agents. Core runs detections in your AWS accounts. "
        "You can install Core next or come back later."
    )
    wizard.print_wrapped("Use /back to revise a choice and /exit to save and pause.")
    with Draft.open(registry_path, fleet=True) as draft:
        try:
            with wizard.recording(draft) as history:
                if (draft.plan or draft.answers) and not resume_saved:
                    wizard.heading("Saved Fleet installation")
                    if draft.plan:
                        print(f"  {draft.plan['plan']}")
                    choice = wizard.choose(
                        "Fleet installation",
                        ["Continue saved Fleet installation", "Start over", "Save and exit"],
                    )
                    if choice == "Save and exit":
                        raise EOFError
                    if choice == "Start over":
                        draft.clear()
                while True:
                    history.clear()
                    try:
                        new_plan = not draft.plan
                        if new_plan:
                            with wizard.section("fleet"):
                                plan = _plan(registry_path)
                            draft.set_plan(plan["plan"], plan["plan_sha256"])
                        args = plan_args(draft.plan)
                        config = guide.read_plan(args.plan, args.plan_sha256)
                        result = resume(args, config, allow_edit=new_plan, can_switch=True)
                        if result.get("setup") == "new-environment":
                            target = config["fleet"]
                            with wizard.section("fleet"):
                                draft.revise_plan(
                                    updated_answers={
                                        wizard.draft_key("fleet-profile"): target["profile"],
                                        wizard.draft_key("Fleet Manager deployment Region"): target[
                                            "region"
                                        ],
                                        wizard.draft_key(wizard.FLEET_STAGE_PROMPT): result[
                                            "stage"
                                        ],
                                    }
                                )
                            continue
                        if result.get("setup") == "paused":
                            wizard.storage_receipt(draft)
                        if result.get("setup") != "edit":
                            return result
                        draft.revise_plan()
                        raise wizard.Back
                    except wizard.Back:
                        if history:
                            draft.forget(history[-1])
                            print("Back to the previous Fleet setup choice.")
                        else:
                            raise
                    except wizard.ApprovalDeclined:
                        raise EOFError from None
                    except regional_install.REGIONAL_FAILURES as error:
                        print(wizard._setup_error(error))
                        try:
                            choice = wizard.choose("Fleet setup", ["Retry", "Save and exit"])
                        except wizard.Back:
                            if not history:
                                raise
                            draft.forget(history[-1])
                            continue
                        if choice == "Save and exit":
                            raise EOFError from None
        except wizard.Back:
            return {"setup": "back"}
        except (EOFError, KeyboardInterrupt):
            wizard.paused_setup(draft, "ocdr install fleet")
            return {"setup": "paused", "plan": draft.plan}


def _export_connection(args, config):
    from . import fleet_control_plane

    export = (
        fleet_installation.export_hosted
        if "platform_connection_file" in config["fleet"]
        else fleet_control_plane.export_connection
    )
    return export(args, config, present=True)


def view_connection(reference):
    """Offer the private JSON again only after verifying the same deployment in AWS."""
    args = plan_args(reference)
    try:
        _export_connection(args, guide.read_plan(args.plan, args.plan_sha256))
    except regional_install.REGIONAL_FAILURES as error:
        wizard.print_wrapped("Control Plane JSON could not be verified.", color="33")
        wizard.print_wrapped(wizard._setup_error(error))
        wizard.print_wrapped("Run ocdr install connect to check the original connection.")


def _complete(args, config, result):
    result["setup"] = "complete"
    result["fleet_configuration"] = fleet_installation.export_local(args, config)
    target = config["fleet"]
    result["deployment_verified"] = True
    wizard.heading("Fleet Manager installation complete")
    wizard.print_wrapped(
        f"AWS account {target['account_id']} · {target['region']} · {target['stage']}"
    )
    wizard.print_wrapped("✓ Fleet deployment verified in AWS.", color="32")
    wizard.print_wrapped("Core setup only · saved automatically for this computer")
    wizard.print_wrapped(result["fleet_configuration"])
    wizard.print_wrapped("Keep this local file out of the Control Plane.", color="33")

    state = result.setdefault("control_plane", "setup-skipped")
    hosted = "platform_connection_file" in target
    if hosted or state in {"ready-to-export", "file-ready-to-import"}:
        result["control_plane"] = "export-pending"
        while True:
            try:
                result["connection"] = _export_connection(args, config)
            except regional_install.REGIONAL_FAILURES as error:
                wizard.heading("Fleet deployed · Control Plane export needs attention")
                wizard.print_wrapped(wizard._setup_error(error), color="33")
                if (
                    wizard.choose(
                        "Connection export", ["Retry export", "Continue with local configuration"]
                    )
                    == "Continue with local configuration"
                ):
                    break
            else:
                result["control_plane"] = "connection-file-saved"
                break
    elif state in {"setup-started", "export-unverified"}:
        wizard.print_wrapped(
            "The Control Plane file still needs verification. Choose Connect to Control Plane "
            "to check the original operation or run ocdr install connect later.",
            color="33",
        )
    else:
        wizard.heading("Connect your workspace")
        wizard.print_wrapped(
            "Choose Connect to Control Plane to set up read-only access, save the connection "
            "file and copy the JSON here. You can also run ocdr install connect later."
        )
    from . import fleet_delegation

    result["delegation"] = fleet_delegation.readiness(target)
    return result


def check_status(reference):
    """Recheck the original deployment and its read-only API without changing setup."""
    from .fleet_api import FleetAPI

    wizard.heading("Fleet Manager status")
    args = plan_args(reference)
    try:
        config = guide.read_plan(args.plan, args.plan_sha256)
        guide.require(config.get("mode") == "fleet", "Choose a Fleet Manager installation.")
        target = config["fleet"]
        wizard.print_wrapped(
            f"AWS account {target['account_id']} · {target['region']} · {target['stage']} · "
            f"profile {target['profile']}"
        )
        wizard.print_wrapped("Checking CloudFormation and the Fleet API with read-only calls.")
        installation, stack_status = fleet_installation.verified_stack(args, config)
    except regional_install.REGIONAL_FAILURES as error:
        wizard.print_wrapped("Fleet Manager installation could not be verified.", color="33")
        wizard.print_wrapped(wizard._setup_error(error))
        wizard.print_wrapped(
            "Check the original stack in CloudFormation and the saved AWS profile, then retry."
        )
        return

    wizard.print_wrapped(
        f"✓ CloudFormation · {stack_status}. Original stack, template and API endpoint verified.",
        color="32",
    )
    fleet = installation["fleet"]
    try:
        api = FleetAPI(
            {**fleet, "security_account_id": fleet["account_id"], "access": "observer"},
            guide.own_session(fleet),
        )
        status = api.verify()
    except regional_install.REGIONAL_FAILURES as error:
        wizard.print_wrapped("Fleet is deployed. The Fleet API check was inconclusive.", color="33")
        wizard.print_wrapped(wizard._setup_error(error))
        wizard.print_wrapped(
            "Check the Fleet profile and execute-api:Invoke for "
            "GET /management/observer/v1/status, then retry."
        )
        return

    version = status.get("version")
    suffix = f" · version {version}" if guide.matches(r"\d+\.\d+\.\d+", version) else ""
    wizard.print_wrapped(f"✓ Fleet API · deployment identity verified{suffix}.", color="32")
    wizard.print_wrapped("✓ Fleet Manager is installed and responding.", color="1;32")
    wizard.print_wrapped(
        "The Control Plane connection, StackSets delegation and Core agents are separate checks."
    )


def _preparation_guidance(reason):
    return {
        "local-record-unverified": (
            "The saved preparation record does not match this plan. "
            "Check the original plan and receipts before retrying."
        ),
        "aws-identity-unverified": (
            "The saved AWS profile could not be verified. Check sign-in and account access."
        ),
        "change-set-lookup-unavailable": (
            "The original change set could not be checked. "
            "Verify cloudformation:DescribeChangeSet access with this profile."
        ),
        "change-set-identity-unverified": (
            "The change set does not match the saved request. Check its account and Region."
        ),
        "change-set-not-found": (
            "AWS could not find the saved change set. Check the original stack and "
            "request before starting over. No replacement will be created automatically."
        ),
    }.get(
        reason,
        "The state of the original change set could not be verified. "
        "Inspect its status in CloudFormation before continuing.",
    )


def _blocked_setup(args, config, observed, can_switch):
    target = config["fleet"]
    stage = target["stage"]
    tables = observed.get("conflicting_tables", [])
    if tables:
        wizard.heading("Fleet Manager · existing storage")
        count = len(tables)
        wizard.print_wrapped(
            f"{count} DynamoDB {'table already exists' if count == 1 else 'tables already exist'} "
            f"for {stage} in {target['region']}. A fresh installation cannot create them again.",
            color="33",
        )
        wizard.print_wrapped(", ".join(tables))
        wizard.print_wrapped(
            "An earlier uninstall may have retained these tables. To keep using the data, "
            "save and exit for a storage recovery review. To start fresh, run ocdr remove fleet "
            "and select Fleet data only for a permanent deletion review."
        )
    else:
        wizard.heading("Fleet Manager · change set failed")
    if observed["state"] == "preparation-failed":
        wizard.print_wrapped(
            f"CloudFormation rejected the change set before deployment. In {target['region']}, "
            f"open {guide.stack_name(config, 'fleet')} → Change sets → "
            f"{guide.review_name(args.plan_sha256, 'fleet')} for details."
        )
    if observed.get("reason") in {"event-lookup-unavailable", "event-lookup-incomplete"}:
        wizard.print_wrapped(
            "The validation details could not be verified. Check CloudFormation events "
            "and cloudformation:DescribeEvents access for this profile."
        )
    if not tables or not can_switch:
        return None
    wizard.print_wrapped(
        "A different environment starts a separate Fleet with empty storage. "
        "It leaves the original plan and existing AWS resources in place."
    )
    if (
        wizard.choose(
            "Fleet installation",
            {
                "save": "Save and exit",
                "new": "Choose a different environment",
            },
        )
        != "new"
    ):
        return None
    while True:
        new_stage = wizard.ask("New environment name")
        if guide.matches(guide.STAGE, new_stage) and new_stage != stage:
            return {"setup": "new-environment", "stage": new_stage}
        wizard.print_wrapped(
            f"Choose a name other than {stage}. Start with a lowercase letter and use up "
            "to 18 lowercase letters, digits or hyphens."
        )


def resume(args, config, *, allow_edit=False, can_switch=False):
    guide.require(config["mode"] == "fleet", "Choose a Fleet Manager installation plan")
    wizard.terminal()
    target = config["fleet"]
    result = {"plan": str(args.plan), "plan_sha256": args.plan_sha256}
    wizard.print_wrapped(
        f"Fleet Manager · {target['account_id']} · {target['region']} · {target['stage']}"
    )
    wizard.print_wrapped(
        "Your plan is saved. Ctrl+C pauses monitoring and keeps the AWS operation."
    )
    checks = 0
    refreshed = False
    while True:
        try:
            observed = guide.status(
                wizard.step_args(args, output=None, interactive_fleet=True), config
            )["parts"]["fleet"]
            if observed.get("deployment_verified"):
                result["control_plane"] = observed.get("control_plane", "setup-skipped")
                return _complete(args, config, result)
            state = observed.get("state", "unconfirmed")
            if state == "preparation-failed":
                choice = _blocked_setup(args, config, observed, can_switch)
                if choice:
                    return choice
                break
            if state == "preparation-pending" and checks < 30:
                if checks % 6 == 0:
                    wizard.print_wrapped(
                        "CloudFormation is preparing the original change set. Checking again in 5s."
                    )
                time.sleep(5)
                checks += 1
                continue
            if state.startswith("preparation-"):
                wizard.heading("Fleet Manager · preparation paused")
                wizard.print_wrapped(
                    f"Check {guide.stack_name(config, 'fleet')} in {target['region']} → "
                    f"Change sets → {guide.review_name(args.plan_sha256, 'fleet')}."
                )
                if state == "preparation-review-missing":
                    wizard.print_wrapped(
                        "The change set exists, but the original local review is missing. "
                        "Restore that review before continuing. Nothing will be applied."
                    )
                    break
                if state == "preparation-pending":
                    wizard.print_wrapped("The original change set is still being prepared.")
                else:
                    wizard.print_wrapped(_preparation_guidance(observed.get("reason")))
                if (
                    wizard.choose("Fleet installation", ["Check status", "Save and exit"])
                    == "Save and exit"
                ):
                    break
                checks = 0
                continue
            if state in ("not-prepared", "REVIEW_IN_PROGRESS"):
                prepare = state == "not-prepared"
                wizard.heading(
                    "2 of 3 · Prepare the AWS changes"
                    if prepare
                    else "3 of 3 · Review and deploy Fleet Manager"
                )
                regional_install._refresh_preflight(
                    target["profile"],
                    target["account_id"],
                    target["region"],
                    "fleet",
                    target["stage"],
                    artifact_buckets={target["region"]: target["artifact_bucket"]},
                )
                if prepare and allow_edit:
                    wizard.print_wrapped(
                        "Use /back to revise setup before preparing the change set."
                    )
                else:
                    wizard.print_wrapped("Use /back or /exit to pause with this exact plan.")
                try:
                    wizard.infrastructure_step(
                        args, config, "prepare Fleet" if prepare else "apply Fleet"
                    )
                except guide.FleetTableConflict as error:
                    choice = _blocked_setup(
                        args,
                        config,
                        {"state": "blocked", "conflicting_tables": error.tables},
                        can_switch,
                    )
                    if choice:
                        return choice
                    break
                except regional_install.REGIONAL_FAILURES:
                    # A waiter error may hide a terminal rejection. Inspect the original
                    # change set once before offering another action. Never resubmit it.
                    if (
                        prepare
                        and guide.companion(args.plan, "fleet", "prepare-started.json").exists()
                        and not guide.companion(args.plan, "fleet", "review.json").exists()
                    ):
                        wizard.print_wrapped("Checking the original CloudFormation change set…")
                        continue
                    raise
                except wizard.Back:
                    if (
                        allow_edit
                        and prepare
                        and not any(
                            guide.companion(args.plan, "fleet", suffix).exists()
                            for suffix in (
                                "prepare-started.json",
                                "review.json",
                                "apply-started.json",
                            )
                        )
                    ):
                        return {"setup": "edit"}
                    raise
                wizard.print_wrapped(
                    "Change set prepared. Nothing has been deployed yet."
                    if prepare
                    else "Deployment submitted. Checking AWS automatically…",
                    color="36",
                )
                continue
            if (
                state
                in {
                    "CREATE_IN_PROGRESS",
                    "UPDATE_IN_PROGRESS",
                    "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS",
                }
                and checks < 90
            ):
                if checks % 6 == 0:
                    wizard.print_wrapped(
                        f"AWS is deploying Fleet Manager · {checks * 10}s elapsed. "
                        "Next check in 10s."
                    )
                time.sleep(10)
                checks += 1
                continue
            wizard.heading("Fleet Manager needs verification")
            if state == "UPDATE_ROLLBACK_COMPLETE":
                from .guided_fleet_reuse import rollback_message

                wizard.print_wrapped(rollback_message(target), color="33")
            else:
                wizard.print_wrapped(
                    f"AWS status · {state}. Check CloudFormation for "
                    f"{guide.stack_name(config, 'fleet')} in {target['region']}. "
                    "The installer will only check the original operation.",
                    color="33",
                )
            if (
                wizard.choose("Fleet installation", ["Check status", "Save and exit"])
                == "Save and exit"
            ):
                break
            checks = 0
        except (wizard.Back, EOFError, KeyboardInterrupt):
            break
        except regional_install.REGIONAL_FAILURES as error:
            if str(error) == "No approval recorded for this step":
                break
            wizard.print_wrapped(wizard._setup_error(error), color="33")
            try:
                if not refreshed and wizard._refresh_sso(target["profile"], error):
                    refreshed = True
                    continue
                if (
                    wizard.choose("Fleet installation", ["Check again", "Save and exit"])
                    == "Save and exit"
                ):
                    break
            except (wizard.Back, EOFError, KeyboardInterrupt):
                break
    wizard.print_wrapped(
        "Fleet progress is saved. Run ocdr install fleet to continue this installation."
    )
    wizard.print_wrapped(f"Original plan · {args.plan}")
    return {**result, "setup": "paused"}

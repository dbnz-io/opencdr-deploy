"""Install and verify Fleet Manager before collecting any Core deployment settings."""

from argparse import Namespace
from pathlib import Path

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
    wizard.heading("Configure Fleet Manager")
    fleet = regional_wizard._new_fleet(guide.inspect_local(registry_path)["profiles"])
    config = guide.validate_config({"mode": "fleet", "fleet": fleet}, Path.cwd())
    registry = Path(registry_path).expanduser().resolve()
    default = registry.with_name(
        f"fleet-{fleet['account_id']}-{fleet['region']}-{fleet['stage']}.plan.json"
    )
    wizard.heading("Save the Fleet deployment plan")
    wizard.print_wrapped(
        "The plan keeps your AWS scope and release together so you can resume this installation."
    )
    while True:
        output = wizard.setup_path(wizard.ask("Fleet deployment plan file", str(default)))
        try:
            return guide.plan(config, output)
        except FileExistsError:
            print("A file already exists there. Enter a new path or /exit to save your choices.")


def start(registry_path):
    wizard.heading(f"Fleet Manager installation (ocdr {__version__})")
    wizard.print_wrapped(
        "Fleet Manager is the management layer for OpenCDR Core agents. "
        "Core runs detections in your AWS accounts. You can install Core after Fleet or later."
    )
    wizard.print_wrapped(
        "For a hosted Control Plane connection, have the private workspace Fleet bootstrap JSON "
        "ready. The installer also saves a local Fleet configuration for Core setup."
    )
    wizard.print_wrapped("Use /back to revise a choice and /exit to save and pause.")
    with Draft.open(registry_path, fleet=True) as draft:
        try:
            with wizard.recording(draft) as history:
                if draft.plan or draft.answers:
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
                while not draft.plan:
                    history.clear()
                    try:
                        with wizard.section("fleet"):
                            plan = _plan(registry_path)
                        draft.set_plan(plan["plan"], plan["plan_sha256"])
                    except wizard.Back:
                        if history:
                            draft.forget(history[-1])
                            print("Back to the previous Fleet setup choice.")
                        else:
                            raise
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
                args = plan_args(draft.plan)
            return resume(args, guide.read_plan(args.plan, args.plan_sha256))
        except (wizard.Back, EOFError, KeyboardInterrupt):
            print("\nFleet progress is saved. Run ocdr install fleet to continue.")
            return {"setup": "paused", "plan": draft.plan}


def _complete(args, config, result):
    wizard.heading("Fleet deployment verified")
    result["fleet_configuration"] = fleet_installation.export_local(args, config)
    target = config["fleet"]
    result["control_plane"] = "setup-skipped"
    if "platform_connection_file" in target:
        result["control_plane"] = "export-pending"
        while True:
            try:
                result["connection"] = fleet_installation.export_hosted(args, config)
            except regional_install.REGIONAL_FAILURES as error:
                wizard.heading("Fleet deployed · Control Plane export needs attention")
                print(wizard._setup_error(error))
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

    result["deployment_verified"] = True
    wizard.heading("Fleet Manager installation complete")
    wizard.print_wrapped(
        f"AWS account {target['account_id']} · {target['region']} · {target['stage']}"
    )
    wizard.print_wrapped(f"Saved local Fleet configuration to {result['fleet_configuration']}.")
    if "connection" in result:
        wizard.print_wrapped(
            f"Import this private JSON in the Control Plane: {result['connection']}"
        )
    elif result["control_plane"] == "export-pending":
        wizard.print_wrapped("Run ocdr install fleet to retry exporting the Control Plane file.")
    else:
        wizard.print_wrapped("Use the local configuration to continue Core setup on this machine.")
    return result


def resume(args, config):
    guide.require(config["mode"] == "fleet", "Choose a Fleet Manager installation plan")
    wizard.terminal()
    target = config["fleet"]
    result = {"plan": str(args.plan), "plan_sha256": args.plan_sha256}
    wizard.heading("Deploy and verify Fleet Manager")
    wizard.print_wrapped(f"Fleet plan saved at {args.plan}.")
    wizard.print_wrapped("Review the AWS change set and approve it before deployment.")
    while True:
        try:
            observed = guide.status(wizard.step_args(args, output=None), config)["parts"]["fleet"]
            if observed.get("deployment_verified"):
                return _complete(args, config, result)
            state = observed.get("state", "unconfirmed")
            print(f"Fleet deployment status: {state}.")
            step = wizard.infrastructure_next("fleet", observed)
            options = {
                "prepare Fleet": "Prepare Fleet change set",
                "apply Fleet": "Review and apply the prepared Fleet change set",
            }
            choices = {step: options[step]} if step else {}
            choices.update({"Check status": "Check status", "Save and exit": "Save and exit"})
            selected = wizard.choose("Next Fleet step", choices)
            if selected == "Save and exit":
                break
            if selected != "Check status":
                regional_install._refresh_preflight(
                    target["profile"],
                    target["account_id"],
                    target["region"],
                    "fleet",
                    target["stage"],
                    artifact_buckets={target["region"]: target["artifact_bucket"]},
                )
                wizard.display(wizard.infrastructure_step(args, config, selected))
        except (wizard.Back, EOFError, KeyboardInterrupt):
            break
        except regional_install.REGIONAL_FAILURES as error:
            print(wizard._setup_error(error))
            try:
                if wizard.choose("Fleet installation", ["Check again", "Save and exit"]) == (
                    "Save and exit"
                ):
                    break
            except (wizard.Back, EOFError, KeyboardInterrupt):
                break
    print("Fleet progress is saved. Run ocdr install fleet to continue this installation.")
    return {**result, "setup": "paused"}

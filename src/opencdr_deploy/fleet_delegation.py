"""Offer reviewed Organization access for a verified Fleet, independently of Core."""

import time
from functools import partial

from . import fleet_installation, fleet_wizard, guided_scope, regional_install
from . import guided_install as guide
from . import guided_wizard as ui
from . import stackset_admin_bootstrap as bootstrap

SCHEMA = "opencdr.fleet-stackset-admin-review/v1"


def _verified(args):
    config = guide.read_plan(args.plan, args.plan_sha256)
    fleet = fleet_installation.read_local(args, config)
    guide.require(
        fleet == fleet_installation._verified_installation(args, config),
        "The saved Fleet differs from the deployed stack. Verify Fleet Manager first.",
    )
    return fleet["fleet"]


def readiness(target):
    """A failed optional read must never prevent saving the Fleet or connecting it."""
    ui.heading("Multiple AWS accounts · StackSets")
    try:
        state = guided_scope.delegation_check(guide.own_session(target), target["region"])
    except regional_install.REGIONAL_FAILURES:
        state = "unverified"
    if state == "ready":
        ui.print_wrapped("✓ Fleet has verified StackSets delegated access.", color="32")
    else:
        ui.print_wrapped(
            {
                "not-delegated": "AWS says Fleet is not a StackSets delegated administrator.",
                "access-denied": "AWS denied the StackSets check. Check Fleet profile access.",
                "unverified": "Fleet StackSets access has not been verified.",
            }[state],
            color="33",
        )
        ui.print_wrapped(
            "For multiple accounts, choose Set up StackSets delegation before installing Core. "
            "For a single account you can skip this. Resume later with ocdr install delegate."
        )
    return state


def _waiting_for(result):
    if result.get("trust") == "pending":
        return "CloudFormation and Organizations to agree on StackSets trusted access"
    if result.get("trust") != "enabled":
        return "CloudFormation to confirm StackSets trusted access"
    if result.get("delegate") != "registered":
        return "Organizations to confirm Fleet registration"
    return "Fleet to verify its delegated StackSets access"


def _wait(result, check):
    """Check only AWS reads while propagation is pending. Never retry a write here."""
    started = time.monotonic()
    last_update = None
    while result["state"] == "pending":
        elapsed = int(time.monotonic() - started)
        interval = 5 if elapsed < 300 else 30
        stage = (_waiting_for(result), interval)
        if last_update is None:
            ui.heading("Verifying StackSets access")
            ui.print_wrapped("Press Ctrl+C to pause. Resume with ocdr install delegate.")
        if last_update is None or last_update[0] != stage or elapsed - last_update[1] >= 30:
            ui.print_wrapped(
                f"{elapsed // 60:02}:{elapsed % 60:02} elapsed · Waiting for {stage[0]}. "
                f"Checking every {interval} seconds.",
                color="36",
            )
            last_update = (stage, elapsed)
        time.sleep(interval)
        checked = check()
        if result.get("attempts") and checked["state"] in {"prepared", "pending", "ready"}:
            guide.require(
                checked.get("attempts") == result["attempts"],
                "The saved StackSets operation changed while waiting. Check the original review.",
            )
        result = checked
    return result


def _report(result):
    state = result["state"]
    if state == "ready":
        ui.print_wrapped(
            "✓ StackSets delegation verified for Fleet. You can install Core.", color="32"
        )
    else:
        ui.print_wrapped(
            {
                "denied": "Check access for the management and Fleet profiles.",
                "stale": "Review expired or AWS state changed. Check the original plan.",
                "unknown": "AWS outcome unconfirmed. Check the original operation.",
            }.get(state, "StackSets delegation is not yet verified."),
            color="33",
        )
        for blocker in result.get("blockers", []):
            ui.print_wrapped(blocker.replace("_", " "))
        ui.print_wrapped("Keep this Fleet installation. Run ocdr install delegate to recheck.")
    return {"state": state}


def _review(args, fleet, scope):
    native = guide.companion(args.plan, "fleet", "stackset-admin.json")
    wrapper = guide.companion(args.plan, "fleet", "stackset-admin-review.json")
    if not native.exists():
        guide.require(not wrapper.exists(), "Restore the original StackSets review file.")
        # Planning reads AWS and writes a local review only once the reads agree.
        prepare = partial(bootstrap.plan_stackset_admin, output=native, **scope)
        result = _wait(prepare(), prepare)
        if not result.get("plan_sha256") or result["state"] == "ready":
            return _report(result)
        native_pin = result["plan_sha256"]
    else:
        native_pin = ui.existing_pin(native)
    document = guide.read_json(native, native_pin, private=True)
    guide.require(
        document.get("scope") == scope,
        "The saved review belongs to a different Organization, account or profile.",
    )
    binding = {
        "schema": SCHEMA,
        "scope": scope,
        "stack_id": fleet["stack_id"],
        "plan_sha256": args.plan_sha256,
        "native_plan_sha256": native_pin,
    }
    if not wrapper.exists():
        guide.private_write(wrapper, binding)
    saved, review_pin = guide.read_pinned_json(wrapper, private=True)
    guide.require(
        saved == binding, "The saved StackSets review differs from this Fleet installation."
    )
    operation = {
        "plan": native,
        "plan_sha256": native_pin,
        "management_profile": scope["management_profile"],
        "fleet_profile": fleet["profile"],
    }
    observe = partial(bootstrap.observe_stackset_admin, **operation)
    current = _wait(observe(), observe)
    if current["state"] != "prepared":
        return _report(current)
    ui.heading("Review Organization access")
    ui.print_wrapped(
        "Delegation lets this account deploy StackSets across the Organization. "
        "It does not install Core or enroll future accounts.",
        color="33",
    )
    if current.get("trust") == "enabled":
        ui.print_wrapped("Trusted access is enabled. Only Fleet registration needs approval.")
    else:
        ui.print_wrapped("Enable StackSets trusted access for the Organization.")
    if current.get("delegate") != "registered":
        ui.print_wrapped(
            f"Register Fleet account {fleet['account_id']} as delegated administrator."
        )
    ui.confirm(
        wrapper,
        review_pin,
        "Review StackSets access for this Fleet",
        action="Apply the reviewed access",
        native_path=native,
    )

    def apply_review():
        guide.require(
            _verified(args) == fleet
            and guide.read_json(wrapper, review_pin, private=True) == binding,
            "Fleet changed during review. No further delegation changes requested.",
        )
        return _wait(bootstrap.apply_stackset_admin(**operation), observe)

    result = apply_review()
    if result["state"] == "prepared":
        # Activation took time. Only the second operation from this same approval
        # may remain. The native journal rechecks the plan and fences each write.
        attempts = result.get("attempts", [])
        guide.require(
            [step["id"] for step in document["steps"]] == [bootstrap.ACTIVATE, bootstrap.REGISTER]
            and len(attempts) == 1
            and attempts[0]["step"] == bootstrap.ACTIVATE
            and attempts[0]["receipt"] == "accepted"
            and result.get("trust") == "enabled"
            and result.get("delegate") == "missing",
            "StackSets access changed. Review the original operation before continuing.",
        )
        ui.print_wrapped(
            "✓ Trusted access verified. Registering the approved Fleet account.", color="32"
        )
        result = apply_review()
    return _report(result)


def run(reference, registry_path):
    args = fleet_wizard.plan_args(reference)
    fleet = _verified(args)
    ui.heading("Set up StackSets delegation")
    ui.print_wrapped(
        f"Fleet Manager · {fleet['account_id']} · {fleet['region']} · {fleet['profile']}"
    )
    session = guide.own_session(fleet)
    if guided_scope.delegation_check(session, fleet["region"]) == "ready":
        return _report({"state": "ready"})
    profiles = guide.inspect_local(registry_path)["profiles"]
    org, management, admin = guided_scope._resolve(fleet, session, profiles)
    if management == fleet["account_id"]:
        ui.print_wrapped(
            "Fleet runs in the management account. No delegation is needed. "
            "Core can use this account directly after StackSets trusted access is enabled."
        )
        return {"state": "not-required"}
    management_profile = admin.get("management_profile") or guided_scope._management_profile(
        profiles, fleet, management
    )
    scope = {
        "management_profile": management_profile,
        "fleet_profile": fleet["profile"],
        "organization_id": org,
        "management_account_id": management,
        "fleet_account_id": fleet["account_id"],
        "region": fleet["region"],
    }
    return _review(args, fleet, scope)


def start(reference, registry_path):
    try:
        return run(reference, registry_path)
    except KeyboardInterrupt:
        ui.print_wrapped("Paused. AWS changes already requested may still finish.")
        ui.print_wrapped("Run ocdr install delegate to check the same Fleet and continue.")
        return {"state": "paused"}
    except (ui.Back, ui.ApprovalDeclined):
        return {"state": "paused"}
    except regional_install.REGIONAL_FAILURES as error:
        ui.print_wrapped(ui._setup_error(error), color="33")
        ui.print_wrapped("Run ocdr install delegate to continue with the saved Fleet.")
        return {"state": "paused"}

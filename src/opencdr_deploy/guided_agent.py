"""Create a private agent.json from a running Core, then optionally register it."""

import os
import sys
from argparse import Namespace

import boto3

from . import (
    cli,
    existing_core,
    fleet_installation,
    fleet_manager,
    installation_commands,
    sso_access,
    terminal_ui,
)
from . import guided_fleet_reuse as reuse
from . import guided_install as guide
from . import guided_registration as registration
from . import guided_wizard as wizard
from .fleet_api import FleetManagerError
from .regional_wizard import _read_with_sso as read

say = wizard.print_wrapped


def _scope(row):
    return " · ".join(row[key] for key in ("account_id", "region", "stage"))


def _search(profile, region):
    if not profile:
        profile = wizard.selected_profile(sorted(boto3.Session().available_profiles))
    guide.require(guide.matches(guide.PROFILE, profile), "Choose a named AWS profile.")
    if not region:
        default = (
            wizard.get_session().full_config.get("profiles", {}).get(profile, {}).get("region")
        )
        region = wizard.ask("Core AWS Region", default)
    guide.require(guide.matches(guide.REGION, region), "Enter a Region such as us-east-1.")
    say(f"Searching {region} with {sso_access.display_profile(profile)}…")
    stacks = read(profile, existing_core.discover, profile, region)
    guide.require(stacks, "No supported Core found. Check the AWS profile and Core home Region.")
    options = {str(i): f"{_scope(row)} · {row['stack_name']}" for i, row in enumerate(stacks, 1)}
    selected = wizard.choose("Select a Core to verify", options)
    return profile, stacks[int(selected) - 1]


def _pick(records, profile, region):
    choices = [
        row
        for row in records
        if row.part == "core"
        and row.stack_id
        and row.profile
        and (not profile or profile == row.profile)
        and (not region or region == row.region)
    ]
    options = {str(i): installation_commands._summary(row) for i, row in enumerate(choices, 1)}
    options["search"] = "Find Core in an AWS account"
    options["cancel"] = "Cancel"
    if not choices:
        say("No matching Core saved here. Find the running stack using its AWS profile.")
    choice = wizard.choose("Which Core do you want to use?", options)
    if choice == "cancel":
        raise EOFError
    if choice == "search":
        return _search(profile, region)
    row = choices[int(choice) - 1]
    item = read(row.profile, existing_core.candidate, row.profile, row.region, row.stack_id)
    guide.require(
        (item["account_id"], item["region"], item["stage"])
        == (row.account_id, row.region, row.stage),
        "The Core identity differs from the saved installation.",
    )
    return row.profile, item


def _private_folder(registry_path, agent_id):
    root = registry_path.parent / "agents"
    registry_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    for folder in (root, root / agent_id):
        folder.mkdir(mode=0o700, exist_ok=True)
        state = folder.lstat()
        guide.require(
            not folder.is_symlink()
            and folder.is_dir()
            and state.st_uid == os.geteuid()
            and not state.st_mode & 0o077,
            "Use a private agents folder owned by your user.",
        )
    return root / agent_id


def _claim(folder, fleet):
    # Both entry points verify this Fleet identity. Names, AWS profiles, output paths
    # and management URL aliases must not give the same agent another submission.
    scope = [
        fleet.get("security_account_id", fleet.get("account_id")),
        fleet["region"],
        fleet["stage"],
    ]
    return folder / (guide.artifacts.sha256(guide.encode(scope)) + ".registration.json")


def _pending(claim, body):
    if not claim.exists() and not claim.is_symlink():
        return False
    try:
        prior = guide.read_json(claim, private=True)
    except (OSError, FleetManagerError):
        raise FleetManagerError(
            "The original registration record could not be verified. Check this agent in Fleet."
        ) from None
    guide.require(
        prior
        == {
            "agent_id": body["agent_id"],
            "registration_sha256": guide.artifacts.sha256(guide.encode(body)),
        },
        "A different registration was attempted for this Fleet and agent. "
        "Check the original request in Fleet Manager before changing it.",
    )
    return True


def _legacy_attempt(registry_path, registry, folder, fleet, agent_id):
    """Recognize earlier wizard attempts that predate the common reservation."""
    # A 0.13 standalone claim stores only a hash of the physical stack ARN.
    # File mode has no verified ARN. Never guess a match or request new AWS access.
    if any(folder.glob("*.attempt.json")):
        return True
    for row in installation_commands._visible(registry_path, registry):
        if row.part != "core" or row.source not in {"guided", "stackset"}:
            continue
        claim = guide.companion(row.path, agent_id, "register-started.json")
        if claim.exists() or claim.is_symlink():
            original = guide.read_plan(row.path, row.plan_sha256)
            if "fleet" in original and _claim(folder, original["fleet"]) == _claim(folder, fleet):
                return True
    return False


def file_attempt(registry_path, registry, fleet, api, body):
    """Keep the first noninteractive POST unchanged. A retry can only reconcile."""
    existing = registry_path.parent / "agents" / body["agent_id"]
    previous = existing.exists()
    folder = _private_folder(registry_path, body["agent_id"])
    claim = _claim(folder, fleet)
    if not _pending(claim, body) and not (
        previous and _legacy_attempt(registry_path, registry, folder, fleet, body["agent_id"])
    ):
        return claim, None
    try:
        observed = registration.check_agent(api, body)
        if observed["state"] == "registered":
            registration.require_existing_member(api, body, observed["registration_revision"])
            return claim, {"agent_id": body["agent_id"], "reconciled": True, **observed}
    except FleetManagerError as error:
        raise FleetManagerError(
            f"{error} Check the original registration in Fleet Manager. No registration was sent."
        ) from error
    raise FleetManagerError(
        "The earlier registration is unconfirmed. Check the original agent in Fleet Manager. "
        "No request was repeated."
    )


def submit_file(api, claim, body):
    registration.reserve_agent(claim, body, guide.artifacts.sha256(guide.encode(body)))
    try:
        return api.request("POST", "/v1/agents", body)
    except FleetManagerError as error:
        raise FleetManagerError(
            "Registration is unconfirmed. Rerun the original command with this Fleet and file "
            "to check its status. OpenCDR will not resend it."
        ) from error


def _export(folder, output, body):
    path = output.expanduser().absolute() if output is not None else folder / "agent.json"
    pin = guide.artifacts.sha256(guide.encode(body))
    try:
        guide.private_write(path, body)
    except FileExistsError:
        try:
            guide.read_pinned_json(path, pin, private=True)
        except (OSError, FleetManagerError) as error:
            raise FleetManagerError(
                "The output already exists and cannot be reused. Choose a new --output path."
            ) from error
    guide.read_pinned_json(path, pin, private=True)
    return path, pin


def _original(records, item):
    # Searching AWS must not bypass a saved Fleet binding or an earlier attempt.
    matches = [
        row
        for row in records
        if row.part == "core"
        and row.source in {"guided", "stackset"}
        and row.stack_id == item["stack_id"]
    ]
    guide.require(len(matches) <= 1, "Multiple plans match this stack. Resume the original plan.")
    if not matches:
        return None
    row = matches[0]
    args = Namespace(plan=row.path, plan_sha256=row.plan_sha256)
    config = guide.read_plan(args.plan, args.plan_sha256)
    if "fleet" not in config:
        return None
    guide.require(
        config["core"]["region"] == item["region"]
        and config["core"]["stage"] == item["stage"]
        and row.account_id == item["account_id"],
        "The saved Core plan differs from the selected stack.",
    )
    member = wizard.member_fields(args, config, row.account_id)
    guide.require(member and member["profile"] == row.profile, "Restore the saved Core profile.")
    return args, config, member


def _named(data, name):
    saved = fleet_manager.selected(data, name)
    guide.require(
        saved.get("access") == "administrator",
        "Choose a Fleet Manager saved with administrator access to register agents.",
    )
    profile = saved["aws_profile"]
    return read(profile, reuse.resolve_target, saved, profile)


def _fleet(data, records, name, original):
    guided = [
        row
        for row in records
        if row.part == "fleet"
        and row.source == "guided"
        and row.profile
        and row.status == "handoff recorded"
    ]
    if original:
        args, config, _ = original
        fleet = config["fleet"]
        say(f"Using the original Fleet Manager · {_scope(fleet)}")
        bound = read(fleet["profile"], guide.reuse_fleet_from_install, args, config)
        if name is not None:
            same = any(row.name == name and row.stack_id == bound["stack_id"] for row in guided)
            guide.require(
                (same and name not in data.get("fleet_managers", {}))
                or _named(data, name) == bound,
                "This Core has a different saved Fleet binding. Use the original Fleet.",
            )
        return bound
    managers = guided + [
        row for row in records if row.part == "fleet" and row.source == "registry" and row.profile
    ]
    if name is not None:
        managers = [row for row in managers if row.name == name]
        guide.require(
            len(managers) == 1, "Select one saved manager from ocdr list fleet or ocdr fleet list."
        )
    guide.require(
        managers,
        "No Fleet Manager is saved. Use ocdr fleet connect --help to add one. "
        "Your agent file is ready.",
    )
    if name is None:
        choice = wizard.choose(
            "Choose a Fleet Manager",
            {str(i): installation_commands._summary(row) for i, row in enumerate(managers, 1)},
        )
        row = managers[int(choice) - 1]
    else:
        row = managers[0]
    if row.source == "registry":
        return _named(data, row.name)
    args = Namespace(plan=row.path, plan_sha256=row.plan_sha256)
    return read(
        row.profile, fleet_installation.reuse, args, guide.read_plan(row.path, row.plan_sha256)
    )


def _review(original, item, body):
    args, config, fields = original
    path = guide.companion(args.plan, "member", f"{body['account_id']}.registration.json")
    if not path.exists():
        registration.plan(
            wizard.step_args(args, **fields, output=path), config, allow_existing=True
        )
    document, pin = guide.read_pinned_json(path, private=True)
    params = wizard.step_args(args, registration_review=path, registration_sha256=pin)
    guide.require(
        guide.encode(document.get("registration")) == guide.encode(body)
        and document.get("stack_id") == item["stack_id"]
        and document.get("profile") == fields["profile"]
        and document.get("stackset_receipt_sha256") == fields["stackset_receipt_sha256"],
        "The saved registration differs from this Core. Check the original installation.",
    )
    status = registration.status(params, config)
    guide.require(
        status["state"] != "registration-unconfirmed",
        "An earlier attempt is unconfirmed. Check the original agent in Fleet Manager.",
    )
    return params, status


def _register(profile, item, body, path, pin, folder, fleet, original):
    say(f"Fleet Manager · {_scope(fleet)}", color="36")
    say(f"Core · {_scope(item)}", color="36")
    roles = tuple(fleet["read_roles"].values())

    def recheck():
        current = read(profile, existing_core.verify, profile, item, read_roles=roles)
        guide.require(guide.encode(current) == guide.encode(body), "Core changed. Check it again.")
        guide.read_pinned_json(path, pin, private=True)
        return read(fleet["profile"], reuse.verify, fleet)[2]

    api = recheck()
    claim = _claim(folder, fleet)
    pending = _pending(claim, body)
    legacy = folder / (guide.artifacts.sha256(fleet["stack_id"].encode()) + ".attempt.json")
    if original:
        review, status = _review(original, item, body)
    else:
        status = registration.check_agent(api, body)
    if status["state"] == "registered":
        registration.require_existing_member(api, body, status["registration_revision"])
        say("Already registered with this Fleet. No new registration was sent.", color="32")
        return
    guide.require(
        not pending and not legacy.exists() and not legacy.is_symlink(),
        "An earlier attempt is unconfirmed. Check this agent in Fleet Manager before continuing.",
    )
    registration.require_unique_member(api, body)
    say(f"Agent · {body['agent_id']}")
    say("This lets Fleet request Core status and detections. Writes and triage stay off.")
    say("This adds one agent. It leaves the Core stack and Fleet polling schedule unchanged.")
    wizard.confirm(
        path,
        pin,
        "Register this Core with Fleet Manager?",
        action="Register Core",
        show_review=False,
    )
    api = recheck()
    if original:
        registration.apply(review, original[1], agent_claim=claim)
    else:
        try:
            registration.register_once(api, body, claim, pin)
        except FleetManagerError as error:
            if not claim.exists():
                raise
            raise FleetManagerError(
                "Registration is unconfirmed. Run ocdr fleet agents register again to check "
                "this Core with the same Fleet. The wizard will not repeat the request."
            ) from error
    say("Fleet registration verified.", color="32")


def run(registry_path, *, fleet=None, core_profile=None, region=None, output=None):
    guide.require(
        sys.stdin.isatty() and sys.stdout.isatty(),
        "Run ocdr fleet agents register in a terminal or supply a reviewed --file.",
    )
    data = cli.load_registry(registry_path)
    records = installation_commands._visible(registry_path, data)
    wizard.heading("1 · Find an existing Core")
    say("OpenCDR will read AWS and Core to verify the stack and detection feed.")
    say("You can save agent.json without changing Fleet Manager.")
    try:
        profile, item = _pick(records, core_profile, region)
        wizard.heading("2 · Generate agent.json")
        body = read(profile, existing_core.verify, profile, item)
        say(f"Verified Core · {_scope(item)}", color="32")
        say(f"Agent · {body['agent_id']}")
        say("IAM access · Read only · No credentials in the file")
        folder = _private_folder(registry_path, body["agent_id"])
        path, pin = _export(folder, output, body)
        say("Your agent file is ready.", color="32")
        say(terminal_ui.clean(str(path)), color="36")
        if (
            wizard.choose(
                "What next?",
                {
                    "review": "Review registration with Fleet Manager",
                    "save": "Finish with the file only",
                },
            )
            == "save"
        ):
            return 0
        wizard.heading("3 · Check Fleet registration")
        original = _original(records, item)
        target = _fleet(data, records, fleet, original)
        _register(profile, item, body, path, pin, folder, target, original)
        wizard.heading("4 · Refresh the account list")
        say("1. Open Control Plane → Fleet → Deployments → Fleet Managers.")
        say(f"2. Find the verified manager · {_scope(target)}")
        say("3. Select Sync accounts next to Add AWS accounts.")
        say("4. Check the linked account count.")
        if original:
            say("To check detection collection, run ocdr install core and choose Continue setup.")
        else:
            say("Check detection collection separately in Fleet Manager.")
        return 0
    except (EOFError, KeyboardInterrupt, wizard.Back):
        say("Stopped. Any agent file already saved is still available.")
        return 0
    except wizard.ApprovalDeclined:
        say("Kept the file. No registration sent.")
        return 0

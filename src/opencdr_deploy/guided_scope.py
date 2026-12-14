"""Resolve Organization deployment choices. Only selected accounts enter the plan."""

from botocore.exceptions import BotoCoreError, ClientError

from . import guided_wizard as ui
from . import stackset_deploy
from .enrollment_discovery import MAX_UNITS, READ_CONFIG, discover_enrollment_candidates
from .fleet_api import FleetManagerError


def delegation_check(session, region):
    """Report only what a read through this profile actually established."""
    try:
        cfn = session.client("cloudformation", region_name=region, config=READ_CONFIG)
        result = cfn.list_stack_sets(CallAs="DELEGATED_ADMIN", Status="ACTIVE", MaxResults=1)
        if isinstance(result.get("Summaries"), list):
            access = cfn.describe_organizations_access(CallAs="DELEGATED_ADMIN")
            if access.get("Status") == "ENABLED":
                return "ready"
    except ClientError as error:
        details = error.response.get("Error", {})
        if details.get("Code") == "ValidationError" and (
            "not a delegated administrator" in str(details.get("Message", "")).lower()
        ):
            return "not-delegated"
        if details.get("Code") in {
            "AccessDenied",
            "AccessDeniedException",
            "UnauthorizedOperation",
        }:
            return "access-denied"
    except BotoCoreError:
        pass
    return "unverified"


def _delegated_read(session, region):
    state = delegation_check(session, region)
    if state == "ready":
        return True
    ui.print_wrapped(
        {
            "not-delegated": "AWS says this account is not a StackSets delegated administrator.",
            "access-denied": "AWS denied the StackSets access check. Delegation is unverified.",
            "unverified": "OpenCDR could not verify this account's StackSets access.",
        }[state],
        color="33",
    )
    return False


def _management_profile(profiles, core, management):
    ui.heading("AWS Organization access")
    ui.print_wrapped(
        f"Choose the management profile for account {management}. "
        "It lets us check which accounts are eligible and whether this Organization "
        "already allows deployments from your chosen administrator. "
        "You will review any permission change separately."
    )
    hints = ui.profile_account_hints(profiles)
    choices = [
        name
        for name in profiles
        if name != core["profile"] and hints.get(name, management) == management
    ]
    choices.sort(key=lambda name: name not in hints)
    if any(name in hints for name in choices):
        ui.print_wrapped("Matching management profiles appear first.")
    else:
        ui.print_wrapped(
            f"No saved role or SSO profile identifies {management}. Type its profile name "
            "or use /exit to configure management access and return later.",
            color="33",
        )
    key = f"management/{management}"
    previous = ui.saved_answer(key)
    if previous and hints.get(previous, management) != management:
        ui.print_wrapped(
            f"AWS config maps the saved profile {previous} to {hints[previous]}. "
            f"Choose a management profile for {management} instead.",
            color="33",
        )
        ui.forget_answer(key)
    while True:
        profile = ui.saved(key, lambda: ui.selected_profile(choices))
        if profile != core["profile"]:
            try:
                ui.identity_input(
                    profile, required=True, expected=management, scope="Management access"
                )
                return profile
            except FleetManagerError as error:
                ui.print_wrapped(str(error), color="33")
        else:
            ui.print_wrapped("Choose a separate management profile.", color="33")
        ui.forget_answer(key)


def _targets(reader, session, units, complete, org_id, management, region):
    ui.heading("Select AWS accounts")
    ui.print_wrapped(
        "Only selected accounts will receive Core. AWS deploys through their direct "
        "organizational units (OUs). The management account cannot be a target."
    )
    ui.guide.require(
        reader and session,
        "Cannot verify the Organization. Check Organizations read access or change profile.",
    )
    # A complete account inventory lets users select accounts directly, without first
    # identifying OU IDs. Retain a scoped fallback when the hierarchy is incomplete.
    all_units = complete and 0 < len(units) <= MAX_UNITS
    if all_units:
        scope = sorted(units)
    else:
        ui.print_wrapped(
            "The complete OU list is unavailable. Choose the direct OUs to check, "
            "or enter their IDs from AWS Organizations."
        )
        scope = ui._select_org_targets(f"units/{org_id}", "OUs to check", units, stackset_deploy.OU)
    labels = {}
    report = discover_enrollment_candidates(
        profile=reader["profile"],
        reader_account_id=reader["account_id"],
        organization_id=org_id,
        management_account_id=management,
        organizational_unit_ids=scope,
        regions=[region],
        session=session,
        display_names=labels,
    )
    parents = {
        row["account_id"]: row["parent_ou_id"]
        for row in report["accounts"]
        if row["eligibility"] == "candidate"
        and row["parent_ou_id"] in scope
        and row["account_id"] != management
    }
    if report["state"] != "complete":
        ui.print_wrapped(
            "AWS could only verify part of the inventory. Check access to list accounts "
            "and their parent OUs if an account is missing.",
            color="33",
        )
    ui.guide.require(
        parents,
        "No eligible accounts in verified OUs. Check account state, direct OU membership "
        "and Organizations read access before retrying.",
    )
    choices = {
        account: ui.terminal_ui.clean(
            f"{labels.get(account, 'Account')} · {units.get(parent, parent)}"
        )
        for account, parent in sorted(parents.items(), key=lambda row: (row[1], row[0]))
    }
    key = f"members/{org_id}"
    while True:
        selected = ui._select_org_targets(
            key, "Accounts to monitor", choices, stackset_deploy.ACCOUNT, excluded={management}
        )
        if set(selected) <= parents.keys():
            return selected, sorted({parents[account] for account in selected})
        ui.forget_answer(key)
        ui.print_wrapped("Choose only verified accounts from the current list.", color="33")


def _resolve(core, session, profiles):
    try:
        org, management = ui._organization_identity(
            session.client("organizations", config=READ_CONFIG)
        )
        if org and management:
            ui.print_wrapped(f"AWS Organization {org} · management account {management}")
            return org, management, {}
    except (BotoCoreError, ClientError):
        pass

    # Never guess the organization or require two IDs a management profile can supply.
    ui.heading("Find your AWS Organization")
    ui.print_wrapped(
        f"Profile {core['profile']} could not read your Organization. Choose a profile "
        "for its management account so the installer can verify the Organization, "
        "management account and target accounts. Any changes need separate approval."
    )
    key = f"management-discovery/{core['account_id']}"
    while True:
        profile = ui.saved(key, lambda: ui.selected_profile(profiles))
        try:
            reader, account = ui.identity_input(profile, required=True)
            org, management = ui._organization_identity(
                reader.client("organizations", config=READ_CONFIG)
            )
            ui.guide.require(
                org and management == account,
                "Select a profile signed in to your AWS Organizations management account.",
            )
            ui.print_wrapped(f"AWS Organization {org} · management account {management}")
            return org, management, {"management_profile": profile}
        except (BotoCoreError, ClientError, FleetManagerError) as error:
            ui.print_wrapped(ui._setup_error(error), color="33")
            ui.forget_answer(key)
            ui.print_wrapped(
                "Check Organizations read access, choose another profile or use /back."
            )


def select_organization(core, session, mode, profiles, fleet):
    org_id, management, admin = _resolve(core, session, profiles)
    delegated = core["account_id"] != management
    if delegated and not admin and not _delegated_read(session, core["region"]):
        admin["management_profile"] = _management_profile(profiles, core, management)
    inventory = ui._organization_inventory(core, session, admin, fleet, org_id, management)
    if delegated and not inventory[2] and not admin:
        ui.print_wrapped(
            "StackSets access was verified, but the Organization accounts could not be listed. "
            "Choose a management profile to read the Organization."
        )
        admin["management_profile"] = _management_profile(profiles, core, management)
        inventory = ui._organization_inventory(core, session, admin, fleet, org_id, management)
    if not delegated:
        admin = {}
    selected, units = _targets(*inventory, org_id, management, core["region"])
    return {
        "organization_id": org_id,
        "management_account_id": management,
        "call_as": "delegated-admin" if delegated else "self",
        "stack_set_name": f"opencdr-{core['stage']}",
        "organizational_unit_ids": units,
        "target_account_ids": selected,
        "enrollment_mode": mode or "review-first",
        **admin,
    }, inventory[0]

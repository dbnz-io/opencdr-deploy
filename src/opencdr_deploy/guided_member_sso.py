"""Review Identity Center access for the selected StackSet targets as a group."""

from collections import defaultdict

from botocore.exceptions import BotoCoreError, UnauthorizedSSOTokenError

from . import guided_wizard as wizard
from . import sso_access, sso_discovery
from .fleet_api import FleetManagerError
from .sso_discovery import sessions as available_sessions


def _login_roles(name, accounts, settings):
    try:
        return sso_discovery.roles(name, accounts, expected=settings)
    except UnauthorizedSSOTokenError:
        if not wizard.login_sso_session(name):
            return {}
    return sso_discovery.roles(name, accounts, expected=settings)


def _pick_roles(accounts, assignments, hints):
    # Accounts with identical choices need only one decision. Never prefer a
    # privileged role by name or infer an assignment from another account.
    groups = defaultdict(list)
    selected = {}
    for account in accounts:
        options = tuple(assignments.get(account, ()))
        if options:
            groups[options].append(account)
        elif account in hints:
            selected[account] = None
        else:
            wizard.print_wrapped(
                f"{account} · No assigned SSO role found. Choose a profile or skip it below.",
                color="33",
            )
    for roles, group in groups.items():
        if len(roles) == 1:
            selected.update(dict.fromkeys(group, roles[0]))
            continue
        wizard.print_wrapped("Accounts · " + ", ".join(group))
        choices = {f"role/{role}": role for role in roles}
        if len(group) > 1:
            choices["individual"] = "Choose separately for each account"
        choices["manual"] = "Select AWS profiles instead"
        answer = wizard.choose("Which SSO role should Core use?", choices)
        if answer == "individual":
            del choices["individual"]
            for account in group:
                role = wizard.choose(f"SSO role for {account}", choices)
                if role != "manual":
                    selected[account] = choices[role]
        elif answer != "manual":
            selected.update(dict.fromkeys(group, choices[answer]))
    return selected


def can_offer_session():
    try:
        return bool(available_sessions())
    except (BotoCoreError, FleetManagerError):
        return False


def choose(accounts, admin_profile, hints):
    """Return approved account bindings, or None to use the named-profile flow."""
    if not accounts:
        return None
    try:
        sessions = available_sessions()
        if not sessions:
            return None
        config = wizard.get_session().full_config.get("profiles", {})
        preferred = config.get(admin_profile, {}).get("sso_session")
    except (BotoCoreError, FleetManagerError):
        return None

    ordered = sorted(sessions, key=lambda key: (key != preferred, key))
    options = {
        f"sso/{name}": f"Use AWS SSO · {name}"
        + (" (deployment session)" if name == preferred else "")
        for name in ordered
    }
    options["profiles"] = "Use named AWS profiles"
    wizard.print_wrapped(
        "Choose an SSO session to look up your assigned roles for the selected accounts only. "
        "You can review them together. No AWS profiles will be created."
    )
    while True:
        choice = wizard.choose("Find account access", options)
        if choice == "profiles":
            return None
        name = choice.removeprefix("sso/")
        settings = sessions[name]
        try:
            count = len(accounts)
            unit = "account" if count == 1 else "accounts"
            wizard.print_wrapped(f"Looking up SSO roles for {count} selected {unit}…")
            assignments = _login_roles(name, accounts, settings)
            if not assignments:
                return None
            selected = _pick_roles(accounts, assignments, hints)
            if not selected:
                return {}
            bindings = {
                account: sso_access.profile_for(name, account, role, expected=settings)
                if role
                else hints[account]
                for account, role in selected.items()
            }
        except (BotoCoreError, FleetManagerError):
            wizard.print_wrapped(
                "Could not confirm AWS SSO access. Check the session or use named AWS profiles.",
                color="33",
            )
            return None
        wizard.heading(f"Review account access · AWS SSO {name}")
        for account in accounts:
            if account in bindings:
                wizard.print_wrapped(f"{account} · {sso_access.display_profile(bindings[account])}")
        wizard.print_wrapped(
            "Verify these accounts with temporary AWS access. "
            "You will review deployment changes separately."
        )
        action = wizard.choose(
            "Member access",
            {
                "verify": "Verify these accounts with AWS",
                "change": "Change session or roles",
                "profiles": "Select profiles manually",
            },
        )
        if action == "verify":
            return bindings
        if action == "profiles":
            return {}

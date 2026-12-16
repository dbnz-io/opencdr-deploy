"""Select and preflight Region coverage before generating a private plan."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from uuid import uuid4

from botocore.exceptions import BotoCoreError, ClientError

from . import (
    __version__,
    guided_member_sso,
    regional_install,
    regional_preflight,
    sso_access,
    stackset_deploy,
)
from . import guided_install as guide
from . import guided_wizard as wizard
from .artifacts import sha256
from .fleet_api import FleetManagerError, aws_client, endpoint
from .wizard_draft import Draft

FORWARD = "Forward selected Regions to a home Core in each account"
REGIONAL = "Deploy a Core in each selected Region"
CORE_LAYOUT_PROMPT = "Core deployment layout (enter 1 or 2)"
EXISTING = "Reuse an existing Fleet Manager"
NEW = "Deploy a new Fleet Manager"
INDEPENDENT = "Install Core independently"
RECENT_FLEET = "Use Fleet from this installer"

TARGET_LABELS = {
    "core": "Core",
    "fleet": "Fleet Manager",
    "member": "Member account",
    "stackset-admin": "StackSet administrator",
    "stackset-artifact": "StackSet artifacts",
    "forwarding": "Event forwarding",
    "member-profile": "Member profile",
    "home-core": "Home Core",
}


class _InstallFleet(Exception):
    """Return to the outer phase picker after the Core draft lock has been released."""


def _read_with_sso(profile, read, /, *args, **kwargs):
    """Retry one read with a fresh session only after an approved SSO login."""
    try:
        return read(*args, **kwargs)
    except (BotoCoreError, ClientError) as error:
        if not wizard._refresh_sso(profile, error):
            raise
    return read(*args, **kwargs)


def _regions(profile, session, account):
    seed = session.region_name or "us-east-1"
    inventory = _read_with_sso(profile, regional_preflight.discover, profile, account, seed)
    if not any(item["state"] == "enabled" for item in inventory.get("regions", [])):
        wizard.print_wrapped(
            f"AWS could not list enabled Regions for {profile} ({account}). "
            "Check the profile's sign-in and Region discovery permissions.",
            color="33",
        )
        raise FleetManagerError("AWS did not verify an enabled Region for the selected profile")
    return inventory["regions"], seed


def _choose_regions(
    regions, label, *, multiple=False, all_enabled=False, default=None, stage_key=None
):
    catalog = {item["region"]: item["state"] for item in regions}
    enabled = [region for region, state in catalog.items() if state == "enabled"]
    if default not in enabled:
        default = enabled[0] if len(enabled) == 1 else None
    hint = (
        "Enter Region codes separated by commas or spaces, or enter all-enabled."
        if all_enabled
        else "Enter a Region code such as us-east-1."
    )

    def selected(value):
        if value == "all-enabled" and all_enabled:
            return enabled
        return value.replace(",", " ").split()

    def valid(value):
        values = selected(value)
        return (
            1 <= len(values) <= (40 if multiple else 1)
            and len(set(values)) == len(values)
            and all(catalog.get(region) == "enabled" for region in values)
        )

    def read():
        print()
        rich = wizard.terminal_ui.interactive()
        choices = [default] if default else []
        choices.extend(region for region in enabled if region != default)
        if rich:
            if multiple:
                if all_enabled:
                    wizard.print_wrapped("+ Select all enabled Regions    - Clear selection")
                wizard.print_wrapped(
                    "Use Space to toggle individual Regions, then Enter to continue. "
                    "You can also type Region codes or all-enabled."
                )
            if default:
                wizard.print_wrapped(f"Suggested Region: {default}")
        else:
            wizard.print_wrapped(f"{hint} Enter list to see available Regions.", indent="")
        if stage_key:
            wizard.print_wrapped(
                f"Environment: {wizard.saved_answer(stage_key) or 'prod'}. "
                "Enter /stage to change the environment name."
            )
        while True:
            if rich:
                title = "Regions to monitor" if multiple else label
                answer = wizard._menu_read(title, choices, multiple=multiple)
                indices = {str(i): region for i, region in enumerate(choices, 1)}
                value = " ".join(
                    indices.get(item, item) for item in answer.lower().replace(",", " ").split()
                )
            else:
                value = wizard.ask(label, default).lower()
            if stage_key and value == "/stage":
                while True:
                    try:
                        stage = wizard.ask(
                            "Environment name", wizard.saved_answer(stage_key) or "prod"
                        )
                    except wizard.Back:
                        break
                    if guide.matches(guide.STAGE, stage):
                        wizard.save_answer(stage_key, stage)
                        wizard.print_wrapped(f"Environment: {stage}")
                        break
                    wizard.print_wrapped(
                        "Start with a lowercase letter. Use up to 18 lowercase letters, "
                        "numbers or hyphens."
                    )
                continue
            if value == "list":
                wizard.heading("Available Regions")
                wizard.print_wrapped(", ".join(enabled))
                print()
                continue
            if not valid(value):
                unavailable = [
                    f"{region} ({catalog.get(region, 'not discovered')})"
                    for region in selected(value)
                    if catalog.get(region) != "enabled"
                ]
                if unavailable:
                    print("Unavailable Regions: " + ", ".join(unavailable))
                else:
                    print("Enter distinct Region codes from the available Regions.")
                continue
            if rich:
                wizard.print_wrapped(f"Selected: {', '.join(selected(value))}", color="36")
            return " ".join(selected(value))

    return selected(wizard.saved(label, read, valid))


def _fleet_retry_actions(row, fleet):
    wizard.heading("Fleet setup needs attention")
    print("  Fleet Manager deployment status: Not started")
    failed_reads = {
        check["action"] for check in row.get("checks", []) if check["state"] != "allowed"
    }
    if "s3:ListBucket" in failed_reads:
        wizard.print_wrapped(
            f"Artifact bucket {fleet['artifact_bucket']} could not be verified with AWS profile "
            f"{fleet['profile']} for account {fleet['account_id']} in {fleet['region']}.",
            color="33",
        )
        wizard.print_wrapped(
            "Check that the deployment bucket exists in this account and Region and that "
            "this profile has s3:ListBucket access. After fixing access, retry preflight."
        )
    actions = {"Retry": "Retry AWS preflight"}
    if failed_reads != {"s3:ListBucket"} or row["state"] != "unverified":
        actions.update({"Change Region": "Change Region", "Change stage name": "Change stage name"})
    actions["Save and exit"] = "Save and exit"
    return actions


def _new_fleet(profiles, *, legacy=False):
    if not legacy and not wizard.saved_answer("fleet-profile"):
        wizard.print_wrapped(
            "Choose the AWS profile for the security account that will host Fleet Manager. "
            "The installer will look up its account ID and available Regions."
        )
    profile = wizard.saved("fleet-profile", lambda: wizard.selected_profile(profiles))
    session, account = wizard.identity_input(profile, required=True, deployment_storage=True)
    inventory, seed = _regions(profile, session, account)
    label = "Fleet Manager deployment Region"
    while True:
        [region] = _choose_regions(
            inventory,
            label,
            default=session.region_name,
            stage_key=None if legacy else wizard.FLEET_STAGE_PROMPT,
        )
        release = None
        stage = None
        if not legacy:
            stage = wizard.saved_answer(wizard.FLEET_STAGE_PROMPT) or "prod"
            guide.require(guide.matches(guide.STAGE, stage), "Use a valid Fleet environment")
            scope = {"profile": profile, "region": region, "account_id": account, "stage": stage}
            # Resolve the exact package before any bucket bootstrap can write to AWS.
            release = wizard.release("fleet", scope)
        fleet = wizard.deployment_target(
            "fleet", profile, session, account, region=region, **({"stage": stage} if stage else {})
        )
        wizard.print_wrapped("Checking Fleet Manager access and deployment storage.")
        row = _new_scope(
            _check(
                profile,
                account,
                region,
                seed,
                "fleet",
                fleet["stage"],
                artifact_buckets={region: fleet["artifact_bucket"]},
            )
        )
        _display_preflight([row])
        if row["state"] == "available":
            if not legacy:
                return wizard.complete_deployment_target(
                    "fleet", fleet, reviewed_release=release, selected_principals=[]
                )
            return {
                **wizard.complete_deployment_target("fleet", fleet),
                **wizard.bootstrap_input(),
            }
        action = wizard.choose("Fleet setup", _fleet_retry_actions(row, fleet))
        if action == "Save and exit":
            raise EOFError
        if action == "Change Region":
            wizard.forget_answer(label)
        if action == "Change stage name":
            wizard.forget_answer(wizard.FLEET_STAGE_PROMPT)
            if not legacy:
                wizard.deployment_stage("fleet")


def _existing_fleet(registry_path, local):
    names = local.get("registered_fleet_names", [])
    choices = [*names, "Enter the verified Fleet endpoint"]
    target = wizard.setting_choice("Saved Fleet Manager connection", choices)
    print("Choose the AWS profile authorized to manage registrations on this Fleet.")
    profile = wizard.saved(
        "existing-fleet-profile", lambda: wizard.selected_profile(local["profiles"])
    )
    if target != choices[-1]:
        return _read_with_sso(profile, guide.reuse_fleet, registry_path, target, profile)
    account = wizard.setting(
        "Fleet AWS account ID", valid=lambda value: guide.matches(r"\d{12}", value)
    )
    region = wizard.setting("Fleet Region", valid=lambda value: guide.matches(guide.REGION, value))
    stage = wizard.setting(
        "Fleet stage", valid=lambda value: guide.matches(guide.CONSOLE_STAGE, value)
    )

    def valid_endpoint(value):
        try:
            endpoint(value, region, stage)
        except FleetManagerError:
            return False
        return True

    connection = {
        "api_url": wizard.setting(
            "Fleet Manager HTTPS endpoint",
            valid=valid_endpoint,
            error="Enter the Fleet Manager API Gateway HTTPS URL for its Region and stage.",
        ),
        "security_account_id": account,
        "region": region,
        "stage": stage,
    }
    return _read_with_sso(profile, guide.reuse_fleet_target, connection, profile)


def _installed_fleet(fleet_plan, profiles):
    from . import fleet_installation, fleet_wizard

    key = "selected-fleet-plan"
    if remembered := wizard.saved_answer(key):
        previous = json.loads(remembered)
        guide.require(
            not fleet_plan or previous == fleet_plan,
            "This Core setup uses another Fleet. Resume that setup or start a new one.",
        )
        fleet_plan = previous
    guide.require(fleet_plan is not None, "Open the saved Fleet installation to verify its result")
    wizard.save_answer(key, json.dumps(fleet_plan))
    args = fleet_wizard.plan_args(fleet_plan)
    config = guide.read_plan(args.plan, args.plan_sha256)
    profile_key = "installed-fleet-admin-profile"
    profile = wizard.saved_answer(profile_key) or config["fleet"]["profile"]
    while True:
        try:
            fleet = _read_with_sso(profile, fleet_installation.reuse, args, config, profile=profile)
        except regional_install.REGIONAL_FAILURES as error:
            print(wizard._setup_error(error))
            print("Core registration needs an AWS profile with access to this Fleet Manager.")
            action = wizard.choose(
                "Fleet administrator access",
                ["Retry", "Choose a different profile", "Save and exit"],
            )
            if action == "Save and exit":
                raise EOFError from None
            if action == "Choose a different profile":
                profile = wizard.selected_profile(profiles)
                wizard.save_answer(profile_key, profile)
        else:
            wizard.print_wrapped(
                f"Using verified Fleet Manager in {fleet['account_id']} · "
                f"{fleet['region']} · {fleet['stage']}."
            )
            return fleet


def _fleet_description(plan):
    target = guide.read_plan(Path(plan["plan"]), plan["plan_sha256"])["fleet"]
    return f"{target['account_id']} · {target['region']} · {target['stage']}"


def _fleet(mode, registry_path, local, *, core_only=False, fleet_plan=None, fresh=False):
    if core_only:
        decision = wizard.saved_answer("Fleet Manager")
        remembered = wizard.saved_answer("selected-fleet-plan")
        if fresh:
            guide.require(
                decision in (None, RECENT_FLEET),
                "The current Core setup has a different Fleet selection.",
            )
            wizard.save_answer("Fleet Manager", RECENT_FLEET)
            return _installed_fleet(fleet_plan, local["profiles"])
        if remembered:
            fleet_plan = json.loads(remembered)
        options = {}
        if fleet_plan:
            try:
                description = _fleet_description(fleet_plan)
            except regional_install.REGIONAL_FAILURES as error:
                if decision == RECENT_FLEET:
                    raise
                wizard.print_wrapped(f"Saved Fleet unavailable. {wizard._setup_error(error)}")
            else:
                options[RECENT_FLEET] = f"Use saved Fleet · {description}"
        if mode == "standalone":
            if not options and not local.get("registered_fleet_names") and not decision:
                return None
            options[INDEPENDENT] = INDEPENDENT
        elif not options:
            options[NEW] = "Install Fleet Manager first"
        options[EXISTING] = "Connect to another Fleet Manager" if fleet_plan else EXISTING
        if decision is not None:
            guide.require(decision in options, "The original Fleet selection is unavailable.")
        decision = wizard.setting_choice("Fleet Manager", options)
        if decision == RECENT_FLEET:
            return _installed_fleet(fleet_plan, local["profiles"])
        if decision == NEW:
            wizard.forget_answer("Fleet Manager")
            raise _InstallFleet
        if decision == EXISTING:
            return _existing_fleet(registry_path, local)
        return None
    options = [EXISTING, NEW] if mode == "organization" else [INDEPENDENT, EXISTING]
    wizard.heading("Setup 2 of 4 · Fleet Manager")
    wizard.print_wrapped("Choose where Core registrations will be managed.")
    decision = wizard.setting_choice("Fleet Manager", options)
    if decision == INDEPENDENT:
        return None
    if decision == EXISTING:
        return _existing_fleet(registry_path, local)
    return _new_fleet(local["profiles"], legacy=True)


def _profile_hints(accounts, profiles):
    """Suggest a profile only when its local target hint is unambiguous."""
    hints = wizard.profile_account_hints(profiles)
    matches = {account: [] for account in accounts}
    for profile, account in hints.items():
        if account in matches:
            matches[account].append(profile)
    return {account: names[0] for account, names in matches.items() if len(names) == 1}


def _member_profile(account, profiles, seed, hint):
    key = f"member-profile/{account}"
    while True:
        if not hint and wizard.saved_answer(key) is None:
            wizard.print_wrapped(
                f"Which AWS profile can verify and activate Core in {account}? "
                "Choose Skip this account to exclude it."
            )
        profile = hint or wizard.saved(
            key, lambda: wizard.selected_profile(profiles, allow_skip=True)
        )
        if profile == "skip":
            return None
        try:
            _read_with_sso(
                profile,
                guide.own_session,
                {"profile": profile, "account_id": account, "region": seed},
            )
        except regional_install.REGIONAL_FAILURES:
            wizard.print_wrapped(
                f"Could not verify {sso_access.display_profile(profile)} for {account}. "
                "Check AWS sign-in and select a profile for this account.",
                color="33",
            )
            wizard.forget_answer(key)
            hint = None
        else:
            if sso_access.is_managed(profile):
                wizard.save_answer(key, profile)
            wizard.print_wrapped(
                f"Verified {account} · {sso_access.display_profile(profile)}", color="32"
            )
            return profile


def _profiles_and_parents(core, org, profiles, seed, reader, *, streamlined=False):
    if org is None:
        return {core["account_id"]: core["profile"]}, {}
    if reader is None:
        reader = {**core, "region": seed}
        if org.get("management_profile"):
            reader.update(
                profile=org["management_profile"], account_id=org["management_account_id"]
            )

    def open_reader():
        return aws_client(guide.own_session(reader), "organizations")

    client = _read_with_sso(reader["profile"], open_reader)

    def parents(account):
        nonlocal client
        if client is None:
            client = open_reader()
        try:
            return stackset_deploy.pages(client.list_parents, "Parents", ChildId=account)
        except (BotoCoreError, ClientError):
            # Never reuse a client that may still hold the expired credentials.
            client = None
            raise

    parent_by_account = {}
    member_profiles = {}
    for account in org["target_account_ids"]:
        try:
            rows = _read_with_sso(reader["profile"], parents, account)
        except regional_install.REGIONAL_FAILURES as error:
            message = regional_install._failed_state(error)["message"]
            print(f"Account {account}: could not verify its OU. {message}")
            continue
        if (
            len(rows) != 1
            or rows[0].get("Type") != "ORGANIZATIONAL_UNIT"
            or rows[0].get("Id") not in org["organizational_unit_ids"]
        ):
            print(f"Account {account}: no verified direct parent among the chosen OUs.")
            continue
        parent_by_account[account] = rows[0]["Id"]

    hints = {}
    if streamlined:
        wizard.heading("Core verification and activation")
        wizard.print_wrapped(
            "StackSets deploys Core using the administrator profile. For each selected account, "
            "ocdr uses your assigned role to check access, verify deployed code, index retained "
            "detections and activate the feed."
        )
        wizard.print_wrapped(
            "Use one AWS SSO session or existing profiles. "
            "Skipping an account excludes it from this deployment.",
            color="33",
        )
        pending = [a for a in parent_by_account if not wizard.saved_answer(f"member-profile/{a}")]
        hints = _profile_hints(pending, profiles) if pending else {}
        assigned = None
        if core["account_id"] in pending:
            # The deployment profile was already verified for this account. Include it
            # in the normal access review. Core permissions are checked independently.
            hints[core["account_id"]] = core["profile"]
        if len(hints) < len(pending):
            assigned = guided_member_sso.choose(pending, core["profile"], hints)
        if assigned is not None:
            hints = assigned
        elif hints:
            wizard.heading("Suggested AWS profiles")
            for account, profile in hints.items():
                wizard.print_wrapped(f"{account} · {profile}")
            digest = sha256(guide.encode(hints))
            choices = ["Verify suggested profiles with AWS", "Select profiles manually"]
            shared = "Choose one AWS SSO session instead"
            if len(hints) == len(pending) and guided_member_sso.can_offer_session():
                choices.append(shared)
            action = wizard.saved(
                f"member-suggestions/{digest}",
                lambda: wizard.choose("Member access", choices),
                lambda answer: answer in choices,
            )
            if action == shared:
                hints = guided_member_sso.choose(pending, core["profile"], hints) or {}
            elif action != choices[0]:
                hints = {}

    for account in parent_by_account:
        if streamlined:
            profile = _member_profile(account, profiles, seed, hints.get(account))
        else:
            print(
                f"Choose a profile to install and activate Core in {account}, or skip this account."
            )
            profile = wizard.saved(
                f"member-profile/{account}",
                lambda: wizard.selected_profile(profiles, allow_skip=True),
            )
        if profile and profile != "skip":
            member_profiles[account] = profile
    return member_profiles, parent_by_account


def _regional_row(report, region):
    matches = [row for row in report.get("regions", []) if row["region"] == region]
    if len(matches) == 1:
        return matches[0]
    return {
        "state": "unverified",
        "checks": report.get("checks", []),
        "missing_permissions": report.get("missing_permissions", []),
    }


def _check(profile, account, region, seed, kind, stage, **kwargs):
    try:
        report = _read_with_sso(
            profile,
            regional_preflight.check,
            profile,
            account,
            [region],
            seed_region=seed,
            kind=kind,
            stage=stage,
            **kwargs,
        )
        result = _regional_row(report, region)
    except regional_install.REGIONAL_FAILURES as error:
        result = regional_install._failed_state(error)
    return {"account_id": account, "region": region, "kind": kind, **result}


def _display_preflight(rows):
    if not rows:
        return
    available = sum(row["state"] == "available" for row in rows)
    if available == len(rows) and not any(
        row.get("message")
        or any(item["state"] != "allowed" for item in row.get("checks", []))
        or any(
            item["state"] != "simulated-allowed"
            and (item["state"] != "unverified" or item.get("code"))
            for item in row.get("write_permissions", [])
        )
        for row in rows
    ):
        target = (
            f"{TARGET_LABELS.get(rows[0]['kind'], rows[0]['kind'])} · {rows[0]['region']}"
            if len(rows) == 1
            else f"{available} targets"
        )
        wizard.print_wrapped(f"✓ AWS read checks passed · {target}", color="32")
        if any(
            item["state"] == "unverified"
            for row in rows
            for item in row.get("write_permissions", [])
        ):
            wizard.print_wrapped("AWS could not verify all write permissions in advance.")
        return
    wizard.heading("AWS preflight")
    print(f"  Region and read checks: {available} available, {len(rows) - available} to review")
    wizard.print_wrapped(
        "Available means the Region and required reads were verified. "
        "You still review Fleet and Core changes before deployment."
    )
    for row in rows:
        state = row["state"].replace("-", " ").capitalize()
        target = TARGET_LABELS.get(row["kind"], row["kind"])
        wizard.print_wrapped(f"{state}: {target} · {row['region']} · {row['account_id']}")
        unknown_writes = 0
        observations = list(row.get("checks", []))
        for permission in row.get("write_permissions", []):
            if permission["state"] == "unverified" and not permission.get("code"):
                unknown_writes += 1
            else:
                observations.append(permission)
        for observation in observations:
            if observation["state"] not in {"allowed", "simulated-allowed"}:
                evidence = observation.get("code") or observation["state"]
                policy = f" · {observation['policy'].upper()}" if observation.get("policy") else ""
                wizard.print_wrapped(f"{observation['action']} · {evidence}{policy}", indent="    ")
        if unknown_writes:
            print(f"    Write permissions unverified for {unknown_writes} AWS actions.")
        if row.get("message"):
            wizard.print_wrapped(row["message"], indent="    ")


def _stage(base, region, first):
    if first:
        return base
    suffix = sha256(region.encode())[:6]
    return f"{base[: 17 - len(suffix)]}-{suffix}"


def _scope_reasons(*rows):
    return [
        {
            "kind": row["kind"],
            "state": row["state"],
            "missing_permissions": row.get("missing_permissions", []),
        }
        for row in rows
        if row["state"] != "available"
    ]


def _new_scope(row):
    if row["kind"] in {"core", "member", "fleet", "stackset-admin"} and any(
        check.get("resource_state") == "present" for check in row.get("checks", [])
    ):
        return {
            **row,
            "state": "existing-installation",
            "message": (
                "This StackSet name is already in use. Use ocdr list core to find its plan. "
                "For additional accounts, select one Region and only new accounts."
                if row["kind"] == "stackset-admin"
                else "This stack already exists. Resume its original installation, or review "
                "the existing stack before choosing a different environment."
            ),
        }
    return row


def _administrator(core, org, region, seed):
    if org is None:
        return _check(core["profile"], core["account_id"], region, seed, "core", core["stage"])
    profile = core["profile"]
    account = core["account_id"]
    call_as = org["call_as"]
    if org.get("management_profile"):
        profile, account, call_as = org["management_profile"], org["management_account_id"], "self"
    return _check(
        profile,
        account,
        region,
        seed,
        "stackset-admin",
        core["stage"],
        call_as=call_as,
        stack_set_name=org["stack_set_name"],
    )


def _cohort_candidates(
    base, org, profiles, parents, regions, seed, *, forwarding=False, streamlined=False
):
    reports = []
    excluded = []
    candidates = []
    accounts = org["target_account_ids"] if org else [base["account_id"]]
    for index, region in enumerate(regions):
        print(f"Checking deployment permissions in {region}.", flush=True)
        core = {
            **base,
            "region": region,
            "stage": _stage(base["stage"], region, forwarding or index == 0),
        }
        per_region_org = (
            {**org, "stack_set_name": org["stack_set_name"][:80] + "-" + region}
            if org and len(regions) > 1 and not forwarding
            else org
        )
        admin = _administrator(core, per_region_org, region, seed)
        members = {
            account: _new_scope(
                _check(profiles[account], account, region, seed, "member", core["stage"])
            )
            for account in accounts
            if org and account in profiles
        }
        if (
            streamlined
            and per_region_org
            and not forwarding
            and len(regions) == 1
            and per_region_org.get("enrollment_mode") == "review-first"
            and per_region_org["stack_set_name"] == "opencdr-" + core["stage"]
            and admin["state"] == "available"
            and any(
                check.get("action") == "cloudformation:DescribeStackSet"
                and check.get("resource_state") == "present"
                for check in admin.get("checks", [])
            )
            and all(a in members and members[a]["state"] == "available" for a in accounts)
        ):
            from . import cohort_scope

            wizard.print_wrapped("Checking which accounts the existing StackSet covers…")
            name = _read_with_sso(
                per_region_org.get("management_profile") or core["profile"],
                cohort_scope.select,
                core,
                per_region_org,
                {a: profiles[a] for a in accounts},
            )
            per_region_org = {**per_region_org, "stack_set_name": name}
            admin = _administrator(core, per_region_org, region, seed)
            if _new_scope(admin)["state"] == "available":
                wizard.print_wrapped(
                    f"The existing StackSet covers other accounts. Review a separate StackSet "
                    f"{name} for the selected accounts. The stage stays {core['stage']}. "
                    "The original StackSet and its members stay unchanged."
                )
        admin = _new_scope(admin)
        reports.extend([admin, *members.values()])
        selected = {}
        for account in accounts:
            member = members.get(account, admin)
            reasons = (
                _scope_reasons(admin, member) if member is not admin else _scope_reasons(admin)
            )
            if account not in profiles:
                reasons.append({"kind": "member-profile", "state": "unverified"})
            if reasons:
                excluded.append({"account_id": account, "region": region, "reasons": reasons})
            else:
                selected[account] = profiles[account]
        if selected:
            if per_region_org:
                per_region_org = {
                    **per_region_org,
                    "target_account_ids": sorted(selected),
                    "organizational_unit_ids": sorted({parents[account] for account in selected}),
                }
            candidates.append((core, per_region_org, selected))
    return candidates, reports, excluded


def _forwarding(cohort, selected, requested, seed):
    routes, reports, excluded = [], [], []
    region, stage = cohort["region"], cohort["config"]["core"]["stage"]
    for source in requested:
        if source == region:
            continue
        print(f"Checking forwarding permissions in {source}.", flush=True)
        for account, profile in selected.items():
            row = _check(profile, account, source, seed, "forwarding", stage)
            reports.append(row)
            target = {"account_id": account, "source_region": source}
            if row["state"] == "available":
                routes.append(target)
            else:
                excluded.append(
                    {"account_id": account, "region": source, "reasons": _scope_reasons(row)}
                )
    return routes, reports, excluded


def _core_profile(local, mode, fleet, streamlined):
    profiles = local["profiles"]

    def choose():
        if streamlined and mode == "organization":
            wizard.print_wrapped(
                "Choose the StackSets administrator first. Use the management account or "
                "a delegated administrator such as Fleet. Select the accounts to monitor next."
            )
            if fleet:
                choice = wizard.choose(
                    "Deployment account",
                    {
                        "fleet": f"Use Fleet profile {fleet['profile']} · {fleet['account_id']}",
                        "other": "Choose another AWS profile",
                    },
                )
                if choice == "fleet":
                    return fleet["profile"]
        elif streamlined:
            wizard.print_wrapped("Select the AWS profile for the account to monitor.")
        return wizard.selected_profile(profiles)

    # Reusing Fleet skips the profile prompt. Disclose automatic storage at
    # the existing account choice, including when resuming a saved choice.
    if streamlined and mode == "organization" and fleet:
        wizard.deployment_storage_notice()
    profile = wizard.saved("core-profile", choose)
    if streamlined and mode == "organization" and fleet and profile == fleet["profile"]:
        # Reuse the verified Fleet administrator only for its exact account.
        session = _read_with_sso(profile, guide.own_session, fleet)
        wizard.remember_verified_profile(profile, fleet["account_id"], deployment_storage=True)
        return profile, session, fleet["account_id"]
    session, account = wizard.identity_input(profile, required=True, deployment_storage=True)
    return profile, session, account


def _gather_core(local, mode, fleet, requested_mode, *, core_only=False):
    wizard.heading(
        "Core plan · 2 of 3 · Detection coverage" if core_only else "Setup 3 of 4 · OpenCDR Core"
    )
    profile, session, account = _core_profile(local, mode, fleet, core_only)
    inventory, seed = _regions(profile, session, account)
    layout_options = [FORWARD, REGIONAL]

    def choose_layout():
        wizard.heading("Core deployment layout")
        if core_only:
            wizard.print_wrapped(
                "Forwarding keeps one Core per account and routes events across Regions. "
                "Cross-Region delivery may cost extra. A Core per Region keeps events regional "
                "and adds separate deployments."
            )
        else:
            wizard.print_wrapped("Choose how to deploy Core. You'll enter Region codes next.")
        return wizard.choose(CORE_LAYOUT_PROMPT, layout_options)

    def layout():
        return wizard.saved(
            "How should these Regions be monitored?",
            choose_layout,
            lambda value: value in layout_options,
        )

    if not core_only:
        selected_layout = layout()
    requested = _choose_regions(
        inventory,
        "Regions to monitor, separated by commas or spaces (or all-enabled)",
        multiple=True,
        all_enabled=True,
        default=session.region_name,
        stage_key="Core stage" if core_only else None,
    )
    if core_only:
        selected_layout = layout() if len(requested) > 1 else REGIONAL
        stage = wizard.saved_answer("Core stage") or "prod"
    else:
        stage = wizard.deployment_stage("core", key="Core stage", stackset=mode == "organization")
    topology = "forward" if selected_layout == FORWARD else "regional"
    base = {"profile": profile, "account_id": account, "region": requested[0], "stage": stage}
    guide.require(guide.matches(guide.STAGE, base["stage"]), "Use a valid Core stage")
    org, reader = (None, None)
    if mode == "organization":
        org, reader = wizard.org_input(
            base,
            session,
            requested_mode,
            local["profiles"],
            fleet=fleet,
            streamlined=core_only,
        )
    profiles, parents = _profiles_and_parents(
        base, org, local["profiles"], seed, reader, streamlined=core_only
    )
    candidates, reports, excluded = _cohort_candidates(
        base,
        org,
        profiles,
        parents,
        requested,
        seed,
        forwarding=topology == "forward",
        streamlined=core_only,
    )
    _display_preflight(reports)
    guide.require(candidates, "No deployment Region passed preflight for the selected accounts")
    if topology == "forward":
        [home] = _choose_regions(
            [{"region": item[0]["region"], "state": "enabled"} for item in candidates],
            "Core home Region",
            default=session.region_name,
        )
        candidates = [item for item in candidates if item[0]["region"] == home]
        excluded = [item for item in excluded if item["region"] == home]
    release = wizard.release("core", candidates[0][0], stackset=bool(org))
    bootstrap = wizard.bootstrap_input("Core") if mode == "standalone" and not core_only else {}
    if not core_only and mode == "standalone" and not bootstrap and fleet is None:
        print("Legacy API-key access grants the key's native scopes, including authorized writes.")
        bootstrap[guide.DIRECT_KEY_OPTION] = (
            wizard.saved(
                "Enable legacy API-key access? Type yes to opt in",
                lambda: wizard.ask_yes_no(
                    "Enable legacy API-key access?",
                    action="Enable legacy keys",
                    cancel="Keep keys disabled",
                ),
                lambda value: value in {"yes", "no"},
            )
            == "yes"
        )
    principals = (
        []
        if core_only
        else wizard.additional_roles(
            "Additional exact IAM role ARNs, separated by spaces (optional)",
            "Core",
        )
    )
    cohorts = []
    with wizard.storage_regions(profile, account, [core["region"] for core, _, _ in candidates]):
        for core, selected_org, selected in candidates:
            region = core["region"]
            with wizard.section(region):
                target, _ = wizard.deployment_input(
                    "core",
                    profile,
                    session,
                    account,
                    region=region,
                    stage=core["stage"],
                    stackset=bool(org),
                    reviewed_release=release,
                    selected_principals=principals,
                )
            config = {"mode": mode, "core": {**target, **bootstrap}}
            if fleet is not None:
                config["fleet"] = fleet
            if selected_org is not None:
                config["organization"] = selected_org
            admin_kind = (
                "stackset-artifact"
                if org and org.get("management_profile")
                else "stackset-admin"
                if org
                else "core"
            )
            read = _new_scope(
                _check(
                    profile,
                    account,
                    region,
                    seed,
                    admin_kind,
                    core["stage"],
                    artifact_buckets={region: target["artifact_bucket"]},
                    **(
                        {
                            "call_as": org["call_as"],
                            "stack_set_name": selected_org["stack_set_name"],
                        }
                        if admin_kind == "stackset-admin"
                        else {}
                    ),
                )
            )
            reports.append(read)
            _display_preflight([read])
            if read["state"] != "available":
                excluded.extend(
                    {"account_id": member, "region": region, "reasons": _scope_reasons(read)}
                    for member in selected
                )
                continue
            cohorts.append(
                {
                    "region": region,
                    "config": guide.validate_config(config, Path.cwd()),
                    "members": selected,
                }
            )
    guide.require(
        cohorts, "No chosen Region has a verified artifact bucket and installation profile"
    )
    forwarding = []
    if topology == "forward":
        forwarding, checks, excluded_routes = _forwarding(
            cohorts[0],
            cohorts[0]["members"],
            requested,
            seed,
        )
        _display_preflight(checks)
        reports.extend(checks)
        excluded.extend(excluded_routes)
        excluded.extend(
            {
                "account_id": row["account_id"],
                "region": source,
                "reasons": [{"kind": "home-core", "state": "excluded"}],
            }
            for row in list(excluded)
            if row["region"] == cohorts[0]["region"]
            for source in requested
            if source != cohorts[0]["region"]
        )
    return topology, requested, cohorts, forwarding, excluded, reports


def _display_plan(topology, fleet, cohorts, routes, excluded, *, core_only=False):
    wizard.heading(
        "Core plan · 3 of 3 · Review your installation plan"
        if core_only
        else "Setup 4 of 4 · Review your installation plan"
    )
    total = sum(len(cohort["members"]) for cohort in cohorts)
    wizard.print_wrapped(f"Planned Core targets · {total}     Excluded targets · {len(excluded)}")
    wizard.print_wrapped(
        "Next you’ll review the AWS deployment, index retained detections and activate the feed."
    )
    if fleet:
        wizard.print_wrapped("You’ll also review Fleet registration and check collection.")
    from . import core_config_ui

    core_config_ui.show_plan(cohorts)
    wizard.print_wrapped("Review and apply detection rules after activation or set them up later.")
    if len(cohorts) > 1 or routes:
        wizard.print_wrapped(FORWARD if topology == "forward" else REGIONAL)
    if fleet:
        action = "Reuse" if guide.is_reused_fleet({"fleet": fleet}) else "Deploy"
        wizard.print_wrapped(
            f"Fleet Manager: {action} · AWS account {fleet['account_id']} "
            f"· {fleet['region']} · stage {fleet['stage']}"
        )
    else:
        print("  Fleet Manager: none (independent Core)")

    if "organization" in cohorts[0]["config"]:
        wizard.heading("Organization access")
        for cohort in cohorts:
            wizard.display_organization_roles(cohort["config"])

    wizard.heading("Core deployments")
    if any(len(c["members"]) > 1 for c in cohorts):
        wizard.print_wrapped(
            "New StackSets request parallel deployment across selected accounts in each "
            "Region. AWS controls actual concurrency. Regions run in sequence. "
            "Checks and activation still run per account."
        )
    for cohort in cohorts:
        stage = cohort["config"]["core"]["stage"]
        print(f"  {cohort['region']} · stage {stage}")
        if org := cohort["config"].get("organization"):
            wizard.print_wrapped(f"StackSet · {org['stack_set_name']}", indent="    ")
        accounts = ", ".join(sorted(cohort["members"]))
        wizard.print_wrapped(f"AWS accounts: {accounts}", indent="    ")

    if routes:
        wizard.heading(f"Event forwarding to {cohorts[0]['region']}")
        for route in routes:
            print(f"  {route['source_region']} · AWS account {route['account_id']}")

    if excluded:
        wizard.heading("Excluded coverage")
        for row in excluded:
            print(f"  {row['region']} · AWS account {row['account_id']}")
            for reason in row["reasons"]:
                name = TARGET_LABELS.get(reason["kind"], reason["kind"])
                state = reason["state"].replace("-", " ")
                missing = ", ".join(reason.get("missing_permissions", []))
                detail = f" · {missing}" if missing else ""
                wizard.print_wrapped(f"{name}: {state}{detail}", indent="    ")
    print()


def _new_plan(
    registry_path, requested_enrollment_mode, *, core_only=False, fleet_plan=None, fresh=False
):
    saved_enrollment = wizard.saved_answer("requested-enrollment")
    guide.require(
        requested_enrollment_mode in (None, saved_enrollment) or saved_enrollment is None,
        "This draft uses a different enrollment preference. Start over to change it.",
    )
    requested_enrollment_mode = requested_enrollment_mode or saved_enrollment
    if requested_enrollment_mode:
        wizard.save_answer("requested-enrollment", requested_enrollment_mode)
    local = guide.inspect_local(registry_path)
    wizard.heading(
        "Core plan · 1 of 3 · Installation scope"
        if core_only
        else "Setup 1 of 4 · Installation scope"
    )
    wizard.print_wrapped("Choose whether to set up one account or an AWS Organization.")
    if requested_enrollment_mode:
        print("  Multiple AWS accounts (AWS Organization)")
    options = {
        "standalone": "One AWS account",
        "organization": "Multiple AWS accounts (AWS Organization)",
    }
    if core_only and (
        (not fleet_plan and not local.get("registered_fleet_names"))
        or wizard.saved_answer("Installation scope") == "existing"
    ):
        options["existing"] = "One AWS account with an existing Fleet Manager"
    selection = (
        "organization"
        if requested_enrollment_mode
        else wizard.setting_choice("Installation scope", options)
    )
    if core_only:
        wizard.save_answer("setup-phase", "core")
    mode = "standalone" if selection == "existing" else selection
    wizard.save_answer("last-step", "Fleet Manager setup")
    with wizard.section("fleet"):
        if selection == "existing":
            fleet = _existing_fleet(registry_path, local)
        else:
            fleet = _fleet(
                mode, registry_path, local, core_only=core_only, fleet_plan=fleet_plan, fresh=fresh
            )
    wizard.save_answer("last-step", "Core setup")
    with wizard.section("core"):
        topology, requested, cohorts, routes, excluded, reports = _gather_core(
            local,
            mode,
            fleet,
            requested_enrollment_mode,
            core_only=core_only,
        )
    from . import core_config_ui

    wizard.save_answer("last-step", "Core configuration")
    core_config_ui.install(cohorts, topology)
    wizard.save_answer("last-step", "Review installation plan")
    _display_plan(topology, fleet, cohorts, routes, excluded, core_only=core_only)
    if excluded:
        guide.require(
            wizard.ask_yes_no(
                "Continue with only the verified coverage shown above?",
                action="Keep only the verified targets",
                cancel="Review coverage",
            )
            == "yes",
            "Review the AWS preflight findings before creating a partial-coverage plan",
        )
    if core_only:
        target = cohorts[0]["config"]["core"]
        name = f"core-{target['account_id']}-{target['stage']}-{uuid4().hex[:12]}.plan.json"
        output = Path(registry_path).expanduser().resolve().with_name(name)
        return regional_install.write_plan(
            output,
            topology=topology,
            requested=requested,
            cohorts=cohorts,
            forwarding=routes,
            excluded=excluded,
            inventory=reports,
        )
    label = "New path for the private regional installation plan"
    while True:
        output = wizard.ask(label)
        if not output:
            print("Enter a path for the private plan.")
            continue
        try:
            output = wizard.setup_path(output)
        except FleetManagerError as error:
            print(wizard._setup_error(error))
            continue
        if output.exists() or output.is_symlink():
            print(f"A plan already exists at {output}. Choose a new path.")
            continue
        try:
            return regional_install.write_plan(
                output,
                topology=topology,
                requested=requested,
                cohorts=cohorts,
                forwarding=routes,
                excluded=excluded,
                inventory=reports,
            )
        except OSError as error:
            print(wizard._setup_error(error))


def _review_plan(registry_path, plan, *, resumed=False):
    args = argparse.Namespace(
        install_command="resume",
        guided=True,
        defer_summary=True,
        plan=Path(plan["plan"]),
        plan_sha256=plan["plan_sha256"],
        output=None,
    )
    if resumed:
        from .guided_polling import reconcile

        wizard.heading("Check existing deployment progress")
        reconcile(plan)
    regional_install.run_parent(args, registry_path)
    summary = getattr(args, "install_summary", {})
    return {"plan": str(args.plan), "plan_sha256": args.plan_sha256, **summary}


def start(
    registry_path,
    requested_enrollment_mode=None,
    *,
    core_only=False,
    fleet_plan=None,
    resume_saved=False,
):
    wizard.terminal()
    fresh = core_only and fleet_plan is not None
    title = "OpenCDR Core installation" if core_only else "OpenCDR setup"
    wizard.heading(f"{title} (ocdr {__version__})")
    wizard.print_wrapped("Core runs detections in the AWS accounts and Regions you choose.")
    if core_only:
        from . import fleet_wizard

        if fleet_plan is None:
            try:
                fleet_plan = fleet_wizard.last_installation(registry_path)
            except regional_install.REGIONAL_FAILURES as error:
                print(wizard._setup_error(error))
        wizard.print_wrapped("Connect Core to a verified Fleet Manager or run it independently.")
    else:
        wizard.print_wrapped("Set up Fleet Manager if needed, or connect to an existing one.")
    wizard.print_wrapped("1. Plan the accounts, Regions and release.")
    wizard.print_wrapped("2. Review AWS changes and verify each Core deployment.")
    wizard.print_wrapped("3. Activate the feed, then choose detection rules or defer setup.")
    wizard.print_wrapped(
        "Enter /back to change the previous choice, or /exit to save and leave setup.",
        indent="",
    )
    with Draft.open(registry_path) as draft:
        try:
            outcome = _continue_setup(
                registry_path,
                draft,
                requested_enrollment_mode,
                core_only=core_only,
                fleet_plan=fleet_plan,
                fresh=fresh,
                resume_saved=resume_saved,
            )
            if outcome.get("setup") in {"paused", "partial"}:
                wizard.storage_receipt(draft)
            return outcome
        except _InstallFleet:
            return {"setup": "fleet"}
        except wizard.Back:
            return {"setup": "back"}
        except (EOFError, KeyboardInterrupt):
            wizard.paused_setup(draft, "ocdr install core" if core_only else "ocdr install")
            return {"setup": "paused", "plan": draft.plan}


def _resume_saved_plan(registry_path, plan, *, resumed=True):
    while True:
        try:
            return _review_plan(registry_path, plan, resumed=resumed)
        except wizard.ApprovalDeclined:
            raise EOFError from None
        except regional_install.REGIONAL_FAILURES as error:
            print(wizard._setup_error(error))
            if wizard.choose("Saved plan", ["Retry", "Save and exit"]) == "Save and exit":
                raise EOFError from None


def _continue_setup(
    registry_path,
    draft,
    requested_enrollment_mode,
    *,
    core_only=False,
    fleet_plan=None,
    fresh=False,
    resume_saved=False,
):
    new_phase = core_only
    if draft.answers or draft.plan:
        wizard.heading("Saved setup")
        with wizard.recording(draft):
            step = wizard.saved_answer("last-step")
            if draft.plan:
                print(f"Saved deployment plan at {draft.plan['plan']}.")
            elif step:
                print(f"Saved setup step: {step}.")
            legacy = wizard.saved_answer("setup-phase") is None
            with wizard.section("fleet"):
                remembered = wizard.saved_answer("selected-fleet-plan")
                decision = wizard.saved_answer("Fleet Manager")
            conflict = fresh and (
                (remembered is not None and json.loads(remembered) != fleet_plan)
                or decision not in (None, RECENT_FLEET)
                or wizard.saved_answer("Installation scope") == "existing"
                or (not remembered and (draft.plan or legacy or step == "Core setup"))
            )
            if conflict:
                wizard.print_wrapped(
                    "A different Core setup is saved. Continuing keeps its original Fleet "
                    "selection. Starting over keeps existing plans and AWS resources.",
                    color="33",
                )
                action = wizard.choose(
                    "Core installation",
                    {
                        "Start over": f"New setup · Fleet {_fleet_description(fleet_plan)}",
                        "Continue setup": "Resume the original Core setup",
                        "Save and exit": "Save and exit",
                    },
                )
            elif resume_saved or (fresh and not draft.plan):
                action = "Continue setup"
            else:
                action = wizard.choose(
                    "Continue from where you left off?",
                    ["Continue setup", "Start over", "Save and exit"],
                )
        if action == "Save and exit":
            raise EOFError
        if action == "Start over":
            draft.clear()
        elif draft.plan:
            return _resume_saved_plan(registry_path, draft.plan)
        else:
            if conflict:
                fresh = False
                fleet_plan = None
            if legacy:
                core_only = False

    with wizard.recording(draft) as history:
        while True:
            history.clear()
            try:
                result = _new_plan(
                    registry_path,
                    requested_enrollment_mode,
                    core_only=core_only,
                    fleet_plan=fleet_plan,
                    fresh=fresh,
                )
                draft.set_plan(result["plan"], result["plan_sha256"])
            except wizard.Back:
                if history:
                    draft.forget(history[-1])
                    print("Back to the previous setup choice.")
                elif core_only:
                    raise
                else:
                    print("This is the first setup choice. Enter /exit to save and leave.")
            except regional_install.REGIONAL_FAILURES as error:
                print(wizard._setup_error(error))
                try:
                    action = wizard.choose("Setup", ["Retry", "Start over", "Save and exit"])
                except wizard.Back:
                    if history:
                        draft.forget(history[-1])
                    elif core_only:
                        raise
                    continue
                if action == "Save and exit":
                    raise EOFError from None
                if action == "Start over":
                    draft.clear()
                    core_only = new_phase
            else:
                break
    wizard.heading("Plan saved")
    print(f"  {result['plan']}")
    if core_only:
        wizard.print_wrapped(
            "At a deployment approval, /back pauses this plan. To change your choices "
            "before deployment, run ocdr install core and choose Start over. "
            "Any existing AWS changes and the original plan are kept."
        )
        return _resume_saved_plan(registry_path, result, resumed=False)
    wizard.print_wrapped("Deployment status: Not started.")
    try:
        if (
            wizard.ask_yes_no(
                "Review the first regional deployment now?",
                action="Review deployment",
                cancel="Keep the saved plan for later",
            )
            == "yes"
        ):
            return _resume_saved_plan(registry_path, result, resumed=False)
    except wizard.Back:
        wizard.print_wrapped("Your plan is saved. Run ocdr install to return to deployment review.")
    return result

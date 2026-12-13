"""Select and preflight Region coverage before generating a private plan."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import __version__, regional_install, regional_preflight, stackset_deploy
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


def _regions(profile, session, account):
    seed = session.region_name or "us-east-1"
    inventory = regional_preflight.discover(profile, account, seed)
    if not any(item["state"] == "enabled" for item in inventory.get("regions", [])):
        wizard.display(inventory)
        raise FleetManagerError("AWS did not verify an enabled Region for the selected profile")
    return inventory["regions"], seed


def _choose_regions(regions, label, *, multiple=False, all_enabled=False, default=None):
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
        wizard.print_wrapped(f"{hint} Enter list to see available Regions.", indent="")
        while True:
            value = wizard.ask(label, default).lower()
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
            return value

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
            "Check that the bucket exists in this account and Region and that this profile has "
            "s3:ListBucket on it. After fixing access, retry preflight, or choose an already "
            "approved bucket."
        )
    actions = {"Retry": "Retry AWS preflight", "Change artifact bucket": "Change artifact bucket"}
    if failed_reads != {"s3:ListBucket"} or row["state"] != "unverified":
        actions.update({"Change Region": "Change Region", "Change stage name": "Change stage name"})
    actions["Save and exit"] = "Save and exit"
    return actions


def _new_fleet(profiles):
    profile = wizard.saved("fleet-profile", lambda: wizard.selected_profile(profiles))
    session, account = wizard.identity_input(profile, required=True)
    inventory, seed = _regions(profile, session, account)
    label = "Fleet Manager deployment Region"
    while True:
        [region] = _choose_regions(inventory, label, default=session.region_name)
        fleet = wizard.deployment_target("fleet", profile, session, account, region=region)
        wizard.print_wrapped(
            "Checking the Fleet deployment target and artifact bucket before packaging Fleet."
        )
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
            wizard.heading("Fleet preflight passed")
            wizard.print_wrapped(
                "Next, select or build the Fleet package, then configure Core and save the plan. "
                "Deployment starts after you review and apply the AWS change set."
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
        if action == "Change artifact bucket":
            wizard.forget_answer(wizard.artifact_bucket_choice(account, region))


def _existing_fleet(registry_path, local):
    names = local["registered_fleet_names"]
    choices = [*names, "Enter the verified Fleet endpoint"]
    target = wizard.setting_choice("Saved Fleet Manager connection", choices)
    print("Choose the AWS profile authorized to manage registrations on this Fleet.")
    profile = wizard.saved(
        "existing-fleet-profile", lambda: wizard.selected_profile(local["profiles"])
    )
    if target != choices[-1]:
        return guide.reuse_fleet(registry_path, target, profile)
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

    return guide.reuse_fleet_target(
        {
            "api_url": wizard.setting(
                "Fleet Manager HTTPS endpoint",
                valid=valid_endpoint,
                error="Enter the Fleet Manager API Gateway HTTPS URL for its Region and stage.",
            ),
            "security_account_id": account,
            "region": region,
            "stage": stage,
        },
        profile,
    )


def _installed_fleet(fleet_plan, profiles):
    from . import fleet_installation, fleet_wizard

    key = "selected-fleet-plan"
    if remembered := wizard.saved_answer(key):
        fleet_plan = json.loads(remembered)
    guide.require(fleet_plan is not None, "Open the saved Fleet installation to verify its result")
    wizard.save_answer(key, json.dumps(fleet_plan))
    args = fleet_wizard.plan_args(fleet_plan)
    config = guide.read_plan(args.plan, args.plan_sha256)
    profile_key = "installed-fleet-admin-profile"
    profile = wizard.saved_answer(profile_key) or config["fleet"]["profile"]
    while True:
        try:
            fleet = fleet_installation.reuse(args, config, profile=profile)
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


def _fleet(mode, registry_path, local, *, core_only=False, fleet_plan=None):
    if core_only:
        wizard.heading("Core setup 2 of 4 · Fleet registration")
        wizard.print_wrapped(
            "Choose which Fleet Manager will manage and register these Core agents."
        )
        options = []
        if fleet_plan or wizard.saved_answer("selected-fleet-plan"):
            options.append(RECENT_FLEET)
        options.append(EXISTING)
        if mode == "standalone":
            options.append(INDEPENDENT)
        elif not fleet_plan:
            wizard.print_wrapped(
                "To install a Fleet Manager first, save and run ocdr install fleet."
            )
        decision = wizard.setting_choice("Fleet Manager", options)
        if decision == RECENT_FLEET:
            return _installed_fleet(fleet_plan, local["profiles"])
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
    return _new_fleet(local["profiles"])


def _profiles_and_parents(core, org, profiles, seed, reader):
    if org is None:
        return {core["account_id"]: core["profile"]}, {}
    if reader is None:
        reader = {**core, "region": seed}
        if org.get("management_profile"):
            reader.update(
                profile=org["management_profile"], account_id=org["management_account_id"]
            )
    client = aws_client(guide.own_session(reader), "organizations")
    parent_by_account = {}
    member_profiles = {}
    for account in org["target_account_ids"]:
        try:
            rows = stackset_deploy.pages(client.list_parents, "Parents", ChildId=account)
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
        print(f"Select the named AWS profile for member {account} to preflight and activate Core.")
        print("Enter skip to exclude this account from the reviewed install.")
        profile = wizard.saved(
            f"member-profile/{account}", lambda: wizard.selected_profile(profiles)
        )
        if profile != "skip":
            member_profiles[account] = profile
            parent_by_account[account] = rows[0]["Id"]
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
        report = regional_preflight.check(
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
    wizard.heading("AWS preflight")
    available = sum(row["state"] == "available" for row in rows)
    print(f"  Region and read checks: {available} available, {len(rows) - available} to review")
    wizard.print_wrapped(
        "Available means the Region and required reads were verified. "
        "You still review AWS changes before deployment."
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
            "message": "The named stack already exists. Use a new reviewed installation scope.",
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


def _cohort_candidates(base, org, profiles, parents, regions, seed, *, forwarding=False):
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
        admin = _new_scope(_administrator(core, per_region_org, region, seed))
        reports.append(admin)
        selected = {}
        for account in accounts:
            member = admin
            if org and account in profiles:
                member = _new_scope(
                    _check(profiles[account], account, region, seed, "member", core["stage"])
                )
                reports.append(member)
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


def _gather_core(local, mode, fleet, requested_mode, *, core_only=False):
    wizard.heading(
        "Core setup 3 of 4 · Detection coverage" if core_only else "Setup 3 of 4 · OpenCDR Core"
    )
    wizard.print_wrapped("Choose the Core deployment profile and where to monitor AWS events.")
    profile = wizard.saved("core-profile", lambda: wizard.selected_profile(local["profiles"]))
    session, account = wizard.identity_input(profile, required=True)
    inventory, seed = _regions(profile, session, account)
    layout_options = [FORWARD, REGIONAL]

    def choose_layout():
        wizard.heading("Core deployment layout")
        wizard.print_wrapped("Choose how to deploy Core. You'll enter Region codes next.")
        return wizard.choose(CORE_LAYOUT_PROMPT, layout_options)

    layout = wizard.saved(
        "How should these Regions be monitored?",
        choose_layout,
        lambda value: value in layout_options,
    )
    topology = "forward" if layout == FORWARD else "regional"
    requested = _choose_regions(
        inventory,
        "Regions to monitor, separated by commas or spaces (or all-enabled)",
        multiple=True,
        all_enabled=True,
        default=session.region_name,
    )
    base = {
        "profile": profile,
        "account_id": account,
        "region": requested[0],
        "stage": wizard.deployment_stage("core", key="Core stage", stackset=mode == "organization"),
    }
    guide.require(guide.matches(guide.STAGE, base["stage"]), "Use a valid Core stage")
    org, reader = (None, None)
    if mode == "organization":
        org, reader = wizard.org_input(
            base, session, requested_mode, local["profiles"], fleet=fleet
        )
    profiles, parents = _profiles_and_parents(base, org, local["profiles"], seed, reader)
    candidates, reports, excluded = _cohort_candidates(
        base,
        org,
        profiles,
        parents,
        requested,
        seed,
        forwarding=topology == "forward",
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
    release = wizard.release("core", candidates[0][0])
    bootstrap = wizard.bootstrap_input("Core") if mode == "standalone" else {}
    if mode == "standalone" and not bootstrap and fleet is None:
        print("Legacy API-key access grants the key's native scopes, including authorized writes.")
        bootstrap[guide.DIRECT_KEY_OPTION] = (
            wizard.setting(
                "Enable legacy API-key access? Type yes to opt in",
                "no",
                valid=lambda value: value in {"yes", "no"},
            )
            == "yes"
        )
    principals = wizard.additional_roles(
        "Additional exact IAM role ARNs, separated by spaces (optional)",
        "Core",
    )
    cohorts = []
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


def _display_plan(topology, fleet, cohorts, routes, excluded):
    wizard.heading("Setup 4 of 4 · Review your installation plan")
    wizard.print_wrapped("Review the planned targets and any coverage that needs attention.")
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
    for cohort in cohorts:
        stage = cohort["config"]["core"]["stage"]
        print(f"  {cohort['region']} · stage {stage}")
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


def _new_plan(registry_path, requested_enrollment_mode, *, core_only=False, fleet_plan=None):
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
        "Core setup 1 of 4 · Installation scope"
        if core_only
        else "Setup 1 of 4 · Installation scope"
    )
    wizard.print_wrapped("Choose whether to set up one account or an AWS Organization.")
    if requested_enrollment_mode:
        print("  Multiple AWS accounts (AWS Organization)")
    mode = (
        "organization"
        if requested_enrollment_mode
        else wizard.setting_choice(
            "Installation scope",
            {
                "standalone": "One AWS account",
                "organization": "Multiple AWS accounts (AWS Organization)",
            },
        )
    )
    wizard.save_answer("last-step", "Fleet Manager setup")
    with wizard.section("fleet"):
        fleet = _fleet(mode, registry_path, local, core_only=core_only, fleet_plan=fleet_plan)
    wizard.save_answer("last-step", "Core setup")
    with wizard.section("core"):
        topology, requested, cohorts, routes, excluded, reports = _gather_core(
            local,
            mode,
            fleet,
            requested_enrollment_mode,
            core_only=core_only,
        )
    wizard.save_answer("last-step", "Review installation plan")
    _display_plan(topology, fleet, cohorts, routes, excluded)
    if excluded:
        guide.require(
            wizard.ask_yes_no("Continue with only the verified coverage shown above? Type yes")
            == "yes",
            "Review the AWS preflight findings before creating a partial-coverage plan",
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
        plan=Path(plan["plan"]),
        plan_sha256=plan["plan_sha256"],
        output=None,
    )
    if resumed:
        wizard.heading("Check existing deployment progress")
        regional_install.run_parent(
            argparse.Namespace(**{**vars(args), "install_command": "status"}), registry_path
        )
    regional_install.run_parent(args, registry_path)


def start(registry_path, requested_enrollment_mode=None, *, core_only=False, fleet_plan=None):
    wizard.terminal()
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
    wizard.print_wrapped("Check AWS access and review the plan before deployment.")
    print()
    wizard.print_wrapped(
        "Configure the installation, save your plan, then review the AWS deployment."
    )
    print()
    wizard.print_wrapped(
        "Enter /back to change the previous choice, or /exit to save and leave setup.",
        indent="",
    )
    with Draft.open(registry_path) as draft:
        try:
            return _continue_setup(
                registry_path,
                draft,
                requested_enrollment_mode,
                core_only=core_only,
                fleet_plan=fleet_plan,
            )
        except (wizard.Back, EOFError, KeyboardInterrupt):
            print("\nYour completed choices are saved. Run ocdr install to continue.")
            return {"setup": "paused", "plan": draft.plan}


def _resume_saved_plan(registry_path, plan, *, resumed=True):
    while True:
        try:
            _review_plan(registry_path, plan, resumed=resumed)
            return plan
        except regional_install.REGIONAL_FAILURES as error:
            print(wizard._setup_error(error))
            if wizard.choose("Saved plan", ["Retry", "Save and exit"]) == "Save and exit":
                raise EOFError from None


def _continue_setup(
    registry_path, draft, requested_enrollment_mode, *, core_only=False, fleet_plan=None
):
    new_phase = core_only
    if draft.answers or draft.plan:
        wizard.heading("Saved setup")
        with wizard.recording(draft):
            if draft.plan:
                print(f"Saved deployment plan at {draft.plan['plan']}.")
            elif step := wizard.saved_answer("last-step"):
                print(f"Saved setup step: {step}.")
            legacy = wizard.saved_answer("setup-phase") is None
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
        elif legacy:
            core_only = False

    with wizard.recording(draft) as history:
        while True:
            history.clear()
            try:
                if core_only:
                    wizard.save_answer("setup-phase", "core")
                result = _new_plan(
                    registry_path,
                    requested_enrollment_mode,
                    core_only=core_only,
                    fleet_plan=fleet_plan,
                )
                draft.set_plan(result["plan"], result["plan_sha256"])
            except wizard.Back:
                if history:
                    draft.forget(history[-1])
                    print("Back to the previous setup choice.")
                else:
                    print("This is the first setup choice. Enter /exit to save and leave.")
            except regional_install.REGIONAL_FAILURES as error:
                print(wizard._setup_error(error))
                try:
                    action = wizard.choose("Setup", ["Retry", "Start over", "Save and exit"])
                except wizard.Back:
                    if history:
                        draft.forget(history[-1])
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
    wizard.print_wrapped("Deployment status: Not started.")
    wizard.print_wrapped(
        "Press Enter to leave the plan saved, or type yes to start deployment review."
    )
    try:
        if wizard.ask_yes_no("Review the first regional deployment now? Type yes") == "yes":
            _resume_saved_plan(registry_path, result, resumed=False)
    except wizard.Back:
        wizard.print_wrapped("Your plan is saved. Run ocdr install to return to deployment review.")
    return result

"""Select and preflight Region coverage before generating a private plan."""

from __future__ import annotations

import argparse
from pathlib import Path

from . import guided_install as guide
from . import guided_wizard as wizard
from . import regional_install, regional_preflight, stackset_deploy
from .artifacts import sha256
from .fleet_api import FleetManagerError, aws_client

FORWARD = "Forward selected Regions to a home Core in each account"
REGIONAL = "Deploy a Core in each selected Region"
EXISTING = "Reuse an existing Fleet Manager"
NEW = "Deploy a new Fleet Manager"
INDEPENDENT = "Install Core independently"


def _regions(profile, session, account):
    seed = session.region_name or "us-east-1"
    inventory = regional_preflight.discover(profile, account, seed)
    print(f"AWS Region opt-in status for {account}")
    for item in inventory.get("regions", []):
        print(f"  {item['region']:<18} {item['state']}")
    if not any(item["state"] == "enabled" for item in inventory.get("regions", [])):
        wizard.display(inventory)
        guide.require(False, "Verify Region discovery access with ocdr install preflight")
    return inventory["regions"], seed


def _choose_regions(regions):
    catalog = {item["region"]: item["state"] for item in regions}
    entered = wizard.ask("Regions to monitor, separated by commas or spaces (or all-enabled)")
    values = (
        [region for region, state in catalog.items() if state == "enabled"]
        if entered == "all-enabled"
        else entered.replace(",", " ").split()
    )
    guide.require(
        0 < len(values) <= 40
        and len(set(values)) == len(values)
        and all(region in catalog for region in values),
        "Choose a distinct set of Regions from the discovered AWS inventory",
    )
    return values


def _new_fleet(profiles):
    profile = wizard.selected_profile(profiles)
    session, account = wizard.identity_input(profile, required=True)
    inventory, seed = _regions(profile, session, account)
    enabled = [item["region"] for item in inventory if item["state"] == "enabled"]
    while enabled:
        region = wizard.choose("Fleet Manager deployment Region", [*enabled, "Exit setup"])
        guide.require(region != "Exit setup", "Fleet setup stopped before any AWS writes")
        fleet, _ = wizard.deployment_input("fleet", profile, session, account, region=region)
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
            fleet.update(wizard.bootstrap_input())
            return fleet
        enabled.remove(region)
    raise FleetManagerError("No Fleet Region passed preflight for this profile")


def _existing_fleet(registry_path, local):
    names = local["registered_fleet_names"]
    choices = [*names, "Enter the verified Fleet endpoint"]
    target = wizard.choose("Fleet Manager", choices)
    print("Choose the AWS profile authorized to manage registrations on this Fleet.")
    profile = wizard.selected_profile(local["profiles"])
    if target != choices[-1]:
        return guide.reuse_fleet(registry_path, target, profile)
    return guide.reuse_fleet_target(
        {
            "api_url": wizard.ask("Fleet Manager HTTPS endpoint"),
            "security_account_id": wizard.ask("Fleet AWS account ID"),
            "region": wizard.ask("Fleet Region"),
            "stage": wizard.ask("Fleet stage"),
        },
        profile,
    )


def _fleet(mode, registry_path, local):
    options = [EXISTING, NEW] if mode == "organization" else [INDEPENDENT, EXISTING]
    decision = wizard.choose("Fleet Manager", options)
    if decision == INDEPENDENT:
        return None
    if decision == EXISTING:
        return _existing_fleet(registry_path, local)
    return _new_fleet(local["profiles"])


def _profiles_and_parents(core, org, profiles, seed):
    if org is None:
        return {core["account_id"]: core["profile"]}, {}
    reader = {**core, "region": seed}
    if org.get("management_profile"):
        reader.update(profile=org["management_profile"], account_id=org["management_account_id"])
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
        profile = wizard.selected_profile(profiles)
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
    print("AWS preflight. Available means the Region and required reads were verified.")
    print("Write approval still depends on the live AWS change set and operation.")
    for row in rows:
        print(f"  {row['account_id']}  {row['region']:<18}  {row['kind']:<14}  {row['state']}")
        for observation in [*row.get("checks", []), *row.get("write_permissions", [])]:
            if observation["state"] not in {"allowed", "simulated-allowed"}:
                evidence = observation.get("code") or observation["state"]
                policy = f" · {observation['policy'].upper()}" if observation.get("policy") else ""
                print(f"    {observation['action']} · {evidence}{policy}")
        if row.get("message"):
            print(f"    {row['message']}")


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


def _gather_core(local, mode, fleet, requested_mode):
    print("Select the AWS profile that will deploy Core.")
    profile = wizard.selected_profile(local["profiles"])
    session, account = wizard.identity_input(profile, required=True)
    inventory, seed = _regions(profile, session, account)
    topology = (
        "forward"
        if wizard.choose(
            "How should these Regions be monitored?",
            [
                FORWARD,
                REGIONAL,
            ],
        )
        == FORWARD
        else "regional"
    )
    requested = _choose_regions(inventory)
    base = {
        "profile": profile,
        "account_id": account,
        "region": requested[0],
        "stage": wizard.ask("Core stage"),
    }
    guide.require(guide.matches(guide.STAGE, base["stage"]), "Use a valid Core stage")
    org = (
        wizard.org_input(base, session, requested_mode, local["profiles"])
        if mode == "organization"
        else None
    )
    profiles, parents = _profiles_and_parents(base, org, local["profiles"], seed)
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
        home = wizard.choose("Core home Region", [item[0]["region"] for item in candidates])
        candidates = [item for item in candidates if item[0]["region"] == home]
        excluded = [item for item in excluded if item["region"] == home]
    release = wizard.release("core")
    bootstrap = wizard.bootstrap_input("Core") if mode == "standalone" else {}
    if mode == "standalone" and not bootstrap and fleet is None:
        print("Legacy API-key access grants the key's native scopes, including authorized writes.")
        bootstrap[guide.DIRECT_KEY_OPTION] = (
            wizard.ask("Enable legacy API-key access? Type yes to opt in", "no") == "yes"
        )
    principals = wizard.ask(
        "Additional exact IAM role ARNs, separated by spaces (optional)"
    ).split()
    cohorts = []
    for core, selected_org, selected in candidates:
        region = core["region"]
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


def start(registry_path, requested_enrollment_mode=None):
    wizard.terminal()
    local = guide.inspect_local(registry_path)
    mode = (
        "organization"
        if requested_enrollment_mode
        else wizard.choose(
            "Installation scope",
            ["standalone", "organization"],
        )
    )
    fleet = _fleet(mode, registry_path, local)
    topology, requested, cohorts, routes, excluded, reports = _gather_core(
        local,
        mode,
        fleet,
        requested_enrollment_mode,
    )
    if mode == "organization":
        for cohort in cohorts:
            wizard.display_organization_roles(cohort["config"])
    wizard.display(
        {
            "topology": topology,
            "core_deployments": [
                {
                    "region": cohort["region"],
                    "stage": cohort["config"]["core"]["stage"],
                    "accounts": sorted(cohort["members"]),
                }
                for cohort in cohorts
            ],
            "forwarding": routes,
            "excluded": excluded,
        }
    )
    if excluded:
        guide.require(
            wizard.ask("Continue with only the verified coverage shown above? Type yes", "no")
            == "yes",
            "Review the AWS preflight findings before creating a partial-coverage plan",
        )
    output = wizard.ask("New path for the private regional installation plan")
    guide.require(bool(output), "Choose a new local plan file")
    result = regional_install.write_plan(
        Path(output),
        topology=topology,
        requested=requested,
        cohorts=cohorts,
        forwarding=routes,
        excluded=excluded,
        inventory=reports,
    )
    wizard.display(result)
    if wizard.ask("Review the first regional deployment now? Type yes", "no") == "yes":
        regional_install.run_parent(
            argparse.Namespace(
                install_command="resume",
                plan=Path(result["plan"]),
                plan_sha256=result["plan_sha256"],
                output=None,
            ),
            registry_path,
        )
    return result

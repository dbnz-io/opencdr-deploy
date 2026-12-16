"""An immutable, resumable set of regional installation plans."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from botocore.exceptions import BotoCoreError, ClientError

from . import artifacts, sso_access
from . import guided_install as guide
from .fleet_api import FleetManagerError

SCHEMA = "opencdr.regional-install/v1"
COMMANDS = {"preflight"}
REGIONAL_FAILURES = (BotoCoreError, ClientError, FleetManagerError, OSError, ValueError)


def configure(actions):
    command = actions.add_parser(
        "preflight", help="discover available AWS Regions and check installation permissions"
    )
    command.add_argument(
        "--require-all",
        action="store_true",
        help="exit 1 unless every explicitly requested Region passes preflight",
    )
    command.add_argument("--profile", required=True, help="named local AWS CLI profile")
    command.add_argument("--account-id", help="expected AWS account ID")
    command.add_argument("--seed-region", default="us-east-1", help="Region for AWS discovery")
    command.add_argument(
        "--region", action="append", default=[], help="check this Region; repeatable"
    )
    command.add_argument(
        "--kind",
        choices=(
            "core",
            "stackset-admin",
            "stackset-artifact",
            "member",
            "forwarding",
            "fleet",
            "fleet-existing",
        ),
        default="core",
        help="role this profile plays during installation",
    )
    command.add_argument("--stage", help="exact stage for named AWS resource checks")
    command.add_argument(
        "--call-as",
        choices=("self", "delegated-admin"),
        default="self",
        help="AWS Organizations StackSets administration mode",
    )
    command.add_argument("--stack-set-name", help="exact StackSet name for a scoped read")
    command.add_argument(
        "--artifact-bucket",
        action="append",
        default=[],
        metavar="REGION=BUCKET",
        help="also check the named artifact bucket in this Region",
    )
    command.add_argument(
        "--no-simulation", action="store_true", help="use live read-only checks only"
    )


def run(args, _registry_path):
    from . import regional_preflight as preflight

    strict = getattr(args, "require_all", False)
    guide.require(not strict or args.region, "Select at least one --region with --require-all.")
    buckets = {}
    for assignment in args.artifact_bucket:
        region, separator, bucket = assignment.partition("=")
        guide.require(
            separator
            and region in args.region
            and region not in buckets
            and guide.matches(guide.BUCKET, bucket),
            "Use one REGION=BUCKET entry for each exact Region being checked",
        )
        buckets[region] = bucket
    try:
        discovery = None
        account = args.account_id
        if not args.region or not account:
            discovery = preflight.discover(args.profile, account, args.seed_region)
            account = (discovery.get("identity") or {}).get("account_id")
        if args.region and account:
            report = preflight.check(
                args.profile,
                account,
                args.region,
                kind=args.kind,
                artifact_buckets=buckets,
                seed_region=args.seed_region,
                stage=args.stage,
                simulate=not args.no_simulation,
                call_as=args.call_as,
                stack_set_name=args.stack_set_name,
            )
        else:
            report = discovery
    except (ClientError, BotoCoreError) as error:
        if preflight.sign_in_expired(error):
            raise FleetManagerError(
                "AWS sign-in is missing or expired. Sign in again and repeat this read-only check."
            ) from None
        raise FleetManagerError(
            "AWS could not complete this read-only preflight. Check the profile and Region."
        ) from None
    print(json.dumps(report, indent=2))
    if strict:
        rows = (report or {}).get("regions", [])
        return int(
            (report or {}).get("state") != "complete"
            or len(rows) != len(args.region)
            or {r["region"] for r in rows if r["state"] == "available"} != set(args.region)
        )
    return int((report or {}).get("state") in {"unavailable", "identity-mismatch"})


def is_plan(path, pin):
    return guide.read_json(path, pin).get("schema") == SCHEMA


def write_plan(output, *, topology, requested, cohorts, forwarding, excluded, inventory=None):
    output = Path(output).expanduser().absolute()
    value = {
        "schema": SCHEMA,
        "topology": topology,
        "requested_regions": requested,
        "cohorts": cohorts,
        "forwarding": forwarding,
        "excluded": excluded,
        "preflight": [
            {
                field: row[field]
                for field in ("account_id", "region", "kind", "state", "missing_permissions")
                if field in row
            }
            for row in inventory or []
        ],
    }
    validate(value, output.parent)
    encoded = guide.encode(value)
    guide.require(len(encoded) <= 4_000_000, "Use a smaller set of accounts and Regions per plan")
    guide.private_write(output, value)
    return {
        "plan": str(output),
        "plan_sha256": artifacts.sha256(encoded),
        "cloud_writes": False,
        "excluded": excluded,
    }


def validate(plan, base):
    guide.require(plan.get("schema") == SCHEMA, "Use an OpenCDR regional install plan")
    guide.require(
        plan.get("topology") in {"forward", "regional"}, "Use a supported deployment topology"
    )
    requested = plan["requested_regions"]
    guide.require(
        isinstance(requested, list)
        and 0 < len(requested) <= 40
        and all(guide.matches(guide.REGION, region) for region in requested)
        and len(set(requested)) == len(requested),
        "Use a distinct, bounded set of commercial AWS Regions",
    )
    cohorts = plan["cohorts"]
    guide.require(
        isinstance(cohorts, list) and 0 < len(cohorts) <= len(requested),
        "The regional plan needs at least one verified deployment cohort",
    )
    regions = [cohort["region"] for cohort in cohorts]
    guide.require(
        set(regions) <= set(requested)
        and len(set(regions)) == len(regions)
        and (plan["topology"] != "forward" or len(cohorts) == 1),
        "The regional plan contains invalid Core deployment Regions",
    )
    first = cohorts[0]["config"]
    account_stages = set()
    for cohort in cohorts:
        config = cohort["config"]
        guide.require(
            config == guide.validate_config(config, base)
            and config["mode"] == first["mode"]
            and config["core"]["region"] == cohort["region"]
            and config.get("fleet") == first.get("fleet"),
            "A Core cohort changed the reviewed mode, Region or Fleet target",
        )
        accounts = (
            {config["core"]["account_id"]}
            if config["mode"] == "standalone"
            else set(config["organization"]["target_account_ids"])
        )
        guide.require(
            set(cohort["members"]) == accounts
            and all(
                guide.matches(guide.PROFILE, profile) for profile in cohort["members"].values()
            ),
            "Every account in a Core cohort needs its exact reviewed AWS profile",
        )
        stages = {(account, config["core"]["stage"]) for account in accounts}
        guide.require(
            not account_stages.intersection(stages),
            "Choose distinct stages when an account deploys Core in multiple Regions",
        )
        account_stages.update(stages)
    routes = plan["forwarding"]
    guide.require(
        plan["topology"] == "forward" or not routes,
        "Regional Core deployments cannot also forward their selected Regions",
    )
    seen = set()
    for row in routes:
        pair = (row["account_id"], row["source_region"])
        guide.require(
            pair not in seen
            and row["account_id"] in cohorts[0]["members"]
            and row["source_region"] in requested
            and row["source_region"] != regions[0],
            "Each forwarding route must belong to the reviewed account and source Region",
        )
        seen.add(pair)
    return plan


def open_parent(args):
    path = args.plan.expanduser().absolute()
    try:
        plan = validate(guide.read_json(path, args.plan_sha256, private=True), path.parent)
    except (KeyError, TypeError, AttributeError) as error:
        raise FleetManagerError("The original regional install plan has invalid fields") from error
    return args, plan


def _child_location(args, region):
    return guide.companion(args.plan, "region", region + ".json")


def _expected_child(args, plan, cohort):
    config = cohort["config"]
    first = plan["cohorts"][0]
    if cohort is first or "fleet" not in config or guide.is_reused_fleet(config):
        return config
    original = receipt_for(args, plan, first, create=False)
    guide.require(original is not None, "Review and deploy the new Fleet from the first Region")
    original_args, original_config = original
    fleet = guide.reuse_fleet_from_install(original_args, original_config)
    guide.require(
        guide.part_scope(fleet) == guide.part_scope(original_config["fleet"]),
        "The live Fleet differs from the original regional installation",
    )
    return guide.validate_config({**config, "fleet": fleet}, args.plan.parent)


def receipt_for(args, plan, cohort, *, create):
    child_path = _child_location(args, cohort["region"])
    receipt_path = child_path.with_suffix(".receipt.json")
    if not receipt_path.exists() and not create:
        return None
    expected = _expected_child(args, plan, cohort)
    if receipt_path.exists():
        receipt = guide.read_json(receipt_path, private=True)
        child_pin = receipt.get("sha256")
        guide.require(
            receipt.get("parent_sha256") == args.plan_sha256
            and guide.matches(guide.SHA, child_pin),
            "The regional child receipt differs from the original plan",
        )
        guide.read_json(child_path, child_pin, private=True)
        guide.require(
            guide.read_plan(child_path, child_pin) == expected,
            "The regional child or Fleet binding changed after review",
        )
    else:
        guide.require(
            not child_path.exists(),
            "Regional plan creation is unconfirmed. Keep the original files for review",
        )
        child_pin = guide.plan(expected, child_path)["plan_sha256"]
        guide.private_write(receipt_path, {"parent_sha256": args.plan_sha256, "sha256": child_pin})
    child_args = argparse.Namespace(
        plan=child_path,
        plan_sha256=child_pin,
        approved_member_profiles=dict(cohort["members"]),
        output=None,
        skip_enrollment_handoff=len(plan["cohorts"]) > 1 or bool(plan["excluded"]),
    )
    if create and expected["mode"] == "organization":
        for account, profile in cohort["members"].items():
            path = guide.companion(child_path, "member", f"{account}.profile.json")
            binding = {"account_id": account, "plan_sha256": child_pin, "profile": profile}
            if path.exists():
                guide.require(
                    guide.read_json(path, private=True) == binding,
                    "A live member profile differs from the original regional plan",
                )
            else:
                guide.private_write(path, binding)
    return child_args, expected


def forward_target(args, plan, row):
    from . import guided_members
    from .guided_wizard import member_fields, step_args

    account = row["account_id"]
    cohort = plan["cohorts"][0]
    created = receipt_for(args, plan, cohort, create=False)
    guide.require(created is not None, "Deploy and activate the reviewed home Core first")
    child, config = created
    home = config["core"]
    member = member_fields(child, config, account)
    guide.require(
        member is not None and member["profile"] == cohort["members"][account],
        "The home Core member profile differs from the reviewed regional plan",
    )
    api, home_stack_id, template_pin, _ = guided_members.verified_core_api(
        step_args(child, **member), config
    )
    api.verify()
    guide.require(guided_members.active_feed(api), "The reviewed home Core is not active")
    target = {
        "account_id": account,
        "profile": cohort["members"][account],
        "stage": home["stage"],
        "home_region": home["region"],
        "source_region": row["source_region"],
        "home_stack_id": home_stack_id,
        "home_template_sha256": template_pin,
    }
    settings = home.get("configuration", {})
    if {"cloudtrail", "guardduty"} & settings.keys():
        # Service-level exclusions happen inside Core, after regional delivery.
        target["source_settings"] = {
            "CloudTrailEnabled": "true" if settings.get("cloudtrail", True) else "false",
            "GuardDutyFindingsEnabled": "true" if settings.get("guardduty", True) else "false",
        }
    return target, guide.companion(args.plan, "forward", f"{account}-{row['source_region']}.json")


def _failed_state(error):
    from .regional_preflight import sign_in_expired

    if sign_in_expired(error):
        return {
            "state": "unavailable",
            "message": "AWS sign-in is missing or expired. Sign in and retry this check.",
        }
    if isinstance(error, ClientError):
        detail = error.response.get("Error", {})
        code = detail.get("Code", "")
        if "denied" in code.lower() or "unauthorized" in code.lower():
            return {
                "state": "blocked",
                "reason": code,
                "message": "AWS denied an operation for this account or Region. Review preflight.",
            }
    return {"state": "unavailable", "message": str(error)}


def status(args, plan):
    from . import regional_forwarding

    regions = []
    for cohort in plan["cohorts"]:
        row = {"region": cohort["region"], "state": "not-started"}
        try:
            child = receipt_for(args, plan, cohort, create=False)
            if child:
                child_args, config = child
                row.update(state="observed", installation=guide.status(child_args, config))
            elif _child_location(args, cohort["region"]).exists():
                row["state"] = "plan-unconfirmed"
        except REGIONAL_FAILURES as error:
            row.update(_failed_state(error))
        regions.append(row)
    forwarding = []
    for row in plan["forwarding"]:
        try:
            target, receipt = forward_target(args, plan, row)
            state = regional_forwarding.status(target, receipt)
        except REGIONAL_FAILURES as error:
            state = _failed_state(error)
        forwarding.append({**row, "observation": state})
    return {
        "schema": SCHEMA,
        "regions": regions,
        "forwarding": forwarding,
        "excluded": plan["excluded"],
    }


def _refresh_preflight(profile, account, region, kind, stage, **kwargs):
    from . import regional_preflight, regional_wizard

    try:
        report = regional_wizard._read_with_sso(
            profile,
            regional_preflight.check,
            profile,
            account,
            [region],
            kind=kind,
            stage=stage,
            **kwargs,
        )
    except (BotoCoreError, ClientError) as error:
        if not regional_preflight.sign_in_expired(error):
            raise
        # Do not let an outer resume handler prompt again or replay the installation.
        raise FleetManagerError(
            f"AWS sign-in is still required for {account} · {region} · "
            f"{sso_access.display_profile(profile)}. Sign in and resume this installation."
        ) from None
    checks = report.get("regions", [])
    if len(checks) != 1 or checks[0]["state"] != "available":
        row = checks[0] if checks else report
        detail = ", ".join(row.get("missing_permissions", [])) or row.get("message")
        raise FleetManagerError(
            f"AWS access check for {account} · {region} with profile "
            f"{sso_access.display_profile(profile)} is blocked "
            f"or unverified. {detail or 'Check profile and Region.'} Other Regions can continue."
        )


def checked_cohort(args, plan, cohort):
    core = cohort["config"]["core"]
    fleet = cohort["config"].get("fleet")
    org = cohort["config"].get("organization")
    region, stage = core["region"], core["stage"]
    args_for_bucket = {"artifact_buckets": {region: core["artifact_bucket"]}}
    if org and org.get("management_profile"):
        _refresh_preflight(
            org["management_profile"],
            org["management_account_id"],
            region,
            "stackset-admin",
            stage,
            call_as="self",
            stack_set_name=org["stack_set_name"],
        )
        kind = "stackset-artifact"
    elif org:
        kind = "stackset-admin"
        args_for_bucket.update(call_as=org["call_as"], stack_set_name=org["stack_set_name"])
    else:
        kind = "core"
    _refresh_preflight(core["profile"], core["account_id"], region, kind, stage, **args_for_bucket)
    if org:
        for account, profile in cohort["members"].items():
            _refresh_preflight(profile, account, region, "member", stage)
    if fleet and cohort is plan["cohorts"][0] and not guide.is_reused_fleet(cohort["config"]):
        _refresh_preflight(
            fleet["profile"],
            fleet["account_id"],
            fleet["region"],
            "fleet",
            fleet["stage"],
            artifact_buckets={fleet["region"]: fleet["artifact_bucket"]},
        )
    return receipt_for(args, plan, cohort, create=True)


def _resume_cohort(args, plan, cohort, registry_path):
    from . import guided_wizard

    child, config = checked_cohort(args, plan, cohort)
    guided_wizard.resume(child, config, registry_path=registry_path)


def _resume_fleet(args, plan):
    from . import guided_wizard

    first = plan["cohorts"][0]
    fleet = first["config"]["fleet"]
    region = fleet["region"]
    _refresh_preflight(
        fleet["profile"],
        fleet["account_id"],
        region,
        "fleet",
        fleet["stage"],
        artifact_buckets={region: fleet["artifact_bucket"]},
    )
    child, config = receipt_for(args, plan, first, create=True)
    fleet_status = guide.status(child, config)["parts"]["fleet"]
    if fleet_status.get("deployment_verified"):
        guided_wizard.heading("Fleet Manager deployment verified")
        guided_wizard.display(fleet_status)
        guided_wizard.print_wrapped("Next, choose a Core Region to review and deploy.")
        return
    step = guided_wizard.infrastructure_next("fleet", fleet_status)
    if step:
        guided_wizard.display(guided_wizard.infrastructure_step(child, config, step))
        guided_wizard.print_wrapped(
            "Select the Fleet Manager step again to check progress and see the next action."
        )


def _resume_forward(args, plan, row, *, attempted=None):
    from . import guided_wizard, regional_forwarding

    target, receipt = forward_target(args, plan, row)
    current = regional_forwarding.status(target, receipt)
    guided = getattr(args, "guided", False)
    if not guided:
        guided_wizard.display({"target": target, "observation": current})
    action = current["state"]
    if action not in {"ready-to-prepare", "ready-to-apply"}:
        return current
    if attempted is not None:
        guide.require(
            action not in attempted
            and not (action == "ready-to-prepare" and "ready-to-apply" in attempted),
            "Check the original forwarding operation before retrying.",
        )
        attempted.add(action)
    if guided:
        pin = current["review"].get("template_sha256")
        trail = True
        if pin == regional_forwarding.CONFIGURABLE_FORWARDER:
            parameters = current["review"]["parameters"]
            trail = parameters["CloudTrailEnabled"] == "true"
            findings = parameters["GuardDutyFindingsEnabled"] == "true"
            guided_wizard.print_wrapped(
                f"Send to {target['home_region']} · CloudTrail {'on' if trail else 'off'} · "
                f"GuardDuty findings {'on' if findings else 'off'}"
            )
            if not trail and not findings:
                guided_wizard.print_wrapped("AWS will create the forwarding rule disabled.")
            elif trail:
                guided_wizard.print_wrapped(
                    "Core filters excluded services after the events reach the home Region."
                )
        else:
            guided_wizard.print_wrapped(
                "Forward supported AWS events to the default event bus in the home Region."
            )
        guided_wizard.print_wrapped("AWS may charge for events, queues and cross-Region delivery.")
        if trail and pin in (
            regional_forwarding.FORWARDER,
            regional_forwarding.CONFIGURABLE_FORWARDER,
        ):
            guided_wizard.print_wrapped(
                "Includes selected read-only management calls, GuardDuty changes and DynamoDB "
                "export and Scan events when logged. This does not enable CloudTrail logging."
            )
        for name, kind in current["review"]["resources"].items():
            guided_wizard.print_wrapped(f"Create {name} ({kind})")
    _refresh_preflight(
        target["profile"],
        target["account_id"],
        target["source_region"],
        "forwarding",
        target["stage"],
    )
    scope = f"{target['account_id']} · {target['source_region']} → {target['home_region']}"
    digest = current.get("review_sha256")
    label = (
        "Prepare forwarding change set"
        if action == "ready-to-prepare"
        else f"Apply reviewed forwarding change set {digest}"
    )
    guided_wizard.confirm(
        args.plan,
        args.plan_sha256,
        f"{label} for {scope}",
        show_review=False,
        action="Prepare forwarding" if action == "ready-to-prepare" else "Apply forwarding",
    )
    guide.require(
        forward_target(args, plan, row) == (target, receipt),
        "The home Core changed during forwarding review",
    )
    refreshed = regional_forwarding.status(target, receipt)
    guide.require(
        refreshed["state"] == action
        and refreshed.get("review") == current.get("review")
        and refreshed.get("review_sha256") == digest,
        "The forwarding review changed while awaiting confirmation",
    )
    if action == "ready-to-prepare":
        result = regional_forwarding.prepare(target, receipt)
    else:
        result = regional_forwarding.apply(target, receipt, expected_review_sha256=digest)
    if not guided:
        guided_wizard.display(result)
    return result


def run_parent(args, registry_path):
    from . import guided_wizard

    args.plan = args.plan.expanduser().absolute()
    _, plan = open_parent(args)
    if args.install_command == "status":
        result = status(args, plan)
        if args.output:
            guide.private_write(args.output, result)
        guided_wizard.display(result)
        return 0
    guided_wizard.terminal()
    if getattr(args, "guided", False):
        from . import guided_execution

        args.install_summary = guided_execution.run(args, plan)
        return {"complete": 0, "partial": 1, "paused": 2}[args.install_summary["setup"]]
    if plan["excluded"]:
        guided_wizard.display({"excluded": plan["excluded"]})
    cohorts = {f"Deploy or resume Core in {item['region']}": item for item in plan["cohorts"]}
    routes = {
        f"Forward {row['source_region']} for {row['account_id']}": row for row in plan["forwarding"]
    }
    first = plan["cohorts"][0]["config"]
    fleet_action = "Review or deploy the shared Fleet Manager"
    fleet_actions = [fleet_action] if "fleet" in first and not guide.is_reused_fleet(first) else []
    guided_wizard.heading("Deploy and verify")
    if fleet_actions:
        guided_wizard.print_wrapped("Complete the shared Fleet Manager step before deploying Core.")
    guided_wizard.print_wrapped(
        "Prepare an AWS change set, review it, and explicitly apply it. "
        "Choose Check status to see which deployments ocdr can verify."
    )
    while True:
        selected = None
        try:
            selected = guided_wizard.choose(
                "Choose a reviewed regional step",
                [
                    *fleet_actions,
                    *cohorts,
                    *routes,
                    guided_wizard.PACKAGES_ACTION,
                    "Check status",
                    "Exit",
                ],
            )
            if selected == "Exit":
                return 0
            if selected == "Check status":
                guided_wizard.display(status(args, plan))
            elif selected == guided_wizard.PACKAGES_ACTION:
                from . import guided_packages

                guided_packages.resume(args, regional_plan=plan)
            elif selected == fleet_action:
                _resume_fleet(args, plan)
            elif selected in cohorts:
                _resume_cohort(args, plan, cohorts[selected], registry_path)
            else:
                _resume_forward(args, plan, routes[selected])
        except EOFError:
            return 0
        except guided_wizard.Back:
            if selected is None:
                return 0
            print("Back to regional deployment steps. Review the next action before continuing.")
        except REGIONAL_FAILURES as error:
            guided_wizard.display(_failed_state(error))
            print("Keep this Region’s original files. You can choose another reviewed Region.")

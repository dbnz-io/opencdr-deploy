"""Terminal orchestration for the same review-driven commands used by assistants."""

import json
import os
import stat
import sys
from argparse import Namespace
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from . import artifacts, guided_members, guided_organization, guided_registration, guided_releases
from . import guided_install as guide
from .enrollment_discovery import discover_enrollment_candidates
from .fleet_api import FleetManagerError
from .stackset_deploy import CONFIG


def terminal():
    guide.require(
        sys.stdin.isatty() and sys.stdout.isatty(),
        "Use ocdr install plan --config FILE --output PLAN for noninteractive operation",
    )


def ask(label, default=None):
    suffix = f" [{default}]" if default else ""
    return input(f"{label}{suffix}: ").strip() or (default or "")


def choose(label, values):
    for index, value in enumerate(values, 1):
        print(f"{index}. {value}")
    value = ask(label)
    if value.isdigit() and 1 <= int(value) <= len(values):
        return values[int(value) - 1]
    guide.require(value in values, "Choose one of the listed values")
    return value


def display(value):
    print(json.dumps(value, indent=2))


def selected_profile(profiles):
    print("Available local AWS profiles")
    for index, profile in enumerate(profiles, 1):
        print(f"{index}. {profile}")
    selection = ask("Profile number or an exact named profile")
    profile = (
        profiles[int(selection) - 1]
        if selection.isdigit() and 1 <= int(selection) <= len(profiles)
        else selection
    )
    guide.require(guide.matches(guide.PROFILE, profile), "Choose an exact local AWS profile")
    return profile


def release(part):
    from . import official_releases

    product = guide.PRODUCTS[part]
    approved = guided_releases.reviewed_release(part, product)
    if approved:
        directory, pin, version = approved
        print(f"Verified {product} {version} from your independently signed release catalogue.")
        if ask("Use this release? Type yes or no for a custom pinned artifact", "yes") == "yes":
            return directory, pin
    else:
        entry = official_releases.catalogue().get(part)
        if entry:
            print(f"Pinned official {product} release: {entry['url']}")
            if (
                ask("Use the pinned official release? Type yes or no for a custom artifact", "yes")
                == "yes"
            ):
                try:
                    directory, pin, version = official_releases.fetch_component(part, entry)
                except FleetManagerError as error:
                    print(error)
                else:
                    print(f"Verified official {product} {version} against this CLI's release pins.")
                    return directory, pin
        else:
            print(official_releases.UNAVAILABLE)
    directory = ask("Directory for a pinned release")
    pin = ask("SHA-256 from your reviewed release source")
    guide.require(
        directory and guide.matches(guide.SHA, pin),
        "Use a release directory and its reviewed SHA-256",
    )
    manifest, _ = artifacts.load_release(Path(directory), pin)
    guide.require(
        manifest["product"] == guide.PRODUCTS[part],
        "Release product does not match the selected part",
    )
    print(f"Verified {manifest['product']} {manifest['version']} against the supplied manifest.")
    return directory, pin


def identity_input(profile, *, required=False, expected=None):
    if (
        ask(f"Read AWS account identity and deployment metadata for {profile}? Type yes", "no")
        != "yes"
    ):
        guide.require(not required, "The selected profile needs AWS identity verification")
        return None, None
    while True:
        try:
            session = boto3.Session(profile_name=profile)
            account = session.client("sts", config=CONFIG).get_caller_identity().get("Account")
            guide.require(
                guide.matches(r"\d{12}", account), "AWS did not identify the selected account"
            )
        except (BotoCoreError, ClientError, FleetManagerError):
            if not required:
                print("AWS identity is unavailable. Sign in again or enter the exact account.")
                return None, None
            print(f"AWS could not verify {profile}. Sign in again to retry this profile.")
        else:
            if expected is None or account == expected:
                print(f"AWS verified account {account} for {profile}.")
                return session, account
            print(
                f"Profile {profile} resolved to account {account}. Fleet is scoped to {expected}."
            )
        guide.require(
            ask(f"Retry AWS identity verification with {profile}? Type yes", "no") == "yes",
            "The selected AWS profile could not be verified",
        )


def deployment_input(
    part,
    profile,
    session,
    account,
    *,
    stackset=False,
    region=None,
    stage=None,
    reviewed_release=None,
    selected_principals=None,
):
    preflight_selected = region is not None
    default_region = session.region_name if session else None
    region_label = (
        "StackSet administration and Core deployment Region" if stackset else "Deployment Region"
    )
    region = region or ask(region_label, default_region)
    stage = stage or ask("Stage")
    account = account or ask("Expected 12-digit AWS account ID")
    if (
        not stackset
        and not preflight_selected
        and session
        and guide.matches(guide.REGION, region)
        and guide.matches(guide.STAGE, stage)
    ):
        try:
            found = guide.discover(
                Namespace(
                    account_id=account,
                    profile=profile,
                    region=region,
                    stage=stage,
                )
            )["parts"][part]
            print(f"{found['stack']}: {found['state']}")
        except (BotoCoreError, ClientError, FleetManagerError):
            print("AWS could not verify whether an installation already exists in that scope.")
    directory, pin = reviewed_release or release(part)
    bucket = guided_releases.verified_default_artifact_bucket(
        session, account, region, stackset=stackset
    )
    if bucket:
        print(f"Verified artifact bucket {bucket} in account {account}, Region {region}.")
    else:
        bootstrap, execute = guided_releases.artifact_bucket_instructions(profile, account, region)
        existing = (
            guided_releases.verified_default_artifact_bucket(session, account, region)
            if stackset
            else None
        )
        if existing:
            print(
                f"Verified ownership and Region for {existing}. StackSet protection is unverified."
            )
            print("For an OpenCDR bootstrap bucket, review an update in a second terminal.")
            bootstrap += " --upgrade-existing"
            readiness = "UPDATE_COMPLETE"
        else:
            print("If you need an artifact bucket, review its AWS change set in a second terminal.")
            readiness = "CREATE_COMPLETE"
        print(bootstrap)
        print("Review the account, Region, protections and costs before executing.")
        print(execute)
        print(f"Wait for {readiness} before continuing, or use an existing approved bucket.")
    config = {
        "profile": profile,
        "account_id": account,
        "region": region,
        "stage": stage,
        "release_directory": directory,
        "release_sha256": pin,
        "artifact_bucket": ask(
            f"Existing, approved Core artifact bucket owned by AWS account {account}"
            if stackset
            else "Existing, approved artifact bucket for this account",
            bucket,
        ),
        "principal_arns": selected_principals
        if selected_principals is not None
        else ask("Exact additional IAM role ARNs, separated by spaces (optional)").split(),
    }
    return config, session


def target_input(part, profiles):
    profile = selected_profile(profiles)
    session, account = identity_input(profile)
    return deployment_input(part, profile, session, account)


def stackset_input(fleet, fleet_session, profiles):
    profile = fleet["profile"]
    account = fleet["account_id"]
    verified = fleet_session is not None
    reuse = "Reuse verified Fleet profile" if verified else "Verify and reuse Fleet profile"
    print(f"1. {reuse} {profile} (AWS account {account})")
    print("2. Select a different StackSet administrator profile")
    selection = ask("StackSet administrator profile (enter 1 or 2)", "1" if verified else None)
    guide.require(
        selection in ("1", "2"), "Choose one of the listed StackSet administrator profiles"
    )
    if selection == "2":
        alternate = selected_profile([name for name in profiles if name != profile])
        guide.require(
            alternate != profile, "Choose a separate profile or select the Fleet profile option"
        )
        profile = alternate
        session, account = identity_input(profile, required=True)
    elif verified:
        session = fleet_session
    else:
        session, account = identity_input(profile, required=True, expected=account)
    return deployment_input("core", profile, session, account, stackset=True)


def org_units(client):
    roots = list(client.get_paginator("list_roots").paginate(PaginationConfig={"MaxItems": 20}))
    queue = [(row["Id"], row["Name"]) for page in roots for row in page["Roots"]]
    rows = {}
    while queue and len(rows) < 250:
        parent, path = queue.pop(0)
        pages = client.get_paginator("list_organizational_units_for_parent").paginate(
            ParentId=parent,
            PaginationConfig={"MaxItems": 251},
        )
        for page in pages:
            for child in page["OrganizationalUnits"]:
                if len(rows) >= 250:
                    return rows, False
                label = path + " / " + child["Name"]
                rows[child["Id"]] = label
                queue.append((child["Id"], label))
    return rows, not queue


def org_input(core, session, mode, profiles):
    organization = {}
    if session:
        client = session.client("organizations", config=CONFIG)
        try:
            organization = client.describe_organization()["Organization"]
            print(f"AWS Organization {organization['Id']} is visible to the selected profile.")
        except (BotoCoreError, ClientError):
            print("This profile could not verify the Organization.")
        if organization:
            try:
                ous, complete = org_units(client)
                for ou, label in sorted(ous.items(), key=lambda row: row[1]):
                    print(f"  {ou}  {label}")
                if not complete:
                    print("Only some OUs were listed. Enter the exact approved OUs.")
            except (BotoCoreError, ClientError):
                print("AWS could not list the full OU hierarchy. Enter exact approved OU IDs.")
    org_id = organization.get("Id") or ask("Expected AWS Organization ID")
    management = (
        organization.get("ManagementAccountId")
        or organization.get("MasterAccountId")
        or ask("Expected Organizations management account ID")
    )
    call_as = "self" if core["account_id"] == management else "delegated-admin"
    aws_mode = "SELF" if call_as == "self" else "DELEGATED_ADMIN"
    print(f"StackSet administrator {core['profile']} will request AWS access as {aws_mode}.")
    admin = {}
    if call_as == "delegated-admin":
        print("The native setup checks actual StackSets delegation before deploying Core.")
        if (
            ask(
                "Select an AWS management-account profile for delegation? Type yes",
                "no",
            )
            == "yes"
        ):
            management_profile = selected_profile(
                [name for name in profiles if name != core["profile"]]
            )
            guide.require(
                management_profile != core["profile"],
                "Select a separate management-account profile for the delegated setup",
            )
            admin["management_profile"] = management_profile
    ous = ask("Exact approved AWS organizational unit IDs, separated by spaces").split()
    if session and ous:
        discovery = discover_enrollment_candidates(
            profile=core["profile"],
            reader_account_id=core["account_id"],
            organization_id=org_id,
            management_account_id=management,
            organizational_unit_ids=ous,
            regions=[core["region"]],
            session=session,
        )
        candidates = [
            row["account_id"] for row in discovery["accounts"] if row["eligibility"] == "candidate"
        ]
        print(f"Organizations inventory: {discovery['state']}.")
        if candidates:
            print("Active member candidates: " + ", ".join(candidates))
        else:
            print("No candidate account was verified from this lookup.")
    mode = mode or choose("Future enrollment preference", list(guide.ENROLLMENT_MODES))
    print(f"Future enrollment requested: {mode}.")
    print(
        "This installation leaves AWS StackSet automatic deployment disabled. "
        "Later changes to that setting use a separate review."
    )
    return {
        "organization_id": org_id,
        "management_account_id": management,
        "call_as": call_as,
        "stack_set_name": ask("Name for the new Core StackSet"),
        "organizational_unit_ids": ous,
        "target_account_ids": ask("Exact approved member account IDs separated by spaces").split(),
        "enrollment_mode": mode,
        **admin,
    }


def bootstrap_input(product="Fleet"):
    source = ask(f"Private {product} bootstrap JSON downloaded from Control Plane (optional)")
    if not source:
        return {}
    path = Path(source).expanduser().absolute()
    original = path.lstat()
    guide.require(
        stat.S_ISREG(original.st_mode) and original.st_uid == os.geteuid(),
        "Save the bootstrap JSON as a regular file you own in a private folder",
    )
    if (
        original.st_mode & 0o077
        and ask(
            "Restrict the bootstrap file to its owner (chmod 600)? Type yes",
            "no",
        ).lower()
        == "yes"
    ):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as file:
            current = os.fstat(file.fileno())
            guide.require(
                (current.st_dev, current.st_ino) == (original.st_dev, original.st_ino)
                and stat.S_ISREG(current.st_mode)
                and current.st_uid == os.geteuid(),
                "The bootstrap file changed. Reopen its original private path",
            )
            os.fchmod(file.fileno(), 0o600)
    _, pin = guide.platform_input_file(path)
    return {"platform_connection_file": str(path), "platform_connection_sha256": pin}


def display_organization_roles(config):
    fleet, core, org = (config[key] for key in ("fleet", "core", "organization"))
    management_mode = org["call_as"] == "self"
    profile = core["profile"] if management_mode else org.get("management_profile")
    aws_mode = "SELF" if management_mode else "DELEGATED_ADMIN"
    print(
        f"Fleet Manager host: AWS account {fleet['account_id']} "
        f"· {fleet['region']} · {fleet['profile']}"
    )
    print(
        f"StackSet administrator: {core['profile']} · AWS account {core['account_id']} "
        f"· AWS access requested as {aws_mode}"
    )
    print(
        f"Organization management account: {org['management_account_id']}"
        + (f" · {profile}" if profile else " · no management profile supplied")
    )
    print(f"Core member accounts: {', '.join(org['target_account_ids'])}")
    print(f"Core target OUs: {', '.join(org['organizational_unit_ids'])}")
    print(f"Core Region and stage: {core['region']} · {core['stage']}")
    print(f"Core artifact bucket: {core['artifact_bucket']} · AWS account {core['account_id']}")


def start(registry_path, requested_enrollment_mode=None):
    from . import regional_wizard

    return regional_wizard.start(registry_path, requested_enrollment_mode)


def confirm(path, pin, action, *, digest=None, show_review=True):
    def pinned():
        if digest is None:
            return guide.read_json(path, pin)
        document = guide.read_json(path)
        guide.require(digest(document) == pin, "The reviewed document changed")
        return document

    document = pinned()
    if show_review:
        display(document)
    print(f"{action}. Review SHA-256: {pin}")
    guide.require(
        ask("Confirm this exact action? Type yes", "no").lower() == "yes",
        "No approval recorded for this step",
    )
    pinned()


def step_args(args, **fields):
    return Namespace(plan=args.plan, plan_sha256=args.plan_sha256, **fields)


def existing_pin(path):
    from hashlib import file_digest

    with path.open("rb") as file:
        return file_digest(file, "sha256").hexdigest()


def member_fields(args, config, account):
    path = guide.companion(args.plan, "member", f"{account}.profile.json")
    if path.exists():
        reference = guide.read_json(path)
        guide.require(
            reference.get("plan_sha256") == args.plan_sha256
            and reference.get("account_id") == account
            and guide.matches(guide.PROFILE, reference.get("profile")),
            "Saved member profile differs from the reviewed plan",
        )
        profile = reference["profile"]
    elif config["mode"] == "standalone":
        profile = config["core"]["profile"]
    else:
        return None
    fields = {
        "profile": profile,
        "target_account_id": account,
        "stackset_receipt": None,
        "stackset_receipt_sha256": None,
    }
    if config["mode"] == "organization":
        receipt = guide.companion(args.plan, "core", "stackset-receipt.json")
        fields.update(stackset_receipt=receipt, stackset_receipt_sha256=existing_pin(receipt))
    return fields


def infrastructure_next(part, observation):
    state = observation.get("state", "unconfirmed")
    label = "Fleet" if part == "fleet" else "Core"
    if state == "not-prepared":
        return f"prepare {label}"
    if state == "REVIEW_IN_PROGRESS" or (
        state == "unconfirmed" and observation.get("local_apply_recorded") is False
    ):
        return f"apply {label}"
    print(f"{label} infrastructure state: {state}. Check the original AWS operation.")
    return None


def delegated_next(args, config):
    org = config["organization"]
    if org["call_as"] == "delegated-admin" and not org.get("management_profile"):
        print("Core preparation checks existing delegation. See the manual guide for setup.")
        return "prepare Core"
    if org["call_as"] == "self":
        result = guided_organization.inspect(args, config)
        display(result)
        return "prepare Core" if result.get("state") == "ready" else None
    native, wrapper = guided_organization.refs(args)
    if wrapper.exists():
        result = guided_organization.status(
            step_args(args, review_sha256=existing_pin(wrapper)), config
        )
    else:
        result = guided_organization.inspect(args, config)
    display(result)
    if result.get("state") == "ready":
        return "prepare Core"
    if result.get("state") == "prepared" and not wrapper.exists():
        return "prepare AWS Trust and delegation"
    if result.get("state") == "prepared" and native.exists():
        return "apply original AWS Trust and delegation"
    return None


def completed_status(args, config, account, member):
    activation = guide.companion(args.plan, "member", f"{account}.activation.json")
    if not activation.exists():
        return "prepare activation"
    activated = guide.companion(args.plan, "member", f"{account}.activation-receipt.json")
    if not activated.exists():
        return "apply activation"
    readback = guided_members.activation_readback(step_args(args, **member), config)
    display(readback)
    guide.require(readback["active"], "Core activation cannot currently be verified")
    if "fleet" not in config:
        return None
    registration = guide.companion(args.plan, "member", f"{account}.registration.json")
    if not registration.exists():
        return "prepare Core registration"
    result = guided_registration.status(
        step_args(
            args,
            registration_review=registration,
            registration_sha256=existing_pin(registration),
        ),
        config,
    )
    display(result)
    if result["state"] == "absent":
        return "register Core"
    if result["state"] == "registration-unconfirmed":
        print("Check the original Fleet registration before sending another request.")
        return "check Core registration"
    return None


def fleet_handoff(args, config, *, export_intent=False):
    approved = guide.read_plan(args.plan, args.plan_sha256)
    guide.require(
        approved == config and config["mode"] == "organization",
        "Fleet handoff must use the original reviewed Organization installation",
    )
    connection = guide.companion(args.plan, "fleet", "connection.json")
    intent = guide.companion(args.plan, "fleet", "enrollment-intent.json")
    bundle = guide.read_json(connection, private=True)
    fleet = config["fleet"]
    guide.require(
        set(bundle)
        == {"version", "endpoint", "accountId", "region", "stage", "roleArn", "externalId"}
        and type(bundle["version"]) is int
        and bundle["version"] == 1
        and (bundle["accountId"], bundle["region"], bundle["stage"])
        == (fleet["account_id"], fleet["region"], fleet["stage"])
        and guide.matches(guide.CONSOLE_ROLE, bundle["roleArn"])
        and bundle["roleArn"].startswith(f"arn:aws:iam::{fleet['account_id']}:role/")
        and guide.matches(guide.CONSOLE_EXTERNAL_ID, bundle["externalId"]),
        "The original private Fleet connection differs from the reviewed Fleet",
    )
    guide.console_connection_endpoint(bundle["endpoint"], fleet)
    bootstrap = guide.platform_input(fleet)
    if bootstrap:
        guide.require(
            bundle["externalId"] == bootstrap["external_id"],
            "The private Fleet connection differs from the reviewed workspace",
        )
    policy = guide.enrollment_policy(config)
    expected = {
        "schema": "opencdr.enrollment-intent/v1",
        "policy": policy,
        "plan_sha256": args.plan_sha256,
    }
    if export_intent and not intent.exists() and not intent.is_symlink():
        guide.enrollment_intent(step_args(args, output=intent), config)
    guide.require(
        guide.read_json(intent, private=True) == expected,
        "Saved enrollment intent differs from the reviewed plan. Preserve the original file.",
    )
    return {
        "connection": str(connection),
        "enrollment_intent": str(intent),
        "requested_enrollment_mode": policy["mode"],
        "cloud_writes": False,
        "next": [
            "Open Fleet Manager setup in the Control Plane and import the private connection file.",
            "Open the connected Fleet's Enrollment policy and import the enrollment intent file "
            "to review the requested mode and scope.",
        ],
    }


def workflow(args, config):
    current = guide.status(step_args(args, output=None), config)
    fleet = current["parts"].get("fleet")
    core = current["parts"]["core"]
    organization = config["mode"] == "organization"
    reused = guide.is_reused_fleet(config)
    extras = []
    if fleet and not fleet.get("deployment_verified"):
        if reused:
            print(
                "The existing Fleet connection is unverified. Recheck the original Fleet profile."
            )
            return None, {}, extras
        return infrastructure_next("fleet", fleet), {}, extras
    if not core.get("deployment_verified"):
        if organization and core["state"] == "not-prepared":
            return delegated_next(args, config), {}, extras
        return infrastructure_next("core", core), {}, extras
    if organization:
        receipt = guide.companion(args.plan, "core", "stackset-receipt.json")
        if not receipt.exists():
            return "observe StackSet receipt", {}, extras
        accounts = config["organization"]["target_account_ids"]
    else:
        accounts = [config["core"]["account_id"]]
    for account in accounts:
        member = member_fields(args, config, account)
        if member is None:
            return "choose Core administrator profile", {"account": account}, extras
        context = {"account": account, "member": member}
        retained = guide.companion(args.plan, "member", f"{account}.backfill-receipt.json")
        if not retained.exists():
            observed = guided_members.backfill(step_args(args, **member, apply=False), config)
            display(observed)
            if observed.get("retained_scan_verified"):
                guide.private_write(retained, observed)
            elif observed.get("state") in ("ready-to-start", "planned", "running"):
                return "advance native Core backfill", context, extras
            else:
                return None, context, extras
        evidence = guide.read_json(retained)
        context["backfill_id"] = evidence["job_id"]
        phase = completed_status(args, config, account, member)
        if phase:
            return phase, context, extras
    print("Core activation is verified for the reviewed installations.")
    if fleet:
        print("Fleet registrations are verified. Polling and enrollment have separate state.")
    extras.append("save a local operator connection")
    if reused and organization:
        return None, {}, extras
    part = "fleet" if fleet and not reused else "core"
    if not guide.companion(args.plan, part, "connection.json").exists():
        return f"export {part.title()} connection", {}, extras
    if fleet and not reused and not getattr(args, "skip_enrollment_handoff", False):
        intent = guide.companion(args.plan, "fleet", "enrollment-intent.json")
        if not intent.exists():
            return "export enrollment intent", {}, extras
        return None, {"fleet_handoff": fleet_handoff(args, config)}, extras
    return None, {}, extras


def infrastructure_step(args, config, step):
    if step == "prepare AWS Trust and delegation":
        return guided_organization.prepare(args, config)
    if step == "apply original AWS Trust and delegation":
        native, review = guided_organization.refs(args)
        display(guide.read_json(native))
        pin = existing_pin(review)
        confirm(review, pin, "Apply the exact reviewed AWS trusted access or delegation")
        return guided_organization.apply(step_args(args, review_sha256=pin), config)
    command, part = step.lower().split()
    if command == "prepare":
        if part == "fleet" or config["mode"] == "standalone":
            confirm(args.plan, args.plan_sha256, f"Prepare {part} artifacts and change set")
        return guide.prepare(step_args(args, part=part), config)
    review = guide.companion(args.plan, part, "review.json")
    if part == "core" and config["mode"] == "organization":
        display_organization_roles(config)
        display(guide.read_json(guide.companion(args.plan, part, "stackset.json")))
    pin = existing_pin(review)
    confirm(review, pin, f"Apply {part} infrastructure")
    return guide.apply(step_args(args, part=part, review_sha256=pin), config)


def members_step(args, config, step, context):
    account = context["account"]
    if step == "choose Core administrator profile":
        path = guide.companion(args.plan, "member", f"{account}.profile.json")
        print(f"Choose the profile with Core administrator access to AWS account {account}.")
        profile = selected_profile(sorted(boto3.Session().available_profiles))
        guide.own_session({**config["core"], "profile": profile, "account_id": account})
        guide.private_write(
            path, {"account_id": account, "plan_sha256": args.plan_sha256, "profile": profile}
        )
        return {"account": account, "administrator_profile": profile}
    member = context["member"]
    if step == "advance native Core backfill":
        confirm(
            args.plan,
            args.plan_sha256,
            f"Advance one bounded retained-source backfill batch for {account}",
            show_review=False,
        )
        return guided_members.backfill(step_args(args, **member, apply=True), config)
    activation = guide.companion(args.plan, "member", f"{account}.activation.json")
    if step == "prepare activation":
        return guide.activation_plan(
            step_args(
                args,
                **member,
                backfill_id=context["backfill_id"],
                reason=ask("Reason for reviewed Core runtime activation"),
                output=activation,
            ),
            config,
        )
    if step == "apply activation":
        from . import detection_activation

        digest = detection_activation.digest(guide.read_json(activation))
        confirm(
            activation,
            digest,
            "Activate the reviewed Core detection feed",
            digest=detection_activation.digest,
        )
        result = guide.activate(
            step_args(
                args,
                activation_review=activation,
                activation_sha256=digest,
                profile=member["profile"],
            ),
            config,
        )
        if result["applied"]:
            receipt = guide.companion(args.plan, "member", f"{account}.activation-receipt.json")
            guide.private_write(receipt, {**result, "activation_sha256": digest})
        return result
    registration = guide.companion(args.plan, "member", f"{account}.registration.json")
    if step == "prepare Core registration":
        return guided_registration.plan(step_args(args, **member, output=registration), config)
    pin = existing_pin(registration)
    approved = step == "register Core"
    if approved:
        confirm(registration, pin, "Register one Core with write and triage permissions off")
    action = guided_registration.apply if approved else guided_registration.status
    return action(
        step_args(args, registration_review=registration, registration_sha256=pin), config
    )


def installation_step(args, config, step, context):
    if step == "status":
        return guide.status(step_args(args, output=None), config)
    if step in (
        "prepare Fleet",
        "apply Fleet",
        "prepare Core",
        "apply Core",
        "prepare AWS Trust and delegation",
        "apply original AWS Trust and delegation",
    ):
        return infrastructure_step(args, config, step)
    if step == "observe StackSet receipt":
        path = guide.companion(args.plan, "core", "stackset-receipt.json")
        return guide.stackset_receipt(step_args(args, output=path, require_complete=True), config)
    if step in ("export Fleet connection", "export Core connection"):
        part = "fleet" if step == "export Fleet connection" else "core"
        path = guide.companion(args.plan, part, "connection.json")
        result = guide.connection(step_args(args, output=path), config)
        return (
            {**result, **fleet_handoff(args, config, export_intent=True)}
            if part == "fleet" and not getattr(args, "skip_enrollment_handoff", False)
            else result
        )
    if step == "export enrollment intent":
        return fleet_handoff(args, config, export_intent=True)
    return members_step(args, config, step, context)


def save_operator_connection(args, config, registry_path):
    from . import guided_adoption

    part = "fleet" if config["mode"] == "organization" else "core"
    name = ask(f"Local {part} connection name")
    print("Select an AWS profile with observer access to the verified installation.")
    profile = selected_profile(sorted(boto3.Session().available_profiles))
    return guided_adoption.adopt(
        step_args(
            args,
            part=part,
            name=name,
            operator_profile=profile,
            access="observer",
            target_account_id=None,
            profile=None,
            stackset_receipt=None,
            stackset_receipt_sha256=None,
        ),
        config,
        registry_path,
    )


def resume(args, config, *, registry_path=None):
    terminal()
    display(guide.read_json(args.plan, args.plan_sha256))
    fleet_files = None
    while True:
        step, context, extras = None, {}, []
        try:
            step, context, extras = workflow(args, config)
        except (FleetManagerError, BotoCoreError, ClientError, OSError, ValueError):
            print("Could not verify the next step. Confirm access and refresh progress.")
        if "fleet_handoff" in context and fleet_files is None:
            fleet_files = context["fleet_handoff"]
            display(fleet_files)
        options = ([step] if step else []) + (extras if registry_path else [])
        options += ["status", "refresh progress", "exit"]
        try:
            selected = choose("Choose the next verified installation step", options)
            if selected == "exit":
                break
            if selected == "save a local operator connection":
                display(save_operator_connection(args, config, registry_path))
            elif selected != "refresh progress":
                result = installation_step(args, config, selected, context)
                display(result)
                if "enrollment_intent" in result:
                    fleet_files = result
        except EOFError:
            break
        except FleetManagerError as error:
            print(f"Step incomplete. {error}")
        except (BotoCoreError, ClientError):
            print("AWS verification failed. Check the original plan before another write.")
        except (OSError, ValueError):
            print("Could not access the selected file. Keep the original reviewed files.")
    result = {"plan": str(args.plan), "plan_sha256": args.plan_sha256}
    if fleet_files:
        result.update({name: fleet_files[name] for name in ("connection", "enrollment_intent")})
    return result

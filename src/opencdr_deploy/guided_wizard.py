"""Terminal orchestration for the same review-driven commands used by assistants."""

import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import textwrap
from argparse import Namespace
from contextlib import contextmanager
from contextvars import ContextVar
from hashlib import sha256
from pathlib import Path

import boto3
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    SSOTokenLoadError,
    TokenRetrievalError,
    UnauthorizedSSOTokenError,
)
from botocore.session import get_session

from . import (
    __version__,
    artifacts,
    guided_members,
    guided_organization,
    guided_registration,
    guided_releases,
    stackset_deploy,
)
from . import guided_install as guide
from .enrollment_discovery import discover_enrollment_candidates
from .fleet_api import FleetManagerError
from .stackset_deploy import CONFIG

_draft = ContextVar("install_draft", default=None)
_section = ContextVar("install_section", default="setup")
_history = ContextVar("install_history", default=None)
_read_consents = ContextVar("install_read_consents", default=None)
FLEET_STAGE_PROMPT = "Stage name for the Fleet Manager installation (one word)"
CORE_STAGE_PROMPT = "Stage name for the OpenCDR Core installation (one word)"


class Back(Exception):
    """Return to an earlier prompt without approving an operation."""


@contextmanager
def recording(draft):
    history = []
    token = _draft.set(draft)
    history_token = _history.set(history)
    consent_token = _read_consents.set(set())
    try:
        yield history
    finally:
        _read_consents.reset(consent_token)
        _history.reset(history_token)
        _draft.reset(token)


@contextmanager
def section(name):
    token = _section.set(f"{_section.get()}/{name}")
    try:
        yield
    finally:
        _section.reset(token)


def draft_key(key):
    # Scope the same prompt to different deployment targets.
    return sha256(f"{_section.get()}/{key}".encode()).hexdigest()


def _checkpoint(key):
    history = _history.get()
    if history is not None and key not in history:
        history.append(key)


def saved(key, read, valid=None, *, error="Choose a valid value"):
    key = draft_key(key)
    draft = _draft.get()
    if draft is not None and key in draft.answers:
        value = draft.answers[key]
        if valid is None or valid(value):
            _checkpoint(key)
            return value
        draft.forget(key)
    while True:
        value = read()
        if valid is None or valid(value):
            if draft is not None:
                draft.remember(key, value)
            _checkpoint(key)
            return value
        print(error)


def save_answer(key, value):
    if (draft := _draft.get()) is not None:
        draft.remember(draft_key(key), value)


def saved_answer(key):
    draft = _draft.get()
    return draft.answers.get(draft_key(key)) if draft is not None else None


def forget_answer(key):
    if (draft := _draft.get()) is not None:
        key = draft_key(key)
        draft.forget(key)
        history = _history.get()
        if history is not None and key in history:
            history.remove(key)


def _save_choice(key, value):
    save_answer(key, value)
    _checkpoint(draft_key(key))


def setting(label, default=None, *, valid=None, error="Choose a valid value"):
    return saved(label, lambda: ask(label, default), valid, error=error)


def terminal():
    guide.require(
        sys.stdin.isatty() and sys.stdout.isatty(),
        "Use ocdr install plan --config FILE --output PLAN for noninteractive operation",
    )


def ask(label, default=None):
    suffix = f" [{default}]" if default else ""
    answer = input(f"{label}{suffix}: ").strip()
    if answer.casefold() == "/back":
        raise Back
    if answer.casefold() == "/exit":
        raise EOFError
    return answer or (default or "")


def ask_yes_no(label, default="no"):
    while True:
        answer = ask(label, default).casefold()
        if answer in {"yes", "no"}:
            return answer
        print("Type yes or no, or enter /back to go back.")


def _style(text, code):
    if sys.stdout.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb":
        return f"\033[{code}m{text}\033[0m"
    return text


def heading(title):
    print(f"\n{_style('==>', '1;34')} {_style(title, '1')}")


def print_wrapped(text, *, indent="  ", continuation=None, color=None):
    columns = shutil.get_terminal_size(fallback=(80, 24)).columns
    wrapped = textwrap.fill(
        text,
        width=max(20, columns),
        initial_indent=indent,
        subsequent_indent=indent if continuation is None else continuation,
        break_long_words=False,
        break_on_hyphens=False,
    )
    print(_style(wrapped, color) if color else wrapped)


def print_choices(labels):
    digits = len(str(len(labels)))
    for index, label in enumerate(labels, 1):
        prefix = f"  {index:>{digits}}. "
        print_wrapped(label, indent=prefix, continuation=" " * len(prefix))


def choose(label, values):
    keys = list(values)
    titles = list(values.values()) if isinstance(values, dict) else keys
    labels = dict(zip(titles, keys, strict=True))
    print_choices(titles)
    while True:
        value = ask(label)
        if value in values:
            return value
        if value in labels:
            return labels[value]
        if (
            value.isascii()
            and value.isdecimal()
            and len(value) <= len(str(len(keys)))
            and 1 <= int(value) <= len(keys)
        ):
            return keys[int(value) - 1]
        folded = value.casefold()
        matches = {
            key
            for key, title in zip(keys, titles, strict=True)
            if folded in {key.casefold(), title.casefold()}
        }
        if len(matches) == 1:
            return matches.pop()
        print("Enter a listed number or the full option name, or /back to go back.")


def setting_choice(label, values):
    return saved(label, lambda: choose(label, values), lambda value: value in values)


def setup_path(value):
    try:
        return Path(value).expanduser().absolute()
    except RuntimeError:
        raise FleetManagerError(
            "Could not expand that home directory. Enter an absolute path."
        ) from None


def display(value):
    print(json.dumps(value, indent=2))


def selected_profile(profiles):
    heading("AWS profile")
    print_choices(profiles)
    while True:
        selection = ask("Enter a profile name or number")
        if (
            selection.isascii()
            and selection.isdecimal()
            and len(selection) <= len(str(len(profiles)))
            and 1 <= int(selection) <= len(profiles)
        ):
            return profiles[int(selection) - 1]
        if guide.matches(guide.PROFILE, selection):
            return selection
        print("Enter a valid AWS profile name.")


def _verify_release(part, directory, pin):
    directory = str(setup_path(directory).resolve())
    try:
        manifest, _ = artifacts.load_release(directory, pin)
    except (AttributeError, KeyError, TypeError):
        raise FleetManagerError(
            "The release manifest or template has an unsupported structure"
        ) from None
    guide.require(
        manifest["product"] == guide.PRODUCTS[part],
        "Release product does not match the selected component",
    )
    return directory, pin, manifest["version"]


def _local_release(part, target, component):
    from . import local_release

    while True:
        try:
            repository = ask(f"{component} repository directory", saved_answer("repository"))
        except Back:
            forget_answer("repository")
            raise
        source = local_release.inspect_repository(part, repository)
        _save_choice("repository", source["repository"])
        print(f"Build {component} from Git commit {source['commit']} in {source['repository']}.")
        if source["dirty"]:
            print("The build includes the reviewed working-tree changes.")
        if additions := source.get("untracked_source"):
            print("Additional source files in this build")
            for name in additions:
                print(f"  {name}")
        print("Packaging runs the repository build tools and may read the verified AWS account.")
        try:
            approved = ask_yes_no("Build this local source? Type yes")
        except Back:
            print(f"Back to the {component} repository directory.")
            continue
        guide.require(approved == "yes", "Local source build was declined")
        break
    return local_release.build_local_release(
        part,
        source["repository"],
        profile=target["profile"],
        account_id=target["account_id"],
        region=target["region"],
        stage=target["stage"],
        expected_snapshot_sha256=source["snapshot_sha256"],
    )


def _artifact_release(part, component):
    try:
        directory = ask(f"{component} release directory", saved_answer("artifact-directory"))
    except Back:
        forget_answer("artifact-directory")
        forget_answer("artifact-pin")
        raise
    guide.require(bool(directory), f"Enter the folder containing {component} release.json")
    manifest = setup_path(directory) / "release.json"
    guide.require(manifest.is_file(), f"No release.json found at {manifest}")
    _save_choice("artifact-directory", str(manifest.parent))
    print(f"Use the approved checksum for {manifest}.")
    while True:
        try:
            pin = ask(
                f"Approved SHA-256 for {component} release.json", saved_answer("artifact-pin")
            )
        except Back:
            forget_answer("artifact-pin")
            raise
        if guide.matches(guide.SHA, pin):
            break
        print("Enter the 64-character SHA-256 of release.json, or /back to go back.")
    result = _verify_release(part, manifest.parent, pin)
    _save_choice("artifact-pin", pin)
    return result


def _release_inputs():
    source = saved_answer("release-source")
    keys = ["release-source"]
    if source == "Build from a local source repository":
        keys.append("repository")
    elif source == "Use a reviewed release directory":
        keys.extend(["artifact-directory", "artifact-pin"])
    return keys


def _release_context(part, target):
    inputs = [saved_answer(key) for key in _release_inputs()]
    return sha256(json.dumps([part, target, inputs], sort_keys=True).encode()).hexdigest()


def release(part, target=None):
    from . import official_releases

    component = "Core" if part == "core" else "Fleet Manager"
    cached_path, cached_pin = saved_answer("release-path"), saved_answer("release-pin")
    context = saved_answer("release-context")
    if cached_path and cached_pin and context in {None, _release_context(part, target)}:
        try:
            directory, pin, version = _verify_release(part, cached_path, cached_pin)
        except (FleetManagerError, OSError, ValueError):
            print(f"The saved {component} artifact could not be verified. Select its source again.")
        else:
            if context is None:
                # Older drafts stored the verified portable release without its setup inputs.
                if saved_answer("release-source") == "Use a reviewed release directory":
                    save_answer("artifact-pin", pin)
                save_answer("release-context", _release_context(part, target))
            for key in _release_inputs():
                if saved_answer(key) is not None:
                    _checkpoint(draft_key(key))
            print(f"Using verified {component} {version} from {directory}.")
            return directory, pin

    product = guide.PRODUCTS[part]
    try:
        approved = guided_releases.reviewed_release(part, product)
    except (FleetManagerError, OSError, ValueError):
        approved = None
        print(f"The approved {component} catalogue is unavailable or could not be verified.")
    try:
        entry = official_releases.catalogue().get(part)
    except FleetManagerError:
        entry = None
        print(f"The pinned official {component} catalogue could not be verified.")

    heading(f"{component} release source")
    options = {}
    if target is not None:
        options["Build from a local source repository"] = lambda: _local_release(
            part, target, component
        )
    if approved:
        options[f"Use approved {component} {approved[2]} from the signed catalogue"] = lambda: (
            approved
        )
    if entry:
        options[f"Download the pinned official {component} release"] = lambda: (
            official_releases.fetch_component(part, entry)
        )
    options["Use a reviewed release directory"] = lambda: _artifact_release(part, component)

    def select():
        choice = choose(f"{component} release source", [*options, "Back", "Save and exit"])
        if choice == "Save and exit":
            raise EOFError
        if choice == "Back":
            raise Back
        return choice

    source = None
    while True:
        source = source or saved("release-source", select, lambda value: value in options)
        try:
            directory, pin, version = options[source]()
        except (FleetManagerError, BotoCoreError, ClientError, OSError, ValueError) as problem:
            print(_setup_error(problem))
            action = choose(
                "Release source", ["Retry", "Change release source", "Back", "Save and exit"]
            )
            if action == "Save and exit":
                raise EOFError from None
            if action == "Back":
                raise Back from None
            if action == "Change release source":
                for key in _release_inputs()[1:]:
                    forget_answer(key)
                forget_answer("release-source")
                source = None
            continue
        save_answer("release-path", directory)
        save_answer("release-pin", pin)
        save_answer("release-context", _release_context(part, target))
        print(f"Verified {component} {version} from {directory}.")
        return directory, pin


def _setup_error(error):
    if isinstance(error, ClientError):
        code = error.response.get("Error", {}).get("Code", "request failed")
        return f"AWS could not complete this check ({code})."
    if isinstance(error, BotoCoreError):
        return "Could not complete the AWS check. Verify access for the selected profile."
    return str(error)


def _sso_source_profile(profile):
    try:
        profiles = get_session().full_config.get("profiles", {})
    except BotoCoreError:
        return None

    selected = profile
    seen = set()
    while guide.matches(guide.PROFILE, profile) and profile not in seen:
        seen.add(profile)
        config = profiles.get(profile, {})
        if config.get("web_identity_token_file") or config.get("credential_source"):
            break
        # Botocore skips a nested assume-role hop if that source also defines static keys.
        static_source = profile != selected and all(
            key in config for key in ("aws_access_key_id", "aws_secret_access_key")
        )
        if config.get("role_arn") and config.get("source_profile") and not static_source:
            profile = config["source_profile"]
            continue
        if config.get("sso_session") or config.get("sso_start_url"):
            return profile
        break
    return None


def _refresh_sso(profile, error):
    if isinstance(error, ClientError):
        expired = error.response.get("Error", {}).get("Code") in {
            "ExpiredToken",
            "ExpiredTokenException",
        }
    else:
        expired = isinstance(error, (SSOTokenLoadError, UnauthorizedSSOTokenError)) or (
            isinstance(error, TokenRetrievalError) and error.kwargs.get("provider") == "sso"
        )
    if not expired or not (source := _sso_source_profile(profile)):
        return False

    heading("AWS sign-in required")
    print_wrapped(f"The AWS SSO session for profile {source} is missing or expired.")
    arguments = ["sso", "login", "--profile", source]
    aws = shutil.which("aws")
    if not aws:
        print_wrapped(
            "AWS CLI v2 is needed to start sign-in. When it's available, sign in with "
            f"{shlex.join(['aws', *arguments])}, then retry this check."
        )
        return False
    print_wrapped(
        f"The AWS CLI opens the sign-in flow. After you complete it, "
        f"OpenCDR checks profile {profile} again in this terminal."
    )
    if ask_yes_no(f"Open AWS sign-in for profile {source} now? Type yes") != "yes":
        return False
    try:
        result = subprocess.run([aws, *arguments], check=False)
    except OSError:
        print_wrapped("Could not start the AWS CLI. Check that AWS CLI v2 is available.")
        return False
    if result.returncode != 0:
        print_wrapped("AWS sign-in did not complete. You can retry or save and exit.")
        return False
    return True


def identity_input(profile, *, required=False, expected=None):
    consents = _read_consents.get()
    binding = (profile, expected)
    if consents is None or binding not in consents:
        heading("AWS permission check")
        print("OpenCDR checks AWS identity, Regions, and installation access with read-only calls.")
        if ask_yes_no(f"Allow AWS checks using profile {profile}? Type yes") != "yes":
            guide.require(not required, "The selected profile needs AWS identity verification")
            return None, None
    while True:
        try:
            session = boto3.Session(profile_name=profile)
            account = session.client("sts", config=CONFIG).get_caller_identity().get("Account")
            guide.require(
                guide.matches(r"\d{12}", account), "AWS did not identify the selected account"
            )
        except (BotoCoreError, ClientError, FleetManagerError) as error:
            if _refresh_sso(profile, error):
                continue
            if not required:
                print("AWS identity is unavailable. Verify access or enter the exact account.")
                return None, None
            print(f"AWS could not verify {profile}. Check access before retrying this profile.")
        else:
            if expected is None or account == expected:
                key = f"verified-account/{profile}"
                previous = saved_answer(key)
                guide.require(
                    previous in {None, account},
                    "This AWS profile now points to a different account. "
                    "Restore the original profile or start over with the new account.",
                )
                save_answer(key, account)
                if consents is not None:
                    consents.add(binding)
                print(f"AWS verified account {account} for {profile}.")
                return session, account
            print(
                f"Profile {profile} resolved to account {account}. Fleet is scoped to {expected}."
            )
        guide.require(
            ask_yes_no(f"Retry AWS identity verification with {profile}? Type yes") == "yes",
            "The selected AWS profile could not be verified",
        )


def artifact_bucket_choice(account, region):
    return f"artifact-bucket-choice/{account}/{region}"


def _artifact_bucket_input(profile, session, account, region, *, stackset):
    from . import guided_bucket_setup

    label = (
        f"Existing, approved Core artifact bucket owned by AWS account {account}"
        if stackset
        else "Existing, approved artifact bucket for this account"
    )
    key = sha256(f"artifact-bucket/{account}/{region}".encode()).hexdigest()
    draft = _draft.get()

    def valid(name):
        return guide.matches(guide.BUCKET, name)

    def pending():
        return draft is not None and key in draft.answers

    def verified_default():
        bucket = guided_releases.verified_default_artifact_bucket(
            session, account, region, stackset=stackset
        )
        if bucket:
            print_wrapped(
                f"Verified artifact bucket {bucket} in account {account}, Region {region}.",
                color="32",
            )
        return bucket

    def read():
        bucket = None if pending() else verified_default()
        prompt = label
        if not bucket:
            heading("S3 bucket for deployment packages")
            print_wrapped(
                "Use an approved bucket in this account and Region, or set up the default bucket "
                "here. Fleet and Core use it to upload the Lambda package."
            )
            if pending():
                print_wrapped("A bucket operation is saved. Press Enter to check its progress.")
            else:
                print_wrapped("Press Enter to review setting up the default bucket.")
            print_wrapped("Type an existing bucket name, or enter /exit to save and leave.")
            prompt = f"AWS account {account} artifact bucket (Enter for guided setup)"
        while True:
            answer = ask(prompt, bucket)
            if valid(answer):
                return answer
            if answer:
                print_wrapped("Enter the approved S3 bucket name.", color="33")
                continue
            if not pending() and (bucket := verified_default()):
                return bucket
            try:
                bucket = guided_bucket_setup.run(
                    profile, account, region, stackset=stackset, draft=draft, key=key
                )
            except Back:
                print_wrapped("Back to the artifact bucket choice. Bucket progress is saved.")
                continue
            except (BotoCoreError, ClientError, FleetManagerError) as error:
                print_wrapped(_setup_error(error), color="33")
                print_wrapped("Press Enter to check again, type an existing bucket name, or /exit.")
                continue
            if bucket:
                if draft is not None:
                    draft.forget(key)
                return bucket

    return saved(artifact_bucket_choice(account, region), read, valid)


def deployment_stage(part, *, key=None, stackset=False):
    fleet = part == "fleet"
    label = FLEET_STAGE_PROMPT if fleet else CORE_STAGE_PROMPT
    key = key or (FLEET_STAGE_PROMPT if fleet else "Stage")
    if saved_answer(key) is None:
        heading("Fleet Manager stage" if fleet else "OpenCDR Core stage")
        if fleet:
            print("Fleet Manager uses the AWS stack name opencdr-fleet-manager-{stage}.")
        elif stackset:
            print_wrapped(
                "The stage identifies this Core deployment in AWS resource names. "
                "You'll name the CloudFormation StackSet separately."
            )
        else:
            print_wrapped(
                "Core uses the AWS stack name opencdr-{stage}. "
                "The installer adds Region-specific suffixes when needed."
            )
        print_wrapped("Enter a lowercase name such as prod, staging, or dev.")
    return saved(
        key,
        lambda: ask(label),
        lambda value: guide.matches(guide.STAGE, value),
        error="Start with a lowercase letter. Use up to 18 letters, numbers or hyphens.",
    )


def deployment_target(part, profile, session, account, *, stackset=False, region=None, stage=None):
    preflight_selected = region is not None
    default_region = session.region_name if session else None
    region_label = (
        "StackSet administration and Core deployment Region" if stackset else "Deployment Region"
    )
    region = region or setting(
        region_label, default_region, valid=lambda value: guide.matches(guide.REGION, value)
    )
    stage = stage or deployment_stage(part, stackset=stackset)
    account = account or setting(
        "Expected 12-digit AWS account ID", valid=lambda value: guide.matches(r"\d{12}", value)
    )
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
    return {
        "profile": profile,
        "account_id": account,
        "region": region,
        "stage": stage,
        "artifact_bucket": _artifact_bucket_input(
            profile, session, account, region, stackset=stackset
        ),
    }


def additional_roles(label, product):
    if saved_answer(label) is None:
        heading(f"Additional IAM roles for {product} (optional)")
        print_wrapped(
            f"Use this if an existing AWS IAM role needs to call the {product} management API. "
            "This adds the role to the API's allowed callers. The role still needs its own "
            "permissions for the actions it will perform."
        )
        print_wrapped(
            "Enter full IAM role ARNs separated by spaces, such as "
            "arn:aws:iam::123456789012:role/SecurityAutomation. Press Enter to skip. "
            "You can add roles later with a reviewed update to the AWS deployment."
        )
    return setting(
        label,
        valid=lambda value: all(guide.matches(guide.ROLE, item) for item in value.split()),
        error="Enter full AWS IAM role ARNs separated by spaces, or press Enter to skip.",
    ).split()


def complete_deployment_target(part, target, *, reviewed_release=None, selected_principals=None):
    directory, pin = reviewed_release or release(part, guide.part_scope(target))
    if selected_principals is None:
        selected_principals = additional_roles(
            "Exact additional IAM role ARNs, separated by spaces (optional)",
            "Fleet Manager" if part == "fleet" else "Core",
        )
    return {
        **target,
        "release_directory": directory,
        "release_sha256": pin,
        "principal_arns": selected_principals,
    }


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
    target = deployment_target(
        part, profile, session, account, stackset=stackset, region=region, stage=stage
    )
    config = complete_deployment_target(
        part, target, reviewed_release=reviewed_release, selected_principals=selected_principals
    )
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


def _organization_identity(client):
    org = client.describe_organization().get("Organization", {})
    return org.get("Id"), org.get("ManagementAccountId") or org.get("MasterAccountId")


def _organization_scope(core, session, fleet):
    org_id, management = None, None
    try:
        if session:
            org_id, management = _organization_identity(
                session.client("organizations", config=CONFIG)
            )
    except (BotoCoreError, ClientError):
        pass
    if org_id:
        print_wrapped(f"AWS Organization {org_id} is visible to profile {core['profile']}.")
    else:
        print_wrapped(f"Profile {core['profile']} could not verify the AWS Organization.")

    candidate_org, candidate_management = None, None
    if (not org_id or not management) and fleet and fleet["profile"] != core["profile"]:
        try:
            proposed = _organization_identity(
                guide.own_session(fleet).client("organizations", config=CONFIG)
            )
            if org_id in {None, proposed[0]} and management in {None, proposed[1]}:
                candidate_org, candidate_management = proposed
        except (BotoCoreError, ClientError, FleetManagerError):
            pass
        if candidate_org:
            print_wrapped(
                f"AWS profile {fleet['profile']} found Organization {candidate_org}. "
                "Review the suggested Organization and management account for Core."
            )
    org_id = org_id or setting(
        "Expected AWS Organization ID",
        candidate_org,
        valid=lambda value: guide.matches(r"o-[a-z0-9]{10,32}", value),
    )
    management = management or setting(
        "Expected Organizations management account ID",
        candidate_management if candidate_org == org_id else None,
        valid=lambda value: guide.matches(stackset_deploy.ACCOUNT, value),
    )
    return org_id, management


def _organization_inventory(core, session, admin, fleet, org_id, management):
    targets = []
    if profile := admin.get("management_profile"):
        targets.append(
            {
                **core,
                "profile": profile,
                "account_id": management,
                "region": (session.region_name if session else None) or core["region"],
            }
        )
    if session is not None:
        targets.append(core)
    if fleet is not None:
        targets.append(fleet)

    checked = set()
    best = (None, None, {}, False)
    for target in targets:
        identity = (target["profile"], target["account_id"])
        if identity in checked:
            continue
        checked.add(identity)
        try:
            reader = session if target is core else guide.own_session(target)
            client = reader.client("organizations", config=CONFIG)
            if _organization_identity(client) != (org_id, management):
                continue
        except (BotoCoreError, ClientError, FleetManagerError):
            continue
        try:
            units, complete = org_units(client)
        except (BotoCoreError, ClientError, FleetManagerError):
            units, complete = {}, False
        if complete:
            return target, reader, units, True
        if best[0] is None or len(units) > len(best[2]):
            best = target, reader, units, False
    return best


def _select_org_targets(key, prompt, options, pattern, *, complete=False, excluded=()):
    by_number = {str(index): ident for index, ident in enumerate(options, 1)}
    default = next(iter(options)) if complete and len(options) == 1 else None

    def valid(value):
        values = value.split()
        return (
            1 <= len(values) <= stackset_deploy.MAX_ACCOUNTS
            and len(set(values)) == len(values)
            and all(ident not in excluded and guide.matches(pattern, ident) for ident in values)
        )

    if not valid(saved_answer(key) or ""):
        if options:
            print_choices(
                [f"{name} ({ident})" if name else ident for ident, name in options.items()]
            )
            print_wrapped("Enter the listed numbers or IDs, separated by spaces.")
        else:
            print_wrapped("Enter one or more IDs separated by spaces.")
        if default:
            print_wrapped("Press Enter to use the single discovered choice.")

    def read():
        value = ask(prompt, default)
        return " ".join(by_number.get(item, item) for item in value.replace(",", " ").split())

    return saved(
        key,
        read,
        valid,
        error=f"Choose 1 to {stackset_deploy.MAX_ACCOUNTS} distinct, eligible IDs.",
    ).split()


def org_input(core, session, mode, profiles, *, fleet=None):
    heading("AWS Organization")
    org_id, management = _organization_scope(core, session, fleet)
    call_as = "self" if core["account_id"] == management else "delegated-admin"
    aws_mode = "SELF" if call_as == "self" else "DELEGATED_ADMIN"
    heading("StackSet administrator")
    print_wrapped(
        f"Profile {core['profile']} (AWS account {core['account_id']}) will manage Core "
        f"deployments through CloudFormation StackSets as {aws_mode}."
    )
    admin = {}
    if call_as == "delegated-admin":
        print_wrapped(
            f"If this account still needs StackSet delegation, type yes to select a profile "
            f"for the Organization management account {management}. Press Enter to continue "
            "with existing delegation. The installer verifies access before deployment."
        )
        label = "Select an AWS management-account profile for delegation? Type yes"
        if saved(label, lambda: ask_yes_no(label), lambda value: value in {"yes", "no"}) == "yes":
            management_profile = saved(
                "organizations-management-profile",
                lambda: selected_profile([name for name in profiles if name != core["profile"]]),
                lambda name: name != core["profile"],
            )
            guide.require(
                management_profile != core["profile"],
                "Select a separate management-account profile for the delegated setup",
            )
            admin["management_profile"] = management_profile
    heading("AWS organizational units (OUs)")
    print_wrapped(
        "An OU is a group of AWS accounts. CloudFormation uses the OUs and the individual "
        "accounts you select to scope this Core StackSet deployment. Choose the OUs that "
        "directly contain the accounts you want to monitor."
    )
    reader, org_session, units, complete = _organization_inventory(
        core, session, admin, fleet, org_id, management
    )
    if units:
        print_wrapped(f"Discovered OUs using AWS profile {reader['profile']}.")
        if not complete:
            print_wrapped("AWS returned only part of the OU hierarchy.")
    else:
        print_wrapped(
            "No OUs were listed by the selected profiles. Discovery needs AWS Organizations "
            "read access from the management account or a delegated administrator account, "
            "including organizations:ListRoots and organizations:ListOrganizationalUnitsForParent."
        )
    print_wrapped(
        "For an unlisted OU, open AWS Organizations → AWS accounts, select the OU, and copy "
        "its ID, for example ou-abcd-12345678."
    )
    ous = _select_org_targets(
        "Exact approved AWS organizational unit IDs, separated by spaces",
        "OUs to include",
        dict(sorted(units.items(), key=lambda row: row[1])),
        stackset_deploy.OU,
        complete=complete,
    )
    discovery = None
    if reader is not None:
        discovery = discover_enrollment_candidates(
            profile=reader["profile"],
            reader_account_id=reader["account_id"],
            organization_id=org_id,
            management_account_id=management,
            organizational_unit_ids=ous,
            regions=[core["region"]],
            session=org_session,
        )
    heading("Future AWS accounts")
    print_wrapped("Choose how Fleet should handle accounts that join the selected scope later.")
    mode = mode or setting_choice("Future enrollment preference", list(guide.ENROLLMENT_MODES))
    print(f"Future enrollment requested: {mode}.")
    print(
        "This installation leaves AWS StackSet automatic deployment disabled. "
        "Later changes to that setting use a separate review."
    )
    heading("Core CloudFormation StackSet")
    print_wrapped(
        "Choose a name for the StackSet that deploys Core across the selected accounts and "
        "Regions. Press Enter to use the name based on your Core stage, or type another name."
    )
    stack_set_name = setting(
        "Name for the new Core StackSet",
        f"opencdr-{core['stage']}",
        valid=lambda value: guide.matches(stackset_deploy.STACK_NAME, value),
        error="Start the StackSet name with a letter. Use letters, numbers or hyphens.",
    )
    heading("AWS accounts to deploy Core to")
    candidates = {}
    if discovery is not None:
        candidates = {
            row["account_id"]: f"Account in {units.get(row['parent_ou_id'], row['parent_ou_id'])}"
            for row in discovery["accounts"]
            if row["eligibility"] == "candidate"
            and row["parent_ou_id"] in ous
            and row["account_id"] != management
        }
        print_wrapped(f"Account inventory from {reader['profile']}: {discovery['state']}.")
    print_wrapped(
        "Choose the accounts to deploy to within the selected OUs. For an unlisted account, "
        "copy its 12-digit ID from AWS Organizations → AWS accounts."
    )
    accounts = _select_org_targets(
        "Exact approved member account IDs separated by spaces",
        "AWS accounts to include",
        candidates,
        stackset_deploy.ACCOUNT,
        complete=discovery is not None and discovery["state"] == "complete",
        excluded={management},
    )
    return {
        "organization_id": org_id,
        "management_account_id": management,
        "call_as": call_as,
        "stack_set_name": stack_set_name,
        "organizational_unit_ids": ous,
        "target_account_ids": accounts,
        "enrollment_mode": mode,
        **admin,
    }, reader


def bootstrap_input(product="Fleet"):
    label = f"Private {product} bootstrap JSON downloaded from Control Plane (optional)"
    source = saved_answer(label)
    if source is None:
        name = "Fleet Manager" if product == "Fleet" else "Core"
        heading(f"Connect {name} to the hosted Control Plane (optional)")
        print_wrapped(
            "In the workspace you want to connect, download its "
            f"{product} bootstrap JSON. Enter the local path to that file. "
            "The installer uses it to configure workspace-specific IAM access."
        )
        print_wrapped(
            f"Press Enter to install {name} without the hosted workspace connection. "
            "Connecting later requires a separately reviewed IAM change to the deployed stack. "
            "This wizard configures the connection during a new installation."
        )
    while True:
        if source is None:
            source = ask(f"Path to the {product} bootstrap JSON (optional)")
        if not source:
            _save_choice(label, "")
            return {}
        try:
            path = setup_path(source)
            result = _read_bootstrap(path)
        except Back:
            forget_answer(label)
            source = None
        except (FleetManagerError, OSError, ValueError) as error:
            if _draft.get() is None:
                raise
            print(_setup_error(error))
            forget_answer(label)
            source = None
        else:
            _save_choice(label, str(path))
            return result


def _read_bootstrap(path):
    original = path.lstat()
    guide.require(
        stat.S_ISREG(original.st_mode) and original.st_uid == os.geteuid(),
        "Save the bootstrap JSON as a regular file you own in a private folder",
    )
    if (
        original.st_mode & 0o077
        and ask_yes_no(
            "Restrict the bootstrap file to its owner (chmod 600)? Type yes",
        )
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


def start(registry_path, requested_enrollment_mode=None, *, phase=None):
    from . import fleet_wizard, regional_wizard

    terminal()
    if phase is None:
        heading(f"OpenCDR installation (ocdr {__version__})")
        print_wrapped(
            "Fleet Manager manages Core agents. OpenCDR Core runs detections in your AWS accounts."
        )
        try:
            phase = choose(
                "Choose an installation",
                {
                    "fleet": "Fleet Manager installation",
                    "core": "OpenCDR Core installation",
                    "exit": "Exit",
                },
            )
        except (Back, EOFError, KeyboardInterrupt):
            phase = "exit"
    if phase == "exit":
        return {"setup": "exited"}
    guide.require(phase in {"fleet", "core"}, "Choose Fleet Manager or Core installation.")
    if phase == "core":
        return regional_wizard.start(registry_path, requested_enrollment_mode, core_only=True)
    result = fleet_wizard.start(registry_path)
    return offer_core(registry_path, result, requested_enrollment_mode)


def offer_core(registry_path, result, requested_enrollment_mode=None):
    from . import regional_wizard

    if result.get("deployment_verified"):
        print_wrapped("You can continue in this terminal or run ocdr install core later.")
        try:
            step = choose("What next?", ["Continue to Core installation", "Finish for now"])
        except (Back, EOFError, KeyboardInterrupt):
            return result
        if step == "Continue to Core installation":
            plan = {key: result[key] for key in ("plan", "plan_sha256")}
            return {
                "fleet": result,
                "core": regional_wizard.start(
                    registry_path, requested_enrollment_mode, core_only=True, fleet_plan=plan
                ),
            }
    return result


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
        ask_yes_no("Confirm this exact action? Type yes") == "yes",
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


def _require_enrollment_plan(args, config):
    approved = guide.read_plan(args.plan, args.plan_sha256)
    guide.require(
        approved == config and config["mode"] == "organization",
        "Fleet handoff must use the original reviewed Organization installation",
    )


def _enrollment_handoff(args, config, export_intent):
    intent = guide.companion(args.plan, "fleet", "enrollment-intent.json")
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
        "enrollment_intent": str(intent),
        "requested_enrollment_mode": policy["mode"],
        "cloud_writes": False,
    }


def _existing_fleet_handoff(args, config, *, export_intent=False):
    _require_enrollment_plan(args, config)
    return {
        **_enrollment_handoff(args, config, export_intent),
        "next": (
            "In the connected Fleet's Enrollment policy, import this file to review "
            "the requested mode and scope."
        ),
    }


def fleet_handoff(args, config, *, export_intent=False):
    _require_enrollment_plan(args, config)
    connection = guide.companion(args.plan, "fleet", "connection.json")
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
    return {
        "connection": str(connection),
        **_enrollment_handoff(args, config, export_intent),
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
        if getattr(args, "skip_enrollment_handoff", False):
            return None, {}, extras
        intent = guide.companion(args.plan, "fleet", "enrollment-intent.json")
        if not intent.exists():
            return "export enrollment intent", {}, extras
        return None, {"fleet_handoff": _existing_fleet_handoff(args, config)}, extras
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
        if guide.is_reused_fleet(config):
            return _existing_fleet_handoff(args, config, export_intent=True)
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
        selected = None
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
        except Back:
            if selected is None:
                break
            print("Back to installation steps. Review the next action before continuing.")
        except FleetManagerError as error:
            print(f"Step incomplete. {error}")
        except (BotoCoreError, ClientError):
            print("AWS verification failed. Check the original plan before another write.")
        except (OSError, ValueError):
            print("Could not access the selected file. Keep the original reviewed files.")
    result = {"plan": str(args.plan), "plan_sha256": args.plan_sha256}
    if fleet_files:
        result.update(
            {
                name: fleet_files[name]
                for name in ("connection", "enrollment_intent")
                if name in fleet_files
            }
        )
    return result

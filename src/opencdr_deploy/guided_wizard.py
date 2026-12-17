"""Terminal orchestration for the same review-driven commands used by assistants."""

import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
from argparse import Namespace
from contextlib import contextmanager
from contextvars import ContextVar
from functools import partial
from hashlib import sha256
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from botocore.session import get_session

from . import (
    __version__,
    artifacts,
    guided_members,
    guided_organization,
    guided_registration,
    guided_releases,
    notification_support,
    regional_preflight,
    sso_access,
    stackset_deploy,
    terminal_ui,
)
from . import guided_install as guide
from .enrollment_discovery import discover_enrollment_candidates
from .fleet_api import FleetManagerError
from .stackset_deploy import CONFIG

_draft = ContextVar("install_draft", default=None)
_section = ContextVar("install_section", default="setup")
_history = ContextVar("install_history", default=None)
_profile_consents = ContextVar("install_profile_consents", default=None)
_storage_target = ContextVar("install_storage_target", default=None)
_storage_regions = ContextVar("install_storage_regions", default=None)
FLEET_STAGE_PROMPT = "Stage name for the Fleet Manager installation (one word)"
CORE_STAGE_PROMPT = "Stage name for the OpenCDR Core installation (one word)"
PACKAGES_ACTION = "Configure detection packages"


class Back(Exception):
    """Return to an earlier prompt without approving an operation."""


@contextmanager
def recording(draft):
    history = []
    token = _draft.set(draft)
    history_token = _history.set(history)
    consent_token = _profile_consents.set({})
    storage_token = _storage_target.set(None)
    try:
        yield history
    finally:
        _storage_target.reset(storage_token)
        _profile_consents.reset(consent_token)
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


class ApprovalDeclined(FleetManagerError):
    """The operator chose the safe action. No authority was granted."""


def _decision(question, action, cancel, *, details=False):
    """Keep cancel first in both modes. No answers are saved or reused."""
    titles = [cancel, "View details", action] if details else [cancel, action]
    rich = terminal_ui.interactive()
    while True:
        if rich:
            value = terminal_ui.menu(question, titles, decision=True)
            if value == "/back":
                raise Back
        else:
            print_choices(titles)
            terminal_ui.fresh_input()
            value = ask(question, "1").casefold()
        # Older line-oriented workflows may still enter the words explicitly.
        if value in {"", "1", "no"}:
            selected = 0
        elif value in {str(len(titles)), "yes"}:
            selected = len(titles) - 1
        elif details and value in {"2", "details"}:
            return "details"
        else:
            print_wrapped(f"Choose 1 to {len(titles)}. Press Enter to {cancel.lower()}.")
            continue
        print_wrapped(titles[selected], color="36")
        return "yes" if selected else "no"


def decide(question, action, *, cancel="Pause setup"):
    return _decision(question, action, cancel) == "yes"


def ask_yes_no(label, *, action=None, cancel="Cancel"):
    """Compatibility with wizard steps that store a yes/no value in a draft."""
    return _decision(label, action or label.rstrip("?"), cancel)


def _style(text, code):
    return terminal_ui.style(text, code)


def heading(title):
    separator = "─" if sys.stdout.encoding and "utf" in sys.stdout.encoding.lower() else "-"
    width = max(24, min(shutil.get_terminal_size().columns - 1, 72))
    print("\n" + _style(separator * width, "36"))
    print_wrapped(title, indent="==> ", continuation="    ", color="1")


def _menu_read(label, titles, *, multiple=False):
    value = terminal_ui.menu(label, titles, multiple=multiple)
    if value.casefold() == "/back":
        raise Back
    if value.casefold() == "/exit":
        raise EOFError
    return value


def print_wrapped(text, *, indent="  ", continuation=None, color=None):
    columns = shutil.get_terminal_size(fallback=(80, 24)).columns
    for line in terminal_ui.lines(
        text,
        max(20, columns - 1),
        indent=indent,
        continuation=indent if continuation is None else continuation,
        split_long=False,
    ):
        print(_style(line, color) if color else line)


def confirmation_instructions(phrase, *, details=None, cancel="cancel"):
    """Separate required input from explanations and optional review/cancel actions."""
    print_wrapped("To confirm, enter the full line below.", color="1")
    print_wrapped(phrase, indent="    ", color="1;36")
    if details:
        print_wrapped(details.capitalize(), indent="  details   ")
    print_wrapped(cancel.capitalize(), indent="  Enter     ")
    terminal_ui.fresh_input()


def print_choices(labels):
    digits = len(str(len(labels)))
    for index, label in enumerate(labels, 1):
        prefix = f"  {index:>{digits}}. "
        print_wrapped(label, indent=prefix, continuation=" " * len(prefix))


def choose(label, values, default=None):
    keys = list(values)
    titles = list(values.values()) if isinstance(values, dict) else keys
    labels = dict(zip(titles, keys, strict=True))
    rich = terminal_ui.interactive()
    if not rich:
        print_choices(titles)
    while True:
        if rich:
            value = _menu_read(label, titles)
        else:
            value = ask(label, default) if default else ask(label)
        if rich and value.isdecimal() and len(value) <= 6 and 1 <= int(value) <= len(keys):
            print_wrapped(terminal_ui.clean(titles[int(value) - 1]), color="36")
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


def profile_account_hints(profiles):
    """Read local target hints only. Verify each accepted match with AWS before use."""
    try:
        local = get_session().full_config.get("profiles", {})
    except (BotoCoreError, OSError, ValueError):
        return {}
    matches = {}
    for profile in profiles:
        if not guide.matches(guide.PROFILE, profile):
            continue
        row = local.get(profile, {})
        role = row.get("role_arn")
        if role:
            if not guide.matches(guide.ROLE, role):
                continue
            account = role.split(":")[4]
        else:
            account = row.get("sso_account_id")
        if guide.matches(stackset_deploy.ACCOUNT, account):
            matches[profile] = account
    return matches


def selected_profile(profiles, *, allow_skip=False):
    heading("AWS profile")
    rich = profiles and terminal_ui.interactive()
    labels = [*profiles, "Skip this account"] if allow_skip else profiles
    if not profiles:
        print_wrapped("No named AWS profiles found. Configure AWS access or type a profile name.")
    if not rich and labels:
        print_choices(labels)
    while True:
        label = "Enter a profile name or number"
        if allow_skip:
            label = "Choose a profile or skip this account" if rich else label + " (or skip)"
        selection = _menu_read(label, labels) if rich else ask(label)
        if (
            selection.isascii()
            and selection.isdecimal()
            and len(selection) <= len(str(len(labels)))
            and 1 <= int(selection) <= len(labels)
        ):
            index = int(selection) - 1
            if allow_skip and index == len(profiles):
                return "skip"
            return profiles[index]
        if allow_skip and selection.casefold() in {"skip", "skip this account"}:
            return "skip"
        if guide.matches(guide.PROFILE, selection):
            return selection
        print("Enter a valid AWS profile name.")


def _has_package_files(directory, *, packaged=False):
    """Discovery hint only. The package step verifies pinned contents and the live API."""
    import zipfile

    from .detection_packages import ASSET

    files = (ASSET, "src/handlers/detection_packages.py")
    try:
        if packaged:
            with zipfile.ZipFile(directory / "runtime.zip") as archive:
                names = archive.namelist()
                return all(
                    names.count(name) == 1 and archive.getinfo(name).file_size > 0 for name in files
                )
        for name in files:
            path = directory / name
            if any((directory / parent).is_symlink() for parent in Path(name).parents):
                return False
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or not info.st_size:
                return False
        return True
    except (OSError, ValueError, zipfile.BadZipFile):
        return False


def _verify_release(part, directory, pin, *, stackset=False, warn_packages=True):
    directory = str(setup_path(directory).resolve())
    try:
        manifest, template = artifacts.load_release(directory, pin)
    except (AttributeError, KeyError, TypeError):
        raise FleetManagerError(
            "The release manifest or template has an unsupported structure"
        ) from None
    guide.require(
        manifest["product"] == guide.PRODUCTS[part],
        "Release product does not match the selected component",
    )
    if part == "core":
        resources = template.get("Resources")
        feed = resources.get("DetectionFeedTable") if isinstance(resources, dict) else None
        guide.require(
            isinstance(feed, dict) and feed.get("Type") == "AWS::DynamoDB::Table",
            "This Core package lacks detection activation. Choose a compatible Core release.",
        )
        if stackset:
            stackset_deploy.require_core_retention(template)
        if warn_packages and any(
            isinstance(resource, dict)
            and resource.get("Type") == "AWS::Events::Rule"
            and isinstance(resource.get("Properties"), dict)
            and resource["Properties"].get("State")
            == "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"
            for resource in resources.values()
        ):
            print_wrapped(
                "This Core release can process matching read-only CloudTrail events. "
                "Higher event volume can increase AWS costs. Trail logging settings stay unchanged."
            )
        if warn_packages and not _has_package_files(Path(directory), packaged=True):
            print_wrapped(
                "Guided detection package setup may be unavailable. The embedded catalog "
                "or package handler was not found in this Core release. "
                "Choose a newer reviewed release for that step.",
                color="33",
            )
    if warn_packages:
        status, _ = notification_support.inspect_package(part, directory, manifest, template)
        if status == "missing":
            feature = "Standalone" if part == "core" else "Centralized"
            print_wrapped(
                f"{feature} notification setup is unavailable in this package.", color="33"
            )
    return directory, pin, manifest["version"]


def _supports_core(directory):
    # The public legacy checkout has the same product name but lacks these resources.
    import re

    path = directory / "serverless.yml"
    try:
        if path.is_symlink() or path.stat().st_size > 2_000_000:
            return False
        spec = path.read_bytes()
        return all(
            re.search(rb"(?m)^ +" + key + rb":[ \t]*(?:#.*)?$", spec)
            for key in (b"DetectionFeedTable", b"managementObserver")
        )
    except OSError:
        return False


def _nearby_repository(part):
    """Look only in known project locations. The operator must approve a build."""
    product = guide.PRODUCTS[part]
    names = [product, "opencdr-internal"] if part == "core" else [product]
    here = Path.cwd()
    roots = [here]
    if here.name in ("ocdr", "opencdr-deploy", *names):
        roots.insert(0, here.parent)
    checkout = Path(__file__).resolve().parents[2]
    if checkout.name in {"ocdr", "opencdr-deploy"} and (checkout / ".git").exists():
        roots.append(checkout.parent)
    fallback = None
    for root in dict.fromkeys(roots):
        for name in names:
            directory = root / name
            if (
                not directory.is_symlink()
                and directory.as_posix().isprintable()
                and (directory / ".git").exists()
                and (directory / "serverless.yml").is_file()
                and (directory / "pyproject.toml").is_file()
                and (part != "core" or _supports_core(directory))
            ):
                if part != "core" or _has_package_files(directory):
                    return str(directory)
                fallback = fallback or str(directory)
    return fallback


def _download_build(part, target, component):
    from . import component_source

    commit = component_source.source_pin(part)
    print_wrapped(f"{component} · github.com/opencdr-io/{guide.PRODUCTS[part]} · {commit}")
    print_wrapped(
        "The installer can fetch and verify this exact source revision, then build it "
        "using Git, Node.js, npm, Python 3.12+ and Serverless. The build runs code and "
        "can read the selected AWS account. Use /back for other sources."
    )
    if ask_yes_no("Download and build this release?", action="Download and build") != "yes":
        raise Back
    return component_source.build(part, target)


def _local_release(part, target, component, *, found=None):
    from . import local_release

    suggested = found is not None
    while True:
        try:
            suggestion = found or saved_answer("repository") or _nearby_repository(part)
            repository = found or ask(f"{component} repository directory", suggestion)
            found = None
        except Back:
            forget_answer("repository")
            raise
        guide.require(bool(repository), f"Enter the folder for {guide.PRODUCTS[part]}")
        if part == "core":
            guide.require(
                _supports_core(Path(repository).expanduser()),
                "This checkout lacks guided detection activation or IAM observer support. "
                "Choose a compatible Core checkout.",
            )
        source = local_release.inspect_repository(part, repository)
        _save_choice("repository", source["repository"])
        print(f"Build {component} from Git commit {source['commit']} in {source['repository']}.")
        if part == "core" and not _has_package_files(Path(source["repository"])):
            print_wrapped(
                "This checkout lacks the embedded detection catalog or package handler. "
                "Guided detection package setup may be unavailable. "
                "Use /back to choose another Core checkout.",
                color="33",
            )
        if source["dirty"]:
            print("The build includes the reviewed working-tree changes.")
        if additions := source.get("untracked_source"):
            print("Additional source files in this build")
            for name in additions:
                print(f"  {name}")
        print_wrapped(
            "Building runs code from this checkout and may read your selected AWS account. "
            "Continue only if you trust this source."
        )
        try:
            approved = ask_yes_no("Build this local source?")
        except Back:
            if suggested:
                raise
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
    # Core is checked again with the final StackSet context before selection.
    result = _verify_release(part, manifest.parent, pin, warn_packages=False)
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


def release(part, target=None, *, stackset=False):
    from . import catalogue_client, component_source, official_releases, release_choices

    component = "Core" if part == "core" else "Fleet Manager"
    verify = partial(_verify_release, stackset=True) if stackset else _verify_release
    cached_path, cached_pin = saved_answer("release-path"), saved_answer("release-pin")
    context = saved_answer("release-context")
    manual = False
    if cached_path and cached_pin and context in {None, _release_context(part, target)}:
        try:
            directory, pin, version = verify(part, cached_path, cached_pin)
        except (FleetManagerError, OSError, ValueError) as problem:
            manual = True
            print(f"The saved {component} artifact could not be verified. Select its source again.")
            if stackset and isinstance(problem, FleetManagerError):
                print_wrapped(str(problem), color="33")
        else:
            if context is None:
                # Older drafts stored the verified portable release without its setup inputs.
                if saved_answer("release-source") == "Use a reviewed release directory":
                    save_answer("artifact-pin", pin)
                save_answer("release-context", _release_context(part, target))
            if saved_answer("release-auto") != "yes":
                for key in _release_inputs():
                    if saved_answer(key) is not None:
                        _checkpoint(draft_key(key))
            print_wrapped(f"Verified saved {component} package · {version}", color="32")
            return directory, pin

    product = guide.PRODUCTS[part]
    admin_error = False
    try:
        approved = guided_releases.reviewed_release(part, product)
    except (FleetManagerError, OSError, ValueError, TypeError, AttributeError, KeyError):
        approved = None
        manual = admin_error = True
        print(f"The approved {component} catalogue is unavailable or could not be verified.")

    entry = None
    releases = {}
    cached = False
    signed_mode = False
    if not approved and not admin_error:
        try:
            root = guided_releases.home_directory()
            signed_mode = catalogue_client.configured(root)
            if signed_mode:
                print_wrapped(f"Checking signed {component} releases…")
                document, cached = catalogue_client.refresh(root, allow_cached=True)
                if cached:
                    print_wrapped(
                        "GitHub is unavailable. Using the last verified catalogue. "
                        "Newer releases may exist.",
                        color="33",
                    )
                for item in document["releases"][part]:
                    version = official_releases._version(part, item["url"])
                    releases[f"Official {component} v{version}"] = item
            else:
                entry = official_releases.catalogue().get(part)
        except FleetManagerError as error:
            manual = signed_mode = True
            print_wrapped(str(error), color="33")
            print_wrapped(
                "No official version selected. Run ocdr release sync --official "
                "to retry or choose a reviewed package."
            )

    options = {}
    tags = component_source.tagged_releases(part) if target is not None else {}
    for tag in tags:
        options[tag] = lambda tag=tag: release_choices.build(part, target, tag)
    remote = f"Download and build pinned {component} source"
    public_source = target is not None and component_source.source_pin(part)
    if public_source:
        options[remote] = lambda: _download_build(part, target, component)
    local = "Build from a local source repository"
    if target is not None:
        options[local] = lambda: _local_release(part, target, component)
    preferred = None
    official = f"Download the pinned official {component} release"
    if approved:
        preferred = f"Use approved {component} {approved[2]} from the signed catalogue"
        options[preferred] = lambda: approved
    if entry:
        preferred = preferred or official
        options[official] = lambda: official_releases.fetch_component(part, entry)
    for label, item in releases.items():
        options[label] = partial(official_releases.fetch_selected, document, part, item, root)
    options["Use a reviewed release directory"] = lambda: _artifact_release(part, component)

    detected = None

    def select():
        nonlocal detected
        heading(f"{component} package")
        if manual:
            print_wrapped("Choose a trusted package source to continue.")
        if signed_mode:
            choice = release_choices.pick_official(component, releases, options, cached)
        elif target is not None:
            choice, detected = release_choices.pick(part, component, options)
        else:
            choice = choose(f"{component} release source", [*options, "Back", "Save and exit"])
        if choice == "Save and exit":
            raise EOFError
        if choice == "Back":
            raise Back
        return choice

    previous = saved_answer("release-source")
    # An incomplete tag selection or an automatically suggested local checkout
    # never authorizes executing code after a pause. Verified artifacts resume above.
    if previous in tags or (previous == local and saved_answer("release-auto") == "yes"):
        forget_answer("release-source")
        forget_answer("release-auto")
        previous = None
    source = previous if previous in options and not manual else None
    automatic = saved_answer("release-auto") == "yes"
    if not previous and not manual and preferred:
        source = preferred
        automatic = True
    if source and automatic:
        save_answer("release-source", source)
        save_answer("release-auto", "yes")
    elif source:
        _checkpoint(draft_key("release-source"))
    while True:
        if source is None:
            source = select()
            forget_answer("release-auto")
            _save_choice("release-source", source)
        if source in releases or (entry and source == official):
            print_wrapped(f"Checking the official {component} package and downloading if needed…")
        try:
            if source == local and detected:
                directory, pin, version = _local_release(part, target, component, found=detected)
            else:
                directory, pin, version = options[source]()
            if part == "core" or source in tags:
                directory, pin, version = verify(part, directory, pin)
            if source in tags:
                guide.require(
                    version == source[1:], "The package version differs from the selected tag."
                )
        except Back:
            if source != remote and not (source == local and detected):
                raise
            if source == local:
                forget_answer("repository")
            forget_answer("release-auto")
            forget_answer("release-source")
            source = None
            continue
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
        print_wrapped(f"Verified {component} package · {version}", color="32")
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
    if not regional_preflight.sign_in_expired(error):
        return False
    if sso_access.is_managed(profile):
        try:
            name = sso_access.session_name(profile)
        except (FleetManagerError, BotoCoreError):
            return False
        return login_sso_session(name)
    if not (source := _sso_source_profile(profile)):
        return False
    return _login_sso("--profile", source, f"profile {profile}")


def login_sso_session(name):
    return _login_sso("--sso-session", name, "the selected accounts")


def _login_sso(flag, source, retry):
    label = f"profile {source}" if flag == "--profile" else f"session {source}"
    heading("AWS sign-in required")
    if flag == "--sso-session":
        print_wrapped(f"AWS SSO session {source} is missing or expired.")
    else:
        print_wrapped(f"The AWS SSO session for {label} is missing or expired.")
    arguments = ["sso", "login", flag, source]
    aws = shutil.which("aws")
    if not aws:
        print_wrapped(
            "AWS CLI v2 is needed to start sign-in. When it's available, sign in with "
            f"{shlex.join(['aws', *arguments])}, then retry this check."
        )
        return False
    print_wrapped(
        f"The AWS CLI opens the sign-in flow. After you complete it, "
        f"OpenCDR checks {retry} again in this terminal."
    )
    if ask_yes_no(f"Open AWS sign-in for {label} now?", action="Open AWS sign-in") != "yes":
        return False
    try:
        options = {}
        if flag == "--sso-session":
            options["env"] = {**os.environ, "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true"}
        result = subprocess.run([aws, *arguments], check=False, **options)
    except OSError:
        print_wrapped("Could not start the AWS CLI. Check that AWS CLI v2 is available.")
        return False
    if result.returncode != 0:
        print_wrapped("AWS sign-in did not complete. You can retry or save and exit.")
        return False
    return True


def deployment_storage_notice():
    print_wrapped(
        "For each deployment Region, OpenCDR reuses a verified S3 bucket "
        "or prepares a private, encrypted bucket in your deployment account."
    )
    print_wrapped("You review any storage changes first, including policy updates for StackSets.")
    print_wrapped(
        "New buckets are versioned and kept after uninstall. S3 storage and requests "
        "may incur charges. You review Fleet and Core deployments separately."
    )


def storage_setup_authorized(profile, account):
    """Eligibility only. The first storage write requires a separate scoped review."""
    return _draft.get() is not None and _storage_target.get() == (profile, account)


@contextmanager
def storage_regions(profile, account, regions):
    """Share a single review per change type in this exact regional planning pass."""
    token = _storage_regions.set((_draft.get(), profile, account, tuple(regions), set()))
    try:
        yield
    finally:
        _storage_regions.reset(token)


def review_storage(target, *, upgrade):
    profile, account = target.profile, target.account_id
    group = _storage_regions.get()
    regions = (target.region,)
    reviewed = set()
    if group is not None:
        draft, owner, expected, regions, reviewed = group
        guide.require(
            draft is _draft.get()
            and profile == owner
            and account == expected
            and target.region in regions,
            "Deployment storage has changed. Review the selected account and Regions again.",
        )
    guide.require(
        storage_setup_authorized(profile, account)
        and target.bucket == artifacts._artifact_bucket_name(account, target.region),
        "Review the original deployment account and storage again.",
    )
    if upgrade in reviewed:
        return
    heading("Review deployment storage")
    print_wrapped(f"AWS account {account} · profile {profile}")
    if upgrade:
        print_wrapped(
            "Update only verified legacy OpenCDR bucket policies that need "
            "write protection for StackSets."
        )
    else:
        print_wrapped(
            "OpenCDR will create missing private, encrypted buckets for deployment packages. "
            "Existing verified buckets will be reused."
        )
    for region in regions:
        print_wrapped(f"{region} · {artifacts._artifact_bucket_name(account, region)}")
    print_wrapped(
        "Storage and requests can incur charges. Buckets and saved versions remain after uninstall."
    )
    print_wrapped("You will review the application deployment separately.")
    if not decide(
        "Prepare deployment storage in the listed Regions?",
        "Update required bucket policies" if upgrade else "Prepare deployment storage",
    ):
        raise EOFError
    reviewed.add(upgrade)


def storage_receipt(draft):
    """Report only installer observations. Never suggest an automatic rollback."""
    records = []
    for key, state in sorted(draft.answers.items()):
        if not key.startswith("deployment-storage/"):
            continue
        parts = key.split("/")
        if len(parts) != 3:
            continue
        _, account, region = parts
        if guide.matches(r"\d{12}", account) and guide.matches(guide.REGION, region):
            label = "Access verified during setup" if state == "verified" else "Change unconfirmed"
            records.append(f"{label} · {artifacts._artifact_bucket_name(account, region)}")
    if records:
        heading("Deployment storage")
        for record in records:
            print_wrapped(record)
        print_wrapped(
            "Pausing does not remove AWS storage. Buckets and versions may still incur charges."
        )


def paused_setup(draft, command):
    print()
    if draft.plan:
        print_wrapped("Setup paused. Your installation plan is saved.")
        print_wrapped(draft.plan["plan"])
    elif draft.answers:
        print_wrapped("Setup paused. Your completed choices are saved.")
    else:
        print_wrapped("Setup paused before any choices were saved.")
    storage_receipt(draft)
    print_wrapped(f"To continue, run {command}.")


def remember_verified_profile(profile, account, *, deployment_storage):
    key = f"verified-account/{profile}"
    guide.require(
        saved_answer(key) in {None, account},
        "This AWS profile now points to a different account. "
        "Restore the original profile or start over with the new account.",
    )
    save_answer(key, account)
    if deployment_storage and _draft.get() is not None:
        _storage_target.set((profile, account))


def identity_input(
    profile, *, required=False, expected=None, scope="Fleet", deployment_storage=False
):
    consents = _profile_consents.get()
    binding = (profile, expected, deployment_storage)
    if deployment_storage:
        _storage_target.set(None)
    if consents is None or binding not in consents:
        if deployment_storage:
            heading("AWS access and deployment storage")
            print_wrapped("These read-only checks verify your identity, Regions and access.")
            deployment_storage_notice()
            prompt = f"Allow AWS checks using profile {profile}?"
        else:
            heading("AWS permission check")
            print_wrapped("OpenCDR checks AWS identity and access with read-only calls.")
            prompt = f"Allow AWS checks using profile {profile}?"
        if (
            ask_yes_no(
                prompt,
                action="Check AWS access",
                cancel="Cancel checks" if required else "Skip AWS checks",
            )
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
        except (BotoCoreError, ClientError, FleetManagerError) as error:
            if _refresh_sso(profile, error):
                continue
            print_wrapped(regional_preflight.identity_message(error, profile), color="33")
            if not required:
                print_wrapped("Enter the exact account to continue offline.")
                return None, None
        else:
            if expected is None or account == expected:
                if consents is not None:
                    guide.require(
                        consents.get(binding, account) == account,
                        "This profile changed accounts. Restart setup to verify the new account.",
                    )
                remember_verified_profile(profile, account, deployment_storage=deployment_storage)
                if consents is not None:
                    consents[binding] = account
                    consents[profile, expected, False] = account
                print(f"AWS verified account {account} for {profile}.")
                return session, account
            if scope == "Management access":
                raise FleetManagerError(
                    f"{profile} is signed in to member account {account}. "
                    f"Choose a profile for management account {expected}. "
                    "Member accounts are selected separately for Core."
                )
            print(
                f"Profile {profile} resolved to account {account}. {scope} is scoped to {expected}."
            )
        guide.require(
            ask_yes_no(f"Retry AWS identity verification with {profile}?", action="Check again")
            == "yes",
            "The selected AWS profile could not be verified",
        )


def artifact_bucket_choice(account, region):
    return f"artifact-bucket-choice/{account}/{region}"


def _artifact_bucket_input(profile, session, account, region, *, stackset):
    """Reuse verified storage. Review changes only when preparation is needed."""
    from . import guided_bucket_setup

    draft = _draft.get()
    key = sha256(f"artifact-bucket/{account}/{region}".encode()).hexdigest()
    default = artifacts._artifact_bucket_name(account, region)
    if session is None:
        # Offline planning has no consent for AWS checks or creation.
        print_wrapped(f"Offline plan · deployment bucket {default} is unverified.")
        return default

    pending = draft is not None and key in draft.answers
    choice = artifact_bucket_choice(account, region)
    previous = saved_answer(choice)
    if previous and not pending:
        # Older drafts accepted arbitrary names after checking only the syntax.
        if guide.matches(guide.BUCKET, previous):
            try:
                guided_releases.verify_artifact_bucket(
                    session, previous, account, region, stackset=stackset
                )
            except (BotoCoreError, ClientError, FleetManagerError, ValueError):
                pass
            else:
                print_wrapped(f"Verified artifact bucket {previous} in {region}.", color="32")
                return previous
        forget_answer(choice)
        print_wrapped(
            "The saved bucket could not be verified. Checking OpenCDR deployment storage.",
            color="33",
        )

    if not pending:
        bucket = guided_releases.verified_default_artifact_bucket(
            session, account, region, stackset=stackset
        )
        if bucket:
            print_wrapped(
                f"Verified artifact bucket {bucket} in account {account}, Region {region}.",
                color="32",
            )
            return bucket

    heading("Deployment storage")
    print_wrapped(f"Account {account} · Region {region} · profile {profile}")
    if pending:
        print_wrapped("Checking the original CloudFormation operation.")
    try:
        bucket = guided_bucket_setup.run(
            profile, account, region, stackset=stackset, draft=draft, key=key
        )
    except ClientError as error:
        if error.operation_name not in {
            "CreateChangeSet",
            "DescribeChangeSet",
            "DescribeStacks",
            "ExecuteChangeSet",
            "GetTemplate",
            "ListChangeSets",
        }:
            raise
        if guided_bucket_setup.access_denied(error):
            raise FleetManagerError(
                f"AWS denied cloudformation:{error.operation_name} for profile {profile}. "
                f"Check permissions for opencdr-artifacts-{region} in account {account} "
                f"and Region {region}, then resume the saved installation."
            ) from None
        raise FleetManagerError(
            f"CloudFormation could not complete {error.operation_name} for "
            f"opencdr-artifacts-{region}. Check the stack and its change sets "
            "in the selected account before resuming the saved installation."
        ) from None
    guide.require(
        bucket == default,
        f"Deployment storage is still unconfirmed. Check opencdr-artifacts-{region} in "
        "CloudFormation and resume the saved installation to check the same operation.",
    )
    if draft is not None:
        draft.forget(key)
        if pending and previous:
            forget_answer(choice)
    return bucket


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
    if stackset and reviewed_release is None:
        reviewed_release = release(part, guide.part_scope(target), stackset=True)
    config = complete_deployment_target(
        part, target, reviewed_release=reviewed_release, selected_principals=selected_principals
    )
    return config, session


def target_input(part, profiles):
    profile = selected_profile(profiles)
    session, account = identity_input(profile, deployment_storage=True)
    return deployment_input(part, profile, session, account)


def stackset_input(fleet, fleet_session, profiles):
    profile = fleet["profile"]
    account = fleet["account_id"]
    verified = fleet_session is not None
    reuse = "Reuse verified Fleet profile" if verified else "Verify and reuse Fleet profile"
    if verified:
        deployment_storage_notice()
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
        session, account = identity_input(profile, required=True, deployment_storage=True)
    elif verified:
        session = fleet_session
        if _draft.get() is not None:
            guide.verify_account(session, account)
            remember_verified_profile(profile, account, deployment_storage=True)
    else:
        session, account = identity_input(
            profile, required=True, expected=account, deployment_storage=True
        )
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
    account = org.get("ManagementAccountId") or org.get("MasterAccountId")
    guide.require(
        not org.get("MasterAccountId") or org["MasterAccountId"] == account,
        "AWS returned conflicting Organization management accounts.",
    )
    return org.get("Id"), account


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
    options = {
        ident: name
        for ident, name in options.items()
        if ident not in excluded and guide.matches(pattern, ident)
    }
    by_number = {str(index): ident for index, ident in enumerate(options, 1)}
    default = next(iter(options)) if complete and len(options) == 1 else None

    def valid(value):
        values = value.split()
        return (
            1 <= len(values) <= stackset_deploy.MAX_ACCOUNTS
            and len(set(values)) == len(values)
            and all(ident not in excluded and guide.matches(pattern, ident) for ident in values)
        )

    menu = options and terminal_ui.interactive()
    titles = [
        f"{ident}   {terminal_ui.clean(name)}" if name else ident for ident, name in options.items()
    ]
    if not menu and not valid(saved_answer(key) or ""):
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
        if options:
            group = (
                "listed eligible accounts" if pattern == stackset_deploy.ACCOUNT else "listed OUs"
            )
            if menu:
                print_wrapped(f"+ Select all {group}    - Clear selection")
            else:
                print_wrapped(f"Enter all to select all {group}.")
            if len(options) > stackset_deploy.MAX_ACCOUNTS:
                print_wrapped(
                    f"Choose up to {stackset_deploy.MAX_ACCOUNTS} per plan. "
                    "Additional targets need a separate plan."
                )
        value = _menu_read(prompt, titles, multiple=True) if menu else ask(prompt, default)
        if options and value.casefold() in {"all", "all-eligible"}:
            # Save exact IDs so resuming a draft cannot include newly discovered accounts.
            return " ".join(options)
        return " ".join(by_number.get(item, item) for item in value.replace(",", " ").split())

    return saved(
        key,
        read,
        valid,
        error=f"Choose 1 to {stackset_deploy.MAX_ACCOUNTS} distinct, eligible IDs.",
    ).split()


def org_input(core, session, mode, profiles, *, fleet=None, streamlined=False):
    if streamlined:
        from .guided_scope import select_organization

        return select_organization(core, session, mode, profiles, fleet)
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
            f"Use existing delegation or select a profile for management account {management}. "
            "OpenCDR checks access before deployment."
        )
        label = "Select an AWS management-account profile for delegation? Type yes"
        if (
            saved(
                label,
                lambda: ask_yes_no(
                    "How should OpenCDR check delegation?",
                    action="Select a management profile",
                    cancel="Use existing delegation",
                ),
                lambda value: value in {"yes", "no"},
            )
            == "yes"
        ):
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
            "Restrict the bootstrap file to its owner (chmod 600)?",
            action="Restrict file access",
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


def _welcome(registry_path):
    from . import fleet_wizard
    from .wizard_draft import Draft

    heading(f"OpenCDR installation (ocdr {__version__})")
    print_wrapped("For several AWS accounts, start with Fleet Manager.")
    print_wrapped("For one independent account, start with Core.")
    choices = {
        "fleet": "Install Fleet Manager · manage agents across accounts",
        "core": "Install OpenCDR Core · run detections in AWS",
    }
    for part, name in (("fleet", "Fleet Manager"), ("core", "OpenCDR Core")):
        try:
            if Draft.has_progress(registry_path, fleet=part == "fleet"):
                choices[f"resume-{part}"] = f"Resume {name}"
                if part == "fleet" and fleet_wizard.last_installation(registry_path):
                    choices["connect"] = "Connect saved Fleet to the Control Plane"
        except FleetManagerError as error:
            print_wrapped(_setup_error(error), color="33")
    choices["agent"] = "Connect an existing Core to Fleet Manager"
    choices["mcp"] = "Connect an AI assistant (MCP)"
    choices["exit"] = "Exit"
    return choose("What would you like to do?", choices)


def _connect(reference):
    from . import fleet_control_plane

    return fleet_control_plane.connect(reference)


def _used_fleet(result, reference):
    """Only suggest a workspace connection for the Fleet in this Core plan."""
    from . import fleet_installation, fleet_wizard, regional_install

    if not reference or not result.get("plan") or not result.get("targets"):
        return False
    try:
        _, parent = regional_install.open_parent(fleet_wizard.plan_args(result))
        local = guide.read_json(
            fleet_installation.local_path(fleet_wizard.plan_args(reference)), private=True
        )
        fleet = local["fleet"]
        return (
            local["plan_sha256"] == reference["plan_sha256"]
            and bool(parent["cohorts"])
            and all(
                row["config"].get("fleet", {}).get("stack_id") == fleet["stack_id"]
                for row in parent["cohorts"]
            )
        )
    except (*regional_install.REGIONAL_FAILURES, KeyError, TypeError):
        return False


def _after_core(result, registry_path=None, *, fleet_reference=None):
    if result.get("setup") not in {"complete", "partial"} or not all(
        result.get(key) for key in ("plan", "plan_sha256", "targets")
    ):
        return result
    from . import fleet_wizard, guided_packages, regional_install
    from .guided_collection import offer_collection

    reference = fleet_reference
    if not reference and registry_path and result.get("setup") == "complete":
        try:
            reference = fleet_wizard.last_installation(registry_path)
        except regional_install.REGIONAL_FAILURES:
            reference = None
    installed = reference if _used_fleet(result, reference) else None
    offer_collection(result, installed)
    if result["setup"] != "paused":
        guided_packages.offer(result)
    if result.pop("summary_pending", False):
        from .guided_execution import print_summary

        print_summary(result)
    if registry_path and result["setup"] == "complete":
        from . import notifications

        notifications.offer(registry_path, result)
        if not installed:
            from . import mcp_setup

            mcp_setup.offer(registry_path, result)
    if registry_path and installed and result["setup"] == "complete":
        print_wrapped(
            "Optional · run ocdr install connect to connect this Fleet to the Control Plane."
        )
    return result


def start(registry_path, requested_enrollment_mode=None, *, phase=None):
    from . import fleet_wizard, regional_wizard

    terminal()
    try:
        if phase in {"connect", "delegate"}:
            reference = fleet_wizard.last_installation(registry_path)
            guide.require(
                reference, "Install and verify Fleet Manager with ocdr install fleet first."
            )
            if phase == "delegate":
                from . import fleet_delegation

                status = fleet_delegation.start(reference, registry_path)
                ready = status["state"] in {"ready", "not-required"}
                return {"setup": "complete" if ready else "partial", "delegation": status["state"]}
            return _connect(reference)
        while True:
            choice = phase or _welcome(registry_path)
            if choice == "exit":
                return {"setup": "exited"}
            if choice == "connect":
                reference = fleet_wizard.last_installation(registry_path)
                guide.require(reference, "Reopen the original Fleet installation to check it.")
                return _connect(reference)
            if choice == "mcp":
                from . import mcp_setup

                code = mcp_setup.start(registry_path)
                return {"setup": "partial" if code else "exited"}
            if choice == "agent":
                from . import guided_agent

                code = guided_agent.run(registry_path)
                return {"setup": "partial" if code else "exited"}
            resume = choice.startswith("resume-")
            if choice in {"core", "resume-core"}:
                result = regional_wizard.start(
                    registry_path, requested_enrollment_mode, core_only=True, resume_saved=resume
                )
                if result.get("setup") == "fleet":
                    phase = "fleet"
                    continue
                if result.get("setup") != "back":
                    return _after_core(result, registry_path)
            else:
                guide.require(
                    choice in {"fleet", "resume-fleet"},
                    "Choose Fleet Manager or Core installation.",
                )
                result = fleet_wizard.start(registry_path, resume_saved=resume)
                if result.get("setup") != "back":
                    result = offer_core(registry_path, result, requested_enrollment_mode)
                    if result.get("setup") != "back":
                        return result
            phase = None
    except (Back, EOFError, KeyboardInterrupt):
        return {"setup": "exited"}


def offer_core(registry_path, result, requested_enrollment_mode=None):
    from . import fleet_wizard, regional_wizard

    if not result.get("deployment_verified"):
        return result
    plan = {key: result[key] for key in ("plan", "plan_sha256")}
    core = None
    alerts, version = notification_support.saved("fleet", plan["plan"], plan["plan_sha256"])
    if alerts == "missing":
        print_wrapped(notification_support.remedy("fleet", version), color="33")
    while True:
        options = {}
        if "connection" not in result:
            options["connect"] = "Connect to Control Plane"
        elif core is None:
            options["view"] = "View Control Plane connection JSON"
            options["another"] = "Connect another workspace · enter Role ARN and External ID"
        if core is None and result.get("delegation") not in {"ready", "not-required"}:
            options["delegate"] = "Set up StackSets delegation for multiple accounts"
        if core is None:
            options["core"] = "Install OpenCDR Core"
        if not options:
            break
        options["status"] = "Check Fleet Manager status"
        if core is None and alerts != "missing":
            options["notifications"] = "Set up Fleet notifications (optional)"
        if core is None:
            options["mcp"] = "Connect an AI assistant (MCP)"
        options["exit"] = "Finish for now"
        try:
            step = choose("What next?", options)
            if step == "view":
                fleet_wizard.view_connection(plan)
                continue
            if step == "another":
                from . import fleet_control_plane

                # Keep the original handoff as the installation's default.
                fleet_control_plane.connect(plan, another=True)
                continue
            if step == "mcp":
                from . import mcp_setup

                mcp_setup.offer(registry_path, plan, fleet=True)
                continue
            if step == "notifications":
                from . import notifications

                notifications.offer(registry_path, plan, fleet=True)
                continue
            if step == "status":
                fleet_wizard.check_status(plan)
                continue
            if step == "exit":
                break
            if step == "delegate":
                from . import fleet_delegation

                result["delegation"] = fleet_delegation.start(plan, registry_path)["state"]
                continue
            if step == "connect":
                result.update(_connect(plan))
                continue
            selected = regional_wizard.start(
                registry_path, requested_enrollment_mode, core_only=True, fleet_plan=plan
            )
            if selected.get("setup") in {"back", "fleet"}:
                continue
            core = _after_core(selected, registry_path, fleet_reference=plan)
            if core.get("setup") != "complete" or not _used_fleet(core, plan):
                break
        except Back:
            return {"setup": "back"}
        except (EOFError, KeyboardInterrupt):
            break
    if core is None:
        print_wrapped("Run ocdr install core whenever you’re ready to install agents.")
        return result
    return {"fleet": result, "core": core, "setup": core.get("setup")}


def confirm(path, pin, summary, *, digest=None, show_review=True, native_path=None, action=None):
    from . import guided_review

    def pinned():
        if digest is None:
            document = guide.read_json(path, pin)
        else:
            document = guide.read_json(path)
            guide.require(digest(document) == pin, "The reviewed document changed")
        native = None
        if native_path is not None:
            expected = document.get("native_plan_sha256")
            guide.require(guide.matches(guide.SHA, expected), "Missing native review digest")
            native = guide.read_json(native_path, expected)
        return document, native

    document, native = pinned()
    print_wrapped(summary, color="1;36")
    if show_review:
        guided_review.summarize(document, native)
    while True:
        reply = _decision(
            "Choose an action", action or summary.rstrip("?"), "Pause setup", details=True
        )
        if reply == "details":
            print_wrapped(f"Review SHA-256 · {pin}")
            display(document)
            if native is not None:
                display(native)
            continue
        if reply != "yes":
            raise ApprovalDeclined("No approval recorded for this step")
        pinned()
        return


def step_args(args, **fields):
    return Namespace(plan=args.plan, plan_sha256=args.plan_sha256, **fields)


def existing_pin(path):
    from hashlib import file_digest

    with path.open("rb") as file:
        return file_digest(file, "sha256").hexdigest()


def member_fields(args, config, account):
    path = guide.companion(args.plan, "member", f"{account}.profile.json")
    approved = getattr(args, "approved_member_profiles", None)
    if path.exists():
        reference = guide.read_json(path, private=True)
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
        guide.require(approved is None, f"Restore the reviewed member profile for {account}.")
        return None
    if approved is not None:
        guide.require(
            approved.get(account) == profile,
            "The member profile differs from the original regional plan",
        )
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
    return activation_step(args, config, account, member) or registration_step(
        args, config, account
    )


def activation_step(args, config, account, member):
    activation = guide.companion(args.plan, "member", f"{account}.activation.json")
    if not activation.exists():
        return "prepare activation"
    activated = guide.companion(args.plan, "member", f"{account}.activation-receipt.json")
    if not activated.exists():
        return "apply activation"
    readback = guided_members.activation_readback(step_args(args, **member), config)
    guide.require(readback["active"], "Core activation cannot currently be verified")
    return None


def registration_step(args, config, account):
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
    print("Core detection feed access is verified for the reviewed installations.")
    if fleet:
        print("Fleet registrations are verified. Polling and enrollment have separate state.")
    extras.append("save a local operator connection")
    # Regional children share the parent plan's package selection and approval.
    final_step = None if hasattr(args, "approved_member_profiles") else PACKAGES_ACTION
    if reused and organization:
        if getattr(args, "skip_enrollment_handoff", False):
            return final_step, {}, extras
        intent = guide.companion(args.plan, "fleet", "enrollment-intent.json")
        if not intent.exists():
            return "export enrollment intent", {}, extras
        return final_step, {"fleet_handoff": _existing_fleet_handoff(args, config)}, extras
    part = "fleet" if fleet and not reused else "core"
    if not guide.companion(args.plan, part, "connection.json").exists():
        return f"export {part.title()} connection", {}, extras
    if fleet and not reused and not getattr(args, "skip_enrollment_handoff", False):
        intent = guide.companion(args.plan, "fleet", "enrollment-intent.json")
        if not intent.exists():
            return "export enrollment intent", {}, extras
        return final_step, {"fleet_handoff": fleet_handoff(args, config)}, extras
    return final_step, {}, extras


def infrastructure_step(args, config, step):
    if step == "prepare AWS Trust and delegation":
        return guided_organization.prepare(args, config)
    if step == "apply original AWS Trust and delegation":
        native, review = guided_organization.refs(args)
        pin = existing_pin(review)
        confirm(
            review,
            pin,
            "Review AWS trusted access and StackSets delegation",
            action="Apply the reviewed AWS permissions",
            native_path=native,
        )
        return guided_organization.apply(step_args(args, review_sha256=pin), config)
    command, part = step.lower().split()
    if command == "prepare":
        if part == "fleet" or config["mode"] == "standalone":
            confirm(
                args.plan,
                args.plan_sha256,
                f"Upload the {part.title()} package and prepare an AWS change set.",
                action=f"Prepare {part.title()} deployment",
            )
        return guide.prepare(step_args(args, part=part), config)
    review = guide.companion(args.plan, part, "review.json")
    native = None
    if part == "core" and config["mode"] == "organization":
        display_organization_roles(config)
        native = guide.companion(args.plan, part, "stackset.json")
    else:
        from . import guided_review

        plan = guide.read_json(args.plan, args.plan_sha256)
        guided_review._permissions(plan)
        guided_review._roles(config[part].get("principal_arns", []))
    pin = existing_pin(review)
    confirm(
        review,
        pin,
        f"Review the {part.title()} deployment",
        native_path=native,
        action=f"Deploy {part.title()}",
    )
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
        job = context.get("approved_job")
        if not job:
            confirm(
                args.plan,
                args.plan_sha256,
                f"Index up to 10 retained detections for {account}. "
                "This does not replay past events.",
                action="Index one batch",
                show_review=False,
            )
        return guided_members.backfill(
            step_args(
                args,
                **member,
                apply=True,
                approved_job=job,
                approved_revision=context.get("approved_revision"),
            ),
            config,
        )
    activation = guide.companion(args.plan, "member", f"{account}.activation.json")
    if step == "prepare activation":
        return guide.activation_plan(
            step_args(
                args,
                **member,
                backfill_id=context["backfill_id"],
                reason=f"Activate Core for the reviewed installation in account {account}",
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
            action="Activate the feed",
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
        return guided_registration.plan(
            step_args(args, **member, output=registration), config, allow_existing=True
        )
    pin = existing_pin(registration)
    approved = step == "register Core"
    if approved:
        fleet = config["fleet"]
        print_wrapped(
            f"Fleet Manager · {fleet['account_id']} · {fleet['region']} · {fleet['stage']}",
            color="36",
        )
        confirm(
            registration,
            pin,
            "Give Fleet Manager read-only access to this Core.",
            action="Register Core",
        )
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
            if selected == PACKAGES_ACTION:
                from . import guided_packages

                guided_packages.resume(args, config=config)
            elif selected == "save a local operator connection":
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

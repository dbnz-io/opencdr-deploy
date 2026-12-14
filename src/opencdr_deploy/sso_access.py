"""Resolve saved Identity Center selections without creating AWS profiles on disk."""

import hashlib
import json
import re

import boto3
from botocore.credentials import CredentialResolver, SSOProvider
from botocore.session import get_session
from botocore.tokens import TokenProviderChain

from . import sso_discovery
from .fleet_api import FleetManagerError

_PREFIX = "ocdr-sso-"
_ALIAS = re.compile(r"ocdr-sso-([0-9]{12})-[a-f0-9]{32}-((?:[a-f0-9]{2}){1,32})")
_PERMISSION_SET = re.compile(r"[A-Za-z0-9_+=,.@-]{1,32}")
_DRIFT = (
    "The saved AWS SSO session is missing or changed. "
    "Restore the original session or select AWS account access again."
)


def is_managed(profile) -> bool:
    """Reserve even malformed aliases so they never fall back to local credentials."""
    return isinstance(profile, str) and profile.startswith(_PREFIX)


def role_name(profile) -> str | None:
    """Decode only the display label. Authentication always resolves the full binding."""
    match = _ALIAS.fullmatch(profile) if is_managed(profile) else None
    if match:
        role = bytes.fromhex(match[2]).decode("ascii", errors="replace")
        if _PERMISSION_SET.fullmatch(role):
            return role
    return None


def display_profile(profile) -> str:
    if not is_managed(profile):
        return profile
    return f"SSO · {role_name(profile) or 'unavailable'}"


def _alias(name, settings, account, role):
    # Hex keeps every permission-set character unambiguous under the CLI's profile
    # grammar. The longest alias is 119 characters, below the 128-character limit.
    binding = json.dumps([name, settings, account, role], sort_keys=True)
    fingerprint = hashlib.sha256(binding.encode()).hexdigest()[:32]
    return f"{_PREFIX}{account}-{fingerprint}-{role.encode('ascii').hex()}"


def _check_config(config, profile, name, settings):
    if profile in config["profiles"]:
        raise FleetManagerError(
            "A local AWS profile conflicts with this saved SSO selection. "
            "Rename the conflicting profile before continuing."
        )
    current = config.get("sso_sessions", {}).get(name)
    if not isinstance(current, dict) or any(
        current.get(key) != settings.get(key)
        for key in ("sso_start_url", "sso_region", "sso_registration_scopes")
    ):
        raise FleetManagerError(_DRIFT)


def profile_for(
    session_name: str, account_id: str, role_name: str, *, expected: dict | None = None
) -> str:
    """Return a stable profile identifier containing no credentials or portal URL."""
    if not isinstance(account_id, str) or not re.fullmatch(r"[0-9]{12}", account_id):
        raise FleetManagerError("Choose a 12-digit AWS account ID for SSO.")
    if not isinstance(role_name, str) or not _PERMISSION_SET.fullmatch(role_name):
        raise FleetManagerError("Choose a valid AWS Identity Center permission set.")
    if not isinstance(session_name, str):
        raise FleetManagerError(_DRIFT)
    settings = sso_discovery.sessions().get(session_name)
    if settings is None or (expected is not None and settings != expected):
        raise FleetManagerError(_DRIFT)
    profile = _alias(session_name, settings, account_id, role_name)
    _check_config(get_session().full_config, profile, session_name, settings)
    return profile


def _resolve(profile, config):
    match = _ALIAS.fullmatch(profile)
    role = role_name(profile)
    if not match or not role:
        raise FleetManagerError("The saved AWS SSO profile identifier is invalid.")
    account = match[1]
    matches = [
        (name, settings)
        for name, settings in sso_discovery.sessions().items()
        if _alias(name, settings, account, role) == profile
    ]
    if len(matches) != 1:
        raise FleetManagerError(_DRIFT)
    name, settings = matches[0]
    _check_config(config, profile, name, settings)
    return name, settings, account, role


def session_name(profile) -> str | None:
    if not is_managed(profile):
        return None
    return _resolve(profile, get_session().full_config)[0]


def open_session(profile_name, region_name=None) -> boto3.Session:
    """Use the normal resolver for user profiles and only SSO for transient profiles."""
    if not is_managed(profile_name):
        if region_name is None:
            return boto3.Session(profile_name=profile_name)
        return boto3.Session(profile_name=profile_name, region_name=region_name)

    sdk = get_session()
    config = sdk.full_config
    name, settings, account, role = _resolve(profile_name, config)
    config["profiles"][profile_name] = {
        "sso_session": name,
        "sso_account_id": account,
        "sso_role_name": role,
    }
    config["sso_sessions"][name] = dict(settings)
    sdk.set_config_variable("ignore_configured_endpoint_urls", True)
    provider = SSOProvider(
        load_config=lambda: config,
        profile_name=profile_name,
        client_creator=sdk.create_client,
        token_provider=sso_discovery.token_provider(name, settings),
    )
    # Only the SSO credential fetcher needs the named login token. Do not let a
    # bearer-token override or an unrelated credential source supply this session.
    sdk.register_component("credential_provider", CredentialResolver([provider]))
    sdk.register_component("token_provider", TokenProviderChain([]))
    result = boto3.Session(
        botocore_session=sdk,
        profile_name=profile_name,
        region_name=region_name if region_name is not None else settings["sso_region"],
    )
    credentials = result.get_credentials()
    if credentials is None or credentials.method != "sso":
        raise FleetManagerError("Unable to resolve the selected AWS SSO permission set.")
    return result

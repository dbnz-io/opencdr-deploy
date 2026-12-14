"""Discover the selected accounts' IAM Identity Center roles without assuming any of them."""

import re
from functools import cache

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    SSOTokenLoadError,
    TokenRetrievalError,
    UnauthorizedSSOTokenError,
)
from botocore.session import Session, get_session
from botocore.tokens import SSOTokenProvider, _sso_json_dumps
from botocore.utils import JSONFileCache

from .fleet_api import FleetManagerError

_SSO = Config(
    signature_version=UNSIGNED,
    ignore_configured_endpoint_urls=True,
    connect_timeout=5,
    read_timeout=20,
    retries={"total_max_attempts": 2, "mode": "standard"},
)
_PROFILE = "opencdr-identity-center"
_UNAVAILABLE = "Could not verify AWS Identity Center roles for the selected accounts."
_SESSION = "Check the selected AWS Identity Center session and try again."
_ERRORS = (BotoCoreError, OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError)


@cache
def _regions():
    # Botocore ships the AWS partition's supported endpoints. This performs no AWS calls.
    sdk = Session()
    return set(sdk.get_available_regions("sso")) & set(sdk.get_available_regions("sso-oidc"))


def _valid_url(url, region):
    if not isinstance(url, str):
        return False
    # Keep the exact configured URL, including the AWS portal's /start/#/
    # suffix, so SDK cache checks still compare the complete start URL.
    if url.endswith("/start/#/"):
        url = url.removesuffix("#/")
    instance = r"(?:sso)?ins-[a-zA-Z0-9-]{16}"
    return bool(
        re.fullmatch(
            r"https://(?:"
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.awsapps\.com/start"
            rf"|identitycenter\.amazonaws\.com/{instance}"
            rf"|{instance}\.{re.escape(region)}\.portal\.amazonaws\.com"
            rf"|{instance}\.portal\.{re.escape(region)}\.app\.aws"
            r")/?",
            url,
        )
    )


def _settings(name, row):
    if not (
        isinstance(name, str)
        and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@+-]{0,127}", name)
        and isinstance(row, dict)
    ):
        return None
    region, url = row.get("sso_region"), row.get("sso_start_url")
    if not isinstance(region, str) or region not in _regions() or not _valid_url(url, region):
        return None
    clean = {"sso_region": region, "sso_start_url": url}
    if "sso_registration_scopes" in row:
        scopes = row["sso_registration_scopes"]
        if not (
            isinstance(scopes, str)
            and re.fullmatch(r"[A-Za-z0-9:_.+-]+(?:, *[A-Za-z0-9:_.+-]+)*", scopes)
            and "sso:account:access" in (s.strip() for s in scopes.split(","))
        ):
            return None
        clean["sso_registration_scopes"] = scopes
    return clean


def sessions() -> dict[str, dict]:
    """Only advertise usable named sessions. No token or role access occurs here."""
    try:
        configured = get_session().full_config.get("sso_sessions", {})
        return {
            name: settings for name, row in configured.items() if (settings := _settings(name, row))
        }
    except _ERRORS:
        raise FleetManagerError(_SESSION) from None


class _SessionCache(JSONFileCache):
    """The SDK keys by name alone. Reject a token for a previous URL or Region."""

    def __init__(self, settings):
        super().__init__(SSOTokenProvider._SSO_TOKEN_CACHE_DIR, dumps_func=_sso_json_dumps)
        self.settings = settings

    def __getitem__(self, key):
        try:
            entry = super().__getitem__(key)
        except KeyError:
            raise UnauthorizedSSOTokenError() from None
        if (
            not isinstance(entry, dict)
            or entry.get("startUrl") != self.settings["sso_start_url"]
            or entry.get("region") != self.settings["sso_region"]
        ):
            raise UnauthorizedSSOTokenError()
        return entry


class _TokenSession:
    """Bind the SDK's profile-based provider to exactly one reviewed named session."""

    def __init__(self, name, settings):
        self.full_config = {
            "profiles": {_PROFILE: {"sso_session": name}},
            "sso_sessions": {name: settings},
        }

    @staticmethod
    def create_client(service_name, *, config):
        # Refresh uses a separate, nested OIDC client. Ignore endpoint overrides there too.
        return get_session().create_client(service_name, config=config.merge(_SSO))


def token_provider(session_name: str, settings: dict) -> SSOTokenProvider:
    """Use botocore's normal named-session loading, expiry handling and cache refresh."""
    clean = _settings(session_name, settings)
    if clean is None or clean != settings:
        raise FleetManagerError(_SESSION)
    return SSOTokenProvider(
        _TokenSession(session_name, clean),
        cache=_SessionCache(clean),
        profile_name=_PROFILE,
    )


def _account_roles(client, token, account):
    names, seen = set(), set()
    page = {}
    for _ in range(100):
        try:
            result = client.list_account_roles(
                accessToken=token, accountId=account, maxResults=100, **page
            )
        except ClientError as error:
            if (
                not page
                and error.response.get("Error", {}).get("Code") == "ResourceNotFoundException"
            ):
                return []
            raise
        rows = result.get("roleList")
        if not isinstance(rows, list):
            raise FleetManagerError(_UNAVAILABLE)
        for row in rows:
            if not (
                isinstance(row, dict)
                and row.get("accountId") == account
                and isinstance(row.get("roleName"), str)
                and re.fullmatch(r"[A-Za-z0-9_+=,.@-]{1,32}", row["roleName"])
            ):
                raise FleetManagerError(_UNAVAILABLE)
            names.add(row["roleName"])
        cursor = result.get("nextToken")
        if cursor is None:
            return sorted(names)
        if not isinstance(cursor, str) or not cursor or cursor in seen:
            raise FleetManagerError(_UNAVAILABLE)
        seen.add(cursor)
        page = {"nextToken": cursor}
    raise FleetManagerError(_UNAVAILABLE)


def roles(session_name: str, accounts: list[str], *, expected=None) -> dict[str, list[str]]:
    """List assignments only for approved accounts. Never request AWS role credentials."""
    if not isinstance(accounts, list) or not all(
        isinstance(account, str) and re.fullmatch(r"[0-9]{12}", account) for account in accounts
    ):
        raise FleetManagerError("Choose exact 12-digit AWS account IDs.")
    if not accounts:
        return {}
    try:
        settings = sessions().get(session_name)
        if not settings or (expected is not None and settings != expected):
            raise FleetManagerError(_SESSION)
        provider = token_provider(session_name, settings)
        token = provider.load_token().get_frozen_token().token
        if not isinstance(token, str) or not token:
            raise UnauthorizedSSOTokenError()
        client = get_session().create_client("sso", region_name=settings["sso_region"], config=_SSO)
        return {
            account: _account_roles(client, token, account) for account in dict.fromkeys(accounts)
        }
    except (SSOTokenLoadError, TokenRetrievalError, UnauthorizedSSOTokenError):
        raise UnauthorizedSSOTokenError() from None
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") == "UnauthorizedException":
            raise UnauthorizedSSOTokenError() from None
        raise FleetManagerError(_UNAVAILABLE) from None
    except _ERRORS:
        raise FleetManagerError(_UNAVAILABLE) from None

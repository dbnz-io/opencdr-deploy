"""Transient SSO sessions use botocore's native credential flow without real sign-in."""

from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock

import botocore.configloader
import pytest
from botocore.client import BaseClient
from botocore.exceptions import UnauthorizedSSOTokenError
from botocore.utils import JSONFileCache

from opencdr_deploy import guided_install, regional_preflight, sso_access, stackset_deploy
from opencdr_deploy.fleet_api import FleetManagerError

NAME = "company"
ACCOUNT = "012345678901"
ROLE = "Core+Round_1,Team.@=-"
SETTINGS = {
    "sso_start_url": "https://d-1234567890.awsapps.com/start",
    "sso_region": "us-east-1",
    "sso_registration_scopes": "sso:account:access",
}


@pytest.fixture
def local(monkeypatch):
    names = {NAME: SETTINGS.copy()}
    config = {"sso_sessions": names, "profiles": {"ordinary": {"region": "us-east-2"}}}
    credentials = {}
    monkeypatch.setattr(botocore.configloader, "load_config", lambda _: deepcopy(config))
    monkeypatch.setattr(botocore.configloader, "raw_config_parse", lambda _: deepcopy(credentials))
    entry = {
        "startUrl": SETTINGS["sso_start_url"],
        "region": SETTINGS["sso_region"],
        "accessToken": "sample",
        "expiresAt": "2099-01-01T00:00:00Z",
    }
    monkeypatch.setattr(JSONFileCache, "__contains__", lambda *_: True)
    monkeypatch.setattr(JSONFileCache, "__getitem__", lambda *_: deepcopy(entry))
    monkeypatch.setattr(
        JSONFileCache, "__setitem__", Mock(side_effect=AssertionError("cache write"))
    )
    token = Mock(wraps=sso_access.sso_discovery.token_provider)
    monkeypatch.setattr(sso_access.sso_discovery, "token_provider", token)
    monkeypatch.setattr(BaseClient, "_make_api_call", Mock(side_effect=AssertionError("AWS call")))
    return SimpleNamespace(
        names=names, config=config, credentials=credentials, token=token, entry=entry
    )


def test_regular_profiles_use_normal_sdk_and_do_not_read_sso(monkeypatch):
    session = Mock()
    monkeypatch.setattr(sso_access.boto3, "Session", session)
    monkeypatch.setattr(sso_access, "get_session", Mock(side_effect=AssertionError))
    assert not sso_access.is_managed("ordinary")
    assert sso_access.session_name("ordinary") is None
    assert sso_access.role_name("ordinary") is None
    assert sso_access.display_profile("ordinary") == "ordinary"
    assert sso_access.open_session("ordinary") is session.return_value
    session.assert_called_once_with(profile_name="ordinary")
    sso_access.open_session("ordinary", "us-east-2")
    session.assert_called_with(profile_name="ordinary", region_name="us-east-2")


@pytest.mark.parametrize("role", [ROLE, "A", "a" * 32])
def test_saved_selection_is_stable_distinct_and_offline_displayable(local, monkeypatch, role):
    local.names["second"] = SETTINGS.copy()
    alias = sso_access.profile_for(NAME, ACCOUNT, role)
    assert alias == sso_access.profile_for(NAME, ACCOUNT, role)
    assert alias != sso_access.profile_for("second", ACCOUNT, role)
    assert alias != sso_access.profile_for(NAME, "222222222222", role)
    assert alias != sso_access.profile_for(NAME, ACCOUNT, role.swapcase())
    assert NAME not in alias and "awsapps" not in alias
    assert regional_preflight.PROFILE.fullmatch(alias) and len(alias) <= 128
    assert sso_access.session_name(alias) == NAME
    monkeypatch.setattr(sso_access, "get_session", Mock(side_effect=AssertionError))
    monkeypatch.setattr(sso_access.sso_discovery, "sessions", Mock(side_effect=AssertionError))
    assert sso_access.display_profile(alias) == f"SSO · {role}"
    assert sso_access.role_name(alias) == role
    local.token.assert_not_called()


@pytest.mark.parametrize("role", ["", "a" * 33, "a/b", "hello world", "A\n", "雪", None])
def test_invalid_permission_sets_are_rejected(local, role):
    with pytest.raises(FleetManagerError, match="permission set"):
        sso_access.profile_for(NAME, ACCOUNT, role)


def test_invalid_account_or_session(local):
    for account in ("1" * 11, "２" * 12, "1234/5678901", None):
        with pytest.raises(FleetManagerError, match="account"):
            sso_access.profile_for(NAME, account, ROLE)
    with pytest.raises(FleetManagerError, match="missing or changed"):
        sso_access.profile_for("missing", ACCOUNT, ROLE)


def test_reserved_alias_cannot_be_retargeted_or_fall_back_to_an_aws_profile(local):
    alias = sso_access.profile_for(NAME, ACCOUNT, "A")
    for bad in ("ocdr-sso-", alias + "1", alias[:-2] + "ff", alias[:-2] + "2f", alias + "\n"):
        assert sso_access.is_managed(bad)
        assert sso_access.display_profile(bad) == "SSO · unavailable"
        with pytest.raises(FleetManagerError, match="invalid"):
            sso_access.open_session(bad)
    for changed in (alias.replace(ACCOUNT, "111111111111"), alias[:-2] + "42"):
        with pytest.raises(FleetManagerError, match="changed"):
            sso_access.open_session(changed)
    local.token.assert_not_called()


@pytest.mark.parametrize("file", ["config", "credentials"])
def test_user_profile_with_same_alias_is_never_used(local, file):
    alias = sso_access.profile_for(NAME, ACCOUNT, ROLE)
    profiles = local.config["profiles"] if file == "config" else local.credentials
    profiles[alias] = {"credential_process": "must-never-run"}
    with pytest.raises(FleetManagerError, match="conflicts"):
        sso_access.profile_for(NAME, ACCOUNT, ROLE)
    for resolve in (sso_access.session_name, sso_access.open_session):
        with pytest.raises(FleetManagerError, match="conflicts"):
            resolve(alias)
    local.token.assert_not_called()


@pytest.mark.parametrize(
    "changed", ["sso_start_url", "sso_region", "sso_registration_scopes", "renamed", "race"]
)
def test_changed_session_cannot_reuse_saved_selection(local, changed, monkeypatch):
    alias = sso_access.profile_for(NAME, ACCOUNT, ROLE)
    if changed == "renamed":
        local.names["new"] = local.names.pop(NAME)
    elif changed == "race":
        monkeypatch.setattr(sso_access.sso_discovery, "sessions", lambda: deepcopy(local.names))
        local.config["sso_sessions"] = {NAME: {**SETTINGS, "sso_region": "us-west-2"}}
    else:
        local.names[NAME][changed] = {
            "sso_start_url": "https://other.awsapps.com/start",
            "sso_region": "us-west-2",
            "sso_registration_scopes": "sso:account:access,other:scope",
        }[changed]
        assert NAME in sso_access.sso_discovery.sessions()
    with pytest.raises(FleetManagerError, match="missing or changed"):
        sso_access.profile_for(NAME, ACCOUNT, ROLE, expected=SETTINGS)
    for resolve in (sso_access.session_name, sso_access.open_session):
        with pytest.raises(FleetManagerError, match="missing or changed"):
            resolve(alias)
    local.token.assert_not_called()


def test_member_profiles_reopen_for_preflight_activation_and_uninstall(local, monkeypatch):
    profile = sso_access.profile_for(NAME, ACCOUNT, ROLE, expected=SETTINGS)
    target = {"profile": profile, "region": "us-west-2", "account_id": ACCOUNT}
    actor = {
        "Account": ACCOUNT,
        "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/Core/sample",
        "UserId": "AROA1234567890123456:sample",
    }

    def identity(client, operation, arguments):
        assert operation == "GetCallerIdentity" and not arguments
        return actor

    monkeypatch.setattr(BaseClient, "_make_api_call", identity)
    session, *_ = regional_preflight._identity(profile, ACCOUNT, target["region"])
    for selected in (
        session,
        guided_install.own_session(target),
        stackset_deploy.client_session(profile, target, None),
    ):
        assert selected.profile_name == profile
        assert selected.get_credentials().method == "sso"
    actor["Account"] = "111111111111"
    with pytest.raises(FleetManagerError, match="mismatch"):
        guided_install.own_session(target)
    with pytest.raises(FleetManagerError, match="reviewed account"):
        stackset_deploy.client_session(profile, target, None)


def test_botocore_only_loads_the_selected_sso_role_without_endpoint_overrides(local, monkeypatch):
    alias = sso_access.profile_for(NAME, ACCOUNT, ROLE)
    for name, value in {
        "AWS_PROFILE": "ordinary",
        "AWS_ACCESS_KEY_ID": "ignored",
        "AWS_SECRET_ACCESS_KEY": "ignored",
        "AWS_SESSION_TOKEN": "ignored",
        "AWS_ENDPOINT_URL": "https://override.invalid",
        "AWS_ENDPOINT_URL_STS": "https://sts.invalid",
        "AWS_ENDPOINT_URL_SSO": "https://sso.invalid",
        "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "false",
        "AWS_STS_REGIONAL_ENDPOINTS": "regional",
        "AWS_USE_DUALSTACK_ENDPOINT": "false",
        "AWS_USE_FIPS_ENDPOINT": "false",
    }.items():
        monkeypatch.setenv(name, value)
    calls = []

    def emulate(client, operation, arguments):
        calls.append((client.meta.endpoint_url, operation, arguments))
        return {
            "roleCredentials": {
                "accessKeyId": "temporary",
                "secretAccessKey": "sample-secret",
                "sessionToken": "sample-session",
                "expiration": 4102444800000,
            }
        }

    monkeypatch.setattr(BaseClient, "_make_api_call", emulate)
    session = sso_access.open_session(alias, region_name="us-west-2")
    assert session.profile_name == alias
    assert session.region_name == "us-west-2"
    assert session._session.get_scoped_config() == {
        "sso_session": NAME,
        "sso_account_id": ACCOUNT,
        "sso_role_name": ROLE,
    }
    assert session._session.get_auth_token() is None
    delegated = session.get_credentials()
    assert delegated.method == "sso"
    local.token.assert_called_once_with(NAME, SETTINGS)
    assert calls == []
    assert delegated.get_frozen_credentials().access_key == "temporary"
    assert calls == [
        (
            "https://portal.sso.us-east-1.amazonaws.com",
            "GetRoleCredentials",
            {"roleName": ROLE, "accountId": ACCOUNT, "accessToken": "sample"},
        )
    ]
    assert session.client("sts").meta.endpoint_url == "https://sts.us-west-2.amazonaws.com"
    assert sso_access.open_session(alias).region_name == SETTINGS["sso_region"]
    assert alias not in sso_access.get_session().full_config["profiles"]
    assert local.credentials == {}


def test_cached_sso_token_from_a_different_portal_cannot_fetch_role(local):
    alias = sso_access.profile_for(NAME, ACCOUNT, ROLE)
    session = sso_access.open_session(alias)
    local.entry["startUrl"] = "https://other.awsapps.com/start"
    with pytest.raises(UnauthorizedSSOTokenError):
        session.get_credentials().get_frozen_credentials()


def test_no_fallback_if_sso_provider_cannot_load(local, monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "ignored")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "ignored")
    monkeypatch.setattr(sso_access.SSOProvider, "load", lambda _: None)
    with pytest.raises(FleetManagerError, match="Unable to resolve"):
        sso_access.open_session(sso_access.profile_for(NAME, ACCOUNT, ROLE))

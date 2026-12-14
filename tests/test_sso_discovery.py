"""Offline IAM Identity Center discovery, including the pinned SDK's real refresh path."""

from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest
from botocore import UNSIGNED
from botocore.exceptions import ClientError, UnauthorizedSSOTokenError
from botocore.httpsession import URLLib3Session
from botocore.session import Session
from botocore.stub import Stubber
from botocore.tokens import SSOTokenProvider
from botocore.utils import JSONFileCache, SSOTokenLoader

from opencdr_deploy import sso_discovery as discover
from opencdr_deploy.fleet_api import FleetManagerError

ACCOUNT = "111111111111"
SECOND = "222222222222"
PORTAL = "https://team.awsapps.com/start"
NAME = "team-sso"
REGION = "us-east-1"
SETTINGS = {"sso_start_url": PORTAL, "sso_region": REGION}
BEARER = "synthetic-discovery-token"


def _when(hours):
    return (datetime.now(UTC) + timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    config = tmp_path / "config"
    config.write_text(f"[sso-session {NAME}]\nsso_start_url = {PORTAL}\nsso_region = {REGION}\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "missing-credentials"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    for name in (
        "AWS_PROFILE",
        "AWS_DEFAULT_PROFILE",
        "AWS_USE_FIPS_ENDPOINT",
        "AWS_USE_DUALSTACK_ENDPOINT",
    ):
        monkeypatch.delenv(name, raising=False)
    for name in ("AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_SSO", "AWS_ENDPOINT_URL_SSO_OIDC"):
        monkeypatch.setenv(name, "https://untrusted.invalid")
    monkeypatch.setattr(URLLib3Session, "send", lambda *_: pytest.fail("Unexpected network"))
    cache_dir = str(tmp_path / "test-cache")
    monkeypatch.setattr(SSOTokenProvider, "_SSO_TOKEN_CACHE_DIR", cache_dir)
    loader = SSOTokenLoader(cache=JSONFileCache(cache_dir))

    def save(**fields):
        entry = {"startUrl": PORTAL, "region": REGION, "accessToken": BEARER, "expiresAt": _when(2)}
        loader.save_token(PORTAL, {**entry, **fields}, session_name=NAME)
        return loader

    return save


def test_named_sessions_filter_unsafe_and_unrelated_fields(monkeypatch):
    issuer = "https://identitycenter.amazonaws.com/ssoins-1234567890abcdef"
    regional = "https://ssoins-1234567890abcdef.eu-west-1.portal.amazonaws.com"
    dual = "https://ssoins-1234567890abcdef.portal.us-east-1.app.aws"
    rows = {
        NAME: {**SETTINGS, "unrelated": BEARER, "endpoint_url": "https://untrusted.invalid"},
        "issuer": {
            **SETTINGS,
            "sso_start_url": issuer,
            "sso_registration_scopes": "sso:account:access",
        },
        "regional": {"sso_start_url": regional, "sso_region": "eu-west-1"},
        "dual": {**SETTINGS, "sso_start_url": dual},
        "portal": {**SETTINGS, "sso_start_url": "https://d-1234567890.awsapps.com/start/#/"},
        "malformed": None,
        "--bad": SETTINGS,
        "unsafe\nname": SETTINGS,
        "wrong-region": {**SETTINGS, "sso_start_url": regional},
        "no-region": {"sso_start_url": PORTAL},
        "fake": {**SETTINGS, "sso_region": "us-fake-1"},
        "other-scope": {**SETTINGS, "sso_registration_scopes": "other:access"},
    }
    for index, url in enumerate(
        [
            "http://team.awsapps.com/start",
            "https://team.awsapps.com.evil.invalid/start",
            "https://user@team.awsapps.com/start",
            "https://team.awsapps.com:443/start",
            PORTAL + "?next=anything",
            PORTAL + "#/callback",
            PORTAL + "/#/callback",
            PORTAL + "/#/next",
            "https://example.invalid/start/#/",
            issuer + "/more",
        ]
    ):
        rows[f"bad-{index}"] = {**SETTINGS, "sso_start_url": url}
    session = Mock(full_config={"profiles": {"legacy": SETTINGS}, "sso_sessions": rows})
    monkeypatch.setattr(discover, "get_session", lambda: session)
    assert discover.sessions() == {
        NAME: SETTINGS,
        "issuer": rows["issuer"],
        "regional": rows["regional"],
        "dual": rows["dual"],
        "portal": rows["portal"],
    }
    session.create_client.assert_not_called()


def test_real_provider_refresh_and_selected_role_pages_only(isolated, monkeypatch, capsys, caplog):
    loader = isolated(
        expiresAt=_when(-1),
        clientId="test-client",
        clientSecret="test-client-credential",
        registrationExpiresAt=_when(2),
        refreshToken="test-refresh",
    )
    fresh = "synthetic-refreshed-token"
    assert discover.sessions() == {NAME: SETTINGS}
    sdk_client = Session.create_client
    stubs = []

    def create(session, service_name, **kwargs):
        client = sdk_client(session, service_name, **kwargs)
        assert kwargs["config"].ignore_configured_endpoint_urls is True
        assert client.meta.config.signature_version == UNSIGNED
        stub = Stubber(client)
        if service_name == "sso-oidc":
            assert client.meta.endpoint_url == f"https://oidc.{REGION}.amazonaws.com"
            stub.add_response(
                "create_token",
                {"accessToken": fresh, "expiresIn": 3600, "refreshToken": "test-rotated"},
                {
                    "clientId": "test-client",
                    "clientSecret": "test-client-credential",
                    "grantType": "refresh_token",
                    "refreshToken": "test-refresh",
                },
            )
        else:
            assert service_name == "sso"
            assert client.meta.endpoint_url == f"https://portal.sso.{REGION}.amazonaws.com"
            req = {"accountId": ACCOUNT, "accessToken": fresh, "maxResults": 100}
            row = {"accountId": ACCOUNT, "roleName": "Reader"}
            stub.add_response("list_account_roles", {"roleList": [row], "nextToken": "page"}, req)
            stub.add_response(
                "list_account_roles",
                {"roleList": [row, {**row, "roleName": "Installer"}]},
                {**req, "nextToken": "page"},
            )
            stub.add_client_error(
                "list_account_roles",
                service_error_code="ResourceNotFoundException",
                expected_params={**req, "accountId": SECOND},
            )
        stub.activate()
        stubs.append(stub)
        return client

    monkeypatch.setattr(Session, "create_client", create)
    assert discover.roles(NAME, [ACCOUNT, SECOND, ACCOUNT], expected=SETTINGS) == {
        ACCOUNT: ["Installer", "Reader"],
        SECOND: [],
    }
    assert len(stubs) == 2
    for stub in stubs:
        stub.assert_no_pending_responses()
    assert loader(PORTAL, session_name=NAME)["refreshToken"] == "test-rotated"
    output = capsys.readouterr()
    for marker in [BEARER, fresh, "test-refresh", "test-rotated", "test-client-credential"]:
        assert marker not in output.out + output.err + caplog.text


@pytest.mark.parametrize(
    "change",
    [
        None,
        {"expiresAt": "2001-01-01T00:00:00Z"},
        {"region": "eu-west-1"},
        {"startUrl": "https://other.awsapps.com/start"},
    ],
)
def test_missing_expired_or_reassigned_session_needs_authorized_login(
    isolated, monkeypatch, change
):
    if change is not None:
        isolated(**change)
    monkeypatch.setattr(Session, "create_client", lambda *_a, **_kw: pytest.fail("No valid token"))
    with pytest.raises(UnauthorizedSSOTokenError):
        discover.roles(NAME, [ACCOUNT])


def test_invalid_target_or_changed_approval_never_opens_session(monkeypatch):
    monkeypatch.setattr(discover, "token_provider", lambda *_: pytest.fail("Unexpected token use"))
    assert discover.roles(NAME, []) == {}
    with pytest.raises(FleetManagerError, match="12-digit"):
        discover.roles(NAME, [ACCOUNT, "not-an-account"])
    with pytest.raises(FleetManagerError):
        discover.roles("unknown", [ACCOUNT])
    with pytest.raises(FleetManagerError):
        discover.roles(NAME, [ACCOUNT], expected={**SETTINGS, "sso_region": "us-west-1"})


@pytest.mark.parametrize(
    "pages",
    [
        [{"roleList": [{"accountId": SECOND, "roleName": "Admin"}]}],
        [{"roleList": [{"roleName": "Admin"}]}],
        [{"roleList": [{"accountId": ACCOUNT, "roleName": "bad\nrole"}]}],
        [{"roleList": [{"accountId": ACCOUNT, "roleName": "a" * 33}]}],
        [{"roleList": "malformed"}],
        [{"roleList": [], "nextToken": "again"}] * 2,
        [{"roleList": [], "nextToken": 1}],
        [
            {"roleList": [], "nextToken": "more"},
            ClientError({"Error": {"Code": "ResourceNotFoundException"}}, "ListAccountRoles"),
        ],
        [
            ClientError(
                {"Error": {"Code": "TooManyRequestsException", "Message": BEARER}},
                "ListAccountRoles",
            )
        ],
    ],
)
def test_malformed_ambiguous_or_incomplete_discovery_fails_closed(isolated, monkeypatch, pages):
    isolated()
    client = Mock()
    client.list_account_roles.side_effect = pages
    monkeypatch.setattr(Session, "create_client", lambda *_a, **_kw: client)
    with pytest.raises(FleetManagerError, match="Could not verify") as caught:
        discover.roles(NAME, [ACCOUNT])
    assert BEARER not in str(caught.value)
    client.get_role_credentials.assert_not_called()


def test_unauthorized_service_response_requests_login_without_echoing_error(isolated, monkeypatch):
    isolated()
    client = Mock()
    client.list_account_roles.side_effect = ClientError(
        {"Error": {"Code": "UnauthorizedException", "Message": BEARER}}, "ListAccountRoles"
    )
    monkeypatch.setattr(Session, "create_client", lambda *_a, **_kw: client)
    with pytest.raises(UnauthorizedSSOTokenError) as caught:
        discover.roles(NAME, [ACCOUNT])
    assert BEARER not in str(caught.value)

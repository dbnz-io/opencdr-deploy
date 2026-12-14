from types import SimpleNamespace

import pytest
from botocore.exceptions import (
    ClientError,
    SSOTokenLoadError,
    TokenRetrievalError,
    UnauthorizedSSOTokenError,
)

from opencdr_deploy import guided_wizard as wizard
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.wizard_draft import Draft

PROFILE = "opencdr-prod"
SOURCE = "organization-sso"
ACCOUNT = "111111111111"
OTHER_ACCOUNT = "222222222222"
AWS = "/fixture/bin/aws"
SSO_PROFILE = {
    "sso_session": "fixture-session",
    "sso_account_id": ACCOUNT,
    "sso_role_name": "Installer",
}
SSO_SESSION = {
    "sso_start_url": "https://fixture.awsapps.com/start",
    "sso_region": "us-east-1",
}


def aws_error(code):
    return ClientError(
        {"Error": {"Code": code, "Message": "Fixture error"}},
        "GetCallerIdentity",
    )


def fake_aws(
    monkeypatch,
    *,
    outcomes,
    answers,
    profiles=None,
    aws_path=AWS,
    login_exit=0,
):
    events = []
    prompts = []
    sessions = []
    remaining = iter(outcomes)
    responses = iter(answers)

    def session_for(*, profile_name):
        events.append(("session", profile_name))
        outcome = next(remaining)

        def read_identity():
            events.append(("identity", profile_name))
            if isinstance(outcome, Exception):
                raise outcome
            return {"Account": outcome}

        def client(service, **_):
            assert service == "sts"
            return SimpleNamespace(get_caller_identity=read_identity)

        session = SimpleNamespace(client=client)
        sessions.append(session)
        return session

    def answer(prompt):
        prompts.append(prompt)
        return next(responses)

    def launch(argv, *, check, **_):
        assert not check
        events.append(("login", tuple(argv)))
        return SimpleNamespace(returncode=login_exit)

    full_config = {
        "profiles": {PROFILE: SSO_PROFILE} if profiles is None else profiles,
        "sso_sessions": {"fixture-session": SSO_SESSION},
    }
    monkeypatch.setattr(wizard.boto3, "Session", session_for)
    monkeypatch.setattr(wizard, "get_session", lambda: SimpleNamespace(full_config=full_config))
    monkeypatch.setattr(wizard.shutil, "which", lambda name: aws_path if name == "aws" else None)
    monkeypatch.setattr(wizard.subprocess, "run", launch)
    monkeypatch.setattr("builtins.input", answer)
    return SimpleNamespace(events=events, sessions=sessions, prompts=prompts)


@pytest.mark.parametrize(
    "error",
    [
        UnauthorizedSSOTokenError(),
        SSOTokenLoadError(error_msg="Missing cached token"),
        TokenRetrievalError(provider="sso", error_msg="Token has expired and refresh failed"),
        aws_error("ExpiredToken"),
        aws_error("ExpiredTokenException"),
    ],
)
def test_sso_login_refreshes_the_selected_profile_in_the_same_wizard(monkeypatch, error):
    fixture = fake_aws(monkeypatch, outcomes=[error, ACCOUNT], answers=["yes", "yes"])

    session, account = wizard.identity_input(PROFILE, required=True)

    assert account == ACCOUNT
    assert session is fixture.sessions[1]
    assert fixture.sessions[0] is not session
    assert fixture.events == [
        ("session", PROFILE),
        ("identity", PROFILE),
        ("login", (AWS, "sso", "login", "--profile", PROFILE)),
        ("session", PROFILE),
        ("identity", PROFILE),
    ]
    assert fixture.prompts[0].startswith(f"Allow AWS checks using profile {PROFILE}?")
    assert fixture.prompts[1].startswith(f"Open AWS sign-in for profile {PROFILE} now?")


@pytest.mark.parametrize("static_on_source", [False, True])
def test_chained_role_logs_in_with_sso_source_and_checks_selected_profile(
    monkeypatch, static_on_source
):
    intermediate_settings = {}
    login_profile = SOURCE
    if static_on_source:
        intermediate_settings = {
            **SSO_PROFILE,
            "aws_access_key_id": "test-only",
            "aws_secret_access_key": "test-only",
        }
        login_profile = "parent-role"
    fixtures = fake_aws(
        monkeypatch,
        outcomes=[UnauthorizedSSOTokenError(), ACCOUNT],
        answers=["yes", "yes"],
        profiles={
            PROFILE: {
                "role_arn": f"arn:aws:iam::{ACCOUNT}:role/Deployment",
                "source_profile": "parent-role",
            },
            "parent-role": {
                **intermediate_settings,
                "role_arn": f"arn:aws:iam::{ACCOUNT}:role/Operator",
                "source_profile": SOURCE,
            },
            SOURCE: SSO_PROFILE,
        },
    )

    assert wizard.identity_input(PROFILE, required=True, expected=ACCOUNT)[1] == ACCOUNT
    assert fixtures.prompts[1].startswith(f"Open AWS sign-in for profile {login_profile} now?")
    assert fixtures.events == [
        ("session", PROFILE),
        ("identity", PROFILE),
        ("login", (AWS, "sso", "login", "--profile", login_profile)),
        ("session", PROFILE),
        ("identity", PROFILE),
    ]


@pytest.mark.parametrize(
    ("error", "profiles"),
    [
        (aws_error("AccessDenied"), {PROFILE: SSO_PROFILE}),
        (TokenRetrievalError(provider="another", error_msg="Unavailable"), {PROFILE: SSO_PROFILE}),
        (aws_error("ExpiredToken"), {PROFILE: {"credential_process": "/fixture/provider"}}),
    ],
)
def test_unrelated_aws_errors_do_not_trigger_sso(monkeypatch, error, profiles):
    fixture = fake_aws(monkeypatch, outcomes=[error], answers=["yes", "no"], profiles=profiles)

    with pytest.raises(FleetManagerError, match="could not be verified"):
        wizard.identity_input(PROFILE, required=True)

    assert fixture.events == [("session", PROFILE), ("identity", PROFILE)]
    assert not any("Open AWS sign-in" in prompt for prompt in fixture.prompts)


def test_sso_login_needs_consent(monkeypatch):
    fixture = fake_aws(
        monkeypatch,
        outcomes=[UnauthorizedSSOTokenError()],
        answers=["yes", "no", "no"],
    )

    with pytest.raises(FleetManagerError, match="could not be verified"):
        wizard.identity_input(PROFILE, required=True)

    assert fixture.events == [("session", PROFILE), ("identity", PROFILE)]
    assert fixture.prompts[1].startswith(f"Open AWS sign-in for profile {PROFILE} now?")


def test_missing_aws_cli_keeps_manual_login_and_retry_available(monkeypatch, capsys):
    fixture = fake_aws(
        monkeypatch,
        outcomes=[UnauthorizedSSOTokenError(), ACCOUNT],
        answers=["yes", "yes"],
        aws_path=None,
    )

    assert wizard.identity_input(PROFILE, required=True)[1] == ACCOUNT
    assert not any(action == "login" for action, _ in fixture.events)
    assert "AWS CLI" in capsys.readouterr().out
    assert fixture.prompts[1].startswith("Retry AWS identity verification")


def test_failed_login_does_not_count_as_verified_aws_access(monkeypatch, capsys):
    fixture = fake_aws(
        monkeypatch,
        outcomes=[UnauthorizedSSOTokenError()],
        answers=["yes", "yes", "no"],
        login_exit=1,
    )

    with pytest.raises(FleetManagerError, match="could not be verified"):
        wizard.identity_input(PROFILE, required=True)

    assert fixture.events == [
        ("session", PROFILE),
        ("identity", PROFILE),
        ("login", (AWS, "sso", "login", "--profile", PROFILE)),
    ]
    output = capsys.readouterr().out
    assert "AWS verified account" not in output
    assert fixture.prompts[-1].startswith("Retry AWS identity verification")


def test_login_cannot_replace_the_original_draft_account(tmp_path, monkeypatch):
    fixture = fake_aws(
        monkeypatch,
        outcomes=[UnauthorizedSSOTokenError(), OTHER_ACCOUNT],
        answers=["yes", "yes"],
    )

    with Draft.open(tmp_path / "registry.json", fleet=True) as draft, wizard.recording(draft):
        wizard.save_answer(f"verified-account/{PROFILE}", ACCOUNT)
        with pytest.raises(FleetManagerError, match="now points to a different account"):
            wizard.identity_input(PROFILE, required=True)
        assert wizard.saved_answer(f"verified-account/{PROFILE}") == ACCOUNT

    assert [action for action, _ in fixture.events].count("login") == 1

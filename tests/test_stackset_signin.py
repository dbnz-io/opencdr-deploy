"""Offline coverage of StackSet sign-in, read failure and retry boundaries."""

import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from botocore import exceptions as sdk
from test_guided_recovery import rollout, staged  # noqa: F401
from test_stackset_deploy import ADMIN, REGION, Provider, install

from opencdr_deploy import guided_recovery as recovery
from opencdr_deploy import guided_wizard as wizard
from opencdr_deploy import sso_access, stackset_read
from opencdr_deploy import stackset_deploy as deploy
from opencdr_deploy.fleet_api import FleetManagerError

PRIVATE = "DO-NOT-SHOW"


def _client(code, operation="GetCallerIdentity"):
    return sdk.ClientError({"Error": {"Code": code, "Message": PRIVATE}}, operation)


def _capture(error, profile="core"):
    with (
        pytest.raises(stackset_read.StackSetReadError) as raised,
        stackset_read.checking(
            profile, {"account_id": ADMIN, "region": REGION}, "sts:GetCallerIdentity"
        ),
    ):
        raise error
    message = str(raised.value)
    assert ADMIN in message and REGION in message and PRIVATE not in message
    return message


@pytest.mark.parametrize(
    ("error", "label"),
    [
        (_client("ExpiredTokenException"), "temporary credentials expired"),
        (_client("AccessDenied", "AssumeRole"), "sts:AssumeRole"),
        (_client("ThrottlingException"), "throttled"),
        (_client(PRIVATE, PRIVATE), "could not complete this read"),
        (sdk.NoCredentialsError(), "credentials are missing"),
        (sdk.ProfileNotFound(profile=PRIVATE), "profile not found"),
        (sdk.ReadTimeoutError(endpoint_url=PRIVATE), "network"),
        (sdk.EndpointConnectionError(endpoint_url=PRIVATE), "network"),
        (
            sdk.TokenRetrievalError(provider="external", error_msg=PRIVATE),
            "could not complete this read",
        ),
    ],
)
def test_non_sso_diagnoses_never_offer_login(error, label, monkeypatch):
    monkeypatch.setattr(wizard, "_sso_source_profile", lambda profile: None)
    message = _capture(error)
    assert label in message and "aws sso login" not in message


def test_source_profile_is_shell_quoted_and_invalid_names_are_hidden(monkeypatch):
    config = {
        "profiles": {
            "core": {"role_arn": "role", "source_profile": "team login"},
            "team login": {"sso_session": "team"},
        }
    }
    monkeypatch.setattr(wizard, "get_session", lambda: SimpleNamespace(full_config=config))
    error = sdk.SSOTokenLoadError(error_msg=PRIVATE)
    assert "aws sso login --profile 'team login'" in _capture(error)
    assert "aws sso login" not in _capture(error, "bad\n" + PRIVATE)


def test_managed_member_session_no_alias_in_command(monkeypatch):
    alias = sso_access._alias("team", {}, ADMIN, "Operator")
    monkeypatch.setattr(sso_access, "session_name", lambda _: "team")
    error = sdk.TokenRetrievalError(provider="sso", error_msg=PRIVATE)
    result = _capture(error, alias)
    assert "aws sso login --sso-session team" in result
    assert "Operator" in result and alias not in result
    monkeypatch.setattr(sso_access, "session_name", Mock(side_effect=FleetManagerError(PRIVATE)))
    result = _capture(error, alias)
    assert "saved SSO session" in result and alias not in result and "aws sso login" not in result


@pytest.mark.parametrize("operation", ["DescribeStackSetOperation", "ListStackSetOperationResults"])
def test_denied_stackset_read_has_exact_action(tmp_path, operation):
    aws = Provider()
    _, args = install(tmp_path, aws)
    error = _client("AccessDeniedException", operation)
    if operation == "DescribeStackSetOperation":
        aws.cfn.describe_stack_set_operation.side_effect = error
    else:
        aws.cfn.list_stack_set_operation_results.side_effect = [
            {"Summaries": [], "NextToken": "page"},
            error,
        ]
    with pytest.raises(stackset_read.StackSetReadError) as raised:
        deploy.observe(args, aws.session)
    assert f"cloudformation:{operation}" in str(raised.value)
    assert "AccessDeniedException" in str(raised.value) and PRIVATE not in str(raised.value)


@pytest.mark.parametrize("outcome", ["success", "expired-again", "changed-account", "login-failed"])
def test_interactive_signin_reopens_pinned_observation_at_most_once(tmp_path, monkeypatch, outcome):
    aws = Provider()
    _, args = install(tmp_path, aws)
    aws.cfn.reset_mock()
    original = args.plan.read_bytes()
    stale = Provider()
    stale.sts.get_caller_identity.side_effect = sdk.UnauthorizedSSOTokenError()
    if outcome == "expired-again":
        aws.sts.get_caller_identity.side_effect = sdk.UnauthorizedSSOTokenError()
    if outcome == "changed-account":
        aws.sts.get_caller_identity.return_value["Account"] = "222222222222"
    sessions = Mock(side_effect=[stale.session, aws.session])
    monkeypatch.setattr(deploy, "open_session", sessions)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(wizard, "_sso_source_profile", lambda profile: "login")
    monkeypatch.setattr(wizard.shutil, "which", lambda _: "/fixture/aws")
    ask = Mock(return_value="yes")
    login = Mock(return_value=SimpleNamespace(returncode=int(outcome == "login-failed")))
    monkeypatch.setattr(wizard, "ask_yes_no", ask)
    monkeypatch.setattr(wizard.subprocess, "run", login)
    if outcome == "success":
        observed = recovery.observe_for_removal(args, dry_run=False)
        assert observed["deployment_verified"]
    else:
        with pytest.raises(FleetManagerError):
            recovery.observe_for_removal(args, dry_run=False)
        aws.cfn.describe_stack_set.assert_not_called()
    ask.assert_called_once()
    login.assert_called_once_with(
        ["/fixture/aws", "sso", "login", "--profile", "login"], check=False
    )
    assert sessions.call_count == (1 if outcome == "login-failed" else 2)
    assert all(call.kwargs["profile_name"] == args.profile for call in sessions.call_args_list)
    aws.cfn.create_stack_instances.assert_not_called()
    aws.cfn.delete_stack_instances.assert_not_called()
    assert args.plan.read_bytes() == original


@pytest.mark.parametrize("stage", ["session", "principal", "fleet"])
def test_recovery_identifies_which_profile_requires_login(request, monkeypatch, stage):
    env = request.getfixturevalue("staged")
    account = env.failed[0]
    original = deploy.open_session
    monkeypatch.setattr(wizard, "_sso_source_profile", lambda p: p)

    def factory(**kwargs):
        session = original(**kwargs)
        if stage != "fleet" and kwargs["profile_name"] == env.profiles[account]:
            sts = session.client("sts", config=deploy.CONFIG)
            effects = [sdk.UnauthorizedSSOTokenError()]
            if stage == "principal":
                effects.insert(0, sts.get_caller_identity.return_value)
            sts.get_caller_identity.side_effect = effects
        return session

    monkeypatch.setattr(deploy, "open_session", factory)
    if stage == "fleet":
        monkeypatch.setattr(
            recovery.guide, "fleet_verified", Mock(side_effect=sdk.UnauthorizedSSOTokenError())
        )
        account = env.config["fleet"]["account_id"]
        profile = env.config["fleet"]["profile"]
    else:
        profile = env.profiles[account]
    with pytest.raises(stackset_read.StackSetReadError) as raised:
        agent = recovery.Recovery(env.args, env.config, env.profiles, env.current)
        agent._live()
    assert account in str(raised.value) and f"aws sso login --profile {profile}" in str(
        raised.value
    )
    env.ensure.assert_not_called()
    env.admin.cfn.delete_stack_instances.assert_not_called()

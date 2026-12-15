"""Exercise the real removal CLI and StackSet observer with offline AWS failures."""

import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError, UnauthorizedSSOTokenError
from test_stackset_deploy import ADMIN, REGION, Provider, args_for, release, reviewed_args

from opencdr_deploy import cli
from opencdr_deploy import guided_wizard as wizard
from opencdr_deploy import partial_core as core
from opencdr_deploy import stackset_deploy as deploy
from opencdr_deploy.installation_inventory import Installation

PROFILE = "opencdr-prod"
PRIVATE = "sensitive-provider-detail"
PIN = "0123456789abcdef" * 4
REF = "rollout-" + PIN[:12]
ARGS = ["remove", "core", "--name", REF, "--aws"]
RECHECK = "ocdr " + " ".join([*ARGS, "--dry-run"])


@pytest.fixture
def invoke(tmp_path, monkeypatch, capsys):
    # Pass a real pinned native plan through the observer, substituting only
    # the surrounding local rollout and AWS clients.
    aws = Provider()
    artifact = release(tmp_path / "release")
    plan = deploy.plan(args_for(artifact, stage="prod"), aws.session)
    native = reviewed_args(tmp_path / "native.json", plan, artifact)
    native.profile = PROFILE
    row = Installation(
        part="core",
        name=REF,
        account_id=None,
        region=REGION,
        profile=PROFILE,
        stage="prod",
        source="partial",
        status="Unfinished StackSet",
        path=tmp_path / "child.json",
        plan_sha256=PIN,
    )
    config = {"core": {"profile": PROFILE, "release_sha256": core.restore.RELEASE}}
    child = SimpleNamespace(plan=row.path, plan_sha256=PIN)
    monkeypatch.setattr(cli, "DEFAULT_REGISTRY", tmp_path / "registry.json")
    monkeypatch.setattr(core, "candidates", lambda registry: [row])
    monkeypatch.setattr(core, "_source", lambda selected: (child, config, native))
    monkeypatch.setattr(deploy, "open_session", Mock(return_value=aws.session))
    aws.sts.reset_mock()
    aws.cfn.reset_mock()
    config_path = tmp_path / "config"
    config_path.write_text(
        f"[profile {PROFILE}]\nsso_session = fixture\nsso_account_id = {ADMIN}\n"
        "sso_role_name = Operator\n[sso-session fixture]\nsso_region = us-east-1\n"
        "sso_start_url = https://fixture.awsapps.com/start\n"
    )
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config_path))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-credentials"))
    monkeypatch.setenv("NO_COLOR", "1")
    forbidden = Mock(side_effect=AssertionError("Unexpected prompt, login or removal"))
    monkeypatch.setattr(wizard.subprocess, "run", forbidden)
    monkeypatch.setattr("builtins.input", forbidden)
    monkeypatch.setattr(core, "_remove", forbidden)
    monkeypatch.setattr(core.flow, "Recovery", forbidden)

    def run(error, *, dry_run):
        ask = Mock(return_value="no")
        monkeypatch.setattr(wizard, "ask_yes_no", ask)
        monkeypatch.setattr(wizard.shutil, "which", lambda _: "/fixture/bin/aws")
        monkeypatch.setattr(sys.stdin, "isatty", lambda: not dry_run)
        monkeypatch.setattr(sys.stdout, "isatty", lambda: not dry_run)
        if isinstance(error, ClientError) and error.operation_name == "DescribeStackSet":
            aws.cfn.describe_stack_set.side_effect = error
        else:
            aws.sts.get_caller_identity.side_effect = error
        result = cli.main(ARGS + (["--dry-run"] if dry_run else []))
        out, err = capsys.readouterr()
        assert result == 1 and (out + err).count("ERROR:") == 1, (out, err)
        assert PRIVATE not in out + err
        aws.sts.get_caller_identity.assert_called_once()
        forbidden.assert_not_called()
        if not dry_run and wizard.regional_preflight.sign_in_expired(error):
            ask.assert_called_once()
            assert PROFILE in ask.call_args.args[0]
        else:
            ask.assert_not_called()
        return " ".join(err.split())

    return run


@pytest.mark.parametrize("dry_run", [False, True])
@pytest.mark.parametrize(
    "error",
    [
        UnauthorizedSSOTokenError(),
        ClientError({"Error": {"Code": "ExpiredToken", "Message": PRIVATE}}, "GetCallerIdentity"),
    ],
)
def test_expired_sso_shows_profile_and_read_only_recheck(invoke, error, dry_run):
    message = invoke(error, dry_run=dry_run)
    assert "SSO" in message
    assert f"aws sso login --profile {PROFILE}" in message
    assert RECHECK in message


def test_denied_read_identifies_action_without_requesting_sign_in(invoke):
    error = ClientError({"Error": {"Code": "AccessDenied", "Message": PRIVATE}}, "DescribeStackSet")
    message = invoke(error, dry_run=False)
    assert "DescribeStackSet" in message
    assert "aws sso login" not in message

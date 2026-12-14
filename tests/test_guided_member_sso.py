"""Offline interaction tests for multi-account Core verification."""

from types import SimpleNamespace

import pytest
from botocore.exceptions import UnauthorizedSSOTokenError

from opencdr_deploy import guided_member_sso as flow
from opencdr_deploy import guided_wizard as wizard
from opencdr_deploy import regional_wizard as regional
from opencdr_deploy import sso_access, sso_discovery
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.wizard_draft import Draft

A, B, C = "111111111111", "222222222222", "333333333333"
SESSION = "team"
HOME = "us-east-1"
SETTINGS = {"sso_start_url": "https://d-1234567890.awsapps.com/start/#/", "sso_region": HOME}


@pytest.fixture
def config(monkeypatch):
    sessions = {SESSION: SETTINGS, "alternate": {**SETTINGS, "sso_region": "us-east-2"}}
    local = SimpleNamespace(
        full_config={"profiles": {"admin": {"sso_session": SESSION}}, "sso_sessions": sessions}
    )
    monkeypatch.setattr(flow, "available_sessions", lambda: sessions)
    monkeypatch.setattr(sso_discovery, "sessions", lambda: sessions)
    monkeypatch.setattr(wizard, "get_session", lambda: local)
    monkeypatch.setattr(sso_access, "get_session", lambda: local)
    monkeypatch.setattr(wizard.terminal_ui, "interactive", lambda: False)
    monkeypatch.setattr(
        sso_discovery, "roles", lambda *_a, **_kw: pytest.fail("Unexpected SSO discovery")
    )
    monkeypatch.setattr(
        regional.guide, "own_session", lambda *_: pytest.fail("Unexpected member credentials")
    )
    return sessions


def answers(monkeypatch, *replies):
    pending = list(replies)
    prompts = []

    def respond(prompt):
        prompts.append(prompt)
        assert pending, prompt
        return pending.pop(0)

    monkeypatch.setattr("builtins.input", respond)
    return prompts


def test_profiles_or_pause_avoid_search(config, monkeypatch):
    answers(monkeypatch, "Use named AWS profiles")
    assert flow.choose([A, B], "admin", {}) is None
    answers(monkeypatch, "/exit")
    with pytest.raises(EOFError):
        flow.choose([A, B], "admin", {})
    assert flow.choose([], "admin", {}) is None


def test_common_choices_and_missing_assignment(config, monkeypatch, capsys):
    prompts = answers(monkeypatch, "1", "CoreOperator", "1")

    def assigned(name, accounts, *, expected):
        assert name == SESSION and expected == SETTINGS and accounts == [A, B, C]
        assert len(prompts) == 1
        return {A: ["Admin", "CoreOperator"], B: ["Admin", "CoreOperator"], C: []}

    monkeypatch.setattr(sso_discovery, "roles", assigned)
    result = flow.choose([A, B, C], "admin", {})
    assert result == {a: sso_access.profile_for(SESSION, a, "CoreOperator") for a in (A, B)}
    assert len(prompts) == 3
    output = capsys.readouterr().out
    assert "No assigned SSO role" in output and C in output
    assert "ocdr-sso-" not in output and "awsapps.com" not in output


def test_per_account_review_and_fallback(config, monkeypatch):
    choices = ["Limited", "Operator"]
    monkeypatch.setattr(sso_discovery, "roles", lambda *a, **kw: {A: choices, B: choices, C: []})
    answers(monkeypatch, "1", "individual", "Operator", "Limited", "1")
    result = flow.choose([A, B, C], "admin", {C: "legacy"})
    assert result == {
        A: sso_access.profile_for(SESSION, A, "Operator"),
        B: sso_access.profile_for(SESSION, B, "Limited"),
        C: "legacy",
    }


def test_change_or_decline_role_does_not_open_member_session(config, monkeypatch):
    monkeypatch.setattr(sso_discovery, "roles", lambda *_a, **_kw: {A: ["Limited"]})
    answers(monkeypatch, "1", "change", "2", "profiles")
    assert flow.choose([A], "admin", {}) == {}


@pytest.mark.parametrize("consent", ["yes", "no"])
def test_expired_session_offers_one_named_login(config, monkeypatch, consent):
    attempts, logins = [], []

    def expired(*args, **kwargs):
        attempts.append(args)
        raise UnauthorizedSSOTokenError()

    def run(cmd, *, check, env):
        assert not check and env["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"] == "true"
        logins.append(cmd)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(sso_discovery, "roles", expired)
    monkeypatch.setattr(wizard.shutil, "which", lambda _: "/bin/aws")
    monkeypatch.setattr(wizard.subprocess, "run", run)
    answers(monkeypatch, "1", consent)
    assert flow.choose([A], "admin", {}) is None
    assert len(attempts) == (2 if consent == "yes" else 1)
    expected = ["/bin/aws", "sso", "login", "--sso-session", SESSION]
    assert logins == ([expected] if consent == "yes" else [])


def test_resume_after_login_uses_approved_role_only(config, monkeypatch, tmp_path, capsys):
    alias = sso_access.profile_for(SESSION, A, "Installer")
    account = {"profile": alias, "account_id": A, "region": HOME}
    opened, logins = [], []

    def session(target):
        opened.append(target)
        if len(opened) == 2:
            raise UnauthorizedSSOTokenError()
        return object()

    monkeypatch.setattr(wizard, "login_sso_session", lambda name: logins.append(name) or True)
    monkeypatch.setattr(regional.guide, "own_session", session)
    monkeypatch.setattr(wizard, "selected_profile", lambda *_: pytest.fail("unexpected prompt"))
    path = tmp_path / "registry.json"
    with Draft.open(path) as draft, wizard.recording(draft):
        assert regional._member_profile(A, [], HOME, alias) == alias
    with Draft.open(path) as draft, wizard.recording(draft):
        assert list(draft.answers.values()) == [alias]
        assert regional._member_profile(A, [], HOME, None) == alias
    assert opened == [account] * 3 and logins == [SESSION]
    output = capsys.readouterr().out
    assert "SSO · Installer" in output and alias not in output


def test_verification_failure_falls_back_only_for_that_account(config, monkeypatch, capsys):
    alias = sso_access.profile_for(SESSION, A, "Operator")

    def wrong(target):
        if target["profile"] == alias:
            raise FleetManagerError("private error")

    monkeypatch.setattr(regional.guide, "own_session", wrong)
    monkeypatch.setattr(wizard, "selected_profile", lambda *_, **kw: "alternative")
    assert regional._member_profile(A, [], HOME, alias) == "alternative"
    output = capsys.readouterr().out
    assert "private error" not in output and alias not in output


@pytest.mark.parametrize("shared_sso", [True, False])
def test_deployment_account_can_use_its_verified_role(config, monkeypatch, capsys, shared_sso):
    profile = sso_access.profile_for(SESSION, A, "Deployment") if shared_sso else "admin"
    opened = []
    monkeypatch.setattr(regional.guide, "own_session", lambda target: opened.append(target))
    monkeypatch.setattr(
        wizard, "selected_profile", lambda *_a, **_kw: pytest.fail("unexpected profile prompt")
    )
    assert regional._member_profile(A, ["admin"], HOME, profile) == profile
    assert opened == [{"account_id": A, "profile": profile, "region": HOME}]
    output = capsys.readouterr().out
    assert "separate member role" not in output and f"Verified {A}" in output


def test_admin_target_suggests_existing_profile_for_that_account_only(config, monkeypatch, capsys):
    admin = {"profile": "admin", "account_id": A, "region": HOME}
    unit = "ou-abcd-12345678"
    org = {"target_account_ids": [A, B], "organizational_unit_ids": [unit]}
    config.clear()
    seen = []

    def verify(target):
        seen.append((target["account_id"], target["profile"]))
        return object()

    reader = SimpleNamespace(
        list_parents=lambda **_: {"Parents": [{"Type": "ORGANIZATIONAL_UNIT", "Id": unit}]}
    )
    monkeypatch.setattr(regional.guide, "own_session", verify)
    monkeypatch.setattr(regional, "aws_client", lambda *_: reader)
    monkeypatch.setattr(regional, "_profile_hints", lambda *_: {B: "member"})
    prompts = answers(monkeypatch, "1")
    profiles, _ = regional._profiles_and_parents(
        admin, org, ["admin", "member"], HOME, admin, streamlined=True
    )
    assert profiles == {A: "admin", B: "member"}
    assert seen == [(A, "admin"), (A, "admin"), (B, "member")]
    assert len(prompts) == 1 and prompts[0].startswith("Member access")
    assert "different role" not in capsys.readouterr().out


@pytest.mark.parametrize("choice", ["skip", "2"])
def test_member_profile_can_be_skipped_by_name_or_number(config, monkeypatch, capsys, choice):
    answers(monkeypatch, choice)
    profiles = ["admin"]
    assert regional._member_profile(A, profiles, HOME, None) is None
    assert "2. Skip this account" in capsys.readouterr().out
    assert profiles == ["admin"]


def test_skip_is_a_selectable_member_only_menu_item(config, monkeypatch):
    menus = []
    monkeypatch.setattr(wizard.terminal_ui, "interactive", lambda: True)

    def select(label, options, **kwargs):
        menus.append(list(options))
        return str(len(options))

    monkeypatch.setattr(wizard.terminal_ui, "menu", select)
    assert regional._member_profile(B, ["admin", "workload"], HOME, None) is None
    assert wizard.selected_profile(["admin", "workload"]) == "workload"
    assert menus == [["admin", "workload", "Skip this account"], ["admin", "workload"]]

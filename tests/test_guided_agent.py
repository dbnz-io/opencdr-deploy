"""Exercise the no-file wizard with real signed Core reads on a fake transport."""

import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from test_existing_core import ACCOUNT, AGENT, ARN, REGION, ROLES, SSO, aws  # noqa: F401

from opencdr_deploy import cli, fleet_manager
from opencdr_deploy import guided_agent as agent
from opencdr_deploy import guided_install as guide
from opencdr_deploy import guided_registration as registration
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.installation_inventory import Installation

MISSING = (404, {"error_code": "agent_not_found", "request_id": "fixture"})
NAME = AGENT["agent_id"]
PROFILE = "security-admin"
FLEET = {
    "account_id": "111111111111",
    "profile": PROFILE,
    "region": REGION,
    "stage": "prod",
    "stack_id": "fleet-stack",
    "read_roles": dict(zip(("read", "poll", "detect"), ROLES, strict=True)),
    "source": "existing",
}


@pytest.fixture
def flow(aws, monkeypatch, tmp_path):  # noqa: F811
    tty = SimpleNamespace(isatty=lambda: True)
    monkeypatch.setattr(agent, "sys", SimpleNamespace(stdin=tty, stdout=tty))
    monkeypatch.setattr(agent.terminal_ui, "interactive", lambda: False)
    monkeypatch.setenv("NO_COLOR", "1")
    registry = tmp_path / "deployments.json"
    export = tmp_path / "agents" / NAME / "agent.json"
    posted = []
    remote = {}
    api = Mock()

    def request(method, path, body=None):
        if method == "GET":
            assert path == f"/v1/agents/{NAME}"
            return (200, {"agent": remote.copy()}) if remote else MISSING
        assert method == "POST" and path == "/v1/agents" and body == AGENT
        posted.append(body)
        remote.update(**body, rev=1)
        return 201, {"agent": remote.copy()}

    api.request.side_effect = request
    api.agents.side_effect = lambda: {
        "items": [{"agent": remote.copy()}] if remote else [],
        "next_token": None,
    }
    verify = Mock(return_value=(None, None, api))
    monkeypatch.setattr(agent.reuse, "verify", verify)
    resolve = Mock(return_value=FLEET)
    monkeypatch.setattr(agent.reuse, "resolve_target", resolve)
    monkeypatch.setattr(registration, "fleet_api", lambda *_: api)

    def run(*replies, options=(), saved=False):
        steps = iter(replies)

        def answer(prompt):
            reply = next(steps)
            return reply() if callable(reply) else reply

        monkeypatch.setattr("builtins.input", answer)
        search = [] if saved else ["--core-profile", "member", "--region", REGION]
        return cli.main(
            ["--registry", str(registry), "fleet", "agents", "register", *search, *options]
        )

    def manager(access="administrator"):
        saved = {
            "aws_profile": PROFILE,
            "region": REGION,
            "stage": "prod",
            "security_account_id": FLEET["account_id"],
            "access": access,
            "api_url": f"https://abcdefghij.execute-api.{REGION}.amazonaws.com/prod",
        }
        cli.save_registry(
            registry, {"version": 1, "deployments": {}, "fleet_managers": {"central": saved}}
        )

    return SimpleNamespace(
        run=run,
        registry=registry,
        export=export,
        posted=posted,
        remote=remote,
        api=api,
        aws=aws,
        verify=verify,
        resolve=resolve,
        manager=manager,
    )


def test_discover_and_generate_without_a_fleet_or_install_plan(flow, capsys):
    f = flow
    assert f.run("search", "1", "save") == 0
    assert f.export.stat().st_mode & 0o777 == 0o600
    assert fleet_manager._registration(str(f.export)) == AGENT
    assert not f.registry.exists() and not f.posted
    f.verify.assert_not_called()
    f.resolve.assert_not_called()
    assert f.aws.calls == ["/status", f.aws.feed]
    out = capsys.readouterr().out
    assert "Your agent file is ready" in out and str(f.export) in out
    assert "Sync accounts" not in out
    assert "never-export" not in out and "Fleet registration verified" not in out
    previous = f.export.stat().st_mtime_ns
    assert f.run("search", "1", "save") == 0
    assert f.export.stat().st_mtime_ns == previous


@pytest.mark.parametrize("kind", ["different", "link", "public"])
def test_never_overwrite_or_reuse_untrusted_output(flow, tmp_path, kind):
    path = tmp_path / "custom.json"
    if kind == "link":
        path.symlink_to(tmp_path / "other")
    else:
        guide.private_write(path, AGENT if kind == "public" else {"keep": True})
        if kind == "public":
            path.chmod(0o644)
    assert flow.run("search", "1", options=["--output", str(path)]) == 1
    if kind == "link":
        assert path.is_symlink() and not path.exists()
    else:
        assert json.loads(path.read_text()) == (AGENT if kind == "public" else {"keep": True})
    flow.verify.assert_not_called()


def test_bad_feed_does_not_generate_or_register(flow):
    flow.aws.page["schema_version"] = "unknown"
    assert flow.run("search", "1") == 1
    assert not flow.export.exists() and not flow.posted


def assert_sync_steps(output):
    text = " ".join(output.split())
    assert "Control Plane → Fleet → Deployments → Fleet Managers" in text
    assert f"Find the verified manager · {FLEET['account_id']} · {REGION} · prod" in text
    assert "Select Sync accounts next to Add AWS accounts" in text
    assert "Check the linked account count" in text
    assert "Fleet → Setup" not in text


def test_existing_stack_no_plan_registers_once_and_reads_back(flow, capsys):
    f = flow
    f.manager()
    assert f.run("search", "1", "review", "1", "no") == 0
    assert f.export.exists() and not f.posted
    assert "Sync accounts" not in capsys.readouterr().out
    assert f.run("search", "1", "review", "yes", options=["--fleet", "central"]) == 0
    assert f.posted == [AGENT]
    out = capsys.readouterr().out
    assert "Fleet registration verified" in out
    assert_sync_steps(out)
    assert f.run("search", "1", "review", "1") == 0
    out = capsys.readouterr().out
    assert f.posted == [AGENT] and "Already registered" in out
    assert_sync_steps(out)


def test_recheck_trust_and_export_after_approval(flow):
    f = flow
    f.manager()

    def remove_roles():
        f.aws.stack["Parameters"][1]["ParameterValue"] = ""
        return "yes"

    def edit_export():
        f.export.write_text("{}")
        return "yes"

    assert f.run("search", "1", "review", "1", remove_roles) == 1
    assert f.export.exists() and not f.posted
    f.aws.stack["Parameters"][1]["ParameterValue"] = ",".join(ROLES)
    assert f.run("search", "1", "review", "1", edit_export) == 1
    assert not f.posted


def test_observer_cannot_be_promoted_through_the_wizard(flow):
    flow.manager("observer")
    assert flow.run("search", "1", "review", "1") == 1
    assert flow.export.exists() and not flow.posted
    flow.resolve.assert_not_called()


def test_uncertain_write_is_never_repeated_with_another_output(flow, tmp_path, capsys):
    f = flow
    f.manager()

    def lost(method, path, body=None):
        if method == "GET":
            return MISSING
        f.posted.append(body)
        raise FleetManagerError("interrupted")

    f.api.request.side_effect = lost
    assert f.run("search", "1", "review", "1", "yes") == 1
    result = capsys.readouterr()
    assert "Registration is unconfirmed" in result.err
    assert "Sync accounts" not in result.out
    assert (
        f.run("search", "1", "review", "1", options=["--output", str(tmp_path / "other.json")]) == 1
    )
    assert f.posted == [AGENT]


@pytest.fixture
def guided(flow, tmp_path, monkeypatch):
    pin = "b" * 64
    child = tmp_path / "core.plan"
    fields = {
        "profile": SSO,
        "target_account_id": ACCOUNT,
        "stackset_receipt": tmp_path / "receipt",
        "stackset_receipt_sha256": pin,
    }
    original = Installation(
        "core",
        "core-123",
        ACCOUNT,
        REGION,
        SSO,
        "prod",
        "stackset",
        "activation recorded",
        child,
        ARN,
        pin,
    )
    fleet = Installation(
        "fleet",
        "fleet-123",
        FLEET["account_id"],
        REGION,
        PROFILE,
        "prod",
        "guided",
        "handoff recorded",
        tmp_path / "fleet.plan",
        FLEET["stack_id"],
        pin,
    )
    config = {
        "core": {"account_id": FLEET["account_id"], "region": REGION, "stage": "prod"},
        "fleet": FLEET,
        "mode": "organization",
        "organization": {"target_account_ids": [ACCOUNT]},
    }
    monkeypatch.setattr(agent.installation_commands, "_visible", lambda *_: [original, fleet])
    monkeypatch.setattr(guide, "read_plan", lambda *_: config)
    monkeypatch.setattr(agent.wizard, "member_fields", lambda *_: fields)
    monkeypatch.setattr(guide, "reuse_fleet_from_install", lambda *_: FLEET)
    monkeypatch.setattr(registration, "membership", lambda *_: (ARN, AGENT))
    flow.review = guide.companion(child, "member", f"{ACCOUNT}.registration.json")
    return flow


def test_saved_stackset_uses_sso_and_writes_original_review(guided, capsys):
    f = guided
    assert f.run("1", "review", "yes", saved=True) == 0
    assert f.posted == [AGENT] and guide.read_json(f.review)["registration"] == AGENT
    assert all(call.kwargs["profile_name"] == SSO for call in f.aws.opened.call_args_list)
    assert all(
        call.kwargs.get("StackName") == ARN for call in f.aws.cfn.describe_stacks.call_args_list
    )
    assert f.run("1", "review", saved=True, options=["--fleet", "fleet-123"]) == 0
    assert f.posted == [AGENT]
    out = capsys.readouterr().out
    assert "Already registered" in out and SSO not in out
    assert_sync_steps(out)


def test_already_registered_core_keeps_exact_observation(guided):
    f = guided
    f.remote.update(**AGENT, rev=5)
    assert f.run("1", "review", saved=True) == 0
    assert guide.read_json(f.review)["observed_registration_revision"] == 5
    f.remote.clear()
    assert f.run("1", "review", saved=True) == 1
    assert not f.posted


def test_search_cannot_redirect_the_saved_core_to_another_fleet(guided):
    f = guided
    f.manager()
    f.resolve.return_value = {**FLEET, "stack_id": "different"}
    assert f.run("search", "1", "review", options=["--fleet", "central"]) == 1
    assert f.export.exists() and not f.review.exists() and not f.posted


def test_prior_attempt_never_blindly_resends_from_saved_plan(guided, capsys):
    f = guided
    assert f.run("1", "review", "yes", saved=True) == 0
    f.remote.clear()
    assert f.run("1", "review", saved=True) == 1
    assert "earlier attempt is unconfirmed" in capsys.readouterr().err
    assert f.export.exists() and f.posted == [AGENT]

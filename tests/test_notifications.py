"""Exercise actual CLI selection and receipts with a network-free owner endpoint."""

import json
from types import SimpleNamespace

import pytest

from opencdr_deploy import cli, fleet_wizard, guided_collection, guided_packages, regional_install
from opencdr_deploy import notification_api as service
from opencdr_deploy import notifications as n
from opencdr_deploy.fleet_api import FleetManagerError

SECRET = "https://hooks.slack.com/services/team/project/never-print"
DISCORD = "https://discord.com/api/webhooks/123/never-print"
DEPLOY = {"account_id": "123456789012", "home_region": "us-east-2", "stage": "prod"}


class Fleet:
    def __init__(self):
        self.state = dict(
            version=1,
            deployment=DEPLOY,
            supported=list(n.CHANNELS),
            revision=0,
            channels=[],
            owner_review_required=False,
            collection_enabled=True,
            extra=SECRET,
        )
        self.calls = []
        self.lost = None

    def verify(self):
        return {"capabilities": {"notifications": "1.0.0"}}

    def request(self, method, path, body):
        if method == "GET":
            assert path == "/v1/notifications" and body is None
            return 200, self.state
        action = path.split("/")[-1]
        self.calls.append((action, body))
        s = self.state
        ch = body["channel"]
        assert body["expected_rev"] == s["revision"]
        reply = dict(
            deployment=DEPLOY, request_id=body["request_id"], channel=ch, revision=s["revision"]
        )
        if action == "review":
            reply.update(
                state="pending",
                approval_id="a" * 32,
                owner_review_required=s["owner_review_required"],
            )
        elif action == "test":
            reply.update(state="accepted")
            row = next(row for row in s["channels"] if row["channel"] == ch)
            row["last_test"] = {**reply, "private": SECRET}
        else:
            assert body["approval_id"] == "a" * 32
            s["revision"] += 1
            s["channels"] = [row for row in s["channels"] if row["channel"] != ch]
            if action == "setup":
                s["channels"].append(body)
            else:
                assert action == "remove"
            s["last_change"] = dict(action=action, channel=ch, request_id=body["request_id"])
            reply.update(state="saved" if action == "setup" else "removed", revision=s["revision"])
        if self.lost == action:
            raise ConnectionError(SECRET)
        return 200, reply


@pytest.fixture
def console(tmp_path, monkeypatch):
    registry = tmp_path / "registry.json"
    api = Fleet()
    target = SimpleNamespace(
        mode="fleet",
        name="demo",
        label="Demo",
        region=DEPLOY["home_region"],
        account=DEPLOY["account_id"],
        stage="prod",
        connect=lambda: api,
    )
    monkeypatch.setattr(n.targets, "discover", lambda path, name=None: [target])
    monkeypatch.setattr(n.targets, "agents", lambda api: {"first": "A", "second": "B"})
    monkeypatch.setattr(n, "_interactive", lambda: True)
    monkeypatch.setattr(n.terminal_ui, "interactive", lambda: False)

    def run(task, *options, inputs=(), private=()):
        answers = iter(inputs)
        values = iter(private)
        monkeypatch.setattr("builtins.input", lambda prompt: next(answers))
        monkeypatch.setattr(n.getpass, "getpass", lambda prompt: next(values))
        return cli.main(
            [
                "--registry",
                str(registry),
                "notifications",
                task,
                "--mode",
                target.mode,
                "--name",
                target.name,
                *options,
            ]
        )

    return registry, target, api, run


def clean(tmp_path, capsys):
    captured = capsys.readouterr()
    out = captured.out + captured.err
    contents = "".join(p.read_text() for p in tmp_path.glob("*") if p.is_file())
    assert "never-print" not in out + contents
    return out


def test_fleet_select_two_channels_and_remove(console, tmp_path, capsys):
    _, _, api, run = console
    assert (
        run(
            "setup",
            inputs=["1,2", "1", "2 1 2", "1", "yes", "yes", "yes", "yes", "yes", ""],
            private=["http://invalid", SECRET, DISCORD],
        )
        == 0
    )
    assert [a for a, _ in api.calls] == ["review", "setup", "test", "review", "setup"]
    for row in api.state["channels"]:
        assert row["severities"] == ["CRITICAL", "HIGH"]
        assert row["agents"] == ["second", "first"]
    assert "provider accepted" in clean(tmp_path, capsys)
    assert run("list", "--json") == 0
    result = json.loads(clean(tmp_path, capsys))
    assert result["channels"]["slack"]["last_test"]["state"] == "accepted"
    assert result["local_pending"] == []
    assert run("remove", "--channel", "slack", inputs=["yes", "yes"]) == 0
    assert [c["channel"] for c in api.state["channels"]] == ["discord"]
    clean(tmp_path, capsys)


def test_new_fleet_all_future_requires_explicit_choice(console, monkeypatch):
    _, _, api, run = console
    monkeypatch.setattr(n.targets, "agents", lambda api: {})
    assert (
        run("setup", "--channel", "slack", inputs=["1", "2", "yes", "yes", ""], private=[SECRET])
        == 0
    )
    assert api.state["channels"][0]["agents"] == ["*"]
    assert api.state["channels"][0]["severities"] == list(n.LEVELS)
    api.state["owner_review_required"] = True
    assert run("setup", "--channel", "slack") == 1
    assert len(api.calls) == 2


@pytest.mark.parametrize("lost", ["setup", "test"])
def test_uncertain_result_uses_exact_receipt_never_resends(console, lost, tmp_path, capsys):
    registry, target, api, run = console
    api.lost = lost
    assert (
        run("setup", "--channel", "slack", inputs=["2", "1", "yes", "yes", "yes"], private=[SECRET])
        == 1
    )
    assert "unknown" in clean(tmp_path, capsys)
    rec = service.pending(registry, target, "slack")
    assert rec["action"] == lost
    pointer = api.state["last_change"] if lost == "setup" else api.state["channels"][0]["last_test"]
    pointer["request_id"] = "f" * 32
    assert run("resume", "--channel", "slack", inputs=[""]) == 1
    assert run("setup", "--channel", "slack") == 1
    assert service.pending(registry, target, "slack") == rec
    pointer["request_id"] = rec["request_id"]
    assert run("resume", "--channel", "slack") == 0
    assert service.pending(registry, target, "slack") is None
    assert len(api.calls) == (2 if lost == "setup" else 3)
    clean(tmp_path, capsys)


def test_peer_scope_and_no_plaintext_in_journal(console, tmp_path, capsys):
    registry, target, api, run = console
    api.state["owner_review_required"] = True
    assert (
        run("setup", "--channel", "slack", inputs=["1", "1", "3", "2 4", "yes"], private=[SECRET])
        == 1
    )
    assert api.calls[0][1]["agents"] == ["first"]
    rec = service.pending(registry, target, "slack")
    assert rec["owner_review_required"] and rec["severities"] == ["HIGH", "LOW"]
    assert "Waiting for owner review" in clean(tmp_path, capsys)
    assert len(api.calls) == 1


@pytest.mark.parametrize("mode", ["core", "fleet"])
def test_unsupported_before_credential_prompt(console, mode, capsys):
    _, target, api, run = console
    target.mode = mode
    api.verify = lambda: {"capabilities": {}}
    api.request = lambda *_: pytest.fail("No requests to an unsupported endpoint")
    assert run("setup", "--channel", "slack") == 1
    assert "Upgrade" in capsys.readouterr().err


def test_legacy_and_blocked_core(console):
    _, target, api, run = console
    target.mode = "core"
    api.state.update(review_setup="configured", legacy_channels=["slack"])
    api.request = lambda *args: (200, api.state)
    assert run("setup", "--channel", "slack") == 1
    api.state.update(review_setup="blocked")
    assert run("setup", "--channel", "discord") == 1
    assert run("list") == 0


def test_decline_and_no_terminal(console, monkeypatch):
    _, _, api, run = console
    assert run("setup", "--channel", "securityhub", inputs=["2", "1", ""]) == 1
    assert not api.calls
    monkeypatch.setattr(n, "_interactive", lambda: False)
    assert run("test") == 1
    assert run("list", "--json") == 0


def test_disabled_core_cannot_be_confirmed():
    data = dict(
        revision=1,
        channels={"slack": {"enabled": True, "severities": ["HIGH"]}},
        notifications_enabled=False,
    )
    record = dict(channel="slack", severities=["HIGH"], action="setup", expected_rev=0)
    with pytest.raises(FleetManagerError):
        service._matches(data, record)
    data["notifications_enabled"] = True
    data["channels"]["slack"]["enabled"] = False
    with pytest.raises(FleetManagerError):
        service._matches(data, record)


def test_guard_rejects_wrong_deployment(console):
    _, _, api, run = console
    api.state["deployment"] = {**DEPLOY, "stage": "other"}
    assert run("setup") == 1
    assert api.calls == []


@pytest.mark.parametrize(
    ("url", "kind"),
    [
        (SECRET + "#fragment", "slack"),
        ("https://hooks.slack.com.example.com/services/a", "slack"),
        ("https://user@discord.com/api/webhooks/a", "discord"),
        ("https://bad.example.com", "jira"),
        ("http://example.org", "webhook"),
    ],
)
def test_invalid_destination(url, kind):
    assert not n._https(url, kind)


@pytest.mark.parametrize("state", ["complete", "partial"])
def test_last_optional_action(monkeypatch, tmp_path, state):
    events = []
    monkeypatch.setattr(fleet_wizard, "last_installation", lambda _path: None)
    monkeypatch.setattr(
        guided_collection, "offer_collection", lambda *_: events.append("collection")
    )
    monkeypatch.setattr(guided_packages, "offer", lambda _: events.append("packages"))
    monkeypatch.setattr(n, "offer", lambda *_: events.append("notifications"))
    summary = dict(setup=state, plan="p", plan_sha256="a" * 64, targets=[{}])
    n.ui._after_core(summary, tmp_path / "registry.json")
    assert events == ["collection", "packages"] + (["notifications"] if state == "complete" else [])


def test_offer_skip_without_discovery(console, monkeypatch):
    registry, _, _, _ = console
    monkeypatch.setattr(n.ui, "decide", lambda *a, **kw: False)
    monkeypatch.setattr(
        n.targets, "discover", lambda *_: pytest.fail("No AWS or discovery on skip")
    )
    n.offer(registry, {})


def test_combined_targets_only_installed_fleet(console, monkeypatch):
    registry, target, _, _ = console
    target.row = SimpleNamespace(stack_id="stack-A", source="guided")
    other = SimpleNamespace(mode="fleet", row=SimpleNamespace(stack_id="stack-B"))
    monkeypatch.setattr(n.targets, "discover", lambda _, **kw: [other, target])
    parent = {"cohorts": [{"config": {"fleet": {"stack_id": "stack-A"}}}]}
    monkeypatch.setattr(regional_install, "open_parent", lambda _: (None, parent))
    monkeypatch.setattr(fleet_wizard, "plan_args", lambda _: None)
    assert n._installed(registry, {}, fleet=False) == [target]


def test_collection_disabled_can_list_and_remove(console):
    _, _, api, run = console
    api.state.update(
        collection_enabled=False,
        channels=[dict(channel="slack", agents=["*"], severities=["HIGH"])],
    )
    assert run("setup") == 1
    assert run("list") == 0
    assert run("remove", "--channel", "slack", inputs=["yes", "yes"]) == 0
    assert not api.state["channels"]


@pytest.mark.parametrize("key", ["error_code", "code"])
def test_server_error_envelopes(console, key, capsys, tmp_path):
    _, _, api, run = console
    api.request = lambda *args: (409, {key: "notification_agent_unavailable", "message": SECRET})
    assert run("list") == 1
    assert "selected IAM agents" in clean(tmp_path, capsys)


def test_fleet_created_by_first_child_binds_to_verified_handoff(console, monkeypatch):
    from opencdr_deploy import fleet_installation

    registry, target, _, _ = console
    target.row = SimpleNamespace(stack_id="stack-A", source="guided")
    other = SimpleNamespace(mode="fleet", row=SimpleNamespace(stack_id="stack-B", source="guided"))
    monkeypatch.setattr(n.targets, "discover", lambda _, **kw: [other, target])
    parent = {"cohorts": [{"config": {"fleet": {"region": "us-east-2"}}}]}
    monkeypatch.setattr(regional_install, "open_parent", lambda _: (None, parent))
    monkeypatch.setattr(fleet_wizard, "plan_args", lambda _: None)

    def original(plan, actual, first, *, create):
        assert actual is parent and first is parent["cohorts"][0] and create is False
        return "first", first["config"]

    monkeypatch.setattr(regional_install, "receipt_for", original)
    monkeypatch.setattr(
        fleet_installation, "read_local", lambda child, config: {"fleet": {"stack_id": "stack-A"}}
    )
    assert n._installed(registry, {}, fleet=False) == [target]


def test_local_check_never_connects(console, monkeypatch, capsys):
    _, target, _, run = console
    target.connect = lambda: pytest.fail("AWS on local check")
    monkeypatch.setattr(n, "_interactive", lambda: False)
    monkeypatch.setattr(n.support, "local", lambda _: ("missing", "0.2.0"))
    assert run("check", "--json") == 1
    report = json.loads(capsys.readouterr().out)
    assert report["source"] == "saved"
    assert report["results"] == [
        {
            "status": "missing",
            "version": "0.2.0",
            "name": "demo",
            "account": target.account,
            "region": target.region,
            "stage": "prod",
            "mode": "fleet",
        }
    ]
    assert run("check") == 1
    output = capsys.readouterr().out
    assert "Keep your existing Core" in output and "Offline" in output


def test_live_check_reads_settings_only(console, monkeypatch, capsys):
    _, target, api, run = console
    monkeypatch.setattr(n, "_interactive", lambda: False)
    assert run("check", "--live", "--json") == 0
    report = json.loads(capsys.readouterr().out)
    assert report["source"] == "live" and report["results"][0]["status"] == "available"
    assert SECRET not in str(report)
    api.state["collection_enabled"] = False
    assert run("check", "--live", "--json") == 1
    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["status"] == "blocked" and "collection" in row["reason"]
    assert not api.calls
    target.connect = lambda: pytest.fail("ambiguous service")
    monkeypatch.setattr(n.targets, "discover", lambda *a, **kw: [target, target])
    assert run("check", "--live") == 1


@pytest.mark.parametrize("value", ["1.3.1", SECRET, "1.3.1\nunsafe"])
def test_live_legacy_service_shows_only_valid_version(console, capsys, value):
    _, target, api, run = console
    target.mode = "core"
    api.verify = lambda: {"capabilities": {}, "core_version": value}
    api.request = lambda *args: pytest.fail("Legacy service queried")
    assert run("setup") == 1
    output = capsys.readouterr().err
    assert ("v1.3.1" in output) == (value == "1.3.1")
    assert "centralized alerts" in output and "unsafe" not in output and SECRET not in output


@pytest.mark.parametrize(
    "flag,action,text",
    [
        ("global_enable_blocked", "setup", "switched off"),
        ("legacy_webhook_migration_required", "setup", "existing webhook"),
        ("legacy_webhook_migration_required", "remove", "existing webhook"),
        ("disabled", "test", "disabled"),
    ],
)
def test_blocked_before_prompt(console, capsys, flag, action, text):
    _, target, api, run = console
    target.mode = "core"
    api.state.update(
        review_setup="configured",
        notifications_enabled=True,
        channels=[dict(channel="discord", severities=["HIGH"], enabled=False)],
    )
    api.state[flag] = True

    def request(method, path, body):
        assert method == "GET" and path == "/notifications"
        return 200, api.state

    api.request = request
    assert run(action, "--channel", "discord") == 1
    assert text in capsys.readouterr().err
    assert run("list") == 0


def test_disabled_can_still_remove(console, monkeypatch):
    _, target, api, run = console
    target.mode = "core"
    api.state.update(
        review_setup="configured",
        notifications_enabled=False,
        global_enable_blocked=True,
        channels=[dict(channel="discord", severities=["HIGH"], enabled=False)],
    )
    api.request = lambda *args: (200, api.state)
    monkeypatch.setattr(n, "_change", lambda *args: args[4:6] == ("remove", "discord"))
    assert run("remove", "--channel", "discord") == 0


def test_offer_skips_old_release_before_decision(console, monkeypatch, capsys):
    registry, target, _, _ = console
    target.connect = lambda: pytest.fail("Unexpected live check")
    monkeypatch.setattr(n, "_installed", lambda *a, **kw: [target])
    monkeypatch.setattr(n.support, "local", lambda _: ("missing", "0.2.0"))
    monkeypatch.setattr(n.ui, "decide", lambda *a, **kw: pytest.fail("No offer"))
    plan = dict(plan="fleet.json", plan_sha256="a" * 64)
    n.offer(registry, plan)
    assert "Upgrade Fleet Manager" in " ".join(capsys.readouterr().out.split())
    monkeypatch.setattr(n.support, "saved", lambda *args: ("missing", "0.2.0"))

    def choose(prompt, options):
        assert "notifications" not in options
        return "exit"

    monkeypatch.setattr(n.ui, "choose", choose)
    n.ui.offer_core(registry, dict(**plan, deployment_verified=True))

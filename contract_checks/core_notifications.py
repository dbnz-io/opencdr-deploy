"""Offline integration using the sibling Core checkout. See docs/notifications.md."""

from types import SimpleNamespace

from tests.handlers import test_notifications as fixture

from opencdr_deploy import notification_api as service

case_api = fixture.case_api
journal = fixture.journal
runtime = fixture.runtime
empty_review_table = fixture.empty_review_table
packaged_rules = fixture.packaged_rules


def test_real_core_owner_review(tmp_path, runtime, empty_review_table, packaged_rules):
    dep = fixture.DEPLOYMENT
    target = SimpleNamespace(
        mode="core",
        account=dep["account_id"],
        region=dep["home_region"],
        stage=dep["stage"],
        actor=lambda _: fixture.A,
    )

    def request(method, path, body):
        return runtime("administrator", method, path, body)

    client = SimpleNamespace(request=request)
    registry = tmp_path / "registry.json"
    assert service.inventory(target, client)["review_setup"] == "empty"

    def apply(action, rev, channel="slack"):
        payload = {"expected_rev": rev, "channel": channel, "bootstrap": True}
        if action == "setup":
            payload.update(
                severities=["HIGH", "LOW"],
                config={
                    "webhook_url": fixture.URL
                    if channel == "slack"
                    else "https://discord.com/api/webhooks/123/test"
                },
            )
        return service.submit(registry, target, client, action, payload, lambda *_: True)

    assert apply("setup", 0) == "saved"
    assert apply("setup", 1, "discord") == "saved"
    assert set(service.inventory(target, client)["channels"]) == {"slack", "discord"}
    assert apply("remove", 2) == "removed"
    assert list(service.inventory(target, client)["channels"]) == ["discord"]


def test_peer_decision_resume(tmp_path, runtime):
    dep = fixture.DEPLOYMENT
    target = SimpleNamespace(
        mode="core",
        account=dep["account_id"],
        region=dep["home_region"],
        stage=dep["stage"],
        actor=lambda _: fixture.A,
    )
    client = SimpleNamespace(
        request=lambda method, path, body: runtime("administrator", method, path, body)
    )
    registry = tmp_path / "registry.json"
    payload = {
        "expected_rev": 0,
        "channel": "slack",
        "severities": ["HIGH"],
        "config": {"webhook_url": fixture.URL},
    }
    assert service.submit(registry, target, client, "setup", payload, lambda *_: False) == "pending"
    original = service.pending(registry, target, "slack")
    result = runtime(
        "administrator",
        "POST",
        "/reviews/" + original["approval_id"] + "/decisions",
        fixture.command(876, expected_rev=1, approve=True, mode="peer"),
        actor=fixture.B,
    )
    assert result[0] == 200
    assert service.reconcile(registry, target, client, original, lambda *_: True, None) == "saved"


def test_notifications_then_package(tmp_path, runtime, empty_review_table, monkeypatch):
    from src.handlers.detection_packages import catalog

    from opencdr_deploy import guided_packages as gp

    dep = fixture.DEPLOYMENT
    binding = {"profile": "mock", "runtime_sha256": "a" * 64, "actor": fixture.A}
    client = SimpleNamespace(
        request=lambda method, path, body: runtime("administrator", method, path, body),
        config={"deployment": dep},
    )
    target = SimpleNamespace(
        mode="core",
        account=dep["account_id"],
        region=dep["home_region"],
        stage=dep["stage"],
        actor=lambda _: fixture.A,
        plan=SimpleNamespace(plan=tmp_path / "plan.json"),
        label="Core",
        connect=lambda: (client, binding),
        catalog=lambda _: catalog(),
        deployment=dep,
    )
    payload = {
        "expected_rev": 0,
        "channel": "slack",
        "severities": ["HIGH"],
        "bootstrap": True,
        "config": {"webhook_url": fixture.URL},
    }
    assert (
        service.submit(
            tmp_path / "registry.json", target, client, "setup", payload, lambda *_: True
        )
        == "saved"
    )
    item = gp._observe(target)
    assert item["setup"] == "notification-only"
    monkeypatch.setattr(gp, "_confirm", lambda *args, **kwargs: None)
    results = []
    gp._initialize(target.plan, [item], item["catalog"]["profiles"][0], results)
    assert results == []
    assert item["setup"] == "configured"
    assert "slack" in service.inventory(target, client)["channels"]


def test_cli_native_core_status_and_setup(tmp_path, runtime, empty_review_table, monkeypatch):
    from opencdr_deploy import notifications
    from opencdr_deploy.core_api import CoreAPI

    dep = fixture.DEPLOYMENT
    client = object.__new__(CoreAPI)
    client.config = {"deployment": dep}
    client.request = lambda method, path, body=None: runtime("administrator", method, path, body)
    target = SimpleNamespace(
        mode="core",
        account=dep["account_id"],
        region=dep["home_region"],
        stage=dep["stage"],
        label="Standalone",
        connect=lambda: client,
        actor=lambda _: fixture.A,
    )
    monkeypatch.setenv("NOTIFICATION_TEST_FUNCTION", "notifier")
    inputs = iter(["1", "yes", "yes", "yes", ""])
    monkeypatch.setattr(notifications.terminal_ui, "interactive", lambda: False)
    monkeypatch.setattr("builtins.input", lambda prompt: next(inputs))
    monkeypatch.setattr(notifications.getpass, "getpass", lambda _: fixture.URL)
    assert notifications._perform(tmp_path / "registry.json", target, "setup", "slack") == 0
    assert service.inventory(target, client)["channels"]["slack"]["enabled"] is True

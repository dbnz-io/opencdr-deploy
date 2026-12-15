"""Use the sibling Fleet HTTP, collection and delivery fixtures without external I/O."""

import json
import uuid
from types import SimpleNamespace
from unittest.mock import Mock

import test_notifications as fixture

from opencdr_deploy import notification_api as service
from opencdr_deploy import notification_targets, notifications
from opencdr_deploy.fleet_api import FleetAPI

api = fixture.api
iam_agent = fixture.iam_agent


def test_real_fleet_delivery(tmp_path, api, detection_store, iam_agent, monkeypatch):
    dep = fixture.OWNER
    target = SimpleNamespace(
        mode="fleet", account=dep["account_id"], region=dep["home_region"], stage=dep["stage"]
    )

    def request(method, path, body):
        return 200, api(path=path.removeprefix("/v1/"), method=method, payload=body)

    client = SimpleNamespace(request=request)
    registry = tmp_path / "registry.json"
    send = Mock(return_value="accepted")
    monkeypatch.setattr(fixture.channels, "send", send)
    assert service.inventory(target, client)["channels"] == {}
    assert (
        service.submit(
            registry,
            target,
            client,
            "setup",
            {
                "expected_rev": 0,
                "channel": "slack",
                "severities": ["HIGH"],
                "config": {"webhook_url": fixture.SLACK},
                "agents": [iam_agent["agent_id"]],
            },
            lambda *_: True,
        )
        == "saved"
    )
    event = fixture.live(detection_store, 1)
    for _ in range(2):
        fixture.delivery.worker({"Records": [event]}, fixture.CONTEXT)
    assert send.call_count == 1
    assert (
        service.submit(
            registry,
            target,
            client,
            "test",
            {"expected_rev": 1, "channel": "slack"},
            lambda *_: True,
        )
        == "accepted"
    )
    assert send.call_count == 2
    assert (
        service.inventory(target, client)["channels"]["slack"]["last_test"]["state"] == "accepted"
    )
    assert (
        service.submit(
            registry,
            target,
            client,
            "remove",
            {"expected_rev": 1, "channel": "slack"},
            lambda *_: True,
        )
        == "removed"
    )
    assert not service.inventory(target, client)["channels"]


def test_cli_with_native_agent_status_and_owner_policy(tmp_path, api, iam_agent, monkeypatch):
    client = object.__new__(FleetAPI)
    dep = fixture.OWNER
    client.config = dict(
        security_account_id=dep["account_id"], region=dep["home_region"], stage=dep["stage"]
    )

    def request(method, path, body=None):
        route = path.removeprefix("/v1/").partition("?")[0]
        monkeypatch.setenv("FLEET_MANAGEMENT_ACCESS", "administrator")
        response = fixture.handlers.api(
            {
                "httpMethod": method,
                "path": "/management/administrator/v1/" + route,
                "requestContext": {"identity": fixture.IDENTITY},
                "body": json.dumps(body or {}),
            },
            fixture.CONTEXT,
        )
        return response["statusCode"], json.loads(response["body"])

    client.request = request
    target = SimpleNamespace(
        mode="fleet",
        account=dep["account_id"],
        region=dep["home_region"],
        stage=dep["stage"],
        label="Fleet",
        connect=lambda: client,
    )
    assert list(notification_targets.agents(client)) == [iam_agent["agent_id"]]
    fixture.owner_setup(api)
    registry = tmp_path / "registry.json"
    inputs = iter(["1", "1", "1", "yes"])
    monkeypatch.setattr(notifications.terminal_ui, "interactive", lambda: False)
    monkeypatch.setattr("builtins.input", lambda prompt: next(inputs))
    monkeypatch.setattr(notifications.getpass, "getpass", lambda _: fixture.SLACK)
    assert notifications._perform(registry, target, "setup", "slack") == 1
    original = service.pending(registry, target, "slack")
    assert original["owner_review_required"]
    key = original["approval_id"]
    api(
        "decision",
        dict(
            request_id=uuid.uuid4().hex,
            reason="Reviewed destination",
            expected_rev=1,
            mode="self_exception",
            approve=True,
        ),
        path="reviews/" + key + "/decisions",
    )
    inputs = iter(["yes"])
    assert notifications._perform(registry, target, "resume", "slack") == 0
    assert service.inventory(target, client)["channels"]["slack"]["agents"] == [
        iam_agent["agent_id"]
    ]

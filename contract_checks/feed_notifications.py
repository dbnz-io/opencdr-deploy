"""Offline Core detections -> Fleet delivery -> Deploy receipt.

From opencdr-fleet-manager, use the sibling Core development environment:
PYTHONPATH="$PWD/src:$PWD/tests:../opencdr-internal:../opencdr-deploy/src" \
  ../opencdr-internal/.venv/bin/python -B -m pytest -p no:cacheprovider -o addopts= \
  -p conftest -q ../opencdr-deploy/contract_checks/feed_notifications.py
"""

import io
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import urlsplit

import test_notifications as fleet
from opencdr_fleet import agent
from opencdr_fleet.detections import Detections, collect_detections
from opencdr_fleet.models import registration
from opencdr_fleet.store import wire
from src.domain.detection_engine import run_detection
from src.infra.aws_handler import AwsHandler
from src.infra.detection_backfill import DetectionBackfill
from test_detections import detections, message
from tests.domain.test_detection_engine import make_event, make_rule
from tests.infra import test_detection_backfill as core

from opencdr_deploy.notification_api import inventory

api = fleet.api
iam_agent = fleet.iam_agent
history = core.history


def _connect_core(monkeypatch, member, feed):
    """Keep the real Fleet Agent and Core handlers. Replace the HTTP transport."""
    monkeypatch.setenv("AWS_XRAY_SDK_ENABLED", "false")
    monkeypatch.setenv("STAGE", member["stage"])
    monkeypatch.setenv("OPENCDR_ACCOUNT_ID", member["account_id"])
    monkeypatch.setenv("OPENCDR_HOME_REGION", member["region"])
    monkeypatch.setenv("DETECTION_FEED_TABLE_NAME", feed.table_name)
    # Core constructs its boto3 clients at import time, inside the Moto fixtures.
    from src.handlers import api as management

    def local_request(request, *, timeout):
        assert request.full_url.startswith(member["api_url"] + "/management/")
        path = urlsplit(request.full_url).path.removeprefix("/" + member["stage"])
        tier = "observer" if path == "/management/observer/status" else "delivery"
        monkeypatch.setenv("OPENCDR_MANAGEMENT_ACCESS", tier)
        result = management.lambda_handler(
            {
                "path": path,
                "httpMethod": request.get_method(),
                "body": request.data.decode() if request.data else None,
                "requestContext": {"identity": fleet.IDENTITY},
            },
            None,
        )
        response = io.BytesIO(result["body"].encode())
        response.code = result["statusCode"]
        return response

    monkeypatch.setattr(agent, "build_opener", lambda *_: SimpleNamespace(open=local_request))


def _insert_event(row):
    return {
        "eventName": "INSERT",
        "eventSource": "aws:dynamodb",
        "eventSourceARN": fleet.STREAM,
        "dynamodb": {"Keys": wire({k: row[k] for k in ("pk", "sk")})},
    }


def test_core_feed_to_scoped_fleet_notifications(
    api, detection_store, iam_agent, history, monkeypatch
):
    store = detection_store
    _, feed, _, retain = history
    _connect_core(monkeypatch, iam_agent, feed)
    send = Mock(return_value="accepted")
    monkeypatch.setattr(fleet.channels, "send", send)
    other = store.save_agent(
        registration(
            {
                "agent_id": "account-b",
                "account_id": "222222222222",
                "region": "us-east-1",
                "stage": "prod",
                "api_url": "https://abc456.execute-api.us-east-1.amazonaws.com/prod",
            }
        ),
        create=True,
    )
    # Same severities, different explicit agent scopes.
    for setup in (fleet.setup(), fleet.setup("discord", 1, [other["agent_id"]])):
        assert api("setup", fleet.reviewed(api, setup))["state"] == "saved"

    # An old retained source can still carry the original live writer's marker.
    # Only Core's actual backfill operation should publish this record.
    retain(
        "historical",
        severity="HIGH",
        rule_id="history",
        notify=True,
        _opencdr_delivery={"schema": "1.0.0", "origin": "live"},
    )
    deployment = {
        "account_id": iam_agent["account_id"],
        "home_region": iam_agent["region"],
        "stage": iam_agent["stage"],
    }
    job = DetectionBackfill(feed, "signals", deployment, "retained")
    assert core.run(job)["counts"]["published"] == 1

    event = make_event(
        cloud_account_id=iam_agent["account_id"],
        cloud_region=iam_agent["region"],
        raw_event={"private": "never-forward"},
    )
    match = [{"field": "activity_name", "op": "equals", "value": event.activity_name}]
    rules = [
        make_rule(match, rule_id="live", notify=True),
        make_rule(match, rule_id="muted", notify=False),
        make_rule(match, rule_id="low", severity="LOW", notify=True),
        make_rule(match, rule_id="shadow", evaluation_mode="shadow", notify=True),
    ]
    writer = AwsHandler(logger=Mock())
    for signal in run_detection(event, rules):
        assert writer.put_signal_if_not_exists(table_name="signals", signal_item=signal)
        assert not writer.put_signal_if_not_exists(table_name="signals", signal_item=signal)

    tick = message()
    first = collect_detections(store, tick)
    assert first["state"] == "ready" and first["records"] == 5, first
    assert collect_detections(store, tick)["state"] == "skipped"
    second = collect_detections(store, message(tick["sequence"] + 1))
    assert second["state"] == "ready" and second["records"] == 0, second
    checkpoint = Detections(store).checkpoint(iam_agent["agent_id"])
    assert checkpoint["delivery_protocol"] == "receipts-v1"
    assert checkpoint["consumer_acknowledged_sequence"] == 5

    rows = {row["summary"]["rule_id"]: row for row in detections(store)}
    assert set(rows) == {"live", "muted", "low", "shadow", "history"}
    assert rows["history"]["summary"]["delivery_origin"] == "backfill"
    assert rows["shadow"]["payload"]["_opencdr_delivery"]["origin"] == "ineligible"
    assert rows["muted"]["payload"]["notify"] is False
    assert {k for k, row in rows.items() if "notification_registration_rev" in row} == {
        "live",
        "low",
    }

    stream = {"Records": [_insert_event(row) for row in rows.values()]}
    for _ in range(2):
        fleet.delivery.worker(stream, fleet.CONTEXT)
    send.assert_called_once()
    channel, _, owner, notice = send.call_args.args
    assert channel == "slack" and owner == fleet.OWNER
    assert notice["agent_id"] == iam_agent["agent_id"] and notice["severity"] == "HIGH"
    assert notice["detection_id"] == rows["live"]["detection_id"]
    assert notice["test"] is False and "never-forward" not in str(notice)

    def request(method, path, body):
        return 200, api(path=path.removeprefix("/v1/"), method=method, payload=body)

    target = SimpleNamespace(
        mode="fleet", account=owner["account_id"], region=owner["home_region"], stage=owner["stage"]
    )
    channels = inventory(target, SimpleNamespace(request=request))["channels"]
    assert channels["slack"]["last_delivery"] == {
        "state": "accepted",
        "request_id": notice["request_id"],
    }
    assert "last_delivery" not in channels["discord"]

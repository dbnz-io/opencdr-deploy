"""Offline tests using the sibling Core review, storage and evaluation handlers."""

from types import SimpleNamespace
from urllib.parse import parse_qsl, urlsplit

from tests.handlers import test_notifications as fixture
from tests.handlers.test_detection_packages import _propose, _request, _setup_request

from opencdr_deploy import rule_status, rule_test

case_api = fixture.case_api
journal = fixture.journal
runtime = fixture.runtime
empty_review_table = fixture.empty_review_table


def test_rule_report_with_live_handler_and_full_extended_content(
    runtime, empty_review_table, monkeypatch, journal
):
    from src.handlers import api, detection_packages
    from src.infra.detection_rules_repository import mark_rule_catalog_observed

    owner = fixture.DEPLOYMENT
    for env, key in [
        ("STAGE", "stage"),
        ("OPENCDR_ACCOUNT_ID", "account_id"),
        ("OPENCDR_HOME_REGION", "home_region"),
    ]:
        monkeypatch.setenv(env, owner[key])
    monkeypatch.setenv("DETECTION_RULES_TABLE_NAME", api.detection_rules_table.name)
    monkeypatch.setenv("NOTIFICATION_TEST_FUNCTION", "offline-only")

    def request(method, path, body=None):
        assert (method == "GET" and body is None) or (
            method == "POST" and path == "/rules/evaluate"
        )
        query = urlsplit(path)
        return runtime(
            "administrator", method, query.path, body, query=dict(parse_qsl(query.query))
        )

    client = SimpleNamespace(
        config={"deployment": owner}, request=request, verify=lambda: request("GET", "/status")[1]
    )
    catalog = detection_packages.catalog()
    descriptions = rule_status.catalog_report(catalog)
    assert [(row["rule_count"], row["notify_rule_count"]) for row in descriptions["packages"]] == [
        (11, 11),
        (20, 12),
        (26, 14),
    ]
    package = next(p for p in catalog["profiles"] if p["id"] == "aws-extended")
    params = {"package_id": package["id"], "manifest_sha256": package["sha256"]}
    fixture.success(runtime("administrator", "POST", fixture.SETUP, _setup_request(**params)))
    review = "/reviews/" + _propose(runtime, _request(**params))
    fixture.success(
        runtime(
            "administrator",
            "POST",
            review + "/decisions",
            fixture.command(701, expected_rev=1, approve=True, mode="self_exception"),
        )
    )
    fixture.success(
        runtime("administrator", "POST", review + "/execute", fixture.command(702, expected_rev=2))
    )
    installed = rule_status.inspect_core(client, catalog)
    assert installed["packages"][-1]["state"] == "stored"
    assert installed["runtime"] == "pending"
    docs = rule_status.read_rules(client)
    assert len(docs) == 26 and all(row["rev"] == 1 for row in docs)
    login = next(doc for doc in docs if doc["rule_id"] == "003_root_console_login")
    preview = rule_test.evaluate(client, login, rule_test.load_sample())
    assert preview == {"evaluated": 1, "skipped": 0, "matches": 1, "unknown": 0, "warnings": 0}
    assert rule_status.read_rules(client) == docs
    proposal = fixture.success(fixture.call(runtime, "/setup", fixture.setup(bootstrap=True)))
    fixture.execute(runtime, proposal, 710)
    generation = request("GET", "/rules/runtime-status")[1]["generation"]
    for kind in ("signal", "correlation"):
        mark_rule_catalog_observed(
            SimpleNamespace(_ddb=journal[1]),
            evaluator=kind,
            generation=generation,
            rules=[r for r in docs if r["rule_kind"] == kind],
        )
    checked = rule_status.inspect_core(client, catalog)
    assert checked["runtime"] == "observed"
    assert all(row["evaluator"] == "observed" for row in checked["rules"])
    assert sum(row["fleet_source"] == "guardduty" for row in checked["rules"]) == 5
    assert checked["notifications"]["channels"] == ["slack"]
    assert sum(r["notification"] == "eligible" for r in checked["rules"]) == 5
    assert sum(r["notification"] == "guardduty-off" for r in checked["rules"]) == 5
    assert sum(r["notification"] == "rule-off" for r in checked["rules"]) == 12

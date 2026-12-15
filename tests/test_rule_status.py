"""Rule inventory is read-only. Checks raw owner input separately from redacted reports."""

import json
from copy import deepcopy
from urllib.parse import parse_qs, urlsplit

import pytest
from test_detection_package_contract import DEPLOYMENT, _catalog, _runtime, _seal

from opencdr_deploy import rule_status as service
from opencdr_deploy.detection_activation import digest
from opencdr_deploy.fleet_api import FleetManagerError

SECRET = "NEVER_PRINT_THIS"
DATE = "2025-03-15T00:00:00+00:00"


def catalog():
    contents = _catalog(
        severity="HIGH",
        notify=True,
        description="Check CloudTrail changes",
        conditions=[{"field": "source", "op": "equals", "value": "cloudtrail"}],
    )
    profile = contents["profiles"][0]
    profile["telemetry_requirements"] = [
        {"rule_id": "fixture", "telemetry": ["cloudtrail-management-events"]}
    ]
    _seal(profile)
    return _seal(contents)


class Core:
    def __init__(self):
        self.config = {"deployment": dict(DEPLOYMENT)}
        self.status = {
            "deployment": dict(DEPLOYMENT),
            "configuration": {"supported": True, "writing": False, "generation": "configuration-3"},
            "capabilities": {"notifications": "1.0.0"},
        }
        self.docs = [{**catalog()["rules"][0]["document"], "rev": 8, "updated_by": SECRET}]
        identity = {
            "domain": "opencdr.runtime-document/1",
            "kind": "signal",
            "runtime_id": "fixture",
            "enabled": True,
            "sha256": digest(catalog()["rules"][0]["document"]),
        }
        snapshot = {"complete": True, "rules": [identity]}
        evaluator = {
            **snapshot,
            "current": True,
            "generation": "catalog-2",
            "scope": "one_evaluator_cache_load",
            "observed_at": DATE,
        }
        sample = {
            "source": "cloudtrail-management",
            "account_id": DEPLOYMENT["account_id"],
            "region": DEPLOYMENT["home_region"],
            "outcome": "parsed",
            "identity_matches": True,
            "observed_at": DATE,
            "missing_fields": [],
            "scope": "latest_processor_invocation_sample",
            "extra": SECRET,
        }
        self.evidence = {
            "stable": True,
            "deployment": dict(DEPLOYMENT),
            "generation": "catalog-2",
            "schema_version": "1.0.0",
            "stored": deepcopy(snapshot),
            "evaluators": {"signal": evaluator, "correlation": {**evaluator, "rules": []}},
            "sources": [sample],
            "sources_complete": True,
        }
        self.channels = {
            "slack": {"enabled": True, "destination_ref": SECRET, "severities": ["HIGH"]}
        }
        self.routes = {
            "/rules/runtime-status": {
                "generation": "catalog-2",
                "status": "verified",
                "evidence": self.evidence,
                "signal_evaluator": {"current": True, "generation": "catalog-2"},
                "correlation_evaluator": {"current": True, "generation": "catalog-2"},
            },
            "/settings/global": {
                "setting_id": "global",
                "rev": 3,
                "notifications_enabled": True,
                "channels": self.channels,
                "external": SECRET,
            },
            "/notifications": {
                "deployment": dict(DEPLOYMENT),
                "revision": 3,
                "version": 1,
                "notifications_enabled": True,
                "channels": [{"channel": "slack", "enabled": True, "severities": ["HIGH"]}],
            },
        }
        self.queries = []
        self.fail = set()
        self.repeat = False
        self.change = False

    def verify(self):
        report = deepcopy(self.status)
        if self.change:
            self.status["configuration"]["generation"] = "other"
        return report

    def request(self, method, path, body):
        assert method == "GET" and body is None
        route = urlsplit(path)
        if route.path in self.fail:
            return 403, {"error": SECRET}
        if route.path == "/rules":
            query = parse_qs(route.query)
            self.queries.append(query)
            kind = query["rule_kind"][0]
            rows = [item for item in self.docs if item["rule_kind"] == kind]
            cursor = "next_token" in query
            if cursor:
                assert query["next_token"] == ["page+/="]
            more = kind == "signal" and (not cursor or self.repeat)
            return 200, {
                "items": rows if not cursor else [],
                "query": {"rule_kind": kind},
                "next_token": "page+/=" if more else None,
                "has_next": more,
            }
        return 200, self.routes[route.path]


def test_catalog_must_match_zip_and_native_pins(tmp_path):
    original = catalog()
    pin = _runtime(tmp_path, [(service.packages.ASSET, json.dumps(original))])
    assert service.load_catalog(tmp_path, pin) == original
    with pytest.raises(FleetManagerError):
        service.load_catalog(tmp_path, "0" * 64)
    original["rules"][0]["document"]["enabled"] = False
    with pytest.raises(FleetManagerError):
        service.catalog_report(_seal(original))


def test_reports_are_safe_even_if_settings_and_documents_contain_sensitive_data():
    client = Core()
    raw = service.read_rules(client)
    assert raw == client.docs and raw[0]["rev"] == 8
    assert [q["rule_kind"][0] for q in client.queries] == ["signal", "signal", "correlation"]
    report = service.inspect_core(client, catalog())
    assert SECRET not in json.dumps(report)
    assert "conditions" not in json.dumps(report)
    assert report["generation"] == "configuration-3" and report["runtime"] == "observed"
    assert report["packages"][0]["state"] == "stored"
    rule = report["rules"][0]
    assert rule["match"] == "exact" and rule["evaluator"] == "observed"
    assert rule["channels"] == ["slack"] and rule["notification"] == "eligible"
    assert rule["source_status"] == "sampled"
    assert report["sources"][0]["observed_at"] == DATE
    assert not report["warnings"]


@pytest.mark.parametrize(
    "reason",
    ["duplicate", "bad_id", "repeated_cursor", "changed", "writing", "no_revision", "identity"],
)
def test_unsafe_authoring_inventory_is_rejected(reason):
    client = Core()
    if reason == "duplicate":
        client.docs *= 2
    if reason == "bad_id":
        client.docs[0]["rule_id"] = "bad\nid"
    if reason == "repeated_cursor":
        client.repeat = True
    if reason == "changed":
        client.change = True
    if reason == "writing":
        client.status["configuration"]["writing"] = True
    if reason == "no_revision":
        client.docs[0].pop("rev")
    if reason == "identity":
        client.status["deployment"]["account_id"] = "222222222222"
    with pytest.raises(FleetManagerError):
        service.read_rules(client)


@pytest.mark.parametrize(
    "missing", ["/settings/global", "/notifications", "/rules/runtime-status", "/rules"]
)
def test_optional_endpoints_do_not_destroy_other_results(missing):
    client = Core()
    client.fail.add(missing)
    result = service.inspect_core(client, catalog())
    assert SECRET not in json.dumps(result) and result["warnings"]
    if missing == "/rules":
        assert (
            result["inventory_state"] == "unavailable"
            and result["packages"][0]["state"] == "unknown"
        )
        assert result["notifications"]["state"] == "enabled"
    elif missing == "/rules/runtime-status":
        assert result["rules"][0]["evaluator"] == "unknown"
        assert result["rules"][0]["notification"] == "eligible"
    else:
        assert result["rules"][0]["notification"] == "unknown"
        assert result["rules"][0]["evaluator"] == "observed"


def test_older_fleet_view_and_no_local_catalog():
    client = Core()
    client.status["capabilities"] = {}
    client.routes.pop("/notifications")
    client.docs[0]["description"] = SECRET
    result = service.inspect_core(client)
    assert result["rules"][0]["match"] == "unknown"
    assert result["rules"][0]["evaluator"] == "unknown"
    assert result["rules"][0]["notification"] == "eligible"
    assert SECRET not in json.dumps(result)


@pytest.mark.parametrize(
    "flaw", ["foreign", "old_generation", "partial", "scope", "cached_doc", "stored_doc"]
)
def test_runtime_read_requires_exact_per_rule_evidence(flaw):
    client = Core()
    ev = client.evidence
    signal = ev["evaluators"]["signal"]
    if flaw == "foreign":
        ev["deployment"]["home_region"] = "us-west-1"
    if flaw == "old_generation":
        signal["generation"] = "catalog-1"
    if flaw == "partial":
        signal["complete"] = False
    if flaw == "scope":
        signal["scope"] = "different"
    if flaw == "cached_doc":
        signal["rules"][0]["sha256"] = "0" * 64
    if flaw == "stored_doc":
        ev["stored"]["rules"][0]["sha256"] = "0" * 64
    result = service.inspect_core(client, catalog())
    assert result["runtime"] != "observed"
    assert result["rules"][0]["evaluator"] != "observed"


@pytest.mark.parametrize(
    "field,value",
    [
        ("identity_matches", False),
        ("account_id", "222222222222"),
        ("region", "us-east-2"),
        ("source", "cloudtrail"),
        ("missing_fields", ["source"]),
        ("observed_at", "bad-date"),
    ],
)
def test_incomplete_or_unrelated_source_evidence_is_unknown(field, value):
    client = Core()
    client.evidence["sources"][0][field] = value
    assert service.inspect_core(client, catalog())["rules"][0]["source_status"] == "unknown"


def test_metadata_sample_cannot_prove_data_or_signin_events():
    client = Core()
    package = catalog()
    profile = package["profiles"][0]
    requirement = profile["telemetry_requirements"][0]
    requirement["telemetry"] = ["cloudtrail-read-management-events"]
    _seal(profile)
    assert service.inspect_core(client, _seal(package))["rules"][0]["source_status"] == "unknown"
    requirement["known_ingestion_issue"] = "review"
    _seal(profile)
    assert service.inspect_core(client, _seal(package))["rules"][0]["source_status"] == "review"


@pytest.mark.parametrize(
    "update,reason",
    [
        ({"enabled": False}, "disabled"),
        ({"notify": False}, "rule-off"),
        ({"severity": "LOW"}, "filtered"),
        (
            {"conditions": [{"field": "source", "op": "equals", "value": "guardduty"}]},
            "guardduty-off",
        ),
    ],
)
def test_changed_rules_keep_actual_flags_over_package_defaults(update, reason):
    client = Core()
    client.docs[0].update(update)
    report = service.inspect_core(client, catalog())
    assert report["packages"][0]["state"] == "conflict"
    assert report["rules"][0]["match"] == "changed"
    assert report["rules"][0]["notification"] == reason


@pytest.mark.parametrize(
    "update,expected",
    [
        ({}, "other"),
        ({"conditions": [{"field": "source", "op": "equals", "value": "guardduty"}]}, "guardduty"),
        (
            {"conditions": [{"field": "source", "op": "in", "value": ["guardduty", "cloudtrail"]}]},
            "unknown",
        ),
        ({"evaluation_mode": "shadow"}, "unknown"),
        ({"evaluation_mode": "analysis"}, "unknown"),
        ({"rule_kind": "correlation"}, "unknown"),
    ],
)
def test_limited_fleet_source_projection(update, expected):
    client = Core()
    client.docs[0].update(update)
    assert service.inspect_core(client, catalog())["rules"][0]["fleet_source"] == expected


def test_custom_routing_is_a_further_filter():
    client = Core()
    client.routes["/settings/global"]["routing"] = {"HIGH": ["discord"]}
    result = service.inspect_core(client, catalog())
    assert result["notifications"]["custom_routing"] is True
    assert result["rules"][0]["notification"] == "filtered"


def test_empty_catalog_does_not_imply_alerts():
    client = Core()
    client.routes["/notifications"].update(revision=0, channels=[], notifications_enabled=False)
    client.routes.pop("/settings/global")
    assert service.inspect_core(client)["rules"][0]["notification"] == "global-off"
    client.docs.clear()
    result = service.inspect_core(client, catalog())
    assert result["inventory_state"] == "read" and result["packages"][0]["state"] == "available"

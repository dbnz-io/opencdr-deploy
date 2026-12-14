"""Offline contract tests for the guided installer's native package protocol."""

import hashlib
import json
import zipfile
from copy import deepcopy
from unittest.mock import Mock

import pytest

from opencdr_deploy import detection_packages as packages
from opencdr_deploy.detection_activation import digest
from opencdr_deploy.fleet_api import FleetManagerError

DEPLOYMENT = {"account_id": "111111111111", "home_region": "us-east-1", "stage": "test"}
SCOPE = "111111111111:us-east-1:test"
ACTOR = "aws:111111111111:AROAABCDEFGHIJKLMNOP"
OTHER = "aws:111111111111:AIDAABCDEFGHIJKLMNOP"
PACKAGE = "aws-essential"
EFFECT = {
    "target_id": SCOPE,
    "grant_lifetime_seconds": 1800,
    "selected_package_only": True,
    "permissions": ["approve", "mutate", "read"],
    "operations": ["package.apply"],
    "reviewers": [ACTOR],
    "allow_self_if_sole": True,
    "emergency_actors": [],
}


def _seal(value):
    value["sha256"] = digest({k: v for k, v in value.items() if k != "sha256"})
    return value


def _catalog(**overrides):
    document = {
        "rule_id": "fixture",
        "rule_kind": "signal",
        "version": 3,
        "enabled": True,
        "notify": False,
        "response_actions": [],
        "conditions": [{"field": "created_by", "op": "equals", "value": "user"}],
        **overrides,
    }
    raw = json.dumps({"created_by": "opencdr", **document}, indent=2) + "\n"
    pin = {
        "rule_id": "fixture",
        "source_version": 3,
        "source_sha256": hashlib.sha256(raw.encode()).hexdigest(),
        "native_document_sha256": digest(document),
    }
    profile = _seal(
        {
            "id": PACKAGE,
            "title": "Essential",
            "version": "2.0.0",
            "rule_ids": ["fixture"],
            "rule_pins": [deepcopy(pin)],
            "rule_count": 1,
        }
    )
    return _seal(
        {
            "schema": "opencdr.detection-packages/v1",
            "catalog": {"release_id": "fixture"},
            "profiles": [profile],
            "rules": [{**pin, "source_json": raw, "document": document}],
        }
    )


def _api(routes):
    """Reject unexpected paths and every write, including during an error."""

    def request(method, path, body):
        assert method == "GET" and body is None
        return 200, {"deployment": DEPLOYMENT, **routes[path]}

    return Mock(config={"deployment": DEPLOYMENT}, request=Mock(side_effect=request))


def _inventory(catalog):
    profile = catalog["profiles"][0]
    return {
        "schema": catalog["schema"],
        "catalog": deepcopy(catalog["catalog"]),
        "actor": ACTOR,
        "review_setup": "empty",
        "review_setup_effect": deepcopy(EFFECT),
        "packages": [
            {
                **{key: profile[key] for key in ("id", "title", "version", "rule_count", "sha256")},
                "enabled_rule_count": 1,
                "notify_rule_count": 0,
                "state": "available",
            }
        ],
    }


def _runtime(tmp_path, entries):
    path = tmp_path / "runtime.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries:
            archive.writestr(name, content)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_zip_requires_exact_reviewed_bytes_and_only_one_catalog(tmp_path):
    value = json.dumps(_catalog()).encode()
    asset = ("src/domain/detection_packages.json", value)
    pin = _runtime(tmp_path, [asset])
    assert packages.load_catalog(tmp_path, pin) == _catalog()
    with pytest.raises(FleetManagerError):
        packages.load_catalog(tmp_path, "0" * 64)
    with pytest.warns(UserWarning, match="Duplicate name"):
        pin = _runtime(tmp_path, [asset, asset])
    with pytest.raises(FleetManagerError):
        packages.load_catalog(tmp_path, pin)


@pytest.mark.parametrize(
    "content", [None, b"{", b"{}" + b" " * 999_999], ids=["missing", "invalid", "oversized"]
)
def test_zip_refuses_unusable_embedded_catalog(tmp_path, content):
    entries = [] if content is None else [(packages.ASSET, content)]
    pin = _runtime(tmp_path, entries)
    with pytest.raises(FleetManagerError):
        packages.load_catalog(tmp_path, pin)


def test_native_proposal_keeps_source_bytes_and_excludes_only_root_attribution():
    catalog = _catalog()
    original = deepcopy(catalog)
    document = catalog["rules"][0]["document"]
    assert packages.operation(catalog, catalog["profiles"][0]) == {
        "kind": "package.apply",
        "changes": [
            {
                "resource": "rule",
                "id": "fixture",
                "rule_kind": "signal",
                "action": "put",
                "expected_rev": 0,
                "document": document,
            }
        ],
    }
    assert catalog == original
    assert "created_by" not in document
    assert json.loads(catalog["rules"][0]["source_json"])["created_by"] == "opencdr"


@pytest.mark.parametrize(
    "change",
    [
        {"rule_kind": "correlation"},
        {"rule_id": "other"},
        {"version": 4},
        {"response_actions": ["unexpected"]},
        {"response_module": "unexpected"},
        {"notify": 0},
        {"enabled": 1},
    ],
)
def test_even_resealed_content_must_be_the_reviewed_unarmed_signal(change):
    catalog = _catalog(**change)
    with pytest.raises(FleetManagerError):
        packages.operation(catalog, catalog["profiles"][0])


@pytest.mark.parametrize("fault", ["profile", "rule-pin", "duplicate", "raw", "document", "native"])
def test_proposal_checks_each_pin_independently_of_the_catalog_checksum(fault):
    catalog = _catalog()
    profile, entry = catalog["profiles"][0], catalog["rules"][0]
    if fault == "profile":
        profile["title"] = "Changed"
    elif fault == "rule-pin":
        profile["rule_pins"][0]["source_sha256"] = "f" * 64
        _seal(profile)
    elif fault == "duplicate":
        catalog["rules"].append(deepcopy(entry))
    elif fault == "raw":
        entry["source_json"] += " "
    elif fault == "document":
        entry["document"]["notify"] = True
    else:
        entry["native_document_sha256"] = "e" * 64
        profile["rule_pins"][0]["native_document_sha256"] = "e" * 64
        _seal(profile)
    with pytest.raises(FleetManagerError):
        packages.operation(_seal(catalog), profile)


def test_native_document_must_match_the_json_type_even_when_python_values_compare_equal():
    catalog = _catalog()
    entry = catalog["rules"][0]
    entry["document"]["notify"] = 0
    assert entry["native_document_sha256"] != digest(entry["document"])
    with pytest.raises(FleetManagerError):
        packages.operation(_seal(catalog), catalog["profiles"][0])


def test_inventory_checks_current_actor_manifest_and_setup_before_any_write():
    catalog = _catalog()
    report = _inventory(catalog)
    api = _api({"/detection-packages": report})
    assert packages.inventory(api, ACTOR, catalog) == ({PACKAGE: "available"}, "empty")
    api.request.assert_called_once_with("GET", "/detection-packages", None)
    assert digest(packages.setup_effect(DEPLOYMENT, ACTOR)) == digest(EFFECT)
    report.update(review_setup="configured", review_setup_effect=None)
    report["packages"][0]["state"] = "stored"
    assert packages.inventory(api, ACTOR, catalog) == ({PACKAGE: "stored"}, "configured")


@pytest.mark.parametrize(
    "change",
    [
        {"target_id": SCOPE + "-other"},
        {"grant_lifetime_seconds": 1801},
        {"selected_package_only": False},
        {"permissions": ["approve", "mutate", "policy_admin", "read"]},
        {"operations": ["package.apply", "rule.write"]},
        {"reviewers": [OTHER]},
        {"allow_self_if_sole": False},
        {"allow_self_if_sole": 1},
        {"emergency_actors": [ACTOR]},
    ],
)
def test_setup_effect_cannot_differ_from_the_disclosed_scope(change):
    catalog = _catalog()
    report = _inventory(catalog)
    report["review_setup_effect"].update(change)
    with pytest.raises(FleetManagerError):
        packages.inventory(_api({packages.ROUTE: report}), ACTOR, catalog)


@pytest.mark.parametrize(
    "fault",
    [
        "deployment",
        "actor",
        "catalog",
        "checksum",
        "manifest",
        "enabled_rule_count",
        "notify_rule_count",
        "rule_count",
        "state",
        "missing-effect",
        "unexpected-effect",
    ],
)
def test_inventory_rejects_wrong_scope_or_inconsistent_metadata(fault):
    catalog = _catalog()
    report = _inventory(catalog)
    item = report["packages"][0]
    if fault == "deployment":
        report["deployment"] = {**DEPLOYMENT, "home_region": "us-west-2"}
    elif fault == "actor":
        report["actor"] = OTHER
    elif fault == "catalog":
        report["catalog"]["release_id"] = "other"
    elif fault == "checksum":
        catalog["sha256"] = "0" * 64
    elif fault == "manifest":
        item["sha256"] = "1" * 64
    elif fault == "state":
        item["state"] = "active"
    elif fault == "missing-effect":
        report["review_setup_effect"] = None
    elif fault == "unexpected-effect":
        report["review_setup"] = "configured"
    else:
        item[fault] += 1
    with pytest.raises(FleetManagerError):
        packages.inventory(_api({packages.ROUTE: report}), ACTOR, catalog)


@pytest.mark.parametrize(
    "key,value",
    [
        ("rule_count", True),
        ("enabled_rule_count", True),
        ("notify_rule_count", False),
    ],
)
def test_inventory_counts_cannot_be_booleans_even_with_equal_values(key, value):
    catalog = _catalog()
    report = _inventory(catalog)
    report["packages"][0][key] = value
    with pytest.raises(FleetManagerError):
        packages.inventory(_api({packages.ROUTE: report}), ACTOR, catalog)


@pytest.fixture
def authority(monkeypatch):
    monkeypatch.setattr(packages, "time", Mock(time=Mock(return_value=1000)))
    policy = {
        "reviewers": [ACTOR],
        "allow_self_if_sole": True,
        "operations": ["package.apply"],
        "max_lifetime_seconds": 1800,
        "emergency_actors": [],
    }
    row = {"owner": SCOPE, "rev": 2, "policy": policy, "policy_sha256": digest(policy)}
    grant = {
        "actor": ACTOR,
        "owner": SCOPE,
        "enabled": True,
        "expires_at": 2800,
        "revision": 3,
        "target_ids": [SCOPE],
        "permissions": ["approve", "mutate", "read"],
        "operations": ["package.apply"],
    }
    api = _api({"/review-policy": {"policy": row}, f"/review-grants/{ACTOR}": {"grant": grant}})
    return packages.read_authority(api, ACTOR)


def test_approval_requires_explicit_sole_reviewer_and_permission(authority):
    assert packages.validate_authority(authority, SCOPE, ACTOR) is True
    row = authority["policy"]
    for changes in ({"reviewers": [ACTOR, OTHER]}, {"allow_self_if_sole": False}):
        row["policy"].update(reviewers=[ACTOR], allow_self_if_sole=True)
        row["policy"].update(changes)
        row["policy_sha256"] = digest(row["policy"])
        assert packages.validate_authority(authority, SCOPE, ACTOR) is False
    row["policy"]["allow_self_if_sole"] = True
    row["policy_sha256"] = digest(row["policy"])
    authority["grant"]["permissions"] = ["mutate"]
    assert packages.validate_authority(authority, SCOPE, ACTOR) is False


@pytest.mark.parametrize(
    "section,change",
    [
        ("grant", {"actor": OTHER}),
        ("grant", {"owner": "elsewhere"}),
        ("grant", {"enabled": False}),
        ("grant", {"expires_at": 1015}),
        ("grant", {"target_ids": ["elsewhere"]}),
        ("grant", {"permissions": ["approve"]}),
        ("grant", {"operations": ["rule.write"]}),
        ("policy", {"owner": "elsewhere"}),
        ("policy", {"policy_sha256": "f" * 64}),
    ],
)
def test_invalid_or_expiring_authority_rejected(authority, section, change):
    authority[section].update(change)
    with pytest.raises(FleetManagerError):
        packages.validate_authority(authority, SCOPE, ACTOR)

"""Offline package preferences, source dependencies and final review boundaries."""

import json
import zipfile
from argparse import Namespace
from unittest.mock import Mock

import pytest
from test_detection_package_contract import PACKAGE, _catalog, _seal

from opencdr_deploy import core_config_packages as package_ui
from opencdr_deploy import detection_packages, guided_packages, rule_status
from opencdr_deploy import guided_wizard as wizard
from opencdr_deploy.artifacts import sha256
from opencdr_deploy.fleet_api import FleetManagerError

TRAIL = "cloudtrail-management-events"
FINDINGS = "guardduty-findings"


def _bundle(source=TRAIL, service="iam"):
    conditions = [{"field": "source", "op": "equals", "value": "cloudtrail"}]
    if service:
        conditions.append(
            {"field": "api.service", "op": "equals", "value": f"{service}.amazonaws.com"}
        )
    catalog = _catalog(conditions=conditions)
    profile = catalog["profiles"][0]
    profile["telemetry_requirements"] = [{"rule_id": "fixture", "telemetry": [source]}]
    _seal(profile)
    return _seal(catalog)


def _release(folder, catalog, *, configurable=False):
    with zipfile.ZipFile(folder / "runtime.zip", "w") as archive:
        if catalog:
            archive.writestr(detection_packages.ASSET, json.dumps(catalog))
    parameters = (
        "Stage",
        "ArtifactBucket",
        "ArtifactKey",
        "LegacyApiEnabled",
        "ManagementPrincipalArns",
        "PreserveRoleNames",
    )
    template = {"Parameters": dict.fromkeys(parameters, {})}
    if configurable:
        template["Outputs"] = {"CoreConfigurationVersion": {"Value": "1"}}
        for name in ("CloudTrailEnabled", "GuardDutyFindingsEnabled", "XRayEnabled"):
            template["Parameters"][name] = {
                "Type": "String",
                "AllowedValues": ["true", "false"],
                "Default": "true",
            }
    (folder / "template.json").write_text(json.dumps(template))
    manifest = {
        "schema": "opencdr.deployment/1",
        "product": "opencdr",
        "version": "1.4.0",
        "management_contract_major": 2,
        "files": {
            name: sha256((folder / name).read_bytes()) for name in ("runtime.zip", "template.json")
        },
    }
    raw = json.dumps(manifest).encode()
    (folder / "release.json").write_bytes(raw)
    return sha256(raw)


def test_package_preview_binds_release_and_runtime(tmp_path):
    catalog = _bundle()
    pin = _release(tmp_path, catalog)
    assert package_ui.load(tmp_path, pin) == catalog
    with pytest.raises(FleetManagerError, match="manifest digest"):
        package_ui.load(tmp_path, "b" * 64)
    with (tmp_path / "runtime.zip").open("ab") as archive:
        archive.write(b"changed")
    with pytest.raises(FleetManagerError, match="Release file digest mismatch"):
        package_ui.load(tmp_path, pin)


def test_old_release_without_catalog_is_optional(tmp_path, monkeypatch):
    pin = _release(tmp_path, None)
    assert package_ui.load(tmp_path, pin) is None
    assert "Unavailable" in package_ui.label(None, None)
    monkeypatch.setattr(wizard, "choose", Mock(side_effect=AssertionError))
    assert package_ui.choose(None) is None
    with pytest.raises(FleetManagerError):
        package_ui.label(None, PACKAGE)


def test_release_with_unbound_rule_input_is_rejected(tmp_path):
    catalog = _bundle()
    profile = catalog["profiles"][0]
    profile["telemetry_requirements"][0]["rule_id"] = "another-rule"
    _seal(profile)
    pin = _release(tmp_path, _seal(catalog))
    with pytest.raises(FleetManagerError, match=detection_packages.MISMATCH):
        package_ui.load(tmp_path, pin)


@pytest.mark.parametrize(
    "source, service, disabled, affected",
    [
        (TRAIL, "iam", ["aws.iam"], True),
        (TRAIL, "iam", [TRAIL, "aws.iam"], True),
        (TRAIL, "iam", ["aws.sts"], False),
        (TRAIL, "guardduty", [FINDINGS], False),
        (TRAIL, "guardduty", ["aws.guardduty"], True),
        (FINDINGS, None, ["aws.guardduty"], False),
        (FINDINGS, None, [FINDINGS], True),
        ("cloudtrail-data-events", "dynamodb", ["aws.dynamodb"], True),
        ("cloudtrail-signin-events", "signin", ["aws.signin"], True),
        ("cloudtrail-read-management-events", "ssm", ["aws.ssm"], True),
        (TRAIL, None, ["aws.sts"], True),
    ],
)
def test_source_review_distinguishes_categories_and_individual_services(
    source, service, disabled, affected, capsys
):
    catalog = _bundle(source, service)
    missing = package_ui.preview(catalog, PACKAGE, disabled)
    assert missing == (("fixture",) if affected else ())
    text = " ".join(capsys.readouterr().out.split())
    assert ("Disabled sources affect 1 of 1" in text) == affected
    assert ("possible partial coverage" in text) == (service is None and source == TRAIL)
    assert ("AWS charges" in text) == (source == "cloudtrail-data-events")
    assert "Check actual event delivery" in text
    assert "api.service" not in text


def test_comparison_names_the_service_required_by_each_rule(capsys):
    catalog = _bundle()
    guided_packages._compare(catalog, catalog["profiles"])
    output = " ".join(capsys.readouterr().out.split())
    assert "fixture · enabled · notify off" in output
    assert "Needs IAM, CloudTrail management events" in output
    assert "api.service" not in output


def test_all_service_filters_exclude_even_broad_cloudtrail_rules(capsys):
    from opencdr_deploy.core_config import SOURCES

    assert package_ui.preview(_bundle(service=None), PACKAGE, SOURCES) == ("fixture",)
    assert "partial coverage" not in capsys.readouterr().out


def test_missing_requirements_stay_unverified(capsys):
    assert package_ui.preview(_catalog(), PACKAGE, [TRAIL]) == ()
    assert "requirements unavailable" in capsys.readouterr().out


@pytest.mark.parametrize("answer, expected", [(PACKAGE, PACKAGE), ("later", None)])
def test_preinstall_selection_only_saves_preference(monkeypatch, answer, expected):
    choose = Mock(side_effect=["compare", answer])
    monkeypatch.setattr(wizard, "choose", choose)
    monkeypatch.setattr(wizard, "confirm", Mock(side_effect=AssertionError))
    monkeypatch.setattr(detection_packages, "request", Mock(side_effect=AssertionError))
    assert package_ui.choose(_bundle(), PACKAGE) == expected
    assert choose.call_count == 2
    assert "Choose after installation" in choose.call_args.args[1]["later"]


def _ready(tmp_path, configuration, account="111111111111"):
    args = Namespace(plan=tmp_path / "plan.json", plan_sha256="a" * 64)
    config = {"core": {"region": "us-east-1", "stage": "dev", "configuration": configuration}}
    return {
        "target": guided_packages.Target(args, config, account),
        "catalog": _bundle(),
        "state": "available",
        "setup": "configured",
        "binding": {"profile": "test"},
        "authority": {"grant": {}},
        "attempt": None,
        "sole": False,
    }


def _two_profiles():
    catalog = _bundle()
    profile = catalog["profiles"][0]
    catalog["profiles"].append(_seal({**profile, "id": "aws-standard", "title": "Standard"}))
    return _seal(catalog)


def test_default_is_consensus_only(tmp_path):
    ready = [_ready(tmp_path, {"package": "aws-standard"})]
    assert guided_packages._preferred(ready) == "aws-standard"
    ready.append(_ready(tmp_path, {"package": PACKAGE}, "222222222222"))
    assert guided_packages._preferred(ready) is None


def test_preference_does_not_skip_selection_or_authorize_writes(tmp_path, monkeypatch):
    item = _ready(tmp_path, {"package": "aws-standard"})
    item["catalog"] = _two_profiles()
    selection = Mock(return_value="later")
    monkeypatch.setattr(wizard, "choose", selection)
    monkeypatch.setattr(guided_packages, "_observe", lambda _: item)
    monkeypatch.setattr(guided_packages, "_initialize", Mock(side_effect=AssertionError))
    monkeypatch.setattr(guided_packages, "_apply", Mock(side_effect=AssertionError))
    target = item["target"]
    result = guided_packages.configure(target.plan, [target])
    assert result[0]["state"] == "deferred"
    assert next(iter(selection.call_args.args[1])) == "aws-standard"
    assert selection.call_args.kwargs["default"] == "1"


def test_original_review_takes_priority_over_preference(tmp_path, monkeypatch):
    item = _ready(tmp_path, {"package": "aws-standard"})
    item["catalog"] = _two_profiles()
    item["attempt"] = {"package_id": PACKAGE, "approval_id": "test-approval"}
    monkeypatch.setattr(wizard, "choose", Mock(side_effect=AssertionError))
    monkeypatch.setattr(guided_packages, "_observe", lambda _: item)
    monkeypatch.setattr(guided_packages, "_review_inputs", Mock())
    monkeypatch.setattr(guided_packages, "_initialize", Mock())
    confirm = Mock(side_effect=FleetManagerError("approval declined"))
    monkeypatch.setattr(guided_packages, "_confirm", confirm)
    monkeypatch.setattr(guided_packages, "_apply", Mock(side_effect=AssertionError))
    target = item["target"]
    with pytest.raises(FleetManagerError, match="approval declined"):
        guided_packages.configure(target.plan, [target])
    assert confirm.call_args.args[2]["package"]["package_id"] == PACKAGE


def test_final_check_recalculates_for_changed_preference(tmp_path, monkeypatch, capsys):
    from opencdr_deploy import core_config

    item = _ready(tmp_path, {"package": "aws-standard"})
    catalog = _two_profiles()
    rule_status.catalog_report(catalog)
    disabled = Mock(return_value=("aws.iam",))
    monkeypatch.setattr(core_config, "disabled", disabled)
    guided_packages._review_inputs([item], catalog, catalog["profiles"][0])
    assert "Disabled sources affect" in capsys.readouterr().out
    disabled.assert_called_once_with({"package": "aws-standard"})

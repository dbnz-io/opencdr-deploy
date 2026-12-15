"""Exercise the public parser, wizard and private review record with no AWS credentials."""

import json
import stat
from types import SimpleNamespace

import pytest
from test_detection_package_contract import DEPLOYMENT, _runtime
from test_rule_status import SECRET, Core, catalog

from opencdr_deploy import cli, rule_display, rule_journal
from opencdr_deploy import rule_cli as rules
from opencdr_deploy.fleet_api import FleetManagerError


@pytest.fixture
def selected(tmp_path, monkeypatch):
    core = Core()
    core.base = "https://example.invalid"
    target = SimpleNamespace(
        name="my-core",
        mode="core",
        label="Training · 111111111111",
        profile="training",
        deployment=DEPLOYMENT,
        account=DEPLOYMENT["account_id"],
        region=DEPLOYMENT["home_region"],
        stage=DEPLOYMENT["stage"],
        selection_sha256=None,
        fleet=None,
        actor=lambda api: "actor",
        catalog=catalog,
        connect=lambda **kw: core,
    )
    items = [target]
    monkeypatch.setattr(
        rules.rule_targets,
        "discover",
        lambda path, name=None: [i for i in items if not name or i.name == name],
    )
    monkeypatch.setattr(rules.notifications, "_interactive", lambda: False)

    def run(*args):
        return cli.main(["--registry", str(tmp_path / "registry.json"), "rules", *args])

    return SimpleNamespace(
        items=items, target=target, core=core, run=run, registry=tmp_path / "registry.json"
    )


@pytest.mark.parametrize("task", rules.READ)
@pytest.mark.parametrize("machine", [True, False])
def test_reports(selected, task, machine, capsys):
    if task == "packages":
        selected.target.connect = lambda **kw: pytest.fail("Offline packages contacted Core")
    assert selected.run(task, "--name", "my-core", *(["--json"] if machine else [])) == 0
    out = capsys.readouterr().out
    assert SECRET not in out
    if machine:
        item = json.loads(out)["targets"][0]
        assert item["rules"][0]["rule_id"] == "fixture"
        if task != "packages":
            assert item["rules"][0]["evaluator"] == "observed"
    else:
        assert "Training" in out
        if task == "coverage":
            assert "Core alerts" in out and "Source sampled" in out
            assert "CloudTrail management events" in out


def test_packaged_offline(selected, tmp_path, capsys):
    pin = _runtime(tmp_path, [("src/domain/detection_packages.json", json.dumps(catalog()))])
    selected.items.clear()
    assert (
        selected.run(
            "packages",
            "--catalog",
            str(tmp_path),
            "--runtime-sha256",
            pin,
            "--package",
            "essential",
            "--json",
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["rules"][0]["rule_id"] == "fixture"
    assert selected.run("packages", "--catalog", str(tmp_path), "--runtime-sha256", "0" * 64) == 1


def test_menu(selected, monkeypatch, capsys):
    monkeypatch.setattr(rules.notifications, "_interactive", lambda: True)
    monkeypatch.setattr(rules.ui, "choose", lambda *a: "status")
    assert selected.run() == 0
    assert "1 enabled" in capsys.readouterr().out


def test_unavailable_and_empty(selected, capsys):
    selected.core.fail.add("/rules")
    assert selected.run("list") == 1
    assert "number installed is unknown" in capsys.readouterr().out
    selected.core.fail.clear()
    selected.core.docs.clear()
    assert selected.run("list") == 0
    assert "No rules stored" in capsys.readouterr().out


@pytest.mark.parametrize("task", ["enable", "disable", "notify", "update", "install"])
def test_dry_run(selected, tmp_path, task, capsys):
    args = ["--rule", "fixture"] if task in rules.FLAGS else ["--package", "essential"]
    if task == "notify":
        args += ["--off"]
    assert selected.run(task, *args) == 1
    assert selected.run(task, "--dry-run", *args) == 0
    out = capsys.readouterr().out
    assert "Dry run" in out and SECRET not in out
    if task == "disable":
        assert "Enabled on → off" in out
    if task == "notify":
        assert "Notify on → off" in out
    assert not list(tmp_path.glob("*.json"))


def test_first_package_uses_activated_target(selected, monkeypatch):
    selected.core.docs.clear()
    package = SimpleNamespace(plan=object())
    selected.target.package_target = lambda: package
    monkeypatch.setattr(rules.notifications, "_interactive", lambda: True)

    def configure(plan, targets, package_id):
        assert plan is package.plan and targets == [package] and package_id == "aws-essential"
        return [{"state": "stored"}]

    monkeypatch.setattr(rules.guided_packages, "configure", configure)
    assert selected.run("install", "--package", "essential") == 0


def test_sample_requires_consent_and_one_rule(selected, monkeypatch, tmp_path, capsys):
    sample = tmp_path / "event.json"
    sample.write_text(json.dumps({"keep_private": SECRET}))
    monkeypatch.setattr(rules.notifications, "_interactive", lambda: True)
    monkeypatch.setattr(rules.ui, "decide", lambda *a, **kw: False)
    sent = []

    def evaluate(api, rule, payload):
        sent.append(payload)
        return dict(matches=1, skipped=0, unknown=0, evaluated=1, warnings=0)

    monkeypatch.setattr(rules.rule_test, "evaluate", evaluate)
    args = ["test", "--rule", "fixture", "--file", str(sample)]
    assert selected.run(*args) == 1
    assert sent == []
    monkeypatch.setattr(rules.ui, "decide", lambda *a, **kw: True)
    assert selected.run(*args, "--rule", "fixture") == 1
    assert selected.run(*args) == 0
    assert sent == [{"events": [{"keep_private": SECRET}], "lists": {}}]
    assert SECRET not in capsys.readouterr().out


@pytest.mark.parametrize("option", [["--agent", "my-core"], ["--all"], ["--group", "team"]])
def test_fleet_selection(selected, option, capsys):
    seen = []

    def members(group=None):
        seen.append(group)
        return [selected.target]

    fleet = SimpleNamespace(
        mode="fleet",
        name="fleet",
        members=members,
        notification_inventory=lambda: {
            "collection_enabled": True,
            "channels": {"discord": {"agents": ["my-core"], "severities": ["HIGH"]}},
        },
    )
    selected.items[:] = [fleet]
    assert selected.run("coverage", "--mode", "fleet", *option, "--json") == 0
    out = json.loads(capsys.readouterr().out)
    assert seen == ["team" if option[0] == "--group" else None]
    row = out["targets"][0]["rules"][0]
    assert row["fleet_notification"] == "eligible" and row["fleet_channels"] == ["discord"]
    assert selected.run("coverage", "--agent", "other") == 1
    assert selected.run("coverage", "--mode", "fleet", "--json") == 1


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"notify": False}, "rule-off"),
        ({"enabled": False}, "disabled"),
        ({"fleet_source": "guardduty"}, "guardduty-off"),
        ({"severity": "LOW"}, "filtered"),
        ({"fleet_source": "unknown"}, "conditional"),
    ],
)
def test_fleet_routing(changes, expected):
    rule = {"enabled": True, "notify": True, "fleet_source": "other", "severity": "HIGH", **changes}
    report = {"rules": [rule]}
    rule_display.fleet_routes(
        report,
        "agent",
        {
            "collection_enabled": True,
            "channels": {"slack": {"agents": ["*"], "severities": ["HIGH"]}},
        },
    )
    assert rule["fleet_notification"] == expected


def test_private_journal_refuses_wrong_actor_origin_revision_and_tampering(selected):
    def lock(actor="actor"):
        return rule_journal.locked(selected.registry, selected.target, selected.core, actor)

    with lock() as review:
        attempt = {"actor": "actor", "sent": {"setup": {}}}
        review.begin(attempt, {"summary": [], "skipped": []})
        review.save(attempt)
        assert stat.S_IMODE(review.path.stat().st_mode) == 0o600
        with pytest.raises(FleetManagerError), lock():
            pytest.fail("Parallel writer admitted")
    with pytest.raises(FleetManagerError), lock("other"):
        pytest.fail("Wrong actor admitted")
    selected.target.selection_sha256 = "changed"
    with pytest.raises(FleetManagerError), lock():
        pytest.fail("New selection admitted")
    selected.target.selection_sha256 = None
    with lock() as current:
        assert current.current["attempt"] == attempt
    original = review.path.read_text()
    review.path.write_text(original.replace("setup", "approve"))
    with pytest.raises(FleetManagerError), lock():
        pytest.fail("Corrupt prior request admitted")


def test_common_catalog_avoids_fleet_or_aws(selected, capsys):
    from copy import copy

    other = copy(selected.target)
    other.name = "second-core"
    selected.items.extend([other, SimpleNamespace(mode="fleet", name="fleet")])
    selected.target.connect = lambda **kw: pytest.fail("Unexpected connection")
    assert selected.run("packages") == 0
    assert "Same local catalog for 2" in capsys.readouterr().out
    assert selected.run("packages", "--json") == 0
    assert len(json.loads(capsys.readouterr().out)["targets"]) == 2

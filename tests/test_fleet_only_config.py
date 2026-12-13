import json

import pytest
from test_guided_install import FLEET_ACCOUNT, disallow_session, target
from test_guided_install import pinned_release as pinned_release

from opencdr_deploy import artifacts, cli, guided_wizard
from opencdr_deploy import guided_install as guide
from opencdr_deploy.fleet_api import FleetManagerError


def test_fleet_only_plan_and_status_need_no_core_or_organization(
    tmp_path, pinned_release, monkeypatch, capsys
):
    monkeypatch.setattr(guide.boto3, "Session", disallow_session)
    configuration = {"mode": "fleet", "fleet": target(FLEET_ACCOUNT, "fleet")}
    inputs = guide.private_write(tmp_path / "config.json", configuration)
    plan = tmp_path / "fleet.json"

    assert cli.main(["install", "plan", "--config", str(inputs), "--output", str(plan)]) == 0
    receipt = json.loads(capsys.readouterr().out)
    reviewed = json.loads(plan.read_text())
    assert guide.read_plan(plan, receipt["plan_sha256"]) == guide.validate_config(
        configuration, tmp_path
    )
    assert receipt["cloud_writes"] is False
    assert receipt["plan_sha256"] == artifacts.sha256(plan.read_bytes())
    assert plan.stat().st_mode & 0o777 == 0o600
    assert set(reviewed["releases"]) == {"fleet"}
    assert "core_trust" not in reviewed["effects"]
    assert "organizations" not in reviewed["effects"]

    original = ["--plan", str(plan), "--plan-sha256", receipt["plan_sha256"]]
    assert cli.main(["install", "status", *original]) == 0
    status = json.loads(capsys.readouterr().out)
    assert set(status["parts"]) == {"fleet"}
    assert status["parts"]["fleet"]["state"] == "not-prepared"
    assert cli.main(["install", "backfill", *original]) == 1
    assert "Start Core installation with ocdr install core" in capsys.readouterr().err
    assert cli.main(["install", "prepare", "--part", "core", *original]) == 1
    assert "outside the reviewed plan" in capsys.readouterr().err


@pytest.mark.parametrize("invalid_part", ["core", "organization", "existing Fleet"])
def test_fleet_only_config_rejects_unreviewed_parts(tmp_path, invalid_part):
    fleet = target(FLEET_ACCOUNT, "fleet")
    configuration = {"mode": "fleet", "fleet": fleet}
    if invalid_part == "existing Fleet":
        fleet["source"] = "existing"
    else:
        configuration[invalid_part] = {}
    with pytest.raises(FleetManagerError):
        guide.validate_config(configuration, tmp_path)


@pytest.mark.parametrize(
    ("arguments", "mode", "phase"),
    [
        (["fleet"], None, "fleet"),
        (["core"], None, "core"),
        (["--enrollment-mode", "automatic", "core"], "automatic", "core"),
        (["core", "--enrollment-mode", "review-first"], "review-first", "core"),
    ],
)
def test_install_phase_starts_directly(tmp_path, monkeypatch, arguments, mode, phase):
    registry = tmp_path / "registry.json"
    chosen = []

    def start(registry_path, enrollment_mode, *, phase):
        assert registry_path == registry
        chosen.append({"enrollment_mode": enrollment_mode, "phase": phase})
        return chosen[-1]

    monkeypatch.setattr(guided_wizard, "start", start)
    assert cli.main(["--registry", str(registry), "install", *arguments]) == 0
    assert chosen == [{"enrollment_mode": mode, "phase": phase}]


@pytest.mark.parametrize(
    "arguments",
    [
        ["--enrollment-mode", "automatic", "fleet"],
        ["--enrollment-mode", "automatic", "core", "--enrollment-mode", "review-first"],
    ],
)
def test_phase_rejects_out_of_scope_enrollment_before_setup(monkeypatch, arguments):
    monkeypatch.setattr(guided_wizard, "start", disallow_session)
    assert cli.main(["install", *arguments]) == 1

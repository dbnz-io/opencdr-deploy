import json
from argparse import Namespace
from types import SimpleNamespace

import pytest
from botocore.exceptions import ClientError
from test_guided_fleet_reuse import fleet  # noqa: F401
from test_guided_install import organization, pinned_release  # noqa: F401

from opencdr_deploy import cli, regional_install, regional_preflight, regional_wizard
from opencdr_deploy import guided_install as guide
from opencdr_deploy import guided_wizard as wizard

ACCOUNT = "222222222222"
PROFILE = "regional-pilot"
HOME = "us-east-1"
SECOND = "us-west-2"
DENIED = "eu-west-1"
REGIONS = [HOME, SECOND, DENIED]


@pytest.fixture
def choices(tmp_path, monkeypatch):
    monkeypatch.setattr(wizard, "terminal", lambda: None)
    monkeypatch.setattr(
        guide,
        "inspect_local",
        lambda _: {
            "profiles": [PROFILE],
            "registered_fleet_names": ["security"],
        },
    )
    monkeypatch.setattr(wizard, "selected_profile", lambda _: PROFILE)
    monkeypatch.setattr(
        wizard,
        "identity_input",
        lambda *_, **__: (
            SimpleNamespace(region_name=HOME),
            ACCOUNT,
        ),
    )
    monkeypatch.setattr(
        regional_preflight,
        "discover",
        lambda *_: {
            "regions": [{"region": region, "state": "enabled"} for region in REGIONS],
        },
    )
    monkeypatch.setattr(wizard, "release", lambda _: (str(tmp_path / "core"), "a" * 64))
    monkeypatch.setattr(wizard, "bootstrap_input", lambda *_: {})
    monkeypatch.setattr(
        wizard.guided_releases,
        "verified_default_artifact_bucket",
        lambda *_, **__: "verified-artifact-bucket",
    )


def _install(tmp_path, monkeypatch, topology, fleet_choice=regional_wizard.INDEPENDENT):
    output = tmp_path / "plan.json"
    menu = {
        "Installation scope": "standalone",
        "Fleet Manager": fleet_choice,
        "How should these Regions be monitored?": topology,
        "Core home Region": HOME,
    }
    prompts = {
        "Core stage": "operator-pilot",
        "Regions to monitor, separated by commas or spaces (or all-enabled)": "all-enabled",
        "New path for the private regional installation plan": str(output),
        "Continue with only the verified coverage shown above? Type yes": "yes",
        "Review the first regional deployment now? Type yes": "no",
    }
    asks = []

    def choose(label, values):
        if label == "Core home Region":
            assert DENIED not in values
        assert menu[label] in values
        return menu[label]

    def ask(label, default=None):
        asks.append(label)
        return prompts.get(label, default or "")

    def check(profile, account, regions, *, kind, **_):
        assert (profile, account) == (PROFILE, ACCOUNT)
        [region] = regions
        # Same AWS account, but different actions can have different permissions.
        blocked = region == DENIED or (
            kind == "core" and region == SECOND and topology == regional_wizard.FORWARD
        )
        return {
            "regions": [
                {
                    "region": region,
                    "state": "blocked" if blocked else "available",
                    "checks": (
                        [
                            {
                                "action": "cloudformation:DescribeStacks",
                                "state": "denied",
                                "policy": "scp",
                            }
                        ]
                        if blocked
                        else []
                    ),
                    "missing_permissions": ["cloudformation:DescribeStacks"] if blocked else [],
                }
            ]
        }

    monkeypatch.setattr(regional_preflight, "check", check)
    monkeypatch.setattr(wizard, "choose", choose)
    monkeypatch.setattr(wizard, "ask", ask)
    result = wizard.start(tmp_path / "registry.json")
    return result, guide.read_json(output, result["plan_sha256"], private=True), asks


@pytest.mark.usefixtures("choices", "pinned_release")
def test_install_matches_topology_and_keeps_scp_exclusion_explicit(tmp_path, monkeypatch, capsys):
    result, plan, asks = _install(tmp_path, monkeypatch, regional_wizard.FORWARD)
    assert result["cloud_writes"] is False
    assert plan["requested_regions"] == REGIONS
    assert [cohort["region"] for cohort in plan["cohorts"]] == [HOME]
    assert plan["forwarding"] == [{"account_id": ACCOUNT, "source_region": SECOND}]
    assert [row["region"] for row in plan["excluded"]] == [DENIED]
    assert "Continue with only the verified coverage shown above? Type yes" in asks
    assert "cloudformation:DescribeStacks · denied · SCP" in capsys.readouterr().out


@pytest.mark.usefixtures("choices", "fleet")
def test_region_core_plans_reuse_exact_fleet_and_distinct_stages(
    tmp_path,
    monkeypatch,
    request,
):
    source, _, _, _ = request.getfixturevalue("fleet")
    reused = guide.reuse_fleet_target(source, PROFILE)
    # Keep the guided Fleet selector real while supplying the already verified binding.
    monkeypatch.setattr(guide, "reuse_fleet", lambda *_: reused)

    def existing_fleet(registry_path, local):
        assert local["registered_fleet_names"] == ["security"]
        return guide.reuse_fleet(registry_path, "security", PROFILE)

    monkeypatch.setattr(regional_wizard, "_existing_fleet", existing_fleet)
    result, plan, _ = _install(
        tmp_path, monkeypatch, regional_wizard.REGIONAL, regional_wizard.EXISTING
    )
    assert result["cloud_writes"] is False
    assert [child["region"] for child in plan["cohorts"]] == [HOME, SECOND]
    assert len({child["config"]["core"]["stage"] for child in plan["cohorts"]}) == 2
    assert all(child["config"]["fleet"] == reused for child in plan["cohorts"])
    assert all("release_directory" not in child["config"]["fleet"] for child in plan["cohorts"])


@pytest.mark.usefixtures("choices", "pinned_release")
def test_resume_one_region_denied_lets_second_resume_original_child(
    tmp_path,
    monkeypatch,
    capsys,
):
    result, plan, _ = _install(tmp_path, monkeypatch, regional_wizard.REGIONAL)
    attempts = []
    states = iter(
        [f"Deploy or resume Core in {HOME}", f"Deploy or resume Core in {SECOND}", "Exit"]
    )
    monkeypatch.setattr(wizard, "choose", lambda *_: next(states))

    def refresh(_profile, _account, regions, **_kwargs):
        [region] = regions
        state = "blocked" if region == HOME else "available"
        return {"regions": [{"state": state, "missing_permissions": []}]}

    monkeypatch.setattr(regional_preflight, "check", refresh)
    monkeypatch.setattr(
        wizard,
        "resume",
        lambda child, config, **_: attempts.append(guide.read_plan(child.plan, child.plan_sha256)),
    )
    path = result["plan"]
    pin = result["plan_sha256"]
    assert cli.main(["install", "resume", "--plan", path, "--plan-sha256", pin]) == 0
    assert [config["core"]["region"] for config in attempts] == [SECOND]
    output = capsys.readouterr().out
    assert "Other Regions can continue" in output
    assert not (tmp_path / f"plan.json.region.{HOME}.json").exists()
    assert (tmp_path / f"plan.json.region.{SECOND}.receipt.json").exists()

    def denied(*_):
        raise ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "test only"}}, "DescribeStacks"
        )

    monkeypatch.setattr(guide, "status", denied)
    prepared = regional_install.status(
        Namespace(plan=tmp_path / "plan.json", plan_sha256=pin),
        plan,
    )
    assert [row["state"] for row in prepared["regions"]] == ["not-started", "blocked"]


def test_preflight_dispatch_presents_exact_missing_action(monkeypatch, capsys):
    monkeypatch.setattr(
        regional_preflight,
        "check",
        lambda *_, **__: {
            "state": "partial",
            "regions": [
                {"region": HOME, "state": "available", "missing_permissions": []},
                {
                    "region": DENIED,
                    "state": "blocked",
                    "missing_permissions": ["events:DescribeEventBus"],
                },
            ],
        },
    )
    assert (
        cli.main(
            [
                "install",
                "preflight",
                "--profile",
                PROFILE,
                "--account-id",
                ACCOUNT,
                "--region",
                HOME,
                "--region",
                DENIED,
            ]
        )
        == 0
    )
    data = json.loads(capsys.readouterr().out)
    assert data["regions"][1]["missing_permissions"] == ["events:DescribeEventBus"]


@pytest.mark.usefixtures("choices", "fleet", "pinned_release")
def test_shared_fleet_can_deploy_even_if_first_core_region_is_now_blocked(
    tmp_path,
    monkeypatch,
    request,
):
    source, _, _, _ = request.getfixturevalue("fleet")
    bound = guide.reuse_fleet_target(source, PROFILE)
    base = organization(tmp_path)
    # The shared Fleet and first Core use different IAM profiles.
    base["fleet"].update(guide.part_scope(bound))
    members = {base["organization"]["target_account_ids"][0]: "member"}
    other = {
        **base,
        "core": {**base["core"], "region": SECOND, "stage": "core-secondary"},
        "organization": {**base["organization"], "stack_set_name": "core-secondary"},
    }
    result = regional_install.write_plan(
        tmp_path / "regional.json",
        topology="regional",
        requested=[HOME, SECOND],
        cohorts=[
            {"region": HOME, "config": base, "members": members},
            {"region": SECOND, "config": other, "members": members},
        ],
        forwarding=[],
        excluded=[],
    )
    operations = []
    menu = iter(
        [
            f"Deploy or resume Core in {HOME}",
            "Review or deploy the shared Fleet Manager",
            f"Deploy or resume Core in {SECOND}",
            "Exit",
        ]
    )
    monkeypatch.setattr(wizard, "choose", lambda *_: next(menu))
    monkeypatch.setattr(
        regional_preflight,
        "check",
        lambda _profile, _account, regions, *, kind, **_: {
            "regions": [
                {"state": "blocked" if regions[0] == HOME and kind != "fleet" else "available"}
            ],
        },
    )
    monkeypatch.setattr(
        guide,
        "status",
        lambda *_, **__: {
            "parts": {"fleet": {"state": "not-prepared"}},
        },
    )
    monkeypatch.setattr(
        wizard,
        "infrastructure_step",
        lambda _, config, step: operations.append((step, config["fleet"]["region"])),
    )

    def after_verified_fleet(_, __):
        assert operations == [("prepare Fleet", HOME)]
        return bound

    monkeypatch.setattr(guide, "reuse_fleet_from_install", after_verified_fleet)
    monkeypatch.setattr(
        wizard,
        "resume",
        lambda _, config, **__: operations.append(
            ("Core with existing Fleet", config["core"]["region"], config["fleet"]),
        ),
    )
    assert (
        cli.main(
            [
                "install",
                "resume",
                "--plan",
                result["plan"],
                "--plan-sha256",
                result["plan_sha256"],
            ]
        )
        == 0
    )
    assert operations == [
        ("prepare Fleet", HOME),
        ("Core with existing Fleet", SECOND, bound),
    ]

import json
import re
import sys
from argparse import Namespace
from types import SimpleNamespace

import pytest
from botocore.exceptions import ClientError
from test_guided_fleet_reuse import fleet  # noqa: F401
from test_guided_install import organization, pinned_release  # noqa: F401

from opencdr_deploy import (
    __version__,
    cli,
    local_release,
    official_releases,
    regional_install,
    regional_preflight,
    regional_wizard,
)
from opencdr_deploy import guided_install as guide
from opencdr_deploy import guided_wizard as wizard
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.wizard_draft import Draft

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
    monkeypatch.setattr(wizard, "release", lambda *_: (str(tmp_path / "core"), "a" * 64))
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
        regional_wizard.CORE_LAYOUT_PROMPT: topology,
    }
    prompts = {
        wizard.CORE_STAGE_PROMPT: "operator-pilot",
        "Core home Region": HOME,
        "Regions to monitor, separated by commas or spaces (or all-enabled)": "all-enabled",
        "New path for the private regional installation plan": str(output),
        "Continue with only the verified coverage shown above? Type yes": "yes",
        "Review the first regional deployment now? Type yes": "no",
    }
    asks = []

    def choose(label, values):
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
    result = regional_wizard.start(tmp_path / "registry.json")
    return result, guide.read_json(output, result["plan_sha256"], private=True), asks


@pytest.mark.parametrize("answer", ["1", "One AWS account", "standalone", "one aws account"])
def test_displayed_scope_labels_keep_the_saved_value(monkeypatch, capsys, answer):
    options = {"standalone": "One AWS account", "organization": "Multiple AWS accounts"}
    monkeypatch.setattr(wizard, "ask", lambda _: answer)
    assert wizard.choose("Installation scope", options) == "standalone"
    assert capsys.readouterr().out == "  1. One AWS account\n  2. Multiple AWS accounts\n"


@pytest.mark.parametrize(
    ("interactive", "no_color", "term", "colored"),
    [
        (True, False, "xterm-256color", True),
        (True, True, "xterm-256color", False),
        (True, False, "dumb", False),
        (False, False, "xterm-256color", False),
    ],
)
def test_heading_respects_terminal_color_preferences(
    monkeypatch, capsys, interactive, no_color, term, colored
):
    monkeypatch.setattr(sys.stdout, "isatty", lambda: interactive)
    monkeypatch.setenv("TERM", term)
    monkeypatch.delenv("NO_COLOR", raising=False)
    if no_color:
        monkeypatch.setenv("NO_COLOR", "1")

    wizard.heading("Next steps")
    output = capsys.readouterr().out
    assert ("\033[" in output) is colored
    assert re.sub(r"\033\[[0-9;]+m", "", output) == "\n==> Next steps\n"


def test_bucket_setup_rechecks_default_on_enter_before_opening_a_new_review(monkeypatch, capsys):
    bucket = f"opencdr-artifacts-{ACCOUNT}-{HOME}"
    answers = iter([None, bucket])
    session = object()

    def verify(selected_session, account, region, *, stackset):
        assert (selected_session, account, region, stackset) == (session, ACCOUNT, HOME, False)
        return next(answers)

    monkeypatch.setattr(wizard.guided_releases, "verified_default_artifact_bucket", verify)
    monkeypatch.setattr("builtins.input", lambda _: "")
    assert wizard._artifact_bucket_input(PROFILE, session, ACCOUNT, HOME, stackset=False) == bucket
    assert list(answers) == []
    output = capsys.readouterr().out
    assert "Press Enter to review setting up the default bucket" in output
    assert "ocdr release bootstrap" not in output
    assert "ocdr release execute" not in output
    assert f"Verified artifact bucket {bucket}" in output


def test_stackset_still_accepts_a_customer_owned_bucket_name(monkeypatch):
    def verify(_session, _account, _region, *, stackset):
        assert stackset is True
        return None

    monkeypatch.setattr(wizard.guided_releases, "verified_default_artifact_bucket", verify)
    monkeypatch.setattr("builtins.input", lambda _: "approved-core-bucket")
    assert (
        wizard._artifact_bucket_input(PROFILE, object(), ACCOUNT, HOME, stackset=True)
        == "approved-core-bucket"
    )


def test_saving_and_exiting_without_a_bucket_retains_the_draft(tmp_path, monkeypatch):
    registry = tmp_path / "registry.json"
    label = "Existing, approved artifact bucket for this account"
    monkeypatch.setattr(
        wizard.guided_releases, "verified_default_artifact_bucket", lambda *_, **__: None
    )
    monkeypatch.setattr("builtins.input", lambda _: "/exit")

    with Draft.open(registry) as draft, wizard.recording(draft):
        wizard.save_answer("Installation scope", "standalone")
        with pytest.raises(EOFError):
            wizard._artifact_bucket_input(PROFILE, object(), ACCOUNT, HOME, stackset=False)
        assert wizard.saved_answer(label) is None

    with Draft.open(registry) as draft, wizard.recording(draft):
        assert wizard.saved_answer("Installation scope") == "standalone"
        assert wizard.saved_answer(label) is None


def test_long_menu_option_wraps_under_its_label(monkeypatch, capsys):
    monkeypatch.setenv("COLUMNS", "36")
    monkeypatch.setattr(wizard, "ask", lambda _: "1")
    option = "Deploy a Core in each selected AWS Region"
    assert wizard.choose("Deployment", [option]) == option
    assert capsys.readouterr().out.splitlines() == [
        "  1. Deploy a Core in each selected",
        "     AWS Region",
    ]


def test_preflight_groups_unknown_writes_and_shows_specific_denials(capsys):
    regional_wizard._display_preflight(
        [
            {
                "account_id": ACCOUNT,
                "region": HOME,
                "kind": "core",
                "state": "blocked",
                "write_permissions": [
                    {"state": "unverified", "action": "cloudformation:DeleteChangeSet"},
                    {"state": "unverified", "action": "cloudformation:CreateChangeSet"},
                    {
                        "state": "simulated-explicitDeny",
                        "action": "events:PutRule",
                        "policy": "scp",
                    },
                ],
            }
        ]
    )
    output = capsys.readouterr().out
    assert "Write permissions unverified for 2 AWS actions." in output
    assert "cloudformation:DeleteChangeSet" not in output
    assert "events:PutRule · simulated-explicitDeny · SCP" in output


@pytest.mark.usefixtures("choices")
def test_install_introduces_the_running_cli_before_first_prompt(tmp_path, monkeypatch, capsys):
    def choose(label, options):
        assert label == "Choose an installation"
        assert options["fleet"] == "Fleet Manager installation"
        assert options["core"] == "OpenCDR Core installation"
        output = " ".join(capsys.readouterr().out.split())
        assert f"OpenCDR installation (ocdr {__version__})" in output
        assert "Fleet Manager manages Core agents" in output
        assert "OpenCDR Core runs detections in your AWS accounts" in output
        return "exit"

    monkeypatch.setattr(wizard, "choose", choose)
    assert cli.main(["--registry", str(tmp_path / "registry.json"), "install"]) == 0
    assert json.loads(capsys.readouterr().out) == {"setup": "exited"}


@pytest.mark.usefixtures("choices", "pinned_release")
def test_install_matches_topology_and_keeps_scp_exclusion_explicit(tmp_path, monkeypatch, capsys):
    result, plan, asks = _install(tmp_path, monkeypatch, regional_wizard.FORWARD)
    assert result["cloud_writes"] is False
    assert plan["requested_regions"] == REGIONS
    assert [cohort["region"] for cohort in plan["cohorts"]] == [HOME]
    assert plan["forwarding"] == [{"account_id": ACCOUNT, "source_region": SECOND}]
    assert [row["region"] for row in plan["excluded"]] == [DENIED]
    assert "Continue with only the verified coverage shown above? Type yes" in asks
    output = capsys.readouterr().out
    assert f"Blocked: Core · {DENIED} · {ACCOUNT}" in output
    assert "cloudformation:DescribeStacks · denied · SCP" in output
    assert output.index("Review your installation plan") < output.index("Core deployments")
    assert f"Event forwarding to {HOME}" in output
    assert f"{SECOND} · AWS account {ACCOUNT}" in output
    assert f"Excluded coverage\n  {DENIED} · AWS account {ACCOUNT}" in output
    assert "Event forwarding: blocked · cloudformation:DescribeStacks" in output
    assert "Setup 1 of 4 · Installation scope" in output
    assert "Setup 2 of 4 · Fleet Manager" in output
    assert "Setup 3 of 4 · OpenCDR Core" in output
    assert "Setup 4 of 4 · Review your installation plan" in output
    assert "Plan saved" in output
    assert "Deployment status: Not started." in output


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


@pytest.mark.usefixtures("choices")
def test_unverified_fleet_bucket_stops_before_packaging_and_explains_next_step(
    tmp_path, monkeypatch, capsys
):
    row = {
        "kind": "fleet",
        "account_id": ACCOUNT,
        "region": HOME,
        "state": "unverified",
        "checks": [
            {
                "action": "s3:ListBucket",
                "state": "unverified",
                "code": "bucket-access-or-owner-unverified",
            }
        ],
    }
    answers = iter([HOME, "test", "reviewed-artifact-bucket"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    monkeypatch.setattr(regional_wizard, "_check", lambda *_args, **_kwargs: row)
    monkeypatch.setattr(
        wizard, "release", lambda *_: pytest.fail("Fleet packaging must wait for preflight")
    )

    def choose(label, options):
        assert label == "Fleet setup"
        assert list(options) == ["Retry", "Change artifact bucket", "Save and exit"]
        return "Save and exit"

    monkeypatch.setattr(wizard, "choose", choose)
    with Draft.open(tmp_path / "registry.json") as draft, wizard.recording(draft):
        with pytest.raises(EOFError):
            regional_wizard._new_fleet([PROFILE])
        assert draft.plan is None
    output = " ".join(capsys.readouterr().out.split())
    assert "Fleet Manager deployment status: Not started" in output
    assert "reviewed-artifact-bucket could not be verified" in output
    assert f"AWS profile {PROFILE} for account {ACCOUNT} in {HOME}" in output


def test_new_fleet_locally_builds_and_retries_without_reentering_its_scope(
    tmp_path, monkeypatch, capsys
):
    repository = str(tmp_path / "fleet-manager")
    artifact = str(tmp_path / "verified-release")
    expected_pin = "a" * 64
    monkeypatch.setattr(
        wizard, "identity_input", lambda *_, **__: (SimpleNamespace(region_name=HOME), ACCOUNT)
    )
    monkeypatch.setattr(
        regional_preflight,
        "discover",
        lambda *_: {
            "regions": [
                {"region": HOME, "state": "enabled"},
                {"region": DENIED, "state": "disabled"},
            ]
        },
    )
    monkeypatch.setattr(
        regional_preflight,
        "check",
        lambda *_args, **_kwargs: {"regions": [{"region": HOME, "state": "available"}]},
    )
    monkeypatch.setattr(wizard.guided_releases, "reviewed_release", lambda *_: None)
    monkeypatch.setattr(official_releases, "catalogue", dict)
    monkeypatch.setattr(
        wizard.guided_releases, "verified_default_artifact_bucket", lambda *_, **__: "test-bucket"
    )
    monkeypatch.setattr(wizard, "bootstrap_input", lambda *_: {})
    monkeypatch.setattr(
        local_release,
        "inspect_repository",
        lambda part, path: {
            "repository": path,
            "commit": "c" * 40,
            "dirty": False,
            "snapshot_sha256": "b" * 64,
        },
    )
    builds = []

    def build(part, path, **kwargs):
        builds.append((part, path, kwargs))
        if len(builds) == 1:
            raise FleetManagerError("Packaging timed out")
        return artifact, expected_pin, "1.2.3"

    monkeypatch.setattr(local_release, "build_local_release", build)
    entries = iter(
        [
            "1",
            DENIED,
            "list",
            HOME,
            "two words",
            "test",
            "",
            "1",
            repository + "-typo",
            "ues",
            "/back",
            repository,
            "yes",
            "retry",
            "",
            "yes",
            "",
        ]
    )
    prompts = []

    def read(prompt):
        prompts.append(prompt)
        return next(entries)

    monkeypatch.setattr("builtins.input", read)
    with Draft.open(tmp_path / "registry.json") as draft, wizard.recording(draft):
        result = regional_wizard._new_fleet([PROFILE])

    assert result["release_directory"] == artifact
    assert result["release_sha256"] == expected_pin
    assert result["stage"] == "test"
    assert (
        builds
        == [
            (
                "fleet",
                repository,
                {
                    "profile": PROFILE,
                    "account_id": ACCOUNT,
                    "region": HOME,
                    "stage": "test",
                    "expected_snapshot_sha256": "b" * 64,
                },
            )
        ]
        * 2
    )
    assert sum(prompt.startswith(wizard.FLEET_STAGE_PROMPT) for prompt in prompts) == 2
    assert not any("Approved SHA-256" in prompt for prompt in prompts)
    output = capsys.readouterr().out
    assert f"{DENIED} (disabled)" in output
    assert "Available Regions" in output
    assert "opencdr-fleet-manager-{stage}" in output
    assert "Packaging timed out" in output
    assert "Type yes or no" in output
    assert "Local source build was declined" not in output
    assert "Back to the Fleet Manager repository directory" in output


@pytest.mark.usefixtures("choices", "pinned_release")
def test_back_crosses_setup_sections_and_preserves_the_draft(tmp_path, monkeypatch, capsys):
    registry = tmp_path / "registry.json"
    plan = tmp_path / "plan.json"
    monkeypatch.setattr(wizard, "selected_profile", lambda _: wizard.ask("Profile"))
    monkeypatch.setattr(
        regional_preflight,
        "check",
        lambda _p, _a, regions, **_: {"regions": [{"region": regions[0], "state": "available"}]},
    )
    answers = iter(
        [
            "standalone",
            "1",
            PROFILE,
            "/back",
            "/back",
            "/back",
            "standalone",
            "1",
            PROFILE,
            SECOND,
            "2",
            HOME,
            "two words",
            "test",
            "no",
            "",
            "",
            "/exit",
        ]
    )
    prompts = []

    def read(prompt):
        prompts.append(prompt)
        return next(answers)

    monkeypatch.setattr("builtins.input", read)
    assert regional_wizard.start(registry) == {"setup": "paused", "plan": None}
    assert prompts[:8] == [
        "Installation scope: ",
        "Fleet Manager: ",
        "Profile: ",
        f"{regional_wizard.CORE_LAYOUT_PROMPT}: ",
        "Profile: ",
        "Fleet Manager: ",
        "Installation scope: ",
        "Fleet Manager: ",
    ]
    output = " ".join(capsys.readouterr().out.split())
    assert output.count("Back to the previous setup choice.") == 3
    assert "You'll enter Region codes next." in output
    assert prompts.count(f"{regional_wizard.CORE_LAYOUT_PROMPT}: ") == 3
    assert "Core uses the AWS stack name opencdr-{stage}" in output
    assert prompts.count(f"{wizard.CORE_STAGE_PROMPT}: ") == 2

    answers = iter(["continue setup", str(plan), "no"])
    prompts.clear()
    result = regional_wizard.start(registry)
    assert result["cloud_writes"] is False
    assert len(prompts) == 3
    assert guide.read_json(plan)["cohorts"][0]["config"]["core"]["stage"] == "test"


def test_optional_fields_explain_their_input_and_skip(tmp_path, monkeypatch, capsys):
    answers = iter(["arn:aws:iam::123456789012:role/SecurityAutomation", ""])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    with Draft.open(tmp_path / "registry.json") as draft, wizard.recording(draft):
        assert wizard.additional_roles("Extra roles", "Fleet Manager") == [
            "arn:aws:iam::123456789012:role/SecurityAutomation"
        ]
        assert wizard.bootstrap_input("Fleet") == {}
    output = " ".join(capsys.readouterr().out.split())
    assert "You can add roles later with a reviewed update" in output
    assert "Enter the local path to that file" in output
    assert "Connecting later requires a separately reviewed IAM change" in output


def test_bad_release_manifest_keeps_the_source_menu_available(tmp_path, monkeypatch, capsys):
    manifest = tmp_path / "release.json"
    manifest.write_bytes(b"[]")
    monkeypatch.setattr(wizard.guided_releases, "reviewed_release", lambda *_: None)
    monkeypatch.setattr(official_releases, "catalogue", dict)
    answers = iter([str(tmp_path), guide.artifacts.sha256(manifest.read_bytes())])
    monkeypatch.setattr(wizard, "ask", lambda *_: next(answers))
    menus = iter(["Use a reviewed release directory", "Change release source", "Save and exit"])
    monkeypatch.setattr(wizard, "choose", lambda *_: next(menus))
    with pytest.raises(EOFError):
        wizard.release("fleet")
    assert "Unsupported deployment release" in capsys.readouterr().out


def test_older_draft_reuses_its_verified_package_and_binds_its_context(tmp_path, monkeypatch):
    registry = tmp_path / "registry.json"
    directory, pin = str(tmp_path / "fleet-release"), "a" * 64
    target = {"profile": PROFILE, "account_id": ACCOUNT, "region": HOME, "stage": "test"}
    verified = []

    def verify(part, path, digest):
        verified.append((part, path, digest))
        return path, digest, "1.2.3"

    monkeypatch.setattr(wizard, "_verify_release", verify)
    monkeypatch.setattr(wizard.guided_releases, "reviewed_release", lambda *_: None)
    monkeypatch.setattr(official_releases, "catalogue", dict)
    with Draft.open(registry) as draft, wizard.recording(draft):
        wizard.save_answer("release-path", directory)
        wizard.save_answer("release-pin", pin)
        wizard.save_answer("release-source", "Build from a local source repository")
        wizard.save_answer("repository", str(tmp_path / "fleet-source"))

    with Draft.open(registry) as draft, wizard.recording(draft):
        assert wizard.release("fleet", target) == (directory, pin)
        assert wizard.saved_answer("release-context")
        assert verified == [("fleet", directory, pin)]
        monkeypatch.setattr("builtins.input", lambda _: "/exit")
        with pytest.raises(EOFError):
            wizard.release("fleet", {**target, "stage": "another-stage"})
        assert verified == [("fleet", directory, pin)]


@pytest.mark.usefixtures("choices", "pinned_release")
def test_saved_setup_restores_answers_and_checks_written_plan_before_proceeding(
    tmp_path, monkeypatch, capsys
):
    output = tmp_path / "plan.json"
    registry = tmp_path / "registry.json"
    calls = []
    choices = {
        "Installation scope": "standalone",
        "Fleet Manager": regional_wizard.INDEPENDENT,
        regional_wizard.CORE_LAYOUT_PROMPT: regional_wizard.REGIONAL,
        "Continue from where you left off?": "Continue setup",
    }

    def choose(label, options):
        calls.append(label)
        assert choices[label] in options
        return choices[label]

    monkeypatch.setattr(wizard, "choose", choose)
    monkeypatch.setattr(
        regional_preflight,
        "check",
        lambda _p, _a, regions, **_: {"regions": [{"region": regions[0], "state": "available"}]},
    )
    paused = True

    def ask(label, default=None):
        calls.append(label)
        if label.startswith("Regions to monitor"):
            return HOME
        if label == wizard.CORE_STAGE_PROMPT:
            return "test"
        if label == "New path for the private regional installation plan":
            if paused:
                raise KeyboardInterrupt
            return str(output)
        return default or ""

    monkeypatch.setattr(wizard, "ask", ask)
    assert regional_wizard.start(registry) == {"setup": "paused", "plan": None}
    paused = False
    calls.clear()
    result = wizard.start(registry, phase="core")
    assert "Installation scope" not in calls
    assert not any(prompt.startswith("Regions to monitor") for prompt in calls)
    assert wizard.CORE_STAGE_PROMPT not in calls
    assert result["cloud_writes"] is False
    assert "Saved setup step: Review installation plan." in capsys.readouterr().out

    observed = []

    def run_parent(args, registry_path):
        assert registry_path == registry
        assert args.plan == output and args.plan_sha256 == result["plan_sha256"]
        observed.append(args.install_command)
        return 0

    monkeypatch.setattr(regional_install, "run_parent", run_parent)
    calls.clear()
    assert wizard.start(registry, phase="core")["plan_sha256"] == result["plan_sha256"]
    assert calls == ["Continue from where you left off?"]
    assert observed == ["status", "resume"]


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

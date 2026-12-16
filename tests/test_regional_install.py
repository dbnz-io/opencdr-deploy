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
    monkeypatch.setattr(wizard, "selected_profile", lambda _, **kw: PROFILE)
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
    monkeypatch.setattr(wizard, "release", lambda *_, **__: (str(tmp_path / "core"), "a" * 64))
    monkeypatch.setattr(wizard, "bootstrap_input", lambda *_: {})
    monkeypatch.setattr(
        wizard.guided_releases,
        "verified_default_artifact_bucket",
        lambda *_, **__: "verified-artifact-bucket",
    )


@pytest.fixture
def configurable_release(tmp_path, monkeypatch, choices):
    from test_core_config_packages import _bundle, _release

    root = tmp_path / "core"
    root.mkdir()
    pin = _release(root, _bundle(), configurable=True)
    monkeypatch.setattr(wizard, "release", lambda *_, **__: (str(root), pin))
    return pin


def _install(
    tmp_path, monkeypatch, topology, fleet_choice=regional_wizard.INDEPENDENT, *, settings=()
):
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
        "Continue with only the verified coverage shown above?": "yes",
        "Review the first regional deployment now?": "no",
    }
    asks = []

    extra = iter(settings)

    def choose(label, values, default=None):
        if label not in menu:
            expected, value = next(extra)
            assert label.startswith(expected) and value in values
            return value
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
    assert next(extra, None) is None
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
    plain = re.sub(r"\033\[[0-9;]+m", "", output)
    assert re.fullmatch(r"\n[─-]{24,72}\n==> Next steps\n", plain)


def test_bucket_setup_reuses_verified_default_without_user_input(monkeypatch, capsys):
    bucket = f"opencdr-artifacts-{ACCOUNT}-{HOME}"
    session = object()

    def verify(actual_session, account, region, *, stackset):
        assert (actual_session, account, region, stackset) == (session, ACCOUNT, HOME, False)
        return bucket

    monkeypatch.setattr(wizard.guided_releases, "verified_default_artifact_bucket", verify)
    assert wizard._artifact_bucket_input(PROFILE, session, ACCOUNT, HOME, stackset=False) == bucket
    output = capsys.readouterr().out
    assert "ocdr release bootstrap" not in output
    assert "ocdr release execute" not in output
    assert f"Verified artifact bucket {bucket}" in output


def test_stackset_rechecks_preconfigured_customer_owned_bucket(tmp_path, monkeypatch):
    session = object()
    checked = []
    monkeypatch.setattr(
        wizard.guided_releases,
        "verify_artifact_bucket",
        lambda *args, **kwargs: checked.append((args, kwargs)),
    )
    with Draft.open(tmp_path / "registry.json") as draft, wizard.recording(draft):
        wizard.save_answer(wizard.artifact_bucket_choice(ACCOUNT, HOME), "approved-core-bucket")
        assert (
            wizard._artifact_bucket_input(PROFILE, session, ACCOUNT, HOME, stackset=True)
            == "approved-core-bucket"
        )
    assert checked == [((session, "approved-core-bucket", ACCOUNT, HOME), {"stackset": True})]


def test_interruption_during_storage_setup_retains_the_draft(tmp_path, monkeypatch):
    from opencdr_deploy import guided_bucket_setup

    registry = tmp_path / "registry.json"
    label = wizard.artifact_bucket_choice(ACCOUNT, HOME)
    monkeypatch.setattr(
        wizard.guided_releases, "verified_default_artifact_bucket", lambda *_, **__: None
    )

    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(guided_bucket_setup, "run", interrupted)
    with Draft.open(registry) as draft, wizard.recording(draft):
        wizard.save_answer("Installation scope", "standalone")
        with pytest.raises(KeyboardInterrupt):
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
        assert label == "What would you like to do?"
        assert options["fleet"] == "Install Fleet Manager · manage agents across accounts"
        assert options["core"] == "Install OpenCDR Core · run detections in AWS"
        output = " ".join(capsys.readouterr().out.split())
        assert f"OpenCDR installation (ocdr {__version__})" in output
        assert "For several AWS accounts, start with Fleet Manager." in output
        assert "For one independent account, start with Core." in output
        assert "connect" not in options
        return "exit"

    monkeypatch.setattr(wizard, "choose", choose)
    assert cli.main(["--registry", str(tmp_path / "registry.json"), "install"]) == 0
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("topology", [regional_wizard.FORWARD, regional_wizard.REGIONAL])
def test_custom_settings_are_saved_for_every_home_core(
    tmp_path, monkeypatch, configurable_release, topology, capsys
):
    settings = [
        ("How would you like to configure Core?", "custom"),
        ("Choose a section", "events"),
        ("What would you like to change?", "guardduty"),
        ("Choose a setting", "off"),
        ("What would you like to change?", "done"),
        ("Choose a section", "package"),
        ("Which detection package", "aws-essential"),
        ("Choose a section", "done"),
    ]
    result, plan, _ = _install(tmp_path, monkeypatch, topology, settings=settings)
    assert result["cloud_writes"] is False
    assert len(plan["cohorts"]) == (1 if topology == regional_wizard.FORWARD else 2)
    for row in plan["cohorts"]:
        core = row["config"]["core"]
        assert core["configuration"] == {"guardduty": False, "package": "aws-essential"}
        assert core["release_sha256"] == configurable_release
    text = " ".join(capsys.readouterr().out.split())
    assert "review and approve rules after installation" in text
    assert "Disabled sources affect" not in text


@pytest.mark.usefixtures("choices", "pinned_release")
def test_install_matches_topology_and_keeps_scp_exclusion_explicit(tmp_path, monkeypatch, capsys):
    result, plan, asks = _install(tmp_path, monkeypatch, regional_wizard.FORWARD)
    assert result["cloud_writes"] is False
    assert plan["requested_regions"] == REGIONS
    assert [cohort["region"] for cohort in plan["cohorts"]] == [HOME]
    assert plan["forwarding"] == [{"account_id": ACCOUNT, "source_region": SECOND}]
    assert [row["region"] for row in plan["excluded"]] == [DENIED]
    assert "Continue with only the verified coverage shown above?" in asks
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


@pytest.mark.usefixtures("choices", "fleet", "pinned_release")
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
def test_unverified_fleet_bucket_stops_before_deployment_and_explains_next_step(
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
    answers = iter([HOME])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    monkeypatch.setattr(regional_wizard, "_check", lambda *_args, **_kwargs: row)
    monkeypatch.setattr(
        wizard.guided_releases,
        "verified_default_artifact_bucket",
        lambda *a, **kw: "reviewed-artifact-bucket",
    )
    monkeypatch.setattr(
        wizard,
        "complete_deployment_target",
        lambda *_args, **_kwargs: pytest.fail("Deployment must wait for preflight"),
    )

    def choose(label, options):
        assert label == "Fleet setup"
        assert list(options) == ["Retry", "Save and exit"]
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

    monkeypatch.setattr(wizard, "_nearby_repository", lambda *_: None)
    monkeypatch.setattr("opencdr_deploy.component_source.source_pin", lambda _: None)
    monkeypatch.setattr(local_release, "build_local_release", build)
    entries = iter(
        [
            "1",
            DENIED,
            "list",
            "/stage",
            "two words",
            "test",
            HOME,
            "Build from a local source repository",
            repository + "-typo",
            "ues",
            "/back",
            repository,
            "yes",
            "retry",
            "",
            "yes",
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
    assert sum(prompt.startswith("Environment name") for prompt in prompts) == 2
    assert not any("Approved SHA-256" in prompt for prompt in prompts)
    output = capsys.readouterr().out
    assert f"{DENIED} (disabled)" in output
    assert "Available Regions" in output
    assert "Environment: test" in output
    assert "Packaging timed out" in output
    assert "Choose 1 to 2" in output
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
    assert observed == ["resume"]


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


@pytest.mark.usefixtures("choices", "pinned_release")
def test_fresh_one_region_core_asks_only_scope_profile_and_region(tmp_path, monkeypatch):
    registry = tmp_path / "registry.json"
    monkeypatch.setattr(guide, "inspect_local", lambda _: {"profiles": [PROFILE]})
    monkeypatch.setattr(wizard, "selected_profile", lambda _: wizard.ask("Profile"))
    monkeypatch.setattr(
        regional_preflight,
        "check",
        lambda _p, _a, regions, **_: {"regions": [{"region": regions[0], "state": "available"}]},
    )

    def unexpected(*args, **kwargs):
        pytest.fail("An optional input interrupted a new Core installation")

    for name in ("additional_roles", "bootstrap_input", "deployment_stage"):
        monkeypatch.setattr(wizard, name, unexpected)
    prompts = []
    answers = iter(["1", PROFILE, ""])

    def read(label):
        prompts.append(label)
        return next(answers)

    resumed = []

    def review(args, path):
        assert path == registry
        assert args.guided and args.install_command == "resume"
        resumed.append(args.plan)
        args.install_summary = {"setup": "verified"}
        return 0

    monkeypatch.setattr("builtins.input", read)
    monkeypatch.setattr(regional_install, "run_parent", review)
    result = regional_wizard.start(registry, core_only=True)
    assert result["setup"] == "verified"
    assert "cloud_writes" not in result
    assert len(prompts) == 3
    assert prompts[0].startswith("Installation scope")
    assert prompts[1].startswith("Profile")
    assert prompts[2].startswith("Regions to monitor")
    [original] = resumed
    assert original.parent == tmp_path
    plan = guide.read_json(original, result["plan_sha256"], private=True)
    assert plan["topology"] == "regional"
    [cohort] = plan["cohorts"]
    config = cohort["config"]
    assert config["mode"] == "standalone" and "fleet" not in config
    assert config["core"]["stage"] == "prod"
    assert config["core"]["region"] == HOME
    assert config["core"]["principal_arns"] == []
    assert not config["core"].get(guide.DIRECT_KEY_OPTION)
    assert regional_wizard.start(registry, core_only=True, resume_saved=True) == result
    assert resumed == [original, original]
    assert len(prompts) == 3


@pytest.mark.usefixtures("choices")
def test_first_back_and_organization_can_return_to_fleet(tmp_path, monkeypatch):
    registry = tmp_path / "registry.json"
    monkeypatch.setattr(guide, "inspect_local", lambda _: {"profiles": [PROFILE]})
    replies = iter(["/back", "2", "1"])
    monkeypatch.setattr("builtins.input", lambda _: next(replies))
    assert regional_wizard.start(registry, core_only=True) == {"setup": "back"}
    with Draft.open(registry) as draft:
        assert draft.answers == {}
    assert regional_wizard.start(registry, core_only=True) == {"setup": "fleet"}
    with Draft.open(registry) as draft, wizard.recording(draft):
        assert wizard.saved_answer("Installation scope") == "organization"
        with wizard.section("fleet"):
            assert wizard.saved_answer("Fleet Manager") is None


@pytest.mark.usefixtures("choices")
def test_fresh_fleet_never_silently_changes_saved_core_fleet(tmp_path, monkeypatch, capsys):
    registry = tmp_path / "registry.json"
    original = {"plan": "first", "plan_sha256": "a" * 64}
    fresh = {"plan": "second", "plan_sha256": "b" * 64}
    with Draft.open(registry) as draft, wizard.recording(draft):
        wizard.save_answer("setup-phase", "core")
        with wizard.section("fleet"):
            wizard.save_answer("Fleet Manager", regional_wizard.RECENT_FLEET)
            wizard.save_answer("selected-fleet-plan", json.dumps(original))
        answers = draft.answers
    monkeypatch.setattr(regional_wizard, "_fleet_description", lambda plan: plan["plan"])
    monkeypatch.setattr("builtins.input", lambda _: "Save and exit")
    result = regional_wizard.start(registry, core_only=True, fleet_plan=fresh)
    assert result["setup"] == "paused"
    assert "Resume the original Core setup" in capsys.readouterr().out
    with Draft.open(registry) as draft:
        assert draft.answers == answers


@pytest.mark.usefixtures("choices")
def test_no_fleet_bucket_action_before_release_is_ready(tmp_path, monkeypatch):
    def missing(part, scope):
        assert part == "fleet"
        assert scope == dict(profile=PROFILE, account_id=ACCOUNT, region=HOME, stage="prod")
        raise FleetManagerError("Package unavailable")

    monkeypatch.setattr("builtins.input", lambda _: "")
    monkeypatch.setattr(wizard, "release", missing)
    monkeypatch.setattr(
        wizard, "deployment_target", lambda *a, **k: pytest.fail("Unexpected bucket setup")
    )
    with (
        Draft.open(tmp_path / "registry.json") as draft,
        wizard.recording(draft),
        pytest.raises(FleetManagerError, match="Package unavailable"),
    ):
        regional_wizard._new_fleet([PROFILE])


def test_interactive_region_picker_limits_choices_to_enabled_regions(monkeypatch):
    def select(label, rows, *, multiple):
        assert label == "Regions to monitor"
        assert rows == [SECOND, HOME] and multiple
        return "1 2"

    inventory = [
        {"region": region, "state": "disabled" if region == DENIED else "enabled"}
        for region in REGIONS
    ]
    monkeypatch.setattr(wizard.terminal_ui, "interactive", lambda: True)
    monkeypatch.setattr(wizard, "_menu_read", select)
    assert regional_wizard._choose_regions(
        inventory, "Select", multiple=True, all_enabled=True, default=SECOND
    ) == [SECOND, HOME]


@pytest.mark.parametrize("fresh", [True, False])
def test_fleet_handoff_is_verified_and_only_prompts_when_returning(
    tmp_path, monkeypatch, fresh, capsys
):
    from opencdr_deploy import fleet_installation

    target = {"account_id": ACCOUNT, "profile": PROFILE, "region": HOME, "stage": "security"}
    plan = {"plan": str(tmp_path / "fleet.plan.json"), "plan_sha256": "a" * 64}
    registry = tmp_path / "registry.json"
    monkeypatch.setattr(guide, "read_plan", lambda *_: {"mode": "fleet", "fleet": target})
    calls = []
    prompts = []

    def verify(args, config, *, profile):
        assert str(args.plan) == plan["plan"]
        assert args.plan_sha256 == plan["plan_sha256"]
        assert config["fleet"] == target
        calls.append(profile)
        return target

    def respond(label):
        prompts.append(label)
        return "1"

    monkeypatch.setattr(fleet_installation, "reuse", verify)
    monkeypatch.setattr("builtins.input", respond)
    with Draft.open(registry) as draft, wizard.recording(draft), wizard.section("fleet"):
        assert (
            regional_wizard._fleet(
                "organization",
                registry,
                {"profiles": [PROFILE]},
                core_only=True,
                fleet_plan=plan,
                fresh=fresh,
            )
            == target
        )
        assert json.loads(wizard.saved_answer("selected-fleet-plan")) == plan
    assert calls == [PROFILE]
    assert prompts == ([] if fresh else ["Fleet Manager: "])
    output = capsys.readouterr().out
    assert f"Using verified Fleet Manager in {ACCOUNT}" in output
    if not fresh:
        assert f"Use saved Fleet · {ACCOUNT} · {HOME} · security" in output


@pytest.mark.parametrize("path", ["named", "url", "installed", "administrator"])
def test_core_can_refresh_an_expired_fleet_profile_in_place(path, tmp_path, monkeypatch):
    from test_guided_sso import AWS, SSO_PROFILE, aws_error, fake_aws

    from opencdr_deploy import fleet_installation

    registry = tmp_path / "registry.json"
    target = {"account_id": ACCOUNT, "profile": PROFILE, "region": HOME, "stage": "prod"}
    local = {"profiles": [PROFILE], "registered_fleet_names": ["security"]}
    endpoint = f"https://fleetapi12.execute-api.{HOME}.amazonaws.com/prod"
    answers = {
        "named": ["1", "1"],
        "url": ["2", "1", ACCOUNT, HOME, "prod", endpoint],
        "installed": [],
        "administrator": ["1"],
    }[path]
    fixture = fake_aws(
        monkeypatch,
        outcomes=[],
        answers=[*answers, "yes"],
        profiles={PROFILE: SSO_PROFILE},
    )
    attempts = []

    def verify(*args, **kwargs):
        attempts.append((args, kwargs))
        if len(attempts) == 1:
            raise aws_error("ExpiredToken")
        return target

    if path == "installed":
        plan = {"plan": str(tmp_path / "fleet.plan.json"), "plan_sha256": "a" * 64}
        monkeypatch.setattr(guide, "read_plan", lambda *_: {"mode": "fleet", "fleet": target})
        monkeypatch.setattr(fleet_installation, "reuse", verify)
        assert regional_wizard._installed_fleet(plan, [PROFILE]) == target
    elif path == "administrator":
        monkeypatch.setattr(guide, "own_session", verify)
        assert regional_wizard._core_profile(local, "organization", target, True) == (
            PROFILE,
            target,
            ACCOUNT,
        )
    else:
        function = "reuse_fleet" if path == "named" else "reuse_fleet_target"
        monkeypatch.setattr(guide, function, verify)
        assert regional_wizard._existing_fleet(registry, local) == target
    assert len(attempts) == 2 and attempts[0] == attempts[1]
    assert fixture.events == [("login", (AWS, "sso", "login", "--profile", PROFILE))]
    assert len(fixture.prompts) == len(answers) + 1
    assert fixture.prompts[-1].startswith("Open AWS sign-in")


@pytest.mark.parametrize("reason", ["declined", "denied", "still-expired"])
def test_fleet_read_needs_consent_and_never_loops_on_failed_sso(reason, tmp_path, monkeypatch):
    from test_guided_sso import SSO_PROFILE, aws_error, fake_aws

    fixture = fake_aws(
        monkeypatch,
        outcomes=[],
        answers=["1", "1", "yes" if reason == "still-expired" else "no"],
        profiles={PROFILE: SSO_PROFILE},
    )
    attempts = []

    def fail(*args):
        attempts.append(args)
        raise aws_error("AccessDenied" if reason == "denied" else "ExpiredTokenException")

    monkeypatch.setattr(guide, "reuse_fleet", fail)
    with pytest.raises(ClientError):
        regional_wizard._existing_fleet(
            tmp_path / "registry.json",
            {"profiles": [PROFILE], "registered_fleet_names": ["security"]},
        )
    assert len(attempts) == (2 if reason == "still-expired" else 1)
    assert len(fixture.events) == (1 if reason == "still-expired" else 0)
    assert len(fixture.prompts) == (2 if reason == "denied" else 3)


def test_organization_parent_lookup_reopens_verified_reader_after_login(monkeypatch):
    from test_guided_sso import AWS, SSO_PROFILE, aws_error, fake_aws

    reader = {"profile": PROFILE, "account_id": ACCOUNT, "region": HOME}
    member = "444444444444"
    unit = "ou-abcd-12345678"
    org = {"target_account_ids": [member], "organizational_unit_ids": [unit]}
    fixture = fake_aws(monkeypatch, outcomes=[], answers=["yes"], profiles={PROFILE: SSO_PROFILE})
    opened = []

    def verified(target):
        assert target == reader
        opened.append(target)
        fresh = len(opened) == 2

        def list_parents(*, ChildId):
            assert ChildId == member
            if not fresh:
                raise aws_error("ExpiredToken")
            return {"Parents": [{"Id": unit, "Type": "ORGANIZATIONAL_UNIT"}]}

        return SimpleNamespace(client=lambda *_a, **_kw: SimpleNamespace(list_parents=list_parents))

    monkeypatch.setattr(guide, "own_session", verified)
    monkeypatch.setattr(regional_wizard, "_member_profile", lambda *_, **_kw: "member")
    assert regional_wizard._profiles_and_parents(
        reader, org, [], HOME, reader, streamlined=True
    ) == ({member: "member"}, {member: unit})
    assert opened == [reader, reader]
    assert fixture.events == [("login", (AWS, "sso", "login", "--profile", PROFILE))]


@pytest.mark.parametrize("access", ["named-profiles", "shared-sso", "sso-over-named"])
@pytest.mark.usefixtures("fleet", "configurable_release")
def test_fleet_to_two_core_members_reviews_account_access_together(
    tmp_path, monkeypatch, request, capsys, access
):
    from opencdr_deploy import guided_scope

    sso = access != "named-profiles"
    has_profiles = access != "shared-sso"

    source, _, _, _ = request.getfixturevalue("fleet")
    binding = guide.reuse_fleet_target(source, PROFILE)
    registry = tmp_path / "registry.json"
    members = {"222222222222": "production", "333333333333": "research"}
    unit = "ou-abcd-12345678"
    profiles = [PROFILE, *members.values()] if has_profiles else [PROFILE]
    expected_members = members
    reads = []
    verified = {}
    local = SimpleNamespace(
        full_config={
            "profiles": {
                profile: {"sso_account_id": account} for account, profile in members.items()
            }
            if has_profiles
            else {PROFILE: {}}
        }
    )
    monkeypatch.setattr(wizard, "get_session", lambda: local)
    if sso:
        from opencdr_deploy import guided_member_sso, sso_access, sso_discovery

        settings = {"sso_start_url": "https://team.awsapps.com/start", "sso_region": HOME}
        sessions = {"team": settings}
        local.full_config["sso_sessions"] = sessions
        monkeypatch.setattr(sso_access, "get_session", lambda: local)
        monkeypatch.setattr(sso_discovery, "sessions", lambda: sessions)
        monkeypatch.setattr(guided_member_sso, "available_sessions", lambda: sessions)

        def assigned_roles(name, accounts, *, expected):
            assert name == "team" and expected == settings
            reads.append(sorted(accounts))
            return {account: ["CoreOperator"] for account in accounts}

        monkeypatch.setattr(sso_discovery, "roles", assigned_roles)
        expected_members = {
            account: sso_access.profile_for("team", account, "CoreOperator") for account in members
        }

    monkeypatch.setattr(
        wizard,
        "selected_profile",
        lambda *_: pytest.fail("No per-account profile prompt expected"),
    )
    org = SimpleNamespace(
        describe_organization=lambda: {
            "Organization": {"Id": "o-abcdefghij", "MasterAccountId": "444444444444"}
        },
        list_parents=lambda **_: {"Parents": [{"Type": "ORGANIZATIONAL_UNIT", "Id": unit}]},
    )
    session = SimpleNamespace(region_name=HOME, client=lambda *_, **__: org)
    monkeypatch.setattr(guide, "inspect_local", lambda _: {"profiles": profiles})
    monkeypatch.setattr(regional_wizard, "_installed_fleet", lambda *_: binding)

    def own_session(target):
        if target["account_id"] in members:
            verified[target["account_id"]] = target["profile"]
        return session

    monkeypatch.setattr(guide, "own_session", own_session)
    monkeypatch.setattr(regional_wizard, "aws_client", lambda *_: org)
    monkeypatch.setattr(guided_scope, "_delegated_read", lambda *_: True)
    monkeypatch.setattr(wizard, "org_units", lambda *_: ({unit: "Workloads"}, True))

    def discover(**kwargs):
        kwargs["display_names"].update(members)
        return {
            "state": "complete",
            "accounts": [
                {"account_id": account, "parent_ou_id": unit, "eligibility": "candidate"}
                for account in members
            ],
        }

    monkeypatch.setattr(guided_scope, "discover_enrollment_candidates", discover)
    monkeypatch.setattr(
        regional_preflight,
        "check",
        lambda *_args, **_kw: {"regions": [{"region": HOME, "state": "available"}]},
    )
    answers = iter(
        [
            ("Installation scope", "2"),
            ("Deployment account", "1"),
            ("Regions to monitor", ""),
            ("Accounts to monitor", "1 2"),
            *([("Member access", "3")] if access == "sso-over-named" else []),
            *([("Find account access", "1")] if sso else []),
            ("Member access", "1"),
            ("How would you like to configure Core?", "custom" if not sso else "default"),
            *(
                []
                if sso
                else [
                    ("Choose a section", "events"),
                    ("What would you like to change?", "cloudtrail"),
                    ("Choose a setting", "off"),
                    ("What would you like to change?", "done"),
                    ("Choose a section", "package"),
                    ("Which detection package", "aws-essential"),
                    ("Choose a section", "done"),
                    ("Keep this package with reduced coverage?", "yes"),
                ]
            ),
        ]
    )

    def answer(label):
        expected, reply = next(answers)
        assert label.startswith(expected), label
        return reply

    def review(args, path):
        assert path == registry and args.guided
        _, parent = regional_install.open_parent(args)
        [row] = parent["cohorts"]
        assert row["members"] == expected_members == verified
        if sso:
            assert "configuration" not in row["config"]["core"]
        else:
            assert row["config"]["core"]["configuration"] == {
                "cloudtrail": False,
                "package": "aws-essential",
            }
        assert reads == ([sorted(members)] if sso else [])
        assert row["config"]["fleet"]["stack_id"] == binding["stack_id"]
        details = row["config"]["organization"]
        assert details["target_account_ids"] == sorted(members)
        assert details["organizational_unit_ids"] == [unit]
        assert details["enrollment_mode"] == "review-first"
        assert "management_profile" not in details
        args.install_summary = {"setup": "paused"}
        return 0

    monkeypatch.setattr("builtins.input", answer)
    monkeypatch.setattr(regional_install, "run_parent", review)
    result = regional_wizard.start(
        registry,
        core_only=True,
        fleet_plan={"plan": str(tmp_path / "fleet.json"), "plan_sha256": "b" * 64},
    )
    assert next(answers, None) is None and result["setup"] == "paused"
    assert Draft.saved_plan(registry)["plan"] == result["plan"]
    output = " ".join(capsys.readouterr().out.split())
    assert "StackSets deploys Core using the administrator profile" in output
    assert "index retained detections and activate the feed" in output
    assert "Skipping an account excludes it from this deployment" in output
    assert ("Disabled sources affect 1 of 1" in output) == (not sso)


def test_saved_fleet_connection_shortcut_uses_the_same_verified_flow(tmp_path, monkeypatch):
    from opencdr_deploy import fleet_installation, fleet_wizard
    from opencdr_deploy.wizard_draft import Draft

    registry = tmp_path / "deployments.json"
    with Draft.open(registry, fleet=True) as draft:
        draft.set_plan(tmp_path / "fleet.plan.json", "a" * 64)
        reference = draft.plan
    monkeypatch.setattr(wizard, "terminal", lambda: None)
    choices = []

    def choose(label, options):
        choices.append(options)
        return "connect" if "connect" in options else "exit"

    monkeypatch.setattr(wizard, "choose", choose)
    assert wizard.start(registry)["setup"] == "exited"
    assert "resume-fleet" in choices[-1] and "connect" not in choices[-1]
    fleet_installation.local_path(fleet_wizard.plan_args(reference)).write_text("{}")
    monkeypatch.setattr(wizard, "_connect", lambda ref: {"connected_via": ref})
    assert wizard.start(registry) == {"connected_via": reference}
    assert choices[-1]["connect"] == "Connect saved Fleet to the Control Plane"

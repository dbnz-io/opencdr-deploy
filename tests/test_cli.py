from __future__ import annotations

import argparse
import json
import shlex
import subprocess
from pathlib import Path

import pytest

import opencdr_deploy
from opencdr_deploy import cli as deploy

ROOT = Path(__file__).parent / "fixtures" / "core"


def test_package_version_matches_project_metadata():
    import tomllib

    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())
    assert opencdr_deploy.__version__ == project["project"]["version"]


def test_cli_reports_package_version(capsys):
    with pytest.raises(SystemExit) as exc:
        deploy.build_parser().parse_args(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip().endswith(f" {opencdr_deploy.__version__}")


def test_mcp_install_uses_current_python_and_exact_version(monkeypatch, capsys):
    calls = []

    def clean_environment(name):
        assert name == "opencdr-deploy"
        raise deploy.importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(deploy.importlib.metadata, "distribution", clean_environment)

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(deploy, "run", fake_run)
    monkeypatch.setattr(deploy, "installed_mcp_version", lambda: "0.4.1")
    monkeypatch.setattr(deploy, "mcp_executable", lambda: "/venv/bin/opencdr-mcp")

    assert deploy.main(["mcp", "install", "--version", "0.4.1", "--upgrade"]) == 0
    command, kwargs = calls[0]
    assert command == [
        deploy.sys.executable,
        "-m",
        "pip",
        "install",
        "--disable-pip-version-check",
        "--no-input",
        "--upgrade",
        "opencdr-mcp==0.4.1",
    ]
    assert kwargs["cwd"] == Path.cwd()
    assert "Installed opencdr-mcp 0.4.1" in capsys.readouterr().out


def test_mcp_install_preserves_legacy_environment(monkeypatch):
    monkeypatch.setattr(deploy.importlib.metadata, "distribution", lambda name: object())
    monkeypatch.setattr(deploy, "run", lambda *a, **kw: pytest.fail("unexpected pip install"))
    with pytest.raises(deploy.DeployError, match="fresh environment"):
        deploy.cmd_mcp(argparse.Namespace(mcp_command="install", version=None, dry_run=False))


def test_mcp_install_dry_run_does_not_verify_install(monkeypatch, capsys):
    monkeypatch.setattr(
        deploy,
        "installed_mcp_version",
        lambda: pytest.fail("dry-run must not inspect an installation"),
    )
    assert deploy.main(["mcp", "install", "--dry-run"]) == 0
    output = capsys.readouterr().out
    assert f"{deploy.sys.executable} -m pip install" in output
    assert "'opencdr-mcp>=0.4.1,<0.5'" in output
    assert shlex.split(output.split(": ", 1)[1])[-1] == "opencdr-mcp>=0.4.1,<0.5"


@pytest.mark.parametrize("version", ["0.3.9", "0.4.0", "0.5.0", "0.4.1rc1"])
def test_mcp_shared_install_requires_compatible_package(version):
    with pytest.raises(deploy.DeployError, match="separate environment"):
        deploy.mcp_package_spec(version)


def test_mcp_install_rejects_unsafe_version():
    with pytest.raises(deploy.DeployError, match="unsupported characters"):
        deploy.mcp_package_spec("0.1.0 /tmp/package")


def test_mcp_executable_belongs_to_installed_distribution(monkeypatch, tmp_path):
    current = tmp_path / "opencdr-mcp"
    other = tmp_path / "old" / "opencdr-mcp"
    other.parent.mkdir()
    for script in (current, other):
        script.touch(mode=0o755)

    class Installed:
        files = [current]
        locate_file = staticmethod(lambda entry: entry)

    monkeypatch.setattr(deploy.importlib.metadata, "distribution", lambda name: Installed())
    monkeypatch.setattr(deploy.sys, "executable", str(tmp_path / "python"))
    monkeypatch.setattr(deploy.shutil, "which", lambda _: str(other))
    assert deploy.mcp_executable() == str(current)
    current.unlink()
    assert deploy.mcp_executable() is None


def test_mcp_status_reports_absent_package(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(deploy, "installed_mcp_version", lambda: None)
    assert deploy.main(["mcp", "status"]) == 1
    assert json.loads(capsys.readouterr().out) == {
        "executable": None,
        "installed": False,
        "python": deploy.sys.executable,
        "version": None,
    }


def test_mcp_status_reports_package_and_executable(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(deploy, "installed_mcp_version", lambda: "0.1.0")
    monkeypatch.setattr(deploy, "mcp_executable", lambda: "/venv/bin/opencdr-mcp")
    assert deploy.main(["mcp", "status"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["installed"] is True
    assert status["version"] == "0.1.0"
    assert status["executable"] == "/venv/bin/opencdr-mcp"


def deployment(repo: Path = ROOT):
    return {
        "repository": str(repo),
        "stage": "prod",
        "region": "eu-west-1",
        "aws_profile": "customer-a",
        "parameters": {
            "archiveEnabled": "false",
            "securityProfile": "hardened",
            "xrayEnabled": "true",
        },
    }


def test_registry_supports_multiple_repositories_and_is_private(tmp_path):
    path = tmp_path / "deployments.json"
    data = {
        "version": 1,
        "deployments": {"customer-a": deployment(), "customer-b": deployment(tmp_path)},
    }
    deploy.save_registry(path, data)
    assert deploy.load_registry(path) == data
    assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    ("key", "value"),
    [("archiveEnabled", "maybe"), ("securityProfile", "maximum"), ("apiKey", "x")],
)
def test_parameter_validation_rejects_unsafe_values(key, value):
    with pytest.raises(deploy.DeployError):
        deploy.validate_parameter(key, value)


def test_future_non_secret_feature_flags_are_supported():
    assert deploy.parse_assignment("newFeature=enabled") == ("newFeature", "enabled")


def test_parameter_arguments_are_stable():
    assert deploy.parameter_args(deployment()) == [
        "--param=archiveEnabled=false",
        "--param=legacyApiEnabled=true",
        "--param=securityProfile=hardened",
        "--param=xrayEnabled=true",
    ]


def test_environment_isolated_by_profile_and_region():
    env = deploy.deployment_env(deployment())
    assert env["AWS_PROFILE"] == "customer-a"
    assert env["AWS_DEFAULT_PROFILE"] == "customer-a"
    assert env["AWS_REGION"] == "eu-west-1"
    assert env["AWS_DEFAULT_REGION"] == "eu-west-1"


def test_expected_account_guard_fails_closed(monkeypatch):
    item = deployment()
    item["expected_account_id"] = "111111111111"
    monkeypatch.setattr(
        deploy,
        "aws_json",
        lambda *_args, **_kwargs: {"Account": "222222222222"},
    )
    with pytest.raises(deploy.DeployError, match="AWS account mismatch"):
        deploy.verify_expected_account(item)


@pytest.fixture
def mixed_account_config(tmp_path):
    config = tmp_path / "fleet.toml"
    config.write_text(
        f"""
version = 1

[defaults]
repository = "{ROOT}"
region = "us-east-1"

[[deployments]]
name = "pinned"
stage = "staging"
aws_profile = "account-a"
expected_account_id = "111111111111"

[[deployments]]
name = "unpinned"
stage = "staging"
aws_profile = "account-b"
"""
    )
    return config


def test_apply_deploy_rejects_unpinned_batch_before_resolving_sources(
    tmp_path, monkeypatch, capsys, mixed_account_config
):
    registry = tmp_path / "registry.json"
    monkeypatch.setattr(
        deploy, "build_deployment", lambda **_: pytest.fail("attempted to resolve a source")
    )
    argv = ["--registry", str(registry), "apply", "--file", str(mixed_account_config), "--deploy"]

    with pytest.raises(SystemExit) as error:
        deploy.main(argv)
    assert error.value.code == 2
    assert not registry.exists()
    stderr = capsys.readouterr().err
    assert "expected_account_id is required for apply --deploy: unpinned" in stderr


@pytest.mark.parametrize("matches", [False, True])
def test_apply_deploy_checks_pinned_account_before_packaging(
    tmp_path, monkeypatch, capsys, mixed_account_config, matches
):
    registry = tmp_path / "registry.json"
    calls = []

    def sts(item, command):
        assert item["aws_profile"] == "account-a"
        assert command == ["sts", "get-caller-identity"]
        calls.append("sts")
        return {"Account": "111111111111" if matches else "222222222222"}

    monkeypatch.setattr(deploy, "aws_json", sts)
    monkeypatch.setattr(
        deploy, "package_deployment", lambda *_args, **_kwargs: calls.append("package")
    )
    monkeypatch.setattr(deploy, "deploy_artifact", lambda *_args, **_kwargs: calls.append("deploy"))
    argv = [
        "--registry",
        str(registry),
        "apply",
        "--file",
        str(mixed_account_config),
        "--deploy",
        "--select",
        "pinned",
    ]

    assert deploy.main(argv) == (0 if matches else 1)
    assert calls == (["sts", "package", "deploy"] if matches else ["sts"])
    if not matches:
        assert "AWS account mismatch" in capsys.readouterr().err


def test_apply_continue_on_error_skips_unpinned_targets(
    tmp_path, monkeypatch, capsys, mixed_account_config
):
    registry = tmp_path / "registry.json"
    calls = []

    def sts(item, command):
        assert item["aws_profile"] == "account-a"
        assert command == ["sts", "get-caller-identity"]
        return {"Account": "111111111111"}

    monkeypatch.setattr(deploy, "aws_json", sts)
    monkeypatch.setattr(
        deploy, "package_deployment", lambda name, *_args, **_kwargs: calls.append(name)
    )
    monkeypatch.setattr(deploy, "deploy_artifact", lambda *_args, **_kwargs: None)
    argv = [
        "--registry",
        str(registry),
        "apply",
        "--file",
        str(mixed_account_config),
        "--deploy",
        "--continue-on-error",
    ]

    assert deploy.main(argv) == 1
    assert calls == ["pinned"]
    assert "FAIL  unpinned: expected_account_id" in capsys.readouterr().err
    assert set(deploy.load_registry(registry)["deployments"]) == {"pinned"}


def test_apply_registers_multiple_local_installations(tmp_path):
    registry = tmp_path / "registry.json"
    config = tmp_path / "fleet.toml"
    config.write_text(
        f"""
version = 1

[defaults]
repository = "{ROOT}"
region = "us-east-1"

[[deployments]]
name = "account-a"
stage = "prod"
aws_profile = "account-a"
expected_account_id = "111111111111"

[[deployments]]
name = "account-b"
stage = "staging"
aws_profile = "account-b"
expected_account_id = "222222222222"

[deployments.features]
archive = false
"""
    )

    assert deploy.main(["--registry", str(registry), "apply", "--file", str(config)]) == 0
    stored = deploy.load_registry(registry)["deployments"]
    assert set(stored) == {"account-a", "account-b"}
    assert stored["account-a"]["aws_profile"] == "account-a"
    assert stored["account-b"]["parameters"]["archiveEnabled"] == "false"


@pytest.mark.parametrize("preview_deploy", [False, True])
def test_apply_dry_run_does_not_write_registry(tmp_path, monkeypatch, preview_deploy):
    registry = tmp_path / "registry.json"
    config = tmp_path / "fleet.toml"
    config.write_text(
        f"""
version = 1

[[deployments]]
name = "production"
stage = "prod"
region = "us-east-1"
repository = "{ROOT}"
"""
    )
    monkeypatch.setattr(
        deploy, "aws_json", lambda *_args, **_kwargs: pytest.fail("dry run contacted AWS")
    )
    # The packaged source tests can run without a Git checkout or its enclosing HEAD.
    monkeypatch.setattr(deploy, "git_revision", lambda _: "a" * 40)
    argv = ["--registry", str(registry), "apply", "--file", str(config), "--dry-run"]
    if preview_deploy:
        argv.extend(["--deploy", "--artifact-root", str(tmp_path / "artifacts")])
    assert deploy.main(argv) == 0
    assert not registry.exists()
    assert not (tmp_path / "artifacts").exists()


def test_deployment_validation_rejects_invalid_region():
    item = deployment()
    item["region"] = "not a region"
    with pytest.raises(deploy.DeployError, match="Invalid AWS region"):
        deploy.validate_deployment(item)


def test_operational_script_context_is_injected_but_can_be_overridden():
    actual = deploy.context_arguments("load_rules.sh", deployment(), ["--dry-run"])
    assert actual == ["--stage", "prod", "--region", "eu-west-1", "--dry-run"]
    overridden = deploy.context_arguments(
        "load_rules.sh", deployment(), ["--stage", "staging", "--dry-run"]
    )
    assert overridden == ["--region", "eu-west-1", "--stage", "staging", "--dry-run"]


def test_script_resolution_cannot_escape_scripts_directory():
    with pytest.raises(deploy.DeployError):
        deploy.resolve_script(ROOT, "../serverless.yml")


def test_artifact_manifest_detects_changes(tmp_path):
    artifact = tmp_path / "artifact"
    artifact.mkdir()
    template = artifact / "cloudformation-template-update-stack.json"
    template.write_text("{}")
    manifest = {
        "schema": 1,
        "deployment": "customer-a",
        "stage": "prod",
        "region": "eu-west-1",
        "parameters": deploy.effective_parameters(deployment()),
        "artifact_sha256": deploy.hash_directory(artifact),
    }
    (artifact / "manifest.json").write_text(json.dumps(manifest))
    assert deploy.read_manifest(artifact, "customer-a", deployment()) == manifest
    template.write_text('{"changed": true}')
    with pytest.raises(deploy.DeployError, match="changed after packaging"):
        deploy.read_manifest(artifact, "customer-a", deployment())


def test_package_uses_serverless_flags_and_writes_manifest(tmp_path, monkeypatch):
    artifact = tmp_path / "artifact"
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        if command[:3] == ["git", "rev-parse", "HEAD"]:
            return subprocess.CompletedProcess(command, 0, "abc123\n", "")
        if command[:3] == ["git", "status", "--porcelain"]:
            return subprocess.CompletedProcess(command, 0, "", "")
        if command[:3] == ["npx", "serverless", "package"]:
            (artifact / "template.json").write_text("{}")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(deploy, "run", fake_run)
    result = deploy.package_deployment("customer-a", deployment(), artifact, tmp_path / "cache")
    assert result == artifact
    command = next(call for call, _kwargs in calls if call[:3] == ["npx", "serverless", "package"])
    assert command[:3] == ["npx", "serverless", "package"]
    assert "--param=archiveEnabled=false" in command
    assert json.loads((artifact / "manifest.json").read_text())["git_revision"] == "abc123"
    assert artifact.stat().st_mode & 0o777 == 0o700
    assert (artifact / "manifest.json").stat().st_mode & 0o777 == 0o600


def test_package_refuses_dirty_source_by_default(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "git_status", lambda _repo: " M serverless.yml\n")
    with pytest.raises(deploy.DeployError, match="uncommitted changes"):
        deploy.package_deployment(
            "customer-a", deployment(), tmp_path / "artifact", tmp_path / "cache"
        )


def test_package_dry_run_does_not_create_artifact_directory(tmp_path, monkeypatch):
    output = tmp_path / "missing" / "artifact"
    monkeypatch.setattr(
        deploy, "run", lambda command, **kwargs: subprocess.CompletedProcess(command, 0)
    )
    assert (
        deploy.package_deployment(
            "customer-a", deployment(), output, tmp_path / "cache", dry_run=True
        )
        == output
    )
    assert not output.exists()


def test_deploy_validates_manifest_before_transition(tmp_path, monkeypatch):
    artifact = tmp_path / "artifact"
    artifact.mkdir()
    (artifact / "template.json").write_text("{}")
    (artifact / "manifest.json").write_text(
        json.dumps(
            {
                "deployment": "another-deployment",
                "stage": "prod",
                "region": "eu-west-1",
                "parameters": deploy.effective_parameters(deployment()),
                "artifact_sha256": deploy.hash_directory(artifact),
            }
        )
    )
    monkeypatch.setattr(deploy, "transition_check", lambda *args, **kwargs: pytest.fail())
    with pytest.raises(deploy.DeployError, match="does not match"):
        deploy.deploy_artifact(
            "customer-a", deployment(), artifact, allow_downgrade=False, dry_run=False
        )


def test_available_scripts_contains_all_python_and_shell_entrypoints():
    expected = {path.name for path in (ROOT / "scripts").iterdir() if path.suffix in {".py", ".sh"}}
    assert set(deploy.available_scripts(ROOT)) == expected


def test_live_status_includes_feature_outputs(monkeypatch):
    responses = iter(
        [
            {
                "Stacks": [
                    {
                        "StackStatus": "UPDATE_COMPLETE",
                        "Outputs": [
                            {"OutputKey": "CoreSecurityProfile", "OutputValue": "hardened"},
                            {"OutputKey": "ArchiveEnabled", "OutputValue": "false"},
                            {"OutputKey": "XRayEnabled", "OutputValue": "true"},
                        ],
                    }
                ]
            },
            {"Account": "123456789012"},
        ]
    )
    monkeypatch.setattr(deploy, "aws_json", lambda *_args, **_kwargs: next(responses))
    status = deploy.deployment_status("customer-a", deployment())
    assert status["deployed_security_profile"] == "hardened"
    assert status["deployed_archive_enabled"] is False
    assert status["deployed_xray_enabled"] is True


def test_live_status_does_not_guess_missing_feature_outputs(monkeypatch):
    responses = iter(
        [
            {
                "Stacks": [
                    {
                        "StackStatus": "UPDATE_COMPLETE",
                        "Outputs": [
                            {"OutputKey": "CoreVersion", "OutputValue": "1.2.1"},
                            {"OutputKey": "ArchiveEnabled", "OutputValue": ""},
                        ],
                    }
                ]
            },
            {"Account": "123456789012"},
        ]
    )
    monkeypatch.setattr(deploy, "aws_json", lambda *_args, **_kwargs: next(responses))
    status = deploy.deployment_status("customer-a", deployment())
    assert status["deployed_core_version"] == "1.2.1"
    assert status["deployed_archive_enabled"] is None
    assert status["deployed_xray_enabled"] is None
    assert status["deployed_security_profile"] is None


def test_api_environment_reads_selected_deployment_ssm_parameters(monkeypatch):
    commands = []

    def fake_run(command, **kwargs):
        commands.append((command, kwargs))
        value = (
            "https://api.example" if any("api-url" in part for part in command) else "private-key"
        )
        return subprocess.CompletedProcess(command, 0, value + "\n", "")

    monkeypatch.setattr(deploy, "run", fake_run)
    env = deploy.api_environment(deployment())

    assert env["OPENCDR_API_URL"] == "https://api.example"
    assert env["OPENCDR_API_KEY"] == "private-key"
    assert all("--region" in command and "eu-west-1" in command for command, _ in commands)
    assert "--with-decryption" not in commands[0][0]
    assert "--with-decryption" in commands[1][0]


def test_deployment_manager_core_cli_conceals_child_arguments(tmp_path, monkeypatch):
    registry = tmp_path / "deployments.json"
    deploy.save_registry(registry, {"version": 1, "deployments": {"customer-a": deployment()}})
    calls = []
    monkeypatch.setattr(deploy, "api_environment", lambda _deployment: {"API": "configured"})

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(deploy, "run", fake_run)
    result = deploy.main(
        [
            "--registry",
            str(registry),
            "--deployment",
            "customer-a",
            "api",
            "core-cli",
            "--",
            "settings",
            "get",
        ]
    )

    assert result == 0
    command, kwargs = calls[0]
    assert command[-2:] == ["settings", "get"]
    assert kwargs["conceal_arguments"] is True


def test_manage_is_first_class_alias_for_core_management_cli(tmp_path, monkeypatch):
    registry = tmp_path / "deployments.json"
    deploy.save_registry(registry, {"version": 1, "deployments": {"customer-a": deployment()}})
    calls = []
    monkeypatch.setattr(deploy, "api_environment", lambda _deployment: {"API": "configured"})

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(deploy, "run", fake_run)
    result = deploy.main(
        [
            "--registry",
            str(registry),
            "--deployment",
            "customer-a",
            "manage",
            "rules",
            "list",
            "--kind",
            "signal",
        ]
    )

    assert result == 0
    command, kwargs = calls[0]
    assert command[-4:] == ["rules", "list", "--kind", "signal"]
    assert kwargs["env"] == {"API": "configured", "OPENCDR_DEPLOY_WRAPPED": "1"}
    assert kwargs["conceal_arguments"] is True


def test_catalog_load_injects_selected_stage_and_region(tmp_path, monkeypatch):
    registry = tmp_path / "deployments.json"
    deploy.save_registry(registry, {"version": 1, "deployments": {"customer-a": deployment()}})
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(deploy, "run", fake_run)
    assert (
        deploy.main(
            [
                "--registry",
                str(registry),
                "--deployment",
                "customer-a",
                "catalog",
                "load",
                "--dry-run",
            ]
        )
        == 0
    )
    command, kwargs = calls[-1]
    assert command[-3:] == ["rules", "load", "--dry-run"]
    assert calls[0][0][-1] == "eu-west-1"
    assert kwargs["conceal_arguments"] is True


def test_management_workflow_verifies_account_before_reading_api_secret(monkeypatch):
    order = []
    monkeypatch.setattr(deploy, "verify_expected_account", lambda _item: order.append("verify"))
    monkeypatch.setattr(
        deploy,
        "api_environment",
        lambda _item: order.append("credentials") or {},
    )
    monkeypatch.setattr(
        deploy,
        "run",
        lambda command, **kwargs: subprocess.CompletedProcess(command, 0, "", ""),
    )

    deploy.run_operational_workflow(deployment(), "opencdr.py", ["status"], needs_api=True)

    assert order == ["verify", "credentials"]


@pytest.mark.parametrize(
    "argv",
    [
        ["--deployment", "x", "manage"],
        ["--deployment", "x", "catalog", "load"],
        ["--deployment", "x", "test", "local"],
        ["--deployment", "x", "test", "deployed"],
        ["--deployment", "x", "coverage", "regions"],
        ["--deployment", "x", "coverage", "accounts"],
        ["--deployment", "x", "cost"],
        ["--deployment", "x", "ingestion", "canary", "integration-id"],
    ],
)
def test_operator_workflow_commands_parse(argv):
    assert deploy.build_parser().parse_args(argv).command in {
        "manage",
        "catalog",
        "test",
        "coverage",
        "cost",
        "ingestion",
    }


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (
            ["--deployment", "x", "test", "local", "--event", "009", "--rule", "abc"],
            ["--event", "009", "--rule", "abc"],
        ),
        (
            ["--deployment", "x", "coverage", "regions", "--regions", "eu-west-1"],
            ["--regions", "eu-west-1"],
        ),
        (
            ["--deployment", "x", "cost", "--granularity", "MONTHLY"],
            ["--granularity", "MONTHLY"],
        ),
    ],
)
def test_operator_workflow_argument_order_is_preserved(argv, expected):
    parser = deploy.build_parser()
    args = parser.parse_args(deploy.normalize_operator_argv(argv))
    assert deploy.child_arguments(args.arguments) == expected


class _Response:
    def __init__(self, body: str):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self):
        return self.body.encode()


def test_native_api_request_uses_selected_credentials_and_encodes_query(monkeypatch, capsys):
    captured = {}
    monkeypatch.setattr(
        deploy,
        "api_environment",
        lambda _deployment: {
            "OPENCDR_API_URL": "https://api.example/base",
            "OPENCDR_API_KEY": "private-key",
        },
    )

    def fake_urlopen(request, timeout):
        captured.update(request=request, timeout=timeout)
        return _Response('{"ok": true}')

    monkeypatch.setattr(deploy, "urlopen", fake_urlopen)
    args = deploy.build_parser().parse_args(
        [
            "--deployment",
            "customer-a",
            "api",
            "request",
            "GET",
            "/rules?rule_kind=signal",
            "--query",
            "next_token=a value",
        ]
    )
    assert deploy.api_request(args, deployment()) == 0
    assert captured["request"].full_url == (
        "https://api.example/base/rules?rule_kind=signal&next_token=a+value"
    )
    assert captured["request"].get_header("X-api-key") == "private-key"
    assert json.loads(capsys.readouterr().out) == {"ok": True}


@pytest.mark.parametrize(
    "path", ["rules", "https://other.example/rules", "//other.example/rules", "/rules#x"]
)
def test_native_api_rejects_paths_outside_selected_deployment(path, monkeypatch):
    monkeypatch.setattr(deploy, "api_environment", lambda _deployment: pytest.fail())
    args = deploy.build_parser().parse_args(
        ["--deployment", "customer-a", "api", "request", "GET", path]
    )
    with pytest.raises(deploy.DeployError):
        deploy.api_request(args, deployment())


def test_native_api_reads_json_file(monkeypatch, tmp_path):
    body = tmp_path / "body.json"
    body.write_text('{"rule": {"rule_id": "example"}}')
    captured = {}
    monkeypatch.setattr(
        deploy,
        "api_environment",
        lambda _deployment: {
            "OPENCDR_API_URL": "https://api.example",
            "OPENCDR_API_KEY": "private-key",
        },
    )

    def fake_urlopen(request, timeout):
        captured["data"] = json.loads(request.data)
        return _Response('{"valid": true}')

    monkeypatch.setattr(deploy, "urlopen", fake_urlopen)
    args = deploy.build_parser().parse_args(
        [
            "--deployment",
            "customer-a",
            "api",
            "request",
            "POST",
            "/rules/validate",
            "--file",
            str(body),
        ]
    )
    assert deploy.api_request(args, deployment()) == 0
    assert captured["data"] == {"rule": {"rule_id": "example"}}


def test_multi_account_apply_requires_stacksets_plan_unless_explicitly_independent(
    tmp_path, capsys, monkeypatch, mixed_account_config
):
    mixed_account_config.write_text(
        mixed_account_config.read_text() + 'expected_account_id = "222222222222"\n'
    )
    registry = tmp_path / "registry.json"
    attempted = []
    monkeypatch.setattr(
        deploy,
        "verify_expected_account",
        lambda item: attempted.append(item["expected_account_id"]),
    )
    monkeypatch.setattr(deploy, "package_deployment", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(deploy, "deploy_artifact", lambda *_args, **_kwargs: None)
    argv = ["--registry", str(registry), "apply", "--file", str(mixed_account_config), "--deploy"]

    with pytest.raises(SystemExit) as error:
        deploy.main(argv)
    assert error.value.code == 2
    assert "defaults to service-managed StackSets" in capsys.readouterr().err
    assert not attempted and not registry.exists()

    assert deploy.main([*argv, "--per-account"]) == 0
    assert attempted == ["111111111111", "222222222222"]


@pytest.fixture
def feature_registry(tmp_path):
    path = tmp_path / "registry.json"
    item = dict(deployment(), expected_account_id="111111111111")
    deploy.save_registry(path, {"version": 1, "deployments": {"one": item, "two": deployment()}})
    return path, ["--registry", str(path), "--deployment", "one", "features", "set"]


def _snapshot(path):
    stat = path.stat()
    return path.read_bytes(), stat.st_mode, stat.st_mtime_ns, stat.st_ino


@pytest.mark.parametrize("options", [[], ["--deploy"]])
def test_feature_preview_never_saves_or_runs_commands(
    feature_registry, options, monkeypatch, capsys
):
    path, command = feature_registry
    before = _snapshot(path)
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("external command"))
    monkeypatch.setattr(deploy, "save_registry", lambda *a: pytest.fail("unexpected save"))
    args = [*command, "archiveEnabled=true", "custom=private-data", *options, "--dry-run"]
    assert deploy.main(args) == 0
    preview = capsys.readouterr().out
    assert "archiveEnabled  false -> true" in preview and "Nothing saved" in preview
    assert "private-data" not in preview and "custom" in preview
    assert _snapshot(path) == before


@pytest.mark.parametrize("failure", ["invalid", "mismatch", "package", "deploy", "interrupted"])
def test_feature_failures_leave_desired_state_untouched(feature_registry, failure, monkeypatch):
    path, command = feature_registry
    before = _snapshot(path)

    def account(*_):
        assert failure != "invalid"
        return {"Account": "222222222222" if failure == "mismatch" else "111111111111"}

    def package(*a, **kwargs):
        assert failure in {"package", "deploy", "interrupted"}
        if failure == "package":
            raise deploy.DeployError("Package rejected")

    def submit(*a, **kwargs):
        assert failure in {"deploy", "interrupted"}
        if failure == "interrupted":
            raise KeyboardInterrupt
        raise deploy.DeployError("Deploy rejected")

    monkeypatch.setattr(deploy, "aws_json", account)
    monkeypatch.setattr(deploy, "package_deployment", package)
    monkeypatch.setattr(deploy, "deploy_artifact", submit)
    monkeypatch.setattr(deploy, "save_registry", lambda *a: pytest.fail("unexpected save"))
    value = "invalid" if failure == "invalid" else "true"
    with pytest.raises(KeyboardInterrupt if failure == "interrupted" else SystemExit) as exc:
        deploy.main([*command, "other=value", f"archiveEnabled={value}", "--deploy"])
    if failure != "interrupted":
        assert exc.value.code == 2
    assert _snapshot(path) == before


@pytest.mark.parametrize("should_deploy", [True, False])
def test_feature_save_once_after_success(feature_registry, should_deploy, monkeypatch):
    path, command = feature_registry
    original = deploy.read_registry(path)
    events = []
    save = deploy.save_registry

    def checked_save(path, proposed):
        events.append("save")
        assert deploy.read_registry(path) == original
        save(path, proposed)

    def package(name, item, *_args, **_kwargs):
        assert name == "one" and item["parameters"]["archiveEnabled"] == "true"
        events.append("package")
        return "artifact"

    def submit(name, item, artifact, **_kwargs):
        assert name == "one" and item["parameters"]["archiveEnabled"] == "true"
        assert artifact == "artifact"
        events.append("deploy")

    monkeypatch.setattr(deploy, "save_registry", checked_save)
    monkeypatch.setattr(deploy, "verify_expected_account", lambda _: events.append("verify"))
    monkeypatch.setattr(deploy, "package_deployment", package)
    monkeypatch.setattr(deploy, "deploy_artifact", submit)
    flags = ["--deploy"] if should_deploy else []
    assert deploy.main([*command, "archiveEnabled=true", *flags]) == 0
    assert events == (["verify", "package", "deploy", "save"] if should_deploy else ["save"])
    original["deployments"]["one"]["parameters"]["archiveEnabled"] = "true"
    assert deploy.read_registry(path) == original
    assert path.stat().st_mode & 0o777 == 0o600


def test_feature_save_retains_concurrent_registry_check(feature_registry, monkeypatch, capsys):
    path, command = feature_registry
    concurrent = deploy.read_registry(path)
    concurrent["deployments"]["two"]["stage"] = "changed"
    monkeypatch.setattr(deploy, "verify_expected_account", lambda _: None)
    monkeypatch.setattr(deploy, "package_deployment", lambda *a, **kw: None)
    monkeypatch.setattr(
        deploy, "deploy_artifact", lambda *a, **kw: deploy.save_registry(path, concurrent)
    )
    with pytest.raises(SystemExit) as exc:
        deploy.main([*command, "archiveEnabled=true", "--deploy"])
    assert exc.value.code == 2
    assert "local save was not confirmed" in capsys.readouterr().err
    assert deploy.read_registry(path) == concurrent


def test_feature_save_interrupted_before_replace(feature_registry, monkeypatch):
    path, command = feature_registry
    before = _snapshot(path)
    files = set(path.parent.iterdir())

    def interrupt(fd):
        raise OSError("write interrupted")

    monkeypatch.setattr(deploy.os, "fsync", interrupt)
    assert deploy.main([*command, "archiveEnabled=true"]) == 1
    assert _snapshot(path) == before
    assert set(path.parent.iterdir()) == files


def _help_paths(parser, prefix=()):
    yield prefix
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, child in action.choices.items():
                yield from _help_paths(child, (*prefix, name))


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_every_help_path_is_local(flag, monkeypatch, tmp_path, capsys):
    registry = tmp_path / "bad-registry"
    registry.write_text("broken")
    parser = deploy.build_parser()
    monkeypatch.setattr(deploy, "build_parser", lambda: parser)
    monkeypatch.setattr(deploy, "load_registry", lambda _: pytest.fail("registry read"))
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("external command"))
    for path in _help_paths(parser):
        with pytest.raises(SystemExit) as exc:
            deploy.main([f"--registry={registry}", *path, flag])
        output = capsys.readouterr()
        assert exc.value.code == 0, (path, output.err)
        assert output.out and not output.err
        if not path:
            assert output.out.index("Start here") < output.out.index("Commands")
            assert "ocdr install connect" in output.out
        if path == ("coverage", "accounts"):
            assert "-- --help" in output.out


@pytest.mark.parametrize("width", [32, 40, 80, 120])
def test_root_help_keeps_tasks_readable(width, monkeypatch):
    monkeypatch.setenv("COLUMNS", str(width))
    tasks = deploy.build_parser().format_help().split("Start here\n")[1].split("\n\n")[0]
    assert "ocdr install connect" in tasks
    assert all(len(row) <= width for row in tasks.splitlines())


@pytest.mark.parametrize("command", [["test", "local"], ["manage"], ["coverage", "accounts"]])
def test_explicit_delegated_help_preserves_arguments(command, monkeypatch, tmp_path):
    registry = tmp_path / "registry"
    deploy.save_registry(registry, {"version": 1, "deployments": {"uninstall": deployment()}})
    calls = []

    def workflow(_item, _script, args, **_kwargs):
        calls.append(deploy.child_arguments(args))
        return 0

    monkeypatch.setattr(deploy, "run_operational_workflow", workflow)
    argv = [f"--registry={registry}", "--deployment", "uninstall", *command]
    assert deploy.main([*argv, "--", "--help"]) == 0
    assert deploy.main([*argv, "--some-option", "--help"]) == 0
    assert calls == [["--help"], ["--some-option", "--help"]]


@pytest.mark.parametrize("verb", ["uninstall", "uninstal", "un-install"])
def test_uninstall_points_only_to_safe_help(verb, monkeypatch, capsys):
    monkeypatch.setattr(deploy, "load_registry", lambda _: pytest.fail("registry read"))
    with pytest.raises(SystemExit) as exc:
        deploy.main(["--registry", "test", verb, "core", "--aws"])
    assert exc.value.code == 2
    message = capsys.readouterr().err
    assert "ocdr remove --help" in message and "install" not in message


def test_upgrade_suggests_named_checkout_help(capsys):
    with pytest.raises(SystemExit) as exc:
        deploy.main(["upgrade"])
    assert exc.value.code == 2
    assert "ocdr installations upgrade --help" in capsys.readouterr().err


@pytest.mark.parametrize("source", ["file", "adopted", "configured"])
def test_iam_http_timeout_covers_identity_and_request(source, monkeypatch, tmp_path):
    from io import BytesIO
    from unittest.mock import Mock

    from botocore.credentials import Credentials

    session = Mock()
    session.get_credentials.return_value = Credentials("test-id", "test-secret", "test-session")
    monkeypatch.setattr("opencdr_deploy.core_api.open_session", lambda **kw: session)
    observed = []
    identity = {"account_id": "111111111111", "home_region": "us-east-1", "stage": "dev"}

    def transport(request, timeout):
        observed.append((request.full_url.rsplit("/", 1)[-1], timeout))
        status = {
            "deployment": identity,
            "product": "OpenCDR Core",
            "management_contract_version": "2.0",
            "capabilities": {"iam_management": True},
        }
        reply = BytesIO(json.dumps(status if len(observed) == 1 else {}).encode())
        reply.code = 200
        return reply

    monkeypatch.setattr("opencdr_deploy.core_api.open_request", transport)
    url = "https://abc.execute-api.us-east-1.amazonaws.com/dev"
    argv = ["api", "request", "GET", "/rules", "--timeout", "2.5"]
    item = {
        "api_url": url,
        "expected_account_id": identity["account_id"],
        "region": identity["home_region"],
        "stage": identity["stage"],
        "aws_profile": "one",
        "access": "operator",
    }
    if source == "file":
        file = tmp_path / "connection.json"
        file.write_text(json.dumps({"auth_mode": "iam", "url": url, "deployment": identity}))
        argv.extend(["--connection", str(file)])
        item = None
    elif source == "adopted":
        item["prebuilt"] = {}
    else:
        env = {"OPENCDR_AUTH_MODE": "iam", "OPENCDR_API_URL": url}
        monkeypatch.setattr(deploy, "api_environment", lambda _: env)
    assert deploy.api_request(deploy.build_parser().parse_args(argv), item) == 0
    assert observed == [("status", 2.5), ("rules", 2.5)]


@pytest.mark.parametrize("failure", ["exit", "interrupt", "incomplete"])
def test_managed_upgrade_switches_only_after_prepare_succeeds(
    failure, tmp_path, monkeypatch, capsys
):
    registry = tmp_path / "deployments.json"
    old = deployment()
    old["source"] = {"version": "v1.2.0", "repository_url": "https://example.org/core.git"}
    deploy.save_registry(registry, {"version": 1, "deployments": {"one": old}})
    before = _snapshot(registry)
    saves = []
    save = deploy.save_registry
    argv = [
        "--registry",
        str(registry),
        "installations",
        "upgrade",
        "one",
        "--core-version",
        "v1.3.0",
        "--prepare",
    ]

    def install(**kwargs):
        return ROOT, {**old["source"], "version": kwargs["version"]}

    def prepare(item, **kwargs):
        assert item["source"]["version"] == "v1.3.0"
        assert _snapshot(registry) == before
        if failure == "exit":
            raise subprocess.CalledProcessError(7, "package")
        if failure == "interrupt":
            raise KeyboardInterrupt
        if failure == "incomplete":
            item["repository"] = str(tmp_path / "incomplete")

    def publish(path, proposal):
        saves.append(proposal["deployments"]["one"]["source"]["version"])
        save(path, proposal)

    monkeypatch.setattr(deploy, "install_core_source", install)
    monkeypatch.setattr(deploy, "prepare_deployment", prepare)
    monkeypatch.setattr(deploy, "save_registry", publish)
    if failure == "exit":
        assert deploy.main(argv) == 7
    elif failure == "interrupt":
        with pytest.raises(KeyboardInterrupt):
            deploy.main(argv)
    else:
        with pytest.raises(SystemExit) as exc:
            deploy.main(argv)
        assert exc.value.code == 2
    failed = capsys.readouterr()
    assert "No new selection was saved" in failed.err
    assert "Selected Core" not in failed.out
    assert _snapshot(registry) == before
    assert saves == []

    failure = None
    assert deploy.main(argv) == 0
    success = capsys.readouterr()
    assert "Selected Core v1.3.0 locally" in success.out
    assert "AWS runtime was not checked or updated" in success.out
    assert saves == ["v1.3.0"]
    assert deploy.read_registry(registry)["deployments"]["one"]["source"]["version"] == "v1.3.0"


@pytest.mark.parametrize("configuration", ["none", "configured", "malformed"])
def test_local_doctor_reads_no_deployment_or_provider(configuration, tmp_path, monkeypatch, capsys):
    from botocore.session import Session

    def no_access(*args, **kwargs):
        pytest.fail("Local diagnosis must not run a tool, open a client or resolve credentials")

    config = tmp_path / "config"
    if configuration == "configured":
        config.write_text(
            "[profile internal-account]\nregion=us-east-1\ncredential_process = blocked\n"
        )
    if configuration == "malformed":
        config.write_text("[malformed\n")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "credentials"))
    monkeypatch.setenv("COLUMNS", "80")
    monkeypatch.setattr(Session, "create_client", no_access)
    monkeypatch.setattr(Session, "get_credentials", no_access)
    monkeypatch.setattr(subprocess, "Popen", no_access)
    monkeypatch.setattr(deploy, "load_registry", no_access)
    monkeypatch.setattr(deploy.shutil, "which", lambda _: None)
    before = set(tmp_path.iterdir())
    assert deploy.main(["doctor"]) == (1 if configuration == "malformed" else 0)
    report = capsys.readouterr().out
    assert f"ocdr {opencdr_deploy.__version__}" in report
    assert "No AWS calls" in report and "AWS CLI missing" in report
    assert "Prebuilt releases do not require these build tools" in report
    assert "internal-account" not in report and "blocked" not in report
    assert "ocdr --deployment NAME doctor" in report
    if configuration == "malformed":
        assert "Could not read local AWS profiles" in report
    else:
        count = int(configuration == "configured")
        assert f"Configured AWS profiles · {count}" in report
    assert set(tmp_path.iterdir()) == before


def test_doctor_preserves_named_target_and_guides_flag_placement(
    feature_registry, monkeypatch, capsys
):
    path, _ = feature_registry
    checked = []

    def scoped(item):
        checked.append(item)
        return 1

    monkeypatch.setattr(deploy, "cmd_doctor", scoped)
    monkeypatch.setattr(deploy, "cmd_local_doctor", lambda: pytest.fail("unrequested fallback"))
    args = ["--registry", str(path)]
    assert deploy.main([*args, "--deployment", "one", "doctor"]) == 1
    with pytest.raises(SystemExit) as exc:
        deploy.main([*args, "--deployment", "missing", "doctor"])
    assert exc.value.code == 2
    assert "Unknown deployment" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        deploy.main([*args, "doctor", "--deployment", "one"])
    assert exc.value.code == 2
    assert "ocdr --deployment NAME doctor" in capsys.readouterr().err
    assert checked == [deploy.read_registry(path)["deployments"]["one"]]


@pytest.mark.parametrize(
    ("path", "phrases"),
    [
        (["install", "plan"], ["Local only", "No AWS calls", "ocdr install prepare"]),
        (
            ["install", "prepare"],
            ["uploads files to S3", "change set", "StackSets preparation reads AWS"],
        ),
        (["install", "apply"], ["Submits the reviewed changes", "ocdr install status"]),
        (
            ["release", "plan"],
            ["uploads files to S3", "change set", "StackSet targets", "ocdr release execute"],
        ),
    ],
)
def test_help_distinguishes_local_and_remote_planning(path, phrases, capsys):
    with pytest.raises(SystemExit) as exc:
        deploy.main([*path, "--help"])
    assert exc.value.code == 0
    output = " ".join(capsys.readouterr().out.split())
    for phrase in phrases:
        assert phrase in output

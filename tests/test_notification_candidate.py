"""Exercise the actual candidate build step without invoking package or cloud tooling."""

import subprocess
from pathlib import Path

import pytest
import yaml

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/deployment-candidate.yml"
STEPS = yaml.safe_load(WORKFLOW.read_text())["jobs"]["build"]["steps"]
TEST = next(step for step in STEPS if step.get("name") == "Test service and prepare Fleet runtime")
BUILD = next(step for step in STEPS if step.get("name") == "Package the reviewed service")
# Mirror the reviewed integration source in Core public-release-assets/ci.yml.
FLEET_REF = "d76013b463357f8402947e514c4c4e7bbccf00a1"


def test_core_integration_checkout_is_pinned_and_separate():
    sources = {s["with"]["path"]: s for s in STEPS if "path" in s.get("with", {})}
    fleet = sources["opencdr-fleet-manager"]
    assert fleet["if"] == "inputs.product == 'opencdr'"
    assert fleet["uses"] == sources["service"]["uses"] == sources["installer"]["uses"]
    assert fleet["with"]["repository"] == "opencdr-io/opencdr-fleet-manager"
    assert fleet["with"]["ref"] == FLEET_REF
    assert fleet["with"]["persist-credentials"] is False
    assert sources["service"]["with"]["ref"] == "${{ inputs.source_tag }}"
    assert STEPS.index(fleet) < STEPS.index(TEST) < STEPS.index(BUILD)
    assert TEST["working-directory"] == BUILD["working-directory"] == "service"


def _run(product, tag, *, pytest_exit=0):
    doubles = r"""
python() {
    printf 'python [%s] %s\n' "${PYTHONPATH-}" "$*"
    if [[ "$1" == "-m" ]]; then return "$PYTEST_EXIT"; fi
}
npx() { printf 'npx [%s] %s\n' "${PYTHONPATH-}" "$*"; }
"""
    return subprocess.run(
        ["/bin/bash", "-e", "-c", doubles + "(\n" + TEST["run"] + "\n)\n" + BUILD["run"]],
        env={
            "PATH": "/no-external-commands",
            "PRODUCT": product,
            "SOURCE_TAG": tag,
            "GITHUB_WORKSPACE": "/workspace",
            "SECURITY_PROFILE": "hardened",
            "PYTEST_EXIT": str(pytest_exit),
        },
        capture_output=True,
        text=True,
        timeout=5,
    )


PACKAGE = (
    "npx [] serverless package --stage releasebuild --package .serverless "
    "--param=securityProfile=hardened"
)


@pytest.mark.parametrize("tag", ["v1.2.3", "v1.2.3-rc.1"])
def test_core_binds_version_and_limits_sibling_imports_to_pytest(tag):
    result = _run("opencdr", tag)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "python [/workspace/opencdr-fleet-manager/src:/workspace/installer/src] -m pytest -q",
        PACKAGE + " --param=coreVersion=" + tag.removeprefix("v"),
        "python [] scripts/verify_package.py .serverless",
    ]


def test_fleet_keeps_its_package_order_and_parameters():
    result = _run("opencdr-fleet-manager", "v0.3.0")
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "python [] -m pytest -q",
        "python [] scripts/verify_package.py",
        PACKAGE,
    ]


@pytest.mark.parametrize("product", ["opencdr", "opencdr-fleet-manager"])
def test_failed_service_tests_stop_packaging(product):
    result = _run(product, "v1.2.3", pytest_exit=7)
    assert result.returncode == 7
    assert "npx" not in result.stdout

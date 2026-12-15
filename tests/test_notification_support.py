"""Exercise the package check without deploying or trusting release version strings."""

import hashlib
import json
from zipfile import ZipFile

import pytest
from test_artifacts import fleet_notifications

from opencdr_deploy import cli, release_builder
from opencdr_deploy import notification_support as support


def function(handler, **env):
    return {
        "Type": "AWS::Lambda::Function",
        "Properties": {"Handler": handler, "Environment": {"Variables": env}},
    }


def resources(mode):
    if mode == "core":
        return {
            "ApiLambdaFunction": function(
                "src.handlers.api.lambda_handler",
                OPENCDR_MANAGEMENT_ACCESS="administrator",
                OPENCDR_REVIEW_ENFORCEMENT="true",
                NOTIFICATION_TEST_FUNCTION={"Fn::GetAtt": ["NotifierLambdaFunction", "Arn"]},
            ),
            "NotifierLambdaFunction": function("src.handlers.notifier.lambda_handler"),
        }
    result = fleet_notifications()
    result["NotificationStreamMapping"]["Properties"]["Enabled"] = release_builder.STREAM_ENABLED
    result[release_builder.NOTIFICATION_WORKER]["Properties"]["Environment"]["Variables"][
        "DETECTION_POLLING_ENABLED"
    ] = {"Ref": "DetectionPollingEnabled"}
    result["ApiLambdaFunction"] = function(
        "opencdr_fleet.handlers.api", NOTIFICATION_TABLE={"Ref": "NotificationTable"}
    )
    return result


def package(root, mode):
    template = {
        "Resources": resources(mode),
        "Parameters": {
            key: {}
            for key in [
                "Stage",
                "ArtifactBucket",
                "ArtifactKey",
                "LegacyApiEnabled",
                "ManagementPrincipalArns",
                "PreserveRoleNames",
            ]
        },
    }
    (root / "template.json").write_text(json.dumps(template))
    with ZipFile(root / "runtime.zip", "w") as z:
        for path in support.MODULES[mode]:
            z.writestr(path, b"# placeholder")

    def digest(name):
        return hashlib.sha256((root / name).read_bytes()).hexdigest()

    manifest = {
        "schema": "opencdr.deployment/1",
        "product": support.guide.PRODUCTS[mode],
        "version": "2.0.0-rc1",
        "management_contract_major": 2 if mode == "core" else 1,
        "files": {key: digest(key) for key in ("runtime.zip", "template.json")},
    }
    (root / "release.json").write_text(json.dumps(manifest))
    return manifest, template, digest("release.json")


@pytest.mark.parametrize("mode", ["core", "fleet"])
def test_check_release_digest_and_product(tmp_path, mode, capsys):
    _, _, pin = package(tmp_path, mode)
    args = [
        "notifications",
        "check",
        "--directory",
        str(tmp_path),
        "--sha256",
        pin,
        "--json",
        "--mode",
    ]
    assert cli.main([*args, mode]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "source": "package",
        "results": [{"mode": mode, "version": "2.0.0-rc1", "status": "present"}],
    }
    assert cli.main([*args, "fleet" if mode == "core" else "core"]) == 1
    assert cli.main([*args, mode, "--name", "unrelated"]) == 1
    (tmp_path / "runtime.zip").write_bytes(b"wrong bytes")
    assert cli.main([*args, mode]) == 1
    assert "Cannot verify this package" in capsys.readouterr().err


@pytest.mark.parametrize("mode", ["core", "fleet"])
def test_missing_partial_or_wrong_wiring(tmp_path, mode):
    manifest, template, _ = package(tmp_path, mode)

    def status():
        return support.inspect_package(mode, tmp_path, manifest, template)[0]

    assert status() == "present"
    template["Resources"]["ApiLambdaFunction"]["Properties"]["Environment"]["Variables"].clear()
    assert status() == "unverified"
    template["Resources"] = resources(mode)
    if mode == "core":
        del template["Resources"]["NotifierLambdaFunction"]
    else:
        template["Resources"]["NotificationStreamMapping"]["Properties"]["Enabled"] = True
    assert status() == "unverified"
    with ZipFile(tmp_path / "runtime.zip", "w") as z:
        z.writestr(next(iter(support.MODULES[mode])), b"x")
    assert status() == "unverified"
    with ZipFile(tmp_path / "runtime.zip", "w") as z:
        z.writestr("legacy", b"x")
    assert status() == "missing"
    assert support.saved(mode, tmp_path / "absent", "a" * 64) == support.UNKNOWN

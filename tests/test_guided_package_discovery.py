"""Offline guided local discovery and reviewed release compatibility hints."""

import json
import zipfile
from unittest.mock import Mock

import pytest
from test_installer_discovery import TARGET, _checkout
from test_installer_discovery import clean as clean

from opencdr_deploy import artifacts, local_release, release_choices
from opencdr_deploy import guided_wizard as wizard
from opencdr_deploy.detection_packages import ASSET
from opencdr_deploy.wizard_draft import Draft

HANDLER = "src/handlers/detection_packages.py"
COMPATIBLE = "  managementObserver:\n    DetectionFeedTable:\n"


def _add(root, name):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("fixture")


def test_prefer_package_sources_without_discarding_older_core(clean):
    older = _checkout(clean, "opencdr", COMPATIBLE)
    newer = _checkout(clean, "opencdr-internal", COMPATIBLE)
    _add(newer, ASSET)
    assert wizard._nearby_repository("core") == str(older)
    _add(newer, HANDLER)
    assert wizard._nearby_repository("core") == str(newer)
    _add(older, ASSET)
    (older / HANDLER).parent.mkdir()
    (older / HANDLER).symlink_to(newer / HANDLER)
    assert wizard._nearby_repository("core") == str(newer)


def test_inform_before_legacy_build_and_keep_the_original_review(clean, monkeypatch, capsys):
    checkout = _checkout(clean, "opencdr", COMPATIBLE)
    source = dict(repository=str(checkout), commit="a" * 40, dirty=False, snapshot_sha256="b" * 64)
    monkeypatch.setattr(local_release, "inspect_repository", Mock(return_value=source))
    build = Mock(return_value=("reviewed", "c" * 64, "1.0.0"))
    monkeypatch.setattr(local_release, "build_local_release", build)

    def approve(label):
        assert "Guided detection package setup" in " ".join(capsys.readouterr().out.split())
        assert not build.called
        return "yes"

    monkeypatch.setattr(wizard, "ask_yes_no", approve)
    assert wizard._local_release("core", TARGET, "Core", found=str(checkout)) == build.return_value
    build.assert_called_once_with(
        "core", str(checkout), **TARGET, expected_snapshot_sha256="b" * 64
    )


def _release(path, *, packages):
    with zipfile.ZipFile(path / "runtime.zip", "w") as archive:
        archive.writestr("src/handlers/api.py", "fixture")
        if packages:
            archive.writestr(ASSET, "{}")
            archive.writestr(HANDLER, "fixture")
    runtime = artifacts.sha256((path / "runtime.zip").read_bytes())
    variables = {"DETECTION_ACTIVATION_REQUIRED": "true", "DETECTION_RUNTIME_ID": runtime}
    parameters = (
        "Stage",
        "ArtifactBucket",
        "ArtifactKey",
        "LegacyApiEnabled",
        "ManagementPrincipalArns",
        "PreserveRoleNames",
    )
    template = {
        "Resources": {
            "DetectionFeedTable": {
                "Type": "AWS::DynamoDB::Table",
                "DeletionPolicy": "Retain",
                "UpdateReplacePolicy": "Retain",
            },
            "Function": {
                "Type": "AWS::Lambda::Function",
                "Properties": {"Handler": "src.api", "Environment": {"Variables": variables}},
            },
        },
        "Parameters": {key: {} for key in parameters},
    }
    (path / "template.json").write_text(json.dumps(template))
    manifest = {
        "product": "opencdr",
        "version": "1.0.0",
        "schema": "opencdr.deployment/1",
        "management_contract_major": 2,
        "files": {
            "template.json": artifacts.sha256((path / "template.json").read_bytes()),
            "runtime.zip": runtime,
        },
    }
    (path / "release.json").write_text(json.dumps(manifest))
    return str(path), artifacts.sha256((path / "release.json").read_bytes())


@pytest.mark.parametrize("packages", [False, True])
def test_reviewed_and_cached_core_warn_once_without_changing_pin(
    clean, monkeypatch, capsys, packages
):
    directory, pin = _release(clean, packages=packages)
    answers = iter([directory, pin])
    monkeypatch.setattr(wizard, "ask", lambda *_: next(answers))
    monkeypatch.setattr(release_choices, "pick", lambda *_: (release_choices.DIRECTORY, None))
    with Draft.open(clean / "registry") as draft, wizard.recording(draft):
        for _ in range(2):
            assert wizard.release("core", TARGET, stackset=True) == (directory, pin)
            text = " ".join(capsys.readouterr().out.split())
            assert text.count("Guided detection package setup") == (0 if packages else 1)
        wizard.save_answer("artifact-directory", str(clean / "elsewhere"))
        monkeypatch.setattr(release_choices, "pick", lambda *_: (release_choices.EXIT, None))
        monkeypatch.setattr(wizard, "ask", Mock(side_effect=EOFError))
        with pytest.raises(EOFError):
            wizard.release("core", TARGET)

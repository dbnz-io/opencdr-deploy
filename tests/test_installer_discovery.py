from pathlib import Path
from unittest.mock import Mock

import pytest

from opencdr_deploy import component_source, guided_releases, local_release, official_releases
from opencdr_deploy import guided_wizard as wizard
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.wizard_draft import Draft

TARGET = {"stage": "prod", "profile": "pilot", "account_id": "111111111111", "region": "us-east-1"}


@pytest.fixture
def clean(tmp_path, monkeypatch):
    deploy = tmp_path / "opencdr-deploy"
    deploy.mkdir()
    (deploy / ".git").mkdir()
    monkeypatch.setattr(wizard, "__file__", str(deploy / "src/opencdr_deploy/guided_wizard.py"))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(official_releases, "catalogue", dict)
    monkeypatch.setattr(guided_releases, "reviewed_release", lambda *_: None)
    return tmp_path


def test_latest_selected_even_beside_a_patched_checkout(clean, monkeypatch, capsys):
    _checkout(clean, "opencdr-fleet-manager", "")
    build = Mock(return_value=("verified", "c" * 64, "0.2.0"))
    monkeypatch.setattr(component_source, "build_tag", build)
    monkeypatch.setattr(wizard, "_verify_release", lambda *args: build.return_value)
    monkeypatch.setattr(wizard, "_nearby_repository", lambda *_: pytest.fail("Local discovery"))
    monkeypatch.setattr("builtins.input", lambda _: "")
    assert wizard.release("fleet", TARGET) == ("verified", "c" * 64)
    tag = component_source.tagged_releases("fleet")["v0.2.0"]
    build.assert_called_once_with("fleet", TARGET, "v0.2.0", tag["commit"])
    rendered = " ".join(capsys.readouterr().out.split())
    assert "Latest" in rendered and "v0.2.0" in rendered and "Hosted Control Plane" in rendered
    assert "separate connection stack" in rendered


@pytest.mark.parametrize("reply,error", [("/back", wizard.Back), ("/exit", EOFError)])
def test_going_back_never_fetches(clean, monkeypatch, reply, error):
    monkeypatch.setattr(component_source, "build_tag", lambda *_: pytest.fail("Unexpected build"))
    monkeypatch.setattr("builtins.input", lambda _: reply)
    with pytest.raises(error):
        wizard.release("fleet", TARGET)


def _checkout(root, name, lines):
    directory = root / name
    directory.mkdir()
    (directory / ".git").mkdir()
    (directory / "pyproject.toml").touch()
    (directory / "serverless.yml").write_text("service: opencdr\n" + lines)
    return directory


def test_find_compatible_core_before_proposing_a_build(clean, monkeypatch):
    legacy = _checkout(clean, "opencdr", "  legacy:\n")
    assert wizard._nearby_repository("core") is None
    compatible = _checkout(
        clean, "opencdr-internal", "  managementObserver:\n    DetectionFeedTable:\n"
    )
    monkeypatch.chdir(clean / "opencdr-deploy")
    assert Path(wizard._nearby_repository("core")) == compatible
    monkeypatch.chdir(legacy)
    assert Path(wizard._nearby_repository("core")) == compatible
    monkeypatch.setattr(local_release, "inspect_repository", lambda *_: pytest.fail("Legacy code"))
    with pytest.raises(FleetManagerError, match="compatible Core"):
        wizard._local_release("core", TARGET, "Core", found=str(legacy))


def test_no_build_or_download_for_unsupported_core(clean, monkeypatch):
    _checkout(clean, "opencdr", "  managementObserver:\n")
    monkeypatch.setattr(component_source, "build", lambda *_: pytest.fail("Download"))
    monkeypatch.setattr(local_release, "build_local_release", lambda *_: pytest.fail("Build"))
    monkeypatch.setattr(wizard, "choose", lambda *_: "Save and exit")
    with pytest.raises(EOFError):
        wizard.release("core", TARGET)


@pytest.mark.parametrize("resources", [{}, [], {"DetectionFeedTable": None}])
def test_cached_core_must_support_activation(clean, monkeypatch, resources):
    monkeypatch.setattr(
        wizard.artifacts,
        "load_release",
        lambda *_: ({"product": "opencdr", "version": "1.3.0"}, {"Resources": resources}),
    )
    with pytest.raises(FleetManagerError, match="lacks detection activation"):
        wizard._verify_release("core", clean, "a" * 64)


def test_retry_does_not_reuse_a_rejected_local_build(clean, monkeypatch):
    _checkout(clean, "opencdr", "  managementObserver:\n    DetectionFeedTable:\n")
    rejected = ("old", "c" * 64, "1.0.0")
    valid = ("new", "d" * 64, "2.0.0")
    build = Mock(side_effect=[rejected, valid])
    monkeypatch.setattr(wizard, "_local_release", build)
    verify = Mock(side_effect=[FleetManagerError("Cannot verify build"), valid])
    monkeypatch.setattr(wizard, "_verify_release", verify)
    choices = iter(["Build from a local source repository", "Retry"])
    monkeypatch.setattr(wizard, "choose", lambda *_: next(choices))
    assert wizard.release("core", TARGET) == valid[:2]
    assert build.call_count == 2
    assert build.call_args_list[0].kwargs == {}
    assert build.call_args_list[1].kwargs == {}
    verify.assert_called_with("core", *valid[:2])


@pytest.mark.parametrize("source", ["cached", "new"])
def test_stackset_rejects_nonretaining_core_before_deployment(clean, monkeypatch, capsys, source):
    release = (str(clean), "a" * 64, "1.4.0")
    resources = {
        "DetectionFeedTable": {
            "Type": "AWS::DynamoDB::Table",
            "DeletionPolicy": "Retain",
            "UpdateReplacePolicy": "Retain",
        },
        "Evidence": {"Type": "AWS::S3::Bucket", "DeletionPolicy": "Delete"},
    }
    monkeypatch.setattr(
        wizard.artifacts,
        "load_release",
        lambda *_: ({"product": "opencdr", "version": release[2]}, {"Resources": resources}),
    )
    monkeypatch.setattr(wizard, "_local_release", lambda *_: release)
    answers = iter(
        ["Build from a local source repository", "Save and exit"]
        if source == "new"
        else ["Save and exit"]
    )
    monkeypatch.setattr(wizard, "choose", lambda *_: next(answers))
    with Draft.open(clean / "registry") as draft, wizard.recording(draft):
        if source == "cached":
            wizard.save_answer("release-path", release[0])
            wizard.save_answer("release-pin", release[1])
        with pytest.raises(EOFError):
            wizard.release("core", TARGET, stackset=True)
    assert "use a hardened release" in " ".join(capsys.readouterr().out.split())
    assert wizard._verify_release("core", *release[:2]) == release
    resources["Evidence"].update(DeletionPolicy="Retain", UpdateReplacePolicy="Retain")
    assert wizard._verify_release("core", *release[:2], stackset=True) == release


@pytest.mark.parametrize("slug", ["ocdr", "opencdr-deploy"])
@pytest.mark.parametrize("location", ["cwd", "module"])
def test_sibling_discovery_across_cli_rename(tmp_path, monkeypatch, slug, location):
    cli = tmp_path / "projects" / slug
    (cli / ".git").mkdir(parents=True)
    fleet = _checkout(cli.parent, "opencdr-fleet-manager", "")
    module_root = cli if location == "module" else tmp_path
    monkeypatch.setattr(
        wizard, "__file__", str(module_root / "src/opencdr_deploy/guided_wizard.py")
    )
    monkeypatch.chdir(cli if location == "cwd" else tmp_path)
    assert wizard._nearby_repository("fleet") == str(fleet.resolve())

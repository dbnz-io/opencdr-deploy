import io
import json
import zipfile
from urllib.request import Request

import pytest
from test_core_console_observer import template as observer_template  # noqa: F401

from opencdr_deploy import (
    artifacts,
    cli,
    guided_releases,
    guided_wizard,
    local_release,
    official_releases,
)
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.guided_release_index import CONTRACT, PRODUCTS, SCHEMA
from opencdr_deploy.wizard_draft import Draft


@pytest.fixture
def official(tmp_path, monkeypatch, request):
    core_template = request.getfixturevalue("observer_template")
    local = tmp_path / "cli-release-set.json"
    root = tmp_path / "config"
    monkeypatch.setattr(official_releases, "CATALOG", local)
    monkeypatch.setattr(official_releases, "home_directory", lambda: root)
    monkeypatch.setattr(guided_releases, "home_directory", lambda: root)
    runtime = io.BytesIO()
    with zipfile.ZipFile(runtime, "w") as archive:
        archive.writestr("index.py", "pass\n")
    runtime = runtime.getvalue()
    assets = {}
    entries = {}
    for part, product in PRODUCTS.items():
        version = "3.1.0" if part == "core" else "1.2.3"
        prefix = f"{official_releases.RELEASES}/{product}/releases/download/v{version}/"
        template = {
            "Parameters": dict.fromkeys(
                (
                    "Stage",
                    "ArtifactBucket",
                    "ArtifactKey",
                    "LegacyApiEnabled",
                    "ManagementPrincipalArns",
                    "PreserveRoleNames",
                ),
                {},
            ),
            "Resources": {},
        }
        if part == "core":
            template["Parameters"].update(core_template["Parameters"])
            template["Resources"].update(core_template["Resources"])
            template["Resources"]["DetectionFeedTable"] = {"Type": "AWS::DynamoDB::Table"}
            function = template["Resources"]["ManagementObserverLambdaFunction"]
            function["Properties"]["Environment"]["Variables"].update(
                DETECTION_ACTIVATION_REQUIRED="true",
                DETECTION_RUNTIME_ID=artifacts.sha256(runtime),
            )
        else:
            template["Parameters"]["PlatformExternalId"] = {"NoEcho": True}
            template["Parameters"]["PlatformBootstrapRoleArn"] = {}
            template["Outputs"] = {"FleetManagerApiUrl": {}}
        files = {"runtime.zip": runtime, "template.json": json.dumps(template).encode()}
        manifest = {
            "schema": "opencdr.deployment/1",
            "product": product,
            "version": version,
            "management_contract_major": 2 if part == "core" else 1,
            "files": {key: artifacts.sha256(data) for key, data in files.items()},
        }
        files["release.json"] = json.dumps(manifest).encode()
        entries[part] = {
            "url": prefix + "release.json",
            "manifest_sha256": artifacts.sha256(files["release.json"]),
        }
        assets.update({prefix + name: data for name, data in files.items()})
    local.write_text(
        json.dumps({"schema": SCHEMA, "installer_contract": CONTRACT, "releases": entries})
    )
    requested = []

    def open_asset(request, **_):
        requested.append(request.full_url)
        stream = io.BytesIO(assets[request.full_url])
        stream.code = 200
        return stream

    monkeypatch.setattr(official_releases, "_open_asset", open_asset)
    return entries, assets, requested


def test_wizard_fetches_only_core_and_sync_can_add_fleet(official, monkeypatch, capsys):
    entries, _, requests = official
    monkeypatch.setattr(guided_wizard, "choose", lambda *_: pytest.fail("Unnecessary question"))
    directory, digest = guided_wizard.release("core", {"stage": "prod"})
    assert digest == entries["core"]["manifest_sha256"]
    assert artifacts.load_release(directory, digest)[0]["version"] == "3.1.0"
    assert len(requests) == 3
    assert all("/opencdr/releases/" in url for url in requests)
    assert cli.main(["release", "sync", "--official", "--component", "core"]) == 0
    assert len(requests) == 3
    capsys.readouterr()
    assert cli.main(["release", "sync", "--official"]) == 0
    assert json.loads(capsys.readouterr().out)["versions"] == {"core": "3.1.0", "fleet": "1.2.3"}
    assert len(requests) == 6
    assert all("/opencdr-fleet-manager/releases/" in url for url in requests[3:])


def test_verified_local_catalogue_precedes_official_and_skips_back_history(
    official, tmp_path, monkeypatch
):
    entries, _, requests = official
    approved = official_releases.fetch_component("fleet", entries["fleet"])
    requests.clear()
    monkeypatch.setattr(guided_releases, "reviewed_release", lambda *_: approved)
    monkeypatch.setattr(guided_wizard, "choose", lambda *_: pytest.fail("Unnecessary question"))
    with Draft.open(tmp_path / "registry") as draft:
        for _ in range(2):
            with guided_wizard.recording(draft) as history:
                assert guided_wizard.release("fleet", {"stage": "prod"}) == approved[:2]
                assert not history
    assert not requests


def test_unverified_signed_catalogue_never_silently_switches_to_download(
    official, monkeypatch, capsys
):
    _, _, requests = official

    def broken(*_):
        raise FleetManagerError("Invalid signature")

    monkeypatch.setattr(guided_releases, "reviewed_release", broken)
    monkeypatch.setattr(guided_wizard, "choose", lambda *_: "Save and exit")
    with pytest.raises(EOFError):
        guided_wizard.release("core")
    assert not requests
    assert "could not be verified" in capsys.readouterr().out


def test_failed_automatic_download_returns_to_explicit_package_options(official, monkeypatch):
    entries, assets, requests = official
    assets[entries["fleet"]["url"]] += b"modified"
    choices = iter(["Change release source", "Back"])

    def choose(_, options, default=None):
        selected = next(choices)
        assert selected in options
        return selected

    monkeypatch.setattr(guided_wizard, "choose", choose)
    with pytest.raises(guided_wizard.Back):
        guided_wizard.release("fleet", {"stage": "prod"})
    assert requests == [entries["fleet"]["url"]]
    assert next(choices, None) is None


def test_local_suggestion_still_requires_consent(official, tmp_path, monkeypatch, capsys):
    _, _, requests = official
    official_releases.CATALOG.unlink()
    deploy = tmp_path / "opencdr-deploy"
    deploy.mkdir()
    monkeypatch.chdir(deploy)
    checkout = tmp_path / PRODUCTS["fleet"]
    checkout.mkdir()
    (checkout / ".git").mkdir()
    for filename in ("serverless.yml", "pyproject.toml"):
        (checkout / filename).touch()
    prompts = []

    def answer(label):
        prompts.append(label)
        return ""

    def inspect(part, path):
        assert (part, path) == ("fleet", str(checkout))
        return {"repository": path, "commit": "a" * 40, "dirty": False}

    choices = iter(["Build from a local source repository", "Save and exit"])
    monkeypatch.setattr("builtins.input", answer)
    monkeypatch.setattr(guided_wizard, "choose", lambda *_: next(choices))
    monkeypatch.setattr(local_release, "inspect_repository", inspect)
    monkeypatch.setattr(local_release, "build_local_release", lambda *_: pytest.fail("No consent"))
    with pytest.raises(EOFError):
        guided_wizard.release("fleet", {"stage": "prod"})
    assert len(prompts) == 2
    assert "repository directory" in prompts[0]
    assert "Build this local source?" in prompts[1]
    out = capsys.readouterr().out
    assert str(checkout) in out
    assert "No approved Fleet Manager package" not in out
    assert not requests


def test_maintainer_offline_pair_requires_reviewed_digests_exact_tags_and_all_files(
    official, capsys, tmp_path
):
    entries, assets, requests = official
    argv = []
    for part, entry in entries.items():
        prefix, tag = entry["url"].rsplit("/", 1)[0], entry["url"].split("/")[-2]
        folder = tmp_path / part
        folder.mkdir()
        for name in ("release.json", "runtime.zip", "template.json"):
            (folder / name).write_bytes(assets[f"{prefix}/{name}"])
        argv.extend([f"--{part}", str(folder), tag, entry["manifest_sha256"]])
    official_releases.main(argv)
    generated = json.loads(capsys.readouterr().out)
    assert generated == json.loads(official_releases.CATALOG.read_text())
    for idx, bad in ((2, "v3.1.1"), (3, "a" * 64), (6, "latest"), (7, "b" * 64)):
        wrong = argv.copy()
        wrong[idx] = bad
        with pytest.raises(SystemExit):
            official_releases.main(wrong)
        assert capsys.readouterr().out == ""
    (tmp_path / "fleet" / "runtime.zip").write_bytes(b"tampered")
    with pytest.raises(SystemExit):
        official_releases.main(argv)
    assert capsys.readouterr().out == ""
    assert not requests


@pytest.mark.parametrize("filename", ["release.json", "runtime.zip"])
def test_mismatched_asset_never_enters_cache(official, filename):
    entries, assets, requests = official
    url = entries["core"]["url"]
    assets[url.rsplit("/", 1)[0] + "/" + filename] += b"modified"
    with pytest.raises(FleetManagerError, match="digest mismatch"):
        official_releases.sync_official(["core"])
    assert len(requests) == (1 if filename == "release.json" else 3)
    assert not any((official_releases.home_directory() / "official-releases").iterdir())


def test_no_pins_fail_before_network_and_foreign_origin_is_rejected(official):
    entries, _, requests = official
    entries["core"]["url"] = entries["core"]["url"].replace("github.com", "example.test")
    official_releases.CATALOG.write_text(
        json.dumps({"schema": SCHEMA, "installer_contract": CONTRACT, "releases": entries})
    )
    with pytest.raises(FleetManagerError, match="catalogue is invalid"):
        official_releases.sync_official()
    official_releases.CATALOG.unlink()
    with pytest.raises(FleetManagerError, match="no pinned official"):
        official_releases.sync_official()
    assert not requests


def test_redirect_permits_only_github_release_assets():
    redirect = official_releases._GitHubReleaseRedirect()
    source = Request("https://github.com/opencdr-io/opencdr/releases/download/v3.1.0/release.json")
    official = "https://release-assets.githubusercontent.com/path?temporary=1"
    result = redirect.redirect_request(source, None, 302, "", {}, official)
    assert result.full_url == official
    for url in (
        "http://release-assets.githubusercontent.com/path",
        "https://evil.example/path",
        "https://release-assets.githubusercontent.com.evil.example/path",
        "https://release-assets.githubusercontent.com:8443/path",
    ):
        with pytest.raises(FleetManagerError, match="outside its asset host"):
            redirect.redirect_request(source, None, 302, "", {}, url)
    with pytest.raises(FleetManagerError, match="outside its asset host"):
        redirect.redirect_request(result, None, 302, "", {}, official)

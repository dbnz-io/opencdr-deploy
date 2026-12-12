import io
import json
import zipfile
from urllib.request import Request

import pytest
from test_core_console_observer import template as observer_template  # noqa: F401

from opencdr_deploy import artifacts, cli, guided_releases, guided_wizard, official_releases
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.guided_release_index import CONTRACT, PRODUCTS, SCHEMA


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
    monkeypatch.setattr(guided_wizard, "choose", lambda _, options: options[0])
    directory, digest = guided_wizard.release("core")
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
    source = Request("https://github.com/dbnz-io/opencdr/releases/download/v3.1.0/release.json")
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

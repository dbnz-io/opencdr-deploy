import shutil
import subprocess
from pathlib import Path

import pytest
from test_official_releases import observer_template, official  # noqa: F401

from opencdr_deploy import artifacts, official_releases
from opencdr_deploy import guided_release_index as index
from opencdr_deploy import guided_releases as releases
from opencdr_deploy.fleet_api import FleetManagerError

URL = "https://packages.example.test/approved-releases.json"
ENV = "OCDR_RELEASE_INDEX_URL"


@pytest.fixture
def configured(tmp_path, request, monkeypatch):
    if not shutil.which("ssh-keygen"):
        pytest.skip("OpenSSH required for the independent release signer")
    _, assets, reads = request.getfixturevalue("official")
    root = releases.home_directory()
    root.mkdir(mode=0o700)
    key = tmp_path / "fixture-key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    (root / releases.TRUST).write_text(f"{releases.SIGNER} " + key.with_suffix(".pub").read_text())
    manifest = official_releases.CATALOG
    subprocess.run(
        ["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", releases.NAMESPACE, str(manifest)],
        check=True,
        capture_output=True,
    )
    assets[URL] = manifest.read_bytes()
    assets[URL + ".sig"] = Path(str(manifest) + ".sig").read_bytes()
    monkeypatch.setattr(index, "open_request", official_releases._open_asset)
    monkeypatch.setattr(artifacts, "open_request", official_releases._open_asset)
    monkeypatch.setenv(ENV, URL)
    return root, assets, reads


def test_first_lookup_syncs_pair_then_revalidates_offline(configured, monkeypatch):
    root, _, reads = configured
    pins = official_releases.catalogue()
    fleet = releases.reviewed_release("fleet", index.PRODUCTS["fleet"])
    assert fleet[1:] == (pins["fleet"]["manifest_sha256"], "1.2.3")
    assert reads[:2] == [URL, URL + ".sig"]
    assert len(reads) == 8
    reads.clear()
    monkeypatch.setenv(ENV, "https://other.example.test/approved-releases.json")
    both = releases.reviewed_releases(index.PRODUCTS, root)
    assert both["fleet"] == fleet
    assert both["core"][1:] == (pins["core"]["manifest_sha256"], "3.1.0")
    (Path(fleet[0]) / "runtime.zip").write_bytes(b"changed")
    with pytest.raises(FleetManagerError, match="digest mismatch"):
        releases.reviewed_releases(index.PRODUCTS, root)
    assert not reads


def test_bad_signature_never_downloads_a_component(configured):
    root, assets, reads = configured
    assets[URL] += b" "
    with pytest.raises(FleetManagerError, match="could not be verified"):
        releases.reviewed_release("core", "opencdr", root)
    assert reads == [URL, URL + ".sig"]
    assert not (root / "release-sets" / index.POINTER).exists()


def test_changed_pointer_does_not_return_a_different_pair(configured, monkeypatch):
    root, _, _ = configured
    sync = index.sync

    def swapped(*args):
        receipt = sync(*args)
        return {**receipt, "release_set_sha256": "0" * 64}

    monkeypatch.setattr(index, "sync", swapped)
    with pytest.raises(FleetManagerError, match="changed during setup"):
        releases.reviewed_releases(index.PRODUCTS, root)


@pytest.mark.parametrize(
    "url",
    [
        "http://packages.example.test/approved-releases.json",
        "https://packages.example.test/other.json",
        "https://@packages.example.test/approved-releases.json",
        "https://packages.example.test:bad/approved-releases.json",
        URL + "?token=test",
        URL + "#fragment",
        URL + "\n",
    ],
)
def test_invalid_configuration_never_connects(tmp_path, monkeypatch, url):
    (tmp_path / releases.TRUST).write_text("fixture")
    monkeypatch.setattr(index, "open_request", lambda *_a, **_k: pytest.fail("network"))
    monkeypatch.setenv(ENV, url)
    with pytest.raises(FleetManagerError):
        releases.reviewed_releases(index.PRODUCTS, tmp_path)


def test_missing_signer_and_unknown_product_stop_before_download(tmp_path, monkeypatch):
    monkeypatch.setattr(index, "open_request", lambda *_a, **_k: pytest.fail("network"))
    monkeypatch.setenv(ENV, URL)
    with pytest.raises(FleetManagerError, match="release-allowed-signers"):
        releases.reviewed_releases(index.PRODUCTS, tmp_path)
    with pytest.raises(FleetManagerError, match="supported component"):
        releases.reviewed_release("core", "opencdr-fleet-manager", tmp_path)


def test_local_selection_even_if_partial_is_never_replaced(tmp_path, monkeypatch):
    monkeypatch.setattr(index, "sync", lambda *_: pytest.fail("unexpected sync"))
    monkeypatch.delenv(ENV, raising=False)
    assert releases.reviewed_releases(index.PRODUCTS, tmp_path) == {}
    monkeypatch.setenv(ENV, URL)
    assert releases.reviewed_releases({}, tmp_path) == {}
    (tmp_path / releases.CATALOG).write_text("invalid")
    with pytest.raises(FleetManagerError, match="could not be verified"):
        releases.reviewed_releases(index.PRODUCTS, tmp_path)
    for catalog in ({}, {"fleet": {}}):
        monkeypatch.setattr(releases, "verified_catalog", lambda _, value=catalog: value)
        assert releases.reviewed_release("core", "opencdr", tmp_path) is None

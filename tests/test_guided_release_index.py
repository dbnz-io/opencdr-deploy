import io
import json
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

from opencdr_deploy import artifacts, guided_releases
from opencdr_deploy import guided_release_index as index
from opencdr_deploy.fleet_api import FleetManagerError


@pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="OpenSSH release signer")
def test_sync_verifies_signed_index_and_exact_artifact_before_activation(tmp_path, monkeypatch):
    release_origin = "https://releases.example.test/"
    root = tmp_path / "config"
    root.mkdir()
    key = tmp_path / "test-key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    trust = root / guided_releases.TRUST
    trust.write_text(f"{guided_releases.SIGNER} " + key.with_suffix(".pub").read_text())
    assets = {}
    signed = {"schema": index.SCHEMA, "installer_contract": index.CONTRACT, "releases": {}}
    for part, product in index.PRODUCTS.items():
        prefix = release_origin + part + "/"
        files = {
            "template.json": json.dumps(
                {
                    "Resources": {},
                    "Parameters": dict.fromkeys(
                        [
                            "Stage",
                            "ArtifactBucket",
                            "ArtifactKey",
                            "LegacyApiEnabled",
                            "ManagementPrincipalArns",
                            "PreserveRoleNames",
                        ],
                        {},
                    ),
                }
            ).encode(),
        }
        runtime = io.BytesIO()
        with zipfile.ZipFile(runtime, "w") as archive:
            archive.writestr("index.py", "pass\n")
        files["runtime.zip"] = runtime.getvalue()
        files["release.json"] = json.dumps(
            {
                "schema": "opencdr.deployment/1",
                "product": product,
                "version": "1.2.3",
                "management_contract_major": 2 if part == "core" else 1,
                "files": {name: artifacts.sha256(content) for name, content in files.items()},
            }
        ).encode()
        signed["releases"][part] = {
            "url": prefix + "release.json",
            "manifest_sha256": artifacts.sha256(files["release.json"]),
        }
        assets.update({prefix + name: content for name, content in files.items()})
    catalog = tmp_path / guided_releases.CATALOG
    catalog.write_text(json.dumps(signed))
    subprocess.run(
        [
            "ssh-keygen",
            "-Y",
            "sign",
            "-f",
            str(key),
            "-n",
            guided_releases.NAMESPACE,
            str(catalog),
        ],
        check=True,
        capture_output=True,
    )
    url = release_origin + catalog.name
    assets[url] = catalog.read_bytes()
    assets[url + ".sig"] = Path(str(catalog) + ".sig").read_bytes()
    reads = []

    def open_fixture(request, **_):
        reads.append(request.full_url)
        response = io.BytesIO(assets[request.full_url])
        response.code = 200
        return response

    monkeypatch.setattr(index, "open_request", open_fixture)
    monkeypatch.setattr(artifacts, "open_request", open_fixture)
    original = assets[url]
    assets[url] += b" "
    with pytest.raises(FleetManagerError, match="could not be verified"):
        index.sync(url, root)
    assert reads == [url, url + ".sig"]
    assert not (root / "release-sets" / index.POINTER).exists()

    assets[url] = original
    signature = assets[url + ".sig"]
    core_runtime = release_origin + "core/runtime.zip"
    runtime = assets[core_runtime]
    assets[core_runtime] = b"tampered"
    with pytest.raises(FleetManagerError, match="digest mismatch"):
        index.sync(url, root)
    assert not (root / "release-sets" / index.POINTER).exists()

    assets[core_runtime] = runtime
    receipt = index.sync(url, root)
    assert receipt["versions"] == {"core": "1.2.3", "fleet": "1.2.3"}
    assert guided_releases.reviewed_release("core", "opencdr", root)[1:] == (
        signed["releases"]["core"]["manifest_sha256"],
        "1.2.3",
    )
    assets[url + ".sig"] = signature.replace(b"SSH SIGNATURE", b"INVALID")
    with pytest.raises(FleetManagerError, match="could not be verified"):
        index.sync(url, root)
    assert guided_releases.reviewed_release("fleet", "opencdr-fleet-manager", root)[2] == "1.2.3"

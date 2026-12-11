import json
import shlex
import shutil
import subprocess
import zipfile
from unittest.mock import Mock

import pytest

from opencdr_deploy import guided_releases
from opencdr_deploy.artifacts import sha256
from opencdr_deploy.fleet_api import FleetManagerError


@pytest.mark.skipif(
    not shutil.which("ssh-keygen"), reason="OpenSSH signs the local release catalogue"
)
def test_independent_signer_pins_exact_release_files(tmp_path):
    key = tmp_path / "fixture-signing-key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    public_key = (tmp_path / "fixture-signing-key.pub").read_text().split()
    trust = tmp_path / guided_releases.TRUST
    trust.write_text(f"{guided_releases.SIGNER} {public_key[0]} {public_key[1]}\n")
    trust.chmod(0o600)
    release = tmp_path / "core"
    release.mkdir()
    (release / "template.json").write_text(
        json.dumps(
            {
                "Resources": {},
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
            }
        )
    )
    with zipfile.ZipFile(release / "runtime.zip", "w") as archive:
        archive.writestr("example.py", "pass")
    manifest = release / "release.json"
    manifest.write_text(
        json.dumps(
            {
                "schema": "opencdr.deployment/1",
                "product": "opencdr",
                "version": "1.4.0",
                "management_contract_major": 2,
                "files": {
                    name: sha256((release / name).read_bytes())
                    for name in ("template.json", "runtime.zip")
                },
            }
        )
    )
    pin = sha256(manifest.read_bytes())
    catalogue = tmp_path / guided_releases.CATALOG
    catalogue.write_text(
        json.dumps(
            {
                "schema": guided_releases.SCHEMA,
                "releases": {"core": {"directory": "core", "manifest_sha256": pin}},
            }
        )
    )
    subprocess.run(
        [
            "ssh-keygen",
            "-Y",
            "sign",
            "-f",
            str(key),
            "-n",
            guided_releases.NAMESPACE,
            str(catalogue),
        ],
        check=True,
        capture_output=True,
    )

    assert guided_releases.reviewed_release("core", "opencdr", tmp_path) == (
        str(release.resolve()),
        pin,
        "1.4.0",
    )
    assert guided_releases.reviewed_release("fleet", "opencdr-fleet-manager", tmp_path) is None
    trust.chmod(0o622)
    with pytest.raises(FleetManagerError, match="independently configured"):
        guided_releases.reviewed_release("core", "opencdr", tmp_path)
    trust.chmod(0o600)
    (release / "runtime.zip").write_bytes(b"changed")
    with pytest.raises(FleetManagerError, match="entry could not be verified"):
        guided_releases.reviewed_release("core", "opencdr", tmp_path)
    catalogue.write_text(catalogue.read_text() + "\n")
    with pytest.raises(FleetManagerError, match="independently configured"):
        guided_releases.reviewed_release("core", "opencdr", tmp_path)


def test_bucket_instructions_use_existing_reviewed_commands():
    first, second = guided_releases.artifact_bucket_instructions(
        "fixture", "111111111111", "us-east-1"
    )
    for command in (first, second):
        assert shlex.split(command)[-6:] == [
            "--profile",
            "fixture",
            "--account-id",
            "111111111111",
            "--region",
            "us-east-1",
        ]
    assert shlex.split(first)[:3] == ["opencdr-deploy", "release", "bootstrap"]
    assert shlex.split(second)[:4] == [
        "opencdr-deploy",
        "release",
        "execute",
        "REVIEWED_BOOTSTRAP_CHANGE_SET_ARN",
    ]


def test_default_artifact_bucket_requires_expected_owner_and_explicit_region():
    session = Mock()
    s3 = session.client.return_value
    bucket = "opencdr-artifacts-111111111111-us-east-1"
    s3.head_bucket.return_value = {"BucketRegion": "us-east-1"}
    assert (
        guided_releases.verified_default_artifact_bucket(session, "111111111111", "us-east-1")
        == bucket
    )
    s3.head_bucket.assert_called_once_with(Bucket=bucket, ExpectedBucketOwner="111111111111")
    s3.head_bucket.return_value = {
        "ResponseMetadata": {
            "HTTPHeaders": {"x-amz-bucket-region": "us-west-1"},
        }
    }
    assert (
        guided_releases.verified_default_artifact_bucket(session, "111111111111", "us-east-1")
        is None
    )

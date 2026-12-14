import json
import zipfile

import pytest

from opencdr_deploy import component_source, local_release
from opencdr_deploy.artifacts import load_release
from opencdr_deploy.fleet_api import FleetManagerError

FLEET_TAG = "v0.2.0"
FLEET_COMMIT = "371999f5217bebcc656f596ac614da845b289608"
CORE_COMMIT = "d5731178379c4bf2ba6054951a3a48449a4ce9c6"
SNAPSHOT = "e6d639f733145141612972f784af4ac0036ce687258a71eb4aa3280c5125caf5"
TARGET = {
    "profile": "fixture",
    "region": "us-east-2",
    "account_id": "123456789012",
    "stage": "test",
}


@pytest.fixture
def package(monkeypatch):
    requests, builds = [], []
    source = {
        "dirty": False,
        "commit": FLEET_COMMIT,
        "snapshot_sha256": SNAPSHOT,
        "project_version": "0.2.0",
    }
    remote = {"commit": FLEET_COMMIT}

    def git(root, *args):
        requests.append((root, args))
        return remote["commit"].encode() if args[:1] == ("rev-parse",) else b""

    def build(part, root, **kwargs):
        builds.append((part, root, kwargs))
        return "verified-directory", "a" * 64, "0.2.0"

    monkeypatch.setattr(component_source, "_git", git)
    monkeypatch.setattr(local_release, "inspect_repository", lambda *_: source)
    monkeypatch.setattr(local_release, "build_local_release", build)
    return requests, builds, source, remote


def test_catalogue_displays_reviewed_compatibility_and_preserves_pins():
    fleet = component_source.tagged_releases("fleet")
    assert list(fleet) == ["v0.2.0", "v0.1.1", "v0.1.0"]
    assert fleet[FLEET_TAG]["commit"] == FLEET_COMMIT
    assert not fleet[FLEET_TAG]["blocked"] and "Control Plane" in fleet[FLEET_TAG]["warning"]
    assert "role outputs" in fleet["v0.1.0"]["blocked"]
    fleet[FLEET_TAG]["commit"] = "different"
    assert component_source.tagged_releases("fleet")[FLEET_TAG]["commit"] == FLEET_COMMIT
    core = component_source.tagged_releases("core")
    assert list(core)[:2] == ["v1.3.0", "v1.2.2"]
    assert all(row["blocked"] for row in core.values())


def test_stable_build_fetches_only_exact_ref_and_passes_stable_version(package):
    requests, builds, _, _ = package
    assert component_source.build_tag("fleet", TARGET, FLEET_TAG, FLEET_COMMIT) == (
        "verified-directory",
        "a" * 64,
        "0.2.0",
    )
    root = requests[0][0]
    assert requests[1:] == [
        (
            root,
            (
                "fetch",
                "--depth=1",
                "--no-tags",
                "--no-recurse-submodules",
                "https://github.com/dbnz-io/opencdr-fleet-manager.git",
                "refs/tags/v0.2.0",
            ),
        ),
        (root, ("rev-parse", "--verify", "FETCH_HEAD^{commit}")),
        (root, ("checkout", "--quiet", "--detach", FLEET_COMMIT, "--")),
    ]
    assert builds == [
        (
            "fleet",
            root,
            {**TARGET, "expected_snapshot_sha256": SNAPSHOT, "release_version": "0.2.0"},
        )
    ]
    assert not root.exists()


@pytest.mark.parametrize(
    ("part", "tag", "commit"),
    [
        ("core", "v1.3.0", CORE_COMMIT),
        ("fleet", "v0.1.0", "c00ada54d69b137e84a83a73810729aee92ea221"),
        ("fleet", "v99.0.0", FLEET_COMMIT),
        ("fleet", "refs/heads/main", FLEET_COMMIT),
        ("fleet", FLEET_TAG, "0" * 40),
        ("unrelated", FLEET_TAG, FLEET_COMMIT),
    ],
)
def test_unsupported_or_unapproved_choice_never_fetches_or_builds(package, part, tag, commit):
    requests, builds, _, _ = package
    with pytest.raises(FleetManagerError):
        component_source.build_tag(part, TARGET, tag, commit)
    assert not requests and not builds


def test_moved_tag_does_not_checkout_or_fall_back_to_commit(package):
    requests, builds, _, remote = package
    remote["commit"] = "0" * 40
    with pytest.raises(FleetManagerError, match="commit does not match"):
        component_source.build_tag("fleet", TARGET, FLEET_TAG, FLEET_COMMIT)
    assert [args[0] for _, args in requests] == ["init", "fetch", "rev-parse"]
    assert not builds


@pytest.mark.parametrize(
    ("key", "value"),
    [("dirty", True), ("snapshot_sha256", "0" * 64), ("project_version", "0.2.1")],
)
def test_source_identity_is_checked_before_any_packaging(package, key, value):
    _, builds, source, _ = package
    source[key] = value
    with pytest.raises(FleetManagerError):
        component_source.build_tag("fleet", TARGET, FLEET_TAG, FLEET_COMMIT)
    assert not builds


def test_portable_manifest_preserves_stable_source_version(tmp_path, monkeypatch):
    source = {
        "snapshot_sha256": SNAPSHOT,
        "dirty": False,
        "project_version": "0.2.0",
        "version": f"0.2.0-local.{SNAPSHOT}",
        "product": "opencdr-fleet-manager",
    }
    monkeypatch.setattr(local_release, "_snapshot", lambda *_: source)
    monkeypatch.setattr(local_release, "_verify_account", lambda *_: None)

    def compile_template(part, root, *, version, **scope):
        assert part == "fleet" and scope == TARGET and version == "0.2.0"
        template, runtime = root / "template.json", root / "runtime.zip"
        template.write_text(
            json.dumps(
                {
                    "Resources": {
                        "Runtime": {
                            "Type": "AWS::Lambda::Function",
                            "Properties": {"Code": {"S3Bucket": "build", "S3Key": "source.zip"}},
                        }
                    },
                    "Outputs": {
                        role: {"Value": "fixture-role"} for role in local_release.FLEET_READ_ROLES
                    },
                }
            )
        )
        with zipfile.ZipFile(runtime, "w") as archive:
            archive.writestr("runtime.py", "fixture = True\n")
        return template, runtime

    monkeypatch.setattr(local_release, "_package", compile_template)
    path, pin, version = local_release.build_local_release(
        "fleet",
        tmp_path,
        **TARGET,
        cache_root=tmp_path / "cache",
        expected_snapshot_sha256=SNAPSHOT,
        release_version="0.2.0",
    )
    assert load_release(path, pin)[0]["version"] == version == "0.2.0"
    source["dirty"] = True
    monkeypatch.setattr(local_release, "_verify_account", lambda *_: pytest.fail("AWS called"))
    with pytest.raises(FleetManagerError, match="exact clean release"):
        local_release.build_local_release(
            "fleet",
            tmp_path,
            **TARGET,
            cache_root=tmp_path / "cache",
            expected_snapshot_sha256=SNAPSHOT,
            release_version="0.2.0",
        )

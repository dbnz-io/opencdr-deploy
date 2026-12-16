import json
import zipfile

import pytest
from test_core_console_observer import template as template

from opencdr_deploy import component_source, local_release
from opencdr_deploy.artifacts import load_release
from opencdr_deploy.fleet_api import FleetManagerError

FLEET_TAG = "v0.2.0"
FLEET_COMMIT = "371999f5217bebcc656f596ac614da845b289608"
CORE_TAG = "v1.3.1"
CORE_COMMIT = "82e8db7676f92862a8d938c66e21939a2eb9f879"
CORE_SNAPSHOT = "931801f59ac6bcb4fb94096d312efd7ed2e0fd6be7208017cc6080ab9aa825bc"
LEGACY_CORE_COMMIT = "d5731178379c4bf2ba6054951a3a48449a4ce9c6"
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
        return "verified-directory", "a" * 64, kwargs["release_version"]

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
    assert list(core)[:3] == [CORE_TAG, "v1.3.0", "v1.2.2"]
    assert core[CORE_TAG] == {
        "commit": CORE_COMMIT,
        "blocked": "",
        "warning": (
            "Standalone notification setup requires a newer Core. "
            "Centralized alerts use Fleet Manager."
        ),
    }
    assert "centralized alerts" in fleet[FLEET_TAG]["warning"]
    assert all(row["blocked"] for tag, row in core.items() if tag != CORE_TAG)


@pytest.mark.parametrize(
    ("part", "project", "tag", "commit", "snapshot"),
    [
        ("core", "opencdr", CORE_TAG, CORE_COMMIT, CORE_SNAPSHOT),
        ("fleet", "opencdr-fleet-manager", FLEET_TAG, FLEET_COMMIT, SNAPSHOT),
    ],
)
def test_stable_build_fetches_only_exact_ref_and_passes_stable_version(
    package, part, project, tag, commit, snapshot
):
    requests, builds, source, remote = package
    remote["commit"] = commit
    source.update(commit=commit, snapshot_sha256=snapshot, project_version=tag[1:])
    assert component_source.build_tag(part, TARGET, tag, commit) == (
        "verified-directory",
        "a" * 64,
        tag[1:],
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
                f"https://github.com/opencdr-io/{project}.git",
                f"refs/tags/{tag}",
            ),
        ),
        (root, ("rev-parse", "--verify", "FETCH_HEAD^{commit}")),
        (root, ("checkout", "--quiet", "--detach", commit, "--")),
    ]
    assert builds == [
        (
            part,
            root,
            {**TARGET, "expected_snapshot_sha256": snapshot, "release_version": tag[1:]},
        )
    ]
    assert not root.exists()


@pytest.mark.parametrize(
    ("part", "tag", "commit"),
    [
        ("core", "v1.3.0", LEGACY_CORE_COMMIT),
        ("core", CORE_TAG, LEGACY_CORE_COMMIT),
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


@pytest.mark.parametrize(
    ("issue", "error"),
    [
        ("missing-catalog", "detection package file"),
        ("changed-handler", "detection package file"),
        ("no-observer", "native IAM observer"),
        ("no-activation", "detection activation"),
        ("no-guard", "guard bound"),
        ("complete", None),
    ],
)
def test_stable_core_checks_exported_runtime_before_caching(
    tmp_path, monkeypatch, template, issue, error
):
    from opencdr_deploy.detection_packages import ASSET

    handler = "src/handlers/detection_packages.py"
    reviewed = {ASSET: b'{"profiles":[]}', handler: b"# reviewed handler"}
    cache = tmp_path / "cache"

    def snapshot(part, repository, destination):
        for name, data in reviewed.items():
            path = destination / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        return dict(
            snapshot_sha256=CORE_SNAPSHOT, dirty=False, project_version="1.3.1", product="opencdr"
        )

    def package(part, root, *, version, **scope):
        assert part == "core" and scope == TARGET and version == "1.3.1"
        resources = template["Resources"]
        props = resources["ManagementObserverLambdaFunction"]["Properties"]
        props["Code"] = {"S3Bucket": "build", "S3Key": "source.zip"}
        if issue != "no-guard":
            props["Environment"]["Variables"]["DETECTION_ACTIVATION_REQUIRED"] = "true"
        if issue != "no-activation":
            resources["DetectionFeedTable"] = {"Type": "AWS::DynamoDB::Table"}
        if issue == "no-observer":
            del resources["ApiGatewayMethodManagementObserverProxyVarGet"]
        compiled, runtime = root / "template.json", root / "runtime.zip"
        compiled.write_text(json.dumps(template))
        if issue == "changed-handler":
            (root / handler).write_bytes(b"# modified handler")
        with zipfile.ZipFile(runtime, "w") as archive:
            for name in reviewed:
                if name == ASSET and issue == "missing-catalog":
                    continue
                archive.write(root / name, name)
        return compiled, runtime

    monkeypatch.setattr(local_release, "_snapshot", snapshot)
    monkeypatch.setattr(local_release, "_verify_account", lambda *_: None)
    monkeypatch.setattr(local_release, "_package", package)

    def build():
        return local_release.build_local_release(
            "core",
            tmp_path,
            **TARGET,
            cache_root=cache,
            expected_snapshot_sha256=CORE_SNAPSHOT,
            release_version="1.3.1",
        )

    if error:
        with pytest.raises(FleetManagerError, match=error):
            build()
        assert not list(cache.iterdir())
    else:
        path, pin, version = build()
        assert load_release(path, pin)[0]["version"] == version == "1.3.1"

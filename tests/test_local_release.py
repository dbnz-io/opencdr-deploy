import json
import stat
import subprocess
import zipfile
from pathlib import Path

import pytest

from opencdr_deploy import local_release
from opencdr_deploy.artifacts import load_release
from opencdr_deploy.fleet_api import FleetManagerError

SCOPE = {
    "profile": "sandbox",
    "account_id": "123456789012",
    "region": "us-east-2",
    "stage": "test",
}


def git(root, *args):
    return subprocess.check_output(
        [
            "git",
            "-C",
            str(root),
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
            *args,
        ],
        stderr=subprocess.DEVNULL,
    )


@pytest.fixture
def checkout(tmp_path):
    def make(part):
        root = tmp_path / part
        root.mkdir()
        git(root, "init", "-q")
        paths = {
            "package.json": "{}",
            "package-lock.json": "{}",
            "pyproject.toml": '[project]\nversion = "1.2.3"\n',
            "serverless.yml": f"service: {local_release.PRODUCTS[part]}\n",
            ".gitignore": ".env\nnode_modules/\nsrc/generated.py\n",
            "scripts/verify_package.py": "",
            "src/service.py": "committed = True\n",
        }
        if part == "core":
            paths["requirements.txt"] = ""
        else:
            paths.update({"requirements.lock": "", "scripts/package.py": ""})
        for name, data in paths.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(data)
        git(root, "add", ".")
        git(root, "commit", "-qm", "Initial sources")
        return root

    return make


def test_inspect_identifies_reviewed_edits_and_safe_new_source(checkout):
    repo = checkout("fleet")
    pristine = local_release.inspect_repository("fleet", repo)
    assert not pristine["dirty"]
    (repo / "src/service.py").write_text("working_tree = True\n")
    (repo / "src/addition.py").write_text("import textwrap\n")
    (repo / "src/generated.py").write_text("should not leak")
    (repo / ".env").write_text("should not leak")
    (repo / "src/tls.pem").write_text("should not leak")
    (repo / "notes.txt").write_text("should not leak")
    revised = local_release.inspect_repository("fleet", repo)
    assert revised["dirty"]
    assert revised["commit"] == pristine["commit"]
    assert revised["repository"] == str(repo.resolve())
    assert revised["untracked_source"] == ["src/addition.py"]
    assert revised["snapshot_sha256"] != pristine["snapshot_sha256"]
    assert revised["version"] == f"1.2.3-local.{revised['snapshot_sha256']}"
    (repo / "src/generated.py").write_text("different ignored bytes")
    (repo / "notes.txt").write_text("different unreviewed bytes")
    assert local_release.inspect_repository("fleet", repo) == revised


def test_changed_snapshot_and_external_links_stop_before_build(checkout, tmp_path, monkeypatch):
    repo = checkout("fleet")
    review = local_release.inspect_repository("fleet", repo)
    monkeypatch.setattr(local_release, "_verify_account", lambda *_: pytest.fail("called AWS"))
    (repo / "src/service.py").write_text("modified before build")
    cache = tmp_path / "cache"
    with pytest.raises(FleetManagerError, match="changed after review"):
        local_release.build_local_release(
            "fleet",
            repo,
            **SCOPE,
            cache_root=cache,
            expected_snapshot_sha256=review["snapshot_sha256"],
        )
    assert list(cache.iterdir()) == []
    (repo / "src/link.py").symlink_to(tmp_path / "outside.py")
    with pytest.raises(FleetManagerError, match="Could not read the repository"):
        local_release.inspect_repository("fleet", repo)


@pytest.mark.parametrize(
    ("part", "stage"), [("core", "test"), ("core", "hardened"), ("fleet", "test")]
)
def test_local_sources_are_packaged_and_verified_as_portable_release(
    checkout,
    tmp_path,
    monkeypatch,
    part,
    stage,
):
    repo = checkout(part)
    build_stage = "ocdr-build" if stage == "hardened" else stage
    security_condition = "HardenedProfile" if part == "core" else "Hardened"
    expected_profile = "hardened" if part == "core" else "standard"
    cache = tmp_path / "cache"
    (repo / "src/service.py").write_text("working_tree = True\n")
    (repo / "src/addition.py").write_text("import textwrap\n")
    (repo / "src/generated.py").write_text("should not leak")
    (repo / ".env").write_text("should not leak")
    (repo / "src/tls.pem").write_text("should not leak")
    (repo / "notes.txt").write_text("should not leak")
    review = local_release.inspect_repository(part, repo)
    product = review["product"]
    invocations = []
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "unused-placeholder-access-key")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "unused-placeholder-secret-key")
    monkeypatch.setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "/tmp/unused-web-identity")
    monkeypatch.setenv("OPENCDR_IR_ROLE_ARN", "unused-out-of-scope-role")
    monkeypatch.setattr(local_release.shutil, "which", lambda name: f"/tools/{name}")

    def verify(profile, account_id, region):
        assert (profile, account_id, region) == (
            SCOPE["profile"],
            SCOPE["account_id"],
            SCOPE["region"],
        )
        invocations.append("verify")

    def run(command, source, env, _label):
        assert source != repo
        assert source.is_relative_to(cache)
        assert (source / "src/service.py").read_text() == "working_tree = True\n"
        assert (source / "src/addition.py").exists()
        assert all(
            not (source / name).exists()
            for name in (
                ".git",
                "src/generated.py",
                ".env",
                "notes.txt",
                "src/tls.pem",
            )
        )
        assert "deploy" not in command
        assert "AWS_ACCESS_KEY_ID" not in env
        assert "AWS_SECRET_ACCESS_KEY" not in env
        assert "AWS_WEB_IDENTITY_TOKEN_FILE" not in env
        assert "OPENCDR_IR_ROLE_ARN" not in env
        invocations.append(command[1])
        if command[1] == "package":
            assert env["AWS_PROFILE"] == SCOPE["profile"]
            assert env["SECURITY_ACCOUNT_ID"] == SCOPE["account_id"]
            assert env["AWS_REGION"] == SCOPE["region"]
            assert env["ENABLE_LEGACY_DEPLOYMENT_BUCKET"] == "true"
            assert f"--param=securityProfile={expected_profile}" in command
            assert command[command.index("--stage") + 1] == build_stage
            assert command[command.index("--aws-profile") + 1] == SCOPE["profile"]
            compiled = source / ".serverless"
            compiled.mkdir()
            template = {
                "Conditions": {security_condition: {"Fn::Equals": [expected_profile, "hardened"]}},
                "Outputs": {
                    "ServerlessDeploymentBucketName": {
                        "Value": {"Ref": "ServerlessDeploymentBucket"}
                    }
                },
                "Resources": {
                    "ServerlessDeploymentBucket": {"Type": "AWS::S3::Bucket"},
                    "ServerlessDeploymentBucketPolicy": {
                        "Type": "AWS::S3::BucketPolicy",
                        "Properties": {"Bucket": {"Ref": "ServerlessDeploymentBucket"}},
                    },
                    "TestLambda": {
                        "Type": "AWS::Lambda::Function",
                        "Properties": {
                            "Code": {
                                "S3Bucket": {"Ref": "ServerlessDeploymentBucket"},
                                "S3Key": "local.zip",
                            },
                            "FunctionName": f"{product}-{build_stage}-test-function",
                        },
                    },
                },
            }
            (compiled / "cloudformation-template-update-stack.json").write_text(
                json.dumps(template)
            )
            runtime = (
                compiled / "opencdr.zip" if part == "core" else (source / "build/fleet-manager.zip")
            )
            runtime.parent.mkdir(exist_ok=True)
            with zipfile.ZipFile(runtime, "w") as zipped:
                zipped.writestr("test_runtime.py", "def handler(event, context): pass")
        else:
            assert "AWS_PROFILE" not in env

    monkeypatch.setattr(local_release, "_verify_account", verify)
    monkeypatch.setattr(local_release, "_run", run)
    result, pin, version = local_release.build_local_release(
        part,
        repo,
        **{**SCOPE, "stage": stage},
        cache_root=cache,
        expected_snapshot_sha256=review["snapshot_sha256"],
    )
    assert invocations == (
        ["verify", "ci", "package", "scripts/verify_package.py"]
        if part == "core"
        else ["verify", "ci", "scripts/verify_package.py", "package"]
    )
    manifest, template = load_release(result, pin)
    assert manifest["product"] == product and manifest["version"] == review["version"] == version
    assert Path(result) == cache / pin
    assert stat.S_IMODE(Path(result).stat().st_mode) == 0o700
    assert template["Resources"]["TestLambda"]["Properties"]["Code"] == {
        "S3Bucket": {"Ref": "ArtifactBucket"},
        "S3Key": {"Ref": "ArtifactKey"},
    }
    assert set(template["Resources"]) == {"TestLambda"}
    assert template["Conditions"][security_condition] == {
        "Fn::Equals": [expected_profile, "hardened"]
    }
    assert template["Resources"]["TestLambda"]["Properties"]["FunctionName"] == {
        "Fn::Sub": f"{product}-${{Stage}}-test-function"
    }
    assert "ServerlessDeploymentBucketName" not in template["Outputs"]
    assert not (repo / ".serverless").exists()
    assert not (repo / "build").exists()
    assert list(cache.iterdir()) == [Path(result)]


def test_shared_packaging_bucket_cannot_become_a_service_dependency(tmp_path):
    template = tmp_path / "template.json"
    template.write_text(
        json.dumps(
            {
                "Resources": {
                    "ServerlessDeploymentBucket": {"Type": "AWS::S3::Bucket"},
                    "TestLambda": {
                        "Type": "AWS::Lambda::Function",
                        "Properties": {
                            "Code": {
                                "S3Bucket": {"Ref": "ServerlessDeploymentBucket"},
                                "S3Key": "local.zip",
                            },
                            "Environment": {"Bucket": {"Ref": "ServerlessDeploymentBucket"}},
                        },
                    },
                },
            }
        )
    )
    with pytest.raises(FleetManagerError, match="outside Lambda code"):
        local_release._remove_packaging_bucket(template)
    assert "ServerlessDeploymentBucket" in json.loads(template.read_text())["Resources"]

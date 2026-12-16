"""Synthetic releases exercise review, isolated signing and append-only publication offline."""

import base64
import hashlib
import importlib.util
import json
import os
import subprocess
import tempfile
import tomllib
from pathlib import Path
from unittest.mock import Mock

import pytest
import yaml
from test_catalogue_publish import component, pair  # noqa: F401
from test_core_console_observer import template as observer_template  # noqa: F401

from opencdr_deploy import catalogue_client, official_releases, signed_catalogue

REPO = Path(__file__).resolve().parents[1]
WORKFLOW = (REPO / ".github/workflows/release-catalogue.yml").read_text()
JOBS = yaml.safe_load(WORKFLOW)["jobs"]
SPEC = importlib.util.spec_from_file_location(
    "catalogue_ci", REPO / "scripts/release_catalogue_workflow.py"
)
ci = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ci)

MONDAY = 1_735_516_800  # 2024-12-30
SHA = "a" * 64


@pytest.fixture(autouse=True)
def catalogue_repo(monkeypatch):
    monkeypatch.setenv("GITHUB_REPOSITORY", ci.REPO)
    monkeypatch.setenv("GITHUB_REPOSITORY_ID", ci.REPO_ID)
    monkeypatch.setenv("GITHUB_REPOSITORY_OWNER_ID", ci.OWNER_ID)


def test_catalogue_rejects_wrong_owner_id(monkeypatch):
    assert ci.OWNER_ID == "366256653"
    monkeypatch.setenv("GITHUB_REPOSITORY_OWNER_ID", "261654217")
    with pytest.raises(SystemExit, match="original ocdr"):
        ci.repository()


@pytest.mark.parametrize(
    "slug,rid",
    [
        (ci.REPO, "1"),
        (ci.LEGACY_REPO, "1"),
        ("other/ocdr", ci.REPO_ID),
        ("dbnz-io/ocdr", ci.REPO_ID),
        ("dbnz-io/opencdr-deploy", ci.REPO_ID),
        ("opencdr-io/ocdr-fork", ci.REPO_ID),
    ],
)
def test_catalogue_rejects_unexpected_repository_before_access(monkeypatch, slug, rid):
    monkeypatch.setenv("GITHUB_REPOSITORY", slug)
    monkeypatch.setenv("GITHUB_REPOSITORY_ID", rid)
    monkeypatch.setattr(ci, "gh", lambda *a: pytest.fail("unexpected GitHub call"))
    with pytest.raises(SystemExit, match="original ocdr"):
        ci.head()


def test_only_reviewed_main_can_sign_or_publish():
    assert "refs/heads/main" in JOBS["review"]["if"]
    assert "vars.OCDR_CATALOGUE_AUTOMATION == 'true'" in JOBS["review"]["if"]
    assert JOBS["sign"]["environment"] == "release-catalogue"
    assert JOBS["sign"]["needs"] == "review"
    assert JOBS["publish"]["needs"] == ["review", "sign"]
    assert JOBS["publish"]["permissions"] == {"contents": "write"}
    assert "contents: write" not in WORKFLOW.split("  publish:")[0]
    assert "pip install" not in str(JOBS["sign"])
    assert WORKFLOW.count("secrets.") == 1
    assert "secrets.OCDR_CATALOGUE_SIGNING_KEY" in str(JOBS["sign"]["steps"][-1])
    assert " -I -S " in str(JOBS["sign"])


def release(tag, digest=SHA, **kw):
    fields = dict(
        tag_name=tag,
        prerelease=False,
        draft=False,
        assets=[
            dict(name=name, state="uploaded", digest="sha256:" + digest, size=100, id=31)
            for name in ci.FILES
        ],
    )
    return {**fields, **kw}


def test_stable_complete_discovery_and_reuse(monkeypatch):
    rows = [
        release("v1.9.0"),
        release("v1.10.0"),
        release("v2.0.0", prerelease=True),
        release("v3.0.0", draft=True),
        release("v4.0.0-beta"),
        release("v5.0.0", assets=[]),
    ]
    previous = {
        "releases": {
            p: [dict(url="repo/v1.9.0/release.json", manifest_sha256=SHA)] for p in ci.PRODUCTS
        }
    }
    monkeypatch.setattr(ci, "pages", lambda path: rows if "fleet" in path else [rows[0]])
    assert ci.select({}, previous, MONDAY, True) == ({"fleet": ("v1.10.0", SHA)}, False)
    previous["releases"]["core"][0]["manifest_sha256"] = "1" * 64
    with pytest.raises(SystemExit, match="manifest changed"):
        ci.select({}, previous, MONDAY, True)


def test_no_automatic_bootstrap_or_unreviewed_pair(monkeypatch):
    monkeypatch.setattr(ci, "latest", lambda _: None)
    for options in [
        {},
        {"mode": "update", "core_tag": "v1.0.0"},
        {"mode": "bootstrap", "fleet_tag": "v1.0.0", "fleet_sha256": SHA},
    ]:
        with pytest.raises(SystemExit):
            ci.select(options, None, MONDAY, not options)
    with pytest.raises(SystemExit):
        ci.select(dict(mode="update", core_tag="v1.0.0/unsafe", core_sha256=SHA), {}, MONDAY, False)
    old = dict(expires_at=MONDAY + 86400 * 20)
    assert ci.select({}, old, MONDAY, True) == ({}, True)
    assert ci.select({}, old, MONDAY + 86400, True) == ({}, False)
    assert ci.select({}, dict(expires_at=MONDAY + 86400 * 32), MONDAY, True) == ({}, False)
    assert ci.select(dict(mode="renew"), old, MONDAY + 86400, False) == ({}, True)


def test_head_reads_all_pages_and_checks_reserved_release(monkeypatch):
    prior = {"tag_name": ci.TAG, "id": 24, "prerelease": True, "draft": False}

    def asset(seq):
        return dict(name=f"catalogue-{seq:020d}.json", id=seq, size=3, state="uploaded")

    def read(*args):
        if "--paginate" in args:
            return json.dumps([[asset(2)], [asset(10)]])
        if "assets/" in args[-1]:
            assert args[-1].endswith("/10")
            return b"doc"
        return json.dumps(prior)

    monkeypatch.setattr(ci, "gh", read)
    assert ci.head() == ("24:10:" + hashlib.sha256(b"doc").hexdigest(), 10, b"doc")
    prior["prerelease"] = False
    with pytest.raises(SystemExit):
        ci.head()


@pytest.mark.parametrize("change", ["concurrent", "manifest", "readback"])
def test_no_overwrite_on_stale_head_or_unknown_outcome(tmp_path, monkeypatch, change):
    monkeypatch.setenv("BASELINE", "current")
    monkeypatch.setenv("SIGNATURE", "YQ==")
    upload = Mock()
    monkeypatch.setattr(ci, "gh", upload)
    if change == "manifest":
        upload.return_value = json.dumps(release("v1.0.0", draft=True))
        entries = {
            name: [
                dict(
                    url=f"https://github.com/opencdr-io/{product}/releases/download/v1.0.0/release.json",
                    manifest_sha256=SHA,
                )
            ]
            for name, product in ci.PRODUCTS.items()
        }
        with pytest.raises(SystemExit, match="unpublished"):
            ci.recheck(json.dumps(dict(sequence=9, releases=entries)), 8, baseline=b"")
        assert all(call.args[0] == "api" for call in upload.call_args_list)
        return
    monkeypatch.setattr(
        ci, "head", lambda: ("wrong" if change == "concurrent" else "current", 8, b"")
    )
    monkeypatch.setattr(ci, "build", lambda *args: b"signed")
    with pytest.raises(SystemExit):
        ci.publish(tmp_path, [], b"unsigned", 9)
    assert upload.call_count == int(change == "readback")
    assert "clobber" not in str(upload.call_args_list)


def test_recheck_only_carries_forward_an_exact_pre_transfer_pin(monkeypatch):
    item = {
        "url": "https://github.com/dbnz-io/opencdr/releases/download/v1.0.0/release.json",
        "manifest_sha256": SHA,
    }
    data = {"sequence": 5, "releases": {"core": [item]}}
    baseline = json.dumps({"payload": base64.b64encode(json.dumps(data).encode()).decode()})
    data["sequence"] += 1
    gh = Mock(return_value=json.dumps(release("v1.0.0", draft=True)))
    monkeypatch.setattr(ci, "gh", gh)
    with pytest.raises(SystemExit, match="unpublished"):
        ci.recheck(json.dumps(data), 5, baseline=baseline)
    gh.assert_called_once_with("api", "repos/opencdr-io/opencdr/releases/tags/v1.0.0")
    gh.reset_mock()
    with pytest.raises(SystemExit, match="Invalid release URL"):
        ci.recheck(json.dumps(data), 5, baseline=b"")
    item["manifest_sha256"] = "f" * 64
    with pytest.raises(SystemExit, match="prior signed release"):
        ci.recheck(json.dumps(data), 5, baseline=baseline)
    gh.assert_not_called()


def outputs(path):
    return dict(line.split("=", 1) for line in path.read_text().splitlines())


@pytest.mark.parametrize("slug", [ci.LEGACY_REPO, ci.REPO])
def test_end_to_end_approval_uses_exact_payload_and_ssh_identity(
    tmp_path, monkeypatch, request, slug
):
    monkeypatch.setenv("GITHUB_REPOSITORY", slug)
    approved = request.getfixturevalue("pair")
    # GitHub and provider network are mocked. The builder, signing step and verifier are real.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PYTHONPATH", str(REPO / "src"))
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "workflow_dispatch")
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "review.out"))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "review.md"))
    with tempfile.TemporaryDirectory(dir=tmp_path) as tmp:
        key = Path(tmp) / "test-key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        ci.TRUST.parent.mkdir(parents=True)
        ci.TRUST.write_text("ocdr-official " + key.with_suffix(".pub").read_text())
        private = key.read_text()

    def artifact(part, entry, root):
        directory, tag, digest = approved[part]
        assert entry["manifest_sha256"] == digest
        return directory, digest, tag[1:]

    monkeypatch.setattr(official_releases, "fetch_component", artifact)
    inputs = {"mode": "bootstrap"}
    for part, (_, tag, digest) in approved.items():
        inputs[part + "_tag"] = tag
        inputs[part + "_sha256"] = digest
    monkeypatch.setenv("CATALOGUE_INPUTS", json.dumps(inputs))
    published = []

    def github(*args):
        if args[0] == "release":
            assert args[:3] == ("release", "upload", ci.TAG) and args[4:] == ("--repo", slug)
            assert Path(args[3]).name == "catalogue-00000000000000000001.json"
            published.append(Path(args[3]).read_bytes())
            return b"ok"
        assert args[0] == "api"
        part = "fleet" if "fleet-manager" in args[-1] else "core"
        directory, tag, pin = approved[part]
        manifest = (Path(directory) / "release.json").read_bytes()
        if "/assets/" in args[-1]:
            return manifest
        data = release(tag, pin)
        for item in data["assets"]:
            item["size"] = len(manifest)
            if item["name"] != "release.json":
                item["digest"] = "sha256:" + json.loads(manifest)["files"][item["name"]]
        return json.dumps(data)

    monkeypatch.setattr(ci, "gh", github)
    monkeypatch.setattr(
        ci, "head", lambda: ("21:1", 1, published[0]) if published else ("21:0", 0, b"")
    )
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    ci.main("plan")
    result = outputs(tmp_path / "review.out")
    for field in ("payload", "issued", "baseline"):
        monkeypatch.setenv(field.upper(), result[field])
    assert not published
    ci.main("check")
    payload = tmp_path / "catalogue-payload"
    assert payload.read_bytes() == base64.b64decode(result["payload"])
    signing = JOBS["sign"]["steps"][-1]["run"]
    env = dict(
        os.environ, OCDR_CATALOGUE_SIGNING_KEY=private, GITHUB_OUTPUT=str(tmp_path / "signed")
    )
    subprocess.run(["bash", "-c", signing], check=True, env=env)
    monkeypatch.setenv("SIGNATURE", outputs(tmp_path / "signed")["signature"])
    (tmp_path / "post").mkdir()
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path / "post"))
    ci.main("publish")
    assert len(published) == 1
    assert signed_catalogue.verify(published[0], ci.TRUST) == json.loads(payload.read_bytes())
    with pytest.raises(SystemExit, match="changed"):
        ci.main("check")


@pytest.mark.parametrize("mode", ["update", "renew"])
def test_unchanged_active_release_must_still_verify(mode, monkeypatch, tmp_path):
    previous = {
        "sequence": 2,
        "releases": {"fleet": [{"manifest_sha256": SHA}], "core": [{"manifest_sha256": "c" * 64}]},
    }
    monkeypatch.setattr(signed_catalogue, "verify", lambda *a, **kw: previous)
    inputs = {"mode": mode}
    if mode == "update":
        inputs.update(core_tag="v2.0.0", core_sha256="d" * 64)
    monkeypatch.setenv("GITHUB_EVENT_NAME", "workflow_dispatch")
    monkeypatch.setenv("CATALOGUE_INPUTS", json.dumps(inputs))
    checked = []

    def fetch(part, entry, *, root, signed):
        assert root == tmp_path and signed and entry == previous["releases"][part][0]
        checked.append(part)
        if part == "fleet":
            raise ValueError("Fleet ZIP digest mismatch")

    monkeypatch.setattr(official_releases, "fetch_component", fetch)
    monkeypatch.setattr(ci, "build", lambda *a: pytest.fail("Do not propose a broken active pair"))
    with pytest.raises(ValueError, match="digest mismatch"):
        ci.prepare(tmp_path, b"previous", 2, MONDAY)
    assert "fleet" in checked


def test_pypi_checks_stable_installer_without_requiring_a_live_catalogue():
    actions = REPO / ".github/workflows"
    build = yaml.safe_load((actions / "publish.yml").read_text())["jobs"]["build"]
    assert build["if"] == (
        f"github.event.release.tag_name != '{ci.TAG}' && !github.event.release.prerelease"
    )
    runs = [step["run"] for step in build["steps"] if "run" in step]
    assert "python -m build --outdir dist/ocdr" in runs
    assert "python -m twine check --strict dist/ocdr/*" in runs
    assert "bash packaging/ocdr/smoke.sh dist/ocdr" in runs
    assert not any("--official" in command for command in runs)
    assert "secrets." not in str(build)
    assert "aws-actions/configure-aws-credentials" not in str(build)


def test_optional_service_check_still_requires_a_signed_pair():
    smoke = (REPO / "packaging/ocdr/smoke.sh").read_text()
    assert 'if [[ "${2:-}" == "--official" ]]; then' in smoke
    assert '"$ocdr" release sync --official' in smoke
    assert 'receipt["source"] != "signed-official"' in smoke
    assert 'set(receipt["versions"]) != {"core", "fleet"}' in smoke


@pytest.mark.parametrize("part", ["core", "fleet"])
def test_candidate_eligibility_step_uses_real_verifier(tmp_path, monkeypatch, request, part):
    directory, tag, pin = request.getfixturevalue("pair")[part]
    steps = yaml.safe_load((REPO / ".github/workflows/deployment-candidate.yml").read_text())[
        "jobs"
    ]["build"]["steps"]
    step = next(s for s in steps if s.get("name") == "Check signed catalogue eligibility")
    assert "automatic" in step["if"]
    source = step["run"].split("\n", 1)[1].rsplit("\nPY", 1)[0]
    monkeypatch.setenv("SOURCE_TAG", tag)
    monkeypatch.setenv("PRODUCT", ci.PRODUCTS[part])
    monkeypatch.chdir(tmp_path)
    Path(directory).rename("release")
    Path("candidate.json").write_text(json.dumps({"sha256": pin}))
    exec(source, {})
    monkeypatch.setenv("SOURCE_TAG", "v99.0.0")
    with pytest.raises(official_releases.FleetManagerError):
        exec(source, {})


def test_cli_wheel_owns_both_commands_and_matches_catalogue_repository():
    project = tomllib.loads((REPO / "pyproject.toml").read_text())["project"]
    assert project["name"] == "ocdr"
    assert not any("opencdr-deploy" in dep for dep in project["dependencies"])
    assert project["scripts"] == dict.fromkeys(
        ["ocdr", "opencdr-deploy"], "opencdr_deploy.cli:main"
    )
    assert ci.REPO == catalogue_client.REPO == "opencdr-io/ocdr"
    assert project["urls"]["Repository"] == f"https://github.com/{ci.REPO}"
    assert ci.LEGACY_REPO == catalogue_client.LEGACY_REPO == "opencdr-io/opencdr-deploy"
    assert str(catalogue_client.REPO_ID) == ci.REPO_ID == "1436057056"
    expected_api = f"https://api.github.com/repositories/{ci.REPO_ID}/releases"
    assert expected_api == catalogue_client.API


def test_only_reviewed_ocdr_artifacts_reach_trusted_publisher():
    actions = REPO / ".github/workflows"
    workflow = yaml.safe_load((actions / "publish.yml").read_text())
    assert workflow["permissions"] == {"contents": "read"}
    jobs = workflow["jobs"]
    assert set(jobs) == {"build", "publish"}
    assert "id-token" not in jobs["build"].get("permissions", {})
    publish = jobs["publish"]
    assert publish["needs"] == "build"
    assert publish["environment"]["name"] == "pypi-ocdr"
    assert publish["permissions"] == {"id-token": "write"}
    guard = (
        f"github.repository == '{ci.REPO}' && github.repository_owner_id == '{ci.OWNER_ID}' && "
        f"github.repository_id == '{ci.REPO_ID}'"
    )
    assert publish["if"] == guard
    review = JOBS["review"]["if"]
    assert f"github.repository_owner_id == '{ci.OWNER_ID}' &&" in review
    assert f"github.repository_id == '{ci.REPO_ID}' &&" in review
    assert f"github.repository == '{ci.REPO}' || github.repository == '{ci.LEGACY_REPO}'" in review
    assert ci.LEGACY_REPO not in publish["if"]
    upload = jobs["build"]["steps"][-1]
    download, trusted_publisher = publish["steps"]
    assert upload["uses"].startswith("actions/upload-artifact@")
    assert upload["with"]["path"] == "dist/ocdr/"
    assert download["uses"].startswith("actions/download-artifact@")
    assert upload["with"]["name"] == download["with"]["name"] == "ocdr-distributions"
    assert download["with"]["path"] == "dist/"
    assert trusted_publisher["uses"].startswith("pypa/gh-action-pypi-publish@")
    assert "password" not in trusted_publisher.get("with", {})


def test_release_build_identity_and_license_scope():
    job = yaml.safe_load((REPO / ".github/workflows/deployment-candidate.yml").read_text())["jobs"][
        "build"
    ]
    assert job["environment"] == "release-build"
    assert f"github.repository_owner_id == '{ci.OWNER_ID}' &&" in job["if"]
    assert "github.ref == 'refs/heads/main'" in job["if"]
    assert f"github.repository_id == '{ci.REPO_ID}'" in job["if"]
    assert "SERVERLESS_LICENSE_KEY" not in job["env"]
    steps = job["steps"]
    by_name = {s["name"]: s for s in steps if "name" in s}
    creds = by_name["Use dedicated release build role"]
    package = by_name["Package the reviewed service"]
    assert steps.index(by_name["Test service and prepare Fleet runtime"]) < steps.index(creds)
    assert steps.index(creds) < steps.index(package)
    assert creds["with"]["allowed-account-ids"] == "${{ steps.preflight.outputs.account }}"
    assert [s for s in steps if "SERVERLESS_LICENSE_KEY" in s.get("env", {})] == [package]
    role = yaml.safe_load((REPO / "examples/release-build-role.yaml").read_text())
    assert set(role["Resources"]) == {"ReleaseBuildRole"}
    properties = role["Resources"]["ReleaseBuildRole"]["Properties"]
    assert set(properties) == {"Description", "AssumeRolePolicyDocument"}
    (statement,) = properties["AssumeRolePolicyDocument"]["Statement"]
    assert statement["Action"] == "sts:AssumeRoleWithWebIdentity"
    assert statement["Effect"] == "Allow"
    assert statement["Principal"]["Federated"]["Fn::Sub"] == (
        "arn:${AWS::Partition}:iam::${AWS::AccountId}:oidc-provider/token.actions.githubusercontent.com"
    )
    assert statement["Condition"] == {
        "StringEquals": {
            "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
            "token.actions.githubusercontent.com:sub": [
                f"repo:opencdr-io@366256653/{name}@{ci.REPO_ID}:environment:release-build"
                for name in ("opencdr-deploy", "ocdr")
            ],
        }
    }


@pytest.mark.parametrize(
    "part,profile", [("opencdr", "hardened"), ("opencdr-fleet-manager", "standard")]
)
def test_build_preflight_reports_missing_settings_and_validates_target(tmp_path, part, profile):
    job = yaml.safe_load((REPO / ".github/workflows/deployment-candidate.yml").read_text())["jobs"][
        "build"
    ]
    check = job["steps"][0]
    assert check["id"] == "preflight"
    env = dict(
        BUILD_ROLE="arn:aws:iam::111111111111:role/ci/ocdr-build",
        PRODUCT=part,
        SOURCE_TAG="v1.4.0",
        HAS_LICENSE="true",
        SECURITY_PROFILE="automatic",
        GITHUB_OUTPUT=str(tmp_path / "output"),
        GITHUB_ENV=str(tmp_path / "env"),
    )
    for setting, value, message in [
        ("BUILD_ROLE", "", "OPENCDR_RELEASE_BUILD_ROLE_ARN"),
        ("BUILD_ROLE", "arn:aws:iam::111111111111:user/admin", "OPENCDR_RELEASE_BUILD_ROLE_ARN"),
        ("HAS_LICENSE", "false", "SERVERLESS_LICENSE_KEY"),
        ("SOURCE_TAG", "main", "Use a version tag"),
        ("PRODUCT", "unknown", "Choose opencdr"),
        ("SECURITY_PROFILE", "other", "Choose automatic"),
    ]:
        result = subprocess.run(
            ["bash", "-c", check["run"]],
            env={**env, setting: value},
            text=True,
            capture_output=True,
        )
        assert result.returncode != 0 and message in result.stdout
        assert not (tmp_path / "env").exists()
        (tmp_path / "output").unlink(missing_ok=True)
    subprocess.run(["bash", "-c", check["run"]], env=env, check=True)
    assert (tmp_path / "output").read_text().strip() == "account=111111111111"
    assert (tmp_path / "env").read_text().strip() == f"SECURITY_PROFILE={profile}"

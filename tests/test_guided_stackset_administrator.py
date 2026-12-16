from types import SimpleNamespace

import pytest
from botocore.exceptions import EndpointConnectionError

from opencdr_deploy import artifacts, regional_wizard
from opencdr_deploy import guided_wizard as wizard
from opencdr_deploy.fleet_api import FleetManagerError

FLEET = "111111111111"
ADMIN = "222222222222"
MANAGEMENT = "333333333333"
MEMBER = "444444444444"
REGION = "us-east-1"
OU = "ou-abcd-12345678"
ORG = "o-abcdefghij"
FLEET_CONFIG = {"account_id": FLEET, "profile": "fleet-security", "region": REGION}


class VerifiedSession:
    region_name = REGION

    def __init__(self, account):
        self.account = account

    def client(self, service, config, region_name=None):
        if service == "s3":
            assert region_name == REGION
            return self
        assert service == "sts"
        return self

    def head_bucket(self, *, Bucket, ExpectedBucketOwner):
        assert ExpectedBucketOwner == self.account
        assert Bucket == f"opencdr-artifacts-{self.account}-{REGION}"
        return {"BucketRegion": REGION}

    def get_caller_identity(self):
        return {"Account": self.account}


def responses(monkeypatch, values):
    values = iter(values)
    prompts = []

    def ask(label, default=None):
        prompts.append((label, default))
        return next(values) or default or ""

    def verify_stackset(bucket_session, scope):
        assert scope["artifact_bucket_owner"] == bucket_session.account
        assert scope["region"] == REGION

    monkeypatch.setattr(wizard.stackset_deploy, "verify_bucket", verify_stackset)
    monkeypatch.setattr(wizard, "ask", ask)
    return prompts


def _stackset_release(part, scope, *, stackset):
    assert part == "core" and stackset
    return part, "a" * 64


def no_aws(*args, **kwargs):
    raise AssertionError("No additional AWS query was authorized")


def test_organization_defaults_to_the_verified_fleet_profile(monkeypatch, capsys):
    prompts = responses(monkeypatch, ["", "", "pilot", ""])
    monkeypatch.setattr(wizard.boto3, "Session", no_aws)
    monkeypatch.setattr(wizard.guide, "discover", no_aws)
    monkeypatch.setattr(wizard, "release", _stackset_release)
    session = VerifiedSession(FLEET)
    config, selected = wizard.stackset_input(FLEET_CONFIG, session, ["fleet-security", "admin"])
    assert selected is session
    assert config == {
        "profile": "fleet-security",
        "account_id": FLEET,
        "region": REGION,
        "stage": "pilot",
        "release_directory": "core",
        "release_sha256": "a" * 64,
        "artifact_bucket": f"opencdr-artifacts-{FLEET}-{REGION}",
        "principal_arns": [],
    }
    assert prompts[0] == ("StackSet administrator profile (enter 1 or 2)", "1")
    assert not any(
        "artifact bucket" in label or "Existing S3 bucket" in label for label, _ in prompts
    )
    assert "Reuse verified Fleet profile fleet-security" in capsys.readouterr().out


def test_alternate_stackset_administrator_retries_only_the_chosen_profile(monkeypatch, capsys):
    prompts = responses(monkeypatch, ["2", "1", "yes", "yes", "", "pilot", ""])
    monkeypatch.setattr(wizard, "release", _stackset_release)
    calls = []

    def aws_session(*, profile_name):
        calls.append(profile_name)
        if len(calls) == 1:
            raise EndpointConnectionError(endpoint_url="https://example.invalid/private")
        return VerifiedSession(ADMIN)

    monkeypatch.setattr(wizard.boto3, "Session", aws_session)
    plan, session = wizard.stackset_input(
        FLEET_CONFIG, VerifiedSession(FLEET), ["fleet-security", "stackset-admin"]
    )
    assert session.account == ADMIN
    assert calls == ["stackset-admin", "stackset-admin"]
    assert plan["profile"] == "stackset-admin"
    assert plan["account_id"] == ADMIN
    assert "Retry AWS identity verification with stackset-admin?" in prompts[3][0]
    assert not any(
        "artifact bucket" in label or "Existing S3 bucket" in label for label, _ in prompts
    )
    output = capsys.readouterr().out
    assert "AWS verified account" in output
    assert "verified delegation" not in output
    assert "https://example.invalid/private" not in output


def test_separate_credentials_require_consent_and_do_not_fall_back(monkeypatch):
    responses(monkeypatch, ["2", "1", "no"])
    monkeypatch.setattr(wizard.boto3, "Session", no_aws)
    with pytest.raises(FleetManagerError, match="needs AWS identity verification"):
        wizard.stackset_input(FLEET_CONFIG, VerifiedSession(FLEET), ["fleet-security", "alternate"])


def test_unverified_fleet_profile_has_no_default(monkeypatch):
    prompts = responses(monkeypatch, [""])
    monkeypatch.setattr(wizard.boto3, "Session", no_aws)
    with pytest.raises(FleetManagerError, match="listed StackSet administrator"):
        wizard.stackset_input(FLEET_CONFIG, None, ["fleet-security"])
    assert prompts == [("StackSet administrator profile (enter 1 or 2)", None)]


def test_unverified_fleet_profile_must_match_the_reviewed_fleet_host(monkeypatch, capsys):
    prompts = responses(monkeypatch, ["1", "yes", "no"])
    monkeypatch.setattr(wizard.boto3, "Session", lambda **_: VerifiedSession(ADMIN))
    with pytest.raises(FleetManagerError, match="could not be verified"):
        wizard.stackset_input(FLEET_CONFIG, None, ["fleet-security"])
    assert prompts[-1][0].startswith("Retry AWS identity verification with fleet-security")
    output = capsys.readouterr().out
    assert f"resolved to account {ADMIN}" in output
    assert f"Fleet is scoped to {FLEET}" in output


def test_unverified_fleet_profile_can_be_explicitly_verified_for_reuse(monkeypatch):
    responses(monkeypatch, ["1", "yes", "", "pilot", ""])
    monkeypatch.setattr(wizard, "release", _stackset_release)
    calls = []

    def verify(*, profile_name):
        calls.append(profile_name)
        return VerifiedSession(FLEET)

    monkeypatch.setattr(wizard.boto3, "Session", verify)
    core, _ = wizard.stackset_input(FLEET_CONFIG, None, ["fleet-security"])
    assert core["account_id"] == FLEET
    assert calls == ["fleet-security"]


def test_start_keeps_fleet_host_administrator_and_member_targets_separate(
    tmp_path, monkeypatch, capsys
):
    plan_path = tmp_path / "install.json"
    responses(
        monkeypatch,
        [
            "2",
            "1",
            "",
            "2",
            "2",
            "",
            "pilot",
            "yes",
            "2",
            "",
            "",
            "",
            "4",
            "",
            str(plan_path),
            "no",
        ],
    )
    fleet = {
        **FLEET_CONFIG,
        "stage": "fleet",
        "release_directory": "fleet",
        "release_sha256": "b" * 64,
        "artifact_bucket": "fleet-artifacts",
        "principal_arns": [],
    }
    selected = SimpleNamespace(
        region_name=REGION,
        client=lambda service, config, **kwargs: (
            VerifiedSession(ADMIN).client(service, config, **kwargs)
            if service in {"sts", "s3"}
            else SimpleNamespace(
                describe_organization=lambda: {
                    "Organization": {"Id": ORG, "MasterAccountId": MANAGEMENT}
                }
            )
        ),
    )
    monkeypatch.setattr(artifacts, "load_release", lambda path, pin: ({"product": "opencdr"}, {}))
    monkeypatch.setattr(wizard, "terminal", lambda: None)
    monkeypatch.setattr(
        wizard.guide,
        "inspect_local",
        lambda _: {"profiles": ["fleet-security", "stackset", "management", "member"]},
    )
    fleet_session = VerifiedSession(FLEET)
    identities = {
        "fleet-security": (fleet_session, FLEET),
        "stackset": (selected, ADMIN),
    }
    monkeypatch.setattr(wizard, "identity_input", lambda profile, **_: identities[profile])
    monkeypatch.setattr(wizard, "bootstrap_input", dict)
    monkeypatch.setattr(wizard, "release", _stackset_release)
    monkeypatch.setattr(
        regional_wizard.regional_preflight,
        "discover",
        lambda profile, account, seed: {
            "regions": [{"region": seed, "state": "enabled"}],
        },
    )
    probes = []

    def preflight(profile, account, regions, **kwargs):
        probes.append((profile, account, kwargs["kind"], kwargs.get("artifact_buckets")))
        return {"regions": [{"region": regions[0], "state": "available", "checks": []}]}

    monkeypatch.setattr(regional_wizard.regional_preflight, "check", preflight)

    def reader(target):
        assert (target["profile"], target["account_id"], target["region"]) == (
            "management",
            MANAGEMENT,
            REGION,
        )
        return manager

    manager = SimpleNamespace(
        client=lambda *_args, **_kwargs: SimpleNamespace(
            describe_organization=lambda: {
                "Organization": {"Id": ORG, "ManagementAccountId": MANAGEMENT}
            },
            list_parents=lambda **kwargs: {
                "Parents": [{"Id": OU, "Type": "ORGANIZATIONAL_UNIT"}],
            },
        )
    )

    monkeypatch.setattr(wizard.guide, "own_session", reader)

    def fleet_target(part, profile, session, account, *, region):
        assert (part, profile, session, account, region) == (
            "fleet",
            "fleet-security",
            fleet_session,
            FLEET,
            REGION,
        )
        return wizard.guide.part_scope(fleet) | {"artifact_bucket": fleet["artifact_bucket"]}

    def complete_fleet_target(part, target):
        assert part == "fleet" and target["account_id"] == FLEET
        assert probes[-1] == ("fleet-security", FLEET, "fleet", {REGION: "fleet-artifacts"})
        return fleet.copy()

    monkeypatch.setattr(wizard, "deployment_target", fleet_target)
    monkeypatch.setattr(wizard, "complete_deployment_target", complete_fleet_target)

    def target(part, profile, session, account, *, region, stage=None, **_):
        assert region == REGION
        assert part == "core" and (profile, session, account) == ("stackset", selected, ADMIN)
        return {
            "profile": profile,
            "account_id": account,
            "region": region,
            "stage": stage,
            "release_directory": "core",
            "release_sha256": "a" * 64,
            "artifact_bucket": "core-artifacts",
            "principal_arns": [],
        }, session

    monkeypatch.setattr(wizard, "deployment_input", target)
    monkeypatch.setattr(wizard, "org_units", lambda _: ({OU: "Pilot"}, True))
    observed = {}

    def discovery(**kwargs):
        observed.update(kwargs)
        return {
            "state": "complete",
            "accounts": [
                {"eligibility": "candidate", "account_id": MEMBER, "parent_ou_id": OU},
                {
                    "eligibility": "candidate",
                    "account_id": "444444444444",
                    "parent_ou_id": "ou-abcd-87654321",
                },
                {"eligibility": "candidate", "account_id": MANAGEMENT, "parent_ou_id": OU},
            ],
        }

    monkeypatch.setattr(wizard, "discover_enrollment_candidates", discovery)
    result = regional_wizard.start(tmp_path, "automatic")
    assert result["plan"] == str(plan_path)
    assert result["cloud_writes"] is False
    reviewed = wizard.guide.read_json(plan_path, result["plan_sha256"], private=True)
    assert reviewed["requested_regions"] == [REGION]
    assert reviewed["cohorts"][0]["members"] == {MEMBER: "member"}
    config = reviewed["cohorts"][0]["config"]
    assert config["fleet"]["account_id"] == FLEET
    assert config["core"]["account_id"] == ADMIN
    assert config["core"]["profile"] == "stackset"
    assert config["core"]["artifact_bucket"] == "core-artifacts"
    assert config["organization"]["target_account_ids"] == [MEMBER]
    assert config["organization"]["call_as"] == "delegated-admin"
    assert config["organization"]["management_profile"] == "management"
    assert config["organization"]["enrollment_mode"] == "automatic"
    assert config["organization"]["stack_set_name"] == "opencdr-pilot"
    assert probes == [
        ("fleet-security", FLEET, "fleet", {REGION: "fleet-artifacts"}),
        ("management", MANAGEMENT, "stackset-admin", None),
        ("member", MEMBER, "member", None),
        ("stackset", ADMIN, "stackset-artifact", {REGION: "core-artifacts"}),
    ]
    assert observed["session"] is manager
    assert observed["profile"] == "management"
    assert observed["reader_account_id"] == MANAGEMENT
    assert observed["organizational_unit_ids"] == [OU]
    output = capsys.readouterr().out
    assert f"Fleet Manager host: AWS account {FLEET}" in output
    assert f"StackSet administrator: stackset · AWS account {ADMIN}" in output
    assert "AWS access requested as DELEGATED_ADMIN" in output
    assert f"Organization management account: {MANAGEMENT} · management" in output
    assert f"Core member accounts: {MEMBER}" in output
    assert f"Core artifact bucket: core-artifacts · AWS account {ADMIN}" in output
    assert "AWS StackSet automatic deployment disabled" in output
    sections = [
        "AWS Organization",
        "StackSet administrator",
        "AWS organizational units (OUs)",
        "Future AWS accounts",
        "Core CloudFormation StackSet",
        "AWS accounts to deploy Core to",
    ]
    section_starts = [output.index(f"==> {section}\n") for section in sections]
    assert section_starts == sorted(section_starts)
    assert "An OU is a group of AWS accounts" in output
    assert "Discovered OUs using AWS profile management" in output
    assert output.count("Press Enter to use the single discovered choice.") == 2
    assert "ou-abcd-12345678" in output


def test_single_account_start_only_collects_core_inputs(tmp_path, monkeypatch):
    plan_path = tmp_path / "single.json"
    responses(monkeypatch, ["1", "1", "1", "2", REGION, "prod", "no", "", str(plan_path), "no"])
    monkeypatch.setattr(artifacts, "load_release", lambda path, pin: ({"product": "opencdr"}, {}))
    monkeypatch.setattr(wizard, "terminal", lambda: None)
    monkeypatch.setattr(wizard, "org_input", no_aws)
    monkeypatch.setattr(regional_wizard, "_new_fleet", no_aws)
    monkeypatch.setattr(regional_wizard, "_existing_fleet", no_aws)
    monkeypatch.setattr(
        wizard, "bootstrap_input", lambda product: {} if product == "Core" else no_aws()
    )
    monkeypatch.setattr(wizard.guide, "inspect_local", lambda _: {"profiles": ["core-profile"]})
    session = VerifiedSession(MEMBER)
    monkeypatch.setattr(wizard, "identity_input", lambda profile, **_: (session, MEMBER))

    def standalone_release(part, scope, *, stackset):
        assert part == "core" and not stackset
        return part, "a" * 64

    monkeypatch.setattr(wizard, "release", standalone_release)
    monkeypatch.setattr(
        regional_wizard.regional_preflight,
        "discover",
        lambda profile, account, seed: {"regions": [{"region": seed, "state": "enabled"}]},
    )

    def preflight(profile, account, regions, **kwargs):
        assert (profile, account, regions, kwargs["kind"]) == (
            "core-profile",
            MEMBER,
            [REGION],
            "core",
        )
        return {"regions": [{"region": REGION, "state": "available", "checks": []}]}

    monkeypatch.setattr(regional_wizard.regional_preflight, "check", preflight)

    def target(part, profile, selected, account, *, region, stage, **_):
        assert (part, profile, selected, account, region, stage) == (
            "core",
            "core-profile",
            session,
            MEMBER,
            REGION,
            "prod",
        )
        return {
            "account_id": MEMBER,
            "profile": "core-profile",
            "region": REGION,
            "stage": "prod",
            "release_directory": "core",
            "release_sha256": "a" * 64,
            "artifact_bucket": "core-artifacts",
            "principal_arns": [],
        }, selected

    monkeypatch.setattr(wizard, "deployment_input", target)
    result = regional_wizard.start(tmp_path)
    assert result["plan"] == str(plan_path)
    assert result["cloud_writes"] is False
    reviewed = wizard.guide.read_json(plan_path, result["plan_sha256"], private=True)
    assert reviewed["cohorts"][0]["members"] == {MEMBER: "core-profile"}
    config = reviewed["cohorts"][0]["config"]
    assert set(config) == {"mode", "core"}
    assert config["mode"] == "standalone"
    assert config["core"]["account_id"] == MEMBER


def test_suggest_only_unambiguous_local_profile_hints_and_verify_each(monkeypatch, capsys):
    profiles = {
        "member": {"sso_account_id": MEMBER},
        "admin": {"role_arn": f"arn:aws:iam::{ADMIN}:role/InstallCore"},
        "fleet1": {"sso_account_id": FLEET},
        "fleet2": {"sso_account_id": FLEET},
        "other": {"sso_account_id": MANAGEMENT},
    }
    monkeypatch.setattr(
        wizard, "get_session", lambda: SimpleNamespace(full_config={"profiles": profiles})
    )
    hints = regional_wizard._profile_hints([MEMBER, ADMIN, FLEET], list(profiles))
    assert hints == {MEMBER: "member", ADMIN: "admin"}
    calls = []

    def session(target):
        calls.append(target)
        if target["profile"] == "member":
            raise FleetManagerError("Wrong AWS account")

    monkeypatch.setattr(wizard.guide, "own_session", session)
    monkeypatch.setattr(wizard, "_refresh_sso", lambda *_: False)
    monkeypatch.setattr(wizard, "selected_profile", lambda _, **kw: "corrected-profile")
    selected = regional_wizard._member_profile(MEMBER, list(profiles), REGION, hints[MEMBER])
    assert selected == "corrected-profile"
    assert calls == [
        {"profile": name, "account_id": MEMBER, "region": REGION}
        for name in ("member", "corrected-profile")
    ]
    assert f"Could not verify member for {MEMBER}" in capsys.readouterr().out

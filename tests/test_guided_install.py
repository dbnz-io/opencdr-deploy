import json
from argparse import Namespace
from pathlib import Path

import pytest
from botocore.exceptions import ClientError

from opencdr_deploy import (
    artifacts,
    cli,
)
from opencdr_deploy import (
    guided_install as guide,
)
from opencdr_deploy import (
    guided_registration as registration,
)
from opencdr_deploy.fleet_api import FleetManagerError

ACCOUNT = "111111111111"
FLEET_ACCOUNT = "222222222222"
MEMBER_ACCOUNT = "333333333333"
PIN = "a" * 64
TEMPLATE_PIN = "b" * 64
REGION = "us-east-1"


def target(account, part):
    return {
        "profile": part,
        "account_id": account,
        "region": REGION,
        "stage": part,
        "release_directory": part,
        "release_sha256": PIN,
        "artifact_bucket": "reviewed-artifact-bucket",
        "principal_arns": [],
    }


def standalone(tmp_path):
    return guide.validate_config({"mode": "standalone", "core": target(ACCOUNT, "core")}, tmp_path)


def organization(tmp_path):
    return guide.validate_config(
        {
            "mode": "organization",
            "core": target(ACCOUNT, "core"),
            "fleet": target(FLEET_ACCOUNT, "fleet"),
            "organization": {
                "organization_id": "o-abcdefghij",
                "management_account_id": ACCOUNT,
                "call_as": "self",
                "stack_set_name": "reviewed-organization-core",
                "organizational_unit_ids": ["ou-abcd-12345678"],
                "target_account_ids": [MEMBER_ACCOUNT],
                "enrollment_mode": "review-first",
            },
        },
        tmp_path,
    )


@pytest.fixture
def pinned_release(monkeypatch):
    def load(directory, sha):
        assert sha == PIN
        product = "opencdr-fleet-manager" if Path(directory).name == "fleet" else "opencdr"
        return {
            "product": product,
            "version": "1.2.3",
            "files": {"runtime.zip": PIN},
        }, {
            "Parameters": {
                "PlatformBootstrapRoleArn": {},
                "PlatformExternalId": {"NoEcho": True},
                "DetectionPollingEnabled": {},
            },
            "Resources": {"Function": {"Type": "AWS::Lambda::Function"}},
        }

    monkeypatch.setattr(artifacts, "load_release", load)


def disallow_session(*_, **__):
    raise AssertionError("Unexpected AWS session")


def test_standalone_plan_is_local_without_fleet_or_legacy_api(
    tmp_path, pinned_release, monkeypatch, capsys
):
    monkeypatch.setattr(guide.boto3, "Session", disallow_session)
    config = tmp_path / "inputs.json"
    output = tmp_path / "plan.json"
    guide.private_write(config, standalone(tmp_path))
    assert cli.main(["install", "plan", "--config", str(config), "--output", str(output)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["cloud_writes"] is False
    assert result["plan_sha256"] == artifacts.sha256(output.read_bytes())
    assert output.stat().st_mode & 0o777 == 0o600
    review = json.loads(output.read_text())
    assert set(review["releases"]) == {"core"}
    assert review["direct_console_api_key"]["enabled"] is False


def test_cli_enrollment_prefill_and_private_intent(tmp_path, pinned_release, monkeypatch, capsys):
    monkeypatch.setattr(guide.boto3, "Session", disallow_session)
    inputs = organization(tmp_path)
    inputs["organization"].pop("enrollment_mode")
    config = guide.private_write(tmp_path / "inputs.json", inputs)
    output = tmp_path / "plan.json"
    assert (
        cli.main(
            [
                "install",
                "plan",
                "--config",
                str(config),
                "--output",
                str(output),
                "--enrollment-mode",
                "automatic",
            ]
        )
        == 0
    )
    receipt = json.loads(capsys.readouterr().out)
    assert (
        json.loads(output.read_text())["config"]["organization"]["enrollment_mode"] == "automatic"
    )
    intent = tmp_path / "intent.json"
    assert (
        cli.main(
            [
                "install",
                "enrollment-intent",
                "--plan",
                str(output),
                "--plan-sha256",
                receipt["plan_sha256"],
                "--output",
                str(intent),
            ]
        )
        == 0
    )
    assert json.loads(intent.read_text())["policy"] == {
        "mode": "automatic",
        "scope": {
            "organization_id": "o-abcdefghij",
            "target_ids": ["ou-abcd-12345678"],
            "regions": [REGION],
        },
        "retain_stacks_on_account_removal": True,
    }


def test_cli_rejects_conflicting_console_mode_without_writes(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(guide.boto3, "Session", disallow_session)
    config = guide.private_write(tmp_path / "inputs.json", organization(tmp_path))
    output = tmp_path / "plan.json"
    assert (
        cli.main(
            [
                "install",
                "--enrollment-mode",
                "automatic",
                "plan",
                "--config",
                str(config),
                "--output",
                str(output),
            ]
        )
        == 1
    )
    assert "conflicts" in capsys.readouterr().err
    assert not output.exists()


def test_changed_plan_bytes_prevent_aws_preparation(tmp_path, pinned_release, monkeypatch, capsys):
    config = standalone(tmp_path)
    output = tmp_path / "plan.json"
    pin = guide.plan(config, output)["plan_sha256"]
    with output.open("a") as amended:
        amended.write(" ")
    monkeypatch.setattr(guide.boto3, "Session", disallow_session)
    assert (
        cli.main(
            [
                "install",
                "prepare",
                "--plan",
                str(output),
                "--plan-sha256",
                pin,
                "--part",
                "core",
            ]
        )
        == 1
    )
    assert "digest mismatch" in capsys.readouterr().err


@pytest.mark.parametrize("code", ["AccessDenied", "ValidationError"])
def test_discovery_treats_only_exact_absence_as_absent(code):
    class CloudFormation:
        def describe_stacks(self, *, StackName):
            raise ClientError(
                {"Error": {"Code": code, "Message": "Unexpected target"}}, "DescribeStacks"
            )

    with pytest.raises(ClientError):
        guide.described_stack(CloudFormation(), "opencdr-test")


def test_org_core_prepare_requires_fleet_first(tmp_path, monkeypatch):
    config = organization(tmp_path)
    plan_file = tmp_path / "plan.json"
    monkeypatch.setattr(guide.stackset_deploy, "plan", disallow_session)
    with pytest.raises(FileNotFoundError):
        guide.prepare(Namespace(part="core", plan=plan_file, plan_sha256=PIN), config)
    assert not guide.companion(plan_file, "core", "stackset.json").exists()


def test_org_core_prepare_pins_fleet_roles_and_apply_fences_drift(tmp_path, monkeypatch):
    config = organization(tmp_path)
    args = Namespace(part="core", plan=tmp_path / "plan.json", plan_sha256=PIN)
    fleet_roles = {
        field: f"arn:aws:iam::{FLEET_ACCOUNT}:role/{field}" for field in guide.FLEET_READ_ROLES
    }
    monkeypatch.setattr(guide, "fleet_verified", lambda *_: fleet_roles)

    def prepare_native(native_args):
        assert native_args.principal_arn == sorted(fleet_roles.values())
        assert native_args.target_account_id == [MEMBER_ACCOUNT]
        assert native_args.stack_set_arn is None
        return {"operation": "create"}

    monkeypatch.setattr(guide.stackset_deploy, "plan", prepare_native)
    receipt = guide.prepare(args, config)
    review = guide.read_review(args, "core", config, receipt["review_sha256"])
    assert review["fleet_core_read_roles"] == fleet_roles
    monkeypatch.setattr(guide, "fleet_verified", lambda *_: {**fleet_roles, "PollRoleArn": "drift"})
    monkeypatch.setattr(guide.stackset_deploy, "apply", disallow_session)
    args.review_sha256 = receipt["review_sha256"]
    with pytest.raises(FleetManagerError, match="trust roles changed"):
        guide.apply(args, config)


def test_plan_checks_private_fleet_input_without_recording_external_id(tmp_path, pinned_release):
    config = organization(tmp_path)
    credential = "opencdr-v1-" + "b" * 64
    source = guide.private_write(
        tmp_path / "platform.json",
        {
            "bootstrap_role_arn": f"arn:aws:iam::{ACCOUNT}:role/bootstrap",
            "external_id": credential,
        },
    )
    config["fleet"].update(
        platform_connection_file=str(source),
        platform_connection_sha256=artifacts.sha256(source.read_bytes()),
    )
    output = tmp_path / "plan.json"
    result = guide.plan(config, output)
    assert credential not in output.read_text()
    assert credential not in json.dumps(result)
    source.chmod(0o644)
    with pytest.raises(FleetManagerError, match="readable only by its owner"):
        guide.plan(config, tmp_path / "refused-plan.json")


def create_review(args, config):
    name = guide.review_name(PIN, "core")
    stack_id = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/opencdr-core/uuid"
    change_set = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:changeSet/{name}/uuid"
    record = {
        "schema": guide.REVIEW_SCHEMA,
        "target": guide.part_scope(config["core"]),
        "part": "core",
        "plan_sha256": PIN,
        "release_sha256": PIN,
        "kind": "changeset",
        "stack_id": stack_id,
        "change_set_name": name,
        "change_set_arn": change_set,
        "changes": [
            {
                "Action": "Add",
                "LogicalResourceId": "Handler",
                "ResourceType": "AWS::Lambda::Function",
            }
        ],
        "template_sha256": TEMPLATE_PIN,
    }
    path = guide.private_write(guide.companion(args.plan, "core", "review.json"), record)
    args.review_sha256 = artifacts.sha256(path.read_bytes())
    return record


def test_create_apply_uses_exact_review_and_does_not_retry_an_unknown_attempt(
    tmp_path, monkeypatch
):
    config = standalone(tmp_path)
    args = Namespace(part="core", plan=tmp_path / "plan.json", plan_sha256=PIN)
    record = create_review(args, config)
    monkeypatch.setattr(guide, "own_session", lambda _: object())
    monkeypatch.setattr(guide, "aws_client", lambda *_: object())
    monkeypatch.setattr(guide, "verify_change", lambda *x: (record["stack_id"], record["changes"]))
    monkeypatch.setattr(guide, "described_stack", lambda *x: {"StackStatus": "REVIEW_IN_PROGRESS"})
    monkeypatch.setattr(guide, "verify_runtime_artifact", lambda *x: None)
    attempts = []

    def send(request, session, *, create_only):
        assert request.change_set_arn == record["change_set_arn"]
        assert create_only
        attempts.append(request)
        raise FleetManagerError("Unconfirmed effect")

    monkeypatch.setattr(artifacts, "execute_change", send)
    with pytest.raises(FleetManagerError, match="Unconfirmed effect"):
        guide.apply(args, config)
    with pytest.raises(FleetManagerError, match="attempt is already recorded"):
        guide.apply(args, config)
    assert len(attempts) == 1


def test_registration_lost_ack_is_observed_and_never_resent(tmp_path, monkeypatch):
    config = organization(tmp_path)
    args = Namespace(
        plan=tmp_path / "plan.json",
        plan_sha256=PIN,
        registration_review=tmp_path / "register.json",
        registration_sha256=PIN,
    )
    body = {
        "agent_id": "core-test",
        "account_id": MEMBER_ACCOUNT,
        "region": REGION,
        "stage": "core",
    }
    review = {
        "profile": "member",
        "stackset_receipt": "receipt.json",
        "stackset_receipt_sha256": PIN,
        "stack_id": "exact-member",
    }
    calls = []

    class Fleet:
        def request(self, verb, path, value=None):
            calls.append(verb)
            if verb == "POST":
                raise FleetManagerError("Fixture lost response")
            return 404, {"code": "agent_not_found"}

        def agents(self):
            return {"items": []}

    monkeypatch.setattr(registration, "load_review", lambda *_: (review, body))
    monkeypatch.setattr(registration, "membership", lambda *_: ("exact-member", body))
    monkeypatch.setattr(registration, "fleet_api", lambda *_: Fleet())
    with pytest.raises(FleetManagerError, match="original review"):
        registration.apply(args, config)
    assert registration.status(args, config)["state"] == "registration-unconfirmed"
    with pytest.raises(FleetManagerError, match="was attempted"):
        registration.apply(args, config)
    assert calls.count("POST") == 1


def test_enrollment_proposal_is_exact_native_payload_and_does_not_overwrite(
    tmp_path,
    pinned_release,
    monkeypatch,
    capsys,
):
    monkeypatch.setattr(guide.boto3, "Session", disallow_session)
    monkeypatch.setattr(guide.time, "time", lambda: 1234)
    plan = tmp_path / "plan.json"
    digest = guide.plan(organization(tmp_path), plan)["plan_sha256"]
    proposal = tmp_path / "proposal.json"
    command = [
        "install",
        "enrollment-proposal",
        "--plan",
        str(plan),
        "--plan-sha256",
        digest,
        "--expected-revision",
        "0",
        "--reason",
        "reviewed future enrollment",
        "--output",
        str(proposal),
    ]
    assert cli.main(command) == 0
    returned = json.loads(capsys.readouterr().out)
    assert returned["cloud_writes"] is False
    document = json.loads(proposal.read_text())
    assert document == {
        "request_id": returned["request_id"],
        "reason": "reviewed future enrollment",
        "expires_at": 1534,
        "operation": {
            "kind": "enrollment.configure",
            "expected_rev": 0,
            "policy": guide.enrollment_policy(organization(tmp_path)),
        },
    }
    assert cli.main(command) == 1
    assert json.loads(proposal.read_text()) == document


def test_wizard_derives_selected_aws_identity_only_after_opt_in(
    monkeypatch, pinned_release, capsys
):
    from opencdr_deploy import guided_wizard as wizard

    class Selected:
        region_name = REGION

        def client(self, service, config, region_name=None):
            if service == "s3":
                assert region_name == REGION
                return self
            assert service == "sts"
            return self

        def head_bucket(self, *, Bucket, ExpectedBucketOwner):
            assert Bucket == f"opencdr-artifacts-{ACCOUNT}-{REGION}"
            assert ExpectedBucketOwner == ACCOUNT
            return {"BucketRegion": REGION}

        def get_caller_identity(self):
            return {"Account": ACCOUNT}

    def connect(*, profile_name):
        assert profile_name == "reviewed"
        return Selected()

    answers = iter(["1", "yes", REGION, "core", ""])
    calls = []

    def discover_once(args):
        calls.append((args.profile, args.account_id, args.region))
        return {"parts": {"core": {"stack": "opencdr-core", "state": "absent"}}}

    monkeypatch.setattr(wizard, "ask", lambda *_: next(answers))
    monkeypatch.setattr(wizard, "release", lambda part, _: (part, PIN))
    monkeypatch.setattr(wizard.boto3, "Session", connect)
    monkeypatch.setattr(guide, "discover", discover_once)
    fields, session = wizard.target_input("core", ["reviewed"])
    assert isinstance(session, Selected)
    assert fields["account_id"] == ACCOUNT
    assert calls == [("reviewed", ACCOUNT, REGION)]
    assert "AWS verified account" in capsys.readouterr().out


def test_wizard_uses_exact_manual_account_when_aws_read_is_declined(monkeypatch, pinned_release):
    from opencdr_deploy import guided_wizard as wizard

    answers = iter(["1", "no", REGION, "core", ACCOUNT, ""])
    monkeypatch.setattr(wizard, "ask", lambda *_: next(answers))
    monkeypatch.setattr(wizard, "release", lambda part, _: (part, PIN))
    monkeypatch.setattr(wizard.boto3, "Session", disallow_session)
    monkeypatch.setattr(guide, "discover", disallow_session)
    fields, session = wizard.target_input("core", ["offline"])
    assert session is None
    assert fields["account_id"] == ACCOUNT
    assert fields["profile"] == "offline"
    assert fields["artifact_bucket"] == f"opencdr-artifacts-{ACCOUNT}-{REGION}"


def test_wizard_resume_dispatches_only_exact_review_and_handles_closed_input(
    tmp_path,
    pinned_release,
    monkeypatch,
):
    from opencdr_deploy import guided_wizard as wizard

    config = standalone(tmp_path)
    output = tmp_path / "plan.json"
    result = guide.plan(config, output)
    args = Namespace(plan=output, plan_sha256=result["plan_sha256"])
    received = []

    def chosen(*_):
        if not received:
            return "prepare Core"
        raise EOFError

    def prepare(approved, validated):
        assert approved.part == "core"
        assert validated == config
        received.append(approved.plan_sha256)
        return {"state": "prepared"}

    monkeypatch.setattr(wizard, "terminal", lambda: None)
    monkeypatch.setattr(wizard, "choose", chosen)
    monkeypatch.setattr(wizard, "ask", lambda *_: "yes")
    monkeypatch.setattr(guide, "prepare", prepare)
    assert wizard.resume(args, config)["plan_sha256"] == args.plan_sha256
    assert received == [args.plan_sha256]


def test_delegated_admin_review_binds_selected_caller_and_original_install(tmp_path, monkeypatch):
    from opencdr_deploy import guided_organization as organization_ops

    config = organization(tmp_path)
    config["core"].update(account_id=MEMBER_ACCOUNT, profile="delegated")
    config["organization"].update(
        call_as="delegated-admin",
        management_profile="management",
        target_account_ids=["444444444444"],
    )
    args = Namespace(plan=tmp_path / "original.json", plan_sha256=PIN)
    scope = organization_ops.delegated_scope(config)
    assert scope["fleet_account_id"] == MEMBER_ACCOUNT
    assert scope["fleet_account_id"] != config["fleet"]["account_id"]
    mutations = []

    def prepare_native(output, **fields):
        assert fields == scope
        guide.private_write(output, {"scope": fields})
        return {"state": "prepared", "plan_sha256": artifacts.sha256(output.read_bytes())}

    def apply_native(**fields):
        mutations.append(fields)
        return {"state": "ready"}

    native = Namespace(plan_stackset_admin=prepare_native, apply_stackset_admin=apply_native)
    monkeypatch.setattr(organization_ops, "native_bootstrap", lambda: native)
    result = organization_ops.prepare(args, config)
    args.review_sha256 = result["review_sha256"]
    with pytest.raises(FleetManagerError, match="original install"):
        organization_ops.apply(Namespace(**{**vars(args), "plan_sha256": TEMPLATE_PIN}), config)
    assert not mutations
    assert organization_ops.apply(args, config)["state"] == "ready"
    assert mutations == [
        {
            "plan": organization_ops.refs(args)[0],
            "plan_sha256": result["native_plan_sha256"],
            "management_profile": "management",
            "fleet_profile": "delegated",
        }
    ]


def test_wizard_cloud_progress_does_not_offer_apply_after_unconfirmed_submission():
    from opencdr_deploy import guided_wizard as wizard

    assert (
        wizard.infrastructure_next(
            "core",
            {
                "state": "unconfirmed",
                "local_apply_recorded": True,
            },
        )
        is None
    )
    assert (
        wizard.infrastructure_next(
            "core",
            {
                "state": "unconfirmed",
                "local_apply_recorded": False,
            },
        )
        == "apply Core"
    )
    assert wizard.infrastructure_next("fleet", {"state": "CREATE_IN_PROGRESS"}) is None
    assert wizard.infrastructure_next("fleet", {"state": "REVIEW_IN_PROGRESS"}) == "apply Fleet"


def test_core_backfill_uses_bound_install_and_explicit_effect_flag(tmp_path, monkeypatch):
    from opencdr_deploy import guided_members

    api = object()
    account = standalone(tmp_path)
    seen = []

    def original_scope(args, config):
        assert config == account
        return api, "exact-stack-id", TEMPLATE_PIN, PIN

    def step(core, **kwargs):
        assert core is api
        assert kwargs["stack_arn"] == "exact-stack-id"
        assert kwargs["plan_sha256"] == PIN
        assert kwargs["template_sha256"] == TEMPLATE_PIN
        assert kwargs["runtime_sha256"] == PIN
        seen.append(kwargs["allow_mutation"])
        return {"state": "planned"}

    monkeypatch.setattr(guided_members, "verified_core_api", original_scope)
    monkeypatch.setattr(guided_members, "guided_backfill_step", step)
    args = Namespace(plan=tmp_path / "original", plan_sha256=PIN, apply=False)
    assert guided_members.backfill(args, account) == {"state": "planned"}
    args.apply = True
    assert guided_members.backfill(args, account) == {"state": "planned"}
    assert seen == [False, True]


def test_wizard_requires_current_native_readback_before_core_registration(
    tmp_path,
    monkeypatch,
):
    from opencdr_deploy import guided_wizard as wizard

    args = Namespace(plan=tmp_path / "original", plan_sha256=PIN)
    account = MEMBER_ACCOUNT
    guide.private_write(guide.companion(args.plan, "member", f"{account}.activation.json"), {})
    guide.private_write(
        guide.companion(
            args.plan,
            "member",
            f"{account}.activation-receipt.json",
        ),
        {"applied": True},
    )
    config = organization(tmp_path)
    member = {"target_account_id": account}
    monkeypatch.setattr(wizard.guided_members, "activation_readback", lambda *_: {"active": False})
    with pytest.raises(FleetManagerError, match="cannot currently be verified"):
        wizard.completed_status(args, config, account, member)
    monkeypatch.setattr(wizard.guided_members, "activation_readback", lambda *_: {"active": True})
    assert wizard.completed_status(args, config, account, member) == "prepare Core registration"


def test_terminal_confirmation_rechecks_exact_document_after_plain_yes(tmp_path, monkeypatch):
    from opencdr_deploy import guided_wizard as wizard

    review = guide.private_write(tmp_path / "review.json", {"mode": "review-first"})
    digest = artifacts.sha256(review.read_bytes())

    def approve_but_edit(*_):
        review.write_text(json.dumps({"mode": "automatic"}))
        return "yes"

    monkeypatch.setattr(wizard, "ask", approve_but_edit)
    with pytest.raises(FleetManagerError, match="digest mismatch"):
        wizard.confirm(review, digest, "Apply reviewed settings")


def test_verified_standalone_connection_is_exact_private_and_never_exports_api_key(
    tmp_path,
    monkeypatch,
    capsys,
):
    from opencdr_deploy import guided_members

    endpoint = "https://abcd123456.execute-api.us-east-1.amazonaws.com/core"
    config = standalone(tmp_path)
    args = Namespace(
        plan=tmp_path / "original.json", plan_sha256=PIN, output=tmp_path / "core.json"
    )
    monkeypatch.setattr(guided_members, "activation_readback", lambda *_: {"active": False})
    with pytest.raises(FleetManagerError, match="Verify the reviewed"):
        guide.connection(args, config)
    assert not args.output.exists()
    monkeypatch.setattr(
        guided_members,
        "activation_readback",
        lambda *_: {
            "active": True,
            "endpoint": endpoint,
            "unused_secret": "never exported",
        },
    )
    result = guide.connection(args, config)
    assert result["console_api_key_route_enabled"] is False
    assert json.loads(args.output.read_text()) == {
        "schema": "opencdr.core-connection/v1",
        "endpoint": endpoint,
        "accountId": ACCOUNT,
        "region": REGION,
        "stage": "core",
    }
    assert args.output.stat().st_mode & 0o777 == 0o600
    assert capsys.readouterr().out == ""


def test_wizard_pins_the_exact_download_and_only_tightens_with_explicit_consent(
    tmp_path,
    monkeypatch,
    capsys,
):
    from opencdr_deploy import guided_wizard as wizard

    downloaded = tmp_path / "fleet bootstrap.json"
    external_id = "opencdr-v1-" + "b" * 64
    original = {
        "bootstrap_role_arn": f"arn:aws:iam::{ACCOUNT}:role/bootstrap",
        "external_id": external_id,
    }
    downloaded.write_bytes(json.dumps(original).encode() + b"\n")
    downloaded.chmod(0o644)
    responses = iter([str(downloaded), "no"])
    monkeypatch.setattr(wizard, "ask", lambda *_: next(responses))
    with pytest.raises(FleetManagerError, match="chmod 600"):
        wizard.bootstrap_input()
    assert downloaded.stat().st_mode & 0o777 == 0o644

    responses = iter([str(downloaded), "yes"])
    monkeypatch.setattr(wizard, "ask", lambda *_: next(responses))
    input_pins = wizard.bootstrap_input()
    assert input_pins == {
        "platform_connection_file": str(downloaded),
        "platform_connection_sha256": artifacts.sha256(downloaded.read_bytes()),
    }
    assert downloaded.stat().st_mode & 0o777 == 0o600
    assert external_id not in json.dumps(input_pins)
    assert external_id not in capsys.readouterr().out
    downloaded.write_text(json.dumps({**original, "external_id": "opencdr-v1-" + "c" * 64}))
    with pytest.raises(FleetManagerError, match="digest mismatch"):
        guide.platform_input(input_pins)


def test_wizard_does_not_follow_download_symlinks(tmp_path, monkeypatch):
    from opencdr_deploy import guided_wizard as wizard

    original = guide.private_write(tmp_path / "original.json", {})
    linked = tmp_path / "linked.json"
    linked.symlink_to(original)
    monkeypatch.setattr(wizard, "ask", lambda *_: str(linked))
    with pytest.raises(FleetManagerError, match="regular file"):
        wizard.bootstrap_input()
    assert original.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    "invalid",
    [
        "https://abcd.execute-api.us-east-1.amazonaws.com/fleet",
        "https://Abcd123456.execute-api.us-east-1.amazonaws.com/fleet",
        "https://abcd123456.execute-api.us-east-1.amazonaws.com/fleet//",
        "https://abcd123456.execute-api.us-east-1.amazonaws.com/fleet?query",
        "https://abcd123456.execute-api.us-east-1.amazonaws.com/fleet#",
        "https://abcd123456.execute-api.us-east-1.amazonaws.com:443/fleet",
        "https://abcd123456.execute-api.us-east-2.amazonaws.com/fleet",
        "https://abcd123456.execute-api.us-east-1.amazonaws.com/core",
    ],
)
def test_console_endpoint_matches_the_strict_host_region_and_stage(invalid):
    reviewed = target(FLEET_ACCOUNT, "fleet")
    with pytest.raises(FleetManagerError, match="canonical regional API"):
        guide.console_connection_endpoint(invalid, reviewed)
    expected = "https://abcd123456.execute-api.us-east-1.amazonaws.com/fleet"
    assert guide.console_connection_endpoint(" " + expected + "/ ", reviewed) == expected


def test_fleet_connection_export_matches_console_wire_and_the_deployed_identity(
    tmp_path,
    monkeypatch,
    capsys,
):
    endpoint = "https://abcde12345.execute-api.us-east-1.amazonaws.com/fleet"
    arn = f"arn:aws:secretsmanager:{REGION}:{FLEET_ACCOUNT}:secret:fleet-abcdef"
    external_id = "opencdr-v1-" + "b" * 64
    bundle = {
        "version": 1,
        "endpoint": endpoint + "/",
        "accountId": FLEET_ACCOUNT,
        "region": REGION,
        "stage": "fleet",
        "externalId": external_id,
        "roleArn": f"arn:aws:iam::{FLEET_ACCOUNT}:role/observer-path/observer",
    }

    class Stack:
        def describe_stack_resource(self, *, StackName, LogicalResourceId):
            assert StackName == "approved-fleet-stack"
            if LogicalResourceId == "PlatformConnectionInvokeRole":
                detail = {"ResourceType": "AWS::IAM::Role", "PhysicalResourceId": "observer"}
            else:
                detail = {
                    "ResourceType": "AWS::SecretsManager::Secret",
                    "PhysicalResourceId": arn,
                }
            return {"StackResourceDetail": detail}

    class PrivateConnection:
        def get_secret_value(self, *, SecretId):
            assert SecretId == arn
            return {"ARN": arn, "SecretString": json.dumps(bundle)}

    monkeypatch.setattr(guide, "read_review", lambda *_: {})
    monkeypatch.setattr(
        guide,
        "verify_stack",
        lambda *_: (
            Stack(),
            {
                "StackId": "approved-fleet-stack",
                "Outputs": [
                    {"OutputKey": "PlatformConnectionSecretArn", "OutputValue": arn},
                    {"OutputKey": "FleetManagerApiUrl", "OutputValue": endpoint},
                ],
            },
            True,
        ),
    )
    monkeypatch.setattr(guide, "own_session", lambda *_: object())
    monkeypatch.setattr(guide, "aws_client", lambda *_: PrivateConnection())
    config = organization(tmp_path)
    args = Namespace(plan=tmp_path / "plan.json", output=tmp_path / "fleet.json")
    for key, invalid in (
        ("externalId", "arbitrary-valid-aws-external-id"),
        ("roleArn", f"arn:aws:iam::{ACCOUNT}:role/observer"),
        ("roleArn", f"arn:aws:iam::{FLEET_ACCOUNT}:role/other-observer"),
        ("roleArn", f"arn:aws:iam::{FLEET_ACCOUNT}:role/" + "x" * 512 + "/observer"),
        ("endpoint", "https://different1.execute-api.us-east-1.amazonaws.com/fleet"),
    ):
        original_value = bundle[key]
        bundle[key] = invalid
        with pytest.raises(FleetManagerError):
            guide.connection(args, config)
        assert not args.output.exists()
        bundle[key] = original_value
    result = guide.connection(args, config)
    assert json.loads(args.output.read_text()) == {**bundle, "endpoint": endpoint}
    assert args.output.stat().st_mode & 0o777 == 0o600
    assert external_id not in json.dumps(result)
    assert external_id not in capsys.readouterr().out

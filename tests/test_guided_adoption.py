import io
import json
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
from botocore.credentials import Credentials
from test_guided_install import (
    ACCOUNT,
    FLEET_ACCOUNT,
    MEMBER_ACCOUNT,
    REGION,
    organization,
    standalone,
)

from opencdr_deploy import artifacts, cli, core_api, deployment_template, fleet_api, guided_adoption
from opencdr_deploy import guided_install as guide
from opencdr_deploy import guided_wizard as wizard

UUID = "00000001-0002-0003-0004-000000000005"
TEMPLATE = {"Resources": {"Api": {"Type": "AWS::ApiGateway::RestApi"}}}
TEMPLATE_PIN = deployment_template.digest(TEMPLATE)


def installation(tmp_path, config, part):
    plan = tmp_path / "original-plan.json"
    guide.private_write(plan, {"schema": guide.PLAN_SCHEMA, "config": config})
    pin = artifacts.sha256(plan.read_bytes())
    target = config[part]
    record = {
        "schema": guide.REVIEW_SCHEMA,
        "plan_sha256": pin,
        "part": part,
        "target": guide.part_scope(target),
        "release_sha256": target["release_sha256"],
    }
    if config["mode"] == "organization" and part == "core":
        stack = f"arn:aws:cloudformation:{REGION}:{MEMBER_ACCOUNT}:stack/StackSet-reviewed/{UUID}"
        record.update(kind="stackset", native_plan_sha256="b" * 64)
        apply = {"kind": "stackset"}
    else:
        stack = guide.stack_prefix(target, guide.stack_name(config, part)) + UUID
        record.update(
            kind="changeset",
            stack_id=stack,
            change_set_name=guide.review_name(pin, part),
            template_sha256=TEMPLATE_PIN,
        )
        apply = {"stack_id": stack}
    review = guide.private_write(guide.companion(plan, part, "review.json"), record)
    guide.private_write(
        guide.companion(plan, part, "apply-started.json"),
        {**apply, "review_sha256": artifacts.sha256(review.read_bytes())},
    )
    return plan, pin, stack


class LocalProviders:
    def __init__(self, monkeypatch, *, part, account, stage, stack, infrastructure_profile):
        self.part = part
        self.account = account
        self.stage = stage
        self.stack = stack
        self.infrastructure_profile = infrastructure_profile
        self.endpoint = f"https://verifiable.execute-api.{REGION}.amazonaws.com/{stage}"
        self.output_key = "CoreApiUrl" if part == "core" else "FleetManagerApiUrl"
        self.template = TEMPLATE
        self.invocation_account = account
        self.status = "CREATE_COMPLETE"
        self.aws_reads = []
        self.api_calls = []
        monkeypatch.setattr(guide.boto3, "Session", self.session)
        monkeypatch.setattr(core_api, "open_request", self.open)
        monkeypatch.setattr(fleet_api, "open_request", self.open)

    def session(self, *, profile_name, region_name):
        assert region_name == REGION
        assert profile_name in (self.infrastructure_profile, "local-observer")

        def client(service, **_kwargs):
            assert profile_name == self.infrastructure_profile
            self.aws_reads.append(service)
            if service == "sts":
                return SimpleNamespace(get_caller_identity=lambda: {"Account": self.account})
            assert service == "cloudformation"
            return self

        return SimpleNamespace(
            client=client,
            get_credentials=lambda: Credentials(profile_name, "fixture-secret-only"),
        )

    def describe_stacks(self, *, StackName):
        assert StackName == self.stack
        return {
            "Stacks": [
                {
                    "StackId": self.stack,
                    "StackStatus": self.status,
                    "Outputs": [{"OutputKey": self.output_key, "OutputValue": self.endpoint}],
                }
            ]
        }

    def get_template(self, *, StackName):
        assert StackName == self.stack
        return {"TemplateBody": json.dumps(self.template)}

    def open(self, request, *, timeout):
        assert "Credential=local-observer/" in request.get_header("Authorization")
        parsed = urlsplit(request.full_url)
        self.api_calls.append((request.get_method(), parsed.path, parsed.query))
        if parsed.path.endswith("/status"):
            identity = {
                "account_id": self.invocation_account,
                "home_region": REGION,
                "stage": self.stage,
            }
            if self.part == "core":
                result = {
                    "product": "OpenCDR Core",
                    "deployment": identity,
                    "management_contract_version": "2.0.0",
                    "capabilities": {"iam_management": True},
                }
            else:
                result = {
                    "product": "OpenCDR Fleet Manager",
                    "deployment": identity,
                    "fleet_contract_version": "1.0.0",
                }
        else:
            result = {"items": []}
        stream = io.BytesIO(json.dumps(result).encode())
        stream.code = 200
        return stream


def command(registry, plan, pin, part="core", *extra):
    return [
        "--registry",
        str(registry),
        "install",
        "adopt",
        "--plan",
        str(plan),
        "--plan-sha256",
        pin,
        "--part",
        part,
        "--name",
        "selected",
        "--operator-profile",
        "local-observer",
        *extra,
    ]


def test_standalone_adoption_and_named_operations_need_only_operator_iam_after_save(
    tmp_path, monkeypatch, capsys
):
    config = standalone(tmp_path)
    plan, pin, stack = installation(tmp_path, config, "core")
    providers = LocalProviders(
        monkeypatch,
        part="core",
        account=ACCOUNT,
        stage="core",
        stack=stack,
        infrastructure_profile="core",
    )
    registry = tmp_path / "deployments.json"
    args = command(registry, plan, pin)
    assert cli.main(args) == 0
    adopted = json.loads(capsys.readouterr().out)
    assert adopted["cloud_writes"] is False
    assert adopted["stack_id"] == stack
    assert adopted["operator_connection_verified"] is True
    entry = cli.load_registry(registry)["deployments"]["selected"]
    assert entry["aws_profile"] == "local-observer"
    assert entry["auth_mode"] == "iam" and entry["access"] == "observer"
    assert "repository" not in entry and "externalId" not in entry
    assert registry.stat().st_mode & 0o777 == 0o600
    assert providers.aws_reads == ["sts", "cloudformation"]

    saved = registry.stat().st_mtime_ns
    assert cli.main(args) == 0
    capsys.readouterr()
    assert registry.stat().st_mtime_ns == saved
    providers.aws_reads.clear()
    selection = ["--registry", str(registry), "--deployment", "selected"]
    assert cli.main([*selection, "status"]) == 0
    assert json.loads(capsys.readouterr().out)["core_status"]["product"] == "OpenCDR Core"
    assert cli.main([*selection, "doctor"]) == 0
    assert json.loads(capsys.readouterr().out)["kind"] == "prebuilt"
    assert cli.main([*selection, "api", "request", "GET", "/settings"]) == 0
    assert json.loads(capsys.readouterr().out) == {"items": []}
    assert providers.api_calls[-1] == ("GET", "/core/management/observer/settings", "")
    assert providers.aws_reads == []
    assert cli.main(["--registry", str(registry), "installations", "list"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["repository"] is None
    with pytest.raises(SystemExit) as error:
        cli.main([*selection, "manage", "settings"])
    assert error.value.code == 2
    assert "needs a Core source checkout" in capsys.readouterr().err


@pytest.mark.parametrize(
    "defect", ["changed-template", "early-stack", "bad-api-identity", "no-apply"]
)
def test_unverified_installations_never_get_a_local_entry(tmp_path, monkeypatch, capsys, defect):
    config = standalone(tmp_path)
    plan, pin, stack = installation(tmp_path, config, "core")
    providers = LocalProviders(
        monkeypatch,
        part="core",
        account=ACCOUNT,
        stage="core",
        stack=stack,
        infrastructure_profile="core",
    )
    registry = tmp_path / "deployments.json"
    if defect == "changed-template":
        providers.template = {"Resources": {}}
    elif defect == "early-stack":
        providers.status = "CREATE_IN_PROGRESS"
    elif defect == "bad-api-identity":
        providers.invocation_account = MEMBER_ACCOUNT
    else:
        guide.companion(plan, "core", "apply-started.json").unlink()
    assert cli.main(command(registry, plan, pin)) == 1
    assert capsys.readouterr().err.startswith("ERROR:")
    assert not registry.exists()
    assert not providers.api_calls or defect == "bad-api-identity"


def test_fleet_adoption_reuses_named_fleet_management_and_preserves_other_entries(
    tmp_path, monkeypatch, capsys
):
    config = organization(tmp_path)
    plan, pin, stack = installation(tmp_path, config, "fleet")
    providers = LocalProviders(
        monkeypatch,
        part="fleet",
        account=FLEET_ACCOUNT,
        stage="fleet",
        stack=stack,
        infrastructure_profile="fleet",
    )
    registry = tmp_path / "deployments.json"
    untouched = {"repository": "/manual/core", "region": REGION, "stage": "old"}
    cli.save_registry(registry, {"version": 1, "deployments": {"previous": untouched}})
    assert cli.main(command(registry, plan, pin, "fleet")) == 0
    assert json.loads(capsys.readouterr().out)["part"] == "fleet"
    saved = cli.load_registry(registry)
    assert saved["deployments"] == {"previous": untouched}
    fleet = saved["fleet_managers"]["selected"]
    assert fleet["api_url"] == providers.endpoint
    assert fleet["aws_profile"] == "local-observer"
    assert fleet["prebuilt"]["stack_id"] == stack
    providers.aws_reads.clear()
    assert cli.main(["--registry", str(registry), "fleet", "status", "--fleet", "selected"]) == 0
    assert "OpenCDR Fleet Manager" in capsys.readouterr().out
    assert providers.aws_reads == []


def test_organization_core_adopts_only_exact_member_receipt_and_scope(
    tmp_path, monkeypatch, capsys
):
    config = organization(tmp_path)
    plan, pin, stack = installation(tmp_path, config, "core")
    registry = tmp_path / "deployments.json"
    providers = LocalProviders(
        monkeypatch,
        part="core",
        account=MEMBER_ACCOUNT,
        stage="core",
        stack=stack,
        infrastructure_profile="member-reader",
    )
    receipt = guide.private_write(
        guide.companion(plan, "core", "stackset-receipt.json"), {"original": "operation"}
    )

    def verify(member, original_config, original_record):
        assert original_config == config
        assert original_record["native_plan_sha256"] == "b" * 64
        assert member.target_account_id == MEMBER_ACCOUNT
        assert member.profile == "member-reader"
        assert member.stackset_receipt == receipt
        assert member.stackset_receipt_sha256 == artifacts.sha256(receipt.read_bytes())
        return stack, {
            "stackset_plan": guide.companion(plan, "core", "stackset.json"),
            "stackset_plan_sha256": "b" * 64,
        }

    monkeypatch.setattr(guide, "verified_member", verify)
    monkeypatch.setattr(
        guided_adoption.stackset_deploy,
        "read_plan",
        lambda *_: {"artifact": {"template_sha256": TEMPLATE_PIN}},
    )
    scoped = command(
        registry,
        plan,
        pin,
        "core",
        "--target-account-id",
        MEMBER_ACCOUNT,
        "--profile",
        "member-reader",
    )
    outside = scoped.copy()
    outside[outside.index(MEMBER_ACCOUNT)] = FLEET_ACCOUNT
    assert cli.main(outside) == 1
    assert "reviewed member account" in capsys.readouterr().err
    assert not providers.aws_reads and not registry.exists()
    assert cli.main(scoped) == 0
    assert json.loads(capsys.readouterr().out)["account_id"] == MEMBER_ACCOUNT
    assert cli.load_registry(registry)["deployments"]["selected"]["prebuilt"]["stack_id"] == stack


def test_name_collision_preserves_existing_record_and_snapshot_protects_races(
    tmp_path, monkeypatch, capsys
):
    config = standalone(tmp_path)
    plan, pin, stack = installation(tmp_path, config, "core")
    LocalProviders(
        monkeypatch,
        part="core",
        account=ACCOUNT,
        stage="core",
        stack=stack,
        infrastructure_profile="core",
    )
    path = tmp_path / "deployments.json"
    cli.save_registry(path, {"version": 1, "deployments": {"selected": {"stage": "existing"}}})
    original = path.read_bytes()
    assert cli.main(command(path, plan, pin)) == 1
    assert "Choose a new name" in capsys.readouterr().err
    assert path.read_bytes() == original

    first = cli.load_registry(path)
    second = cli.load_registry(path)
    first["deployments"]["first"] = {"stage": "approved"}
    second["deployments"]["second"] = {"stage": "approved"}
    cli.save_registry(path, first)
    with pytest.raises(cli.DeployError, match="registry changed"):
        cli.save_registry(path, second)
    assert set(cli.load_registry(path)["deployments"]) == {"selected", "first"}


def test_wizard_offers_optional_local_observer_without_changing_console_handoff(
    tmp_path, monkeypatch, capsys
):
    config = standalone(tmp_path)
    plan, pin, stack = installation(tmp_path, config, "core")
    providers = LocalProviders(
        monkeypatch,
        part="core",
        account=ACCOUNT,
        stage="core",
        stack=stack,
        infrastructure_profile="core",
    )
    args = SimpleNamespace(plan=plan, plan_sha256=pin)
    registry = tmp_path / "deployments.json"
    monkeypatch.setattr(
        guide, "status", lambda *_: {"parts": {"core": {"deployment_verified": True}}}
    )
    monkeypatch.setattr(wizard, "completed_status", lambda *_: None)
    monkeypatch.setattr(wizard, "terminal", lambda: None)
    guide.private_write(
        guide.companion(plan, "member", f"{ACCOUNT}.backfill-receipt.json"), {"job_id": "backfill"}
    )
    choose_options = iter(["save a local operator connection", "exit"])

    def choose(_label, options):
        assert "save a local operator connection" in options
        assert "export Core connection" in options
        return next(choose_options)

    monkeypatch.setattr(wizard, "choose", choose)
    monkeypatch.setattr(wizard, "ask", lambda *_: "selected")
    monkeypatch.setattr(wizard, "selected_profile", lambda _: "local-observer")

    def local_session(**kwargs):
        if not kwargs:
            return SimpleNamespace(available_profiles=["local-observer"])
        return providers.session(**kwargs)

    monkeypatch.setattr(guide.boto3, "Session", local_session)
    assert wizard.resume(args, config, registry_path=registry) == {
        "plan": str(plan),
        "plan_sha256": pin,
    }
    assert cli.load_registry(registry)["deployments"]["selected"]["access"] == "observer"
    assert not guide.companion(plan, "core", "connection.json").exists()
    assert "observer access" in capsys.readouterr().out

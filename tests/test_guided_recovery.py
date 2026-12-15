"""One successful account, two ZIP failures. No AWS credentials or network."""

from argparse import Namespace
from base64 import b64encode
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import test_guided_failed_rollout as failed
from test_core_recovery_import import _fixtures
from test_guided_failed_rollout import rollout as rollout_fixture
from test_stackset_deploy import ADMIN, REGION, cf_error, release

from opencdr_deploy import guided_execution as execution
from opencdr_deploy import guided_install as guide
from opencdr_deploy import guided_recovery as flow
from opencdr_deploy import stackset_activation as activation
from opencdr_deploy import stackset_recovery as evidence
from opencdr_deploy.fleet_api import FleetManagerError

rollout = rollout_fixture


@pytest.fixture
def staged(monkeypatch, request):
    # Reuse original delegated CREATE history with the supported prod template shape.
    organization = failed.organization

    def config_for(base):
        config = organization(base)
        config["core"]["stage"] = "prod"
        return config

    def resources(template):
        original = _fixtures()["template"]
        del template["Resources"]["Data"]
        for key, row in original["Resources"].items():
            if row["Type"] in ("AWS::DynamoDB::Table", "AWS::S3::Bucket"):
                template["Resources"][key] = row

    monkeypatch.setattr(failed, "organization", config_for)
    monkeypatch.setattr(failed, "_resources", resources)
    monkeypatch.setattr(
        failed, "release", lambda path, mutate: release(path, "1.3.1", mutate=mutate)
    )
    original = request.getfixturevalue("rollout")
    admin = original.admin
    scope = original.native["scope"]
    monkeypatch.setattr(flow.restore, "RELEASE", original.native["artifact"]["manifest_sha256"])
    pin = flow.deploy.sha256(original.plan.read_bytes())
    config = guide.read_plan(original.plan, pin)
    profiles = {
        ADMIN: "core",
        original.first_id: "first-member",
        original.second_id: "second-member",
    }
    args = Namespace(
        plan=original.plan, plan_sha256=pin, approved_member_profiles=profiles, output=None
    )
    review = guide.read_review(args, "core", config)
    native = guide.native_args(args, config, review)
    monkeypatch.setattr(guide, "fleet_verified", lambda *_: review["fleet_core_read_roles"])
    monkeypatch.setattr(flow.deploy, "require_unlocked", Mock())
    monkeypatch.setattr(flow.deploy, "check_runtime_access", Mock())
    cfn = admin.cfn
    cfn.get_template.return_value = {"TemplateBody": admin.current["TemplateBody"]}

    def detail(*, StackInstanceAccount, **kw):
        for instance in admin.instances:
            if instance["Account"] == StackInstanceAccount:
                return {"StackInstance": deepcopy(instance)}
        raise cf_error("StackInstanceNotFoundException")

    cfn.describe_stack_instance.side_effect = detail
    art, template, runtime, body = flow.deploy.source_template(
        native.directory, original.native["artifact"]["manifest_sha256"], scope
    )
    for a, profile in profiles.items():
        session = flow.deploy.client_session(profile, scope | {"account_id": a}, None)
        session.region_name = REGION
        session.client("sts", config=flow.deploy.CONFIG).get_caller_identity.return_value.update(
            UserId="AROA12345678901234567:session"
        )
        s3 = session.client("s3", config=flow.deploy.CONFIG)
        monkeypatch.setattr(s3, "head_object", admin.head)
    for name, value in (("runtime", runtime), ("template", body)):
        admin.uploaded[art[name + "_key"]] = {
            "Body": value,
            "ChecksumSHA256": b64encode(bytes.fromhex(art[name + "_sha256"])).decode(),
            "ServerSideEncryption": "AES256",
        }
    monkeypatch.setattr(
        flow.Recovery, "_roles", lambda self, _: dict.fromkeys(self.failed, "pinned")
    )
    storage = {a: _fixtures()["inventory"] for a in profiles if a != ADMIN}
    inventory = Mock(side_effect=lambda session, **kw: deepcopy(storage[kw["account"]]))
    monkeypatch.setattr(flow.recovery_storage, "inventory", inventory)
    monkeypatch.setattr(flow.recovery_storage, "verify_attached", Mock())
    prepare = Mock(return_value=None)
    monkeypatch.setattr(flow.access, "recovery_prepare", prepare)
    ensure = Mock(side_effect=lambda *args, **kw: args[-1]())
    monkeypatch.setattr(flow.access, "recovery_ensure", ensure)
    monkeypatch.setattr(flow.wizard, "ask", Mock(return_value="yes"))
    response = SimpleNamespace(
        args=args,
        config=config,
        profiles=profiles,
        current=original.current,
        admin=admin,
        failed=sorted(storage),
        storage=storage,
        ensure=ensure,
        prepare=prepare,
        receipt=guide.companion(args.plan, "core", "stackset-receipt.json"),
        native=native,
        plan=original.native,
        template=template,
        inventory=inventory,
        ids={r["Account"]: r["StackId"] for r in admin.instances},
        changes=[],
        restored={},
        lost=False,
        entered=[],
    )
    response.recover = lambda: flow.run(args, config, profiles, original.current, lambda *_: None)
    return response


@pytest.fixture
def connected(staged, monkeypatch):
    """Mock external member changes; use the real rejoin and receipt validators."""
    env = staged
    admin = env.admin
    history = {env.plan["plan_id"]: deepcopy(admin.results)}
    admin.cfn.list_stack_set_operation_results.side_effect = lambda OperationId, **kw: {
        "Summaries": history[OperationId]
    }
    previous = deepcopy(admin.instances)
    when = datetime.now(UTC).isoformat()

    def advance(session, target, *, template, journal, approve, recheck):
        account = target["account_id"]
        assert account in env.failed and target["stage"] == "prod"
        if account not in env.restored:
            assert approve(
                target
                | {
                    "action": "execute",
                    "phase": "import",
                    "effect": "Reattach",
                    "storage": target["inventory"],
                }
            )
            recheck()
            stack = (
                f"arn:aws:cloudformation:{REGION}:{account}:stack/{target['stack_name']}/"
                "11111111-2222-3333-4444-555555555555"
            )
            env.restored[account] = stack
            env.changes.append(account)
        return {"state": "verified", "stack_id": env.restored[account]}

    def stack(_, spec):
        return env.restored.get(spec["account_id"])

    monkeypatch.setattr(flow.restore, "advance", advance)
    monkeypatch.setattr(flow.restore, "updated_stack", stack)
    monkeypatch.setattr(flow.restore, "imported_stack", stack)
    monkeypatch.setattr(flow.restore, "updated_at", lambda *_: when)
    monkeypatch.setattr(flow.restore, "verify_updated", lambda s, spec, **kw: stack(s, spec))

    def complete(action, request):
        response = admin.submit(action, request)
        op = request["OperationId"]
        admin.operations[op].update(Status="SUCCEEDED")
        history[op] = [{"Account": a, "Region": REGION, "Status": "SUCCEEDED"} for a in env.failed]
        return response

    def detach(**request):
        env.changes.append("detach")
        assert request["RetainStacks"] is True
        assert request["DeploymentTargets"]["Accounts"] == env.failed
        result = complete("DELETE", request)
        admin.operations[result["OperationId"]].update(
            RetainStacks=True, DeploymentTargets=request["DeploymentTargets"]
        )
        admin.instances = [r for r in previous if r["Account"] == ADMIN]
        if env.lost:
            raise cf_error("RequestTimeout")
        return result

    def attach(**request):
        env.changes.append("import")
        assert request["StackIds"] == [env.restored[a] for a in env.failed]
        result = complete("CREATE", request)
        for row in previous:
            account = row["Account"]
            if account != ADMIN:
                admin.instances.append(
                    row
                    | {
                        "LastOperationId": result["OperationId"],
                        "Status": "CURRENT",
                        "StackInstanceStatus": {"DetailedStatus": "SUCCEEDED"},
                        "StackId": env.restored[account],
                    }
                )
        return result

    monkeypatch.setattr(admin.cfn, "delete_stack_instances", detach)
    monkeypatch.setattr(admin.cfn, "import_stacks_to_stack_set", attach)
    return env


def _wizard(env, monkeypatch):
    cohort = {"region": REGION, "members": env.profiles, "config": env.config}
    parent = {
        "cohorts": [cohort],
        "requested_regions": [REGION],
        "topology": "regional",
        "excluded": [],
        "forwarding": [],
    }
    monkeypatch.setattr(execution.regional, "checked_cohort", lambda *_: (env.args, env.config))
    monkeypatch.setattr(
        execution, "_member", lambda child, cfg, row: env.entered.append(row["account_id"])
    )
    # The synthetic Fleet side has no separate stack. Keep actual Core status reads.
    real = guide.status

    def status(*a):
        result = real(*a)
        result["parts"]["fleet"] = {"deployment_verified": True}
        return result

    monkeypatch.setattr(guide, "status", status)
    return execution.run(env.args, parent)


def test_regional_resume_rejoins_only_failed_then_verifies_every_account(connected, monkeypatch):
    env = connected
    before = env.args.plan.read_bytes()
    result = _wizard(env, monkeypatch)
    assert result["setup"] == "complete"
    assert env.changes == [*env.failed, "detach", "import"]
    assert env.entered == list(env.profiles)
    assert env.args.plan.read_bytes() == before
    assert env.ensure.call_count == flow.wizard.ask.call_count == 1
    assert env.admin.operations[env.plan["plan_id"]]["Status"] == "FAILED"
    receipt, pin = guide.read_pinned_json(env.receipt, private=True)
    assert receipt["recovery"]["restored"] == env.restored
    assert not receipt["runtime_verified"]
    proof = activation.verify_deployment(
        deployment_plan=env.native.plan,
        deployment_plan_sha256=env.native.plan_sha256,
        receipt=env.receipt,
        receipt_sha256=pin,
        admin_profile="core",
    )
    for a, stack in (env.ids | env.restored).items():
        assert proof.member_arn(a, REGION) == stack
    assert guide.status(env.args, env.config)["parts"]["core"]["deployment_verified"]


@pytest.mark.parametrize("field,value", [("tags", "unconfirmed"), ("exists", False)])
def test_unverified_ownership_stops_all_writes(staged, monkeypatch, capsys, field, value):
    env = staged
    env.storage[env.failed[-1]][0][field] = value
    result = _wizard(env, monkeypatch)
    output = capsys.readouterr().out
    assert "reviewed-archivebucket" in output and "Recovery paused before AWS changes" in output
    assert result["setup"] == "partial" and not env.entered and not env.receipt.exists()
    assert "Original deployment succeeded" in output
    assert output.count("Original deployment failed") == 2
    assert env.inventory.call_count == 2
    env.prepare.assert_not_called()
    env.ensure.assert_not_called()
    flow.wizard.ask.assert_not_called()


def test_decline_or_interrupted_approval_is_never_a_write(staged):
    env = staged
    flow.wizard.ask.return_value = "no"
    with pytest.raises(FleetManagerError, match="No approval"):
        env.recover()
    approved = evidence.path(env.args.plan, "approved")
    assert not approved.exists()
    candidate = next(env.args.plan.parent.glob("*.core.recovery-candidate-*.json"))
    guide.private_write(evidence.path(env.args.plan, "review"), guide.read_json(candidate))
    with pytest.raises(FleetManagerError, match="No approval"):
        env.recover()
    assert not approved.exists()
    env.ensure.assert_not_called()


def test_lost_detach_response_reconciles_and_never_resubmits(connected):
    env = connected
    env.lost = True
    with pytest.raises(FleetManagerError, match="unconfirmed"):
        env.recover()
    assert not env.receipt.exists()
    assert env.changes == [*env.failed, "detach"]
    env.recover()
    assert env.changes == [*env.failed, "detach", "import"]
    assert env.ensure.call_count == flow.wizard.ask.call_count == 1


@pytest.mark.parametrize("drift", ["healthy", "inventory", "instance", "zip", "approval"])
def test_change_after_approval_stops_before_package_write(staged, drift):
    env = staged

    def change(*_):
        if drift == "healthy":
            env.admin.cfn.describe_stacks.return_value["Stacks"][0]["StackStatus"] = (
                "UPDATE_COMPLETE"
            )
        if drift == "inventory":
            env.storage[env.failed[-1]][-1]["tags"] = "unconfirmed"
        if drift == "instance":
            env.admin.instances[0]["LastOperationId"] = "another"
        if drift == "zip":
            next(iter(env.admin.uploaded.values()))["Body"] = b""
        if drift == "approval":
            guide.private_write(
                evidence.path(env.args.plan, "approved"), {"review_sha256": "0" * 64}
            )
        return "yes"

    flow.wizard.ask.side_effect = change
    with pytest.raises((FleetManagerError, OSError)):
        env.recover()
    env.ensure.assert_not_called()
    assert not env.receipt.exists()


@pytest.mark.parametrize("field", ["last_updated", "membership", "grant", "later_operation"])
def test_changed_proof_or_operation_never_unlocks_activation(connected, field):
    env = connected
    env.recover()
    if field == "last_updated":
        proof = guide.read_json(env.receipt, private=True)
        proof["recovery"]["last_updated"][env.failed[0]] = datetime.now(UTC).isoformat()
        env.receipt.write_bytes(guide.encode(proof))
    if field == "membership":
        env.admin.instances[-1]["StackId"] = env.ids[env.failed[-1]]
    if field == "later_operation":
        env.admin.operations["other"] = {"OperationId": "other", "Status": "SUCCEEDED"}
    if field == "grant":
        evidence.path(env.args.plan, "approved").write_text("{}")
    assert not guide.status(env.args, env.config)["parts"]["core"]["deployment_verified"]


def test_expired_approval_cannot_authorize_rejoin(connected, monkeypatch):
    env = connected
    change = flow.restore.advance

    class Later(datetime):
        @classmethod
        def now(cls, zone):
            return datetime.now(zone) + timedelta(hours=25)

    def wrapped(*a, **kw):
        result = change(*a, **kw)
        if len(env.restored) == 2:
            monkeypatch.setattr(flow, "datetime", Later)
        return result

    monkeypatch.setattr(flow.restore, "advance", wrapped)
    with pytest.raises(FleetManagerError, match="expired"):
        env.recover()
    assert env.changes == env.failed


@pytest.mark.parametrize("drift", ["none", "revision", "scope", "storage", "lock"])
def test_recovered_member_read_before_backfill(connected, monkeypatch, drift):
    env = connected
    env.recover()
    account = env.failed[0]
    stack_id = env.restored[account]
    receipt, pin = guide.read_pinned_json(env.receipt, private=True)
    stamp = receipt["recovery"]["last_updated"][account]
    live = {
        "StackId": stack_id,
        "StackName": stack_id.split("/")[1],
        "StackStatus": "UPDATE_COMPLETE",
        "LastUpdatedTime": datetime.fromisoformat(stamp),
        "Parameters": deepcopy(env.admin.current["Parameters"]),
    }
    args = Namespace(
        **vars(env.args),
        profile=env.profiles[account],
        target_account_id=account,
        stackset_receipt=env.receipt,
        stackset_receipt_sha256=pin,
    )
    record = guide.read_review(args, "core", env.config)
    member = flow.deploy.client_session(
        args.profile, env.plan["scope"] | {"account_id": account}, None
    )
    monkeypatch.setattr(guide, "own_session", lambda *_: member)
    cfn = member.client("cloudformation", config=flow.deploy.CONFIG)
    cfn.get_template.return_value = {"TemplateBody": env.template}
    cfn.describe_stacks.return_value = {"Stacks": [live]}
    verify = flow.recovery_storage.verify_attached
    verify.reset_mock()
    if drift == "revision":
        live["LastUpdatedTime"] += timedelta(seconds=1)
    if drift == "scope":
        live["Parameters"][0]["ParameterValue"] = "wrong"
    if drift == "storage":
        verify.side_effect = FleetManagerError("different storage")
    if drift == "lock":
        flow.deploy.require_unlocked.side_effect = FleetManagerError("locked")
    if drift != "none":
        with pytest.raises(FleetManagerError):
            guide.verified_member(args, env.config, record)
        return
    assert guide.verified_member(args, env.config, record)[0] == stack_id
    verify.assert_called_once()
    assert verify.call_args.kwargs["original_stack_id"] == env.ids[account]
    refs = {
        "deployment_plan": str(env.native.plan),
        "deployment_plan_sha256": env.native.plan_sha256,
        "receipt": str(env.receipt),
        "receipt_sha256": pin,
    }
    target = activation.verify_activation(
        refs=refs,
        directory=env.native.directory,
        release_sha256=env.config["core"]["release_sha256"],
        stack_id=stack_id,
        account_id=account,
        region=REGION,
        profile=args.profile,
        admin_profile="core",
        member_session=member,
    )
    assert not target.allow_updated and target.recovered_at == stamp
    target.verify_member_template(live, env.template)
    assert verify.call_count == 2
    live["LastUpdatedTime"] += timedelta(seconds=2)
    with pytest.raises(FleetManagerError):
        target.verify_member_template(live, env.template)


def test_tampered_backfill_receipt_not_reused(connected, monkeypatch):
    env = connected
    env.recover()
    account = env.failed[0]
    path = guide.companion(env.args.plan, "member", account + ".backfill-receipt.json")
    state = {"state": "completed", "retained_scan_verified": True, "job_id": "previous"}
    guide.private_write(path, state)
    read = Mock(return_value=state | {"job_id": "current"})
    monkeypatch.setattr(execution.guided_members, "backfill", read)
    with pytest.raises(FleetManagerError, match="recovered physical stack"):
        execution._backfill(env.args, env.config, {"account": account, "member": {}})
    assert not read.call_args.args[0].apply

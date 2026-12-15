"""One exclusive retry for only the detached members, with synthetic AWS responses."""

from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import test_stackset_rejoin as fixtures
from botocore.exceptions import ReadTimeoutError
from botocore.validate import validate_parameters
from test_stackset_deploy import ADMIN, REGION, SET_ID, args_for, release
from test_stackset_managed_roles import EXEC_ROLE

from opencdr_deploy import guided_install as guide
from opencdr_deploy import partial_core_retry as retry
from opencdr_deploy import partial_core_stackset as detach
from opencdr_deploy import stackset_activation, stackset_recovery
from opencdr_deploy import stackset_deploy as deploy
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.guided_recovery import Recovery


class _Fixture(fixtures.Rollout):
    def __init__(self, path):
        super().__init__(path)
        scope = self.native["scope"]
        self.base = path / "installation.json"
        self.journal = stackset_recovery.path(self.base, "reset")
        self.current["Tags"] = [
            {"Key": k, "Value": v}
            for k, v in deploy.owned_tags(self.artifact, scope, self.op, self.op).items()
        ]
        for result in self.results[self.op]:
            if result["Account"] in self.failed:
                result["StatusReason"] = "S3 GetObject AccessDenied"
        native = guide.private_write(path / "native.json", self.native)
        pin = deploy.sha256(guide.encode(self.native))
        self.review = {
            "schema": stackset_recovery.REVIEW,
            "storage": {a: [] for a in self.failed},
            "reset": {
                "schema": "opencdr.failed-core-reset/v1",
                "items": {a: [] for a in self.failed},
            },
            "original_stacks": dict(self.original),
            "original_operation_id": self.op,
            "stack_set_arn": self.arn,
            "failed": list(self.failed),
            "role_name": EXEC_ROLE,
            "identities": dict.fromkeys(self.members, "synthetic"),
            "plan_sha256": "b" * 64,
            "native_plan_sha256": pin,
            "original_review_sha256": "c" * 64,
            "cleanup": "reviewed",
        }
        self.live = {}
        self.templates = {}
        for a in self.members:
            for stack in [self.original[a]] + ([self.restored[a]] if a in self.failed else []):
                deleted = stack == self.original[a] and a in self.failed
                self.live[stack] = {
                    "StackId": stack,
                    "StackName": stack.split("/")[1],
                    "StackStatus": "DELETE_COMPLETE" if deleted else "CREATE_COMPLETE",
                    "Parameters": deepcopy(self.current["Parameters"]),
                }
                self.templates[stack] = deepcopy(self.template)
        self.agent = SimpleNamespace(
            plan=self.native,
            scope=scope,
            region=REGION,
            arn=self.arn,
            failed=self.failed,
            native=SimpleNamespace(plan=native, plan_sha256=pin, profile="synthetic"),
            identities=self.review["identities"],
            claim={"review_sha256": "c" * 64},
            child=SimpleNamespace(plan_sha256="b" * 64),
            template=self.template,
            sessions={a: self.member(a) for a in self.members},
            cfn=self.cfn,
        )
        self.agent._live = lambda: stackset_recovery.original(
            self.agent.native, self.native, self.session, self.arn
        )[0]
        self.agent._healthy = lambda stacks: Recovery._healthy(self.agent, stacks)
        self.check = Mock(return_value=True)
        self.cfn.create_stack_instances.side_effect = self.create_members

    def member(self, account):
        client = Mock(spec_set=["describe_stacks", "get_template"])

        def stack(*, StackName):
            assert f":{account}:stack/" in StackName
            return {"Stacks": [deepcopy(self.live[StackName])]}

        client.describe_stacks.side_effect = stack
        client.get_template.side_effect = lambda StackName, **kw: {
            "TemplateBody": deepcopy(self.templates[StackName])
        }
        return SimpleNamespace(
            region_name=REGION, client=lambda name, config: {"cloudformation": client}[name]
        )

    def create_members(self, **kw):
        validate_parameters(kw, fixtures.MODEL.operation_model("CreateStackInstances").input_shape)
        assert retry.claimed(self.journal) and not retry.completed(self.journal)
        assert self.check.called
        result = self.complete("CREATE", kw)
        operation = self.operations[kw["OperationId"]]
        operation["DeploymentTargets"] = deepcopy(kw["DeploymentTargets"])
        operation["OperationPreferences"].pop("ConcurrencyMode")
        operation["OperationPreferences"]["RegionOrder"] = []
        for a in kw["DeploymentTargets"]["Accounts"]:
            self.instances.append(
                self.instance(a, self.restored[a], kw["OperationId"], "SUCCEEDED")
            )
        return result

    def run(self):
        return retry.retry(self.agent, self.review, check=self.check, journal=self.journal, poll=0)

    def confirm(self):
        return retry.verify(self.agent, self.review, journal=self.journal)

    def result(self):
        return retry.verify_result(self.cfn, self.native, self.arn, self.review)

    @property
    def retry_id(self):
        return retry.operation_id(self.review)


@pytest.fixture
def aws(tmp_path, monkeypatch):
    monkeypatch.setattr(fixtures, "release", lambda path: release(path, version="1.3.1"))
    monkeypatch.setattr(
        fixtures, "args_for", lambda artifact, **kw: args_for(artifact, stage="prod", **kw)
    )
    provider = _Fixture(tmp_path)
    detach.run(
        provider.agent,
        provider.review,
        check=lambda phase: phase == "failed",
        journal=provider.journal,
        poll=0,
    )
    provider.cfn.create_stack_instances.assert_not_called()
    return provider


def test_one_serial_intersection_and_no_write_on_revalidation(aws):
    untouched = deepcopy(aws.instances)
    assert aws.run() == aws.restored
    expected = deploy.sha256(guide.encode(aws.review))
    assert aws.retry_id == "ocdr-retry-failed-" + expected[:32]
    assert retry.completed(aws.journal)
    before = {p: p.read_bytes() for p in aws.journal.parent.glob("*reset*.json")}
    assert aws.run() == aws.confirm() == aws.result() == aws.restored
    assert before == {p: p.read_bytes() for p in aws.journal.parent.glob("*reset*.json")}
    assert all(not p.stat().st_mode & 0o077 for p in before)
    assert [r for r in aws.instances if r["Account"] == ADMIN] == untouched
    assert aws.operations[aws.op]["Status"] == "FAILED"
    aws.check.assert_called_once_with()
    aws.cfn.create_stack_instances.assert_called_once_with(
        StackSetName=SET_ID,
        CallAs="DELEGATED_ADMIN",
        Regions=[REGION],
        OperationId=aws.retry_id,
        OperationPreferences=deploy.PREFERENCES,
        DeploymentTargets={
            "AccountFilterType": "INTERSECTION",
            "Accounts": aws.failed,
            "OrganizationalUnitIds": sorted(aws.parents[a] for a in aws.failed),
        },
    )
    aws.cfn.delete_stack_instances.assert_called_once()
    aws.cfn.create_stack_set.assert_not_called()
    aws.cfn.update_stack_set.assert_not_called()
    aws.cfn.import_stacks_to_stack_set.assert_not_called()
    aws.s3.put_object.assert_not_called()


@pytest.mark.parametrize("value", [False, None, 1, "yes"])
def test_external_check_requires_explicit_true_before_claim(aws, value):
    aws.check.return_value = value
    with pytest.raises(FleetManagerError):
        aws.run()
    assert not retry.claimed(aws.journal)
    aws.cfn.create_stack_instances.assert_not_called()


@pytest.mark.parametrize(
    "drift",
    [
        "review",
        "changed-during-check",
        "healthy",
        "already-attached",
        "old-stack",
        "extra-op",
        "wrong-owner",
        "lost-receipt",
        "original-outcome",
        "role",
        "new-profile",
    ],
)
def test_mismatched_or_unverified_detach_stops_before_submission(aws, drift):
    a = aws.failed[0]
    if drift == "review":
        aws.review["failed"] = [ADMIN, a]
    elif drift == "changed-during-check":

        def change():
            aws.review["cleanup"] = "changed"
            return True

        aws.check.side_effect = change
    elif drift == "healthy":
        aws.instances[0]["LastOperationId"] = "new"
    elif drift == "already-attached":
        aws.instances.append(aws.instance(a, aws.original[a], aws.op, "FAILED"))
    elif drift == "old-stack":
        aws.live[aws.original[a]]["StackStatus"] = "CREATE_COMPLETE"
    elif drift == "extra-op":
        aws.operations["new"] = {"OperationId": "new", "Status": "SUCCEEDED"}
    elif drift == "wrong-owner":
        aws.review["original_stacks"][a] = aws.original[ADMIN]
    elif drift == "lost-receipt":
        Path(f"{aws.journal}.failed.done.json").write_text("{}")
    elif drift == "original-outcome":
        aws.results[aws.op][-1]["Status"] = "SUCCEEDED"
    elif drift == "role":
        aws.current["ExecutionRoleName"] = "stacksets-exec-" + "f" * 32
    else:
        aws.agent.child.plan_sha256 = "e" * 64
    with pytest.raises(FleetManagerError):
        aws.run()
    assert not retry.claimed(aws.journal)
    aws.cfn.create_stack_instances.assert_not_called()


@pytest.mark.parametrize("phase", ["before", "after", "wrong-ack"])
def test_unknown_submission_never_dispatches_again(aws, phase):
    def interrupted(**kw):
        if phase != "before":
            aws.create_members(**kw)
        if phase == "wrong-ack":
            return {"OperationId": "other"}
        raise ReadTimeoutError(endpoint_url="https://private.invalid/")

    aws.cfn.create_stack_instances.side_effect = interrupted
    with pytest.raises(FleetManagerError) as error:
        aws.run()
    assert "private" not in str(error.value)
    assert retry.claimed(aws.journal) and not retry.completed(aws.journal)
    with pytest.raises(FleetManagerError):
        aws.confirm()
    assert not retry.completed(aws.journal)
    if phase == "before":
        with pytest.raises(FleetManagerError):
            aws.run()
    else:
        assert aws.run() == aws.confirm() == aws.restored
    aws.cfn.create_stack_instances.assert_called_once()
    aws.check.assert_called_once_with()


@pytest.mark.parametrize(
    "fault",
    [
        "template",
        "parameters",
        "updated",
        "healthy",
        "different-stack",
        "changed-review",
        "done",
        "submit",
        "detach-record",
    ],
)
def test_fresh_live_templates_and_durable_pins_are_required_for_every_read(aws, fault):
    assert aws.run() == aws.restored
    stack = aws.restored[aws.failed[0]]
    if fault == "template":
        aws.templates[stack]["Description"] = "different"
    elif fault == "parameters":
        aws.live[stack]["Parameters"][0]["ParameterValue"] = "other"
    elif fault == "updated":
        aws.live[stack]["StackStatus"] = "UPDATE_COMPLETE"
    elif fault == "healthy":
        aws.live[aws.original[ADMIN]]["StackStatus"] = "UPDATE_IN_PROGRESS"
    elif fault == "different-stack":
        aws.live[stack]["StackId"] = aws.original[aws.failed[0]]
    elif fault == "changed-review":
        aws.review["cleanup"] = "changed"
    elif fault == "detach-record":
        Path(f"{aws.journal}.failed.done.json").write_text("{}")
    else:
        Path(f"{aws.journal}.retry.{fault}.json").write_text("{}")
    for check in (aws.confirm, aws.run):
        with pytest.raises(FleetManagerError):
            check()
    aws.cfn.create_stack_instances.assert_called_once()


@pytest.mark.parametrize(
    "fault",
    [
        "extra-operation",
        "original-result",
        "detach",
        "status",
        "mode",
        "count",
        "region",
        "set",
        "op-name",
        "targets",
        "filter",
        "ou",
        "accounts-url",
        "result",
        "result-duplicate",
        "result-region",
        "result-ou",
        "healthy-id",
        "healthy-operation",
        "old-stack",
        "foreign",
        "override",
        "drift",
        "wrong-operation",
        "incomplete",
        "hidden-detail",
        "missing",
        "tag",
        "parameter",
        "current-template",
    ],
)
def test_standalone_receipt_revalidation_checks_all_three_operations_and_roster(aws, fault):
    aws.run()
    operation = aws.operations[aws.retry_id]
    target = operation["DeploymentTargets"]
    prefs = operation["OperationPreferences"]
    results = aws.results[aws.retry_id]
    healthy, new = aws.instances[0], aws.instances[1]
    if fault == "extra-operation":
        aws.operations["other"] = {"OperationId": "other", "Status": "SUCCEEDED"}
    elif fault == "original-result":
        aws.results[aws.op][0]["Status"] = "FAILED"
    elif fault == "detach":
        aws.operations[detach.operation_id(aws.review)]["RetainStacks"] = False
    elif fault == "status":
        operation["Status"] = "FAILED"
    elif fault == "mode":
        prefs["ConcurrencyMode"] = "SOFT_FAILURE_TOLERANCE"
    elif fault == "count":
        prefs["MaxConcurrentCount"] = True
    elif fault == "region":
        prefs["RegionOrder"] = ["eu-west-1"]
    elif fault == "set":
        operation["StackSetId"] = "other"
    elif fault == "op-name":
        operation["Action"] = "UPDATE"
    elif fault == "targets":
        target["Accounts"].append(ADMIN)
    elif fault == "filter":
        target["AccountFilterType"] = "NONE"
    elif fault == "ou":
        target["OrganizationalUnitIds"] = [aws.parents[ADMIN]]
    elif fault == "accounts-url":
        target["AccountsUrl"] = "s3://example.invalid/other"
    elif fault == "result":
        results[0]["Account"] = ADMIN
    elif fault == "result-duplicate":
        results.append(deepcopy(results[0]))
    elif fault == "result-region":
        results[0]["Region"] = "eu-west-1"
    elif fault == "result-ou":
        results[0]["OrganizationalUnitId"] = aws.parents[ADMIN]
    elif fault == "healthy-id":
        healthy["StackId"] = healthy["StackId"].replace("StackSet-", "StackSet-new-")
    elif fault == "healthy-operation":
        healthy["LastOperationId"] = aws.retry_id
    elif fault == "old-stack":
        new["StackId"] = aws.original[new["Account"]]
    elif fault == "foreign":
        new["StackId"] = aws.original[ADMIN]
    elif fault == "override":
        new["ParameterOverrides"] = [{"ParameterKey": "Stage", "ParameterValue": "prod"}]
    elif fault == "drift":
        new["DriftStatus"] = "DRIFTED"
    elif fault == "wrong-operation":
        new["LastOperationId"] = aws.op
    elif fault == "incomplete":
        new["StackInstanceStatus"]["DetailedStatus"] = "RUNNING"
    elif fault == "hidden-detail":

        def detail(**kw):
            item = aws.detail(**kw)
            if kw["StackInstanceAccount"] == ADMIN:
                item["StackInstance"]["Status"] = "OUTDATED"
            return item

        aws.cfn.describe_stack_instance.side_effect = detail
    elif fault == "missing":
        aws.instances.pop()
    elif fault == "tag":
        aws.current["Tags"].pop()
    elif fault == "parameter":
        aws.current["Parameters"][0]["ParameterValue"] = "wrong"
    else:
        aws.current["TemplateBody"] = "{}"
    with pytest.raises(FleetManagerError):
        aws.result()
    aws.cfn.create_stack_instances.assert_called_once()


def test_terminal_or_running_operation_is_observed_not_replayed(aws, monkeypatch):
    monkeypatch.setattr(retry, "sleep", Mock())

    def running(**kw):
        response = aws.create_members(**kw)
        aws.operations[aws.retry_id]["Status"] = "RUNNING"
        return response

    aws.cfn.create_stack_instances.side_effect = running
    with pytest.raises(FleetManagerError):
        aws.run()
    assert not retry.completed(aws.journal)
    aws.operations[aws.retry_id]["Status"] = "FAILED"
    with pytest.raises(FleetManagerError):
        aws.run()
    aws.cfn.create_stack_instances.assert_called_once()
    assert not retry.completed(aws.journal)


def test_terminal_results_can_settle_across_reads_and_pages_without_resubmission(aws):
    count = 0

    def results(*, OperationId, NextToken=None, **kw):
        nonlocal count
        rows = aws.results[OperationId]
        if OperationId != aws.retry_id:
            return {"Summaries": rows}
        count += 1
        if count == 1:
            return {"Summaries": []}
        if count == 2:
            return {"Summaries": [rows[0] | {"Status": "RUNNING"}]}
        if not NextToken:
            return {"Summaries": [rows[0]], "NextToken": "more"}
        assert NextToken == "more"
        return {"Summaries": rows[1:]}

    aws.cfn.list_stack_set_operation_results.side_effect = results
    assert aws.run() == aws.restored
    assert count >= 6
    aws.cfn.create_stack_instances.assert_called_once()


def test_competing_exclusive_claim_blocks_dispatch(aws):
    def concurrent():
        guide.private_write(Path(f"{aws.journal}.retry.submit.json"), {"claimed": "elsewhere"})
        return True

    aws.check.side_effect = concurrent
    with pytest.raises(FleetManagerError):
        aws.run()
    with pytest.raises(FleetManagerError):
        aws.run()
    aws.cfn.create_stack_instances.assert_not_called()


def test_same_id_in_describe_without_local_claim_cannot_be_adopted(aws):
    def existing(*, OperationId, **kw):
        if OperationId == aws.retry_id:
            return {"StackSetOperation": {"OperationId": OperationId, "Status": "RUNNING"}}
        return aws.operation(OperationId=OperationId, **kw)

    aws.cfn.describe_stack_set_operation.side_effect = existing
    with pytest.raises(FleetManagerError):
        aws.run()
    assert not retry.claimed(aws.journal)
    aws.cfn.create_stack_instances.assert_not_called()


def _receipt(aws):
    restored = aws.run()
    pin = deploy.sha256(guide.encode(aws.review))
    return stackset_recovery.receipt(aws.native, aws.review, pin, restored, {})


@pytest.mark.parametrize("fault", ["healthy", "same", "partial", "updated", "foreign", "pin"])
def test_fresh_receipt_cannot_mix_healthy_or_imported_members(aws, fault):
    restored = aws.run()
    pin = deploy.sha256(guide.encode(aws.review))
    updated = {}
    a = aws.failed[0]
    if fault == "healthy":
        restored[ADMIN] = aws.original[ADMIN]
    elif fault == "same":
        restored[a] = aws.original[a]
    elif fault == "partial":
        restored.pop(a)
    elif fault == "updated":
        updated[a] = "2026-01-01T00:00:00Z"
    elif fault == "foreign":
        restored[a] = aws.original[ADMIN]
    else:
        pin = "0" * 64
    with pytest.raises(FleetManagerError):
        stackset_recovery.receipt(aws.native, aws.review, pin, restored, updated)


@pytest.mark.parametrize("phase", ["failed.submit", "failed.done", "retry.submit", "retry.done"])
def test_offline_retry_proof_requires_exact_private_journals(aws, phase):
    proof = _receipt(aws)["recovery"]

    def verify():
        return retry.verify_journal(
            aws.native, aws.arn, aws.review, journal=aws.journal, restored=proof["restored"]
        )

    aws.cfn.reset_mock()
    assert verify() is True
    Path(f"{aws.journal}.{phase}.json").write_text("{}")
    with pytest.raises(FleetManagerError):
        verify()
    assert aws.cfn.mock_calls == []


@pytest.fixture
def activation(aws, monkeypatch):
    # Stub just the preceding installer config and native-plan lookup. The recovery
    # receipt, journal checks, deployment, member and runtime verifiers are real.
    receipt = _receipt(aws)
    pin = receipt["recovery"]["review_sha256"]
    native = aws.agent.native
    guide.private_write(stackset_recovery.path(aws.base, "review"), aws.review)
    for suffix in ("approved", "reset-done"):
        guide.private_write(stackset_recovery.path(aws.base, suffix), {"review_sha256": pin})
    guide.private_write(
        guide.companion(aws.base, "core", "apply-started.json"),
        {"kind": "stackset", **aws.agent.claim},
    )
    monkeypatch.setattr(guide, "read_plan", Mock(return_value={}))
    monkeypatch.setattr(guide, "read_review", Mock(return_value={}))
    monkeypatch.setattr(guide, "native_args", Mock(return_value=native))
    file = guide.private_write(guide.companion(aws.base, "core", "stackset-receipt.json"), receipt)

    def verify():
        return stackset_activation.verify_deployment(
            deployment_plan=native.plan,
            deployment_plan_sha256=native.plan_sha256,
            receipt=file,
            receipt_sha256=deploy.sha256(guide.encode(receipt)),
            admin_profile="synthetic",
            admin_session=aws.session,
        )

    return verify


def test_fresh_receipt_gates_member_activation_on_actual_stack_and_operation(aws, activation):
    proof = activation()
    receipt = proof.receipt
    assert receipt["operation_id"] == aws.op and receipt["runtime_verified"] is False
    assert receipt["deployment_verified"] is True and aws.operations[aws.op]["Status"] == "FAILED"
    assert receipt["recovery"]["last_updated"] == {}
    assert receipt["recovery"]["operations"] == {
        "detach": detach.operation_id(aws.review),
        "retry": aws.retry_id,
    }
    assert receipt["recovery"]["restored"] == aws.result() == aws.restored
    for row in aws.instances:
        account = row["Account"]
        expected = aws.original[ADMIN] if account == ADMIN else aws.restored[account]
        assert proof.member_arn(account, REGION) == expected
        assert stackset_recovery.member_matches(row, receipt, aws.current)
        wrong_op = aws.retry_id if account == ADMIN else aws.op
        for bad in (
            {"LastOperationId": wrong_op},
            {"ParameterOverrides": [{}]},
            {"StackId": expected + "-different"},
        ):
            assert not stackset_recovery.member_matches(row | bad, receipt, aws.current)
        args = (
            aws.agent.sessions[account],
            aws.live[expected],
            aws.template,
            proof,
            account,
            expected,
            aws.review,
        )
        stackset_recovery.verify_runtime(*args)
        aws.live[expected]["StackStatus"] = "UPDATE_COMPLETE"
        with pytest.raises(FleetManagerError):
            stackset_recovery.verify_runtime(*args)


@pytest.mark.parametrize(
    "fault", ["healthy", "retry-id", "operation", "override", "reset", "journal"]
)
def test_stale_deployment_or_approval_cannot_authorize_activation(aws, activation, fault):
    proof = activation()
    healthy, new = aws.instances[:2]
    if fault == "healthy":
        healthy["StackId"] = healthy["StackId"].replace("StackSet-", "StackSet-changed-")
    elif fault == "retry-id":
        new["StackId"] = new["StackId"].replace("StackSet-", "StackSet-changed-")
    elif fault == "operation":
        new["LastOperationId"] = aws.op
    elif fault == "override":
        new["ParameterOverrides"] = [{"ParameterKey": "Stage", "ParameterValue": "prod"}]
    elif fault == "reset":
        stackset_recovery.path(aws.base, "reset-done").write_text("{}")
    else:
        Path(f"{aws.journal}.retry.done.json").write_text("{}")
    if fault not in ("reset", "journal"):
        with pytest.raises(FleetManagerError):
            proof.member_arn(ADMIN if fault == "healthy" else new["Account"], REGION)
    with pytest.raises(FleetManagerError):
        activation()
    aws.cfn.create_stack_instances.assert_called_once()


def test_activation_rechecks_whole_cohort_before_any_member_write(aws, activation, monkeypatch):
    proof = activation()
    aws.sts.get_caller_identity.return_value["UserId"] = "ABCD:session"
    monkeypatch.setattr(
        stackset_activation, "boto3", SimpleNamespace(Session=Mock(return_value=aws.session))
    )
    refs = {
        "deployment_plan": str(aws.agent.native.plan),
        "deployment_plan_sha256": aws.agent.native.plan_sha256,
        "receipt": str(guide.companion(aws.base, "core", "stackset-receipt.json")),
        "receipt_sha256": deploy.sha256(guide.encode(proof.receipt)),
    }

    def member(a, stack_id):
        sts = Mock(spec_set=["get_caller_identity"])
        sts.get_caller_identity.return_value = {
            "Account": a,
            "Arn": f"arn:aws:sts::{a}:assumed-role/test-reader/session",
            "UserId": "ABCD:session",
        }
        session = aws.agent.sessions[a]
        client = SimpleNamespace(
            client=lambda name, config: (
                sts if name == "sts" else session.client(name, config=config)
            )
        )
        return stackset_activation.verify_activation(
            refs=refs,
            directory=aws.base.parent / "core",
            release_sha256=aws.artifact["manifest_sha256"],
            stack_id=stack_id,
            account_id=a,
            region=REGION,
            profile=a,
            admin_profile="synthetic",
            member_session=client,
        )

    activations = []
    for account in aws.members:
        current = aws.restored.get(account, aws.original[account])
        runtime = member(account, current)
        assert runtime.recovered_at is None and runtime.allow_updated is False
        runtime.recheck()
        activations.append(runtime)
        invalid = (
            aws.original[account]
            if account in aws.failed
            else current.replace("StackSet-", "StackSet-changed-")
        )
        with pytest.raises(FleetManagerError):
            member(account, invalid)
    aws.instances[0]["LastOperationId"] = aws.retry_id
    for runtime in activations:
        with pytest.raises(FleetManagerError):
            runtime.recheck()
    aws.cfn.create_stack_instances.assert_called_once()

"""Synthetic partial StackSet rollback. No AWS credentials, network, or storage writes."""

from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from test_stackset_deploy import ADMIN, REGION, SET_ID, cf_error
from test_stackset_rejoin import Rollout

from opencdr_deploy import guided_install as guide
from opencdr_deploy import partial_core_stackset as cleanup
from opencdr_deploy import stackset_deploy as deploy
from opencdr_deploy import stackset_recovery
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.guided_recovery import Recovery


class _Pilot(Rollout):
    """Use real native plan and failed operation validators with synthetic clients."""

    def __init__(self, path):
        super().__init__(path)
        self.current["Tags"] = [
            {"Key": key, "Value": value}
            for key, value in deploy.owned_tags(
                self.artifact, self.native["scope"], self.op, self.op
            ).items()
        ]
        for row in self.results[self.op]:
            if row["Account"] in self.failed:
                row["StatusReason"] = "AccessDenied: S3 GetObject"
        native_path = guide.private_write(path / "stackset.json", self.native)
        native = SimpleNamespace(
            plan=native_path,
            plan_sha256=deploy.sha256(native_path.read_bytes()),
            profile="fake-admin",
        )
        self.journal = path / "cleanup"
        self.review = {
            "stack_set_arn": self.arn,
            "original_operation_id": self.op,
            "native_plan_sha256": native.plan_sha256,
            "plan_sha256": "a" * 64,
            "original_review_sha256": "b" * 64,
            "original_stacks": deepcopy(self.original),
            "failed": list(self.failed),
            "identities": {"administrator": "test"},
            "role_name": self.current["ExecutionRoleName"],
        }
        self.confirm = Mock(return_value=True)
        self.stacks = {}
        self.member_clients = {}
        sessions = {}
        for account, stack_id in self.original.items():
            cfn = Mock(spec_set=["describe_stacks", "get_template"])
            stack = {
                "StackId": stack_id,
                "StackName": stack_id.split("/")[1],
                "StackStatus": "DELETE_COMPLETE" if account in self.failed else "CREATE_COMPLETE",
                "Parameters": deepcopy(self.current["Parameters"]),
                "EnableTerminationProtection": False,
            }
            self.stacks[account] = stack
            cfn.describe_stacks.return_value = {"Stacks": [stack]}
            cfn.get_template.return_value = {"TemplateBody": deepcopy(self.template)}
            sessions[account] = SimpleNamespace(region_name=REGION, client=Mock(return_value=cfn))
            self.member_clients[account] = cfn
        self.agent = SimpleNamespace(
            arn=self.arn,
            admin=self.session,
            cfn=self.cfn,
            plan=self.native,
            native=native,
            child=SimpleNamespace(plan_sha256=self.review["plan_sha256"]),
            claim={"review_sha256": self.review["original_review_sha256"]},
            failed=self.failed,
            region=REGION,
            template=self.template,
            scope=self.native["scope"],
            sessions=sessions,
            identities=deepcopy(self.review["identities"]),
            _live=self.live,
        )
        self.agent._healthy = lambda stacks: Recovery._healthy(self.agent, stacks)
        self.cfn.reset_mock()
        self.problem = None

    def live(self):
        current, template, failed = stackset_recovery.original(
            self.agent.native, self.native, self.session, self.arn
        )
        guide.require(
            failed == self.failed and template == self.template, "Invalid synthetic binding"
        )
        return current

    @property
    def identifier(self):
        return cleanup.operation_id(self.review)

    def rollback(self):
        self.review["rollback_stacks"] = list(self.failed)
        for account in self.failed:
            self.stacks[account]["StackStatus"] = "ROLLBACK_COMPLETE"

    def detach(self, **kw):
        assert cleanup.claimed(self.journal) and not cleanup.completed(self.journal)
        assert self.confirm.call_count == 1
        assert kw["DeploymentTargets"]["Accounts"] == self.failed and ADMIN not in self.failed
        if self.problem == "before":
            raise TimeoutError("lost before submit")
        request = deepcopy(kw)
        response = super().detach(**request)
        if self.problem != "stuck":
            for account in self.failed:
                self.stacks[account]["StackStatus"] = "DELETE_COMPLETE"
        if self.problem == "after":
            raise TimeoutError("lost after submit")
        if self.problem == "bad-ack":
            return {"OperationId": "unrelated"}
        return response

    def run(self):
        return cleanup.run(
            self.agent, self.review, check=self.confirm, journal=self.journal, poll=0
        )

    def verify(self):
        return cleanup.verify(self.agent, self.review, journal=self.journal)

    def local(self):
        return cleanup.verify_journal(self.agent, self.review, journal=self.journal)


@pytest.fixture
def aws(tmp_path):
    return _Pilot(tmp_path)


@pytest.mark.parametrize("mode", ["missing", "empty", "rollback"])
def test_exact_failed_subset_only_then_read_only_recheck(aws, mode):
    if mode == "rollback":
        aws.rollback()
    if mode == "empty":
        aws.review["rollback_stacks"] = []
    original = deepcopy(aws.instances[0])
    result = aws.run()
    assert result == aws.run() == aws.local() == aws.verify()
    aws.confirm.assert_called_once_with("failed")
    aws.cfn.delete_stack_instances.assert_called_once_with(
        StackSetName=SET_ID,
        CallAs="DELEGATED_ADMIN",
        OperationId=aws.identifier,
        Regions=[REGION],
        RetainStacks=mode != "rollback",
        OperationPreferences=deploy.PREFERENCES,
        DeploymentTargets={
            "Accounts": aws.failed,
            "AccountFilterType": "INTERSECTION",
            "OrganizationalUnitIds": [aws.parents[a] for a in aws.failed],
        },
    )
    assert aws.instances == [original]
    assert result["detached"] == aws.failed
    assert result["operations"] == {"failed": aws.identifier}
    assert result["remaining_stacks"] == {ADMIN: aws.original[ADMIN]}
    assert cleanup.completed(aws.journal)
    assert [
        name for name, _, _ in aws.cfn.method_calls if not name.startswith(("describe_", "list_"))
    ] == ["delete_stack_instances"]


@pytest.mark.parametrize(
    "issue",
    [
        "another-operation",
        "other-arn",
        "other-id",
        "other-account",
        "other-region",
        "other-ou",
        "healthy-changed",
        "healthy-template",
        "healthy-stack",
        "failed-now-current",
        "detail",
        "unexpected",
        "drift",
        "unknown",
        "members",
        "wrong-profile",
        "native",
        "claimed-status",
        "tampered-review",
        "original-result",
        "other-role",
        "release",
        "duplicate-instance",
        "wrong-parent",
        "stage",
        "another-live-stack",
        "missing-stack",
    ],
)
def test_review_or_live_scope_mismatch_never_detaches(aws, issue):
    row = aws.instances[1]
    stack = aws.stacks[aws.failed[0]]
    if issue == "another-operation":
        aws.operations["unexpected"] = {"OperationId": "unexpected", "Status": "SUCCEEDED"}
    elif issue == "other-arn":
        aws.review["stack_set_arn"] = aws.arn[:-1] + "0"
    elif issue == "other-id":
        aws.review["original_operation_id"] = "0" * 32
    elif issue == "other-account":
        row["Account"] = "999999999999"
    elif issue == "other-region":
        row["Region"] = "us-east-2"
    elif issue == "other-ou":
        row["OrganizationalUnitId"] = aws.parents[ADMIN]
    elif issue == "healthy-changed":
        aws.instances[0]["LastOperationId"] = "other"
    elif issue == "healthy-template":
        aws.member_clients[ADMIN].get_template.return_value["TemplateBody"]["Outputs"] = {}
    elif issue == "healthy-stack":
        aws.stacks[ADMIN]["StackStatus"] = "UPDATE_COMPLETE"
    elif issue == "failed-now-current":
        row["Status"] = "CURRENT"
    elif issue == "detail":
        aws.cfn.describe_stack_instance.side_effect = lambda **kw: {
            "StackInstance": aws.detail(**kw)["StackInstance"] | {"ParameterOverrides": [{}]}
        }
    elif issue == "unexpected":
        row["StackId"] = aws.restored[aws.failed[0]]
    elif issue == "drift":
        row["DriftStatus"] = "DRIFTED"
    elif issue == "unknown":
        aws.operations[aws.op]["Status"] = "STOPPED"
    elif issue == "members":
        aws.review["failed"].append(ADMIN)
    elif issue == "wrong-profile":
        aws.review["identities"] = {}
    elif issue == "native":
        aws.review["native_plan_sha256"] = "0" * 64
    elif issue == "claimed-status":
        aws.review["failed"] = aws.failed[:1]
    elif issue == "tampered-review":
        aws.review["original_review_sha256"] = "e" * 64
    elif issue == "original-result":
        aws.results[aws.op][1]["StatusReason"] = "permission unresolved"
    elif issue == "other-role":
        aws.review["role_name"] = "other"
    elif issue == "release":
        aws.current["Tags"].pop()
    elif issue == "duplicate-instance":
        aws.instances.append(row)
    elif issue == "wrong-parent":
        stack["ParentId"] = "another"
    elif issue == "stage":
        next(p for p in stack["Parameters"] if p["ParameterKey"] == "Stage")["ParameterValue"] = (
            "other"
        )
    elif issue == "another-live-stack":
        stack["StackId"] = aws.restored[aws.failed[0]]
    elif issue == "missing-stack":
        aws.member_clients[aws.failed[0]].describe_stacks.return_value = {"Stacks": []}
    with pytest.raises(FleetManagerError):
        aws.run()
    assert not cleanup.claimed(aws.journal)
    aws.cfn.delete_stack_instances.assert_not_called()


@pytest.mark.parametrize(
    "status",
    [
        "CREATE_COMPLETE",
        "UPDATE_COMPLETE",
        "CREATE_FAILED",
        "UPDATE_ROLLBACK_COMPLETE",
        "ROLLBACK_FAILED",
        "DELETE_FAILED",
        "DELETE_IN_PROGRESS",
        "ROLLBACK_COMPLETE",
        "UNKNOWN",
    ],
)
def test_live_or_uncertain_failed_stack_blocks_detach(aws, status):
    aws.stacks[aws.failed[1]]["StackStatus"] = status
    with pytest.raises(FleetManagerError):
        aws.run()
    aws.cfn.delete_stack_instances.assert_not_called()


@pytest.mark.parametrize(
    "issue",
    [
        "partial",
        "mixed",
        "duplicate",
        "unsorted",
        "wrong-owner",
        "live",
        "uncertain",
        "protected",
        "protection-unknown",
        "service-role",
        "unapproved",
        "null",
    ],
)
def test_rollback_shell_deletion_needs_complete_explicit_approval(aws, issue):
    aws.rollback()
    stack = aws.stacks[aws.failed[0]]
    if issue == "partial":
        aws.review["rollback_stacks"].pop()
    elif issue == "mixed":
        stack["StackStatus"] = "DELETE_COMPLETE"
    elif issue == "duplicate":
        aws.review["rollback_stacks"].append(aws.failed[1])
    elif issue == "unsorted":
        aws.review["rollback_stacks"].reverse()
    elif issue == "wrong-owner":
        aws.review["rollback_stacks"][0] = ADMIN
    elif issue == "live":
        stack["StackStatus"] = "CREATE_COMPLETE"
    elif issue == "uncertain":
        stack["StackStatus"] = "ROLLBACK_FAILED"
    elif issue == "service-role":
        stack["RoleARN"] = "unexpected"
    elif issue == "protected":
        stack["EnableTerminationProtection"] = True
    elif issue == "protection-unknown":
        stack.pop("EnableTerminationProtection")
    elif issue == "unapproved":
        aws.confirm.return_value = None
    else:
        aws.review["rollback_stacks"] = None
    with pytest.raises(FleetManagerError):
        aws.run()
    assert not cleanup.claimed(aws.journal)
    aws.cfn.delete_stack_instances.assert_not_called()


def test_rollback_must_observe_delete_complete_on_the_same_stack(aws):
    aws.rollback()
    aws.problem = "stuck"
    with pytest.raises(FleetManagerError):
        aws.run()
    assert cleanup.claimed(aws.journal) and not cleanup.completed(aws.journal)
    for account in aws.failed:
        aws.stacks[account]["StackStatus"] = "DELETE_COMPLETE"
    assert aws.run() == aws.verify()
    assert aws.cfn.delete_stack_instances.call_count == 1


@pytest.mark.parametrize(
    "issue", ["decline", "none", "raise", "changed-review", "new-op", "replacement"]
)
def test_confirmed_recheck_must_still_match_at_submission(aws, issue):
    def recheck(phase):
        assert phase == "failed" and not cleanup.claimed(aws.journal)
        if issue == "decline":
            return False
        if issue == "none":
            return None
        if issue == "raise":
            raise FleetManagerError("rollback safety check failed")
        if issue == "changed-review":
            aws.review["extra"] = True
        elif issue == "new-op":
            aws.operations["x"] = {"OperationId": "x", "Status": "SUCCEEDED"}
        else:
            aws.instances[1]["StackId"] = aws.restored[aws.failed[0]]
        return True

    aws.confirm.side_effect = recheck
    with pytest.raises(FleetManagerError):
        aws.run()
    assert not cleanup.claimed(aws.journal)
    aws.cfn.delete_stack_instances.assert_not_called()


@pytest.mark.parametrize("problem", ["before", "after", "bad-ack"])
@pytest.mark.parametrize("rollback", [False, True])
def test_lost_acknowledgment_never_causes_second_submit(aws, problem, rollback):
    if rollback:
        aws.rollback()
    aws.problem = problem
    with pytest.raises(FleetManagerError):
        aws.run()
    assert cleanup.claimed(aws.journal) and not cleanup.completed(aws.journal)
    if problem == "before":
        with pytest.raises(FleetManagerError):
            aws.run()
    else:
        assert aws.run() == aws.verify()
    assert aws.cfn.delete_stack_instances.call_count == 1
    assert aws.confirm.call_count == 1


@pytest.mark.parametrize(
    "issue",
    [
        "members",
        "retention",
        "filters",
        "other-target",
        "more-results",
        "other-region",
        "wrong-status",
        "unavailable",
        "retained-instance",
        "healthy-override",
        "another-operation",
        "original-result",
        "identity",
        "other-action",
    ],
)
def test_completed_receipt_alone_never_proves_live_outcome(aws, issue):
    aws.run()
    operation = aws.operations[aws.identifier]
    results = aws.results[aws.identifier]
    if issue == "members":
        aws.instances = []
    elif issue == "retention":
        operation["RetainStacks"] = False
    elif issue == "filters":
        operation["DeploymentTargets"]["AccountFilterType"] = "NONE"
    elif issue == "other-target":
        operation["DeploymentTargets"]["Accounts"].append(ADMIN)
    elif issue == "more-results":
        results.append(results[0])
    elif issue == "other-region":
        results[1]["Region"] = "us-east-2"
    elif issue == "wrong-status":
        operation["Status"] = "FAILED"
    elif issue == "unavailable":
        aws.cfn.describe_stack_instance.side_effect = cf_error("AccessDenied")
    elif issue == "retained-instance":
        aws.cfn.describe_stack_instance.side_effect = lambda **kwargs: {
            "StackInstance": aws.instances[0]
        }
    elif issue == "healthy-override":
        aws.instances[0]["ParameterOverrides"] = [{"ParameterKey": "Stage"}]
    elif issue == "another-operation":
        aws.operations["extra"] = {"OperationId": "extra", "Status": "SUCCEEDED"}
    elif issue == "original-result":
        aws.results[aws.op].pop()
    elif issue == "identity":
        aws.stacks[aws.failed[1]]["StackId"] = "another"
    else:
        operation["Action"] = "CREATE"
    with pytest.raises(FleetManagerError):
        aws.verify()
    with pytest.raises(FleetManagerError):
        aws.run()
    assert aws.cfn.delete_stack_instances.call_count == 1


@pytest.mark.parametrize("suffix", ["submit", "done"])
def test_private_evidence_is_bound_to_both_records(aws, suffix):
    aws.run()
    proof = cleanup._path(aws.journal, "failed", suffix)
    proof.write_bytes(guide.encode({"review_sha256": "a" * 64}))
    for read in (aws.local, aws.verify, aws.run):
        with pytest.raises(FleetManagerError):
            read()
    assert aws.cfn.delete_stack_instances.call_count == 1


def test_post_retry_history_can_be_verified_without_current_roster(aws):
    receipt = aws.run()
    aws.instances.append(
        aws.instance(aws.failed[0], aws.restored[aws.failed[0]], "retry", "SUCCEEDED")
    )
    aws.operations["retry"] = {"OperationId": "retry", "Status": "SUCCEEDED"}
    aws.cfn.reset_mock()
    assert aws.local() == receipt
    assert not aws.cfn.method_calls
    assert cleanup.verify_result(aws.cfn, aws.native, aws.arn, aws.review)
    with pytest.raises(FleetManagerError):
        aws.verify()
    aws.cfn.delete_stack_instances.assert_not_called()


def test_poll_settling_results_only_for_the_claimed_id(aws):
    index = 0

    def results(OperationId, **kwargs):
        nonlocal index
        if OperationId == aws.identifier:
            index += 1
            if index == 1:
                return {"Summaries": aws.results[OperationId][:1]}
        return {"Summaries": aws.results[OperationId]}

    aws.cfn.list_stack_set_operation_results.side_effect = results
    assert aws.run() == aws.local()
    assert index >= 2
    assert aws.cfn.delete_stack_instances.call_count == 1


@pytest.mark.parametrize("issue", ["changed-result", "changed-result-ou", "session-region"])
def test_independent_original_results_before_and_after_removal(aws, issue):
    # Even if an outer approval check only verifies the original operation itself,
    # the submitting client must check all original accounts and their outcomes.
    aws.agent._live = lambda: aws.current

    def mutate():
        row = aws.results[aws.op][-1]
        if issue == "changed-result":
            row["Status"] = "SUCCEEDED"
        elif issue == "changed-result-ou":
            row["OrganizationalUnitId"] = aws.parents[ADMIN]
        else:
            aws.agent.sessions[aws.failed[0]].region_name = "us-east-2"

    mutate()
    with pytest.raises(FleetManagerError):
        aws.run()
    assert not cleanup.claimed(aws.journal)
    aws.cfn.delete_stack_instances.assert_not_called()
    aws.agent.sessions[aws.failed[0]].region_name = REGION
    aws.results[aws.op][-1]["Status"] = "FAILED"
    aws.results[aws.op][-1].pop("OrganizationalUnitId", None)
    aws.run()
    mutate()
    with pytest.raises(FleetManagerError):
        aws.verify()
    assert aws.cfn.delete_stack_instances.call_count == 1


def test_directory_sync_failure_before_dispatch_never_replays(aws, monkeypatch):
    sync = cleanup.os.fsync
    calls = []

    def fail_directory(fd):
        calls.append(fd)
        if len(calls) == 2:
            raise OSError("directory sync unconfirmed")
        return sync(fd)

    monkeypatch.setattr(cleanup.os, "fsync", fail_directory)
    with pytest.raises(FleetManagerError):
        aws.run()
    assert len(calls) == 2 and cleanup.claimed(aws.journal)
    with pytest.raises(FleetManagerError):
        aws.run()
    aws.cfn.delete_stack_instances.assert_not_called()


class _ArchivePilot(_Pilot):
    """All members, including the artifact administrator, have already rolled back."""

    def __init__(self, path):
        super().__init__(path)
        self.failed[:] = sorted(self.original)
        self.review.update(archive_reset=True, failed=list(self.failed), rollback_stacks=[])
        self.agent._principals = Mock(return_value=deepcopy(self.agent.identities))
        self.cfn.meta.region_name = REGION
        self.stacks[ADMIN]["StackStatus"] = "DELETE_COMPLETE"
        self.instances = [
            self.instance(a, self.original[a], self.op, "FAILED") for a in self.failed
        ]
        for row in self.results[self.op]:
            row.update(Status="FAILED", StatusReason="ArchiveBucket AlreadyExists")
        self.cfn.delete_stack_set.side_effect = self.retire
        self.empty_check = Mock(return_value=True)

    def live(self):
        # Model the caller's independent verification of the original collision.
        guide.require(
            all(
                row["StatusReason"] in ("ArchiveBucket AlreadyExists", "Validation failed")
                for row in self.results[self.op]
            ),
            "Conflict could not be verified",
        )
        return deploy.describe_set(self.cfn, self.native["scope"] | {"stack_set_arn": self.arn})

    def detach(self, **kw):
        assert cleanup.claimed(self.journal) and not cleanup.completed(self.journal)
        assert kw["DeploymentTargets"]["Accounts"] == self.failed
        assert ADMIN in self.failed and kw["RetainStacks"] is True
        return Rollout.detach(self, **kw)

    def retire(self, **kw):
        assert cleanup.claimed(self.journal, "empty")
        assert not cleanup.completed(self.journal, "empty")
        assert kw == {"StackSetName": SET_ID, "CallAs": "DELEGATED_ADMIN"}
        assert self.empty_check.call_count == 1 and not self.instances
        if self.problem == "before":
            raise TimeoutError()
        if self.problem == "deleted":
            self.current["Status"] = "DELETED"
        elif self.problem != "active":
            self.current = None
        if self.problem == "after":
            raise TimeoutError()
        return {}

    def finish(self):
        return cleanup.finish_empty(
            self.agent, self.review, check=self.empty_check, journal=self.journal, poll=0
        )


@pytest.fixture
def archive(tmp_path):
    return _ArchivePilot(tmp_path)


@pytest.mark.parametrize("outcome", ["absent", "deleted"])
def test_all_failed_archive_reset_uses_explicit_separate_empty_approval(archive, outcome):
    archive.results[archive.op][1]["StatusReason"] = "Validation failed"
    archive.problem = outcome
    receipt = archive.run()
    assert receipt["detached"] == sorted(archive.original) and not receipt["remaining_stacks"]
    assert receipt == archive.verify()
    archive.cfn.delete_stack_set.assert_not_called()
    archive.confirm.assert_called_once_with("failed")
    finished = archive.finish()
    assert finished == {
        "stack_set_arn": archive.arn,
        "original_operation_id": archive.op,
        "detach_operation_id": archive.identifier,
        "review_sha256": deploy.sha256(guide.encode(archive.review)),
        "empty_stack_set_removed": True,
    }
    archive.agent._live = Mock(side_effect=AssertionError("deleted set has no live history"))
    assert archive.finish() == finished
    archive.empty_check.assert_called_once_with("empty")
    archive.cfn.delete_stack_instances.assert_called_once()
    archive.cfn.delete_stack_set.assert_called_once_with(
        StackSetName=SET_ID, CallAs="DELEGATED_ADMIN"
    )
    archive.cfn.describe_stack_set.assert_called_with(StackSetName=SET_ID, CallAs="DELEGATED_ADMIN")
    assert [
        action
        for action, _, _ in archive.cfn.method_calls
        if not action.startswith(("list_", "describe_"))
    ] == ["delete_stack_instances", "delete_stack_set"]


@pytest.mark.parametrize("flag", [False, None, 1, "yes", "true"])
def test_all_failed_requires_exact_boolean_archive_mode(archive, flag):
    archive.review["archive_reset"] = flag
    with pytest.raises(FleetManagerError):
        archive.run()
    archive.cfn.delete_stack_instances.assert_not_called()


def test_archive_mode_never_selects_a_partial_cohort(aws):
    aws.review["archive_reset"] = True
    with pytest.raises(FleetManagerError):
        aws.run()
    aws.cfn.delete_stack_instances.assert_not_called()
    del aws.review["archive_reset"]
    aws.run()
    with pytest.raises(FleetManagerError):
        cleanup.finish_empty(aws.agent, aws.review, check=aws.confirm, journal=aws.journal, poll=0)
    aws.cfn.delete_stack_set.assert_not_called()


@pytest.mark.parametrize(
    "issue", ["other-failure", "succeeded", "live", "rollback", "wrong-operation", "missing-admin"]
)
def test_archive_detach_needs_exact_failed_conflict_and_no_live_shell(archive, issue):
    if issue == "other-failure":
        archive.results[archive.op][0]["StatusReason"] = "AccessDenied: S3 GetObject"
    elif issue == "succeeded":
        archive.results[archive.op][0]["Status"] = "SUCCEEDED"
    elif issue == "live":
        archive.stacks[ADMIN]["StackStatus"] = "CREATE_COMPLETE"
    elif issue == "rollback":
        archive.rollback()
    elif issue == "wrong-operation":
        archive.operations[archive.op]["Action"] = "UPDATE"
    elif issue == "missing-admin":
        archive.review["failed"].remove(ADMIN)
    with pytest.raises(FleetManagerError):
        archive.run()
    archive.cfn.delete_stack_instances.assert_not_called()
    archive.cfn.delete_stack_set.assert_not_called()


@pytest.mark.parametrize(
    "issue",
    [
        "decline",
        "none",
        "approval-error",
        "review",
        "history",
        "extra-instance",
        "another-region",
        "original-success",
        "physical",
        "wrong-arn",
        "changed-detach",
        "conflict-no-longer-verified",
        "identity",
        "no-detach",
        "damaged-detach",
    ],
)
def test_empty_set_fresh_checks_block_any_changed_resources_or_authority(archive, issue):
    if issue != "no-detach":
        archive.run()
    if issue == "identity":
        archive.agent._principals.return_value = {}
    if issue == "damaged-detach":
        cleanup._path(archive.journal, "failed", "done").write_bytes(b"{}")

    def before(phase):
        assert phase == "empty" and not cleanup.claimed(archive.journal, "empty")
        if issue == "decline":
            return False
        if issue == "none":
            return None
        if issue == "approval-error":
            raise FleetManagerError("Retained data remains")
        if issue == "review":
            archive.review["archive_reset"] = 1
        elif issue == "history":
            archive.operations["extra"] = {"OperationId": "extra", "Status": "SUCCEEDED"}
        elif issue == "extra-instance":
            archive.instances.append(
                archive.instance(ADMIN, archive.original[ADMIN], "x", "SUCCEEDED")
            )
        elif issue == "another-region":
            archive.cfn.meta.region_name = "us-east-2"
        elif issue == "original-success":
            archive.results[archive.op][0]["Status"] = "SUCCEEDED"
        elif issue == "physical":
            archive.stacks[ADMIN]["StackStatus"] = "CREATE_COMPLETE"
        elif issue == "wrong-arn":
            archive.current["StackSetARN"] += "0"
        elif issue == "changed-detach":
            archive.operations[archive.identifier]["RetainStacks"] = False
        elif issue == "conflict-no-longer-verified":
            archive.results[archive.op][1]["StatusReason"] = "unverified"
        return True

    archive.empty_check.side_effect = before
    with pytest.raises(FleetManagerError):
        archive.finish()
    archive.cfn.delete_stack_set.assert_not_called()
    assert not cleanup.claimed(archive.journal, "empty")


@pytest.mark.parametrize("problem", ["before", "after", "active"])
def test_empty_claim_never_repeated_even_after_lost_acknowledgment(archive, problem):
    archive.run()
    archive.problem = problem
    with pytest.raises(FleetManagerError):
        archive.finish()
    assert cleanup.claimed(archive.journal, "empty") and not cleanup.completed(
        archive.journal, "empty"
    )
    if problem == "after":
        assert archive.finish()["empty_stack_set_removed"]
    else:
        with pytest.raises(FleetManagerError):
            archive.finish()
    archive.cfn.delete_stack_set.assert_called_once()
    archive.empty_check.assert_called_once()


@pytest.mark.parametrize(
    "issue",
    [
        "wrong-region",
        "wrong-identity",
        "reused-name",
        "present",
        "access-error",
        "missing-submit",
        "damaged-done",
    ],
)
def test_empty_resume_never_confirms_untrusted_absence(archive, issue):
    archive.run()
    archive.problem = "deleted"
    archive.finish()
    if issue == "wrong-region":
        archive.cfn.meta.region_name = "us-east-2"
    elif issue == "wrong-identity":
        archive.agent._principals.return_value = {}
    elif issue == "reused-name":
        archive.current["StackSetId"] += "0"
    elif issue == "present":
        archive.current["Status"] = "ACTIVE"
    elif issue == "access-error":
        archive.cfn.describe_stack_set.side_effect = cf_error("AccessDenied")
    elif issue == "missing-submit":
        cleanup._path(archive.journal, "empty", "submit").unlink()
    else:
        cleanup._path(archive.journal, "empty", "done").write_bytes(b"{}")
    with pytest.raises(FleetManagerError):
        archive.finish()
    archive.cfn.delete_stack_set.assert_called_once()

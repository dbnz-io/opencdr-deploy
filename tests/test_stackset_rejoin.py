"""Offline tests for the two exclusive, retained-stack recovery operations."""

from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from botocore.session import Session
from botocore.validate import validate_parameters
from test_stackset_deploy import (
    ADMIN,
    NAME,
    OU,
    REGION,
    SET_ID,
    Provider,
    _members,
    args_for,
    cf_error,
    release,
)
from test_stackset_managed_roles import ADMIN_ROLE, EXEC_ROLE

from opencdr_deploy import guided_install as guide
from opencdr_deploy import stackset_deploy as deploy
from opencdr_deploy import stackset_rejoin as join
from opencdr_deploy.fleet_api import FleetManagerError

MODEL = Session().get_service_model("cloudformation")
MANAGEMENT = "555555555555"
PIN = "a" * 64


class Rollout(Provider):
    def __init__(self, path):
        super().__init__()
        self.args = SimpleNamespace(plan=path / "guide.json", review_sha256=PIN)
        self.recheck = Mock(return_value=None)
        self.failed = _members(self, 2)
        self.members = [ADMIN, *self.failed]
        self.parents = {a: OU + str(i) for i, a in enumerate(self.members)}
        self.org.list_parents.side_effect = lambda ChildId: {
            "Parents": [{"Type": "ORGANIZATIONAL_UNIT", "Id": self.parents[ChildId]}]
        }
        self.org.describe_organization.return_value["Organization"]["MasterAccountId"] = MANAGEMENT
        self.org.list_delegated_administrators.return_value = {
            "DelegatedAdministrators": [{"Id": ADMIN, "State": "ACTIVE"}]
        }
        artifact = release(path / "core")
        args = args_for(
            artifact,
            call_as="delegated-admin",
            management_account_id=MANAGEMENT,
            target_account_id=self.members,
            organizational_unit_id=list(self.parents.values()),
            parallel_create=True,
        )
        self.native = deploy.plan(args, self.session)
        scope = self.native["scope"]
        self.arn = deploy.set_arn_prefix(scope) + SET_ID
        self.op = self.native["plan_id"]
        self.ids = join.operation_ids(PIN)
        self.artifact, self.template, _, raw = deploy.source_template(*artifact, scope)
        self.current = {
            "StackSetId": SET_ID,
            "StackSetName": NAME,
            "StackSetARN": self.arn,
            "PermissionModel": "SERVICE_MANAGED",
            "Status": "ACTIVE",
            "AdministrationRoleARN": ADMIN_ROLE.replace(ADMIN, MANAGEMENT),
            "ExecutionRoleName": EXEC_ROLE,
            "AutoDeployment": {"Enabled": False},
            "ManagedExecution": {"Active": False},
            "TemplateBody": raw.decode(),
            "Parameters": deploy.parameters_from(self.template, self.artifact),
        }
        self.operations[self.op] = {
            "OperationId": self.op,
            "StackSetId": SET_ID,
            "Status": "FAILED",
            "Action": "CREATE",
            "OperationPreferences": self.native["operation_preferences"],
        }
        self.original, self.restored = {}, {}
        self.results = {self.op: []}
        for a in self.members:
            arn = f"arn:aws:cloudformation:{REGION}:{a}:stack/StackSet-{NAME}"
            self.original[a] = f"{arn}/{SET_ID.split(':')[1]}"
            if a in self.failed:
                self.restored[a] = f"{arn}-restored/11111111-2222-3333-4444-555555555555"
            status = "FAILED" if a in self.failed else "SUCCEEDED"
            self.results[self.op].append({"Account": a, "Region": REGION, "Status": status})
            self.instances.append(self.instance(a, self.original[a], self.op, status))
        self.cfn.list_stack_set_operation_results.side_effect = lambda OperationId, **kw: {
            "Summaries": self.results[OperationId]
        }
        self.cfn.describe_stack_instance.side_effect = self.detail
        self.cfn.delete_stack_instances.side_effect = self.detach
        self.cfn.import_stacks_to_stack_set.side_effect = self.attach

    def instance(self, account, stack, op, status):
        return {
            "Account": account,
            "StackId": stack,
            "Region": REGION,
            "StackSetId": SET_ID,
            "OrganizationalUnitId": self.parents[account],
            "LastOperationId": op,
            "Status": "OUTDATED" if status == "FAILED" else "CURRENT",
            "StackInstanceStatus": {"DetailedStatus": status},
        }

    def detail(self, **kw):
        validate_parameters(kw, MODEL.operation_model("DescribeStackInstance").input_shape)
        for row in self.instances:
            if row["Account"] == kw["StackInstanceAccount"]:
                return {"StackInstance": deepcopy(row)}
        raise cf_error("StackInstanceNotFoundException")

    def complete(self, action, request):
        self.submit(action, request)
        op = request["OperationId"]
        self.operations[op]["Status"] = "SUCCEEDED"
        self.results[op] = [
            {
                "Account": a,
                "Region": REGION,
                "Status": "SUCCEEDED",
                "OrganizationalUnitId": self.parents[a],
            }
            for a in self.failed
        ]
        return {"OperationId": op}

    def detach(self, **kw):
        validate_parameters(kw, MODEL.operation_model("DeleteStackInstances").input_shape)
        result = self.complete("DELETE", kw)
        self.operations[kw["OperationId"]].update(
            DeploymentTargets=kw["DeploymentTargets"], RetainStacks=kw["RetainStacks"]
        )
        self.instances = [row for row in self.instances if row["Account"] not in self.failed]
        return result

    def attach(self, **kw):
        validate_parameters(kw, MODEL.operation_model("ImportStacksToStackSet").input_shape)
        assert [r["Account"] for r in self.instances] == [ADMIN]
        result = self.complete("CREATE", kw)
        self.operations[kw["OperationId"]]["DeploymentTargets"] = {
            "OrganizationalUnitIds": kw["OrganizationalUnitIds"]
        }
        for a in self.failed:
            self.instances.append(
                self.instance(a, self.restored[a], kw["OperationId"], "SUCCEEDED")
            )
        return result

    def ensure(self, *, admin_session=None):
        return join.ensure(
            self.args,
            self.native,
            "synthetic",
            self.arn,
            self.original,
            self.restored,
            self.recheck,
            admin_session=admin_session,
        )

    def verify(self):
        join.verify(self.cfn, self.native, self.arn, self.original, self.restored, PIN)


@pytest.fixture
def aws(tmp_path, monkeypatch):
    rollout = Rollout(tmp_path)
    monkeypatch.setattr("boto3.Session", lambda **_: rollout.session)
    monkeypatch.setattr(join.time, "sleep", Mock())
    return rollout


def test_exact_admin_requests_results_and_no_second_submission(aws):
    ids = {step: f"{PIN[:32]}-{step}" for step in ("detach", "import")}
    assert aws.ensure() == ids
    assert aws.recheck.call_count == 2
    assert aws.ensure() == ids
    aws.verify()
    base = {
        "StackSetName": SET_ID,
        "CallAs": "DELEGATED_ADMIN",
        "OperationPreferences": deploy.PREFERENCES,
    }
    ous = [aws.parents[a] for a in aws.failed]
    aws.cfn.delete_stack_instances.assert_called_once_with(
        **base,
        RetainStacks=True,
        DeploymentTargets={
            "AccountFilterType": "INTERSECTION",
            "Accounts": aws.failed,
            "OrganizationalUnitIds": ous,
        },
        Regions=[REGION],
        OperationId=ids["detach"],
    )
    aws.cfn.import_stacks_to_stack_set.assert_called_once_with(
        **base,
        OperationId=ids["import"],
        StackIds=[aws.restored[a] for a in aws.failed],
        OrganizationalUnitIds=ous,
    )
    for step, identifier in ids.items():
        marker = guide.companion(aws.args.plan, "core", f"recovery-{step}.json")
        assert guide.read_json(marker, private=True)["operation_id"] == identifier
    assert [m for m, _, _ in aws.cfn.method_calls if not m.startswith(("describe_", "list_"))] == [
        "delete_stack_instances",
        "import_stacks_to_stack_set",
    ]


@pytest.mark.parametrize(
    "drift",
    [
        "other-op",
        "old-id",
        "new-id",
        "wrong-account",
        "new-name",
        "different-set",
        "region",
        "ou",
        "current",
        "unapproved",
        "not-failed",
        "stopped",
        "overrides",
        "caller",
        "missing-approval",
        "masked",
        "extra",
        "changed",
        "colliding-id",
    ],
)
def test_mismatch_before_detach_never_writes(aws, drift):
    member = aws.failed[0]
    row = aws.instances[1]
    if drift == "other-op":
        aws.operations["other"] = {"OperationId": "other", "Status": "SUCCEEDED"}
    elif drift == "old-id":
        row["StackId"] = aws.restored[member]
    elif drift == "new-id":
        aws.restored[member] = aws.original[member]
    elif drift == "wrong-account":
        aws.restored[member] = aws.restored[aws.failed[1]]
    elif drift == "new-name":
        aws.restored[member] = aws.restored[member].replace("StackSet-", "custom-")
    elif drift == "different-set":
        aws.arn = aws.arn[:-1] + "a"
    elif drift == "region":
        row["Region"] = "us-west-1"
    elif drift == "ou":
        row["OrganizationalUnitId"] = aws.parents[ADMIN]
    elif drift == "current":
        row["Status"] = "CURRENT"
    elif drift == "unapproved":
        del aws.restored[member]
    elif drift == "stopped":
        aws.operations[aws.op]["Status"] = "STOPPED"
    elif drift == "not-failed":
        aws.results[aws.op][1]["Status"] = "SUCCEEDED"
    elif drift == "overrides":
        row["ParameterOverrides"] = aws.current["Parameters"]
    elif drift == "caller":
        aws.sts.get_caller_identity.return_value["Account"] = member
    elif drift == "missing-approval":
        aws.recheck.return_value = False
    elif drift == "masked":
        aws.template["Parameters"]["Stage"]["NoEcho"] = True
        aws.current["TemplateBody"] = guide.encode(aws.template).decode()
        aws.native["artifact"]["template_sha256"] = deploy.digest(aws.template)
    elif drift == "extra":
        aws.instances.append(row)
    elif drift == "changed":
        aws.current["AutoDeployment"]["Enabled"] = True
    elif drift == "colliding-id":
        aws.operations[aws.ids["detach"]] = {
            "OperationId": aws.ids["detach"],
            "Status": "SUCCEEDED",
        }
        aws.cfn.list_stack_set_operations.side_effect = lambda **_: {
            "Summaries": [aws.operations[aws.op]]
        }
    with pytest.raises(FleetManagerError):
        aws.ensure()
    aws.cfn.delete_stack_instances.assert_not_called()
    aws.cfn.import_stacks_to_stack_set.assert_not_called()


@pytest.mark.parametrize(
    "drift",
    [
        "approval",
        "retain",
        "target",
        "stale",
        "lost-success",
        "status",
        "result",
        "extra-op",
        "still-associated",
        "duplicate",
        "receipt",
    ],
)
def test_verified_removal_required_before_import(aws, drift):
    def detach(**kw):
        old = aws.instances[1]
        response = aws.detach(**kw)
        op = aws.operations[aws.ids["detach"]]
        if drift == "approval":
            aws.recheck.side_effect = FleetManagerError("Approval expired")
        elif drift == "retain":
            op["RetainStacks"] = False
        elif drift == "target":
            op["DeploymentTargets"]["AccountFilterType"] = "UNION"
        elif drift == "stale":
            aws.instances.append(old)
        elif drift == "lost-success":
            aws.instances.clear()
        elif drift == "status":
            op["Status"] = "FAILED"
        elif drift == "result":
            aws.results[aws.ids["detach"]][0]["Account"] = ADMIN
        elif drift == "extra-op":
            aws.operations["foreign"] = {"Status": "SUCCEEDED", "OperationId": "foreign"}
        elif drift == "still-associated":
            aws.cfn.describe_stack_instance.side_effect = lambda **_: {"StackInstance": old}
        elif drift == "duplicate":
            aws.results[aws.ids["detach"]][1] = aws.results[aws.ids["detach"]][0]
        else:
            response["OperationId"] = "foreign"
        return response

    aws.cfn.delete_stack_instances.side_effect = detach
    with pytest.raises(FleetManagerError):
        aws.ensure()
    aws.cfn.delete_stack_instances.assert_called_once()
    aws.cfn.import_stacks_to_stack_set.assert_not_called()


@pytest.mark.parametrize("step", ["detach", "import"])
@pytest.mark.parametrize("accepted", [True, False])
def test_lost_ack_requires_same_marker_and_original_operation_readback(aws, step, accepted):
    def uncertain(**kw):
        if accepted:
            (aws.detach if step == "detach" else aws.attach)(**kw)
        raise cf_error("RequestTimeout")

    method = (
        aws.cfn.delete_stack_instances if step == "detach" else aws.cfn.import_stacks_to_stack_set
    )
    method.side_effect = uncertain
    with pytest.raises(FleetManagerError) as exc:
        aws.ensure()
    assert "private aws" not in str(exc.value)
    aws.args.review_sha256 = PIN[:-1] + "b"
    with pytest.raises(FleetManagerError):
        aws.ensure()
    aws.args.review_sha256 = PIN
    if accepted:
        assert aws.ensure() == aws.ids
        aws.verify()
    else:
        with pytest.raises(FleetManagerError):
            aws.ensure()
    aws.cfn.delete_stack_instances.assert_called_once()
    assert aws.cfn.import_stacks_to_stack_set.call_count == int(step == "import" or accepted)


@pytest.mark.parametrize(
    "drift",
    [
        "status",
        "extra-op",
        "action",
        "import-result",
        "old-operation",
        "replacement-id",
        "success-id",
        "params",
        "denied",
        "changed-parent",
        "stale-list",
        "duplicate-claim",
    ],
)
def test_read_only_post_recovery_recheck_does_not_promote_ambiguous_results(aws, drift):
    aws.ensure()
    op = aws.ids["import"]
    row = aws.instances[1]
    if drift == "status":
        aws.operations[op]["Status"] = "STOPPED"
    elif drift == "extra-op":
        aws.operations["later"] = {"Status": "SUCCEEDED", "OperationId": "later"}
    elif drift == "action":
        aws.operations[op]["Action"] = "UPDATE"
    elif drift == "import-result":
        aws.results[op][0]["Status"] = "FAILED"
    elif drift == "old-operation":
        row["LastOperationId"] = aws.op
    elif drift == "replacement-id":
        row["StackId"] = aws.original[row["Account"]]
    elif drift == "success-id":
        aws.instances[0]["LastOperationId"] = op
    elif drift == "params":
        row["ParameterOverrides"] = [{"ParameterKey": "Stage", "ParameterValue": "other"}]
    elif drift == "denied":
        aws.cfn.describe_stack_instance.side_effect = cf_error("AccessDenied")
    elif drift == "changed-parent":
        aws.operations[op]["DeploymentTargets"] = {"OrganizationalUnitIds": [aws.parents[ADMIN]]}
    elif drift == "stale-list":
        aws.instances.pop()
    else:
        aws.cfn.list_stack_set_operations.side_effect = lambda **_: {
            "Summaries": [*aws.operations.values(), aws.operations[op]]
        }
    with pytest.raises(FleetManagerError):
        aws.verify()
    aws.cfn.delete_stack_instances.assert_called_once()
    aws.cfn.import_stacks_to_stack_set.assert_called_once()


def test_imported_parameter_overrides_are_exact_and_plaintext_only(aws):
    aws.ensure()
    aws.operations[aws.ids["import"]]["Action"] = "IMPORT"
    aws.instances[1]["ParameterOverrides"] = aws.current["Parameters"]
    aws.verify()
    pair = {"ParameterKey": "Stage", "ParameterValue": "staging"}
    expected = {"Stage": "staging"}
    for bad in (
        None,
        [pair, pair],
        [pair | {"UsePreviousValue": False}],
        [pair | {"ParameterKey": "X"}],
        [pair | {"ParameterValue": "****"}],
        [pair | {"ParameterValue": True}],
        ["bad"],
    ):
        assert not join.overrides_match({"ParameterOverrides": bad}, expected)
    assert not join.overrides_match(
        {"ParameterOverrides": [pair | {"ParameterValue": "****"}]}, {"Stage": "****"}
    )


def test_in_progress_claim_waits_without_resubmission(aws):
    def pending(**kw):
        response = aws.detach(**kw)
        aws.operations[aws.ids["detach"]]["Status"] = "RUNNING"
        return response

    aws.cfn.delete_stack_instances.side_effect = pending
    with pytest.raises(FleetManagerError, match="unconfirmed"):
        aws.ensure()
    aws.cfn.import_stacks_to_stack_set.assert_not_called()
    aws.operations[aws.ids["detach"]]["Status"] = "SUCCEEDED"
    aws.ensure()
    aws.cfn.delete_stack_instances.assert_called_once()
    aws.cfn.import_stacks_to_stack_set.assert_called_once()


def test_result_index_lag_is_observed_before_proceeding(aws):
    delayed = set(aws.ids.values())

    def results(OperationId, **kw):
        if OperationId in delayed:
            delayed.remove(OperationId)
            return {"Summaries": []}
        return {"Summaries": aws.results[OperationId]}

    aws.cfn.list_stack_set_operation_results.side_effect = results
    assert aws.ensure() == aws.ids
    assert not delayed
    aws.cfn.delete_stack_instances.assert_called_once()
    aws.cfn.import_stacks_to_stack_set.assert_called_once()


@pytest.mark.parametrize("step", ["detach", "import"])
def test_private_claim_must_still_match_the_entire_recovery(aws, step):
    aws.ensure()
    path = guide.companion(aws.args.plan, "core", f"recovery-{step}.json")
    claim = guide.read_json(path, private=True)
    claim["request_sha256"] = "f" * 64
    path.write_bytes(guide.encode(claim))
    with pytest.raises(FleetManagerError):
        aws.ensure()
    aws.cfn.delete_stack_instances.assert_called_once()
    aws.cfn.import_stacks_to_stack_set.assert_called_once()


def test_reviewed_admin_session_is_revalidated_and_used_for_both_writes(aws, monkeypatch):
    fresh = Mock(side_effect=AssertionError("Do not resolve a different role for this profile"))
    monkeypatch.setattr("boto3.Session", fresh)
    wrong = Provider()
    wrong.sts.get_caller_identity.return_value["Account"] = aws.failed[0]
    with pytest.raises(FleetManagerError):
        aws.ensure(admin_session=wrong.session)
    wrong.cfn.delete_stack_instances.assert_not_called()
    assert aws.ensure(admin_session=aws.session) == aws.ids
    aws.cfn.delete_stack_instances.assert_called_once()
    aws.cfn.import_stacks_to_stack_set.assert_called_once()
    fresh.assert_not_called()

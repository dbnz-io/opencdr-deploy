import json
from contextlib import ExitStack
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import boto3
import pytest
from botocore.stub import Stubber

from opencdr_deploy import enrollment_stackset_evidence as evidence
from opencdr_deploy.deployment_template import digest
from opencdr_deploy.fleet_api import FleetManagerError

MANAGEMENT = "111111111111"
DELEGATE = "222222222222"
MEMBER = "333333333333"
ORIGINAL = "444444444444"
ORG = "o-abcdefghij"
ROOT = "r-abcd"
PARENT = "ou-abcd-xxxxxxxx"
CHILD = "ou-abcd-yyyyyyyy"
SIBLING = "ou-abcd-zzzzzzzz"
ADMIN_REGION = "us-east-1"
REGION = "us-west-2"
NAME = "opencdr-core-reviewed"
SET_ID = f"{NAME}:3f3a3fbe-c937-4eb3-a87d-e36a0af3f663"
SET_ARN = f"arn:aws:cloudformation:{ADMIN_REGION}:{MANAGEMENT}:stackset/{SET_ID}"
STACK = (
    f"arn:aws:cloudformation:{REGION}:{MEMBER}:stack/"
    "StackSet-opencdr-core-reviewed-a39d2/549be31a-fb23-46a5-8cec-c0e1e76a0aa9"
)
INITIAL = "initial-create"
LATER = "later-create"
NOW = datetime(2026, 12, 10, 16, tzinfo=UTC)
DAY = timedelta(days=1)
HOUR = timedelta(hours=1)
MANAGEMENT_ROLES = {
    "AdministrationRoleARN": (
        f"arn:aws:iam::{MANAGEMENT}:role/aws-service-role/"
        "stacksets.cloudformation.amazonaws.com/AWSServiceRoleForCloudFormationStackSetsOrgAdmin"
    ),
    "ExecutionRoleName": "stacksets-exec-" + "ab01" * 8,
}


def iso(value):
    return value.isoformat().replace("+00:00", "Z")


class AwsEvidence:
    def __init__(self, *, delegated=False, root=False):
        reader = DELEGATE if delegated else MANAGEMENT
        call_as = "DELEGATED_ADMIN" if delegated else "SELF"
        target = ROOT if root else PARENT
        template = {"Parameters": {"Stage": {"Type": "String"}}, "Resources": {}}
        parameters = {"Stage": "pilot", "ArtifactBucket": "pinned-release-bucket"}
        self.scope = {
            "schema": evidence.SCOPE_SCHEMA,
            "organization_id": ORG,
            "management_account_id": MANAGEMENT,
            "organization_root_id": ROOT,
            "target_ids": [target],
            "regions": [REGION],
            "reader_account_id": reader,
            "call_as": call_as,
            "stack_set_arn": SET_ARN,
            "initial_create_operation_id": INITIAL,
            "stage": "pilot",
            "release_manifest_sha256": "a" * 64,
            "template_sha256": digest(template),
            "parameters_sha256": digest(parameters),
            "effective_at": iso(NOW - DAY),
            "expires_at": iso(NOW + DAY),
        }
        self.call_as = {"StackSetName": SET_ID, "CallAs": call_as}
        self.identity = {
            "Account": reader,
            "Arn": f"arn:aws:sts::{reader}:assumed-role/Reader/test",
        }
        self.org = {"Id": ORG, "MasterAccountId": MANAGEMENT, "FeatureSet": "ALL"}
        self.account = {
            "Id": MEMBER,
            "Arn": f"arn:aws:organizations::{MANAGEMENT}:account/{ORG}/{MEMBER}",
            "State": "ACTIVE",
        }
        self.first_path = [ROOT] if root else [CHILD, PARENT, ROOT]
        self.last_path = list(self.first_path)
        self.definition = {
            "StackSetName": NAME,
            "StackSetId": SET_ID,
            "StackSetARN": SET_ARN,
            "Status": "ACTIVE",
            "PermissionModel": "SERVICE_MANAGED",
            "AutoDeployment": {"Enabled": True, "RetainStacksOnAccountRemoval": True},
            "OrganizationalUnitIds": [target],
            "Regions": [REGION],
            "TemplateBody": json.dumps(template),
            "Parameters": [
                {"ParameterKey": name, "ParameterValue": value}
                for name, value in parameters.items()
            ],
            "Tags": [
                {"Key": "opencdr:manager", "Value": "opencdr-deploy-stacksets-v1"},
                {"Key": "opencdr:created-by-plan", "Value": INITIAL},
                {"Key": "opencdr:release-sha256", "Value": self.scope["release_manifest_sha256"]},
                {"Key": "opencdr:template-sha256", "Value": self.scope["template_sha256"]},
            ],
        }
        self.current_definition = deepcopy(self.definition)
        self.initial = {
            "StackSetId": SET_ID,
            "OperationId": INITIAL,
            "Action": "CREATE",
            "Status": "SUCCEEDED",
            "CreationTimestamp": NOW - 2 * DAY - HOUR,
            "EndTimestamp": NOW - 2 * DAY,
            "DeploymentTargets": {
                "OrganizationalUnitIds": [target],
                "Accounts": [ORIGINAL],
                "AccountFilterType": "INTERSECTION",
            },
        }
        self.initial_rows = [
            {
                "Account": ORIGINAL,
                "Region": REGION,
                "Status": "SUCCEEDED",
                "OrganizationalUnitId": target,
            }
        ]
        self.later = {
            "StackSetId": SET_ID,
            "OperationId": LATER,
            "Action": "CREATE",
            "Status": "SUCCEEDED",
            "CreationTimestamp": NOW - 2 * HOUR,
            "EndTimestamp": NOW - HOUR,
        }
        self.later_rows = [
            {
                "Account": MEMBER,
                "Region": REGION,
                "Status": "SUCCEEDED",
                "OrganizationalUnitId": target,
            }
        ]
        self.member = {
            "StackSetId": SET_ID,
            "StackId": STACK,
            "Account": MEMBER,
            "Region": REGION,
            "OrganizationalUnitId": target,
            "LastOperationId": LATER,
            "Status": "CURRENT",
            "StackInstanceStatus": {"DetailedStatus": "SUCCEEDED"},
            "ParameterOverrides": [],
        }
        self.current_member = deepcopy(self.member)
        self.session = boto3.Session(
            aws_access_key_id="testing", aws_secret_access_key="testing", region_name=ADMIN_REGION
        )
        self.clients = {
            name: self.session.client(name) for name in ("sts", "organizations", "cloudformation")
        }
        self.stubs = {name: Stubber(client) for name, client in self.clients.items()}
        self.client_calls = []

    def client(self, name, **kwargs):
        self.client_calls.append((name, kwargs))
        return self.clients[name]

    def add_path(self, org, path):
        org.add_response("describe_organization", {"Organization": self.org}, {})
        org.add_response("list_roots", {"Roots": [{"Id": ROOT}]}, {})
        org.add_response("describe_account", {"Account": self.account}, {"AccountId": MEMBER})
        child = MEMBER
        for parent in path:
            kind = "ROOT" if parent == ROOT else "ORGANIZATIONAL_UNIT"
            org.add_response(
                "list_parents", {"Parents": [{"Id": parent, "Type": kind}]}, {"ChildId": child}
            )
            child = parent

    def add_responses(self, *, denied=False, repeated_page=False):
        sts, org, cf = (self.stubs[name] for name in ("sts", "organizations", "cloudformation"))
        sts.add_response("get_caller_identity", self.identity, {})
        if denied:
            org.add_client_error(
                "describe_organization",
                service_error_code="AccessDeniedException",
                service_message="private-provider-diagnostic",
            )
            return
        self.add_path(org, self.first_path)
        cf.add_response("describe_stack_set", {"StackSet": self.definition}, self.call_as)
        initial = {**self.call_as, "OperationId": INITIAL}
        later = {**self.call_as, "OperationId": LATER}
        cf.add_response(
            "describe_stack_set_operation", {"StackSetOperation": self.initial}, initial
        )
        cf.add_response(
            "list_stack_set_operation_results",
            {"Summaries": self.initial_rows},
            {**initial, "MaxResults": 100},
        )
        cf.add_response("describe_stack_set_operation", {"StackSetOperation": self.later}, later)
        cf.add_response(
            "list_stack_set_operation_results",
            {"Summaries": [], "NextToken": "page-two"},
            {**later, "MaxResults": 100},
        )
        page = {"Summaries": self.later_rows}
        if repeated_page:
            page["NextToken"] = "page-two"
        cf.add_response(
            "list_stack_set_operation_results",
            page,
            {**later, "MaxResults": 100, "NextToken": "page-two"},
        )
        target = {**self.call_as, "StackInstanceAccount": MEMBER, "StackInstanceRegion": REGION}
        cf.add_response("describe_stack_instance", {"StackInstance": self.member}, target)
        cf.add_response("describe_stack_set", {"StackSet": self.current_definition}, self.call_as)
        self.add_path(org, self.last_path)
        sts.add_response("get_caller_identity", self.identity, {})
        cf.add_response("describe_stack_instance", {"StackInstance": self.current_member}, target)

    def run(self, *, verify=False, **inputs):
        request = {
            "profile": "named-reader",
            "account_id": MEMBER,
            "region": REGION,
            "operation_id": LATER,
            "scope": self.scope,
            "scope_sha256": digest(self.scope),
            "session": SimpleNamespace(client=self.client),
            **inputs,
        }
        with ExitStack() as stack:
            for stub in self.stubs.values():
                stack.enter_context(stub)
            result = evidence.observe_future_stackset_member(**request)
            if verify:
                for stub in self.stubs.values():
                    stub.assert_no_pending_responses()
            return result


@pytest.fixture(autouse=True)
def current_time(monkeypatch):
    monkeypatch.setattr(evidence, "_utc_now", lambda: NOW)


@pytest.mark.parametrize(("root", "delegated"), [(False, False), (True, True)])
def test_evidence_preserves_exact_target_and_operation(root, delegated):
    aws = AwsEvidence(root=root, delegated=delegated)
    aws.add_responses()
    observed = aws.run(verify=True)
    assert observed["schema"] == evidence.EVIDENCE_SCHEMA
    assert observed["scope_sha256"] == digest(aws.scope)
    assert observed["operation_id"] == LATER
    assert observed["initial_create_operation_id"] == INITIAL
    assert observed["operation_origin"] == "unknown"
    assert observed["operation_completed_at"] == (NOW - HOUR).isoformat()
    assert observed["matched_target_ids"] == aws.scope["target_ids"]
    assert observed["organizational_path"] == aws.first_path
    assert observed["operation_target_id"] == (ROOT if root else PARENT)
    assert observed["region"] == REGION
    assert observed["stage"] == "pilot"
    assert observed["stack_set_arn"] == SET_ARN
    assert observed["stack_arn"] == STACK
    assert observed["stackset_deployment_verified"] is True
    for field in (
        "atomic_snapshot",
        "runtime_verified",
        "core_activation_verified",
        "fleet_registration_verified",
    ):
        assert observed[field] is False
    assert "pinned-release-bucket" not in json.dumps(observed)
    assert all(
        kwargs["region_name"] == ADMIN_REGION
        for service, kwargs in aws.client_calls
        if service in ("cloudformation", "organizations")
    )


def test_delegated_evidence_accepts_stable_management_service_roles():
    aws = AwsEvidence(delegated=True)
    aws.definition.update(MANAGEMENT_ROLES)
    aws.current_definition.update(MANAGEMENT_ROLES)
    aws.add_responses()
    assert aws.run(verify=True)["stackset_deployment_verified"] is True


@pytest.mark.parametrize("change", ["new-suffix", "omitted", "delegate-role"])
def test_evidence_rejects_changed_or_misbound_service_roles(change):
    aws = AwsEvidence(delegated=True)
    aws.definition.update(MANAGEMENT_ROLES)
    if change == "new-suffix":
        aws.current_definition.update(
            aws.definition, ExecutionRoleName="stacksets-exec-" + "b" * 32
        )
    elif change == "delegate-role":
        arn = aws.definition["AdministrationRoleARN"].replace(MANAGEMENT, DELEGATE)
        aws.definition.update(AdministrationRoleARN=arn)
        aws.current_definition.update(aws.definition)
    aws.add_responses()
    error = "automatic retention" if change == "delegate-role" else "changed during observation"
    with pytest.raises(FleetManagerError, match=error):
        aws.run()


def test_child_ou_result_is_evidence_only_inside_the_current_scope():
    aws = AwsEvidence()
    aws.later_rows[0]["OrganizationalUnitId"] = CHILD
    aws.member["OrganizationalUnitId"] = aws.current_member["OrganizationalUnitId"] = CHILD
    aws.add_responses()
    observed = aws.run(verify=True)
    assert observed["matched_target_ids"] == [PARENT]
    assert observed["operation_target_id"] == CHILD


@pytest.mark.parametrize(
    ("change", "error"),
    [
        (lambda aws: aws.org.update(Id="o-zyxwvutsrq"), "Organizations identity"),
        (lambda aws: aws.account.update(State="SUSPENDED"), "verified as active"),
        (lambda aws: aws.first_path.__setitem__(1, SIBLING), "outside the reviewed targets"),
        (lambda aws: aws.last_path.__setitem__(0, SIBLING), "changed during observation"),
        (lambda aws: aws.definition["AutoDeployment"].update(Enabled=False), "automatic retention"),
        (
            lambda aws: aws.definition["AutoDeployment"].update(RetainStacksOnAccountRemoval=False),
            "automatic retention",
        ),
        (lambda aws: aws.definition.update(OrganizationalUnitIds=[SIBLING]), "observed Regions"),
        (lambda aws: aws.definition.pop("Regions"), "observed Regions"),
        (lambda aws: aws.definition.update(StackSetARN=STACK), "automatic retention"),
        (lambda aws: aws.definition.update(TemplateBody="{}"), "release, template"),
        (
            lambda aws: aws.definition["Parameters"][0].update(ParameterValue="changed"),
            "release, template",
        ),
        (lambda aws: aws.current_definition["Tags"][2].update(Value="b" * 64), "release, template"),
        (
            lambda aws: aws.initial["DeploymentTargets"].update(OrganizationalUnitIds=[SIBLING]),
            "Original deployment",
        ),
        (lambda aws: aws.initial_rows[0].update(Account=MEMBER), "Original deployment"),
        (lambda aws: aws.later.update(Action="UPDATE"), "exact completed"),
        (
            lambda aws: aws.later.update(CreationTimestamp=NOW - DAY - HOUR),
            "successful result for this exact member",
        ),
        (
            lambda aws: aws.later_rows[0].update(Status="FAILED"),
            "successful result for this exact member",
        ),
        (
            lambda aws: aws.later_rows.extend(aws.later_rows[:]),
            "successful result for this exact member",
        ),
        (
            lambda aws: aws.later_rows[0].update(OrganizationalUnitId=ROOT),
            "outside the reviewed ancestry",
        ),
        (lambda aws: aws.member.update(LastOperationId=INITIAL), "does not match the completed"),
        (
            lambda aws: aws.member.update(
                ParameterOverrides=[{"ParameterKey": "Stage", "ParameterValue": "other"}]
            ),
            "does not match the completed",
        ),
        (
            lambda aws: aws.current_member.update(StackId=STACK.replace("549be31a", "249be31a")),
            "changed during observation",
        ),
    ],
)
def test_mismatch_cannot_produce_positive_evidence(change, error):
    aws = AwsEvidence()
    change(aws)
    aws.add_responses()
    with pytest.raises(FleetManagerError, match=error):
        aws.run()


@pytest.mark.parametrize(
    ("inputs", "error"),
    [
        ({"scope_sha256": "b" * 64}, "digest mismatch"),
        ({"operation_id": INITIAL}, "exact later operation"),
        ({"account_id": MANAGEMENT}, "exact later operation"),
        ({"region": ADMIN_REGION}, "exact later operation"),
        ({"profile": ""}, "explicit reader"),
    ],
)
def test_input_rejected_before_aws_access(inputs, error):
    aws = AwsEvidence()
    with pytest.raises(FleetManagerError, match=error):
        aws.run(**inputs)
    assert not aws.client_calls


def test_expired_policy_and_expiry_during_observation_are_rejected(monkeypatch):
    expired = AwsEvidence()
    expired.scope["expires_at"] = iso(NOW)
    with pytest.raises(FleetManagerError, match="reviewed time window"):
        expired.run()
    assert not expired.client_calls
    live = AwsEvidence()
    live.add_responses()
    clock = iter([NOW, NOW, NOW + DAY])
    monkeypatch.setattr(evidence, "_utc_now", lambda: next(clock))
    with pytest.raises(FleetManagerError, match="expired during observation"):
        live.run()


def test_denial_and_pagination_loop_are_safe():
    denied = AwsEvidence()
    denied.add_responses(denied=True)
    with pytest.raises(FleetManagerError, match="AWS could not verify") as error:
        denied.run()
    assert "private-provider-diagnostic" not in str(error.value)
    repeated = AwsEvidence()
    repeated.add_responses(repeated_page=True)
    with pytest.raises(FleetManagerError, match="invalid pagination token"):
        repeated.run()

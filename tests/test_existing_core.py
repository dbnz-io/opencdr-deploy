"""Offline CloudFormation discovery and signed observer readback for an existing Core."""

import json
from copy import deepcopy
from io import BytesIO
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest
from botocore.credentials import Credentials

from opencdr_deploy import core_api, existing_core
from opencdr_deploy.fleet_api import FleetManagerError

ACCOUNT = "222222222222"
REGION = "us-east-1"
SSO = f"ocdr-sso-{ACCOUNT}-{'a' * 32}-{b'CoreRead'.hex()}"
API_ID = "abc123core"
URL = f"https://{API_ID}.execute-api.{REGION}.amazonaws.com/prod"
NAME = "StackSet-opencdr-prod-cohort-0123456789abcdef-82cdab01"
PREFIX = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/"
UUID = "00000000-1234-1111-bbbb-222222222222"
ARN = f"{PREFIX}{NAME}/{UUID}"
ROLES = tuple(f"arn:aws:iam::111111111111:role/{role}" for role in ("Poll", "Detection", "Read"))
DEPLOYMENT = {"account_id": ACCOUNT, "home_region": REGION, "stage": "prod"}
CANDIDATE = {
    "stack_id": ARN,
    "stack_name": NAME,
    "account_id": ACCOUNT,
    "region": REGION,
    "stage": "prod",
    "api_url": URL,
}
AGENT = {
    "agent_id": f"core-{ACCOUNT}-{REGION}-prod",
    "name": f"core-{ACCOUNT}-{REGION}-prod",
    "account_id": ACCOUNT,
    "region": REGION,
    "stage": "prod",
    "api_url": URL,
    "auth_mode": "iam",
    "allow_writes": False,
    "allow_triage": False,
    "enabled": True,
}


def stack(name=NAME, endpoint="ServiceEndpoint"):
    # The 1.3.1 release exports these identity fields and a regional ServiceEndpoint.
    return {
        "StackName": name,
        "StackId": f"{PREFIX}{name}/{UUID}",
        "StackStatus": "CREATE_COMPLETE",
        "Parameters": [
            {"ParameterKey": "Stage", "ParameterValue": "prod"},
            {"ParameterKey": "ManagementPrincipalArns", "ParameterValue": ",".join(ROLES)},
        ],
        "Outputs": [
            {"OutputKey": "CoreProduct", "OutputValue": "OpenCDR Core"},
            {"OutputKey": "CoreAccountId", "OutputValue": ACCOUNT},
            {"OutputKey": "CoreHomeRegion", "OutputValue": REGION},
            {"OutputKey": endpoint, "OutputValue": URL},
            {"OutputKey": "Unrelated", "OutputValue": "never-export"},
        ],
    }


@pytest.fixture
def aws(monkeypatch):
    sts = Mock(spec_set=["get_caller_identity"])
    identity = {"Account": ACCOUNT, "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/CoreRead/member"}
    sts.get_caller_identity.return_value = identity
    cfn = Mock(spec_set=["describe_stacks", "describe_stack_resource"])
    physical = stack()
    cfn.describe_stacks.return_value = {"Stacks": [physical]}
    api = {
        "StackId": ARN,
        "LogicalResourceId": "ApiGatewayRestApi",
        "PhysicalResourceId": API_ID,
        "ResourceType": "AWS::ApiGateway::RestApi",
        "ResourceStatus": "CREATE_COMPLETE",
    }
    cfn.describe_stack_resource.return_value = {"StackResourceDetail": api}
    session = Mock(region_name=REGION)
    session.client.side_effect = lambda name, **_: {"sts": sts, "cloudformation": cfn}[name]
    session.get_credentials.return_value = Credentials("TESTONLY", "test-only")
    opened = Mock(return_value=session)
    monkeypatch.setattr(existing_core.sso_access, "open_session", opened)
    status = {
        "product": "OpenCDR Core",
        "management_contract_version": "2.1.0",
        "capabilities": {"iam_management": True},
        "deployment": DEPLOYMENT,
    }
    page = {"schema_version": "1.2.0", "deployment": DEPLOYMENT, "items": []}
    feed = "/detections/feed?limit=1"
    calls = []

    def transport(request, **_):
        assert request.get_method() == "GET" and request.data is None
        assert request.get_header("Authorization").startswith("AWS4-HMAC-SHA256")
        base = URL + "/management/observer"
        assert request.full_url.startswith(base + "/")
        path = request.full_url.removeprefix(base)
        calls.append(path)
        response = BytesIO(json.dumps({"/status": status, feed: page}[path]).encode())
        response.code = 200
        return response

    monkeypatch.setattr(core_api, "open_request", transport)
    return SimpleNamespace(
        sts=identity,
        cfn=cfn,
        stack=physical,
        api=api,
        opened=opened,
        calls=calls,
        status=status,
        page=page,
        feed=feed,
    )


def test_discovery_finds_standalone_and_stackset_without_local_plans_or_core_calls(aws):
    unrelated = stack("fleet")
    unrelated["Outputs"][0]["OutputValue"] = "OpenCDR Fleet Manager"
    pending = dict(stack("updating"), StackStatus="UPDATE_IN_PROGRESS")
    standalone = dict(stack("CustomCore"), StackStatus="UPDATE_COMPLETE")
    aws.cfn.describe_stacks.side_effect = [
        {"Stacks": [aws.stack, pending, unrelated], "NextToken": "next"},
        {"Stacks": [standalone]},
    ]
    assert existing_core.discover(SSO, REGION) == [
        dict(CANDIDATE, stack_id=standalone["StackId"], stack_name="CustomCore"),
        CANDIDATE,
    ]
    aws.opened.assert_called_once_with(profile_name=SSO, region_name=REGION)
    assert aws.cfn.describe_stacks.call_args_list == [call(), call(NextToken="next")]
    aws.cfn.describe_stack_resource.assert_not_called()
    assert not aws.calls


@pytest.mark.parametrize("key", ["ServiceEndpoint", "CoreApiUrl", "ApiGatewayRestApiUrl"])
def test_saved_member_without_fleet_uses_only_exact_stack_and_iam_observer(aws, key):
    aws.stack["Outputs"][3] = {"OutputKey": key, "OutputValue": URL + "/"}
    aws.stack["Parameters"].pop()
    item = existing_core.candidate(SSO, REGION, ARN)
    assert item == CANDIDATE and not aws.calls
    assert existing_core.verify(SSO, item) == AGENT
    assert aws.calls == ["/status", aws.feed]
    assert aws.cfn.describe_stacks.call_args_list == [call(StackName=ARN)] * 3
    assert (
        aws.cfn.describe_stack_resource.call_args_list
        == [call(StackName=ARN, LogicalResourceId="ApiGatewayRestApi")] * 2
    )


def test_stage_without_parameter_comes_from_exact_endpoint_and_live_identity(aws):
    aws.stack["Parameters"] = []
    assert existing_core.verify("named-profile", CANDIDATE) == AGENT


def test_extra_principal_allowed_but_not_exported_and_role_iterator_checked_twice(aws):
    aws.stack["Parameters"][1]["ParameterValue"] += ",arn:aws:iam::111111111111:role/Other"
    assert existing_core.verify(SSO, CANDIDATE, read_roles=iter(ROLES)) == AGENT


@pytest.mark.parametrize(
    "roles", [(), ROLES[:2], ROLES + ("extra",), ROLES[:2] + ROLES[:1], (None,) * 3, 12]
)
def test_invalid_fleet_role_input_stops_before_opening_session(aws, roles):
    with pytest.raises(FleetManagerError, match="three distinct"):
        existing_core.verify(SSO, CANDIDATE, read_roles=roles)
    aws.opened.assert_not_called()


@pytest.mark.parametrize("change", ["absent", "prefix", "duplicate", "altered-after-check"])
def test_role_presence_must_be_exact_and_rechecked(aws, change):
    modified = deepcopy(aws.stack)
    modified["Parameters"][1]["ParameterValue"] += "Extra"
    if change == "absent":
        aws.stack["Parameters"].pop()
    elif change == "duplicate":
        aws.stack["Parameters"].append(aws.stack["Parameters"][1])
    elif change == "prefix":
        aws.stack.update(modified)
    else:
        aws.cfn.describe_stacks.side_effect = [{"Stacks": [aws.stack]}, {"Stacks": [modified]}]
    with pytest.raises(FleetManagerError):
        existing_core.verify(SSO, CANDIDATE, read_roles=iter(ROLES))
    assert aws.calls == (["/status", aws.feed] if change == "altered-after-check" else [])


@pytest.mark.parametrize(
    "update",
    [
        {"PhysicalResourceId": "other"},
        {"ResourceType": "AWS::ApiGatewayV2::Api"},
        {"LogicalResourceId": "DifferentApi"},
        {"StackId": ARN + "0"},
        {"ResourceStatus": "DELETE_COMPLETE"},
    ],
)
def test_foreign_api_never_receives_a_signed_request(aws, update):
    aws.api.update(update)
    with pytest.raises(FleetManagerError, match="ownership"):
        existing_core.verify(SSO, CANDIDATE)
    assert not aws.calls


@pytest.mark.parametrize(
    "change",
    [
        "wrong-id",
        "wrong-name",
        "changing",
        "account",
        "region",
        "product",
        "stage",
        "duplicate-stage",
        "ambiguous-url",
        "host",
        "query",
        "missing",
        "candidate",
        "sts",
    ],
)
def test_inconsistent_stack_or_identity_stops_before_core_request(aws, change):
    item = CANDIDATE.copy()
    if change == "wrong-id":
        aws.stack["StackId"] = ARN[:-1] + "3"
    elif change == "wrong-name":
        aws.stack["StackName"] = "other"
    elif change == "changing":
        aws.stack["StackStatus"] = "UPDATE_IN_PROGRESS"
    elif change in {"account", "region", "product"}:
        idx = {"product": 0, "account": 1, "region": 2}[change]
        aws.stack["Outputs"][idx]["OutputValue"] = "wrong"
    elif change == "stage":
        aws.stack["Parameters"][0]["ParameterValue"] = "dev"
    elif change == "duplicate-stage":
        aws.stack["Parameters"].append(aws.stack["Parameters"][0])
    elif change == "ambiguous-url":
        aws.stack["Outputs"].append({"OutputKey": "CoreApiUrl", "OutputValue": URL + "2"})
    elif change in {"host", "query"}:
        aws.stack["Outputs"][3]["OutputValue"] = URL + ("?unsafe" if change == "query" else ".net")
    elif change == "missing":
        aws.stack["Outputs"].pop(3)
    elif change == "candidate":
        item["allow_writes"] = True
    elif change == "sts":
        aws.sts["Account"] = "111111111111"
    with pytest.raises(FleetManagerError):
        existing_core.verify(SSO, item)
    assert not aws.calls


@pytest.mark.parametrize(
    "changed",
    [
        {"product": "OpenCDR Fleet Manager"},
        {"deployment": dict(DEPLOYMENT, stage="dev")},
        {"management_contract_version": "1.9.0"},
        {"capabilities": {"iam_management": False}},
        {"capabilities": None},
    ],
)
def test_wrong_live_core_cannot_generate_an_agent(aws, changed):
    aws.status.update(changed)
    with pytest.raises(FleetManagerError):
        existing_core.verify(SSO, CANDIDATE)
    assert aws.calls == ["/status"]


@pytest.mark.parametrize(
    "changed",
    [
        {"deployment": dict(DEPLOYMENT, account_id="111111111111")},
        {"schema_version": "future"},
        {"items": [{}, {}]},
        {"items": None},
    ],
)
def test_unverified_feed_cannot_generate_an_agent(aws, changed):
    aws.page.update(changed)
    with pytest.raises(FleetManagerError, match="feed activation"):
        existing_core.verify(SSO, CANDIDATE)
    assert aws.calls == ["/status", aws.feed]


def test_incomplete_inventory_never_returns_partial_results(aws):
    aws.cfn.describe_stacks.return_value["NextToken"] = "repeated"
    with pytest.raises(FleetManagerError, match="pagination"):
        existing_core.discover(SSO, REGION)
    assert not aws.calls

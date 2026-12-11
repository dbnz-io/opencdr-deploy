from contextlib import ExitStack
from datetime import UTC, datetime

import boto3
import pytest
from botocore.stub import Stubber

from opencdr_deploy import regional_preflight as preflight
from opencdr_deploy.fleet_api import FleetManagerError

ACCOUNT = "111122223333"
EAST = "us-east-1"
EUROPE = "eu-west-1"
DISABLED = "ap-east-1"
ROLE_ID = "AROAEXAMPLE0123456789"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/cicd/reviewed-deploy"


class FixtureAWS:
    def __init__(self, resources):
        self.resources = resources
        self.region_name = EAST
        self.local = boto3.Session(
            aws_access_key_id="fixture",
            aws_secret_access_key="fixture",
            region_name=EAST,
        )
        self.clients = {}

    def stub(self, service, region=EAST):
        client = self.local.client(
            service,
            region_name=region,
            config=preflight.AWS_CONFIG,
        )
        stub = self.resources.enter_context(Stubber(client))
        self.clients[service, region] = (client, stub)
        return stub

    def client(self, service, *, region_name, config):
        assert config.ignore_configured_endpoint_urls is True
        return self.clients[service, region_name][0]

    def caller(self, account=ACCOUNT):
        self.stub("sts").add_response(
            "get_caller_identity",
            {
                "Account": account,
                "Arn": f"arn:aws:sts::{account}:assumed-role/reviewed-deploy/local",
                "UserId": f"{ROLE_ID}:local",
            },
            {},
        )

    def inventory(self, regions):
        self.stub("ec2").add_response(
            "describe_regions",
            {
                "Regions": [
                    {"RegionName": name, "OptInStatus": opt_in} for name, opt_in in regions
                ],
            },
            {"AllRegions": True},
        )

    def stack_missing(self, region):
        self.stub("cloudformation", region).add_client_error(
            "describe_stacks",
            service_error_code="ValidationError",
            service_message="Stack with id opencdr-pilot does not exist",
            expected_params={"StackName": "opencdr-pilot"},
        )

    def event_bus(self, region):
        self.stub("events", region).add_response(
            "describe_event_bus",
            {
                "Name": "default",
                "Arn": f"arn:aws:events:{region}:{ACCOUNT}:event-bus/default",
            },
            {"Name": "default"},
        )


@pytest.fixture
def aws(monkeypatch):
    with ExitStack() as stack:
        fixture = FixtureAWS(stack)

        def named_session(*, profile_name):
            assert profile_name == "deployment-profile"
            return fixture

        monkeypatch.setattr(preflight.boto3, "Session", named_session)
        yield fixture
        for _, stub in fixture.clients.values():
            stub.assert_no_pending_responses()


def test_discovery_and_permission_failure_are_per_region(aws):
    aws.caller()
    aws.inventory(
        [
            (EAST, "opt-in-not-required"),
            (EUROPE, "opt-in-not-required"),
            (DISABLED, "not-opted-in"),
        ]
    )
    aws.stack_missing(EAST)
    aws.event_bus(EAST)
    aws.stub("cloudformation", EUROPE).add_client_error(
        "describe_stacks",
        service_error_code="AccessDenied",
        service_message="Denied with an explicit deny in a service control policy",
        http_status_code=403,
        expected_params={"StackName": "opencdr-pilot"},
    )
    aws.event_bus(EUROPE)

    result = preflight.check(
        "deployment-profile",
        ACCOUNT,
        [EUROPE, DISABLED, EAST],
        stage="pilot",
        simulate=False,
    )
    denied, disabled, available = result["regions"]
    assert result["state"] == "partial"
    assert denied["state"] == "blocked"
    assert denied["missing_permissions"] == ["cloudformation:DescribeStacks"]
    assert denied["checks"][0]["policy"] == "scp"
    assert "explicit deny" not in str(result)
    assert disabled["state"] == "blocked" and not disabled["checks"]
    assert available["state"] == "available" and not available["missing_permissions"]
    assert available["checks"][0]["resource_state"] == "absent"
    assert all(permission["state"] == "unverified" for permission in available["write_permissions"])


def test_list_regions_fallback_paginates_and_retains_disabled_status(aws):
    aws.caller()
    aws.stub("ec2").add_client_error(
        "describe_regions", "UnauthorizedOperation", expected_params={"AllRegions": True}
    )
    account = aws.stub("account")
    account.add_response(
        "list_regions",
        {
            "Regions": [{"RegionName": EAST, "RegionOptStatus": "ENABLED_BY_DEFAULT"}],
            "NextToken": "more-results",
        },
        {"MaxResults": 50},
    )
    account.add_response(
        "list_regions",
        {
            "Regions": [{"RegionName": DISABLED, "RegionOptStatus": "ENABLING"}],
        },
        {"MaxResults": 50, "NextToken": "more-results"},
    )
    result = preflight.discover("deployment-profile", ACCOUNT)
    assert result["state"] == "complete"
    assert result["inventory_source"] == "account:ListRegions"
    assert [(r["region"], r["state"]) for r in result["regions"]] == [
        (DISABLED, "disabled"),
        (EAST, "enabled"),
    ]
    assert result["checks"][0]["state"] == "denied"


def test_no_regional_probe_when_the_exact_account_does_not_match(aws):
    aws.caller()
    with pytest.raises(FleetManagerError, match="different account"):
        preflight.check("deployment-profile", "999999999999", [EAST])


def test_iam_simulation_is_current_role_in_exact_region_and_stays_advisory(aws):
    aws.caller()
    aws.inventory([(EAST, "opt-in-not-required"), (EUROPE, "opt-in-not-required")])
    for region in (EAST, EUROPE):
        aws.stack_missing(region)
        aws.event_bus(region)
    iam = aws.stub("iam")
    iam.add_response(
        "get_role",
        {
            "Role": {
                "Path": "/cicd/",
                "RoleName": "reviewed-deploy",
                "RoleId": ROLE_ID,
                "Arn": ROLE_ARN,
                "CreateDate": datetime(2026, 1, 1, tzinfo=UTC),
            }
        },
        {"RoleName": "reviewed-deploy"},
    )
    actions = preflight.WRITE_ACTIONS["core"]
    for region in (EAST, EUROPE):
        iam.add_response(
            "simulate_principal_policy",
            {
                "EvaluationResults": [
                    {
                        "EvalActionName": actions[0],
                        "EvalDecision": "explicitDeny" if region == EUROPE else "allowed",
                        "OrganizationsDecisionDetail": {"AllowedByOrganizations": region == EAST},
                    },
                    {
                        "EvalActionName": actions[1],
                        "EvalDecision": "allowed",
                        "MissingContextValues": ["iam:PassedToService"],
                    },
                    {
                        "EvalActionName": actions[2],
                        "EvalDecision": "implicitDeny",
                    },
                ],
                "IsTruncated": False,
            },
            {
                "PolicySourceArn": ROLE_ARN,
                "ActionNames": list(actions),
                "MaxItems": len(actions),
                "ContextEntries": [
                    {
                        "ContextKeyName": "aws:RequestedRegion",
                        "ContextKeyValues": [region],
                        "ContextKeyType": "string",
                    }
                ],
            },
        )
    result = preflight.check("deployment-profile", ACCOUNT, [EAST, EUROPE], stage="pilot")
    available, blocked = result["regions"]
    assert result["write_verification"] == "advisory-only"
    assert available["state"] == "available" and not available["missing_permissions"]
    assert available["write_permissions"][1]["state"] == "unverified"
    assert available["write_permissions"][2]["state"] == "simulated-implicitDeny"
    assert blocked["state"] == "blocked" and blocked["missing_permissions"] == [actions[0]]
    assert blocked["write_permissions"][0]["policy"] == "scp"


def test_ambiguous_s3_head_is_unverified_and_scoped_to_exact_owner(aws):
    aws.caller()
    aws.inventory([(EAST, "opt-in-not-required")])
    aws.stack_missing(EAST)
    aws.event_bus(EAST)
    aws.stub("s3", EAST).add_client_error(
        "head_bucket",
        "403",
        http_status_code=403,
        expected_params={"Bucket": "opencdr-test-artifacts", "ExpectedBucketOwner": ACCOUNT},
    )
    report = preflight.check(
        "deployment-profile",
        ACCOUNT,
        [EAST],
        stage="pilot",
        simulate=False,
        artifact_buckets={EAST: "opencdr-test-artifacts"},
    )
    observation = report["regions"][0]
    assert observation["state"] == "unverified"
    assert observation["checks"][-1]["code"] == "bucket-access-or-owner-unverified"
    assert not observation["missing_permissions"]


def test_stackset_admin_reports_exact_read_permission_and_delegated_call_as(aws):
    aws.caller()
    aws.inventory([(EAST, "opt-in-not-required")])
    aws.stub("cloudformation").add_client_error(
        "describe_stack_set",
        service_error_code="AccessDenied",
        service_message="not authorized because no identity-based policy allows action",
        http_status_code=403,
        expected_params={
            "StackSetName": "reviewed-set",
            "CallAs": "DELEGATED_ADMIN",
        },
    )
    observation = preflight.check(
        "deployment-profile",
        ACCOUNT,
        [EAST],
        kind="stackset-admin",
        simulate=False,
        call_as="delegated-admin",
        stack_set_name="reviewed-set",
    )["regions"][0]
    assert observation["state"] == "blocked"
    assert observation["missing_permissions"] == ["cloudformation:DescribeStackSet"]
    assert observation["checks"][0]["policy"] == "identity"


def test_restricted_seed_region_falls_back_to_named_profiles_region(aws):
    aws.caller()
    aws.region_name = EUROPE
    aws.stub("ec2").add_client_error(
        "describe_regions",
        "UnauthorizedOperation",
        expected_params={"AllRegions": True},
    )
    aws.stub("ec2", EUROPE).add_response(
        "describe_regions",
        {"Regions": [{"RegionName": EUROPE, "OptInStatus": "opt-in-not-required"}]},
        {"AllRegions": True},
    )
    result = preflight.discover("deployment-profile", ACCOUNT)
    assert result["state"] == "complete"
    assert [check["region"] for check in result["checks"]] == [EAST, EUROPE]
    assert result["regions"][0]["state"] == "enabled"


@pytest.mark.parametrize("kind", ("stackset-admin", "stackset-artifact"))
def test_stackset_bucket_policy_failure_reports_aws_action(aws, kind):
    aws.caller()
    aws.inventory([(EAST, "opt-in-not-required")])
    if kind == "stackset-admin":
        cfn = aws.stub("cloudformation")
        cfn.add_response(
            "list_stack_sets",
            {"Summaries": []},
            {"Status": "ACTIVE", "MaxResults": 1, "CallAs": "SELF"},
        )
    bucket = "opencdr-test-artifacts"
    expected = {"Bucket": bucket, "ExpectedBucketOwner": ACCOUNT}
    s3 = aws.stub("s3")
    s3.add_response("head_bucket", {"BucketRegion": EAST}, expected)
    s3.add_response("get_bucket_location", {}, expected)
    s3.add_response("get_bucket_versioning", {"Status": "Enabled"}, expected)
    s3.add_client_error("get_bucket_policy", "AccessDenied", expected_params=expected)
    observation = preflight.check(
        "deployment-profile",
        ACCOUNT,
        [EAST],
        kind=kind,
        simulate=False,
        artifact_buckets={EAST: bucket},
    )["regions"][0]
    assert observation["state"] == "blocked"
    assert observation["missing_permissions"] == ["s3:GetBucketPolicy"]


def test_exact_stack_lookup_surfaces_existing_ready_core(aws):
    aws.caller()
    aws.inventory([(EAST, "opt-in-not-required")])
    aws.event_bus(EAST)
    aws.stub("cloudformation").add_response(
        "describe_stacks",
        {
            "Stacks": [
                {
                    "StackName": "opencdr-pilot",
                    "StackStatus": "CREATE_COMPLETE",
                    "CreationTime": datetime(2026, 1, 1, tzinfo=UTC),
                }
            ]
        },
        {"StackName": "opencdr-pilot"},
    )
    observation = preflight.check(
        "deployment-profile",
        ACCOUNT,
        [EAST],
        stage="pilot",
        simulate=False,
    )["regions"][0]
    assert observation["checks"][0]["resource_state"] == "present"
    assert observation["checks"][0]["resource_status"] == "CREATE_COMPLETE"


def test_exact_forwarder_rule_permission_is_verified_before_creating_the_rule(aws):
    aws.caller()
    aws.inventory([(EAST, "opt-in-not-required")])
    aws.stub("cloudformation").add_client_error(
        "describe_stacks",
        service_error_code="ValidationError",
        service_message="Stack with id opencdr-pilot-region-forwarder does not exist",
        expected_params={"StackName": "opencdr-pilot-region-forwarder"},
    )
    aws.event_bus(EAST)
    events = aws.clients["events", EAST][1]
    events.add_client_error(
        "describe_rule",
        "ResourceNotFoundException",
        expected_params={"Name": "opencdr-pilot-region-forwarder"},
    )
    events.add_client_error(
        "list_targets_by_rule",
        "AccessDeniedException",
        expected_params={"Rule": "opencdr-pilot-region-forwarder", "Limit": 1},
    )
    observation = preflight.check(
        "deployment-profile",
        ACCOUNT,
        [EAST],
        stage="pilot",
        kind="forwarding",
        simulate=False,
    )["regions"][0]
    assert observation["state"] == "blocked"
    assert observation["checks"][2]["resource_state"] == "absent"
    assert observation["missing_permissions"] == ["events:ListTargetsByRule"]

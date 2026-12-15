from contextlib import ExitStack
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import Mock, call

import boto3
import pytest
from botocore.exceptions import (
    ClientError,
    EndpointConnectionError,
    NoCredentialsError,
    SSOTokenLoadError,
    TokenRetrievalError,
    UnauthorizedSSOTokenError,
)
from botocore.stub import Stubber

from opencdr_deploy import cli, regional_install, sso_access, sso_discovery
from opencdr_deploy import guided_wizard as wizard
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

        monkeypatch.setattr(boto3, "Session", named_session)
        yield fixture
        for _, stub in fixture.clients.values():
            stub.assert_no_pending_responses()


def _sts_error(code):
    return ClientError(
        {"Error": {"Code": code, "Message": "private AWS detail"}}, "GetCallerIdentity"
    )


def _failed_session(error):
    session = Mock(region_name=EUROPE)
    session.client.return_value.get_caller_identity.side_effect = error
    return session


@pytest.mark.parametrize(
    "error",
    [
        UnauthorizedSSOTokenError(),
        SSOTokenLoadError(error_msg="private AWS detail"),
        TokenRetrievalError(provider="sso", error_msg="private AWS detail"),
        _sts_error("ExpiredToken"),
        _sts_error("ExpiredTokenException"),
    ],
)
def test_expired_sts_sign_in_reaches_wizard_without_trying_other_regions(monkeypatch, error):
    session = _failed_session(error)
    monkeypatch.setattr(preflight, "open_session", Mock(return_value=session))
    with pytest.raises(type(error)) as failure:
        preflight.discover("deployment-profile", ACCOUNT)
    assert failure.value is error
    session.client.assert_called_once_with("sts", region_name=EAST, config=preflight.AWS_CONFIG)
    assert "private AWS detail" not in str(regional_install._failed_state(error))


@pytest.mark.parametrize(
    "error",
    [_sts_error("AccessDenied"), TokenRetrievalError(provider="other", error_msg="private")],
)
def test_other_sts_failures_keep_region_fallback_and_sanitized_error(monkeypatch, error):
    session = _failed_session(error)
    monkeypatch.setattr(preflight, "open_session", Mock(return_value=session))
    monkeypatch.setattr(wizard, "_refresh_sso", Mock(side_effect=AssertionError))
    with pytest.raises(FleetManagerError, match="sts:GetCallerIdentity") as failure:
        regional_install._refresh_preflight("deployment-profile", ACCOUNT, EAST, "member", "pilot")
    assert "private" not in str(failure.value)
    assert [item.kwargs["region_name"] for item in session.client.call_args_list] == [EAST, EUROPE]


@pytest.fixture
def sign_in(monkeypatch):
    sessions = {"team": {"sso_start_url": "https://fixture.awsapps.com/start", "sso_region": EAST}}
    profiles = {"deployment-profile": {"sso_session": "team"}}
    config = SimpleNamespace(full_config={"profiles": profiles, "sso_sessions": sessions})
    monkeypatch.setattr(sso_discovery, "sessions", lambda: sessions)
    monkeypatch.setattr(sso_access, "get_session", lambda: config)
    monkeypatch.setattr(wizard, "get_session", lambda: config)
    monkeypatch.setattr(wizard.shutil, "which", lambda _: "/fixture/aws")
    consent = Mock(return_value="yes")
    login = Mock(return_value=SimpleNamespace(returncode=0))
    monkeypatch.setattr(wizard, "ask_yes_no", consent)
    monkeypatch.setattr(wizard.subprocess, "run", login)
    return consent, login


@pytest.mark.parametrize("managed", [True, False])
def test_resume_refreshes_exact_sso_and_reopens_only_the_member_read(
    monkeypatch, aws, sign_in, managed
):
    consent, login = sign_in
    profile = (
        sso_access.profile_for("team", ACCOUNT, "Installer") if managed else "deployment-profile"
    )
    flag, name = ("--sso-session", "team") if managed else ("--profile", profile)
    expired = _failed_session(_sts_error("ExpiredToken"))
    open_session = Mock(side_effect=[expired, aws])
    monkeypatch.setattr(preflight, "open_session", open_session)
    aws.caller()
    aws.inventory([(EAST, "opt-in-not-required")])
    aws.stack_missing(EAST)
    aws.event_bus(EAST)

    regional_install._refresh_preflight(profile, ACCOUNT, EAST, "member", "pilot", simulate=False)

    consent.assert_called_once()
    assert name in consent.call_args.args[0]
    login.assert_called_once()
    assert login.call_args.args[0] == ["/fixture/aws", "sso", "login", flag, name]
    assert open_session.call_args_list == [call(profile_name=profile)] * 2
    expired.client.assert_called_once()


@pytest.mark.parametrize(
    ("answer", "exit_code", "reads"), [("no", 0, 1), ("yes", 1, 1), ("yes", 0, 2)]
)
def test_resume_decline_login_failure_or_second_expiry_stops_without_reprompt(
    monkeypatch, sign_in, answer, exit_code, reads
):
    consent, login = sign_in
    consent.return_value = answer
    login.return_value.returncode = exit_code
    profile = sso_access.profile_for("team", ACCOUNT, "Installer")
    opened = Mock(side_effect=SSOTokenLoadError(error_msg="private AWS detail"))
    monkeypatch.setattr(preflight, "open_session", opened)

    with pytest.raises(FleetManagerError, match="sign-in is still required") as failure:
        regional_install._refresh_preflight(profile, ACCOUNT, EAST, "member", "pilot")

    assert "private AWS detail" not in str(failure.value)
    assert "SSO · Installer" in str(failure.value)
    assert opened.call_args_list == [call(profile_name=profile)] * reads
    consent.assert_called_once()
    assert login.call_count == int(answer == "yes")


def test_resume_rechecks_the_exact_account_after_sign_in(monkeypatch, aws, sign_in):
    profile = sso_access.profile_for("team", ACCOUNT, "Installer")
    expired = _failed_session(_sts_error("ExpiredToken"))
    monkeypatch.setattr(preflight, "open_session", Mock(side_effect=[expired, aws]))
    aws.caller(account="999999999999")
    with pytest.raises(FleetManagerError, match="different account"):
        regional_install._refresh_preflight(profile, ACCOUNT, EAST, "member", "pilot")
    consent, login = sign_in
    consent.assert_called_once()
    login.assert_called_once()


@pytest.mark.parametrize(
    "error",
    [
        _sts_error("ExpiredToken"),
        SSOTokenLoadError(error_msg="private"),
        _sts_error("UnknownError"),
        TokenRetrievalError(provider="other", error_msg="private"),
    ],
)
def test_noninteractive_preflight_sanitizes_sign_in_errors(monkeypatch, capsys, sign_in, error):
    consent, login = sign_in
    monkeypatch.setattr(preflight, "open_session", Mock(return_value=_failed_session(error)))
    args = ["install", "preflight", "--profile", "deployment-profile"]
    assert cli.main([*args, "--account-id", ACCOUNT, "--region", EAST]) == 1
    captured = capsys.readouterr()
    assert not captured.out and "ERROR" in captured.err and "private" not in captured.err
    assert "mutation" not in captured.err
    if preflight.sign_in_expired(error):
        assert "sign-in is missing or expired" in captured.err
    consent.assert_not_called()
    login.assert_not_called()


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


@pytest.mark.parametrize("code", ["StackSetNotFound", "StackSetNotFoundException"])
def test_stackset_preflight_allows_new_delegated_set(aws, code):
    aws.stub("cloudformation").add_client_error(
        "describe_stack_set",
        service_error_code=code,
        expected_params={"StackSetName": "reviewed-set", "CallAs": "DELEGATED_ADMIN"},
    )
    result = preflight._stack_read(
        aws, EAST, "stackset-admin", "pilot", "DELEGATED_ADMIN", "reviewed-set"
    )
    assert result["state"] == "allowed" and result["resource_state"] == "absent"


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


@pytest.mark.parametrize(
    ("problem", "message"),
    [
        (_sts_error("Throttling"), "limited requests"),
        (_sts_error("InvalidClientTokenId"), "rejected the session token"),
        (_sts_error("SignatureDoesNotMatch"), "signature"),
        (_sts_error("AccessDenied"), "denied"),
        (NoCredentialsError(), "credentials are missing"),
        (EndpointConnectionError(endpoint_url="private"), "network"),
        (_sts_error("Other"), "identity is unverified"),
    ],
)
def test_identity_read_failure_guidance(monkeypatch, capsys, problem, message):
    monkeypatch.setattr(preflight, "open_session", Mock(return_value=_failed_session(problem)))
    args = ["install", "preflight", "--profile", "deployment-profile", "--region", EAST]
    assert cli.main(args) == 1
    output = capsys.readouterr()
    assert not output.out and message in output.err
    assert "deployment-profile" in output.err and "sts:GetCallerIdentity" in output.err
    assert "private" not in output.err and "mutation" not in output.err


@pytest.mark.parametrize(
    ("state", "second", "expected"),
    [("complete", "available", 0), ("partial", "blocked", 1), ("complete", "unverified", 1)],
)
def test_require_all_is_opt_in_and_preserves_the_report(
    monkeypatch, capsys, state, second, expected
):
    report = {
        "state": state,
        "regions": [{"region": EAST, "state": "available"}, {"region": EUROPE, "state": second}],
    }
    monkeypatch.setattr(preflight, "check", Mock(return_value=report))
    args = ["install", "preflight", "--profile", "deployment-profile", "--account-id", ACCOUNT]
    assert cli.main([*args, "--require-all"]) == 1
    preflight.check.assert_not_called()
    assert "--region" in capsys.readouterr().err
    args += ["--region", EAST, "--region", EUROPE]
    assert cli.main(args) == 0
    ordinary = capsys.readouterr()
    assert cli.main([*args, "--require-all"]) == expected
    assert capsys.readouterr() == ordinary

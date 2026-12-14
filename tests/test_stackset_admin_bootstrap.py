import json
import stat
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from botocore import xform_name
from botocore.exceptions import ClientError, EndpointConnectionError
from botocore.session import Session
from botocore.validate import validate_parameters

from opencdr_deploy import stackset_admin_bootstrap as bootstrap
from opencdr_deploy.fleet_api import FleetManagerError

MANAGEMENT = "111111111111"
DELEGATE = "222222222222"
ORG = "o-abcdefghij"
REGION = "us-east-1"
MEMBER_ARN = f"arn:aws:organizations::{MANAGEMENT}:account/{ORG}/{DELEGATE}"
NOW = datetime(2026, 12, 10, 17, tzinfo=UTC)


class Aws:
    def __init__(self, *, trusted=False, delegated=False):
        self.trusted = trusted
        self.org_trusted = trusted
        self.delegated = delegated
        self.delegate_read = "ENABLED"
        self.configured_delegate_id = DELEGATE
        self.account_state = "ACTIVE"
        self.organization = ORG
        self.feature_set = "ALL"
        self.trust_delayed = False
        self.delegation_delayed = False
        self.activate_error = None
        self.register_error = None
        self.profile_suffix = "session-one"
        self.profile_role = "A-Role"
        self.extra_admins = []
        self.pages = {}
        self.operations = []
        self.models = {}

    def client(self, profile, service, *, config, region_name):
        assert region_name == REGION
        assert config.retries["total_max_attempts"] == 1
        assert config.ignore_configured_endpoint_urls is True
        if service not in self.models:
            model = Session().get_service_model(service)
            self.models[service] = {
                xform_name(name): model.operation_model(name) for name in model.operation_names
            }
        operations = {name: self.make_call(profile, service, name) for name in self.models[service]}
        return SimpleNamespace(**operations)

    def make_call(self, profile, service, name):
        def method(**kwargs):
            operation = self.models[service][name]
            if operation.input_shape:
                validate_parameters(kwargs, operation.input_shape)
            else:
                assert not kwargs
            self.operations.append((profile, name, kwargs))
            result = self.dispatch(profile, name, kwargs)
            if operation.output_shape:
                validate_parameters(result, operation.output_shape)
            return result

        return method

    def session(self, profile):
        return SimpleNamespace(
            client=lambda service, **options: self.client(profile, service, **options)
        )

    def request(self, tmp_path):
        return {
            "management_profile": "management",
            "fleet_profile": "member",
            "organization_id": ORG,
            "management_account_id": MANAGEMENT,
            "fleet_account_id": DELEGATE,
            "region": REGION,
            "management_session": self.session("management"),
            "fleet_session": self.session("member"),
            "output": tmp_path / "review.json",
        }

    def reviewed(self, tmp_path):
        request = self.request(tmp_path)
        report = bootstrap.plan_stackset_admin(**request)
        run = {
            "plan": request["output"],
            "plan_sha256": report["plan_sha256"],
            **{
                key: value
                for key, value in request.items()
                if key.endswith(("_profile", "_session"))
            },
        }
        return report, run

    def dispatch(self, profile, name, params):
        if name == "get_caller_identity":
            account = MANAGEMENT if profile == "management" else self.configured_delegate_id
            role = "ManagementRole" if profile == "management" else self.profile_role
            return {
                "Account": account,
                "Arn": f"arn:aws:sts::{account}:assumed-role/{role}/{self.profile_suffix}",
                "UserId": f"AROA{role.upper()}12:{self.profile_suffix}",
            }
        if name == "describe_organizations_access":
            if profile == "member":
                assert params == {"CallAs": "DELEGATED_ADMIN"}
                assert self.trusted and self.org_trusted and self.delegated
                if isinstance(self.delegate_read, ClientError):
                    raise self.delegate_read
                return {"Status": self.delegate_read}
            assert params == {"CallAs": "SELF"}
            return {"Status": "ENABLED" if self.trusted else "DISABLED"}
        if name == "list_stack_sets":
            assert profile == "member" and self.delegated
            assert params == {"CallAs": "DELEGATED_ADMIN", "MaxResults": 1, "Status": "ACTIVE"}
            return {"Summaries": []}
        assert profile == "management"
        if name == "describe_organization":
            return {
                "Organization": {
                    "Id": self.organization,
                    "MasterAccountId": MANAGEMENT,
                    "FeatureSet": self.feature_set,
                }
            }
        if name == "describe_account":
            assert params == {"AccountId": DELEGATE}
            return {"Account": {"Id": DELEGATE, "Arn": MEMBER_ARN, "State": self.account_state}}
        if name == "list_aws_service_access_for_organization":
            if self.pages.get("trust"):
                return self.pages["trust"][params.get("NextToken")]
            service = {"ServicePrincipal": "member.org.stacksets.cloudformation.amazonaws.com"}
            return {"EnabledServicePrincipals": [service] if self.org_trusted else []}
        if name == "list_delegated_administrators":
            assert params["ServicePrincipal"] == bootstrap.DELEGATE_PRINCIPAL
            if self.pages.get("delegation"):
                return self.pages["delegation"][params.get("NextToken")]
            rows = list(self.extra_admins)
            if self.delegated:
                rows.append({"Id": DELEGATE, "Arn": MEMBER_ARN, "State": "ACTIVE"})
            return {"DelegatedAdministrators": rows}
        if name == "activate_organizations_access":
            if self.activate_error:
                raise self.activate_error
            self.trusted = self.org_trusted = not self.trust_delayed
            return {}
        if name == "register_delegated_administrator":
            assert self.trusted and self.org_trusted
            assert params == {
                "AccountId": DELEGATE,
                "ServicePrincipal": bootstrap.DELEGATE_PRINCIPAL,
            }
            if self.register_error:
                raise self.register_error
            self.delegated = not self.delegation_delayed
            return {}
        raise AssertionError(name)

    @property
    def writes(self):
        return [
            name
            for _, name, _ in self.operations
            if name in ("activate_organizations_access", "register_delegated_administrator")
        ]


def denied(operation):
    return ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "private-AWS-diagnostic"}}, operation
    )


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    monkeypatch.setattr(bootstrap, "_now", lambda: NOW)


def test_reuses_existing_authorized_delegation(tmp_path):
    aws = Aws(trusted=True, delegated=True)
    request = aws.request(tmp_path)
    inspected = bootstrap.inspect_stackset_admin(
        **{key: val for key, val in request.items() if key != "output"}
    )
    assert inspected["state"] == "ready"
    assert inspected["steps"] == []
    assert inspected["delegated_profile"] == "verified"
    assert not request["output"].exists()
    plan, run = aws.reviewed(tmp_path)
    assert plan["state"] == "ready"
    assert bootstrap.apply_stackset_admin(**run)["state"] == "ready"
    assert bootstrap.observe_stackset_admin(**run)["state"] == "ready"
    assert aws.writes == []


def test_fresh_plan_executes_and_verifies_exact_two_writes_once(tmp_path):
    aws = Aws()
    plan, run = aws.reviewed(tmp_path)
    assert plan["state"] == "prepared"
    activate, register = plan["steps"]
    assert activate["api"] == "cloudformation:ActivateOrganizationsAccess"
    assert activate["service_principal"] == "member.org.stacksets.cloudformation.amazonaws.com"
    assert "organizations:EnableAWSServiceAccess" in activate["required_management_permissions"]
    assert "iam:CreateServiceLinkedRole" in activate["required_management_permissions"]
    assert register["api"] == "organizations:RegisterDelegatedAdministrator"
    assert register["parameters"] == {
        "AccountId": DELEGATE,
        "ServicePrincipal": "member.org.stacksets.cloudformation.amazonaws.com",
    }
    assert "entire AWS Organization" in activate["effect"]
    assert aws.writes == []
    assert bootstrap.observe_stackset_admin(**run)["state"] == "prepared"
    aws.profile_suffix = "renewed-session-with-same-roles"
    result = bootstrap.apply_stackset_admin(**run)
    assert result["state"] == "ready"
    assert result["trust"] == "enabled" and result["delegate"] == "registered"
    assert result["delegated_profile"] == "verified"
    assert aws.writes == ["activate_organizations_access", "register_delegated_administrator"]
    assert [attempt["receipt"] for attempt in result["attempts"]] == ["accepted", "accepted"]
    assert bootstrap.apply_stackset_admin(**run)["state"] == "ready"
    assert bootstrap.observe_stackset_admin(**run)["attempts"] == result["attempts"]
    assert len(aws.writes) == 2
    assert len(list(tmp_path.iterdir())) == 5
    assert all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in tmp_path.iterdir())


def test_existing_trust_only_reviews_registration(tmp_path):
    aws = Aws(trusted=True)
    plan, run = aws.reviewed(tmp_path)
    assert [step["id"] for step in plan["steps"]] == [bootstrap.REGISTER]
    assert bootstrap.apply_stackset_admin(**run)["state"] == "ready"
    assert aws.writes == ["register_delegated_administrator"]


def test_propagation_does_not_repeat_writes_or_confirm_profile_too_soon(tmp_path):
    aws = Aws()
    aws.trust_delayed = aws.delegation_delayed = True
    _, run = aws.reviewed(tmp_path)
    first = bootstrap.apply_stackset_admin(**run)
    assert first["state"] == "pending"
    assert first["attempts"][0]["receipt"] == "accepted"
    assert aws.writes == ["activate_organizations_access"]
    aws.trusted = True
    readback = bootstrap.observe_stackset_admin(**run)
    assert readback["trust"] == "pending"
    assert readback["blockers"] == ["trusted_access_propagating"]
    assert bootstrap.apply_stackset_admin(**run)["state"] == "pending"
    assert len(aws.writes) == 1
    aws.org_trusted = True
    assert bootstrap.apply_stackset_admin(**run)["state"] == "pending"
    assert len(aws.writes) == 2
    aws.delegated = True
    aws.delegate_read = "DISABLED"
    assert bootstrap.observe_stackset_admin(**run)["delegated_profile"] == "pending"
    aws.delegate_read = denied("DescribeOrganizationsAccess")
    rejected = bootstrap.observe_stackset_admin(**run)
    assert rejected["state"] == "denied"
    assert "private-AWS-diagnostic" not in json.dumps(rejected)
    aws.delegate_read = "ENABLED"
    assert bootstrap.observe_stackset_admin(**run)["state"] == "ready"
    assert len(aws.writes) == 2


@pytest.mark.parametrize("lost_step", [bootstrap.ACTIVATE, bootstrap.REGISTER])
def test_lost_write_ack_reconciles_original_attempt_without_resending(tmp_path, lost_step):
    aws = Aws(trusted=lost_step == bootstrap.REGISTER)
    error = EndpointConnectionError(endpoint_url="https://example.invalid/private-path")
    if lost_step == bootstrap.ACTIVATE:
        aws.activate_error = error
    else:
        aws.register_error = error
    _, run = aws.reviewed(tmp_path)
    unknown = bootstrap.apply_stackset_admin(**run)
    assert unknown["state"] == "unknown"
    assert unknown["attempts"][0]["receipt"] == "unknown"
    assert "private-path" not in json.dumps(unknown)
    assert bootstrap.apply_stackset_admin(**run)["attempts"] == unknown["attempts"]
    assert len(aws.writes) == 1
    if lost_step == bootstrap.ACTIVATE:
        aws.trusted = aws.org_trusted = True
    else:
        aws.delegated = True
    assert bootstrap.apply_stackset_admin(**run)["state"] == "ready"
    assert (
        aws.writes.count(
            "activate_organizations_access"
            if lost_step == bootstrap.ACTIVATE
            else "register_delegated_administrator"
        )
        == 1
    )


def test_management_write_denial_is_retained(tmp_path):
    aws = Aws(trusted=True)
    aws.register_error = denied("RegisterDelegatedAdministrator")
    _, run = aws.reviewed(tmp_path)
    report = bootstrap.apply_stackset_admin(**run)
    assert report["state"] == "denied"
    assert report["attempts"][0]["receipt"] == "denied"
    assert "private-AWS-diagnostic" not in json.dumps(report)
    assert bootstrap.observe_stackset_admin(**run)["state"] == "denied"
    assert bootstrap.apply_stackset_admin(**run)["state"] == "denied"
    assert len(aws.writes) == 1


@pytest.mark.parametrize(
    ("before_apply", "reason"),
    [
        (lambda aws: setattr(aws, "profile_role", "OtherRole"), "reviewed_principal_changed"),
        (
            lambda aws: setattr(aws, "configured_delegate_id", "555555555555"),
            "aws_identity_mismatch",
        ),
        (
            lambda aws: setattr(aws, "organization", "o-zyxwvutsrq"),
            "organization_identity_or_features_changed",
        ),
        (
            lambda aws: setattr(aws, "account_state", "SUSPENDED"),
            "selected_account_not_verified_active",
        ),
        (lambda aws: setattr(aws, "delegated", True), "reviewed_aws_state_changed"),
    ],
)
def test_changed_scope_or_aws_baseline_is_fenced(tmp_path, before_apply, reason):
    aws = Aws(trusted=True)
    _, run = aws.reviewed(tmp_path)
    before_apply(aws)
    assert bootstrap.apply_stackset_admin(**run)["state"] == "stale"
    assert bootstrap.observe_stackset_admin(**run)["blockers"] == [reason]
    assert not aws.writes


def test_pin_review_expiry_and_custody_checks(tmp_path, monkeypatch):
    aws = Aws()
    _, run = aws.reviewed(tmp_path)
    with pytest.raises(FleetManagerError, match="reviewed digest"):
        bootstrap.apply_stackset_admin(**{**run, "plan_sha256": "b" * 64})
    with pytest.raises(FleetManagerError, match="profiles changed"):
        bootstrap.apply_stackset_admin(**{**run, "fleet_profile": "some-other-profile"})
    copy = tmp_path / "duplicate.json"
    copy.write_bytes(run["plan"].read_bytes())
    with pytest.raises(FleetManagerError, match="custody path"):
        bootstrap.apply_stackset_admin(**{**run, "plan": copy})
    monkeypatch.setattr(bootstrap, "_now", lambda: NOW + timedelta(hours=25))
    assert bootstrap.apply_stackset_admin(**run)["blockers"] == ["review_expired"]
    assert not aws.writes


def test_pending_trust_and_quota_do_not_produce_write_review(tmp_path):
    aws = Aws()
    aws.trusted = True
    request = aws.request(tmp_path)
    report = bootstrap.plan_stackset_admin(**request)
    assert report["state"] == "pending"
    assert report["blockers"] == ["trusted_access_readback_mismatch"]
    assert report["attempts"] == []
    assert not request["output"].exists()
    aws.org_trusted = True
    aws.extra_admins = [{"Id": f"44444444444{index}"} for index in range(5)]
    report = bootstrap.plan_stackset_admin(**request)
    assert report["state"] == "denied"
    assert report["blockers"] == ["delegated_administrator_limit_reached"]
    assert "plan_sha256" not in report and not request["output"].exists()
    assert aws.writes == []


def test_management_role_principal_alone_does_not_confirm_trusted_access(tmp_path):
    aws = Aws(trusted=True)
    aws.pages["trust"] = {
        None: {
            "EnabledServicePrincipals": [
                {"ServicePrincipal": "stacksets.cloudformation.amazonaws.com"},
            ]
        }
    }
    request = aws.request(tmp_path)
    report = bootstrap.plan_stackset_admin(**request)
    assert report["state"] == "pending"
    assert report["blockers"] == ["trusted_access_readback_mismatch"]
    assert not request["output"].exists()
    assert not aws.writes


@pytest.mark.parametrize("state", ["denied", "unknown"])
def test_trust_mismatch_does_not_mask_failed_activation_receipt(tmp_path, state):
    aws = Aws()
    aws.activate_error = (
        denied("ActivateOrganizationsAccess")
        if state == "denied"
        else EndpointConnectionError(endpoint_url="https://example.invalid")
    )
    _, run = aws.reviewed(tmp_path)
    assert bootstrap.apply_stackset_admin(**run)["state"] == state
    aws.trusted = True
    result = bootstrap.observe_stackset_admin(**run)
    assert result["state"] == state
    assert result["blockers"] == [bootstrap.ACTIVATE + "_outcome_unconfirmed"]
    assert bootstrap.apply_stackset_admin(**run)["state"] == state
    assert aws.writes == ["activate_organizations_access"]


@pytest.mark.parametrize("attempted", [False, True])
def test_legacy_activation_review_cannot_authorize_new_writes(tmp_path, monkeypatch, attempted):
    aws = Aws()
    aws.trust_delayed = True
    with monkeypatch.context() as old:
        old.setattr(bootstrap, "TRUST_PRINCIPAL", "stacksets.cloudformation.amazonaws.com")
        _, run = aws.reviewed(tmp_path)
        if attempted:
            assert bootstrap.apply_stackset_admin(**run)["state"] == "pending"

    if attempted:
        aws.trusted = aws.org_trusted = True
    observed = bootstrap.observe_stackset_admin(**run)
    assert observed["state"] == "stale"
    assert observed["blockers"] == ["reviewed_trusted_access_principal_changed"]
    assert [row["receipt"] for row in observed["attempts"]] == (["accepted"] if attempted else [])
    applied = bootstrap.apply_stackset_admin(**run)
    assert applied["state"] == "stale"
    assert applied["attempts"] == observed["attempts"]
    assert aws.writes == (["activate_organizations_access"] if attempted else [])


@pytest.mark.parametrize(
    ("message", "state"),
    [
        ("Account used is not a delegated administrator", "pending"),
        ("Unrelated AWS validation failure", "unknown"),
    ],
)
def test_delegated_profile_readback_after_confirmed_registration(tmp_path, message, state):
    aws = Aws(trusted=True)
    _, run = aws.reviewed(tmp_path)
    aws.delegate_read = ClientError(
        {"Error": {"Code": "ValidationError", "Message": message}}, "DescribeOrganizationsAccess"
    )
    result = bootstrap.apply_stackset_admin(**run)
    assert result["state"] == state
    assert result["delegate"] == "registered"
    assert bootstrap.observe_stackset_admin(**run)["state"] == state
    assert bootstrap.apply_stackset_admin(**run)["state"] == state
    assert aws.writes == ["register_delegated_administrator"]


def test_pagination_and_unconfirmed_attempt_fence(tmp_path):
    aws = Aws(trusted=True)
    aws.pages["trust"] = {
        None: {"EnabledServicePrincipals": [], "NextToken": "later"},
        "later": {"EnabledServicePrincipals": [{"ServicePrincipal": bootstrap.TRUST_PRINCIPAL}]},
    }
    aws.pages["delegation"] = {
        None: {"DelegatedAdministrators": [], "NextToken": "later"},
        "later": {"DelegatedAdministrators": []},
    }
    report, run = aws.reviewed(tmp_path)
    assert report["state"] == "prepared"
    attempt, _ = bootstrap._journal_paths(run["plan"], bootstrap.REGISTER)
    bootstrap._publish(
        attempt,
        {
            "step": bootstrap.REGISTER,
            "plan_sha256": run["plan_sha256"],
            "reference": f"{report['plan_id']}-{bootstrap.REGISTER}",
        },
    )
    observed = bootstrap.apply_stackset_admin(**run)
    assert observed["state"] == "unknown"
    assert len(observed["attempts"]) == 1
    assert aws.writes == []

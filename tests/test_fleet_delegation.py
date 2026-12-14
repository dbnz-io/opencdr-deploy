"""Fleet wizard integration with the real StackSets journal and simulated AWS clients."""

from types import SimpleNamespace

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from test_stackset_admin_bootstrap import DELEGATE, MANAGEMENT, REGION, Aws, denied

from opencdr_deploy import fleet_delegation
from opencdr_deploy import guided_install as guide
from opencdr_deploy import guided_wizard as ui
from opencdr_deploy import stackset_admin_bootstrap as bootstrap
from opencdr_deploy.fleet_api import FleetManagerError

ACTIVATE = "activate_organizations_access"
REGISTER = "register_delegated_administrator"
STACK = (
    f"arn:aws:cloudformation:{REGION}:{DELEGATE}:stack/opencdr-fleet-manager-prod/"
    "11111111-2222-3333-4444-555555555555"
)


@pytest.fixture
def setup(tmp_path, monkeypatch):
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-credentials"))
    monkeypatch.setattr(ui, "profile_account_hints", lambda _: {"management": MANAGEMENT})
    aws = Aws()
    plan = tmp_path / "fleet.plan.json"
    registry = tmp_path / "deployments.json"
    reference = {"plan": str(plan), "plan_sha256": "a" * 64}
    fleet = {
        "profile": "member",
        "account_id": DELEGATE,
        "region": REGION,
        "stage": "prod",
        "stack_id": STACK,
    }
    approvals = []

    def verified(args):
        assert args.plan == plan and args.plan_sha256 == reference["plan_sha256"]
        return dict(fleet)

    def native_session(*, profile_name, region_name):
        assert profile_name in ("management", "member") and region_name == REGION
        return aws.session(profile_name)

    def identity(profile, *, required, expected=None, scope=None):
        assert profile == "management" and required
        assert expected in (None, MANAGEMENT)
        return aws.session(profile), MANAGEMENT

    def list_stack_sets(**request):
        assert request["CallAs"] == "DELEGATED_ADMIN"
        if not aws.delegated:
            raise ClientError(
                {
                    "Error": {
                        "Code": "ValidationError",
                        "Message": "Account used is not a delegated administrator",
                    }
                },
                "ListStackSets",
            )
        return {"Summaries": []}

    def describe_access(**request):
        assert request.get("CallAs", "DELEGATED_ADMIN") == "DELEGATED_ADMIN"
        return {"Status": aws.delegate_read if aws.trusted else "DISABLED"}

    def member_client(service, **kwargs):
        if service == "organizations":
            return SimpleNamespace(
                describe_organization=lambda: {
                    "Organization": {"Id": aws.organization, "MasterAccountId": rig.management}
                }
            )
        assert service == "cloudformation"
        return SimpleNamespace(
            list_stack_sets=list_stack_sets, describe_organizations_access=describe_access
        )

    def own_session(target):
        assert target["account_id"] == DELEGATE and target["profile"] == "member"
        return SimpleNamespace(client=member_client, region_name=REGION)

    def ask(label, default=None):
        if label.startswith("Confirm this exact action"):
            approvals.append(list(aws.writes))
            return rig.confirm()
        return "yes"

    rig = SimpleNamespace(
        aws=aws,
        fleet=fleet,
        approvals=approvals,
        confirm=lambda: "yes",
        management=MANAGEMENT,
        plan=plan,
        reference=reference,
        run=lambda: fleet_delegation.run(reference, registry),
    )
    monkeypatch.setattr(fleet_delegation, "_verified", verified)
    monkeypatch.setattr(guide, "inspect_local", lambda _: {"profiles": ["member", "management"]})
    monkeypatch.setattr(guide, "own_session", own_session)
    monkeypatch.setattr(bootstrap.boto3, "Session", native_session)
    monkeypatch.setattr(ui, "identity_input", identity)
    monkeypatch.setattr(ui, "selected_profile", lambda profiles: "management")
    monkeypatch.setattr(ui, "ask", ask)
    return rig


def test_ready_existing_fleet_is_read_only(setup):
    setup.aws.trusted = setup.aws.org_trusted = setup.aws.delegated = True
    assert setup.run()["state"] == "ready"
    assert not setup.approvals and not setup.aws.writes


@pytest.mark.parametrize("trusted", [False, True])
def test_only_missing_operations_for_this_fleet_after_review(setup, trusted, capsys):
    aws = setup.aws
    aws.trusted = aws.org_trusted = trusted
    assert setup.run()["state"] == "ready"
    assert setup.approvals == [[]]
    expected = [REGISTER] if trusted else [ACTIVATE, REGISTER]
    assert aws.writes == expected
    assert (
        "management",
        REGISTER,
        {
            "AccountId": DELEGATE,
            "ServicePrincipal": bootstrap.DELEGATE_PRINCIPAL,
        },
    ) in aws.operations
    output = capsys.readouterr().out
    assert DELEGATE in output and MANAGEMENT in output
    assert "organizations:RegisterDelegatedAdministrator" in output
    assert ("cloudformation:ActivateOrganizationsAccess" in output) is not trusted
    assert setup.run()["state"] == "ready"
    assert aws.writes == expected and setup.approvals == [[]]


def test_declining_exact_review_performs_no_write(setup):
    setup.confirm = lambda: "no"
    with pytest.raises(FleetManagerError, match="No approval recorded for this step"):
        setup.run()
    assert setup.approvals == [[]] and not setup.aws.writes


def test_delayed_trust_then_delegation_resumes_each_original_step_once(setup):
    aws = setup.aws
    aws.trust_delayed = aws.delegation_delayed = True
    assert setup.run()["state"] == "pending"
    assert aws.writes == [ACTIVATE]
    aws.trusted = True
    assert setup.run()["state"] == "pending"
    assert aws.writes == [ACTIVATE]
    aws.org_trusted = True
    assert setup.run()["state"] == "pending"
    assert aws.writes == [ACTIVATE, REGISTER]
    assert setup.run()["state"] == "pending"
    aws.delegated = True
    assert setup.run()["state"] == "ready"
    assert aws.writes == [ACTIVATE, REGISTER]


@pytest.mark.parametrize("denied_write", [True, False])
def test_unconfirmed_or_denied_registration_cannot_be_resent(setup, denied_write, capsys):
    aws = setup.aws
    aws.trusted = aws.org_trusted = True
    aws.register_error = (
        denied("RegisterDelegatedAdministrator")
        if denied_write
        else EndpointConnectionError(endpoint_url="https://example.invalid/private-path")
    )
    expected = "denied" if denied_write else "unknown"
    assert setup.run()["state"] == expected
    assert setup.run()["state"] == expected
    assert aws.writes == [REGISTER]
    output = capsys.readouterr().out
    assert "private-path" not in output and "private-AWS-diagnostic" not in output
    if not denied_write:
        aws.delegated = True
        assert setup.run()["state"] == "ready"
        assert aws.writes == [REGISTER]


def test_wrong_aws_principal_blocks_delegation(setup):
    setup.aws.configured_delegate_id = "555555555555"
    assert setup.run()["state"] == "stale"
    assert not setup.approvals and not setup.aws.writes


def test_physical_fleet_changed_during_review_blocks_writes(setup):
    def replace_stack():
        setup.fleet["stack_id"] = STACK.replace("11111111-", "99999999-")
        return "yes"

    setup.confirm = replace_stack
    with pytest.raises(FleetManagerError, match="Fleet changed during review"):
        setup.run()
    assert setup.approvals == [[]] and not setup.aws.writes


def test_management_account_does_not_register_itself(setup):
    setup.management = DELEGATE
    assert setup.run()["state"] == "not-required"
    assert not setup.approvals and not setup.aws.writes


@pytest.mark.parametrize("change", ["stack", "reference", "scope"])
def test_saved_review_cannot_move_to_another_fleet_or_organization(setup, change):
    setup.confirm = lambda: "no"
    with pytest.raises(FleetManagerError, match="No approval recorded"):
        setup.run()
    wrapper = guide.companion(setup.plan, "fleet", "stackset-admin-review.json")
    saved = guide.read_json(wrapper, private=True)
    assert saved["stack_id"] == STACK and saved["plan_sha256"] == setup.reference["plan_sha256"]
    assert saved["scope"]["fleet_account_id"] == DELEGATE
    if change == "stack":
        setup.fleet["stack_id"] = STACK.replace("11111111-", "99999999-")
    elif change == "reference":
        setup.reference["plan_sha256"] = "b" * 64
    else:
        setup.aws.organization = "o-zzzzzzzzzz"
    setup.confirm = lambda: "yes"
    with pytest.raises(FleetManagerError, match="saved .*review"):
        setup.run()
    assert setup.approvals == [[]] and not setup.aws.writes


def test_reviewed_principal_drift_after_confirmation_blocks_apply(setup):
    def change_principal():
        setup.aws.profile_role = "AnotherRole"
        return "yes"

    setup.confirm = change_principal
    assert setup.run()["state"] == "stale"
    assert setup.approvals == [[]] and not setup.aws.writes


def test_live_fleet_readback_pending_after_registration_never_means_ready(setup):
    aws = setup.aws
    aws.trusted = aws.org_trusted = aws.delegated = True
    aws.delegate_read = "DISABLED"
    assert setup.run()["state"] == "pending"
    assert not setup.approvals and not aws.writes
    aws.delegate_read = "ENABLED"
    assert setup.run()["state"] == "ready"
    assert not setup.approvals and not aws.writes

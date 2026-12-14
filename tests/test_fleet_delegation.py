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

    def sleep(seconds):
        rig.elapsed += seconds
        rig.waits.append(seconds)
        assert len(rig.waits) <= 65, "Delegation did not stop polling"
        rig.tick()

    rig = SimpleNamespace(
        waits=[],
        elapsed=0,
        tick=lambda: pytest.fail("Unexpected wait"),
        aws=aws,
        fleet=fleet,
        approvals=approvals,
        confirm=lambda: "yes",
        management=MANAGEMENT,
        plan=plan,
        reference=reference,
        run=lambda: fleet_delegation.run(reference, registry),
        start=lambda: fleet_delegation.start(reference, registry),
    )
    monkeypatch.setattr(
        fleet_delegation, "time", SimpleNamespace(monotonic=lambda: rig.elapsed, sleep=sleep)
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


def test_delayed_trust_and_registration_finish_in_one_review(setup, capsys):
    aws = setup.aws
    aws.trust_delayed = aws.delegation_delayed = True

    def advance():
        tick = len(setup.waits)
        assert setup.approvals == [[]]
        assert aws.writes == ([ACTIVATE] if tick <= 2 else [ACTIVATE, REGISTER])
        if tick == 1:
            aws.trusted = True
        elif tick == 2:
            aws.org_trusted = True
        elif tick == 3:
            aws.delegated = True
            aws.delegate_read = "DISABLED"
        elif tick == 4:
            aws.delegate_read = "ENABLED"

    setup.tick = advance
    assert setup.run()["state"] == "ready"
    assert setup.waits == [5] * 4
    assert aws.writes == [ACTIVATE, REGISTER] and setup.approvals == [[]]
    output = " ".join(capsys.readouterr().out.split())
    assert "Ctrl+C to pause" in output and "ocdr install delegate" in output
    assert "Organizations to confirm Fleet registration" in output
    assert "Fleet to verify its delegated StackSets access" in output
    assert "StackSets delegation verified" in output


def test_initial_conflicting_trust_reads_wait_before_reviewing_registration(setup, capsys):
    aws = setup.aws
    aws.trusted = True

    def agree():
        assert not setup.approvals and not aws.writes
        assert not guide.companion(setup.plan, "fleet", "stackset-admin.json").exists()
        aws.org_trusted = True

    setup.tick = agree
    assert setup.run()["state"] == "ready"
    assert setup.waits == [5]
    assert setup.approvals == [[]] and aws.writes == [REGISTER]
    output = " ".join(capsys.readouterr().out.split())
    assert "CloudFormation and Organizations to agree" in output
    assert "Only Fleet registration needs approval" in output
    assert "AWS is applying" not in output


def test_interrupt_then_resume_observes_the_original_accepted_registration(setup, capsys):
    aws = setup.aws
    aws.trusted = aws.org_trusted = True
    aws.delegation_delayed = True

    def pause():
        assert aws.writes == [REGISTER]
        raise KeyboardInterrupt

    setup.tick = pause
    assert setup.start()["state"] == "paused"
    assert "Run ocdr install delegate" in capsys.readouterr().out
    setup.tick = lambda: setattr(aws, "delegated", True)
    assert setup.run()["state"] == "ready"
    assert setup.waits == [5, 5]
    assert setup.approvals == [[]] and aws.writes == [REGISTER]


@pytest.mark.parametrize("changed", ["principal", "stack"])
def test_drift_while_waiting_for_trust_blocks_registration(setup, changed):
    aws = setup.aws
    aws.trust_delayed = True

    def drift():
        aws.trusted = aws.org_trusted = True
        if changed == "principal":
            aws.profile_role = "AnotherRole"
        else:
            setup.fleet["stack_id"] = STACK.replace("11111111-", "99999999-")

    setup.tick = drift
    if changed == "principal":
        assert setup.run()["state"] == "stale"
    else:
        with pytest.raises(FleetManagerError, match="Fleet changed during review"):
            setup.run()
    assert setup.waits == [5]
    assert setup.approvals == [[]] and aws.writes == [ACTIVATE]


def test_wait_slows_down_after_five_minutes_and_keeps_checking(setup, capsys):
    pending = {"state": "pending", "trust": "enabled", "delegate": "missing"}

    def check():
        return {"state": "ready"} if setup.elapsed == 330 else pending

    setup.tick = lambda: None
    assert fleet_delegation._wait(pending, check)["state"] == "ready"
    assert setup.waits == [5] * 60 + [30]
    output = " ".join(capsys.readouterr().out.split())
    assert "00:30 elapsed" in output and "05:00 elapsed" in output
    assert "Checking every 30 seconds" in output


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
    setup.tick = lambda: setattr(aws, "delegate_read", "ENABLED")
    assert setup.run()["state"] == "ready"
    assert setup.waits == [5]
    assert not setup.approvals and not aws.writes

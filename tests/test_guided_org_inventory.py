from types import SimpleNamespace

import pytest
from botocore.exceptions import ClientError

from opencdr_deploy import guided_wizard as wizard
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.wizard_draft import Draft

ORG = "o-abcdefghij"
MANAGEMENT = "111111111111"
ADMIN = "222222222222"
FLEET = "333333333333"
MEMBER = "444444444444"
REGION = "us-east-1"
PILOT = "ou-abcd-12345678"
SHARED = "ou-abcd-12345679"
OTHER = "ou-abcd-12345680"
OU_PATTERN = r"ou-[a-z0-9]{4,32}-[a-z0-9]{8,32}"
ACCOUNT_PATTERN = r"[0-9]{12}"
CORE = {"profile": "stackset", "account_id": ADMIN, "region": REGION, "stage": "prod"}
FLEET_TARGET = {"profile": "fleet", "account_id": FLEET, "region": REGION, "stage": "prod"}


def denied():
    return ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "fixture"}},
        "ListRoots",
    )


@pytest.fixture
def inventory(monkeypatch):
    sessions = {}
    events = []

    def session(
        profile,
        *,
        identity=None,
        units=None,
        complete=True,
        error=None,
    ):
        def describe():
            events.append(("describe", profile))
            return {"Organization": identity or {"Id": ORG, "MasterAccountId": MANAGEMENT}}

        def client(service, **_):
            assert service == "organizations"
            return SimpleNamespace(profile=profile, describe_organization=describe)

        result = SimpleNamespace(
            client=client, units=units or {}, complete=complete, error=error, region_name=REGION
        )
        sessions[profile] = result
        return result

    def open_target(target):
        profile = target["profile"]
        expected = {"management": MANAGEMENT, "fleet": FLEET}
        assert target["account_id"] == expected[profile]
        events.append(("verify", profile))
        result = sessions[profile]
        if isinstance(result, Exception):
            raise result
        return result

    def org_units(client):
        profile = client.profile
        events.append(("list", profile))
        result = sessions[profile]
        if result.error:
            raise result.error
        return result.units, result.complete

    monkeypatch.setattr(wizard.guide, "own_session", open_target)
    monkeypatch.setattr(wizard, "org_units", org_units)
    return session, sessions, events


def test_management_profile_is_verified_and_used_first(inventory):
    setup_session, _, events = inventory
    core = setup_session("stackset", units={SHARED: "Shared"})
    management = setup_session(
        "management",
        identity={"Id": ORG, "ManagementAccountId": MANAGEMENT},
        units={PILOT: "Pilot"},
    )

    reader, used, units, complete = wizard._organization_inventory(
        CORE, core, {"management_profile": "management"}, FLEET_TARGET, ORG, MANAGEMENT
    )

    assert (reader["profile"], reader["account_id"]) == ("management", MANAGEMENT)
    assert used is management
    assert (units, complete) == ({PILOT: "Pilot"}, True)
    assert events == [
        ("verify", "management"),
        ("describe", "management"),
        ("list", "management"),
    ]


def test_core_is_preferred_when_its_organization_inventory_succeeds(inventory):
    setup_session, _, events = inventory
    core = setup_session("stackset", units={SHARED: "Shared"})

    reader, used, units, complete = wizard._organization_inventory(
        CORE, core, {}, FLEET_TARGET, ORG, MANAGEMENT
    )

    assert reader["profile"] == CORE["profile"]
    assert used is core
    assert (units, complete) == ({SHARED: "Shared"}, True)
    assert ("verify", "fleet") not in events


def test_fleet_inventory_is_used_after_core_access_denial(inventory):
    setup_session, _, events = inventory
    core = setup_session("stackset", error=denied())
    fleet = setup_session("fleet", units={PILOT: "Root / Pilot"}, complete=False)

    reader, used, units, complete = wizard._organization_inventory(
        CORE, core, {}, FLEET_TARGET, ORG, MANAGEMENT
    )

    assert (reader["profile"], reader["account_id"]) == ("fleet", FLEET)
    assert used is fleet
    assert (units, complete) == ({PILOT: "Root / Pilot"}, False)
    assert events[-4:] == [
        ("list", "stackset"),
        ("verify", "fleet"),
        ("describe", "fleet"),
        ("list", "fleet"),
    ]


@pytest.mark.parametrize(
    "failure", ["changed-account", "foreign-organization", "foreign-management"]
)
def test_unverified_fleet_profile_cannot_supply_ou_inventory(inventory, failure):
    setup_session, sessions, events = inventory
    core = setup_session("stackset", error=denied())
    if failure == "changed-account":
        sessions["fleet"] = FleetManagerError("The AWS profile resolved to a different account")
    else:
        identity = {"Id": ORG, "MasterAccountId": MANAGEMENT}
        if failure == "foreign-organization":
            identity["Id"] = "o-zzzzzzzzzz"
        else:
            identity["MasterAccountId"] = MEMBER
        setup_session("fleet", identity=identity, units={PILOT: "Foreign OU"})

    reader, _, units, complete = wizard._organization_inventory(
        CORE, core, {}, FLEET_TARGET, ORG, MANAGEMENT
    )

    assert reader is None or reader["profile"] != "fleet"
    assert (units, complete) == ({}, False)
    assert ("verify", "fleet") in events
    assert ("list", "fleet") not in events


def inputs(monkeypatch, *answers):
    prompts = []
    answers = iter(answers)

    def read(prompt):
        prompts.append(prompt)
        return next(answers)

    monkeypatch.setattr("builtins.input", read)
    return prompts


@pytest.mark.parametrize("accept_fleet_org", [True, False])
def test_fleet_organization_is_an_explicit_fallback_default(
    inventory, monkeypatch, accept_fleet_org
):
    setup_session, _, _ = inventory
    setup_session("fleet", units={PILOT: "Pilot"})

    def unavailable(*_args, **_kwargs):
        raise denied()

    core = SimpleNamespace(client=unavailable)
    other_org = "o-differentorg"
    other_management = "555555555555"
    answers = ("", "") if accept_fleet_org else (other_org, other_management)
    prompts = inputs(monkeypatch, *answers)

    assert wizard._organization_scope(CORE, core, FLEET_TARGET) == (
        (ORG, MANAGEMENT) if accept_fleet_org else (other_org, other_management)
    )
    assert f"[{ORG}]" in prompts[0]
    assert (f"[{MANAGEMENT}]" in prompts[1]) is accept_fleet_org


@pytest.mark.parametrize("complete", [True, False])
def test_enter_offers_only_a_verified_singleton(monkeypatch, complete):
    prompts = inputs(monkeypatch, "", "1")

    assert wizard._select_org_targets(
        "ou", "Organizational units", {PILOT: "Pilot"}, OU_PATTERN, complete=complete
    ) == [PILOT]
    assert len(prompts) == (1 if complete else 2)


def test_numbered_and_exact_ou_choices_both_work(monkeypatch):
    inputs(monkeypatch, "2", OTHER)
    options = {PILOT: "Pilot", SHARED: "Shared"}

    assert wizard._select_org_targets(
        "ou", "Organizational units", options, OU_PATTERN, complete=True
    ) == [SHARED]
    assert wizard._select_org_targets(
        "ou", "Organizational units", options, OU_PATTERN, complete=True
    ) == [OTHER]


@pytest.mark.parametrize("from_draft", [True, False])
def test_duplicate_over_limit_and_excluded_accounts_are_rejected(tmp_path, monkeypatch, from_draft):
    too_many = " ".join(f"{number:012d}" for number in range(50, 101))
    duplicate = f"{MEMBER} {MEMBER}"
    prompts = inputs(monkeypatch, too_many, duplicate, MANAGEMENT, MEMBER)
    with Draft.open(tmp_path / "registry.json") as draft, wizard.recording(draft):
        if from_draft:
            wizard.save_answer("member", duplicate)

        assert wizard._select_org_targets(
            "member", "AWS accounts", {}, ACCOUNT_PATTERN, excluded={MANAGEMENT}
        ) == [MEMBER]
        assert wizard._select_org_targets(
            "member", "AWS accounts", {}, ACCOUNT_PATTERN, excluded={MANAGEMENT}
        ) == [MEMBER]
    assert len(prompts) == 4


@pytest.mark.parametrize("delegated", [False, True])
def test_guided_organization_picks_accounts_and_derives_direct_units(
    inventory, monkeypatch, delegated
):
    from opencdr_deploy import guided_scope

    setup, _, _ = inventory
    units = {PILOT: "Pilot", SHARED: "Shared"}
    admin = setup("stackset", units=units)
    management = setup("management", units=units)
    monkeypatch.setattr(guided_scope, "_delegated_read", lambda *_: delegated)
    approvals = []

    def identity(profile, *, required, expected, scope):
        assert scope == "Management access"
        assert (profile, required, expected) == ("management", True, MANAGEMENT)
        approvals.append(profile)
        return management, MANAGEMENT

    def discover(*, reader_account_id, session, organizational_unit_ids, display_names, **_):
        assert reader_account_id == (ADMIN if delegated else MANAGEMENT)
        assert session is (admin if delegated else management)
        assert organizational_unit_ids == [PILOT, SHARED]
        display_names[MEMBER] = "Production"
        return {
            "state": "complete",
            "accounts": [
                {"account_id": account, "parent_ou_id": parent, "eligibility": eligibility}
                for account, parent, eligibility in (
                    (MEMBER, PILOT, "candidate"),
                    (MANAGEMENT, SHARED, "candidate"),
                    (FLEET, SHARED, "inactive"),
                )
            ],
        }

    monkeypatch.setattr(wizard, "identity_input", identity)
    monkeypatch.setattr(guided_scope, "discover_enrollment_candidates", discover)
    replies = [FLEET, MANAGEMENT, "1"]
    if not delegated:
        replies.insert(0, "management")
    prompts = inputs(monkeypatch, *replies)
    config, reader = wizard.org_input(
        CORE, admin, None, ["stackset", "management"], fleet=FLEET_TARGET, streamlined=True
    )
    assert config["target_account_ids"] == [MEMBER]
    assert config["organizational_unit_ids"] == [PILOT]
    assert config["stack_set_name"] == "opencdr-prod"
    assert config["enrollment_mode"] == "review-first"
    assert reader["account_id"] == (ADMIN if delegated else MANAGEMENT)
    assert approvals == ([] if delegated else ["management"])
    assert len(prompts) == len(replies)


def test_discovery_requests_one_management_profile_instead_of_typing_ids(inventory, monkeypatch):
    from opencdr_deploy import guided_scope

    setup, _, _ = inventory
    admin = SimpleNamespace(client=lambda *_args, **_kw: (_ for _ in ()).throw(denied()))
    management = setup("management", units={PILOT: "Pilot"})
    calls = []

    def identity(profile, *, required):
        calls.append((profile, required))
        return management, MANAGEMENT

    monkeypatch.setattr(wizard, "identity_input", identity)
    prompts = inputs(monkeypatch, "management")
    assert guided_scope._resolve(CORE, admin, ["management"]) == (
        ORG,
        MANAGEMENT,
        {"management_profile": "management"},
    )
    assert len(prompts) == 1
    assert calls == [("management", True)]


@pytest.mark.parametrize("hinted", [True, False])
def test_management_mismatch_returns_to_profile_picker(tmp_path, monkeypatch, capsys, hinted):
    from opencdr_deploy import guided_scope

    prompts = inputs(monkeypatch, *(["1", "yes"] if hinted else ["yes", "1", "yes"]))
    accounts = {"dev": MEMBER, "org-owner": MANAGEMENT}
    hints = accounts if hinted else {"org-owner": MANAGEMENT}
    checked = []

    def session(profile_name):
        checked.append(profile_name)
        sts = SimpleNamespace(get_caller_identity=lambda: {"Account": accounts[profile_name]})
        return SimpleNamespace(client=lambda *_a, **_k: sts)

    monkeypatch.setattr(wizard.boto3, "Session", session)
    monkeypatch.setattr(wizard.terminal_ui, "interactive", lambda: False)
    monkeypatch.setattr(wizard, "profile_account_hints", lambda _: hints)
    key = f"management/{MANAGEMENT}"
    with Draft.open(tmp_path / "registry.json") as draft, wizard.recording(draft):
        wizard.save_answer(key, "dev")
        profile = guided_scope._management_profile(
            ["stackset", "dev", "org-owner"], CORE, MANAGEMENT
        )
        assert profile == wizard.saved_answer(key) == "org-owner"
    assert checked == (["org-owner"] if hinted else ["dev", "org-owner"])
    assert not any("Retry AWS identity" in label for label in prompts)
    output = capsys.readouterr().out
    assert MEMBER in output and MANAGEMENT in output
    assert "1. org-owner" in output and "1. dev" not in output


def test_delegated_diagnosis_does_not_assume_missing_registration_for_access_denied():
    from opencdr_deploy import guided_scope

    def check(code, message):
        def read(**kw):
            raise ClientError({"Error": {"Code": code, "Message": message}}, "ListStackSets")

        client = SimpleNamespace(list_stack_sets=read)
        session = SimpleNamespace(client=lambda *_a, **_k: client)
        return guided_scope.delegation_check(session, REGION)

    assert (
        check("ValidationError", "Account used is not a delegated administrator") == "not-delegated"
    )
    assert check("AccessDenied", "denied") == "access-denied"
    assert check("ValidationError", "different problem") == "unverified"

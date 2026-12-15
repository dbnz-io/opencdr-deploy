"""Offline Fleet registration contract for a verified Organization member."""

from argparse import Namespace
from unittest.mock import Mock, call

import pytest

from opencdr_deploy import guided_registration as registration
from opencdr_deploy.fleet_api import FleetManagerError

NAME = "core-333333333333-us-east-1-prod"
MEMBER = {
    "agent_id": NAME,
    "name": NAME,
    "account_id": "333333333333",
    "region": "us-east-1",
    "stage": "prod",
    "api_url": "https://example123.execute-api.us-east-1.amazonaws.com/prod",
    "auth_mode": "iam",
    "enabled": True,
    "allow_triage": False,
    "allow_writes": False,
}
MISSING = (
    404,
    {
        "error_code": "agent_not_found",
        "request_id": "11e1037d-bbdf-411c-b2cb-c771a8baed16",
    },
)
CREATED = 201, {"agent": {**MEMBER, "rev": 1}, "refresh_queued": True}
PRESENT = 200, {"agent": {**MEMBER, "rev": 1}, "observation": None, "status_stale": True}
GET = call("GET", f"/v1/agents/{NAME}")
POST = call("POST", "/v1/agents", MEMBER)


@pytest.fixture
def member(tmp_path, monkeypatch):
    config = {
        "mode": "organization",
        "core": {"region": "us-east-1", "stage": "prod", "account_id": "111111111111"},
        "organization": {"target_account_ids": [MEMBER["account_id"]]},
        "fleet": {"source": "existing"},
    }
    args = Namespace(
        plan=tmp_path / "child.json",
        plan_sha256="a" * 64,
        profile="member",
        target_account_id=MEMBER["account_id"],
        stackset_receipt=tmp_path / "receipt.json",
        stackset_receipt_sha256="b" * 64,
        output=tmp_path / "registration.json",
    )
    api = Mock()
    api.agents.return_value = {"items": [], "next_token": None}
    monkeypatch.setattr(registration, "membership", lambda *_: ("member-stack", MEMBER.copy()))
    monkeypatch.setattr(registration, "fleet_api", lambda *_: api)
    return api, args, config


def prepare(args, config):
    review = registration.plan(args, config)
    assert review["registered"] is False
    args.registration_review = args.output
    args.registration_sha256 = review["registration_sha256"]


@pytest.mark.parametrize(
    "missing",
    [
        MISSING,
        (404, {"error_code": "agent_not_found"}),
        (404, {"code": "agent_not_found"}),
        (404, {**MISSING[1], "code": "agent_not_found"}),
    ],
)
def test_prepare_register_and_read_back_once(member, missing):
    api, args, config = member
    other = {**MEMBER, "agent_id": "other", "account_id": "444444444444"}
    api.agents.return_value = {"items": [{"agent": other}], "next_token": None}
    api.request.side_effect = [missing, missing, CREATED, PRESENT, PRESENT, PRESENT]
    prepare(args, config)
    assert api.request.call_args_list == [GET]
    result = registration.apply(args, config)
    assert result["state"] == "registered" and result["registration_revision"] == 1
    assert result["detection_polling_verified"] is False
    assert registration.status(args, config)["state"] == "registered"
    with pytest.raises(FleetManagerError, match="already exists"):
        registration.apply(args, config)
    assert api.request.call_args_list == [GET, GET, POST, GET, GET, GET]


@pytest.mark.parametrize(
    "response",
    [
        (404, None),
        (404, []),
        (404, {}),
        (404, {"error_code": "route_not_found"}),
        (404, {"code": "agent_not_found", "error_code": "access_denied"}),
        (404, {**MISSING[1], "code": None}),
        (404, {**MISSING[1], "code": "route_not_found"}),
        (404, {**MISSING[1], "agent": MEMBER}),
        (404, {**MISSING[1], "request_id": []}),
        (404, {**MISSING[1], "request_id": "  "}),
        (404, {**MISSING[1], "error": "access denied"}),
        (403, MISSING[1]),
        (500, MISSING[1]),
        (200, MISSING[1]),
        (200, {**PRESENT[1], **MISSING[1]}),
    ],
)
def test_uncertain_lookup_never_prepares_or_claims_registration(member, response):
    api, args, config = member
    api.request.return_value = response
    with pytest.raises(FleetManagerError, match="did not confirm"):
        registration.plan(args, config)
    assert api.request.call_args_list == [GET]
    assert not args.output.exists()
    assert not registration.claim_file(args, MEMBER).exists()


@pytest.mark.parametrize(
    "inventory",
    [
        {"items": [PRESENT[1]]},
        {"items": [{"agent": {**MEMBER, "agent_id": "other"}}]},
        {"items": [{}]},
        {"items": [], "next_token": "more"},
        {"items": None},
    ],
)
def test_new_inventory_conflict_stops_apply_before_post(member, inventory):
    api, args, config = member
    api.request.return_value = MISSING
    prepare(args, config)
    api.agents.return_value = inventory
    with pytest.raises(FleetManagerError):
        registration.apply(args, config)
    assert api.request.call_args_list == [GET, GET]
    assert not registration.claim_file(args, MEMBER).exists()


def test_lost_response_requires_original_status_and_never_resends(member):
    api, args, config = member
    api.request.side_effect = [
        MISSING,
        MISSING,
        FleetManagerError("lost response"),
        MISSING,
        MISSING,
        PRESENT,
    ]
    prepare(args, config)
    with pytest.raises(FleetManagerError, match="did not confirm"):
        registration.apply(args, config)
    assert registration.claim_file(args, MEMBER).is_file()
    assert registration.status(args, config)["state"] == "registration-unconfirmed"
    with pytest.raises(FleetManagerError, match="was attempted"):
        registration.apply(args, config)
    assert registration.status(args, config)["state"] == "registered"
    assert api.request.call_args_list == [GET, GET, POST, GET, GET, GET]


def test_success_without_valid_readback_stays_unconfirmed(member):
    api, args, config = member
    invalid = (200, {"agent": {**MEMBER, "allow_writes": 0, "rev": 1}})
    api.request.side_effect = [MISSING, MISSING, CREATED, invalid, MISSING, MISSING]
    prepare(args, config)
    with pytest.raises(FleetManagerError, match="did not confirm"):
        registration.apply(args, config)
    assert registration.status(args, config)["state"] == "registration-unconfirmed"
    with pytest.raises(FleetManagerError, match="was attempted"):
        registration.apply(args, config)
    assert api.request.call_args_list == [GET, GET, POST, GET, GET, GET]


def test_registration_body_uses_only_the_verified_member_fields():
    scope = MEMBER["account_id"], MEMBER["region"], MEMBER["stage"]
    assert registration.registration_body(*scope, MEMBER["api_url"] + "/") == MEMBER
    with pytest.raises(FleetManagerError):
        registration.registration_body(*scope, MEMBER["api_url"].replace("prod", "dev"))


def test_existing_registration_is_opt_in_and_read_only(member):
    api, args, config = member
    api.request.return_value = PRESENT
    other = {**MEMBER, "agent_id": "other", "account_id": "444444444444"}
    api.agents.return_value = {"items": [{"agent": other}, PRESENT[1]], "next_token": None}
    with pytest.raises(FleetManagerError, match="already registered"):
        registration.plan(args, config)
    assert not args.output.exists()
    result = registration.plan(args, config, allow_existing=True)
    assert result["registered"] is True
    args.registration_review = args.output
    args.registration_sha256 = result["registration_sha256"]
    record, body = registration.load_review(args, config)
    assert body == MEMBER
    assert record["observed_registration_revision"] == 1
    assert registration.status(args, config)["state"] == "registered"
    api.agents.return_value = {"items": []}
    with pytest.raises(FleetManagerError, match="inventory"):
        registration.status(args, config)
    api.request.return_value = (200, {"agent": {**MEMBER, "rev": 2}})
    with pytest.raises(FleetManagerError, match="changed"):
        registration.status(args, config)
    api.request.return_value = MISSING
    with pytest.raises(FleetManagerError, match="missing"):
        registration.status(args, config)
    with pytest.raises(FleetManagerError, match="read-only"):
        registration.apply(args, config)
    assert api.request.call_args_list == [GET] * 6
    assert not registration.claim_file(args, MEMBER).exists()


@pytest.mark.parametrize(
    "inventory",
    [
        {"items": []},
        {"items": [PRESENT[1]], "next_token": "more"},
        {"items": [PRESENT[1], PRESENT[1]]},
        {"items": [PRESENT[1], {"agent": {**MEMBER, "agent_id": "other"}}]},
        {"items": [PRESENT[1], {}]},
        {"items": [{"agent": {**MEMBER, "rev": True}}]},
        {"items": [{"agent": {**MEMBER, "rev": 2}}]},
        {"items": [{"agent": {**MEMBER, "rev": 1, "allow_triage": 0}}]},
        {"items": [{"agent": {**MEMBER, "rev": 1, "name": "other"}}]},
        {"items": [{"agent": {**MEMBER, "rev": 1, "api_url": "changed"}}]},
    ],
)
def test_existing_registration_needs_one_consistent_inventory_match(member, inventory):
    api, args, config = member
    api.request.return_value = PRESENT
    api.agents.return_value = inventory
    with pytest.raises(FleetManagerError):
        registration.plan(args, config, allow_existing=True)
    assert api.request.call_args_list == [GET]
    assert not args.output.exists()
    assert not registration.claim_file(args, MEMBER).exists()


@pytest.mark.parametrize("revision", [None, 0, -1, True, "1", 1.0])
def test_existing_registration_needs_positive_integer_revision(member, revision):
    api, args, config = member
    api.request.return_value = (200, {"agent": {**MEMBER, "rev": revision}})
    api.agents.return_value = {"items": [PRESENT[1]]}
    with pytest.raises(FleetManagerError, match="revision"):
        registration.plan(args, config, allow_existing=True)
    assert not args.output.exists()


def test_missing_original_review_cannot_be_replaced_after_claim(member):
    api, args, config = member
    claim = registration.claim_file(args, MEMBER)
    registration.private_write(claim, {"registration_sha256": "f" * 64, "agent_id": NAME})
    api.request.return_value = PRESENT
    api.agents.return_value = {"items": [PRESENT[1]]}
    with pytest.raises(FleetManagerError, match="original registration attempt"):
        registration.plan(args, config, allow_existing=True)
    assert not args.output.exists()
    assert api.request.call_args_list == [GET]


def test_exported_registration_respects_the_original_attempt(member, tmp_path):
    api, _, _ = member
    claim = tmp_path / "export.claim.json"

    def request(*args):
        if args == POST.args:
            assert registration.read_json(claim, private=True) == {
                "registration_sha256": "c" * 64,
                "agent_id": NAME,
            }
            return CREATED
        return MISSING

    api.request.side_effect = request
    with pytest.raises(FleetManagerError, match="did not confirm"):
        registration.register_once(api, MEMBER, claim, "c" * 64)
    with pytest.raises(FleetManagerError, match="was attempted"):
        registration.register_once(api, MEMBER, claim, "c" * 64)
    assert api.request.call_args_list == [GET, POST, GET, GET]

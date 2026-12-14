from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_guided_fleet_reuse import (
    CORE_ACCOUNT,
    CORE_REGION,
    FLEET_STACK,
    Response,
    core_config,
    fleet,  # noqa: F401
)
from test_guided_install import pinned_release  # noqa: F401

from opencdr_deploy import fleet_api, guided_registration, regional_install
from opencdr_deploy import guided_collection as collection
from opencdr_deploy import guided_install as guide

NAME = f"core-{CORE_ACCOUNT}-{CORE_REGION}-pilot"
ROUTE = f"/v1/agents/{NAME}"
TIME = 1700000000


@pytest.fixture
def saved(fleet, pinned_release, tmp_path, monkeypatch):  # noqa: F811
    # Use the same private plan, registration files and signed GETs as the actual install.
    source, services, _, _ = fleet
    config = core_config(tmp_path, guide.reuse_fleet_target(source, "fleet-admin"))
    cohort = {"config": config, "members": {CORE_ACCOUNT: "core"}, "region": CORE_REGION}
    result = regional_install.write_plan(
        tmp_path / "plan.json",
        topology="regional",
        requested=[CORE_REGION],
        cohorts=[cohort],
        excluded=[],
        forwarding=[],
    )
    parent = Namespace(plan=Path(result["plan"]), plan_sha256=result["plan_sha256"])
    _, plan = regional_install.open_parent(parent)
    args, config = regional_install.receipt_for(parent, plan, plan["cohorts"][0], create=True)
    body = {
        "agent_id": NAME,
        "name": NAME,
        "account_id": CORE_ACCOUNT,
        "region": CORE_REGION,
        "stage": "pilot",
        "api_url": "https://core.execute-api.us-west-2.amazonaws.com/pilot",
        "auth_mode": "iam",
        "allow_writes": False,
        "allow_triage": False,
        "enabled": True,
    }
    review = guide.companion(args.plan, "member", f"{CORE_ACCOUNT}.registration.json")
    guide.private_write(
        review,
        {
            "schema": guided_registration.SCHEMA,
            "plan_sha256": args.plan_sha256,
            "registration": body,
        },
    )
    status = {
        "agent_id": NAME,
        "enabled": True,
        "registration_current": True,
        "state": "ready",
        "registration_rev": 3,
        "verified_registration_rev": 3,
        "stale": False,
        "has_more": False,
        "success_ms": (TIME - 10) * 1000,
        "poll_interval_seconds": 60,
        "checkpoint_generation": 8,
        "receipt_pending": False,
        "handoff_intent_id": None,
        "reconciliation_request_id": None,
    }
    agent = dict(body, rev=3)
    rows = [{"agent": agent, "detections": status}]
    stack = services["cloudformation"].describe_stacks.return_value["Stacks"][0]
    stack["Parameters"] = [{"ParameterKey": "DetectionPollingEnabled", "ParameterValue": "false"}]
    summary = {
        **result,
        "setup": "complete",
        "targets": [
            {
                "deployment": "verified",
                "detection": "active",
                "fleet_registration": "registered",
                "collection": "paused",
                "account_id": CORE_ACCOUNT,
                "region": CORE_REGION,
            }
        ],
    }
    original = fleet_api.open_request
    calls = []

    def send(request, **kwargs):
        calls.append((request.get_method(), request.full_url))
        assert request.get_method() == "GET"
        if request.full_url.endswith(ROUTE + "/detections/status"):
            return Response(200, status)
        if request.full_url.endswith(ROUTE):
            return Response(200, rows[0])
        if request.full_url.endswith("/v1/agents?limit=50"):
            return Response(200, {"items": rows})
        return original(request, **kwargs)

    monkeypatch.setattr(fleet_api, "open_request", send)
    monkeypatch.setattr(collection, "time", SimpleNamespace(time=lambda: TIME))
    return SimpleNamespace(
        observe=lambda: collection.observe_collection(args, config, CORE_ACCOUNT),
        args=args,
        config=config,
        status=status,
        agent=agent,
        stack=stack,
        rows=rows,
        summary=summary,
        calls=calls,
    )


def test_live_registration_and_fresh_checkpoint(saved):
    assert saved.observe() == "verified"
    assert saved.calls[-2][1].endswith(ROUTE)
    assert saved.calls[-1][1].endswith(ROUTE + "/detections/status")
    assert all(method == "GET" for method, _ in saved.calls)


@pytest.mark.parametrize("delta", [{"checkpoint_generation": 7}, {"receipt_pending": True}])
def test_checkpoint_must_agree_across_both_live_reads(saved, delta):
    saved.rows[0]["detections"] = {**saved.status, **delta}
    assert saved.observe() == "unverified"


def test_prior_attempt_must_match_original_registration_review(saved):
    claim = guided_registration.claim_file(saved.args, saved.agent)
    guide.private_write(claim, {"agent_id": NAME, "registration_sha256": "b" * 64})
    assert saved.observe() == "unverified"
    assert not saved.calls


def test_receipt_delivery_needs_acknowledgment_through_last_collected_sequence(saved):
    saved.status.update(
        delivery_protocol="receipts-v1",
        consumer_id="fleet-original",
        consumer_rev=2,
        last_sequence=8,
        consumer_acknowledged_sequence=7,
    )
    assert saved.observe() == "unverified"
    saved.status["consumer_acknowledged_sequence"] = 8
    assert saved.observe() == "verified"


@pytest.mark.parametrize(
    "delta, result",
    [
        ({"enabled": False}, "paused"),
        ({"state": "catching_up", "has_more": True}, "catching up"),
        ({"state": "not_collected"}, "catching up"),
        ({"receipt_pending": True}, "receipt pending"),
        ({"stale": True}, "stale"),
        ({"handoff_intent_id": "waiting"}, "review needed"),
        ({"reconciliation_request_id": "waiting"}, "review needed"),
        ({"handoff_pending_request": "waiting"}, "review needed"),
        ({"reconciliation_pending_request": "waiting"}, "review needed"),
        ({"receipt_pending": None}, "unverified"),
        ({"agent_id": "other"}, "unverified"),
        ({"state": "failed"}, "unverified"),
        ({"checkpoint_generation": 0}, "unverified"),
        ({"checkpoint_generation": True}, "unverified"),
        ({"registration_current": False}, "unverified"),
        ({"registration_rev": 2}, "unverified"),
        ({"verified_registration_rev": 1}, "unverified"),
        ({"has_more": True}, "unverified"),
        ({"success_ms": (TIME - 181) * 1000}, "unverified"),
        ({"success_ms": (TIME + 1) * 1000}, "unverified"),
    ],
)
def test_never_assume_collection_from_registration(saved, delta, result):
    saved.status.update(delta)
    assert saved.observe() == result


@pytest.mark.parametrize(
    "delta",
    [
        {"rev": 4},
        {"rev": True},
        {"allow_writes": 0},
        {"api_url": "other"},
        {"account_id": "123456789012"},
    ],
)
def test_registration_must_match_exactly(saved, delta):
    saved.agent.update(delta)
    assert saved.observe() == "unverified"


def test_unavailable_or_out_of_scope_does_not_interrupt_core(saved, monkeypatch):
    assert collection.observe_collection(saved.args, saved.config, "111111111111") == "unverified"
    assert not saved.calls

    def unavailable(*_args, **_kwargs):
        raise OSError("provider issue")

    monkeypatch.setattr(fleet_api, "open_request", unavailable)
    assert saved.observe() == "unverified"
    saved.args.plan_sha256 = "b" * 64
    assert saved.observe() == "unverified"


def _paused(saved):
    saved.status.clear()
    saved.status.update(
        {
            "state": "not_collected",
            "stale": True,
            "agent_id": NAME,
            "enabled": False,
            "registration_current": False,
            "receipt_pending": False,
            "checkpoint_generation": 0,
            "handoff_intent_id": None,
            "reconciliation_request_id": None,
        }
    )


def test_scoped_review_guidance_is_read_only(saved, capsys):
    _paused(saved)
    assert saved.observe() == "paused"
    assert collection.offer_collection(saved.summary) is None
    out = " ".join(capsys.readouterr().out.split())
    assert FLEET_STACK in out
    assert "--enable-detection-polling" in out
    assert "current template" in out and "Keep previous values" in out
    assert "DetectionPollingEnabled changing from false to true" in out
    assert "ocdr install core" in out
    assert ROUTE + "/detections/status" in out
    assert all(method == "GET" for method, _ in saved.calls)


def test_check_live_setting_instead_of_replaying_original_status(saved, capsys):
    saved.stack["Parameters"][0]["ParameterValue"] = "true"
    saved.status.update(state="catching_up", has_more=True, stale=True)
    collection.offer_collection(saved.summary)
    out = " ".join(capsys.readouterr().out.split())
    assert "next scheduled poll" in out
    assert "--enable-detection-polling" not in out


@pytest.mark.parametrize(
    "issue",
    [
        "extra-agent",
        "lost-registration",
        "wrong-stack",
        "different-release-parameter",
        "missing-receipt",
        "pending-receipt",
        "handoff",
        "prior-collection",
        "wrong-plan",
    ],
)
def test_do_not_suggest_enablement_on_unresolved_or_unrelated_scope(saved, capsys, issue):
    _paused(saved)
    if issue == "extra-agent":
        saved.rows.append({"agent": {"agent_id": "unrelated"}})
    elif issue == "lost-registration":
        saved.rows.clear()
    elif issue == "wrong-stack":
        saved.stack["StackId"] += "-replacement"
    elif issue == "different-release-parameter":
        saved.stack["Parameters"][0]["ParameterValue"] = "true"
    elif issue == "missing-receipt":
        saved.status.pop("receipt_pending")
    elif issue == "pending-receipt":
        saved.status["receipt_pending"] = True
    elif issue == "handoff":
        saved.status["handoff_intent_id"] = "original"
    elif issue == "prior-collection":
        saved.status["checkpoint_generation"] = 5
    elif issue == "wrong-plan":
        saved.summary["plan_sha256"] = "e" * 64
    collection.offer_collection(saved.summary)
    out = capsys.readouterr().out
    assert "--enable-detection-polling" not in out
    assert "ocdr install core" in out


def test_no_followup_when_complete_independent_or_partial(saved, capsys):
    for label in ("verified", "not used"):
        saved.summary["targets"][0]["collection"] = label
        collection.offer_collection(saved.summary)
    saved.summary["setup"] = "partial"
    saved.summary["targets"][0]["collection"] = "paused"
    collection.offer_collection(saved.summary)
    assert not capsys.readouterr().out
    assert not saved.calls

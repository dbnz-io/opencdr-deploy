"""Recovery, per-account approvals and mixed outcomes in the final setup step."""

from argparse import Namespace
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from test_detection_package_contract import ACTOR, DEPLOYMENT, OTHER, PACKAGE, SCOPE, _catalog

from opencdr_deploy import detection_packages as wire
from opencdr_deploy import guided_packages as guided
from opencdr_deploy.detection_activation import digest
from opencdr_deploy.fleet_api import FleetManagerError


@pytest.fixture
def setup(tmp_path, monkeypatch):
    plan = Namespace(plan=tmp_path / "core.json", plan_sha256="a" * 64)
    identity = {
        "actor": ACTOR,
        "deployment": DEPLOYMENT,
        "profile": "owner",
        "runtime_sha256": "b" * 64,
    }
    target = guided.Target(
        plan, {"core": {"region": "us-east-1", "stage": "test"}}, DEPLOYMENT["account_id"]
    )
    catalog = _catalog()
    profile = catalog["profiles"][0]
    policy = {
        "reviewers": [ACTOR],
        "allow_self_if_sole": True,
        "operations": ["package.apply"],
        "max_lifetime_seconds": 1800,
        "emergency_actors": [],
    }
    grant = {
        "actor": ACTOR,
        "owner": SCOPE,
        "enabled": True,
        "revision": 1,
        "target_ids": [SCOPE],
        "permissions": ["approve", "mutate", "read"],
        "operations": ["package.apply"],
        "expires_at": 2800,
        "updated_at": 1000,
    }
    s = SimpleNamespace(
        plan=plan,
        target=target,
        identity=identity,
        policy=policy,
        grant=grant,
        profile=profile,
        catalog=catalog,
        inventory="available",
        review=None,
        writes=[],
        failure=None,
        choose=Mock(return_value=PACKAGE),
        confirm=Mock(),
        executed=False,
    )

    def authority(api, actor):
        return {
            "policy": {
                "owner": SCOPE,
                "rev": 1,
                "policy": deepcopy(policy),
                "policy_sha256": digest(policy),
            },
            "grant": deepcopy(grant),
        }

    def detail(api, attempt, expected):
        if not s.review:
            raise wire.ReviewUnavailable("Missing or hidden")
        return {
            "approval_id": attempt["approval_id"],
            "binding_sha256": digest(expected),
            "expires_at": attempt["expires_at"],
            "state": s.review,
            "rev": 1,
        }

    def submit(method, path, body):
        assert method == "POST"
        s.writes.append((path, deepcopy(body)))
        if s.failure == path:
            raise TimeoutError("Transport unavailable")
        if path == wire.ROUTE:
            assert s.review is None
            s.review = "pending"
        elif path.endswith("/decisions"):
            assert s.review == "pending"
            s.review = "approved"
        elif path.endswith("/execute"):
            assert s.review == "approved"
            s.executed = True
            s.inventory = "stored"
        else:
            pytest.fail(path)
        return 200, {"deployment": DEPLOYMENT}

    def verification(api, review, selected):
        if s.executed:
            return {"request_id": "f" * 32, "runtime_activation": "not_verified"}
        return None

    api = SimpleNamespace(config={"deployment": DEPLOYMENT}, request=submit)
    monkeypatch.setattr(guided.Target, "connect", lambda self: (api, deepcopy(identity)))
    monkeypatch.setattr(guided.Target, "catalog", lambda *_: catalog)
    for mod in (guided, wire):
        monkeypatch.setattr(mod, "time", SimpleNamespace(time=lambda: 1000))
    monkeypatch.setattr(wire, "read_authority", authority)
    monkeypatch.setattr(wire, "inventory", lambda *_: ({PACKAGE: s.inventory}, "configured"))
    monkeypatch.setattr(wire, "verification", verification)
    monkeypatch.setattr(wire, "detail", detail)
    monkeypatch.setattr(guided.wizard, "choose", s.choose)
    monkeypatch.setattr(guided.wizard, "confirm", s.confirm)
    s.run = lambda: guided.configure(plan, [target])[0]
    return s


def test_peer_approval_pauses_and_resumes_without_self_approval(setup):
    s = setup
    s.policy["reviewers"] = [ACTOR, OTHER]
    assert s.run()["state"] == "pending"
    assert s.run()["state"] == "pending"
    assert [path for path, _ in s.writes] == [wire.ROUTE]
    s.review = "approved"
    assert s.run()["state"] == "stored"
    assert len(s.writes) == 2 and s.writes[-1][0].endswith("/execute")
    s.choose.assert_called_once()
    assert s.confirm.call_count == 2


def test_receipt_after_grant_expires_is_historical_and_requires_live_inventory(setup):
    s = setup
    assert s.run()["runtime_activation"] == "not_verified"
    s.review = None
    s.grant["expires_at"] = 999
    outcome = s.run()
    assert outcome["historical_receipt"] and outcome["state"] == "stored"
    assert "runtime_activation" not in outcome
    s.inventory = "conflict"
    assert s.run()["state"] == "attention"
    s.inventory = "available"
    assert s.run()["state"] == "attention"
    assert len(s.writes) == 3
    s.confirm.assert_called_once()


@pytest.mark.parametrize("step", ["proposal", "decision", "execute"])
def test_interrupted_transport_requires_explicit_same_id_recovery(setup, step):
    s = setup
    key = wire.review_id(SCOPE, ACTOR, digest([s.identity, s.profile["sha256"], "propose"])[:32])
    s.failure = {
        "proposal": wire.ROUTE,
        "decision": f"/reviews/{key}/decisions",
        "execute": f"/reviews/{key}/execute",
    }[step]
    assert s.run()["state"] == "attention"
    prior = deepcopy(s.writes)
    s.failure = None
    s.confirm.side_effect = [None, FleetManagerError("No approval recorded for this step")]
    assert s.run()["state"] == "attention"
    assert s.writes == prior  # Declining the extra recovery prompt performed no writes.
    assert "original ID" in s.confirm.call_args.args[2]
    s.confirm.side_effect = None
    assert s.run()["state"] == "stored"
    assert s.writes[len(prior)] == prior[-1]
    assert len(s.writes) == 4
    assert s.run()["state"] == "stored" and len(s.writes) == 4


def test_unavailable_proposal_with_new_grant_does_not_replay(setup):
    s = setup
    s.failure = wire.ROUTE
    assert s.run()["state"] == "attention"
    s.grant["revision"] += 1
    assert s.run()["state"] == "attention"
    assert len(s.writes) == 1
    s.confirm.assert_called_once()


def test_same_package_required_when_resuming_initial_grant(setup):
    s = setup
    s.grant.update(
        package_id=PACKAGE,
        package_manifest_sha256=s.profile["sha256"],
        package_content_sha256=digest(wire.operation(s.catalog, s.profile)),
    )
    assert s.run()["state"] == "stored"
    s.choose.assert_not_called()


def test_tampered_grant_cannot_select_another_package(setup):
    s = setup
    s.grant.update(
        package_id=PACKAGE, package_manifest_sha256="d" * 64, package_content_sha256="e" * 64
    )
    with pytest.raises(FleetManagerError):
        s.run()
    assert not s.writes
    s.confirm.assert_not_called()


def test_different_actor_cannot_continue_the_original_review(setup):
    s = setup
    s.policy["reviewers"] = [OTHER]
    assert s.run()["state"] == "pending"
    s.identity["actor"] = s.grant["actor"] = OTHER
    assert s.run()["state"] == "attention"
    assert len(s.writes) == 1


def test_hold_approval_if_authority_changed_after_confirmation(setup):
    s = setup
    s.confirm.side_effect = lambda *_args, **_kwargs: s.grant.update(revision=2)
    assert s.run()["state"] == "attention"
    assert not s.writes


def test_later_is_a_clean_exit_without_writes(setup, monkeypatch):
    s = setup
    s.choose.return_value = "later"
    summary = {
        "setup": "complete",
        "targets": [
            {
                "account_id": s.target.account,
                "region": "us-east-1",
                "deployment": "verified",
                "detection": "active",
            }
        ],
    }
    monkeypatch.setattr(guided, "_targets", lambda *a, **kw: [s.target])
    guided._run(s.plan, summary=summary)
    assert summary["setup"] == "complete"
    assert summary["detection_packages"][0]["state"] == "deferred"
    assert not s.writes
    s.confirm.assert_not_called()


def test_mixed_scope_skips_existing_and_conflicting_rule_catalogs(setup, monkeypatch):
    s = setup
    read = guided._observe
    existing = guided.Target(s.plan, s.target.config, "222222222222")
    different = guided.Target(s.plan, s.target.config, "333333333333")

    def observe(target):
        if target == existing:
            return {"package_id": PACKAGE, "state": "stored"}
        if target == different:
            raise FleetManagerError("Existing rules differ")
        return read(target)

    monkeypatch.setattr(guided, "_observe", observe)
    results = guided.configure(s.plan, [existing, different, s.target])
    assert [(r["account_id"], r["state"]) for r in results] == [
        (existing.account, "stored"),
        (different.account, "attention"),
        (s.target.account, "stored"),
    ]
    s.choose.assert_called_once()
    s.confirm.assert_called_once()
    assert len(s.writes) == 3

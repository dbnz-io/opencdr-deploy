"""Recovery, per-account approvals and mixed outcomes in the final setup step."""

import hashlib
import json
from argparse import Namespace
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from test_detection_package_contract import (
    ACTOR,
    DEPLOYMENT,
    OTHER,
    PACKAGE,
    SCOPE,
    _catalog,
    _inventory,
    _seal,
)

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
        parse_inventory=wire.inventory,
        menu=guided.wizard.choose,
        ask_review=guided.wizard.confirm,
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


def _menu_catalog():
    catalog = _catalog()
    first = catalog["profiles"][0]
    for name, title, notify in (
        ("aws-standard", "Standard", True),
        ("aws-extended", "Extended visibility", False),
    ):
        rule_id = name + "-example"
        doc = {**catalog["rules"][0]["document"], "rule_id": rule_id, "notify": notify}
        raw = json.dumps(doc)
        pin = {
            "rule_id": rule_id,
            "source_version": doc["version"],
            "source_sha256": hashlib.sha256(raw.encode()).hexdigest(),
            "native_document_sha256": digest(doc),
        }
        catalog["rules"].append({**pin, "source_json": raw, "document": doc})
        previous = catalog["profiles"][-1]
        catalog["profiles"].append(
            _seal(
                {
                    **first,
                    "id": name,
                    "title": title,
                    "rule_ids": [*previous["rule_ids"], rule_id],
                    "rule_pins": [*previous["rule_pins"], pin],
                    "rule_count": previous["rule_count"] + 1,
                    "telemetry_requirements": [
                        {"telemetry": ["cloudtrail-data-events"], "known_ingestion_issue": True}
                    ],
                }
            )
        )
    return _seal(catalog)


@pytest.mark.parametrize(
    "choice, expected",
    [("1", PACKAGE), ("2", "aws-standard"), ("3", "aws-extended"), ("4", "later")],
)
def test_numbered_comparison_returns_to_reviewable_choices(monkeypatch, capsys, choice, expected):
    catalog = _menu_catalog()
    monkeypatch.setattr(guided.terminal_ui, "interactive", lambda: False)
    monkeypatch.setattr("builtins.input", Mock(side_effect=["5", choice]))
    monkeypatch.setattr(guided.wizard, "confirm", Mock(side_effect=AssertionError))
    monkeypatch.setattr(wire, "request", Mock(side_effect=AssertionError))
    assert guided._choose(catalog) == expected
    output = " ".join(capsys.readouterr().out.split())
    assert output.count("Compare rules and required event sources") == 2
    assert "Essential · 1 rule · 0 notify" in output
    assert "Standard · 2 rules · 1 notify" in output
    assert "Extended visibility · 3 rules · 1 notify" in output
    assert "No automatic responses" in output
    assert "CloudTrail data events" in output
    assert "aws-standard-example · enabled · notify on" in output
    assert "aws-extended-example · enabled · notify off" in output
    assert "does not list its required event sources" in output
    assert "http" not in output


@pytest.fixture
def parsed_inventory(setup, monkeypatch):
    """Pass actual wire inventory through configure, including the last pre-write read."""
    s = setup
    s.catalog.update(_menu_catalog())
    s.existing = guided.Target(s.plan, s.target.config, "222222222222")
    s.conflict = guided.Target(s.plan, s.target.config, "333333333333")
    s.reads = []
    submit = s.target.connect()[0].request

    def connect(target):
        def request(method, path, body):
            if method == "POST":
                assert target == s.target
                return submit(method, path, body)
            assert (method, path, body) == ("GET", wire.ROUTE, None)
            s.reads.append(target.account)
            report = _inventory(s.catalog)
            report.update(deployment=target.deployment, review_setup="configured")
            report.update(review_setup_effect=None, packages=[])
            for profile in s.catalog["profiles"]:
                state = "conflict"
                if target == s.target and s.inventory == "available":
                    state = "available"
                elif profile["id"] == PACKAGE and (
                    target == s.existing or (target == s.target and s.inventory == "stored")
                ):
                    state = "stored"
                report["packages"].append(
                    {
                        **profile,
                        "state": state,
                        "enabled_rule_count": profile["rule_count"],
                        "notify_rule_count": int(profile["id"] != PACKAGE),
                    }
                )
            return 200, report

        api = SimpleNamespace(config={"deployment": target.deployment}, request=request)
        return api, {**s.identity, "deployment": target.deployment}

    monkeypatch.setattr(guided.Target, "connect", connect)
    monkeypatch.setattr(wire, "inventory", s.parse_inventory)
    return s


def test_only_conflicts_and_existing_packages_never_offer_a_write(
    parsed_inventory, monkeypatch, capsys
):
    s = parsed_inventory
    monkeypatch.setattr(wire, "read_authority", Mock(side_effect=AssertionError))
    conflict, stored = guided.configure(s.plan, [s.conflict, s.existing])
    assert conflict["state"] == "attention" and "Core owner" in conflict["reason"]
    assert stored["state"] == "stored" and stored["package_id"] == PACKAGE
    assert "Empty rule catalog" not in capsys.readouterr().out
    assert s.reads == [s.conflict.account, s.existing.account]
    assert not s.writes
    s.choose.assert_not_called()
    s.confirm.assert_not_called()


def test_mixed_real_inventory_only_applies_to_all_available_target(parsed_inventory):
    s = parsed_inventory
    results = guided.configure(s.plan, [s.conflict, s.existing, s.target])
    assert [(row["account_id"], row["state"]) for row in results] == [
        (s.conflict.account, "attention"),
        (s.existing.account, "stored"),
        (s.target.account, "stored"),
    ]
    assert [row["rule_count"] for row in results[1:]] == [1, 1]
    s.choose.assert_called_once()
    s.confirm.assert_called_once()
    assert len(s.writes) == 3
    assert s.reads == [s.conflict.account, s.existing.account, *[s.target.account] * 3]


def test_conflict_after_choice_still_blocks_every_write(parsed_inventory):
    s = parsed_inventory
    s.confirm.side_effect = lambda *a, **kw: setattr(s, "inventory", "conflict")
    assert s.run()["state"] == "attention"
    assert s.reads == [s.target.account] * 2
    assert not s.writes


def test_pause_keeps_already_observed_storage_and_conflict(parsed_inventory, monkeypatch):
    s = parsed_inventory
    targets = [s.conflict, s.existing, s.target]
    monkeypatch.setattr(guided, "_targets", lambda *a, **kw: targets)
    s.confirm.side_effect = KeyboardInterrupt
    summary = {
        "setup": "complete",
        "targets": [
            {
                "account_id": target.account,
                "region": "us-east-1",
                "detection": "active",
                "deployment": "verified",
            }
            for target in targets
        ],
    }
    guided._run(s.plan, summary=summary)
    assert summary["setup"] == "paused"
    assert [p["state"] for p in summary["detection_packages"]] == ["attention", "stored"]
    assert not s.writes


@pytest.mark.parametrize("decision", ["", "1", "/back"])
def test_review_details_then_pause_never_grants_package_authority(
    parsed_inventory, monkeypatch, capsys, decision
):
    s = parsed_inventory
    monkeypatch.setattr(guided.wizard, "choose", s.menu)
    monkeypatch.setattr(guided.wizard, "confirm", s.ask_review)
    monkeypatch.setattr(guided.terminal_ui, "interactive", lambda: False)
    monkeypatch.setattr("builtins.input", Mock(side_effect=["5", "1", "2", decision]))
    with pytest.raises((guided.wizard.ApprovalDeclined, guided.wizard.Back)):
        s.run()
    output = " ".join(capsys.readouterr().out.split())
    assert "Review SHA-256" in output and s.profile["sha256"] in output
    assert "Submit and apply where approved" in output and "No automatic responses" in output
    assert not s.writes
    assert guided._prior(s.target, "attempt") is None

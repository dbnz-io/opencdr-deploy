"""CLI-only tests for exact rule scope and lost-write cases. No outbound calls."""

import hashlib
import json
import time
from copy import deepcopy

import pytest

from opencdr_deploy import rule_changes as actions
from opencdr_deploy.detection_activation import digest
from opencdr_deploy.fleet_api import FleetManagerError

OWNER = {"account_id": "111111111111", "home_region": "us-east-1", "stage": "dev"}
ACTOR = "aws:111111111111:AROABCDEFGHIJKLMNOPQ"
SCOPE = "111111111111:us-east-1:dev"


def rule(name, rev=1, **updates):
    return {
        "rule_id": name,
        "rule_kind": "signal",
        "enabled": True,
        "notify": True,
        "version": 1,
        "rev": rev,
        "updated_by": "test",
        "created_by": "test",
        "timestamp": "now",
        "updated_at": "now",
        "description": name,
        "severity": "HIGH",
        "conditions": [{"field": "actor.arn", "op": "not_exists"}],
        "response_actions": [],
        **updates,
    }


def catalog(version=1):
    docs = [actions._document(rule(k, version=version)) for k in ["first", "extra"]]
    pins = []
    records = []
    for doc in docs:
        raw = json.dumps(doc)
        pin = {
            "source_sha256": hashlib.sha256(raw.encode()).hexdigest(),
            "native_document_sha256": digest(doc),
            "source_version": version,
            "rule_id": doc["rule_id"],
        }
        pins.append(pin)
        records.append({**pin, "document": doc, "source_json": raw})
    profiles = []
    for index, name in enumerate(["small", "large"], 1):
        profile = {
            "id": name,
            "rule_ids": [d["rule_id"] for d in docs[:index]],
            "rule_pins": pins[:index],
        }
        profiles.append({**profile, "sha256": digest(profile)})
    data = {"schema": actions.packages.SCHEMA, "profiles": profiles, "rules": records}
    return {**data, "sha256": digest(data)}


def test_preview_preserves_user_rules_and_notify_overrides():
    first = rule("first", notify=False, enabled=False)
    first["conditions"][0]["value"] = None
    custom = rule("mine")
    existing = [first, custom]
    old = deepcopy(existing)
    proposal = actions.plan(existing, catalog=catalog(), package_id="large")
    assert existing == old
    edits = {c["id"]: c for c in proposal["changes"]}
    assert set(edits) == {"first", "extra"} and proposal["all_native"]
    assert edits["first"]["document"]["enabled"] and not edits["first"]["document"]["notify"]
    assert edits["extra"]["expected_rev"] == 0
    assert edits["first"]["expected_rev"] == 1
    assert all(c["action"] == "put" for c in edits.values())
    assert proposal["skipped"][0]["rule_id"] == "mine"
    different = rule("extra", severity="LOW")
    assert not actions.plan([rule("first"), different], catalog=catalog(), package_id="small")[
        "changes"
    ]


def test_package_selection_disables_outside_members_without_deletion():
    proposal = actions.plan(
        [rule("first"), rule("extra", rev=3)], catalog=catalog(), package_id="small"
    )
    (change,) = proposal["changes"]
    assert change["id"] == "extra" and change["expected_rev"] == 3
    assert change["action"] == "put" and change["document"]["enabled"] is False


def test_updates_need_proven_prior_body_and_newer_version():
    first = rule("first", enabled=False, notify=False)
    new = catalog(2)
    assert not actions.plan([first], catalog=new, update_only=True)["changes"]
    proposal = actions.plan([first], catalog=new, previous_catalog=catalog(), update_only=True)
    (change,) = proposal["changes"]
    assert not change["document"]["enabled"] and not change["document"]["notify"]
    assert change["document"]["version"] == 2 and not proposal["all_native"]
    for changed in [{**first, "severity": "LOW"}, {**first, "version": 2}]:
        assert not actions.plan(
            [changed], catalog=new, previous_catalog=catalog(), update_only=True
        )["changes"]
    assert not actions.plan(
        [rule("first", version=2)], catalog=catalog(), previous_catalog=new, update_only=True
    )["changes"]


def test_flags_require_exact_ids_versions_and_response_free_documents():
    first = rule("first")
    data = actions.plan([first], ids=["first"], enabled=False)
    doc = data["changes"][0]["document"]
    assert doc == {**actions._document(first), "enabled": False}
    assert not data["all_native"]
    assert not actions.plan([first], ids=["first"], notify=True)["changes"]
    for override in (
        {"response_actions": ["anything"]},
        {"response_module": "anything"},
        {"rev": 0},
        {"rev": True},
        {"notify": "true"},
    ):
        blocked = actions.plan([{**first, **override}], ids=["first"], enabled=False)
        assert not blocked["changes"] and blocked["skipped"]
    duplicate = rule("first", rule_kind="correlation")
    for ids in (["first"], ["absent"], [], ["first", "first"]):
        with pytest.raises(FleetManagerError):
            actions.plan([first, duplicate], ids=ids, notify=False)
    chosen = actions.plan([first, duplicate], ids=[("correlation", "first")], notify=False)
    assert chosen["changes"][0]["rule_kind"] == "correlation"


class Owner:
    def __init__(self):
        self.writes = []
        self.config = {"deployment": OWNER}
        self.policy = {
            "owner": SCOPE,
            "rev": 4,
            "policy": {
                "operations": ["rule.write"],
                "reviewers": [ACTOR],
                "max_lifetime_seconds": 1800,
                "allow_self_if_sole": True,
            },
        }
        self.grant = {
            "actor": ACTOR,
            "owner": SCOPE,
            "revision": 5,
            "permissions": ["mutate", "approve"],
            "operations": ["rule.write"],
            "target_ids": [SCOPE],
            "enabled": True,
            "expires_at": int(time.time()) + 500,
        }
        self.data = None

    def request(self, method, path, body):
        if method != "GET":
            assert method == "POST"
            self.writes.append((path, deepcopy(body)))
            raise TimeoutError("No response")
        if path == "/review-policy":
            data = {"policy": {**self.policy, "policy_sha256": digest(self.policy["policy"])}}
        elif path.startswith("/review-grants/"):
            data = {"grant": self.grant}
        elif self.data is None:
            return 404, {"code": "approval_not_found"}
        elif path.endswith("/execution"):
            data = {"execution": None}
        else:
            data = self.data
        return 200, {**data, "deployment": OWNER}

    def prepare(self):
        proposal = actions.plan([rule("first")], ids=["first"], notify=False)
        return actions.prepare(self, ACTOR, proposal)

    def detail(self, attempt, state="pending", before=None, armed=False):
        material = {
            "content": attempt["operation"],
            "dependencies": {"resources": {"rule:signal:first": before or rule("first")}},
        }
        proof = {
            "operation": "rule.write",
            "response_required": armed,
            "targets": [{"target_id": SCOPE}],
            "content_sha256": digest(material["content"]),
            "dependencies_sha256": digest(material["dependencies"]),
        }
        binding = {
            "owner": SCOPE,
            "expires_at": attempt["expires_at"],
            "proposer": ACTOR,
            "plan": proof,
            "material": material,
            "proposer_grant": {"actor": ACTOR, "revision": 5},
            "policy_revision": 4,
            "policy_sha256": attempt["policy_sha256"],
        }
        self.data = {
            "binding": binding,
            "review": {
                "owner": SCOPE,
                "proposer": ACTOR,
                "expires_at": binding["expires_at"],
                "state": state,
                "rev": 2 if state == "approved" else 1,
                "approval_id": attempt["approval_id"],
                "binding_sha256": digest(binding),
            },
        }


def test_lost_writes_never_repeat_and_no_grant_upgrade():
    owner = Owner()
    item = owner.prepare()
    assert item["operation"]["kind"] == "rule.write"
    assert not item["setup_required"] and owner.writes == []
    assert actions.advance(owner, item)["state"] == "ready"
    snapshots = []

    def advance():
        return actions.advance(
            owner,
            item,
            propose=True,
            approve=True,
            execute=True,
            save=lambda i: snapshots.append(deepcopy(i)),
        )

    assert advance()["state"] == "unknown"
    assert advance()["state"] == "unknown" and len(owner.writes) == 1
    owner.detail(item)
    assert advance()["state"] == "unknown"
    assert advance()["state"] == "unknown" and len(owner.writes) == 2
    owner.detail(item, "approved")
    assert advance()["state"] == "unknown"
    assert advance()["state"] == "unknown" and len(owner.writes) == 3
    assert [len(x["sent"]) for x in snapshots] == [1, 2, 3]
    assert all(
        attempt["sent"][step]["request_id"] == body["request_id"]
        for attempt, step, (_, body) in zip(
            snapshots, ("propose", "approve", "execute"), owner.writes, strict=True
        )
    )


def test_reject_changed_dependency_or_indirect_response_scope():
    owner = Owner()
    intent = owner.prepare()
    actions.advance(owner, intent, propose=True, save=lambda _: None)
    for evidence in (
        {"before": rule("first", rev=5)},
        {"before": rule("first", severity="LOW")},
        {"armed": True},
    ):
        owner.detail(intent, **evidence)
        with pytest.raises(FleetManagerError):
            actions.advance(owner, intent, approve=True, execute=True, save=lambda _: None)
    assert len(owner.writes) == 1


def test_no_write_without_saved_intent_or_exact_owner():
    owner = Owner()
    item = owner.prepare()
    with pytest.raises(FleetManagerError):
        actions.advance(owner, item, propose=True)
    with pytest.raises(OSError):
        actions.advance(owner, item, propose=True, save=lambda _: (_ for _ in ()).throw(OSError()))
    owner.config = {"deployment": {**OWNER, "stage": "wrong"}}
    with pytest.raises(FleetManagerError):
        actions.advance(owner, item, propose=True, save=lambda _: None)
    assert owner.writes == []


def test_owner_permissions_and_peer_decisions_are_preserved():
    owner = Owner()
    owner.policy["policy"]["reviewers"] = ["peer"]
    item = owner.prepare()
    assert not item["can_self_approve"]
    actions.advance(owner, item, propose=True, save=lambda _: None)
    owner.detail(item)
    assert actions.advance(owner, item, approve=True, execute=True)["state"] == "pending"
    assert len(owner.writes) == 1
    for restriction in (
        {"target_ids": ["wrong"]},
        {"enabled": False},
        {"expires_at": 1},
        {"operations": ["configuration.write"]},
        {"permissions": ["read"]},
    ):
        blocked = Owner()
        blocked.grant.update(restriction)
        with pytest.raises(FleetManagerError):
            blocked.prepare()
        assert blocked.writes == []


def test_changed_saved_document_cannot_be_proposed():
    owner = Owner()
    item = owner.prepare()
    item["operation"]["changes"][0]["document"]["enabled"] = False
    with pytest.raises(FleetManagerError):
        actions.advance(owner, item, propose=True, save=lambda _: None)
    assert not owner.writes


@pytest.mark.parametrize(
    ("code", "reason", "state"),
    [
        (400, "invalid_approval_expiry", "rejected"),
        (403, "approval_permission_denied", "rejected"),
        (409, "mutation_revision_conflict", "rejected"),
        (413, "review_material_too_large", "rejected"),
        (403, "access_denied", "unknown"),
        (409, "approval_revision_conflict", "unknown"),
        (500, "invalid_rule_change", "unknown"),
    ],
)
def test_terminal_rejection_needs_definitive_service_evidence(code, reason, state):
    owner = Owner()
    item = owner.prepare()
    request = owner.request

    def send(method, path, body):
        if method == "POST":
            return code, {"code": reason, "deployment": OWNER}
        return request(method, path, body)

    owner.request = send
    result = actions.advance(owner, item, propose=True, save=lambda _: None)
    assert result["state"] == state
    if state == "rejected":
        assert result["stage"] == "propose" and result["reason"]
    assert result["request_id"] == item["request_id"]

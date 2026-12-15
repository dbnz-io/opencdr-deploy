"""Exercise native Core approvals in the existing sibling checkout with mocked AWS."""

from copy import deepcopy
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlsplit

from src.handlers import api, detection_packages
from tests.handlers import test_notifications as core
from tests.handlers.test_detection_packages import _propose, _request, _rule_rows, _setup_request

from opencdr_deploy import rule_changes as rc
from opencdr_deploy.rule_status import read_rules

case_api = core.case_api
journal = core.journal
runtime = core.runtime
empty_review_table = core.empty_review_table


def _client(runtime, monkeypatch, *, lose=True):
    owner = core.DEPLOYMENT
    for env, key in [
        ("STAGE", "stage"),
        ("OPENCDR_ACCOUNT_ID", "account_id"),
        ("OPENCDR_HOME_REGION", "home_region"),
    ]:
        monkeypatch.setenv(env, owner[key])
    monkeypatch.setenv("DETECTION_RULES_TABLE_NAME", api.detection_rules_table.name)
    writes = []

    def request(method, path, body=None):
        url = urlsplit(path)
        if method == "POST":
            assert "/reviews" in path or path == "/detection-packages/change-setup"
            writes.append((path, body["request_id"]))
        else:
            assert method == "GET"
        result = runtime("administrator", method, url.path, body, query=dict(parse_qsl(url.query)))
        if method == "POST":
            assert result[0] == 200, result
            # Lose all mutation replies. Only the original owner receipts may advance the flow.
            if lose:
                raise TimeoutError()
        return result

    return SimpleNamespace(
        config={"deployment": owner},
        request=request,
        verify=lambda: request("GET", "/status")[1],
        writes=writes,
    )


def _install(runtime, catalog, name):
    package = next(p for p in catalog["profiles"] if p["id"] == name)
    args = {"package_id": name, "manifest_sha256": package["sha256"]}
    core.success(runtime("administrator", "POST", core.SETUP, _setup_request(**args)))
    review = "/reviews/" + _propose(runtime, _request(**args))
    core.success(
        runtime(
            "administrator",
            "POST",
            review + "/decisions",
            core.command(701, expected_rev=1, approve=True, mode="self_exception"),
        )
    )
    core.success(
        runtime("administrator", "POST", review + "/execute", core.command(702, expected_rev=2))
    )


def _change(client, proposal):
    snapshots = []
    action = rc.prepare(client, core.A, proposal)
    assert action["setup_required"]
    assert rc.advance(client, action)["state"] == "setup_required"
    for step, expected in (
        ("setup", "ready"),
        ("propose", "pending"),
        ("approve", "approved"),
        ("execute", "stored"),
    ):
        outcome = rc.advance(
            client, action, **{step: True}, save=lambda x: snapshots.append(deepcopy(x))
        )
        assert outcome["state"] == expected
        action = deepcopy(snapshots[-1])
        assert rc.advance(client, action) == outcome
    assert outcome["runtime_activation"] == "not_verified"
    assert len(snapshots) == 4
    before = len(client.writes)
    assert (
        rc.advance(client, action, setup=True, propose=True, approve=True, execute=True) == outcome
    )
    assert len(client.writes) == before


def test_guided_changes_after_native_install(runtime, empty_review_table, monkeypatch):
    client = _client(runtime, monkeypatch)
    catalog = detection_packages.catalog()
    _install(runtime, catalog, "aws-essential")
    rules = read_rules(client)
    assert len(rules) == 11
    first = rules[0]["rule_id"]
    proposal = rc.plan(rules, ids=[first], notify=False, catalog=catalog)
    assert proposal["all_native"] is True
    _change(client, proposal)
    rules = read_rules(client)
    assert next(r for r in rules if r["rule_id"] == first)["notify"] is False
    _change(client, rc.plan(rules, catalog=catalog, package_id="aws-extended"))
    assert len(_rule_rows()) == 26
    rules = read_rules(client)
    assert next(r for r in rules if r["rule_id"] == first)["notify"] is False
    _change(client, rc.plan(rules, catalog=catalog, package_id="aws-essential"))
    assert len(_rule_rows()) == 26 and sum(r["enabled"] for r in _rule_rows()) == 11
    assert len(set(client.writes)) == len(client.writes) == 12


def test_full_owner_requires_peer_decision(runtime, monkeypatch):
    client = _client(runtime, monkeypatch, lose=False)
    catalog = detection_packages.catalog()
    # Supply a small reviewed source solely to seed existing owner-managed rules.
    proposal = rc.plan([], catalog=catalog, package_id="aws-essential")
    attempt = rc.prepare(client, core.A, proposal)
    assert not attempt["setup_required"] and not attempt["can_self_approve"]
    approvals = dict(setup=True, propose=True, approve=True, execute=True, save=lambda _: None)
    assert rc.advance(client, attempt, **approvals)["state"] == "pending"
    assert client.writes == [("/reviews", attempt["request_id"])]
    path = "/reviews/" + attempt["approval_id"]
    core.success(
        runtime(
            "administrator",
            "POST",
            path + "/decisions",
            core.command(987, approve=True, mode="peer", expected_rev=1),
            actor=core.B,
        )
    )
    assert rc.advance(client, attempt)["state"] == "approved"
    assert not _rule_rows()
    assert rc.advance(client, attempt, execute=True, save=lambda _: None)["state"] == "stored"
    assert len(_rule_rows()) == 11
    assert len(client.writes) == 2


def test_notification_setup_preserved_with_rule_changes(runtime, empty_review_table, monkeypatch):
    client = _client(runtime, monkeypatch, lose=False)
    catalog = detection_packages.catalog()
    _install(runtime, catalog, "aws-essential")
    notification = core.success(core.call(runtime, "/setup", core.setup(bootstrap=True)))
    core.execute(runtime, notification, 710)
    existing = core.success(core.call(runtime))["channels"]
    original = read_rules(client)
    proposal = rc.plan(original, ids=[original[0]["rule_id"]], enabled=False, catalog=catalog)
    _change(client, proposal)
    assert core.success(core.call(runtime))["channels"] == existing
    assert sum(r["enabled"] for r in _rule_rows()) == 10


def test_expired_install_grant_and_changed_dependencies(
    runtime, empty_review_table, monkeypatch, journal
):
    client = _client(runtime, monkeypatch, lose=False)
    catalog = detection_packages.catalog()
    _install(runtime, catalog, "aws-essential")
    scope = rc.packages.owner(core.DEPLOYMENT)
    table = journal[1]
    key = {"pk": {"S": "REVIEW_GRANT#" + rc.digest(scope)}, "sk": {"S": core.A}}
    table.update_item(
        TableName=empty_review_table,
        Key=key,
        UpdateExpression="SET expires_at=:past",
        ExpressionAttributeValues={":past": {"N": "1"}},
    )
    original = read_rules(client)
    first = original[0]["rule_id"]
    proposal = rc.plan(original, ids=[first], enabled=False, catalog=catalog)
    change = rc.prepare(client, core.A, proposal)
    assert rc.advance(client, change, setup=True, save=lambda x: None)["state"] == "ready"
    assert table.get_item(TableName=empty_review_table, Key=key)["Item"]["expires_at"] == {"N": "1"}
    api.detection_rules_table.update_item(
        Key={"rule_kind": "_meta", "rule_id": "management"},
        UpdateExpression="SET generation=:new",
        ExpressionAttributeValues={":new": "new-generation"},
    )
    # An identical proposal cannot use stale dependency authorization.
    stale = core.command(1601, operation=change["operation"], expires_at=change["expires_at"])
    assert runtime("administrator", "POST", "/reviews", stale)[0] == 403
    assert original == read_rules(client)
    refreshed = rc.prepare(client, core.A, proposal)
    assert refreshed["setup_required"]
    assert refreshed["setup"]["expected_rev"] == change["policy_rev"]
    assert (
        rc.advance(
            client,
            refreshed,
            setup=True,
            propose=True,
            approve=True,
            execute=True,
            save=lambda _: None,
        )["state"]
        == "stored"
    )
    current = read_rules(client)
    assert not next(row["enabled"] for row in current if row["rule_id"] == first)

"""Offline package scope and identity checks using the installer's real private plans."""

from argparse import Namespace
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from test_guided_install import (
    ACCOUNT,
    MEMBER_ACCOUNT,
    PIN,
    REGION,
    TEMPLATE_PIN,
    disallow_session,
    organization,
    pinned_release,  # noqa: F401
    standalone,
)

from opencdr_deploy import detection_activation, guided_members, guided_packages, regional_install
from opencdr_deploy import guided_install as guide
from opencdr_deploy.fleet_api import FleetManagerError

WEST = "us-west-2"
OTHER = "444444444444"
RUNTIME = "c" * 64


@pytest.fixture(autouse=True)
def offline(monkeypatch, pinned_release):  # noqa: F811
    monkeypatch.setattr(guide.boto3, "Session", disallow_session)
    monkeypatch.setattr(guide, "own_session", disallow_session)
    monkeypatch.setattr(guided_members, "verified_core_api", disallow_session)
    monkeypatch.setattr(guided_packages, "aws_client", disallow_session)


def _flat(tmp_path, config):
    path = tmp_path / "install.json"
    return Namespace(plan=path, plan_sha256=guide.plan(config, path)["plan_sha256"])


def _regional(tmp_path, cohorts, *, forwarding=()):
    path = tmp_path / "parent.json"
    saved = regional_install.write_plan(
        path,
        topology="forward" if forwarding else "regional",
        requested=[REGION, WEST],
        cohorts=cohorts,
        forwarding=list(forwarding),
        excluded=[{"account_id": OTHER, "region": WEST}],
    )
    args = Namespace(plan=path, plan_sha256=saved["plan_sha256"])
    _, parent = regional_install.open_parent(args)
    regional_install.receipt_for(args, parent, parent["cohorts"][0], create=True)
    return args, parent


@pytest.mark.parametrize(
    "builder, account", [(standalone, ACCOUNT), (organization, MEMBER_ACCOUNT)]
)
def test_flat_targets_require_the_original_account_scope(tmp_path, builder, account):
    config = builder(tmp_path)
    args = _flat(tmp_path, config)
    (target,) = guided_packages._targets(args, None, config)
    assert target.deployment == {"account_id": account, "home_region": REGION, "stage": "core"}
    changed = deepcopy(config)
    if "organization" in changed:
        changed["organization"]["target_account_ids"].append(OTHER)
    else:
        changed["core"]["account_id"] = OTHER
    with pytest.raises(FleetManagerError):
        list(guided_packages._targets(args, None, changed))


def test_regional_targets_exclude_forwarders_and_unapproved_accounts(tmp_path):
    config = organization(tmp_path)
    config["organization"]["target_account_ids"].append(OTHER)
    members = {MEMBER_ACCOUNT: "member", OTHER: "other"}
    args, parent = _regional(
        tmp_path,
        [{"config": config, "region": REGION, "members": members}],
        forwarding=[{"account_id": MEMBER_ACCOUNT, "source_region": WEST}],
    )
    targets = list(guided_packages._targets(args, parent, None))
    assert [(t.account, t.deployment["home_region"]) for t in targets] == [
        (MEMBER_ACCOUNT, REGION),
        (OTHER, REGION),
    ]
    selected = list(guided_packages._targets(args, None, None, active={(OTHER, REGION)}))
    assert [t.account for t in selected] == [OTHER]
    changed = deepcopy(parent)
    changed["cohorts"][0]["members"][MEMBER_ACCOUNT] = "unreviewed"
    with pytest.raises(FleetManagerError):
        list(guided_packages._targets(args, changed, None))


def test_partial_same_account_filters_regions_before_opening_missing_child(tmp_path):
    first, second = standalone(tmp_path), standalone(tmp_path)
    second["core"].update(region=WEST, stage="core-west")
    args, parent = _regional(
        tmp_path,
        [
            {"config": config, "region": config["core"]["region"], "members": {ACCOUNT: "core"}}
            for config in (first, second)
        ],
    )
    (target,) = guided_packages._targets(args, parent, None, active={(ACCOUNT, REGION)})
    assert target.deployment == {"account_id": ACCOUNT, "home_region": REGION, "stage": "core"}
    assert not list(guided_packages._targets(args, parent, None, active=set()))
    for active in (None, {(ACCOUNT, WEST)}):
        with pytest.raises(FleetManagerError):
            list(guided_packages._targets(args, parent, None, active=active))
    regional_install.receipt_for(args, parent, parent["cohorts"][1], create=True)
    assert [t.deployment["stage"] for t in guided_packages._targets(args, parent, None)] == [
        "core",
        "core-west",
    ]


@pytest.fixture
def bound(tmp_path, request, monkeypatch):
    org = getattr(request, "param", "standalone") == "organization"
    account, profile = (MEMBER_ACCOUNT, "member") if org else (ACCOUNT, "core")
    if org:
        cohort = {"config": organization(tmp_path), "region": REGION, "members": {account: profile}}
        args, plan = _regional(tmp_path, [cohort])
        (target,) = guided_packages._targets(args, plan, None)
    else:
        config = standalone(tmp_path)
        (target,) = guided_packages._targets(_flat(tmp_path, config), None, config)
    path = target.plan.plan
    stack_name = "StackSet-reviewed-organization-core-abc" if org else "opencdr-core"
    stack = (
        f"arn:aws:cloudformation:{REGION}:{account}:stack/{stack_name}/"
        "22222222-2222-4222-8222-222222222222"
    )
    review = {
        "schema": detection_activation.SCHEMA,
        "action": "activate",
        "stack": stack if org else stack_name,
        "account_id": account,
        "region": REGION,
        "expected_revision": 0,
        "release_sha256": PIN,
        "snapshot": {"stack_id": stack, "template_sha256": TEMPLATE_PIN, "runtime_sha256": RUNTIME},
    }
    stackset_receipt = None
    if org:
        stackset_receipt = guide.companion(path, "core", "stackset-receipt.json")
        guide.private_write(stackset_receipt, {"operation_id": "f" * 32})
        guide.private_write(
            guide.companion(path, "core", "review.json"),
            {
                "schema": guide.REVIEW_SCHEMA,
                "kind": "stackset",
                "part": "core",
                "plan_sha256": target.plan.plan_sha256,
                "target": guide.part_scope(target.config["core"]),
                "release_sha256": PIN,
                "native_plan_sha256": "d" * 64,
            },
        )
        review["stackset"] = {
            "receipt": str(stackset_receipt),
            "receipt_sha256": guide.artifacts.sha256(stackset_receipt.read_bytes()),
            "deployment_plan": str(guide.companion(path, "core", "stackset.json")),
            "deployment_plan_sha256": "d" * 64,
        }
    review_path = guide.companion(path, "member", f"{account}.activation.json")
    receipt_path = guide.companion(path, "member", f"{account}.activation-receipt.json")
    receipt = {
        "applied": True,
        "action": "activate",
        "revision": 1,
        "activation_sha256": detection_activation.digest(review),
    }
    guide.private_write(review_path, review)
    guide.private_write(receipt_path, receipt)
    api = Mock(access="administrator", config={"deployment": target.deployment})
    page = {"deployment": target.deployment, "schema_version": "1.2.0", "items": []}
    api.request.return_value = (200, page)
    verify = Mock(return_value=(api, stack, TEMPLATE_PIN, RUNTIME))
    monkeypatch.setattr(guided_members, "verified_core_api", verify)
    user = "AROAABCDEFGHIJKLMNOP:session" if org else "AIDAABCDEFGHIJKLMNOP"
    caller = {"Account": account, "UserId": user}
    sts = Mock()
    sts.get_caller_identity.return_value = caller
    client = Mock(return_value=sts)
    monkeypatch.setattr(guided_packages, "aws_client", client)
    return SimpleNamespace(
        target=target,
        profile=profile,
        stackset_receipt=stackset_receipt,
        api=api,
        verify=verify,
        client=client,
        caller=caller,
        review=review,
        receipt=receipt,
        review_path=review_path,
        receipt_path=receipt_path,
    )


@pytest.mark.parametrize("bound", ["standalone", "organization"], indirect=True)
def test_connect_binds_the_actual_core_member_and_iam_actor(bound):
    target = bound.target
    api, binding = target.connect()
    assert api is bound.api
    args, config = bound.verify.call_args.args
    assert config == target.config
    assert args.plan_sha256 == target.plan.plan_sha256
    assert args.profile == bound.profile and args.target_account_id == target.account
    assert args.stackset_receipt == bound.stackset_receipt
    assert args.stackset_receipt_sha256 == bound.review.get("stackset", {}).get("receipt_sha256")
    api.verify.assert_called_once_with()
    api.request.assert_called_once_with("GET", "/detections/feed?limit=1")
    bound.client.assert_called_once_with(api.session, "sts")
    assert binding == {
        "actor": f"aws:{target.account}:{bound.caller['UserId'].split(':')[0]}",
        "plan_sha256": target.plan.plan_sha256,
        "deployment": target.deployment,
        "profile": bound.profile,
        "profile_sha256": detection_activation.digest(bound.profile),
        "activation_sha256": bound.receipt["activation_sha256"],
        **bound.review["snapshot"],
    }


@pytest.mark.parametrize("bound", ["standalone", "organization"], indirect=True)
def test_connect_rejects_profile_substitution_even_in_same_account(bound):
    target = bound.target
    path = guide.companion(target.plan.plan, "member", f"{target.account}.profile.json")
    path.write_bytes(
        guide.encode(
            {
                "account_id": target.account,
                "plan_sha256": target.plan.plan_sha256,
                "profile": "other",
            }
        )
    )
    path.chmod(0o600)
    with pytest.raises(FleetManagerError):
        target.connect()
    bound.verify.assert_not_called()


@pytest.mark.parametrize(
    "change",
    [
        {"activation_sha256": "0" * 64},
        {"action": "pause"},
        {"applied": False},
        {"applied": 1},
        {"revision": 7},
        {"revision": True},
    ],
)
def test_connect_rejects_unrelated_or_unapplied_receipt_before_feed_access(bound, change):
    bound.receipt_path.write_bytes(guide.encode({**bound.receipt, **change}))
    with pytest.raises(FleetManagerError):
        bound.target.connect()
    bound.api.verify.assert_not_called()
    bound.client.assert_not_called()


@pytest.mark.parametrize(
    "field, replacement",
    [
        ("schema", "unrecognized"),
        ("stack", "another-core"),
        ("account_id", OTHER),
        ("region", WEST),
        ("release_sha256", "f" * 64),
        ("stack_id", "replacement"),
        ("template_sha256", "1" * 64),
        ("runtime_sha256", "2" * 64),
    ],
)
def test_matching_local_digest_cannot_replace_the_installed_target(bound, field, replacement):
    doc = bound.review
    section = doc if field in doc else doc["snapshot"]
    section[field] = replacement
    _reject_changed_review(bound)


def _reject_changed_review(bound):
    # Even a consistent pair of local files must refer to the original physical Core.
    bound.review_path.write_bytes(guide.encode(bound.review))
    bound.receipt["activation_sha256"] = detection_activation.digest(bound.review)
    bound.receipt_path.write_bytes(guide.encode(bound.receipt))
    with pytest.raises(FleetManagerError):
        bound.target.connect()
    bound.api.request.assert_not_called()
    bound.client.assert_not_called()


def test_standalone_activation_cannot_claim_stackset_membership(bound):
    bound.review["stackset"] = {}
    _reject_changed_review(bound)


@pytest.mark.parametrize("bound", ["organization"], indirect=True)
@pytest.mark.parametrize(
    "field", ["stack", "deployment_plan", "deployment_plan_sha256", "receipt", "receipt_sha256"]
)
def test_organization_activation_must_match_the_original_stackset_operation(bound, field):
    if field == "stack":
        bound.review["stack"] = "opencdr-core"
    else:
        bound.review["stackset"][field] = "e" * 64 if field.endswith("sha256") else "/other.json"
    _reject_changed_review(bound)


@pytest.mark.parametrize("change", [{"account_id": OTHER}, {"home_region": WEST}, {"stage": "dev"}])
def test_connect_rejects_different_api_deployment(bound, change):
    bound.api.config["deployment"].update(change)
    with pytest.raises(FleetManagerError):
        bound.target.connect()
    bound.api.request.assert_not_called()
    bound.client.assert_not_called()


def test_connect_rejects_observer_before_readback(bound):
    bound.api.access = "observer"
    with pytest.raises(FleetManagerError):
        bound.target.connect()
    bound.api.verify.assert_not_called()


@pytest.mark.parametrize("response", ["paused", "wrong-member"])
def test_connect_needs_live_matching_feed_even_with_a_valid_receipt(bound, response):
    if response == "paused":
        bound.api.request.return_value = (503, {"code": "detection_activation_required"})
    else:
        bound.api.request.return_value[1]["deployment"]["account_id"] = OTHER
    with pytest.raises(FleetManagerError):
        bound.target.connect()
    bound.api.request.assert_called_once_with("GET", "/detections/feed?limit=1")
    bound.client.assert_not_called()


@pytest.mark.parametrize("change", [{"Account": OTHER}, {"UserId": "root"}, {"UserId": "AROA"}])
def test_connect_rejects_wrong_sts_account_or_unsupported_caller(bound, change):
    bound.caller.update(change)
    with pytest.raises(FleetManagerError):
        bound.target.connect()
    bound.client.assert_called_once_with(bound.api.session, "sts")

"""Exercise real Fleet removal, private journals and recovery against synthetic AWS."""

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError
from test_guided_install import ACCOUNT, REGION
from test_installation_commands import setup as setup

from opencdr_deploy import failed_fleet_review, fleet_data_removal, retained_fleet
from opencdr_deploy import guided_install as guide
from opencdr_deploy.deployment_template import digest
from opencdr_deploy.failed_fleet_review import clear as original_clear
from opencdr_deploy.fleet_api import FleetManagerError

pytestmark = pytest.mark.parametrize("setup", ["fleet"], indirect=True)
BUCKET = "CaseBucket"
TABLE = "RegistryTable"
PURGE = ("--aws", "--delete-data")
START = datetime(2026, 1, 1, tzinfo=UTC)
CREATED = START + timedelta(minutes=1)
DELETED = START + timedelta(days=1)


def _storage_stack(env):
    """Add a retained bucket to the command fixture's table, including pinned evidence."""
    cfn = env.cfn
    template = json.loads(cfn.get_template.return_value["TemplateBody"])
    kind = "AWS::S3::Bucket"
    template["Resources"][BUCKET] = {"Type": kind, "DeletionPolicy": "Retain"}
    cfn.get_template.return_value["TemplateBody"] = json.dumps(template)
    review = guide.companion(env.plan, "fleet", "review.json")
    apply = guide.companion(env.plan, "fleet", "apply-started.json")
    review.write_bytes(
        guide.encode({**guide.read_json(review), "template_sha256": digest(template)})
    )
    apply.write_bytes(
        guide.encode(
            {**guide.read_json(apply), "review_sha256": guide.artifacts.sha256(review.read_bytes())}
        )
    )

    client = env.factory.return_value.client
    original = client.side_effect
    bucket = Mock(spec=["head_bucket"])
    client.side_effect = lambda name, **kw: bucket if name == "s3" else original(name, **kw)
    summaries = cfn.list_stack_resources.return_value["StackResourceSummaries"]
    summaries.append(
        {
            "LogicalResourceId": BUCKET,
            "PhysicalResourceId": "fleet-case-data",
            "ResourceType": kind,
            "ResourceStatus": "CREATE_COMPLETE",
        }
    )
    events = []
    for summary in summaries:
        event = dict(summary, StackId=env.stack_id, ClientRequestToken="creation")
        events.extend(
            [
                dict(event, Timestamp=CREATED),
                dict(event, Timestamp=START, ResourceStatus="CREATE_IN_PROGRESS"),
            ]
        )
    cfn.describe_stack_events.return_value = {"StackEvents": events}

    def delete(**kwargs):
        env.delete(**kwargs)
        (root,) = cfn.describe_stack_events.return_value["StackEvents"]
        root.update(LogicalResourceId=env.stack["StackName"], Timestamp=DELETED)
        for row in summaries:
            retained = row["LogicalResourceId"] in (BUCKET, TABLE)
            row["ResourceStatus"] = "DELETE_SKIPPED" if retained else "DELETE_COMPLETE"
        cfn.describe_stack_events.return_value["StackEvents"].extend(events)
        return {}

    # Give monkeypatch a real attribute to restore after the empty-review retry.
    # A lazily generated Mock child can be deleted when the patch is undone.
    cfn.delete_stack = Mock(side_effect=delete)


@pytest.fixture
def fleet(setup, monkeypatch):
    env = setup
    _storage_stack(env)
    env.reference = "retained-" + digest(env.stack_id)[:12]
    env.saved = ("remove", "fleet", "--name", env.reference)
    env.erase = f"delete fleet data {ACCOUNT} {REGION} fleet {env.reference}"
    env.effects = []
    env.present = {BUCKET, TABLE}
    env.lost_ack = None
    env.placeholder = None
    env.failed_review = {
        "stack_id": env.stack_id[:-1] + "6",
        "plan_sha256": "c" * 64,
        "change_set_arn": f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:changeSet/retry/fixture",
    }

    def pins(session, identity, resources):
        assert session.region_name == REGION and identity["account_id"] == ACCOUNT
        assert identity["stack_id"] == env.stack_id and identity["source"] == "guided"
        assert all(r["creation_started_at"] == START.isoformat() for r in resources)
        assert all(r["creation_completed_at"] == CREATED.isoformat() for r in resources)
        assert {r["logical_id"] for r in resources} <= env.present
        return [
            {
                **r,
                "stack_id": env.stack_id,
                "created_at": CREATED.isoformat(),
                "revision": "original",
            }
            for r in resources
        ]

    def effect(name):
        # Every external effect must already have a durable, exact local claim.
        plan = guide.read_json(env.journal("purge"), private=True)
        assert plan["identity"]["deleted_at"] == DELETED.isoformat()
        assert plan["review_sha256"] == digest(guide.read_json(env.journal("review")))
        assert guide.read_json(env.journal(f"purge-{name}.started"), private=True) == {
            "purge_sha256": digest(plan)
        }
        assert env.journal("done").exists() and not env.journal("purged").exists()
        assert name not in env.effects
        env.effects.append(name)
        if name == "review":
            env.placeholder = None
        else:
            assert env.placeholder is None
            env.present.remove(name)
        if name == env.lost_ack:
            raise ClientError(
                {"Error": {"Code": "RequestTimeout", "Message": "private error"}},
                "DeleteStack" if name == "review" else "DeleteResource",
            )

    def remove(session, identity, item):
        assert identity["stack_id"] == item["stack_id"] == env.stack_id
        assert item["revision"] == "original"
        effect(item["logical_id"])

    def clear(session, identity, directory, expected):
        assert expected == env.placeholder == env.failed_review
        effect("review")

    env.pins = Mock(side_effect=pins)
    env.absent = Mock(
        side_effect=lambda session, identity, item: item["logical_id"] not in env.present
    )
    env.inspect = Mock(side_effect=lambda *_: env.placeholder)
    monkeypatch.setattr(fleet_data_removal, "inventory", env.pins)
    monkeypatch.setattr(fleet_data_removal, "remove", remove)
    monkeypatch.setattr(fleet_data_removal, "absent", env.absent)
    monkeypatch.setattr(failed_fleet_review, "inspect", env.inspect)
    monkeypatch.setattr(failed_fleet_review, "clear", clear)
    return env


def archive(env):
    env.invoke(*env.command, "--aws", replies=[env.phrase])
    env.pins.assert_not_called()
    concise = env.invoke("list", "fleet")
    assert "retained data" in concise and env.reference not in concise
    rows = env.invoke("list", "fleet", "-a")
    assert "Fleet data only" in rows and env.reference in rows and env.ref not in rows
    assert env.cfn.delete_stack.call_count == 1 and env.effects == []


def completed(env):
    assert not env.present and retained_fleet.records(env.registry) == []
    assert guide.read_json(env.journal("purged"), private=True) == {
        "schema": "opencdr.fleet-purge-done/v1",
        "stack_id": env.stack_id,
        "review_sha256": digest(guide.read_json(env.journal("review"))),
    }
    rows = env.invoke("list")
    assert env.ref not in rows and env.reference not in rows
    assert "other-core" in rows and "other-fleet" in rows
    env.cfn.delete_stack.assert_called_once()


def test_dry_run_reviews_both_stages_without_a_write_or_prompt(fleet):
    env = fleet
    before = {p: p.read_bytes() for p in env.registry.parent.iterdir() if p.is_file()}
    out = env.invoke(*env.command, *PURGE, "--dry-run", tty=False)
    assert "Permanent Fleet data deletion" in out and "separate confirmation" in out
    assert "fleet-case-data" in out and TABLE in out and "Review only" in out
    assert env.pins.call_count == 1
    env.invoke(*env.command, *PURGE, tty=False, expected=1)
    assert not env.effects and not env.workers.writes
    env.cfn.delete_stack.assert_not_called()
    assert before == {p: p.read_bytes() for p in env.registry.parent.iterdir() if p.is_file()}


@pytest.mark.parametrize("mode", ["menu", "flags"])
def test_active_fleet_requires_two_exact_confirmations(fleet, mode):
    env = fleet
    flags, replies = ([], ["purge"]) if mode == "menu" else (PURGE, [])
    out = env.invoke(*env.command, *flags, replies=[*replies, env.phrase, env.erase])
    assert out.index(env.phrase) < out.index(env.erase) < out.index("deletion verified")
    assert "ocdr install fleet" in out
    assert env.effects == [BUCKET, TABLE]
    completed(env)


def test_wrong_uninstall_phrase_cannot_start_any_deletion(fleet):
    env = fleet
    env.invoke(*env.command, *PURGE, replies=[env.erase], expected=1)
    assert not env.workers.writes and not env.effects and not env.journal("review").exists()
    env.cfn.delete_stack.assert_not_called()


@pytest.mark.parametrize("reply", ["", "yes", "wrong-reference"])
def test_second_confirmation_can_stop_at_retained_data(fleet, reply):
    env = fleet
    if reply == "wrong-reference":
        reply = env.erase.replace(env.reference, env.ref)
    env.invoke(*env.command, *PURGE, replies=[env.phrase, reply], expected=1)
    assert env.journal("done").exists() and not env.journal("purge").exists()
    assert env.reference in env.invoke("list", "fleet", "-a") and not env.effects
    env.cfn.delete_stack.assert_called_once()


def test_older_uninstall_can_be_reviewed_and_purged_without_its_archived_plan(fleet):
    env = fleet
    archive(env)
    env.plan.rename(env.plan.with_suffix(".historical"))
    menu = env.invoke(*env.saved, replies=["cancel"])
    assert "Keep data and exit" in menu and "Remove local record only" not in menu
    env.invoke(*env.saved, "--local", expected=1)
    env.invoke(*env.saved, "--aws", expected=1)
    env.pins.assert_not_called()
    env.placeholder = env.failed_review
    out = env.invoke(*env.saved, *PURGE, "--dry-run", tty=False)
    assert env.placeholder["stack_id"] in out
    assert not env.journal("purge").exists() and not env.effects
    env.invoke(*env.saved, replies=["purge", env.erase])
    assert env.effects == ["review", BUCKET, TABLE]
    completed(env)


def test_menu_and_flags_cannot_offer_purge_for_local_alias_or_core(fleet):
    env = fleet
    active = env.invoke(*env.command, replies=["cancel"])
    assert "keep Fleet tables" in active and "permanently delete" in active
    alias = ("remove", "fleet", "--name", "other-fleet")
    assert "permanently delete" not in env.invoke(*alias, replies=["cancel"])
    for args in [
        (*env.command, "--local", "--delete-data"),
        (*env.command, "--delete-data"),
        (*alias, *PURGE),
        ("remove", "core", "--name", "other-core", *PURGE),
    ]:
        env.invoke(*args, expected=1)
    env.factory.assert_not_called()


@pytest.mark.parametrize("after", ["review", BUCKET, TABLE])
def test_lost_ack_after_effect_resumes_from_absence_without_replay(fleet, after):
    env = fleet
    archive(env)
    env.lost_ack = after
    env.placeholder = env.failed_review
    env.invoke(*env.saved, *PURGE, replies=[env.erase], expected=1)
    assert env.effects[-1] == after and not env.journal(f"purge-{after}.done").exists()
    assert env.reference in env.invoke("list", "fleet", "-a") and not env.journal("purged").exists()
    before = list(env.effects)
    env.invoke(*env.saved, *PURGE, "--dry-run", tty=False)
    assert env.effects == before and not env.journal(f"purge-{after}.done").exists()
    env.invoke(*env.saved, *PURGE, replies=[env.erase])
    assert env.effects == ["review", BUCKET, TABLE]
    completed(env)


@pytest.mark.parametrize("change", ["name", "marker", "replacement", "wrong-token"])
def test_resume_stops_on_changed_evidence_or_remaining_resource(fleet, change):
    env = fleet
    archive(env)
    env.lost_ack = BUCKET
    env.invoke(*env.saved, *PURGE, replies=[env.erase], expected=1)
    if change == "name":
        env.placeholder = env.failed_review
    elif change == "marker":
        env.journal(f"purge-{BUCKET}.started").write_bytes(guide.encode({"purge_sha256": "c" * 64}))
    elif change == "replacement":
        pins = env.pins.side_effect
        env.pins.side_effect = lambda *args: [dict(r, revision="different") for r in pins(*args)]
    else:
        env.cfn.describe_stack_events.return_value["StackEvents"][0]["ClientRequestToken"] = "other"
    env.invoke(*env.saved, *PURGE, expected=1)
    assert env.effects == [BUCKET] and not env.journal("purged").exists()


def test_changed_name_after_confirming_stops_before_any_data_deletion(fleet):
    env = fleet
    archive(env)
    env.inspect.side_effect = [None, env.failed_review]
    env.invoke(*env.saved, *PURGE, replies=[env.erase], expected=1)
    assert not env.effects and not env.journal(f"purge-{BUCKET}.started").exists()


def test_failed_inventory_cannot_even_pause_workers(fleet):
    env = fleet
    env.pins.side_effect = FleetManagerError("Storage unavailable")
    env.invoke(*env.command, *PURGE, expected=1)
    assert not env.effects and not env.workers.writes and not env.journal("review").exists()
    env.cfn.delete_stack.assert_not_called()


def test_pin_drift_between_stack_and_data_reviews_keeps_data(fleet):
    env = fleet
    pins = env.pins.side_effect

    def replaced(session, identity, rows):
        items = pins(session, identity, rows)
        if "deleted_at" in identity:
            items[0]["revision"] = "replacement"
        return items

    env.pins.side_effect = replaced
    env.invoke(*env.command, *PURGE, replies=[env.phrase], expected=1)
    assert env.reference in env.invoke("list", "all") and not env.effects
    assert not env.journal("purge").exists()


def test_failed_absence_verification_blocks_next_effect_and_final_receipt(fleet):
    env = fleet
    archive(env)
    env.absent.side_effect = FleetManagerError("Cannot verify absence")
    env.invoke(*env.saved, *PURGE, replies=[env.erase], expected=1)
    assert env.effects == [BUCKET]
    assert not env.journal(f"purge-{BUCKET}.done").exists()
    assert not env.journal("purged").exists()


def test_uncertain_stack_delete_must_reconcile_before_reviewing_data(fleet):
    env = fleet
    delete = env.cfn.delete_stack.side_effect

    def lost(**kwargs):
        delete(**kwargs)
        raise ClientError(
            {"Error": {"Code": "RequestTimeout", "Message": "private error"}}, "DeleteStack"
        )

    env.cfn.delete_stack.side_effect = lost
    env.invoke(*env.command, *PURGE, replies=[env.phrase], expected=1)
    assert env.journal("submit").exists() and not env.journal("done").exists()
    env.invoke(*env.command, *PURGE, expected=1)
    assert not env.effects and not env.journal("purge").exists()
    env.invoke(*env.command, "--aws")
    assert env.reference in env.invoke("list", "fleet", "-a")
    env.invoke(*env.saved, *PURGE, replies=[env.erase])
    completed(env)


def test_reappearing_bucket_with_prior_completion_cannot_be_erased_again(fleet):
    env = fleet
    archive(env)
    env.lost_ack = TABLE
    env.invoke(*env.saved, *PURGE, replies=[env.erase], expected=1)
    assert env.journal(f"purge-{BUCKET}.done").exists()
    env.present.add(BUCKET)
    env.invoke(*env.saved, *PURGE, expected=1)
    assert env.effects == [BUCKET, TABLE] and not env.journal("purged").exists()


def test_interrupted_empty_review_retry_requires_same_target_token_and_new_confirmation(
    fleet, monkeypatch
):
    env = fleet
    archive(env)
    env.placeholder = env.failed_review

    # Use the real empty-review delete path with a synthetic CloudFormation client.
    # The first request gets no acknowledgment and the same failed review is still there.
    def delete(*, StackName, ClientRequestToken):
        assert StackName == env.failed_review["stack_id"] and ClientRequestToken
        assert env.journal("purge-review.started").exists()
        if attempts.call_count == 1:
            raise ClientError(
                {"Error": {"Code": "RequestTimeout", "Message": "private error"}}, "DeleteStack"
            )
        env.effects.append("review")
        env.placeholder = None
        return {}

    def stacks(*, StackName):
        if StackName == env.stack_id:
            return {"Stacks": [env.stack]}
        assert StackName == env.stack["StackName"] and env.placeholder is None
        raise ClientError(
            {
                "Error": {
                    "Code": "ValidationError",
                    "Message": f"Stack with id {StackName} does not exist",
                }
            },
            "DescribeStacks",
        )

    attempts = Mock(side_effect=delete)
    with monkeypatch.context() as changes:
        changes.setattr(failed_fleet_review, "clear", original_clear)
        changes.setattr(env.cfn, "delete_stack", attempts)
        changes.setattr(env.cfn.describe_stacks, "side_effect", stacks)
        env.invoke(*env.saved, *PURGE, replies=[env.erase], expected=1)
        assert not env.journal("purge-review.done").exists()
        env.invoke(*env.saved, *PURGE, "--dry-run", tty=False)
        env.invoke(*env.saved, *PURGE, replies=[""], expected=1)
        env.placeholder = dict(env.failed_review, change_set_arn="changed")
        env.invoke(*env.saved, *PURGE, expected=1)
        assert not env.effects and attempts.call_count == 1
        env.placeholder = env.failed_review
        env.invoke(*env.saved, *PURGE, replies=[env.erase])
        first, second = attempts.call_args_list
        assert first == second and env.effects == ["review", BUCKET, TABLE]
    completed(env)


@pytest.mark.parametrize("failed_review", [False, True])
def test_last_item_drift_while_confirmation_is_open_blocks_even_the_first_effect(
    fleet, monkeypatch, failed_review
):
    from opencdr_deploy import guided_wizard as wizard

    env = fleet
    archive(env)
    if failed_review:
        env.placeholder = env.failed_review
    original_ask = wizard.ask
    original_pins = env.pins.side_effect
    replaced = False
    rechecked = []

    def confirm(*args, **kwargs):
        nonlocal replaced
        answer = original_ask(*args, **kwargs)
        assert answer == env.erase and not env.effects
        replaced = True
        return answer

    def inventory(*args):
        items = original_pins(*args)
        if replaced:
            rechecked.extend(item["logical_id"] for item in items)
            for item in items:
                if item["logical_id"] == TABLE:
                    item["revision"] = "replacement"
        return items

    monkeypatch.setattr(wizard, "ask", confirm)
    env.pins.side_effect = inventory
    env.invoke(*env.saved, *PURGE, replies=[env.erase], expected=1)
    assert set(rechecked) == {BUCKET, TABLE}
    assert env.present == {BUCKET, TABLE} and not env.effects
    assert not env.journal("purge-review.started").exists()
    assert not env.journal(f"purge-{BUCKET}.started").exists()
    assert not env.journal("purged").exists()

"""Exercise both orderings of the optional reporting step without contacting AWS."""

import json
from argparse import Namespace
from unittest.mock import Mock

import pytest
from test_fleet_reporting_stack import BOOTSTRAP, EXTERNAL, OBSERVER, TARGET, Fake, manifest

from opencdr_deploy import fleet_control_plane as link
from opencdr_deploy import fleet_installation as installation
from opencdr_deploy import fleet_reporting as reporting
from opencdr_deploy import fleet_reporting_setup as setup
from opencdr_deploy import fleet_reporting_stack as stack
from opencdr_deploy import guided_install as guide
from opencdr_deploy import guided_wizard as wizard
from opencdr_deploy.fleet_api import FleetManagerError

STACK_ID = (
    "arn:aws:cloudformation:us-east-1:111111111111:stack/opencdr-fleet-manager-test/"
    "00000000-0000-4000-8000-000000000003"
)
ENDPOINT = "https://abcdefghij.execute-api.us-east-1.amazonaws.com/test"
BUNDLE = {
    "version": 1,
    "roleArn": OBSERVER,
    "externalId": EXTERNAL,
    "endpoint": ENDPOINT,
    "accountId": TARGET["account_id"],
    "region": TARGET["region"],
    "stage": TARGET["stage"],
}
FLEET = {**TARGET, "stack_id": STACK_ID, "api_url": ENDPOINT, "source": "existing"}


def _plan(path, config):
    guide.private_write(path, {"schema": guide.PLAN_SCHEMA, "config": config})
    return Namespace(plan=path, output=None, plan_sha256=guide.artifacts.sha256(path.read_bytes()))


@pytest.fixture
def saved(tmp_path, monkeypatch, request):
    config = {"mode": "fleet", "fleet": dict(TARGET)}
    args = _plan(
        tmp_path / f"fleet-111111111111-us-east-1-test{getattr(request, 'param', '')}.plan.json",
        config,
    )
    path = guide.private_write(guide.companion(args.plan, "fleet", "connection.json"), BUNDLE)
    parent = Namespace(plan=tmp_path / "core-fixture.plan.json")
    child_config = {"mode": "organization", "fleet": dict(FLEET), "core": dict(TARGET)}
    child = _plan(guide.companion(parent.plan, "region", "us-east-1.json"), child_config)
    monkeypatch.setattr(guide, "read_review", Mock(return_value={"stack_id": STACK_ID}))
    aws = Fake(tmp_path / "journal")
    monkeypatch.setattr(guide, "own_session", Mock(return_value=aws))
    monkeypatch.setattr(
        guide, "read_plan", lambda file, pin: guide.read_json(file, pin, private=True)["config"]
    )
    monkeypatch.setattr(setup.time, "sleep", Mock())
    monkeypatch.setattr(wizard, "heading", Mock())
    monkeypatch.setattr(link, "verified_bundle", Mock(return_value=dict(BUNDLE)))
    monkeypatch.setattr(
        link,
        "_read",
        Mock(
            return_value={
                "bootstrap_role_arn": BOOTSTRAP,
                "workspace_sha256": link._workspace_digest(BOOTSTRAP, EXTERNAL),
            }
        ),
    )
    monkeypatch.setattr(wizard, "choose", Mock(return_value="enable"))
    monkeypatch.setattr(wizard, "print_wrapped", Mock())
    monkeypatch.setattr(reporting, "guided_manifest", Mock(return_value=manifest()))
    monkeypatch.setattr(stack, "existing_manifest", Mock(wraps=stack.existing_manifest))
    monkeypatch.setattr(stack, "run_reporting_stack", Mock(wraps=stack.run_reporting_stack))
    return Namespace(
        aws=aws, args=args, config=config, path=path, parent=parent, pairs=[(child, child_config)]
    )


def _workspace(saved):
    return saved.args, saved.config, saved.path


def _rollout(saved):
    return setup.after_rollout(saved.parent, saved.pairs)


def _handoff(saved):
    guide.private_write(
        installation.local_path(saved.args),
        installation._installation(saved.args, saved.config["fleet"], STACK_ID, ENDPOINT),
    )


@pytest.mark.parametrize("saved", ["", "-012345abcdef"], indirect=True)
def test_linked_workspace_and_new_core_rollout(saved):
    _handoff(saved)
    assert _rollout(saved) is None
    link.verified_bundle.assert_called_once_with(saved.args, saved.config)
    stack.existing_manifest.assert_called_once()
    reporting.guided_manifest.assert_called_once()
    assert saved.aws.writes == ["CREATE", "EXECUTE"]
    wizard.choose.assert_called_once()
    request = stack.run_reporting_stack.call_args
    target, template, external, journal = request.args
    assert target["account_id"] == TARGET["account_id"]
    assert external == EXTERNAL and request.kwargs["bootstrap_arn"] == BOOTSTRAP
    assert callable(request.kwargs["approve"])
    assert journal.parent == saved.args.plan.parent
    code = template["Resources"]["Collector"]["Properties"]["Code"]["ZipFile"]
    assert code.startswith(reporting.manifest_line(manifest()))
    assert EXTERNAL not in json.dumps(template)
    assert EXTERNAL not in str(wizard.print_wrapped.call_args_list)


def test_core_before_connect_no_workspace_yet(saved):
    assert _rollout(saved) is None
    link.verified_bundle.assert_not_called()
    reporting.guided_manifest.assert_not_called()
    stack.run_reporting_stack.assert_not_called()


def test_choose_later_skips_reporting(saved):
    _handoff(saved)
    wizard.choose.return_value = "later"
    assert _rollout(saved) is None
    assert saved.aws.writes == []
    assert wizard.choose.call_args.kwargs["default"] == "later"
    wizard.choose.return_value = "enable"
    assert setup.after_connect(*_workspace(saved)) is None
    assert saved.aws.writes == ["CREATE", "EXECUTE"]


@pytest.mark.parametrize(
    "problem", ["wrong_bundle", "changed_permissions", "unverified", "failed_core"]
)
def test_reporting_failure_preserves_installation_and_private_export(saved, problem):
    _handoff(saved)
    if problem == "wrong_bundle":
        link.verified_bundle.return_value = dict(BUNDLE, externalId="opencdr-v1-" + "c" * 64)
    elif problem == "changed_permissions":
        saved.path.chmod(0o644)
    elif problem == "unverified":
        link.verified_bundle.side_effect = FleetManagerError("No verified workspace.")
    else:
        reporting.guided_manifest.side_effect = FleetManagerError("StackSet not confirmed.")
    files = {
        path: path.read_bytes() for path in (saved.path, saved.args.plan, saved.pairs[0][0].plan)
    }
    assert _rollout(saved) is None
    stack.run_reporting_stack.assert_not_called()
    assert wizard.print_wrapped.called
    assert EXTERNAL not in str(wizard.print_wrapped.call_args_list)
    assert {path: path.read_bytes() for path in files} == files


def test_connect_after_rollout_rechecks_original_receipts_and_never_duplicates(saved):
    assert _rollout(saved) is None
    assert _rollout(saved) is None
    child, config = saved.pairs[0]
    directory = saved.args.plan.parent
    [pointer] = directory.glob("fleet-reports-*.json")
    assert guide.read_json(pointer, private=True) == {
        "plan": child.plan.name,
        "sha256": child.plan_sha256,
    }
    assert saved.aws.writes == []
    assert setup.after_connect(*_workspace(saved)) is None
    assert setup.after_connect(*_workspace(saved)) is None
    assert saved.aws.writes == ["CREATE", "EXECUTE"]
    assert reporting.guided_manifest.call_count == 2
    assert reporting.guided_manifest.call_args.args == (child, config, manifest())
    wizard.choose.assert_called_once()
    assert EXTERNAL not in str(wizard.print_wrapped.call_args_list)


def test_no_matching_rollout_skips_connect_work(saved):
    assert setup.after_connect(*_workspace(saved)) is None
    setup._remember(saved.args.plan.parent, STACK_ID + "other", saved.pairs[0][0])
    assert setup.after_connect(*_workspace(saved)) is None
    link.verified_bundle.assert_not_called()
    wizard.choose.assert_not_called()


@pytest.mark.parametrize("changed", ["plan", "pointer", "endpoint"])
def test_connect_will_not_use_tampered_rollout(saved, changed):
    if changed == "endpoint":
        link.verified_bundle.return_value = dict(BUNDLE, endpoint="https://wrong.example")
        saved.path.write_bytes(guide.encode(link.verified_bundle.return_value))
    assert _rollout(saved) is None
    [pointer] = saved.args.plan.parent.glob("fleet-reports-*.json")
    if changed == "plan":
        saved.pairs[0][0].plan.write_text("{}")
    elif changed == "pointer":
        pointer.write_text("{}")
    wizard.print_wrapped.reset_mock()
    assert setup.after_connect(*_workspace(saved)) is None
    assert wizard.print_wrapped.called
    wizard.choose.assert_not_called()
    stack.existing_manifest.assert_not_called()
    assert saved.aws.writes == []


def test_workspace_companion_discovery_validates_workspace_binding(saved):
    _handoff(saved)
    args = Namespace(
        **vars(saved.args),
        workspace_sha256=link._workspace_digest(BOOTSTRAP, EXTERNAL),
        workspace_stack_id=STACK_ID,
        workspace_parent_sha256="b" * 64,
    )
    plan = setup.journal_plan(args)
    attempt = guide.private_write(
        guide.companion(plan, "fleet", "control-plane-attempt.json"),
        {
            "workspace_sha256": args.workspace_sha256,
            "companion": {"parent_sha256": args.workspace_parent_sha256},
        },
    )
    export = guide.private_write(guide.companion(plan, "fleet", "connection.json"), BUNDLE)
    assert list(setup._workspaces(saved.args.plan.parent, FLEET)) == [
        _workspace(saved),
        (args, saved.config, export),
    ]
    data = guide.read_json(attempt, private=True)
    data["workspace_sha256"] = "e" * 64
    attempt.write_bytes(guide.encode(data))
    with pytest.raises(FleetManagerError):
        list(setup._workspaces(saved.args.plan.parent, FLEET))


def test_pause_in_reporting_preserves_connection(saved):
    _handoff(saved)
    wizard.choose.side_effect = KeyboardInterrupt
    assert _rollout(saved) is None
    assert saved.aws.writes == []
    assert "paused" in str(wizard.print_wrapped.call_args_list)
    assert guide.read_json(saved.path, private=True) == BUNDLE

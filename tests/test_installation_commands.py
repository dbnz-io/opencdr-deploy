"""Offline end-to-end list/remove commands, using the real local installation evidence."""

import json
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import test_guided_adoption as adoption
import test_uninstall_stackset as stackset
from botocore.exceptions import ClientError
from test_guided_install import ACCOUNT, REGION, standalone, target
from test_uninstall_workers import PREFIX, LocalLambda

from opencdr_deploy import cli, terminal_ui
from opencdr_deploy import guided_install as guide
from opencdr_deploy import installation_uninstall as uninstall
from opencdr_deploy.deployment_template import digest
from opencdr_deploy.wizard_draft import Draft

OTHER = "444444444444"
TABLE = "AWS::DynamoDB::Table"
WORKER = "AWS::Lambda::Function"


@pytest.fixture
def setup(tmp_path, monkeypatch, capsys, request):
    """One guided stack and two independent, saved aliases in a temporary registry."""
    part = getattr(request, "param", "core")
    config = (
        standalone(tmp_path)
        if part == "core"
        else guide.validate_config({"mode": "fleet", "fleet": target(ACCOUNT, "fleet")}, tmp_path)
    )
    marker = "DetectionFeedTable" if part == "core" else "RegistryTable"
    template = {
        "Resources": {
            marker: {"Type": TABLE, "DeletionPolicy": "Retain"},
            "WorkerA": {"Type": WORKER},
        }
    }
    monkeypatch.setattr(adoption, "TEMPLATE_PIN", digest(template))
    plan, pin, stack_id = adoption.installation(tmp_path, config, part)
    ref = f"{part}-{pin[:12]}-{ACCOUNT}"
    registry = tmp_path / "deployments.json"
    saved = {"region": REGION, "stage": "other", "aws_profile": "other-user"}
    guide.private_write(
        registry,
        {
            "version": 1,
            "deployments": {"other-core": {**saved, "expected_account_id": OTHER}},
            "fleet_managers": {"other-fleet": {**saved, "security_account_id": OTHER}},
        },
    )
    with Draft.open(registry, fleet=part == "fleet") as draft:
        draft.set_plan(plan, pin)

    stack = {
        "StackId": stack_id,
        "StackName": stack_id.split("/")[-2],
        "StackStatus": "CREATE_COMPLETE",
        "Parameters": [{"ParameterKey": "Stage", "ParameterValue": part}],
    }
    cfn, ddb, sts, workers = Mock(), Mock(), Mock(), LocalLambda()
    sts.get_caller_identity.return_value = {
        "Account": ACCOUNT,
        "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/test/session",
        "UserId": "TESTROLE:session",
    }
    cfn.describe_stacks.return_value = {"Stacks": [stack]}
    cfn.get_template.return_value = {"TemplateBody": json.dumps(template)}
    cfn.list_stack_resources.return_value = {
        "StackResourceSummaries": [
            {
                "LogicalResourceId": logical,
                "PhysicalResourceId": name,
                "ResourceType": kind,
                "ResourceStatus": "CREATE_COMPLETE",
            }
            for logical, name, kind in ((marker, "retained", TABLE), ("WorkerA", "first", WORKER))
        ]
    }
    cfn.describe_stack_events.return_value = {"StackEvents": []}
    ddb.describe_table.return_value = {
        "Table": {
            "TableName": "retained",
            "TableStatus": "ACTIVE",
            "TableArn": f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/retained",
        }
    }
    ddb.scan.return_value = {"Items": []}
    clients = {"cloudformation": cfn, "sts": sts, "dynamodb": ddb, "lambda": workers}
    session = Mock(region_name=REGION)
    session.client.side_effect = lambda name, **kwargs: clients[name]
    session_factory = Mock(return_value=session)
    monkeypatch.setattr(guide.boto3, "Session", session_factory)
    waits = []
    monkeypatch.setattr(uninstall, "time", SimpleNamespace(sleep=waits.append))
    monkeypatch.setattr(terminal_ui, "interactive", lambda: False)
    monkeypatch.setenv("NO_COLOR", "1")

    def journal(kind):
        return tmp_path / f".ocdr-remove-{digest(stack_id)}.{kind}.json"

    def delete(*, StackName, ClientRequestToken):
        # Verify real readback and local write ordering at the sole mutation boundary.
        assert StackName == stack_id
        assert workers.writes == [PREFIX + "first"]
        assert workers.concurrency[PREFIX + "first"] == 0
        assert sum(waits) >= 40
        review = guide.read_json(journal("review"), private=True)
        assert "hidden-value" not in json.dumps(review)
        assert guide.read_json(journal("submit"), private=True) == {"review_sha256": digest(review)}
        assert ClientRequestToken == review["token"]
        stack["StackStatus"] = "DELETE_COMPLETE"
        cfn.describe_stack_events.return_value = {
            "StackEvents": [
                {
                    "ResourceType": "AWS::CloudFormation::Stack",
                    "ResourceStatus": "DELETE_COMPLETE",
                    "PhysicalResourceId": stack_id,
                    "StackId": stack_id,
                    "ClientRequestToken": ClientRequestToken,
                }
            ]
        }
        return {}

    cfn.delete_stack.side_effect = delete

    def invoke(*arguments, replies=(), tty=True, expected=0):
        responses = iter(replies)

        def capture_input(prompt):
            # Include the prompt a real terminal shows, without echoing the reply.
            print(prompt, end="")
            return next(responses)

        answers = Mock(side_effect=capture_input)
        with monkeypatch.context() as patch:
            patch.setattr(sys.stdin, "isatty", lambda: tty)
            patch.setattr(sys.stdout, "isatty", lambda: tty)
            patch.setattr("builtins.input", answers)
            rc = cli.main(["--registry", str(registry), *arguments])
        out, err = capsys.readouterr()
        assert rc == expected, (out, err)
        assert answers.call_count == len(replies), (out, err)
        assert "hidden-value" not in out + err and "private error" not in out + err
        return " ".join((out + err).split())

    return SimpleNamespace(
        registry=registry,
        plan=plan,
        ref=ref,
        stack_id=stack_id,
        stack=stack,
        cfn=cfn,
        ddb=ddb,
        sts=sts,
        workers=workers,
        factory=session_factory,
        journal=journal,
        invoke=invoke,
        delete=delete,
        command=("remove", part, "--name", ref),
        phrase=f"uninstall {ACCOUNT} {REGION} {part} {part}",
        part=part,
    )


def test_list_and_local_menu_change_only_the_selected_alias(setup):
    env = setup
    original = env.registry.read_bytes()
    all_rows = env.invoke("list", tty=False)
    assert all(
        value in all_rows for value in (env.ref, ACCOUNT, REGION, "other-core", "other-fleet")
    )
    assert "other-core" not in env.invoke("list", "fleet", tty=False)
    assert "other-fleet" not in env.invoke("list", "core", tty=False)
    env.invoke("remove", "fleet", replies=["Cancel"])
    env.invoke("remove", "fleet", replies=["1", "local", "no"])
    env.invoke("remove", "fleet", "--local", "--name", "other-fleet", "--dry-run", tty=False)
    assert env.registry.read_bytes() == original
    env.invoke("remove", "fleet", replies=["1", "local", "yes"])
    remaining = env.invoke("list")
    assert env.ref in remaining and "other-core" in remaining and "other-fleet" not in remaining
    assert Draft.saved_plan(env.registry)
    env.factory.assert_not_called()


@pytest.mark.parametrize("kind", ["fleet", "core"])
def test_configured_alias_only_offers_local_removal_or_cancel(setup, kind):
    env = setup
    original = env.registry.read_bytes()
    command = ("remove", kind, "--name", f"other-{kind}")
    menu = env.invoke(*command, replies=["aws", "Cancel"])
    assert "Local removal only" in menu and "Remove local record only" in menu
    assert "Review an uninstall from AWS" not in menu and "Cancel" in menu
    for flags in [(), ("--dry-run",)]:
        error = env.invoke(*command, "--aws", *flags, expected=1)
        assert "select the original installation" in error
    assert env.registry.read_bytes() == original
    env.factory.assert_not_called()


@pytest.mark.parametrize("setup", ["core", "fleet"], indirect=True)
def test_guided_menu_checks_evidence_without_contacting_aws(setup):
    env = setup
    menu = env.invoke(*env.command, replies=["Cancel"])
    assert "Review an uninstall from AWS" in menu and "Remove local record only" in menu
    assert not env.journal("lock").exists()
    env.factory.assert_not_called()


@pytest.mark.parametrize("setup", ["fleet"], indirect=True)
def test_observed_fleet_requires_verified_adoption_to_offer_aws(setup):
    env = setup
    data = cli.load_registry(env.registry)
    alias = data["fleet_managers"]["other-fleet"]
    alias.update(security_account_id=ACCOUNT, stage="fleet", observed_stack_id=env.stack_id)
    cli.save_registry(env.registry, data)
    command = ("remove", "fleet", "--name", "other-fleet")
    assert "Review an uninstall from AWS" not in env.invoke(*command, replies=["Cancel"])

    alias["prebuilt"] = {
        "stack_id": env.stack_id,
        "plan_sha256": guide.artifacts.sha256(env.plan.read_bytes()),
        "template_sha256": adoption.TEMPLATE_PIN,
        "release_sha256": "a" * 64,
    }
    cli.save_registry(env.registry, data)
    assert "Review an uninstall from AWS" in env.invoke(*command, replies=["Cancel"])
    env.factory.assert_not_called()

    # A completed uninstall via the guided record also covers this alias.
    env.invoke(*env.command, "--aws", replies=[env.phrase])
    menu = env.invoke(*command, replies=["Cancel"])
    assert "completed removal receipt" in menu and "Review an uninstall from AWS" not in menu
    env.cfn.delete_stack.assert_called_once()


@pytest.mark.parametrize("setup", ["fleet"], indirect=True)
def test_fleet_review_accepts_cloudformation_unused_export_response(setup):
    env = setup
    env.stack["Outputs"] = [{"OutputKey": "ServiceEndpoint", "ExportName": "test-endpoint"}]
    env.cfn.list_imports.side_effect = ClientError(
        {
            "Error": {
                "Code": "ValidationError",
                "Message": "Export 'test-endpoint' is not imported by any stack.",
            }
        },
        "ListImports",
    )
    result = env.invoke(*env.command, "--dry-run", replies=["aws"])
    assert result.index("Checking AWS with read-only calls") < result.index("Review AWS uninstall")
    assert "Review only. No changes requested." in result
    env.cfn.list_imports.assert_called_once_with(ExportName="test-endpoint")
    assert "Possible first workspace stack" in result
    assert "leaves any separate workspace stacks, their IAM roles and connection secrets" in result
    assert "Metadata.OpenCDR.FleetStackId" in result
    assert "opencdr-fleet-workspace-" + digest({"fleet_stack_id": env.stack_id})[:24] in result
    env.cfn.delete_stack.assert_not_called()
    assert not env.workers.writes and not env.journal("review").exists()


@pytest.mark.parametrize("role, secret", [("delete", "retain"), ("retain", "delete")])
def test_native_fleet_review_warns_about_other_workspaces_without_local_records(
    role, secret, capsys, monkeypatch
):
    monkeypatch.setenv("NO_COLOR", "1")
    uninstall._summarize(
        {
            "identity": {"part": "fleet", "stack_id": "original-stack-id"},
            "member": None,
            "service_role": None,
            "workers": [],
            "resources": [
                {
                    "logical_id": "PlatformConnectionInvokeRole",
                    "physical_id": "observer-role",
                    "type": "AWS::IAM::Role",
                    "action": role,
                },
                {
                    "logical_id": "PlatformConnectionSecret",
                    "physical_id": "connection-secret",
                    "type": "AWS::SecretsManager::Secret",
                    "action": secret,
                },
            ],
        }
    )
    out = " ".join(capsys.readouterr().out.split())
    assert f"{role.capitalize()} · Fleet stack · Control Plane observer role" in out
    assert f"{secret.capitalize()} · Fleet stack · Control Plane connection secret" in out
    assert "leaves any separate workspace stacks, their IAM roles and connection secrets" in out
    assert "opencdr-fleet-workspace-" in out and "Metadata.OpenCDR.FleetStackId" in out
    assert "Possible first workspace stack" not in out and "access will be lost" not in out


def test_local_archive_keeps_private_evidence_and_other_records(setup):
    env = setup
    original = env.plan.read_bytes()
    env.invoke(*env.command, "--local", replies=["yes"])
    remaining = env.invoke("list")
    assert env.ref not in remaining and "other-core" in remaining and "other-fleet" in remaining
    assert env.plan.read_bytes() == original and Draft.saved_plan(env.registry) is None
    env.factory.assert_not_called()


def test_aws_preview_and_noninteractive_guard_do_not_mutate(setup):
    env = setup
    original = env.registry.read_bytes()
    env.invoke(*env.command, "--aws", tty=False, expected=1)
    env.factory.assert_not_called()
    preview = env.invoke(*env.command, "--aws", "--dry-run", tty=False)
    assert env.stack_id in preview and "retained" in preview
    assert "opencdr-fleet-workspace-" not in preview
    env.sts.get_caller_identity.assert_called()
    env.cfn.describe_stacks.assert_called_with(StackName=env.stack_id)
    env.cfn.delete_stack.assert_not_called()
    assert not env.workers.writes and not env.journal("review").exists()
    assert env.registry.read_bytes() == original


@pytest.mark.parametrize("setup", ["core", "fleet"], indirect=True)
def test_confirmed_aws_removal_requires_exact_event_and_retained_storage(setup):
    env = setup
    out = env.invoke(*env.command, "--aws", replies=["details", env.phrase])
    assert "WorkerA" in out and "retained" in out
    assert "To confirm, enter the full line below. " + env.phrase in out
    assert "details Inspect every resource Enter Cancel" in out
    env.cfn.delete_stack.assert_called_once()
    env.cfn.describe_stack_events.assert_called_with(StackName=env.stack_id)
    env.ddb.delete_table.assert_not_called()
    assert env.ddb.describe_table.call_count > env.ddb.scan.call_count
    done = guide.read_json(env.journal("done"), private=True)
    assert done["token"] == env.cfn.delete_stack.call_args.kwargs["ClientRequestToken"]
    assert done["stack_id"] == env.stack_id
    remaining = env.invoke("list")
    assert env.ref not in remaining and "other-core" in remaining and "other-fleet" in remaining
    assert Draft.saved_plan(env.registry, fleet=env.part == "fleet") is None
    assert env.plan.exists()


@pytest.mark.parametrize("fault", ["phrase", "empty", "account", "stack", "protection", "template"])
def test_unapproved_or_unverified_stack_cannot_pause_workers_or_disappear(setup, fault):
    env = setup
    replies = []
    if fault == "phrase":
        replies = [env.phrase.replace(ACCOUNT, OTHER)]
    elif fault == "empty":
        replies = [""]
    elif fault == "account":
        env.sts.get_caller_identity.return_value["Account"] = OTHER
    elif fault == "stack":
        env.stack["StackId"] = env.stack_id[:-1] + "8"
    elif fault == "protection":
        env.stack["EnableTerminationProtection"] = True
    elif fault == "template":
        env.cfn.get_template.return_value = {"TemplateBody": {"Resources": {}}}
    env.invoke(*env.command, "--aws", replies=replies, expected=1)
    assert not env.workers.writes and not env.journal("review").exists()
    env.cfn.delete_stack.assert_not_called()
    assert env.ref in env.invoke("list")


@pytest.mark.parametrize("setup", ["core", "fleet"], indirect=True)
@pytest.mark.parametrize("missing", ["event", "retained-table"])
def test_lost_ack_observes_only_original_token_and_keeps_entry_without_proof(setup, missing):
    import shlex

    env = setup
    check = [*env.command, "--aws", "--dry-run"]
    command = shlex.join(["ocdr", "--registry", str(env.registry), *check])

    def lost(**kwargs):
        env.delete(**kwargs)
        raise ClientError(
            {"Error": {"Code": "RequestTimeout", "Message": "private error"}}, "DeleteStack"
        )

    env.cfn.delete_stack.side_effect = lost
    out = env.invoke(*env.command, "--aws", replies=[env.phrase], expected=1)
    assert "AWS removal outcome unknown" in out and "Submission attempt recorded locally" in out
    assert "failed" not in out.lower() and command in out
    assert "Workers may be paused" in out and "No new deletion" in out
    assert env.journal("submit").exists() and env.ref in env.invoke("list")
    env.invoke(*env.command, "--local", expected=1)
    menu = env.invoke(*env.command, replies=["Cancel"])
    assert "Review the existing AWS removal" in menu and "Remove local record only" not in menu
    event = env.cfn.describe_stack_events.return_value["StackEvents"][0]
    original = event["ClientRequestToken"]
    assert f"Original operation · {original}" in out and f"Original stack · {env.stack_id}" in out
    if missing == "event":
        event["ClientRequestToken"] = "unrelated"
    else:
        env.ddb.describe_table.side_effect = ClientError(
            {"Error": {"Code": "ResourceNotFoundException"}}, "DescribeTable"
        )
    for args in (check, [*env.command, "--aws"]):
        out = env.invoke(*args, tty=args != check, expected=1)
        assert command in out and original in out and "failed" not in out.lower()
        if missing == "event":
            assert "AWS removal outcome unknown" in out
        else:
            assert "AWS confirmed stack deletion. Retained storage is unverified" in out
        assert not env.journal("done").exists() and env.ref in env.invoke("list")
    event["ClientRequestToken"] = original
    env.ddb.describe_table.side_effect = None
    before = {p: p.read_bytes() for p in env.registry.parent.iterdir() if p.is_file()}
    out = env.invoke(*check, tty=False)
    assert "Read-only check" in out and "AWS confirmed the original removal" in out
    assert before == {p: p.read_bytes() for p in env.registry.parent.iterdir() if p.is_file()}
    assert not env.journal("done").exists() and env.ref in env.invoke("list")
    env.invoke(*env.command, "--aws")
    assert env.ref not in env.invoke("list") and env.journal("done").exists()
    assert env.workers.writes == [PREFIX + "first"]
    env.cfn.delete_stack.assert_called_once()


@pytest.mark.parametrize("setup", ["core", "fleet"], indirect=True)
@pytest.mark.parametrize("error", [TimeoutError, KeyboardInterrupt])
def test_interrupt_after_claim_cannot_replay_even_if_the_stack_is_unchanged(setup, error):
    env = setup
    env.cfn.delete_stack.side_effect = error
    out = env.invoke(*env.command, "--aws", replies=[env.phrase], expected=1)
    token = guide.read_json(env.journal("review"), private=True)["token"]
    assert "AWS removal outcome unknown" in out and token in out
    assert env.stack["StackStatus"] == "CREATE_COMPLETE"
    assert env.journal("submit").exists() and not env.journal("done").exists()
    env.cfn.delete_stack.side_effect = AssertionError
    for dry_run in (True, False):
        extra = ["--dry-run"] if dry_run else []
        out = env.invoke(*env.command, "--aws", *extra, tty=not dry_run, expected=1)
        assert "AWS removal outcome unknown" in out and token in out
        assert ("leaves any separate workspace stacks" in out) == (env.part == "fleet")
    env.cfn.describe_stacks.side_effect = TimeoutError("private error")
    out = env.invoke(*env.command, "--aws", "--dry-run", tty=False, expected=1)
    assert "AWS removal outcome unknown" in out and token in out
    assert env.ref in env.invoke("list") and not env.journal("done").exists()
    env.cfn.delete_stack.assert_called_once()
    assert env.workers.writes == [PREFIX + "first"]


def test_orphaned_submission_marker_blocks_local_and_aws_removal(setup):
    env = setup
    guide.private_write(env.journal("submit"), {"review_sha256": "a" * 64})
    env.invoke(*env.command, "--local", expected=1)
    env.invoke(*env.command, "--aws", expected=1)
    assert env.ref in env.invoke("list")
    env.factory.assert_not_called()


def test_terminal_failure_requires_the_original_stack_and_request_token(setup):
    env = setup
    env.cfn.delete_stack.side_effect = TimeoutError
    env.invoke(*env.command, "--aws", replies=[env.phrase], expected=1)
    token = guide.read_json(env.journal("review"), private=True)["token"]
    env.stack["StackStatus"] = "DELETE_IN_PROGRESS"
    check = [*env.command, "--aws", "--dry-run"]
    assert "deletion in progress" in env.invoke(*check, tty=False, expected=1)
    env.stack["StackStatus"] = "DELETE_FAILED"
    event = {
        "StackId": env.stack_id,
        "PhysicalResourceId": env.stack_id,
        "ResourceType": "AWS::CloudFormation::Stack",
        "ResourceStatus": "DELETE_FAILED",
        "ClientRequestToken": "unrelated",
    }
    env.cfn.describe_stack_events.return_value = {"StackEvents": [event]}
    assert "outcome unknown" in env.invoke(*check, tty=False, expected=1)
    event["ClientRequestToken"] = token
    out = env.invoke(*check, tty=False, expected=1)
    assert "original removal failed" in out and token in out
    assert env.ref in env.invoke("list") and not env.journal("done").exists()
    env.cfn.delete_stack.assert_called_once()


def test_live_stack_change_after_confirmation_blocks_first_mutation(setup):
    env = setup
    env.cfn.describe_stacks.side_effect = [
        {"Stacks": [env.stack]},
        {"Stacks": [{**env.stack, "EnableTerminationProtection": True}]},
    ]
    env.invoke(*env.command, "--aws", replies=[env.phrase], expected=1)
    assert env.ref in env.invoke("list")
    assert not env.journal("review").exists() and not env.workers.writes
    env.cfn.delete_stack.assert_not_called()


def test_interrupted_worker_drain_requires_fresh_approval_and_reuses_review(setup, monkeypatch):
    env = setup
    with monkeypatch.context() as patch:
        patch.setattr(uninstall.time, "sleep", Mock(side_effect=KeyboardInterrupt))
        out = env.invoke(*env.command, "--aws", replies=[env.phrase], expected=1)
        assert "Stack deletion was not submitted" in out and "Workers may be paused" in out
        assert "Submission attempt recorded" not in out
    assert env.workers.writes == [PREFIX + "first"]
    review = guide.read_json(env.journal("review"), private=True)
    assert review["plan"]["workers"][0]["concurrency"] is None
    assert not env.journal("submit").exists()
    env.invoke(*env.command, "--local", expected=1)
    env.invoke(*env.command, "--aws", replies=[""], expected=1)
    env.cfn.delete_stack.assert_not_called()
    assert env.ref in env.invoke("list")
    env.invoke(*env.command, "--aws", replies=[env.phrase])
    env.cfn.delete_stack.assert_called_once_with(
        StackName=env.stack_id, ClientRequestToken=review["token"]
    )
    assert env.workers.writes == [PREFIX + "first"]
    assert env.ref not in env.invoke("list")


def test_ambiguous_ref_and_missing_aws_evidence_fail_before_any_session(setup):
    env = setup
    data = cli.load_registry(env.registry)
    data["deployments"][env.ref] = {**data["deployments"]["other-core"], "name": env.ref}
    cli.save_registry(env.registry, data)
    env.invoke(*env.command, "--local", expected=1)
    env.invoke(*env.command, "--aws", expected=1)
    env.invoke("remove", "core", "--name", "other-core", "--aws", expected=1)
    assert env.invoke("list", "core").count(env.ref) == 2
    env.factory.assert_not_called()


def test_registry_only_core_cannot_bypass_original_dependency_review(setup):
    env = setup
    data = cli.load_registry(env.registry)
    data["deployments"]["adopted-core"] = {
        "region": REGION,
        "stage": "core",
        "aws_profile": "operator",
        "expected_account_id": ACCOUNT,
        "prebuilt": {
            "stack_id": env.stack_id,
            "plan_sha256": guide.artifacts.sha256(env.plan.read_bytes()),
            "template_sha256": adoption.TEMPLATE_PIN,
            "release_sha256": "a" * 64,
        },
    }
    cli.save_registry(env.registry, data)
    command = ("remove", "core", "--name", "adopted-core")
    assert "Review an uninstall from AWS" not in env.invoke(*command, replies=["Cancel"])
    env.invoke(*command, "--aws", expected=1)
    assert "adopted-core" in env.invoke("list")
    env.factory.assert_not_called()


# Reuse the same entirely synthetic two-member deployment as the adapter tests.
stackset_setup = stackset.installed


@pytest.mark.parametrize("missing_ack", [False, True])
def test_cli_single_stackset_member_rechecks_fleet_and_claims_before_delete(
    setup, request, monkeypatch, missing_ack
):
    env = setup
    release = stackset.release
    monkeypatch.setattr(stackset, "release", lambda path: release(path, guarded=True))
    admin, (member, args, config, review) = request.getfixturevalue("stackset_setup")
    plan, pin = args.plan, args.plan_sha256
    review_path = guide.private_write(
        guide.companion(plan, "core", "review.json"),
        {
            **review,
            "schema": guide.REVIEW_SCHEMA,
            "target": guide.part_scope(config["core"]),
            "release_sha256": config["core"]["release_sha256"],
        },
    )
    guide.private_write(
        guide.companion(plan, "core", "apply-started.json"),
        {
            "kind": "stackset",
            "review_sha256": guide.artifacts.sha256(review_path.read_bytes()),
        },
    )
    account = member.account_id
    guide.private_write(
        guide.companion(plan, "member", f"{account}.profile.json"),
        {
            "account_id": account,
            "profile": member.profile,
            "plan_sha256": pin,
        },
    )
    receipt = guide.companion(plan, "core", "stackset-receipt.json")
    agent = {"account_id": account, "region": REGION, "stage": member.stage, "enabled": True}
    guide.private_write(
        guide.companion(plan, "member", f"{account}.registration.json"),
        {
            "schema": uninstall.guided_registration.SCHEMA,
            "plan_sha256": pin,
            "stackset_receipt_sha256": guide.artifacts.sha256(receipt.read_bytes()),
            "registration": agent,
            "stack_id": member.stack_id,
        },
    )
    api = Mock()
    api.agents.return_value = {
        "items": [{"agent": agent}, {"agent": {**agent, "account_id": stackset.SIBLING}}],
        "next_token": None,
    }
    monkeypatch.setattr(uninstall.guided_registration, "fleet_api", Mock(return_value=api))
    sessions = {"test-admin": admin.session, member.profile: env.factory.return_value}
    monkeypatch.setattr(
        guide.boto3, "Session", lambda profile_name, region_name: sessions[profile_name]
    )
    env.sts.get_caller_identity.return_value.update(
        Account=account, Arn=f"arn:aws:sts::{account}:assumed-role/member/session"
    )
    env.stack.update(
        StackId=member.stack_id,
        StackName=member.stack_id.split("/")[-2],
        Parameters=admin.current["Parameters"],
    )
    env.cfn.get_template.return_value = {"TemplateBody": admin.current["TemplateBody"]}
    resources = json.loads(admin.current["TemplateBody"])["Resources"]
    env.cfn.list_stack_resources.return_value = {
        "StackResourceSummaries": [
            {
                "LogicalResourceId": k,
                "PhysicalResourceId": "first" if v["Type"] == WORKER else k.lower(),
                "ResourceStatus": "CREATE_COMPLETE",
                "ResourceType": v["Type"],
            }
            for k, v in resources.items()
        ]
    }
    env.ddb.describe_table.side_effect = lambda TableName: {
        "Table": {
            "TableArn": f"arn:aws:dynamodb:{REGION}:{account}:table/{TableName}",
            "TableName": TableName,
            "TableStatus": "ACTIVE",
        }
    }
    arn = PREFIX.replace(ACCOUNT, account) + "first"
    env.workers.functions[arn] = {**env.workers.functions[PREFIX + "first"], "FunctionArn": arn}
    env.workers.concurrency[arn] = None
    ref = f"core-{pin[:12]}-{account}"
    sibling = f"core-{pin[:12]}-{stackset.SIBLING}"
    for name, eligible in ((ref, True), (sibling, False)):
        menu = env.invoke("remove", "core", "--name", name, replies=["Cancel"])
        assert ("Review an uninstall from AWS" in menu) is eligible
    api.agents.assert_not_called()
    env.sts.get_caller_identity.assert_not_called()
    command = ("remove", "core", "--name", ref, "--aws")
    denied = env.invoke(*command, expected=1)
    assert "Disable this Core registration" in denied
    admin.cfn.delete_stack_instances.assert_not_called()
    assert not env.workers.writes
    agent["enabled"] = False

    def delete(**options):
        assert options["StackSetName"] == stackset.SET_ID
        assert options["DeploymentTargets"] == stackset.TARGET
        assert options["Regions"] == [REGION] and options["RetainStacks"] is False
        assert env.workers.writes == [arn]
        base = f".ocdr-remove-{digest(member.stack_id)}."
        review = guide.read_json(plan.parent / (base + "review.json"), private=True)
        assert guide.read_json(plan.parent / (base + "submit.json"), private=True) == {
            "review_sha256": digest(review)
        }
        token = options["OperationId"]
        assert token == review["token"]
        admin.operations[token] = {
            "OperationId": token,
            "StackSetId": stackset.SET_ID,
            "Status": "SUCCEEDED",
            "Action": "DELETE",
            "DeploymentTargets": stackset.TARGET,
            "RetainStacks": False,
        }
        admin.results = [{"Account": account, "Region": REGION, "Status": "SUCCEEDED"}]
        admin.instances.clear()
        admin.cfn.describe_stack_instance.side_effect = stackset.cf_error("StackInstanceNotFound")
        env.stack["StackStatus"] = "DELETE_COMPLETE"
        if missing_ack:
            raise TimeoutError("private error")
        return {"OperationId": token}

    admin.cfn.delete_stack_instances.side_effect = delete
    phrase = f"uninstall {account} {REGION} {member.stage} core"
    out = env.invoke(*command, replies=[phrase], expected=1 if missing_ack else 0)
    if missing_ack:
        assert "AWS removal outcome unknown" in out and member.stack_id in out
        assert admin.cfn.delete_stack_instances.call_args.kwargs["OperationId"] in out
        assert "Read-only check" in env.invoke(*command, "--dry-run", tty=False)
        assert ref in env.invoke("list")
        env.invoke(*command)
    admin.cfn.delete_stack_instances.assert_called_once()
    admin.cfn.delete_stack_set.assert_not_called()
    env.cfn.delete_stack.assert_not_called()
    remaining = env.invoke("list")
    assert (
        ref not in remaining
        and env.ref in remaining
        and f"core-{pin[:12]}-{stackset.SIBLING}" in remaining
    )

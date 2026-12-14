"""Exercise the real member activation and transaction reads using isolated local fixtures."""

import json
from argparse import Namespace
from copy import deepcopy
from hashlib import sha256
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError
from test_detection_activation import head
from test_detection_activation import stackset_system as native_org
from test_detection_activation import system as native_system
from test_guided_install import ACCOUNT, REGION, organization, standalone

from opencdr_deploy import artifacts, stackset_deploy, storage_quarantine
from opencdr_deploy import detection_activation as activation
from opencdr_deploy import guided_consumer as consumer
from opencdr_deploy import guided_install as guide
from opencdr_deploy.fleet_api import FleetManagerError

system = native_system
stackset_system = native_org
NAME = f"core-{ACCOUNT}-{REGION}-dev"
SECURITY = "222222222222"
ROLE = "DetectionPollRoleArn"
URL = "https://core.execute-api.us-east-1.amazonaws.com/dev"


def _fleet():
    return {
        "source": "existing",
        "account_id": SECURITY,
        "region": "us-west-2",
        "profile": "security",
        "stage": "pilot",
        "principal_id": "AROAABCDEFGHIJKLMNOP",
        "stack_id": (
            f"arn:aws:cloudformation:us-west-2:{SECURITY}:stack/opencdr-fleet-manager-pilot/abc"
        ),
        "api_url": "https://fleet.execute-api.us-west-2.amazonaws.com/pilot",
        "role_ids": {
            k: "AROAABCDEFGHIJKLMNOP" + str(i) for i, k in enumerate(guide.FLEET_READ_ROLES)
        },
        "read_roles": {k: f"arn:aws:iam::{SECURITY}:role/{k}" for k in guide.FLEET_READ_ROLES},
    }


@pytest.fixture
def member(system, tmp_path, monkeypatch):
    fleet = _fleet()
    config = standalone(tmp_path)
    core = config["core"]
    core.update(
        stage="dev",
        release_directory=str(system.args.directory.resolve()),
        release_sha256=system.args.release_sha256,
    )
    config["fleet"] = fleet
    system.stack.update(
        StackStatus="CREATE_COMPLETE",
        Parameters=[
            {
                "ParameterKey": "ManagementPrincipalArns",
                "ParameterValue": ",".join(fleet["read_roles"].values()),
            }
        ],
        Outputs=[{"OutputKey": "CoreApiUrl", "OutputValue": URL}],
    )
    system.ddb.put_item(
        TableName="feed", Item=activation.encode({**head(system), "start_sequence": 0})
    )
    child = Namespace(plan=tmp_path / "child.json")
    manifest, template = artifacts.load_release(system.args.directory, core["release_sha256"])
    manifest["version"] = "1.0.0"
    child.plan_sha256 = guide.plan(config, child.plan)["plan_sha256"]
    guide.private_write(
        guide.companion(child.plan, "core", "review.json"),
        {
            "schema": guide.REVIEW_SCHEMA,
            "part": "core",
            "plan_sha256": child.plan_sha256,
            "target": guide.part_scope(core),
            "kind": "changeset",
            "stack_id": system.stack["StackId"],
            "template_sha256": activation.digest(system.template),
            "release_sha256": core["release_sha256"],
            "change_set_name": guide.review_name(child.plan_sha256, "core"),
            "fleet_core_read_roles": fleet["read_roles"],
        },
    )
    return _activate(system, child, config, URL, monkeypatch)


def _activate(system, child, config, url, monkeypatch):
    stage = config["core"]["stage"]
    name = f"core-{ACCOUNT}-{REGION}-{stage}"
    monkeypatch.setattr(guide, "own_session", lambda _: system.session)
    values = Namespace(
        **vars(child),
        **consumer.wizard.member_fields(child, config, ACCOUNT),
        backfill_id="history",
        reason="review",
        output=guide.companion(child.plan, "member", f"{ACCOUNT}.activation.json"),
    )
    digest = guide.activation_plan(values, config)["activation_sha256"]
    values.activation_review = values.output
    values.activation_sha256 = digest
    receipt = guide.activate(values, config)
    receipt_path = guide.companion(child.plan, "member", f"{ACCOUNT}.activation-receipt.json")
    guide.private_write(receipt_path, {**receipt, "activation_sha256": digest})
    status = {
        "product": "OpenCDR Core",
        "management_contract_version": "2.1.0",
        "deployment": {"account_id": ACCOUNT, "home_region": REGION, "stage": stage},
        "capabilities": {
            "iam_management": True,
            "detection_consumers": "1.0.0",
            "detection_feed": "1.2.0",
        },
    }

    def request(api, method, path):
        assert (api.base, api.access, method, path) == (url, "observer", "GET", "/status")
        return 200, status

    monkeypatch.setattr(consumer.CoreAPI, "request", request)
    agent = {
        "agent_id": name,
        "name": name,
        "account_id": ACCOUNT,
        "region": REGION,
        "stage": stage,
        "api_url": url,
        "auth_mode": "iam",
        "enabled": True,
        "allow_writes": False,
        "allow_triage": False,
    }
    return SimpleNamespace(
        child=child,
        config=config,
        agent=agent,
        fleet=deepcopy(config["fleet"]),
        status=status,
        receipt=receipt_path,
        digest=digest,
        system=system,
    )


def verify(member):
    return consumer.verify_fresh(member.child, member.config, ACCOUNT, member.agent, member.fleet)


def consumer_identity(member):
    identity = f"{SECURITY}:us-west-2:pilot:{NAME}"
    owner = f"aws:{SECURITY}:{member.fleet['role_ids'][ROLE]}"
    name = "fleet-" + sha256(identity.encode()).hexdigest()[:40]
    return owner, name


def test_exact_read_is_stable_and_uses_immutable_fleet_principal(member):
    ddb = member.system.ddb
    reads = []

    def observe_call(model, **kwargs):
        reads.append(model.name)

    ddb.meta.events.register("before-call.dynamodb", observe_call)
    proof = verify(member)
    owner, name = consumer_identity(member)
    assert json.loads(json.dumps(proof)) == {
        "activation_sha256": member.digest,
        "consumer_owner": owner,
        "consumer_id": name,
        "agent_id": NAME,
        "stack_id": member.system.stack["StackId"],
        "epoch": "e" * 32,
        "runtime_sha256": "a" * 64,
        "table_id": "physical-feed",
    }
    assert set(reads) == {"DescribeTable", "GetItem", "TransactGetItems"}
    ddb.put_item(
        TableName="feed", Item=activation.encode({**head(member.system), "last_sequence": 77})
    )
    assert verify(member) == proof


@pytest.mark.parametrize("state", [{}, {"pending": {"receipt_id": "secret"}}, {"retired": True}])
def test_any_existing_worker_consumer_blocks_first_poll(member, state):
    owner, name = consumer_identity(member)
    pk = "consumer#" + sha256(owner.encode()).hexdigest() + "#" + name
    member.system.ddb.put_item(
        TableName="feed",
        Item=activation.encode(
            {
                "pk": pk,
                "sequence": 0,
                "owner": owner,
                "consumer_id": name,
                **state,
            }
        ),
    )
    with pytest.raises(FleetManagerError, match="consumer already exists"):
        verify(member)


@pytest.mark.parametrize(
    "field",
    [
        "activation_revision",
        "epoch",
        "last_recovery_id",
        "deployment_pending",
        "table_id",
        "start_sequence",
        "runtime_sha256",
        "plan_digest",
    ],
)
def test_changed_feed_or_activation_blocks_polling(member, field):
    data = head(member.system)
    if field in {"runtime_sha256", "plan_digest"}:
        data["activation"][field] = "e" * 64
    else:
        data[field] = 2 if field in {"activation_revision", "start_sequence"} else "changed"
    member.system.ddb.put_item(TableName="feed", Item=activation.encode(data))
    with pytest.raises(FleetManagerError):
        verify(member)


@pytest.mark.parametrize(
    "issue",
    [
        "role-id",
        "agent",
        "endpoint",
        "receipt",
        "capability",
        "code",
        "stack",
        "lock",
        "audit",
        "denied",
        "malformed",
        "wrong-plan",
    ],
)
def test_errors_never_count_as_absence(member, monkeypatch, issue):
    system = member.system
    if issue == "role-id":
        member.fleet["role_ids"][ROLE] = "AROAREPLACEDROLE012345"
    elif issue == "agent":
        member.agent["allow_writes"] = True
    elif issue == "endpoint":
        member.agent["api_url"] = "https://other.execute-api.us-east-1.amazonaws.com/dev"
    elif issue == "receipt":
        member.receipt.write_text("{}")
    elif issue == "capability":
        member.status["capabilities"].pop("detection_consumers")
    elif issue == "code":
        system.config["RevisionId"] = "new-revision"
    elif issue == "stack":
        system.stack["StackStatus"] = "UPDATE_IN_PROGRESS"
    elif issue == "lock":
        monkeypatch.setattr(
            storage_quarantine, "require_unlocked", Mock(side_effect=FleetManagerError("locked"))
        )
    elif issue == "audit":
        system.ddb.delete_item(
            TableName="feed",
            Key=activation.encode(
                {
                    "pk": "activation#" + member.digest,
                    "sequence": 0,
                }
            ),
        )
    elif issue == "denied":
        monkeypatch.setattr(
            system.ddb,
            "transact_get_items",
            Mock(
                side_effect=ClientError(
                    {"Error": {"Code": "AccessDeniedException", "Message": "private details"}},
                    "TransactGetItems",
                )
            ),
        )
    elif issue == "malformed":
        monkeypatch.setattr(system.ddb, "transact_get_items", Mock(return_value={"Responses": []}))
    elif issue == "wrong-plan":
        member.child.plan_sha256 = "0" * 64
    with pytest.raises(FleetManagerError) as error:
        verify(member)
    assert "private details" not in str(error.value)
    if issue == "denied":
        assert "dynamodb:GetItem" in str(error.value) and "profile" in str(error.value)


def test_organization_rechecks_exact_receipt_membership_and_admin_lock(
    stackset_system, tmp_path, monkeypatch
):
    from io import BytesIO

    # Extend the native StackSet fixture's reviewed role list and re-materialize
    # its deployment so this follows the real Organization path end to end.
    env = stackset_system
    fleet = _fleet()
    scope = env.reviewed["scope"]
    scope["principal_arn"] = sorted(fleet["read_roles"].values())
    config = organization(tmp_path)
    config["fleet"] = fleet
    config["core"].update(
        profile=env.args.stackset_admin_profile,
        account_id=scope["account_id"],
        stage=scope["stage"],
        artifact_bucket=scope["artifact_bucket"],
        release_directory=str(env.args.directory.resolve()),
        release_sha256=env.args.release_sha256,
    )
    config["organization"].update(
        management_account_id=scope["management_account_id"],
        stack_set_name=scope["stack_set_name"],
        organizational_unit_ids=scope["organizational_unit_id"],
        target_account_ids=scope["target_account_id"],
    )
    monkeypatch.setattr(artifacts, "load_release", stackset_deploy.load_release)
    artifact, template, _, _ = stackset_deploy.source_template(
        env.args.directory, env.args.release_sha256, scope
    )
    env.reviewed["artifact"] = artifact
    params = stackset_deploy.parameters_from(template, artifact)
    op = env.reviewed["plan_id"]
    tags = stackset_deploy.owned_tags(artifact, scope, op, op)
    env.admin_cfn.describe_stack_set.return_value["StackSet"].update(
        TemplateBody=json.dumps(template),
        Parameters=params,
        Tags=[{"Key": k, "Value": v} for k, v in tags.items()],
    )
    url = f"https://core.execute-api.{REGION}.amazonaws.com/{scope['stage']}"
    env.stack.update(Parameters=params, Outputs=[{"OutputKey": "CoreApiUrl", "OutputValue": url}])
    env.cfn.get_template.return_value = {"TemplateBody": template}
    env.ddb.put_item(TableName="feed", Item=activation.encode({**head(env), "start_sequence": 0}))
    child = Namespace(plan=tmp_path / "organization.json")
    child.plan_sha256 = guide.plan(config, child.plan)["plan_sha256"]
    guide.private_write(guide.companion(child.plan, "core", "stackset.json"), env.reviewed)
    receipt = guide.companion(child.plan, "core", "stackset-receipt.json")
    guide.private_write(receipt, env.receipt)
    guide.private_write(
        guide.companion(child.plan, "member", f"{ACCOUNT}.profile.json"),
        {"account_id": ACCOUNT, "profile": env.args.profile, "plan_sha256": child.plan_sha256},
    )
    guide.private_write(
        guide.companion(child.plan, "core", "review.json"),
        {
            "schema": guide.REVIEW_SCHEMA,
            "part": "core",
            "kind": "stackset",
            "plan_sha256": child.plan_sha256,
            "target": guide.part_scope(config["core"]),
            "release_sha256": env.args.release_sha256,
            "fleet_core_read_roles": fleet["read_roles"],
            "native_plan_sha256": artifacts.sha256(guide.encode(env.reviewed)),
        },
    )
    reviewed = _activate(env, child, config, url, monkeypatch)
    assert verify(reviewed)["stack_id"] == env.args.stack
    stack = env.instance["StackId"]
    env.instance["StackId"] = stack.replace("22222222-2222", "99999999-9999")
    with pytest.raises(FleetManagerError):
        verify(reviewed)
    env.instance["StackId"] = stack
    lock = env.s3.get_object.side_effect
    env.s3.get_object.side_effect = lambda **_: {"Body": BytesIO(b'{"pending":"recovery"}')}
    with pytest.raises(FleetManagerError):
        verify(reviewed)
    env.s3.get_object.side_effect = lock
    receipt.write_bytes(receipt.read_bytes() + b" ")
    with pytest.raises(FleetManagerError, match="StackSet review"):
        verify(reviewed)

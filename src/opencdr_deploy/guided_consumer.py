"""Read-only first-collection proof for a newly activated Core member.

A delivery API read made with the operator profile would see *that operator's*
consumer namespace. Read the verified Fleet worker's key on the original
physical feed instead. Never register, reset, acknowledge or transfer a consumer.
"""

from argparse import Namespace
from hashlib import sha256

from botocore.exceptions import BotoCoreError, ClientError

from . import detection_activation as activation
from . import guided_fleet_reuse, storage_bindings
from . import guided_install as guide
from . import guided_wizard as wizard
from .core_api import CoreAPI
from .core_console_observer import read_upgrade_reference
from .fleet_api import FleetManagerError, agent_id


def _review(child, config, account, fleet):
    core = config["core"]
    record = guide.read_review(child, "core", config)
    guide.require(
        guided_fleet_reuse.normalize(fleet) == fleet
        and record.get("fleet_core_read_roles") == fleet["read_roles"]
        and (
            config["fleet"] == fleet
            if guide.is_reused_fleet(config)
            else guide.part_scope(config["fleet"]) == guide.part_scope(fleet)
            and guide.read_review(child, "fleet", config)["stack_id"] == fleet["stack_id"]
        ),
        "The Fleet deployment or the Core trust review changed.",
    )
    member = wizard.member_fields(child, config, account)
    guide.require(member is not None, "Restore the reviewed Core member profile.")
    org = config["mode"] == "organization"
    args = Namespace(
        **member,
        account_id=account,
        region=core["region"],
        stackset_admin_profile=core["profile"] if org else None,
    )
    path = guide.companion(child.plan, "member", f"{account}.activation.json")
    receipt_path = guide.companion(child.plan, "member", f"{account}.activation-receipt.json")
    review = guide.read_json(path, private=True)
    receipt = guide.read_json(receipt_path, private=True)
    digest = activation.digest(review)
    guide.require(
        review.get("schema") == activation.SCHEMA
        and review.get("action") == receipt.get("action") == "activate"
        and receipt.get("applied") is True
        and receipt.get("activation_sha256") == digest
        and type(receipt.get("revision")) is int
        and receipt["revision"] == 1
        and type(review.get("expected_revision")) is int
        and review["expected_revision"] == 0
        and review.get("account_id") == account
        and review.get("region") == core["region"]
        and review.get("release_directory") == core["release_directory"]
        and review.get("release_sha256") == core["release_sha256"]
        and "later_stackset" not in review
        and review["snapshot"]["deployment_pending"] is None,
        "Use the original first Core activation and receipt. Review upgrades separately.",
    )
    if org:
        native = guide.native_args(child, config, record)
        guide.require(
            review["stack"] == review["snapshot"]["stack_id"]
            and review.get("stackset")
            == {
                "deployment_plan": str(native.plan.absolute()),
                "deployment_plan_sha256": native.plan_sha256,
                "receipt": str(args.stackset_receipt.absolute()),
                "receipt_sha256": args.stackset_receipt_sha256,
            }
            and "core_console_observer" not in review,
            "The member activation belongs to a different StackSet review.",
        )
    else:
        observer = (
            {"path": core["platform_connection_file"], "sha256": core["platform_connection_sha256"]}
            if "platform_connection_file" in core
            else None
        )
        guide.require(
            review["stack"] == guide.stack_name(config, "core")
            and review["snapshot"]["stack_id"] == record["stack_id"]
            and review["snapshot"]["template_sha256"] == record["template_sha256"]
            and "stackset" not in review
            and review.get("core_console_observer") == observer,
            "The activation differs from the original standalone Core stack.",
        )
    return args, review, digest


def _live_member(args, core, review, agent, fleet):
    session = guide.own_session({**core, "account_id": args.account_id, "profile": args.profile})
    release, member = activation.activation_context(args, session, review, review.get("stackset"))
    # Repeat the native activation reads, including the correct member/admin
    # recovery lock, physical table identity, guarded runtime and retained scan.
    snapshot, _ = activation.observe(
        session,
        review["stack"],
        "activate",
        review["snapshot"]["backfill"]["id"],
        release,
        stackset=member,
        observer_connection=read_upgrade_reference(review.get("core_console_observer")),
    )
    guide.require(
        snapshot == review["snapshot"] and guide.matches(r"[a-f0-9]{32}", snapshot["epoch"]),
        "Core runtime, storage or backfill changed after activation.",
    )
    cfn = activation.activation_client(session, "cloudformation", member)
    stack_id = snapshot["stack_id"]
    stack = guide.described_stack(cfn, stack_id)
    template = activation.template_body(cfn, StackName=stack_id)
    roles = [
        r["ParameterValue"]
        for r in snapshot["parameters"]
        if r["ParameterKey"] == "ManagementPrincipalArns"
    ]
    guide.require(
        stack
        and stack.get("StackId") == stack_id
        and (
            stack.get("StackStatus") == "CREATE_COMPLETE"
            or stack.get("StackStatus") == "UPDATE_COMPLETE"
            and getattr(member, "recovered_at", None)
            and stack.get("LastUpdatedTime") is not None
            and stack["LastUpdatedTime"].isoformat() == member.recovered_at
        )
        and activation.digest(template) == snapshot["template_sha256"]
        and storage_bindings.current_binding(template) is None
        and len(roles) == 1
        and fleet["read_roles"]["DetectionPollRoleArn"] in roles[0].split(",")
        and guide.core_endpoint(stack, core) == agent["api_url"],
        "Verify the original Core deployment, endpoint and Fleet polling role.",
    )
    api = CoreAPI(
        {
            "url": agent["api_url"],
            "access": "observer",
            "deployment": {
                "account_id": args.account_id,
                "home_region": core["region"],
                "stage": core["stage"],
            },
        },
        session,
    )
    capabilities = api.verify().get("capabilities", {})
    guide.require(
        capabilities.get("detection_consumers") == "1.0.0"
        and capabilities.get("detection_feed") in {"1.0.0", "1.1.0", "1.2.0"},
        "Verify the Core detection feed and consumer receipt capability.",
    )
    return activation.activation_client(session, "dynamodb", member)


def _prove_absence(ddb, review, digest, fleet, name):
    snapshot = review["snapshot"]
    table = snapshot["tables"]["DetectionFeedTable"]
    # Keep these derivations in sync with Fleet consumer_delivery.consumer_id
    # and Core detection_consumers.principal / DetectionConsumers.__init__.
    identity = ":".join((fleet["account_id"], fleet["region"], fleet["stage"], name))
    consumer = "fleet-" + sha256(identity.encode()).hexdigest()[:40]
    owner = f"aws:{fleet['account_id']}:{fleet['role_ids']['DetectionPollRoleArn']}"
    pk = f"consumer#{sha256(owner.encode()).hexdigest()}#{consumer}"

    def get(key):
        return {
            "Get": {
                "TableName": table["name"],
                "Key": activation.encode({"pk": key, "sequence": 0}),
            }
        }

    # Keep the activation audit, current guard and absent consumer in one
    # consistent observation. No advancing feed position goes into the proof.
    rows = ddb.transact_get_items(
        TransactItems=[
            get("detections"),
            get("activation#" + digest),
            get(pk),
        ]
    )["Responses"]
    head, audit, previous = rows
    guide.require(
        previous == {},
        "A Core consumer already exists. Reconcile its owner and receipts first.",
    )
    live = activation.decode(head["Item"])
    active = live["activation"]
    guide.require(
        live["table_id"] == active["table_id"] == table["id"]
        and live["epoch"] == active["epoch"] == snapshot["epoch"]
        and active["runtime_sha256"] == snapshot["runtime_sha256"]
        and active["plan_digest"] == digest
        and head["Item"]["activation_revision"] == {"N": "1"}
        and head["Item"]["start_sequence"] == {"N": "0"}
        and "deployment_pending" not in live
        and "last_recovery_id" not in live
        and audit["Item"]["revision"] == {"N": "1"}
        and audit["Item"]["plan"] == activation.encode({"plan": review})["plan"],
        "Core activation or feed ownership changed. Review the existing deployment first.",
    )
    return {
        "agent_id": name,
        "stack_id": snapshot["stack_id"],
        "table_id": table["id"],
        "epoch": snapshot["epoch"],
        "runtime_sha256": snapshot["runtime_sha256"],
        "activation_sha256": digest,
        "consumer_id": consumer,
        "consumer_owner": owner,
    }


def verify_fresh(child, config, account, agent, fleet):
    """Check one reviewed, newly activated Core for the already verified Fleet binding."""
    try:
        core = config["core"]
        accounts = config.get("organization", {}).get("target_account_ids", [core["account_id"]])
        name = agent_id(f"core-{account}-{core['region']}-{core['stage']}")
        guide.require(
            guide.matches(guide.SHA, child.plan_sha256)
            and account in accounts
            and guide.read_plan(child.plan, child.plan_sha256) == config
            and agent["agent_id"] == agent["name"] == name
            and agent["account_id"] == account
            and agent["region"] == core["region"]
            and agent["stage"] == core["stage"]
            and agent["auth_mode"] == "iam"
            and agent["enabled"] is True
            and agent["allow_writes"] is False
            and agent["allow_triage"] is False,
            "Use the original reviewed Core registration.",
        )
        args, review, digest = _review(child, config, account, fleet)
        ddb = _live_member(args, core, review, agent, fleet)
        try:
            return _prove_absence(ddb, review, digest, fleet, name)
        except ClientError as error:
            code = error.response.get("Error", {}).get("Code")
            if code in guided_fleet_reuse.DENIAL_CODES:
                raise FleetManagerError(
                    f"Check dynamodb:GetItem permission for transactional reads of the "
                    f"Core feed with profile {args.profile} in account {account}."
                ) from None
            raise
    except FleetManagerError:
        raise
    except (
        ClientError,
        BotoCoreError,
        OSError,
        LookupError,
        TypeError,
        ValueError,
        AttributeError,
    ):
        raise FleetManagerError(
            "Could not verify the original Core activation or consumer. "
            "Check the saved receipts, AWS profile and read access to the Core feed table."
        ) from None

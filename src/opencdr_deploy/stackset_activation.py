"""Resolve an exact approved StackSet create operation to a guarded Core member."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from . import stackset_deploy as deploy
from .artifacts import sha256
from .deployment_template import digest
from .fleet_api import FleetManagerError

REVIEW_FIELDS = (
    "deployment_plan",
    "deployment_plan_sha256",
    "receipt",
    "receipt_sha256",
)
STACK_ID = r"StackSet-[A-Za-z0-9-]{1,119}/[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"


def require(condition, message):
    if not condition:
        raise FleetManagerError(message)


def read_receipt(path, pin):
    path = Path(path)
    require(
        deploy.matches(deploy.HASH, pin) and not path.is_symlink() and path.is_file(),
        "Use an exact approved StackSet observation receipt and file digest",
    )
    with path.open("rb") as stream:
        raw = stream.read(256_001)
    require(
        len(raw) <= 256_000 and sha256(raw) == pin,
        "StackSet observation receipt digest mismatch",
    )
    try:
        receipt = json.loads(raw, object_pairs_hook=deploy.unique_fields)
    except (ValueError, RecursionError):
        raise FleetManagerError("Invalid StackSet observation receipt") from None
    if isinstance(receipt, dict) and "recovery" in receipt:
        from . import stackset_recovery

        stackset_recovery.load_receipt(path, receipt)
        return receipt
    require(
        isinstance(receipt, dict)
        and set(receipt)
        == {
            "stack_set_arn",
            "operation_id",
            "state",
            "deployment_verified",
            "runtime_verified",
            "targets",
        }
        and receipt["state"] == "succeeded"
        and receipt["deployment_verified"] is True
        and receipt["runtime_verified"] is False,
        "Use the completed StackSet observation receipt, with every approved target verified",
    )
    return receipt


def caller_identity(session, account, region):
    identity = session.client("sts", config=deploy.CONFIG).get_caller_identity()
    arn = identity.get("Arn")
    parts = arn.split(":", 5) if isinstance(arn, str) else []
    require(
        identity.get("Account") == account
        and len(parts) == 6
        and parts[:2] == ["arn", deploy.partition(region)]
        and parts[2] in ("sts", "iam")
        and parts[3] == ""
        and parts[4] == account
        and parts[5],
        "Verified AWS identity does not match the reviewed account and partition",
    )
    return identity


def member_identity(session, account, region, profile, admin_profile, admin_identity):
    """One profile can do both jobs only in the administrator's own account."""
    same_account = account == admin_identity["Account"]
    require(
        same_account or profile != admin_profile,
        "Choose a member profile for the target AWS account",
    )
    member = caller_identity(session, account, region)
    if same_account:
        from .stackset_upgrade import principal

        # Both callers still need stable AWS identities, which may now be identical.
        principal(admin_identity)
        principal(member)
    return member


@dataclass(frozen=True)
class ReviewedStackSet:
    plan: dict
    receipt: dict
    admin_session: Any
    admin_identity: dict
    current: dict
    operation_ids: frozenset
    configured: dict | None = None

    @property
    def scope(self):
        return self.plan["scope"]

    def member_arn_for_status(self, account_id):
        return self.member_arn(account_id, self.scope["region"])

    def member_arn(self, account_id, region):
        """Read the exact member stack in the approved current deployment."""
        require(
            region == self.scope["region"] and account_id in self.plan["organizational_parents"],
            "Member account or Region is outside the exact reviewed StackSet deployment",
        )
        try:
            organization = self.admin_session.client("organizations", config=deploy.CONFIG)
            account = organization.describe_account(AccountId=account_id)["Account"]
            parents = deploy.pages(organization.list_parents, "Parents", ChildId=account_id)
            expected_ou = self.plan["organizational_parents"][account_id]
            require(
                account.get("Id") == account_id
                and account.get("State", account.get("Status")) == "ACTIVE"
                and len(parents) == 1
                and parents[0].get("Type") == "ORGANIZATIONAL_UNIT"
                and parents[0].get("Id") == expected_ou,
                "Member no longer belongs to the reviewed active account and organizational unit",
            )
            cfn = self.admin_session.client("cloudformation", config=deploy.CONFIG)
            response = cfn.describe_stack_instance(
                **deploy.client_request(self.scope, self.receipt["stack_set_arn"]),
                StackInstanceAccount=account_id,
                StackInstanceRegion=region,
            )
        except (BotoCoreError, ClientError, KeyError):
            raise FleetManagerError(
                "AWS could not verify the current reviewed StackSet member"
            ) from None
        instance = response.get("StackInstance", {})
        stack_id = instance.get("StackId")
        from .core_config_update import member_matches, member_proof

        proof = member_proof(self.configured, account_id)
        if proof:
            operation_matches = member_matches(proof, instance)
        elif "recovery" in self.receipt:
            from . import stackset_recovery

            operation_matches = stackset_recovery.member_matches(
                instance, self.receipt, self.current
            )
        else:
            operation_matches = (
                instance.get("LastOperationId") in self.operation_ids
                and instance.get("ParameterOverrides", []) == []
            )
        prefix = f"arn:{deploy.partition(region)}:cloudformation:{region}:{account_id}:stack/"
        require(
            isinstance(stack_id, str)
            and stack_id.startswith(prefix)
            and deploy.matches(STACK_ID, stack_id[len(prefix) :])
            and instance.get("Account") == account_id
            and instance.get("Region") == region
            and instance.get("StackSetId") == self.current["StackSetId"]
            and instance.get("OrganizationalUnitId") == expected_ou
            and instance.get("Status") == "CURRENT"
            and instance.get("StackInstanceStatus", {}).get("DetailedStatus") == "SUCCEEDED"
            and operation_matches,
            "StackSet member stack, rollout identity or reviewed scope changed",
        )
        return stack_id


def verify_deployment(
    *,
    deployment_plan,
    deployment_plan_sha256,
    receipt,
    receipt_sha256,
    admin_profile,
    admin_session=None,
):
    """Verify the immutable install or guarded update and its completed AWS receipt."""
    require(
        isinstance(admin_profile, str) and admin_profile.strip(),
        "Use an explicit StackSet read profile",
    )
    reviewed = deploy.read_plan(deployment_plan, deployment_plan_sha256)
    require(
        reviewed["operation"] == "create" or "member_barrier" in reviewed,
        "StackSet activation requires a greenfield rollout or a guarded upgrade",
    )
    observed = read_receipt(receipt, receipt_sha256)
    scope = reviewed["scope"]
    require(
        observed["operation_id"] == reviewed["plan_id"]
        and observed["targets"]
        == [
            {"account_id": account, "region": scope["region"], "state": "succeeded"}
            for account in scope["target_account_id"]
        ],
        "StackSet receipt does not match the exact reviewed deployment and targets",
    )
    try:
        admin = admin_session or boto3.Session(
            profile_name=admin_profile, region_name=scope["region"]
        )
        identity = caller_identity(admin, scope["account_id"], scope["region"])
        if "recovery" in observed:
            from . import stackset_recovery

            current = stackset_recovery.verify(
                receipt, observed, deployment_plan, deployment_plan_sha256, reviewed, admin
            )
            return ReviewedStackSet(reviewed, observed, admin, identity, current, frozenset())
        guarded_update = "member_barrier" in reviewed
        if guarded_update:
            from .stackset_upgrade import principal, verify_submission

            require(
                principal(identity) == reviewed["member_barrier"]["administrator"],
                "The AWS StackSet administrator changed after the upgrade review",
            )
            verify_submission(
                admin.client("s3", config=deploy.CONFIG), reviewed, deployment_plan_sha256
            )
        current_receipt = deploy.observe(
            SimpleNamespace(
                plan=deployment_plan,
                plan_sha256=deployment_plan_sha256,
                profile=admin_profile,
            ),
            admin,
        )
        require(
            observed == current_receipt,
            "AWS no longer confirms the exact approved StackSet deployment receipt",
        )
        cfn = admin.client("cloudformation", config=deploy.CONFIG)
        current = deploy.describe_set(cfn, scope)
        require(
            current is not None and current["StackSetARN"] == observed["stack_set_arn"],
            "StackSet identity no longer matches the approved rollout",
        )
        template, parameters, tags = deploy.current_definition(current)
        artifact = reviewed["artifact"]
        creation = tags.get("opencdr:created-by-plan")
        expected_tags = deploy.owned_tags(artifact, scope, creation, reviewed["plan_id"])
        actual_tags = {key: tags.get(key) for key in expected_tags} if guarded_update else tags
        require(
            deploy.matches(r"[0-9a-f]{32}", creation)
            and (guarded_update or creation == reviewed["plan_id"])
            and actual_tags == expected_tags
            and digest(template) == artifact["template_sha256"]
            and parameters == deploy.expected_parameters(template, artifact),
            "The current StackSet definition no longer matches the approved Core release",
        )
        operations = deploy.pages(
            cfn.list_stack_set_operations,
            "Summaries",
            **deploy.client_request(scope, observed["stack_set_arn"]),
            MaxResults=100,
        )
        from .core_config_update import history

        configured = {} if guarded_update else history(cfn, current, reviewed, operations)
        originals = [row for row in operations if row.get("OperationId") == reviewed["plan_id"]]
        require(
            len(originals) == 1
            and originals[0].get("Action") == reviewed["operation"].upper()
            and originals[0].get("Status") == "SUCCEEDED"
            and all(
                row.get("OperationId") == reviewed["plan_id"]
                or row.get("OperationId") in configured
                or (
                    (guarded_update or row.get("Action") == "DETECT_DRIFT")
                    and (not guarded_update or row.get("Status") in deploy.TERMINAL)
                    and deploy.matches(r"[A-Za-z0-9][A-Za-z0-9-]{0,127}", row.get("OperationId"))
                )
                for row in operations
            ),
            "StackSet activation needs the original rollout without later deployment changes",
        )
    except (BotoCoreError, ClientError, KeyError, ValueError):
        raise FleetManagerError("Could not verify the reviewed StackSet deployment") from None
    return ReviewedStackSet(
        reviewed,
        observed,
        admin,
        identity,
        current,
        frozenset(
            row["OperationId"]
            for row in operations
            if row["OperationId"] == reviewed["plan_id"] or row.get("Action") == "DETECT_DRIFT"
        ),
        configured=configured,
    )


@dataclass(frozen=True)
class MemberRuntime:
    stack_id: str
    account_id: str
    region: str
    session: Any
    actor: str
    template: dict
    artifact: dict

    allow_updated = False

    def client(self, service):
        return self.session.client(service, config=deploy.CONFIG)

    def verify_member_template(self, live, template, *, recovered_at=None, overrides=None):
        if recovered_at:
            valid_state = (
                live.get("StackStatus") == "UPDATE_COMPLETE"
                and isinstance(live.get("LastUpdatedTime"), datetime)
                and live["LastUpdatedTime"].isoformat() == recovered_at
            )
        else:
            valid_state = (
                live.get("StackStatus") == "CREATE_COMPLETE"
                or self.allow_updated
                and live.get("StackStatus") == "UPDATE_COMPLETE"
            ) and (
                self.allow_updated
                or live.get("LastUpdatedTime") in (None, live.get("CreationTime"))
            )
        values = live.get("Parameters", [])
        parameters = {entry["ParameterKey"]: entry["ParameterValue"] for entry in values}
        require(
            live.get("StackId") == self.stack_id
            and live.get("StackName") == self.stack_id.split("/")[1]
            and valid_state
            and not live.get("ParentId")
            and not live.get("RootId")
            and len(parameters) == len(values)
            and parameters
            == deploy.expected_parameters(self.template, self.artifact) | (overrides or {})
            and digest(template) == self.artifact["template_sha256"],
            "Member stack template or parameters differ from the fresh reviewed Core rollout",
        )
        default_bus_arn = (
            f"arn:{deploy.partition(self.region)}:events:{self.region}:"
            f"{self.account_id}:event-bus/default"
        )
        require(
            all(
                resource.get("Properties", {}).get("EventBusName", "default")
                in ("default", default_bus_arn)
                for resource in template["Resources"].values()
                if resource["Type"] == "AWS::Events::Rule"
            ),
            "StackSet EventBridge rules must use the member default bus",
        )

    def recheck_member(self):
        require(
            caller_identity(self.session, self.account_id, self.region)["Arn"] == self.actor,
            "AWS member operator changed before applying the reviewed activation",
        )
        from .detection_activation import template_body

        cfn = self.client("cloudformation")
        stacks = cfn.describe_stacks(StackName=self.stack_id).get("Stacks", [])
        require(len(stacks) == 1, "The exact member stack is unavailable")
        self.verify_member_template(stacks[0], template_body(cfn, StackName=self.stack_id))
        self.verify_unlocked()


def verify_member_recovery(admin_session, scope, stack_id):
    """Re-use the immutable administration-bucket ownership pin for recovery state."""
    s3 = admin_session.client("s3", config=deploy.CONFIG)
    try:
        bucket_region = (
            s3.get_bucket_location(**deploy.bucket_request(scope)).get("LocationConstraint")
            or "us-east-1"
        )
        require(bucket_region == scope["region"], "Reviewed artifact bucket Region changed")
        deploy.require_unlocked(s3, scope, stack_id)
    except (ClientError, BotoCoreError, ValueError):
        raise FleetManagerError(
            "Could not verify the reviewed StackSet member recovery lock"
        ) from None


@dataclass(frozen=True)
class MemberActivation(MemberRuntime):
    refs: dict
    deployment: ReviewedStackSet
    admin_profile: str

    @property
    def allow_updated(self):
        return "member_barrier" in self.deployment.plan

    @property
    def recovered_at(self):
        proof = self.deployment.receipt.get("recovery", {})
        return proof.get("last_updated", {}).get(self.account_id)

    @property
    def pending_deployment(self):
        return "stackset-upgrade#" + self.deployment.plan["plan_id"] if self.allow_updated else None

    def verify_member_template(self, live, template):
        require(
            not self.allow_updated or live.get("StackStatus") == "UPDATE_COMPLETE",
            "The guarded member upgrade has not completed",
        )
        from .core_config_update import member_proof

        proof = member_proof(self.deployment.configured, self.account_id)
        if proof:
            require(
                self.deployment.member_arn(self.account_id, self.region) == self.stack_id,
                "This configured StackSet member has changed.",
            )
        super().verify_member_template(
            live,
            template,
            recovered_at=proof["updated_at"] if proof else self.recovered_at,
            overrides=proof["claim"]["overrides"] if proof else None,
        )
        if self.recovered_at:
            from . import stackset_recovery

            _, review = stackset_recovery.load_receipt(
                self.refs["receipt"], self.deployment.receipt
            )
            stackset_recovery.verify_storage(
                self.session,
                self.stack_id,
                template,
                review,
                self.account_id,
                self.deployment.scope,
            )

    def verify_activation_barrier(self, snapshot, head):
        if not self.allow_updated:
            return
        from .stackset_upgrade import read_claim

        expected = self.deployment.plan["member_barrier"]["members"][self.account_id]
        require(
            expected["stack_id"] == self.stack_id
            and expected["feed"] == snapshot["tables"]["DetectionFeedTable"]["id"]
            and expected["source"] == snapshot["tables"]["SignalsTableV2"]["id"]
            and expected["epoch"] == snapshot["epoch"],
            "Updated member storage differs from the reviewed physical activation generation",
        )
        pause = read_claim(
            self, snapshot, self.deployment.plan, self.refs["deployment_plan_sha256"], expected
        )
        require(pause.observed_at is not None, "The exact member has no verified drain observation")
        pending = snapshot["deployment_pending"]
        revision = int(head.get("activation_revision", 0))
        active = head.get("activation", {})
        require(
            (
                pending == self.pending_deployment
                and revision == expected["revision"] + 1
                and "activation" not in head
            )
            or (
                pending is None
                and revision == expected["revision"] + 2
                and isinstance(active, dict)
                and active.get("runtime_sha256") == snapshot["runtime_sha256"]
                and active.get("epoch") == snapshot["epoch"]
                and active.get("table_id") == expected["feed"]
            ),
            "The original guarded upgrade claim no longer owns this activation generation",
        )

    def verify_unlocked(self):
        verify_member_recovery(self.deployment.admin_session, self.deployment.scope, self.stack_id)

    def recheck(self):
        """Re-read the original rollout and recovery boundary before DynamoDB mutation."""
        deployment = verify_deployment(
            **self.refs,
            admin_profile=self.admin_profile,
            admin_session=self.deployment.admin_session,
        )
        require(
            deployment.member_arn(self.account_id, self.region) == self.stack_id,
            "Member stack changed before applying the reviewed activation",
        )
        self.recheck_member()


def verify_activation(
    *,
    refs,
    directory,
    release_sha256,
    stack_id,
    account_id,
    region,
    profile,
    admin_profile,
    member_session,
):
    """Bind reviewed rollout evidence to the verified Core member operator."""
    require(
        isinstance(refs, dict)
        and set(refs) == set(REVIEW_FIELDS)
        and all(isinstance(refs[name], str) and refs[name] for name in REVIEW_FIELDS)
        and profile
        and admin_profile,
        "Use exact review files and explicit member and administrator profiles",
    )
    require(
        directory and deploy.matches(deploy.HASH, release_sha256),
        "StackSet activation requires the pinned Core release",
    )
    deployment = verify_deployment(**refs, admin_profile=admin_profile)
    try:
        member = member_identity(
            member_session, account_id, region, profile, admin_profile, deployment.admin_identity
        )
        if "member_barrier" in deployment.plan:
            from .stackset_upgrade import principal

            saved = deployment.plan["member_barrier"]["members"].get(account_id)
            require(
                saved is not None
                and saved["stack_id"] == stack_id
                and saved["principal"] == principal(member),
                "The member principal or physical Core differs from the upgrade review",
            )
        require(
            deployment.member_arn(account_id, region) == stack_id,
            "Use the exact generated member stack ARN from the reviewed StackSet",
        )
        require(
            release_sha256 == deployment.plan["artifact"]["manifest_sha256"],
            "Materialized template or runtime differs from the reviewed StackSet release",
        )
        artifact, template, _, _ = deploy.reviewed_source(directory, deployment.plan)
    except (BotoCoreError, ClientError, KeyError, ValueError):
        raise FleetManagerError("Could not verify the reviewed target Core member") from None
    return MemberActivation(
        refs=refs,
        deployment=deployment,
        stack_id=stack_id,
        account_id=account_id,
        region=region,
        session=member_session,
        admin_profile=admin_profile,
        actor=member["Arn"],
        template=template,
        artifact=artifact,
    )

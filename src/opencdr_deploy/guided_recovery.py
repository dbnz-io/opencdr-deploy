"""Interactive recovery of a failed, single-Region Core StackSet CREATE.

The old plan and failed call are immutable. A separate approval covers only the
original failed accounts, exact package, storage identities and reattachment.
"""

import sys
from argparse import Namespace
from base64 import b64encode
from datetime import UTC, datetime, timedelta

from botocore.exceptions import BotoCoreError, ClientError

from . import core_recovery_import as restore
from . import guided_install as guide
from . import guided_runtime_access as access
from . import guided_wizard as wizard
from . import recovery_reader, recovery_storage, stackset_read, stackset_rejoin
from . import stackset_deploy as deploy
from . import stackset_recovery as recovery
from .detection_activation import template_body
from .fleet_api import FleetManagerError
from .stackset_activation import MemberRuntime, caller_identity, require
from .stackset_recovery import CHANGED, path
from .stackset_upgrade import principal


def observe_for_removal(native, *, dry_run):
    """Offer one new sign-in only for the opening read, before any removal steps."""
    try:
        return deploy.observe(native)
    except stackset_read.StackSetReadError as error:
        if dry_run or not error.login or not sys.stdin.isatty() or not sys.stdout.isatty():
            raise
        if not wizard._login_sso(*error.login, "the original StackSet operation"):
            raise
    # Recreate the client and verify its identity against the original pinned plan.
    return deploy.observe(native)


def eligible(child, plan, current):
    return (
        current.get("state") == "failed"
        and current.get("stack_set_arn")
        and current.get("operation_id")
        and any(r.get("failure") == "s3-get-object-denied" for r in current["targets"])
        and guide.companion(child.plan, "core", "apply-started.json").is_file()
        and plan.get("topology") == "regional"
        and len(plan["cohorts"]) == 1
        and not plan["forwarding"]
        and not plan["excluded"]
        and plan["requested_regions"] == [plan["cohorts"][0]["region"]]
    )


def _artifacts(session, plan, sizes):
    scope, art = plan["scope"], plan["artifact"]
    s3 = session.client("s3", config=deploy.CONFIG)
    result = {}
    for name, size in sizes.items():
        head = s3.head_object(
            **deploy.bucket_request(scope), Key=art[name + "_key"], ChecksumMode="ENABLED"
        )
        version = head.get("VersionId")
        checksum = b64encode(bytes.fromhex(art[name + "_sha256"])).decode()
        require(
            isinstance(version, str)
            and version not in ("", "null")
            and head.get("ChecksumSHA256") == checksum
            and head.get("ContentLength") == size
            and head.get("ServerSideEncryption") == "AES256",
            "Check the original immutable Core ZIP and template in the deployment bucket.",
        )
        result[name] = version
    return result


def _report(account, rows):
    tables = sum(row["type"] == "AWS::DynamoDB::Table" for row in rows)
    wizard.print_wrapped(
        f"{account} · {tables} tables · {len(rows) - tables} buckets recorded at rollback"
    )
    for reason, names in (
        ("Missing", [r["name"] for r in rows if not r["exists"]]),
        (
            "Ownership unverified",
            [r["name"] for r in rows if r["exists"] and r["tags"] not in ("match", "history")],
        ),
    ):
        if names:
            wizard.print_wrapped(
                f"{reason} ({len(names)}) · " + ", ".join(names), indent="    ", color="33"
            )

    if rows and all(r["tags"] == "history" for r in rows):
        wizard.print_wrapped(
            "Verified original storage · OpenCDR plan tags, CloudFormation and CloudTrail match.",
            indent="    ",
            color="32",
        )


def _owned(session, account, scope, template, stack, origin, *, rollback=False):
    return recovery_storage.inventory(
        session,
        account=account,
        region=scope["region"],
        stack_id=stack,
        template=template,
        stage=scope["stage"],
        origin=origin,
        rollback=rollback,
    )


def _display(review, plan):
    scope = plan["scope"]
    wizard.heading("Recover the failed Core accounts")
    wizard.print_wrapped(
        f"{scope['region']} · Keep stage {scope['stage']} · Core {plan['artifact']['version']}"
    )
    wizard.print_wrapped("Recovery approval expires · " + review["expires"])
    wizard.print_wrapped("Recover only · " + ", ".join(review["failed"]), color="36")
    kept = sorted(set(review["original_stacks"]) - set(review["failed"]))
    if kept:
        wizard.print_wrapped("Keep unchanged · " + ", ".join(kept), color="32")
    wizard.print_wrapped(
        "1. Check access to " + scope["artifact_bucket"] + "/" + plan["artifact"]["runtime_key"]
    )
    if (review["zip_access"] or {}).get("statement"):
        wizard.print_wrapped("Grant s3:GetObject on this ZIP to these StackSets execution roles")
        condition = review["zip_access"]["statement"]["Condition"]
        for arn in condition["ArnEquals"]["aws:PrincipalArn"]:
            wizard.print_wrapped(arn, indent="    ")
    if review["temporary_reader"]:
        wizard.print_wrapped(
            "Grant read access to this ZIP and its exact template for the recovery roles "
            "below until " + review["expires"] + ". The expired rule stays in the bucket policy."
        )
        for role in sorted(review["readers"].values()):
            wizard.print_wrapped(role, indent="    ")
    wizard.print_wrapped(
        "2. Import the verified retained tables and buckets into replacement stacks. "
        "Keep their contents and reconnect ingestion to the replacement queue. "
        "Restore the reviewed Core runtime, bucket policies and IAM resources in those accounts "
        "only. This can start event processing."
    )
    wizard.print_wrapped(
        "3. Detach only the failed StackSet entries with RetainStacks enabled. "
        "Attach the restored stacks and check every account before continuing detection setup."
    )
    wizard.print_wrapped(
        "AWS usage can incur charges. Recovery can pause after a partial change. "
        "Keep this plan and resume it to check the same operations.",
        color="33",
    )


class Recovery:
    def __init__(self, child, config, members, current, *, archive_reset=False):
        self.child, self.config, self.members = child, config, members
        self.base = child.plan
        self.arn = current["stack_set_arn"]
        self.archive_reset = archive_reset
        self.failed = sorted(members) if archive_reset else recovery.failed_members(current)
        self.claim = guide.read_json(
            guide.companion(self.base, "core", "apply-started.json"), private=True
        )
        require(
            self.claim.get("kind") == "stackset"
            and guide.matches(guide.SHA, self.claim.get("review_sha256")),
            CHANGED,
        )
        self.record = guide.read_review(child, "core", config, self.claim["review_sha256"])
        self.native = guide.native_args(child, config, self.record)
        self.plan = plan = deploy.read_plan(self.native.plan, self.native.plan_sha256)
        self.scope = scope = plan["scope"]
        self.region = scope["region"]
        require(
            scope["stage"] == "prod"
            and plan["artifact"]["manifest_sha256"]
            == (recovery.ARCHIVE_RELEASE if archive_reset else restore.RELEASE),
            "Guided recovery supports only the reviewed Core 1.3.1 prod release. "
            "Keep the plan and review this version with the StackSet administrator.",
        )
        require(
            config["mode"] == "organization"
            and config["organization"]["enrollment_mode"] == "review-first"
            and current["operation_id"] == plan["plan_id"]
            and sorted(members) == scope["target_account_id"]
            and ((scope["artifact_bucket_owner"] in self.failed) == archive_reset)
            and child.approved_member_profiles == members,
            "Recovery needs the original reviewed profiles and a stable administrator account.",
        )
        artifact, self.template, zip_bytes, template_bytes = deploy.reviewed_source(
            self.native.directory, plan
        )
        require(
            artifact == plan["artifact"]
            and all(
                str(p.get("NoEcho", False)).lower() == "false"
                for p in self.template["Parameters"].values()
            ),
            CHANGED,
        )
        self.sizes = {"runtime": len(zip_bytes), "template": len(template_bytes)}
        with stackset_read.checking(self.native.profile, scope, "sts:GetCallerIdentity"):
            self.admin = deploy.client_session(self.native.profile, scope, None)
        self.cfn = self.admin.client("cloudformation", config=deploy.CONFIG)
        self.sessions = {}
        for account, profile in members.items():
            member = scope | {"account_id": account}
            with stackset_read.checking(profile, member, "sts:GetCallerIdentity"):
                self.sessions[account] = deploy.client_session(profile, member, None)
        self.identities = self._principals()

    def _principals(self):
        identities = {}
        for account, session in self.sessions.items():
            member = self.scope | {"account_id": account}
            with stackset_read.checking(self.members[account], member, "sts:GetCallerIdentity"):
                identities[account] = principal(caller_identity(session, account, self.region))
        with stackset_read.checking(self.native.profile, self.scope, "sts:GetCallerIdentity"):
            identities["administrator"] = principal(
                caller_identity(self.admin, self.scope["account_id"], self.region)
            )
        return identities

    def _live(self):
        require(
            guide.read_plan(self.base, self.child.plan_sha256) == self.config
            and guide.read_json(
                guide.companion(self.base, "core", "apply-started.json"), private=True
            )
            == self.claim
            and guide.read_review(self.child, "core", self.config, self.claim["review_sha256"])
            == self.record
            and deploy.read_plan(self.native.plan, self.native.plan_sha256) == self.plan
            and self._principals() == self.identities,
            CHANGED,
        )
        for a, p in self.members.items():
            require(
                guide.read_json(
                    guide.companion(self.base, "member", a + ".profile.json"), private=True
                )
                == {"profile": p, "account_id": a, "plan_sha256": self.child.plan_sha256},
                CHANGED,
            )
        fleet = self.config.get("fleet")
        if fleet:
            with stackset_read.checking(fleet["profile"], fleet, "Fleet Manager verification"):
                roles = guide.fleet_verified(self.child, self.config)
        else:
            roles = guide.fleet_verified(self.child, self.config)
        require(
            roles == self.record["fleet_core_read_roles"],
            "The original Fleet Manager binding changed.",
        )
        options = {"archive_reset": True} if getattr(self, "archive_reset", False) else {}
        current, _, failed = recovery.original(
            self.native, self.plan, self.admin, self.arn, **options
        )
        require(failed == self.failed, CHANGED)
        return current

    def _healthy(self, stacks):
        for account, stack_id in stacks.items():
            if account in self.failed:
                continue
            session = self.sessions[account]
            cfn = session.client("cloudformation", config=deploy.CONFIG)
            stack = guide.described_stack(cfn, stack_id)
            require(stack, f"Verify the existing successful Core in {account}.")
            MemberRuntime(
                stack_id, account, self.region, session, "", self.template, self.plan["artifact"]
            ).verify_member_template(stack, template_body(cfn, StackName=stack_id))

    def _roles(self, role_name):
        result = {}
        for account in self.failed:
            session = self.sessions[account]
            info = session.client("iam", config=deploy.CONFIG).get_role(RoleName=role_name)["Role"]
            expected = f"arn:{deploy.partition(self.region)}:iam::{account}:role/{role_name}"
            require(
                info["Arn"] == expected
                and info["RoleName"] == role_name
                and deploy.matches(r"[a-zA-Z0-9]{16,128}", info.get("RoleId")),
                f"Verify the StackSets execution role for {account}.",
            )
            result[account] = info["RoleId"]
        return result

    def _review(self, *, reset=False):
        current = self._live()
        stacks = recovery.baseline(self.cfn, self.plan, current, self.failed)
        role_name = current["ExecutionRoleName"]
        roles = self._roles(role_name)
        storage = {}
        rollback = []
        for account in self.failed:
            wizard.print_wrapped(f"{account} · Checking retained storage and AWS creation records…")
            try:
                if reset:
                    client = self.sessions[account].client("cloudformation", config=deploy.CONFIG)
                    state = guide.described_stack(client, stacks[account])["StackStatus"]
                    wizard.print_wrapped(f"{account} · {state}")
                    if state == "ROLLBACK_COMPLETE":
                        rollback.append(account)
                    require(
                        state in ("DELETE_COMPLETE", "ROLLBACK_COMPLETE"),
                        "A live or uncertain Core stack needs a runtime review. Keep its data.",
                    )
                rows = _owned(
                    self.sessions[account],
                    account,
                    self.scope,
                    self.template,
                    stacks[account],
                    (self.plan, role_name, roles[account]),
                    rollback=account in rollback,
                )
                _report(account, rows)
                recovery_storage.require_ownership(rows)
                storage[account] = rows
            except (FleetManagerError, BotoCoreError, ClientError) as error:
                wizard.print_wrapped(f"{account} · {wizard._setup_error(error)}", color="33")
        require(
            sorted(storage) == self.failed,
            "Recovery paused before AWS changes. Check the failed stack, OpenCDR tags and "
            "original CloudTrail records. Keep the plan and data. Do not recreate tags.",
        )
        require(
            not rollback or rollback == self.failed,
            "Review mixed rollback states individually. Keep all retained data.",
        )
        self._healthy(stacks)
        versions = _artifacts(self.admin, self.plan, self.sizes)
        readers = {}
        for account in [] if reset else self.failed:
            session = self.sessions[account]
            try:
                require(_artifacts(session, self.plan, self.sizes) == versions, CHANGED)
            except ClientError as error:
                if deploy.error_code(error) not in ("AccessDenied", "Forbidden", "403"):
                    raise
                readers[account] = recovery_reader.role(session, account, self.region)
        expires = (datetime.now(UTC) + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
        temporary = (
            recovery_reader.statement(self.scope, self.plan["artifact"], readers, expires)
            if readers
            else None
        )
        zip_access = access.recovery_prepare(
            self.plan, self.native.profile, self.failed, role_name, temporary=temporary
        )
        return {
            "schema": recovery.REVIEW,
            **({"rollback_stacks": rollback} if reset else {}),
            "plan_sha256": self.child.plan_sha256,
            "native_plan_sha256": self.native.plan_sha256,
            "original_review_sha256": self.claim["review_sha256"],
            "original_operation_id": self.plan["plan_id"],
            "stack_set_arn": self.arn,
            "original_stacks": stacks,
            "failed": self.failed,
            "storage": storage,
            "role_name": role_name,
            "execution_roles": roles,
            "identities": self.identities,
            "artifacts": versions,
            "zip_access": zip_access,
            "readers": readers,
            "expires": expires,
            "temporary_reader": temporary,
        }

    def _targets(self):
        return {
            a: restore.spec(
                plan=self.plan,
                account=a,
                stack_id=self.review["original_stacks"][a],
                inventory=self.review["storage"][a],
                template=self.template,
                review_sha256=self.pin,
            )
            for a in self.failed
        }

    def _open(self):
        approved = path(self.base, "approved")
        document = path(self.base, "review")
        if approved.exists():
            self.pin = guide.read_json(approved, private=True)["review_sha256"]
            self.review = guide.read_json(document, self.pin, private=True)
            wizard.print_wrapped("Checking the original approved recovery. No duplicate requests.")
        elif document.exists():
            self.review, self.pin = guide.read_pinned_json(document, private=True)
        else:
            wizard.print_wrapped("Checking the original stacks, storage ownership and ZIP access…")
            self.review = self._review()
            self.pin = deploy.sha256(guide.encode(self.review))
        review = self.review
        require(
            review["schema"] == recovery.REVIEW
            and review["plan_sha256"] == self.child.plan_sha256
            and review["native_plan_sha256"] == self.native.plan_sha256
            and review["original_review_sha256"] == self.claim["review_sha256"]
            and review["original_operation_id"] == self.plan["plan_id"]
            and review["stack_set_arn"] == self.arn
            and review["failed"] == self.failed == sorted(review["storage"])
            and set(review["readers"]) <= set(self.failed)
            and review["identities"] == self.identities
            and sorted(review["original_stacks"]) == self.scope["target_account_id"],
            CHANGED,
        )
        require("reset" not in review, "Resume failed-member cleanup with ocdr remove core.")
        self.targets = self._targets()
        self.journals = {a: path(self.base, "member-" + a) for a in self.failed}
        self.approval = Namespace(plan=self.base, review_sha256=self.pin)
        access.recovery_validate(
            self.plan,
            self.failed,
            review["role_name"],
            review["zip_access"],
            temporary=review["temporary_reader"],
        )
        if not approved.exists():
            candidate = path(self.base, "candidate-" + self.pin)
            if not candidate.exists():
                guide.private_write(candidate, review)
            _display(review, self.plan)
            wizard.confirm(
                candidate,
                self.pin,
                "Approve this recovery only",
                show_review=False,
                native_path=self.native.plan,
            )
            if document.exists():
                require(guide.read_json(document, self.pin, private=True) == review, CHANGED)
            else:
                guide.private_write(document, review)
            guide.private_write(approved, {"review_sha256": self.pin})
        self._pinned()

    def _pinned(self):
        require(
            guide.read_json(path(self.base, "approved"), private=True)
            == {"review_sha256": self.pin}
            and guide.read_json(path(self.base, "review"), self.pin, private=True) == self.review,
            CHANGED,
        )

    def _check(self, *, rejoining=False, read=False, observing=False):
        self._pinned()
        current = self._live()
        review = self.review
        stacks = review["original_stacks"]
        if not observing:
            require(
                datetime.now(UTC)
                < datetime.fromisoformat(review["expires"])
                <= datetime.now(UTC) + timedelta(hours=24),
                "Recovery approval expired. Keep the original plan and review the existing "
                "operations before making further changes.",
            )
        require(
            current["ExecutionRoleName"] == review["role_name"]
            and self._roles(review["role_name"]) == review["execution_roles"]
            and _artifacts(self.admin, self.plan, self.sizes) == review["artifacts"],
            CHANGED,
        )
        if not rejoining:
            require(recovery.baseline(self.cfn, self.plan, current, self.failed) == stacks, CHANGED)
            readers = {
                a: recovery_reader.role(self.sessions[a], a, self.region) for a in review["readers"]
            }
            require(
                readers == review["readers"]
                and datetime.fromisoformat(review["expires"]) > datetime.now(UTC),
                "Recovery approval expired or the AWS role changed. Keep the original "
                "plan and review the existing operations before any further changes.",
            )
            temporary = (
                recovery_reader.statement(
                    self.scope, self.plan["artifact"], readers, review["expires"]
                )
                if readers
                else None
            )
            require(temporary == review["temporary_reader"], CHANGED)
        self._healthy(stacks)
        s3 = self.admin.client("s3", config=deploy.CONFIG)
        if read or rejoining:
            deploy.check_runtime_access(
                s3, self.scope | {"target_account_id": self.failed}, self.plan["artifact"], current
            )
        for stack in stacks.values():
            deploy.require_unlocked(s3, self.scope, stack)
        for account, target in self.targets.items():
            session = self.sessions[account]
            if read:
                try:
                    require(
                        _artifacts(session, self.plan, self.sizes) == review["artifacts"], CHANGED
                    )
                except ClientError:
                    raise FleetManagerError(
                        f"{account} cannot read both approved release objects. Verify s3:GetObject "
                        "for the member recovery role and resume the original plan."
                    ) from None
            journal = self.journals[account]
            if rejoining:
                stack = restore.verify_updated(
                    session, target, template=self.template, journal=journal
                )
                require(stack == self.restored[account], CHANGED)
                deploy.require_unlocked(s3, self.scope, stack)
            elif imported := restore.imported_stack(journal, target):
                deploy.require_unlocked(s3, self.scope, imported)
                recovery.verify_storage(
                    session, imported, self.template, review, account, self.scope
                )
            else:
                origin = (self.plan, review["role_name"], review["execution_roles"][account])
                rows = _owned(
                    session,
                    account,
                    self.scope,
                    self.template,
                    stacks[account],
                    origin if any("proof" in r for r in review["storage"][account]) else None,
                )
                recovery_storage.require_ownership(rows)
                require(rows == review["storage"][account], CHANGED)

    def _access(self):
        marker = path(self.base, "access")
        done = {"review_sha256": self.pin}
        if marker.exists():
            require(guide.read_json(marker, private=True) == done, CHANGED)
            return
        review = self.review
        wizard.print_wrapped("Verifying access to the original Core package…")
        self._check()
        access.recovery_ensure(
            self.approval,
            self.plan,
            self.native.profile,
            self.failed,
            review["role_name"],
            review["zip_access"],
            self._check,
            temporary=review["temporary_reader"],
            admin_session=self.admin,
        )
        self._check(read=True)
        guide.private_write(marker, done)

    def _restore(self, account, poll):
        target = self.targets[account]
        journal = self.journals[account]

        def approved(action):
            require(
                action["review_sha256"] == self.pin
                and action["account_id"] == account
                and action["region"] == self.region
                and action["stage"] == self.scope["stage"]
                and action["storage"] == self.review["storage"][account]
                and action["stack_name"] == target["stack_name"]
                and action["phase"] in ("import", "update")
                and action["action"] in ("prepare", "execute"),
                CHANGED,
            )
            wizard.print_wrapped(
                f"{account} · {action['action']} {action['phase']} · {action['effect']}"
            )
            return True

        count = 0
        while True:
            result = restore.advance(
                self.sessions[account],
                target,
                template=self.template,
                journal=journal,
                approve=approved,
                recheck=lambda: self._check(read=True),
            )
            if result["state"] == "verified":
                require(result["stack_id"] == restore.updated_stack(journal, target), CHANGED)
                return result["stack_id"]
            require(result["state"] == "pending", CHANGED)
            poll(f"Checking {account} · {result['phase']}", count)
            count += 1

    def run(self, poll):
        self._open()
        self._access()
        self.restored = {}
        for account in self.failed:
            wizard.heading(f"Restore Core · {account} · {self.region} · {self.scope['stage']}")
            self.restored[account] = self._restore(account, poll)
        wizard.heading("Rejoin the restored accounts and verify every Core")
        stackset_rejoin.ensure(
            self.approval,
            self.plan,
            self.native.profile,
            self.arn,
            self.review["original_stacks"],
            self.restored,
            lambda: self._check(rejoining=True),
            admin_session=self.admin,
        )
        self._check(rejoining=True, observing=True)
        updated = {a: restore.updated_at(self.journals[a], self.targets[a]) for a in self.failed}
        proof = recovery.receipt(self.plan, self.review, self.pin, self.restored, updated)
        receipt = guide.companion(self.base, "core", "stackset-receipt.json")
        recovery.verify(
            receipt, proof, self.native.plan, self.native.plan_sha256, self.plan, self.admin
        )
        guide.private_write(receipt, proof)
        wizard.print_wrapped(
            "✓ Verified the recovered StackSet. Continuing detection setup.", color="32"
        )


def run(child, config, members, current, poll):
    wizard.heading("Check Core recovery · same account, Region and stage")
    try:
        from . import partial_core

        with partial_core.lock(child.plan):
            agent = Recovery(child, config, members, current)
            if partial_core.reset_pending(child.plan):
                partial_core.reinstall(agent)
            else:
                agent.run(poll)
    except ClientError as error:
        code = deploy.error_code(error)
        operation = error.operation_name
        if not (
            deploy.matches(r"[A-Za-z0-9_.-]+", code) and deploy.matches(r"[A-Za-z0-9]+", operation)
        ):
            code, operation = "unconfirmed", "AWS check"
        raise FleetManagerError(
            f"Recovery paused at {operation} ({code}). Check access and resume the same plan."
        ) from None
    except (KeyError, TypeError, AttributeError, IndexError):
        raise FleetManagerError(CHANGED) from None

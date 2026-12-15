"""Rejoin replacement stacks after the caller verifies the original failed rollout.

Only the administrator's exact StackSet associations change here. The caller checks
member stack contents, ownership and the recovery approval before either submission.
"""

import time

from botocore.exceptions import BotoCoreError, ClientError

from . import guided_install as guide
from . import stackset_activation as activation
from . import stackset_deploy as deploy
from .fleet_api import FleetManagerError

SCOPE = "The StackSet or replacement stack IDs differ from the reviewed recovery scope."
ROSTER = "StackSet member identity, parameters or status changed. Check the original recovery."
HISTORY = "StackSet operation history or results do not match this recovery."
PENDING = (
    "The StackSet recovery operation is unconfirmed. Check its original ID in CloudFormation "
    "and resume this same review. A claimed operation will not be submitted twice."
)


def operation_ids(review_sha256):
    guide.require(guide.matches(guide.SHA, review_sha256), "Check the recovery review digest.")
    return {step: f"{review_sha256[:32]}-{step}" for step in ("detach", "import")}


def overrides_match(instance, expected):
    """Allow only explicit, unique plaintext values matching the reviewed parameters."""
    overrides = instance.get("ParameterOverrides", [])
    if not isinstance(overrides, list):
        return False
    seen = set()
    for pair in overrides:
        if not isinstance(pair, dict) or set(pair) != {"ParameterKey", "ParameterValue"}:
            return False
        key, value = pair["ParameterKey"], pair["ParameterValue"]
        if (
            not isinstance(key, str)
            or key in seen
            or not isinstance(value, str)
            or value == "****"
            or expected.get(key) != value
        ):
            return False
        seen.add(key)
    return True


class _Rejoin:
    def __init__(self, native, arn, original, restored, pin):
        self.ids = operation_ids(pin)
        self.native = native
        self.scope = scope = deploy.scope_from(native["scope"] | {"stack_set_arn": arn})
        self.parents = native["organizational_parents"]
        guide.require(
            native["operation"] == "create"
            and native["scope"]["stack_set_arn"] is None
            and arn
            and deploy.matches(r"[a-f0-9]{32}", native["plan_id"])
            and isinstance(original, dict)
            and sorted(original) == scope["target_account_id"]
            and original.keys() == self.parents.keys()
            and set(self.parents.values()) == set(scope["organizational_unit_id"])
            and isinstance(restored, dict)
            and 1 <= len(restored) <= 10
            and restored.keys() <= original.keys()
            and all(restored[a] != original[a] for a in restored),
            SCOPE,
        )
        self.original, self.restored = dict(original), dict(restored)
        region = scope["region"]
        for account, stack in (*original.items(), *restored.items()):
            prefix = f"arn:{deploy.partition(region)}:cloudformation:{region}:{account}:stack/"
            guide.require(
                isinstance(stack, str)
                and stack.startswith(prefix)
                and deploy.matches(activation.STACK_ID, stack.removeprefix(prefix)),
                SCOPE,
            )
        self.request = deploy.client_request(scope)
        self.accounts = sorted(restored)
        self.ous = sorted({self.parents[a] for a in restored})
        self.targets = deploy.deployment_targets(
            scope
            | {
                "target_account_id": self.accounts,
                "organizational_unit_id": self.ous,
            }
        )

    def submission(self, step):
        request = self.request | {"OperationId": self.ids[step]}
        if step == "detach":
            return request | self.targets | {"RetainStacks": True}
        return request | {
            "StackIds": [self.restored[a] for a in self.accounts],
            "OrganizationalUnitIds": self.ous,
            "OperationPreferences": dict(deploy.PREFERENCES),
        }

    def operation(self, cfn, step):
        try:
            response = cfn.describe_stack_set_operation(**self.request, OperationId=self.ids[step])
        except ClientError as error:
            if deploy.error_code(error) in ("OperationNotFound", "OperationNotFoundException"):
                return None
            raise
        op = response["StackSetOperation"]
        guide.require(
            op.get("StackSetId") == self.request["StackSetName"]
            and op.get("OperationId") == self.ids[step]
            and (
                op.get("Action") == "DELETE"
                if step == "detach"
                else op.get("Action") in ("CREATE", "IMPORT")
            ),
            HISTORY,
        )
        return op

    def wait(self, cfn, step):
        for attempt in range(45):
            op = self.operation(cfn, step)
            guide.require(op is not None, PENDING)
            status = op.get("Status")
            if status == "SUCCEEDED":
                # ListStackSetOperationResults can trail the terminal operation status.
                expected = dict.fromkeys(self.accounts, "SUCCEEDED")
                if self.results(cfn, self.ids[step], expected, settling=True):
                    return
            guide.require(
                status in ("RUNNING", "QUEUED", "SUCCEEDED"),
                f"Check the original {step} operation {self.ids[step]}. Recovery has stopped.",
            )
            if attempt < 44:
                time.sleep(3)
        raise FleetManagerError(PENDING)

    def results(self, cfn, op_id, expected, *, settling=False):
        rows = deploy.pages(
            cfn.list_stack_set_operation_results,
            "Summaries",
            **self.request,
            OperationId=op_id,
            MaxResults=100,
        )
        seen = {row.get("Account") for row in rows}
        guide.require(len(rows) == len(seen) and seen <= expected.keys(), HISTORY)
        if settling and (
            seen != expected.keys()
            or any(row.get("Status") in ("PENDING", "RUNNING") for row in rows)
        ):
            return False
        guide.require(seen == expected.keys(), HISTORY)
        for row in rows:
            account = row["Account"]
            guide.require(
                row.get("Region") == self.scope["region"]
                and row.get("OrganizationalUnitId", self.parents[account]) == self.parents[account]
                and row.get("Status") == expected[account],
                HISTORY,
            )
        return True

    def check_operation(self, cfn, step):
        op = self.operation(cfn, step)
        guide.require(op and op.get("Status") == "SUCCEEDED", HISTORY)
        targets = op.get("DeploymentTargets")
        if step == "detach":
            guide.require(op.get("RetainStacks") is True and isinstance(targets, dict), HISTORY)
        if targets is not None:
            guide.require(
                isinstance(targets, dict)
                and sorted(targets.get("OrganizationalUnitIds", [])) == self.ous,
                HISTORY,
            )
            if step == "detach" or targets.get("Accounts"):
                guide.require(
                    targets.get("AccountFilterType") == "INTERSECTION"
                    and sorted(targets["Accounts"]) == self.accounts
                    and set(targets) == set(self.targets["DeploymentTargets"]),
                    HISTORY,
                )
            else:
                guide.require(
                    set(targets) <= {"OrganizationalUnitIds", "AccountFilterType", "Accounts"}
                    and targets.get("AccountFilterType", "NONE") == "NONE"
                    and targets.get("Accounts", []) == [],
                    HISTORY,
                )
        self.results(cfn, self.ids[step], dict.fromkeys(self.accounts, "SUCCEEDED"))

    def members(self, cfn, rows, stacks, parameters, imported):
        guide.require(
            len(rows) == len(stacks) and {row.get("Account") for row in rows} == stacks.keys(),
            ROSTER,
        )
        for row in rows:
            account = row["Account"]
            changed = account in self.restored
            stale = changed and not imported
            detail = cfn.describe_stack_instance(
                **self.request,
                StackInstanceAccount=account,
                StackInstanceRegion=self.scope["region"],
            )["StackInstance"]
            for item in (row, detail):
                guide.require(
                    item.get("StackSetId") == self.request["StackSetName"]
                    and item.get("Account") == account
                    and item.get("Region") == self.scope["region"]
                    and item.get("StackId") == stacks[account]
                    and item.get("OrganizationalUnitId") == self.parents[account]
                    and item.get("LastOperationId")
                    == (self.ids["import"] if changed and imported else self.native["plan_id"])
                    and item.get("Status") == ("OUTDATED" if stale else "CURRENT")
                    and item.get("StackInstanceStatus", {}).get("DetailedStatus")
                    == ("FAILED" if stale else "SUCCEEDED")
                    and item.get("DriftStatus", "NOT_CHECKED") in ("IN_SYNC", "NOT_CHECKED")
                    and overrides_match(item, parameters if changed and imported else {}),
                    ROSTER,
                )

    def check(self, cfn, completed):
        current = deploy.describe_set(cfn, self.scope)
        guide.require(current is not None, SCOPE)
        template, parameters, _ = deploy.current_definition(current)
        artifact = self.native["artifact"]
        guide.require(
            deploy.digest(template) == artifact["template_sha256"]
            and parameters == deploy.expected_parameters(template, artifact)
            and all(
                str(p.get("NoEcho", False)).lower() == "false"
                for p in template["Parameters"].values()
            ),
            "Check the original template and parameters. StackSet import cannot use NoEcho.",
        )
        original_id = self.native["plan_id"]
        state = deploy.operation_state(cfn, self.scope, current, self.native, observing=True)
        history, rows = deploy.stack_state(cfn, self.scope, current)
        guide.require(
            state == "FAILED"
            and history == {original_id: state, **{self.ids[s]: "SUCCEEDED" for s in completed}},
            HISTORY,
        )
        self.results(
            cfn,
            original_id,
            {a: "FAILED" if a in self.restored else "SUCCEEDED" for a in self.original},
        )
        for step in self.ids:
            if step in completed:
                self.check_operation(cfn, step)
            else:
                # Describe is strongly consistent even if List has not caught up.
                guide.require(self.operation(cfn, step) is None, HISTORY)
        stacks = self.original
        if "import" in completed:
            stacks = stacks | self.restored
        elif "detach" in completed:
            stacks = {a: s for a, s in stacks.items() if a not in self.restored}
            for account in self.accounts:
                try:
                    cfn.describe_stack_instance(
                        **self.request,
                        StackInstanceAccount=account,
                        StackInstanceRegion=self.scope["region"],
                    )
                except ClientError as error:
                    if deploy.error_code(error) in (
                        "StackInstanceNotFound",
                        "StackInstanceNotFoundException",
                    ):
                        continue
                    raise
                raise FleetManagerError(ROSTER)
        self.members(cfn, rows, stacks, parameters, "import" in completed)


def verify(cfn, native, stack_set_arn, original, restored, review_sha256):
    """Read only. Require the exact imported membership and all three operation outcomes."""
    try:
        recovery = _Rejoin(native, stack_set_arn, original, restored, review_sha256)
        recovery.check(cfn, recovery.ids)
    except (ClientError, BotoCoreError, KeyError, TypeError, AttributeError, ValueError):
        raise FleetManagerError("AWS could not verify the recovered StackSet membership.") from None


def ensure(
    args, native, profile, stack_set_arn, original, restored, recheck, *, admin_session=None
):
    """Claim each operation once. A missing acknowledgment permits only observation."""
    try:
        pin = args.review_sha256
        recovery = _Rejoin(native, stack_set_arn, original, restored, pin)
        session = deploy.client_session(profile, recovery.scope, admin_session)
        cfn = session.client("cloudformation", config=deploy.CONFIG)
        paths = {s: guide.companion(args.plan, "core", f"recovery-{s}.json") for s in recovery.ids}
        completed = []
        for step, identifier in recovery.ids.items():
            request = recovery.submission(step)
            marker = {
                "review_sha256": pin,
                "operation_id": identifier,
                "stack_set_arn": stack_set_arn,
                "request_sha256": deploy.digest(request),
                "roster_sha256": deploy.digest([native, recovery.original, recovery.restored]),
            }
            path = paths[step]
            if path.exists():
                guide.require(guide.read_json(path, private=True) == marker, HISTORY)
            else:
                guide.require(step != "detach" or not paths["import"].exists(), HISTORY)
                guide.require(recheck() is not False, SCOPE)
                recovery.check(cfn, completed)
                # DeleteStackInstances accepts accounts and Regions, not physical stack IDs.
                # Requiring the full roster before the exclusive claim prevents blind adoption.
                guide.private_write(path, marker)
                submit = (
                    cfn.delete_stack_instances
                    if step == "detach"
                    else cfn.import_stacks_to_stack_set
                )
                guide.require(submit(**request).get("OperationId") == identifier, PENDING)
            recovery.wait(cfn, step)
            completed.append(step)
        recovery.check(cfn, completed)
        return recovery.ids
    except (ClientError, BotoCoreError, KeyError, TypeError, AttributeError, ValueError, OSError):
        raise FleetManagerError(PENDING) from None

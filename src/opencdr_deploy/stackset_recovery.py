"""Verify a partial CREATE and the separately approved, same-stage recovery.

An unsuccessful CREATE remains unsuccessful. A recovery receipt joins its exact
successes to individually restored stacks using the two StackSet operations.
"""

from pathlib import Path
from types import SimpleNamespace

from . import guided_install as guide
from . import stackset_deploy as deploy
from .fleet_api import FleetManagerError
from .stackset_activation import STACK_ID, require

SCHEMA = "opencdr.stackset-recovery-receipt/v1"
REVIEW = "opencdr.stackset-recovery/v1"
CHANGED = "Recovery evidence changed. Keep the original plan and check both StackSet operations."


def path(child, suffix):
    return guide.companion(child, "core", "recovery-" + suffix + ".json")


def failed_members(observed):
    failed = [
        r["account_id"]
        for r in observed["targets"]
        if r["state"] == "failed" and r.get("failure") == "s3-get-object-denied"
    ]
    require(
        observed["state"] == "failed"
        and 0 < len(failed) <= 10
        and all(
            r["state"] == "succeeded" or r["account_id"] in failed for r in observed["targets"]
        ),
        "Recovery requires a complete rollout history with only Core ZIP read failures.",
    )
    return sorted(failed)


def original(native, plan, session, arn):
    """Re-read the failed CREATE even after recovery. Never promote that result to success."""
    observed = deploy.observe(native, session)
    scope, op, artifact = plan["scope"], plan["plan_id"], plan["artifact"]
    cfn = session.client("cloudformation", config=deploy.CONFIG)
    current = deploy.describe_set(cfn, scope)
    require(
        current
        and plan["operation"] == "create"
        and current["StackSetARN"] == observed["stack_set_arn"] == arn
        and op == observed["operation_id"]
        and deploy.matches(r"stacksets-exec-[0-9a-f]{32}", current.get("ExecutionRoleName"))
        and deploy.verify_organization(session.client("organizations", config=deploy.CONFIG), scope)
        == plan["organizational_parents"],
        "The original Core StackSet, roles or Organization membership changed.",
    )
    template, params, tags = deploy.current_definition(current)
    require(
        deploy.digest(template) == artifact["template_sha256"]
        and params == deploy.expected_parameters(template, artifact)
        and tags == deploy.owned_tags(artifact, scope, op, op),
        "The StackSet template, release, parameters or tags changed after the failed deployment.",
    )
    return current, template, failed_members(observed)


def baseline(cfn, plan, current, failed):
    """Require only original instances. Never retry a running or already touched rollout."""
    scope, op = plan["scope"], plan["plan_id"]
    operations, rows = deploy.stack_state(cfn, scope, current)
    require(
        operations == {op: "FAILED"}
        and sorted(r["Account"] for r in rows) == scope["target_account_id"],
        "Check for other StackSet operations or unexpected members before recovery.",
    )
    ids = {}
    for row in rows:
        account = row["Account"]
        region = scope["region"]
        prefix = f"arn:{deploy.partition(region)}:cloudformation:{region}:{account}:stack/"
        stack = row.get("StackId")
        require(
            isinstance(stack, str)
            and stack.startswith(prefix)
            and deploy.matches(STACK_ID, stack.removeprefix(prefix)),
            CHANGED,
        )
        detail = cfn.describe_stack_instance(
            **deploy.client_request(scope, current["StackSetARN"]),
            StackInstanceAccount=account,
            StackInstanceRegion=region,
        )["StackInstance"]
        for item in (row, detail):
            require(
                item.get("StackId") == stack
                and item.get("Region") == region
                and item.get("Account") == account
                and item.get("StackSetId") == current["StackSetId"]
                and item.get("LastOperationId") == op
                and item.get("OrganizationalUnitId") == plan["organizational_parents"][account]
                and item.get("Status") == ("OUTDATED" if account in failed else "CURRENT")
                and item.get("StackInstanceStatus", {}).get("DetailedStatus")
                == ("FAILED" if account in failed else "SUCCEEDED")
                and item.get("ParameterOverrides", []) == [],
                f"Check the original instance and deployment history in {account}.",
            )
        ids[account] = stack
    return ids


def receipt(plan, review, pin, restored, updated):
    from . import stackset_rejoin

    scope = plan["scope"]
    require(
        review["schema"] == REVIEW
        and review["original_operation_id"] == plan["plan_id"]
        and sorted(review["original_stacks"]) == scope["target_account_id"]
        and review["failed"] == sorted(restored) == sorted(updated) == sorted(review["storage"])
        and set(restored) <= set(review["original_stacks"])
        and all(isinstance(t, str) and t for t in updated.values()),
        CHANGED,
    )
    return {
        "schema": SCHEMA,
        "stack_set_arn": review["stack_set_arn"],
        "operation_id": plan["plan_id"],
        "state": "succeeded",
        "deployment_verified": True,
        "runtime_verified": False,
        "targets": [
            {"account_id": a, "region": scope["region"], "state": "succeeded"}
            for a in scope["target_account_id"]
        ],
        "recovery": {
            "review_sha256": pin,
            "restored": restored,
            "last_updated": updated,
            "operations": stackset_rejoin.operation_ids(pin),
            "original_stacks": review["original_stacks"],
        },
    }


def load_receipt(file, observed):
    """Validate local evidence without requiring AWS or a new deployment approval."""
    try:
        suffix = ".core.stackset-receipt.json"
        require(str(file).endswith(suffix), CHANGED)
        child = Path(str(file).removesuffix(suffix))
        recovery = observed["recovery"]
        pin = recovery["review_sha256"]
        require(deploy.matches(deploy.HASH, pin), CHANGED)
        review = guide.read_json(path(child, "review"), pin, private=True)
        require(
            guide.read_json(path(child, "approved"), private=True) == {"review_sha256": pin},
            CHANGED,
        )
        args = SimpleNamespace(plan=child, plan_sha256=review["plan_sha256"])
        config = guide.read_plan(child, args.plan_sha256)
        claim = guide.read_json(guide.companion(child, "core", "apply-started.json"), private=True)
        require(
            claim == {"kind": "stackset", "review_sha256": review["original_review_sha256"]},
            CHANGED,
        )
        record = guide.read_review(args, "core", config, claim["review_sha256"])
        native = guide.native_args(args, config, record)
        require(native.plan_sha256 == review["native_plan_sha256"], CHANGED)
        plan = deploy.read_plan(native.plan, native.plan_sha256)
        require(
            observed == receipt(plan, review, pin, recovery["restored"], recovery["last_updated"]),
            CHANGED,
        )
        return native, review
    except (OSError, KeyError, ValueError, TypeError, AttributeError):
        raise FleetManagerError(CHANGED) from None


def verify(file, observed, deployment_plan, plan_sha, plan, admin):
    from . import stackset_rejoin

    native, review = load_receipt(file, observed)
    require(
        native.plan.absolute() == Path(deployment_plan).absolute()
        and native.plan_sha256 == plan_sha,
        CHANGED,
    )
    from . import core_recovery_import as restore

    current, template, failed = original(native, plan, admin, review["stack_set_arn"])
    require(
        failed == review["failed"] and current["ExecutionRoleName"] == review["role_name"], CHANGED
    )
    proof = observed["recovery"]
    child = str(file).removesuffix(".core.stackset-receipt.json")
    for account in failed:
        journal = path(child, "member-" + account)
        target = restore.spec(
            plan=plan,
            account=account,
            stack_id=review["original_stacks"][account],
            inventory=review["storage"][account],
            template=template,
            review_sha256=proof["review_sha256"],
        )
        require(
            restore.updated_stack(journal, target) == proof["restored"][account]
            and restore.updated_at(journal, target) == proof["last_updated"][account],
            CHANGED,
        )
    stackset_rejoin.verify(
        admin.client("cloudformation", config=deploy.CONFIG),
        plan,
        current["StackSetARN"],
        review["original_stacks"],
        proof["restored"],
        proof["review_sha256"],
    )
    return current


def member_matches(instance, observed, current):
    from . import stackset_rejoin

    account = instance.get("Account")
    proof = observed["recovery"]
    if account not in proof["original_stacks"]:
        return False
    if account in proof["restored"]:
        return (
            instance.get("StackId") == proof["restored"][account]
            and instance.get("LastOperationId") == proof["operations"]["import"]
            and stackset_rejoin.overrides_match(instance, deploy.current_definition(current)[1])
        )
    return (
        instance.get("StackId") == proof["original_stacks"].get(account)
        and instance.get("LastOperationId") == observed["operation_id"]
        and instance.get("ParameterOverrides", []) == []
    )


def verify_runtime(session, live, template, proof, account, stack_id, review):
    """Block even pre-activation backfill if a recovered identity has changed."""
    from .stackset_activation import MemberRuntime, verify_member_recovery

    recovered_at = proof.receipt["recovery"]["last_updated"].get(account)

    scope = proof.scope
    runtime = MemberRuntime(
        stack_id, account, scope["region"], session, "", template, proof.plan["artifact"]
    )
    runtime.verify_member_template(live, template, recovered_at=recovered_at)
    verify_member_recovery(proof.admin_session, scope, stack_id)
    if recovered_at:
        verify_storage(session, stack_id, template, review, account, scope)


def verify_storage(session, stack_id, template, review, account, scope):
    from . import recovery_storage

    recovery_storage.verify_attached(
        session,
        account=account,
        region=scope["region"],
        stack_id=stack_id,
        template=template,
        stage=scope["stage"],
        rows=review["storage"][account],
        original_stack_id=review["original_stacks"][account],
    )
